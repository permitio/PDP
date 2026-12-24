from pathlib import Path
from typing import Any, cast

import requests
from opal_common.logger import logger
from tenacity import RetryCallState, retry, retry_if_exception, stop, wait

from horizon.config import MOCK_API_KEY, ApiKeyLevel, sidecar_config
from horizon.startup.atomic_file import write_owner_only_file_atomically
from horizon.startup.blocking_request import BlockingRequest
from horizon.startup.exceptions import ApiKeyError, ControlPlaneResponseError, NoRetryError
from horizon.system.consts import GUNICORN_EXIT_APP


def _is_worth_retrying(error: BaseException) -> bool:
    """Whether an API key request that failed with ``error`` may succeed when sent again.

    A rejected request, such as the 404 for a wrong PDP_ACTIVE_ENV, is not: it fails at once, so
    its error is logged right away and not after ten attempts.
    """
    if isinstance(error, ControlPlaneResponseError):
        return not error.is_rejected_request
    # Not a Ctrl-C or an exit, which are no errors of the request.
    return isinstance(error, Exception) and not isinstance(error, NoRetryError)


def _log_the_failed_attempt(state: RetryCallState) -> None:
    """Log why an attempt failed, before the next one, as the config fetch does for each attempt.

    The cause then shows also when the process is restarted before the last attempt ends. The
    error names the URL and the status, never the answer's body.
    """
    error = state.outcome.exception() if state.outcome is not None else None
    logger.warning(
        "API key request attempt {attempt} failed ({error_type}: {error}). "
        "Retrying in {seconds:.1f}s.",
        attempt=state.attempt_number,
        error_type=type(error).__name__,
        error=error,
        seconds=state.upcoming_sleep,
    )


DEFAULT_RETRY_CONFIG: dict[str, Any] = {
    "retry": retry_if_exception(_is_worth_retrying),
    "before_sleep": _log_the_failed_attempt,
    "wait": wait.wait_random_exponential(max=10),
    "stop": stop.stop_after_attempt(10),
    "reraise": True,
}


class EnvApiKeyFetcher:
    def __init__(
        self,
        backend_url: str = sidecar_config.CONTROL_PLANE,
        timeout: float = sidecar_config.CONTROL_PLANE_TIMEOUT,
        retry_config: dict[str, Any] | None = None,
    ):
        self._backend_url = backend_url
        self._timeout = timeout
        self._retry_config = retry_config or DEFAULT_RETRY_CONFIG
        self.api_key_level = self._get_api_key_level()

    @staticmethod
    def _get_api_key_level() -> ApiKeyLevel:
        # An empty PDP_API_KEY counts as no key, as in the PDP front server: compose files that pass
        # `PDP_API_KEY=${PDP_API_KEY}` set it empty when the variable is unset.
        if sidecar_config.API_KEY and sidecar_config.API_KEY != MOCK_API_KEY:
            if sidecar_config.ORG_API_KEY or sidecar_config.PROJECT_API_KEY:
                logger.warning(
                    "PDP_API_KEY is set, but PDP_ORG_API_KEY or PDP_PROJECT_API_KEY "
                    "are also set and will be ignored."
                )
            return ApiKeyLevel.ENVIRONMENT

        if sidecar_config.PROJECT_API_KEY:
            if sidecar_config.ORG_API_KEY:
                logger.warning(
                    "PDP_PROJECT_API_KEY is set, but PDP_ORG_API_KEY is also set and "
                    "will be ignored."
                )
            if sidecar_config.ACTIVE_PROJECT:
                logger.warning(
                    "PDP_PROJECT_API_KEY is set, but PDP_ACTIVE_PROJECT is also set "
                    "and will be ignored: the project comes from the project API key's "
                    "own scope."
                )
            if not sidecar_config.ACTIVE_ENV:
                msg = (
                    "PDP_PROJECT_API_KEY is set, but PDP_ACTIVE_ENV is not. Please set "
                    "it with Environment ID or Key."
                )
                raise ApiKeyError(msg)
            return ApiKeyLevel.PROJECT

        if sidecar_config.ORG_API_KEY:
            if not sidecar_config.ACTIVE_ENV or not sidecar_config.ACTIVE_PROJECT:
                msg = (
                    "PDP_ORG_API_KEY is set, but PDP_ACTIVE_ENV or PDP_ACTIVE_PROJECT are not. "
                    "Please set them with Environment ID/Key and Project ID/Key."
                )
                raise ApiKeyError(msg)
            return ApiKeyLevel.ORGANIZATION

        msg = "No API key specified. Please specify one with the PDP_API_KEY environment variable."
        raise ApiKeyError(msg)

    def get_env_api_key_by_level(self) -> str:
        api_key_level = self.api_key_level
        api_key = sidecar_config.ORG_API_KEY
        active_project_id = sidecar_config.ACTIVE_PROJECT
        active_env_id = sidecar_config.ACTIVE_ENV

        if api_key_level == ApiKeyLevel.ENVIRONMENT:
            return sidecar_config.API_KEY
        if api_key_level == ApiKeyLevel.PROJECT:
            # A project key carries its own project: the control plane reports it in the key's
            # scope, so PDP_ACTIVE_PROJECT and PDP_ORG_API_KEY play no part here.
            api_key = sidecar_config.PROJECT_API_KEY
            scope = self.fetch_scope(api_key)
            active_project_id = scope.get("project_id") if scope is not None else None
            if not active_project_id:
                msg = (
                    f"PDP_PROJECT_API_KEY is set, but {self.scope_url} returned no "
                    "project_id for it. Check that PDP_PROJECT_API_KEY is a "
                    "project-level API key and that the control plane is reachable."
                )
                raise ApiKeyError(msg)
        return self._fetch_env_key(api_key, active_project_id, active_env_id)

    def _fetch_env_key(self, api_key: str, active_project_key: str, active_env_key: str) -> str:
        """Fetches the active environment's API Key.

        Identifies with the provided Project/Organization API Key.
        """
        api_key_url = f"{self._backend_url}/v2/api-key/{active_project_key}/{active_env_key}"
        logger.info("Fetching Environment API Key from control plane: {url}", url=api_key_url)
        fetch_with_retry = retry(**self._retry_config)(
            lambda: BlockingRequest(
                token=api_key,
                timeout=self._timeout,
            ).get(url=api_key_url)
        )
        try:
            # retry(**config) is typed Any, and so is the JSON it returns.
            secret = cast("str | None", fetch_with_retry().get("secret"))
        except requests.RequestException as e:
            logger.warning(f"Failed to get Environment API Key: {e}")
            raise
        if secret is None:
            msg = f"No secret found in the Environment API Key response from {api_key_url}."
            raise ApiKeyError(msg)
        return secret

    @property
    def scope_url(self) -> str:
        return f"{self._backend_url}/v2/api-key/scope"

    def fetch_scope(self, api_key: str) -> dict[str, Any] | None:
        """Fetches the provided Project/Organization Scope."""
        logger.info("Fetching Scope from control plane: {url}", url=self.scope_url)
        fetch_with_retry = retry(**self._retry_config)(
            lambda: BlockingRequest(
                token=api_key,
                timeout=self._timeout,
            ).get(url=self.scope_url)
        )
        try:
            return fetch_with_retry()
        except requests.RequestException as e:
            logger.warning(f"Failed to get the API Key's scope from {self.scope_url}: {e}")
            return None


_env_api_key: str | None = None


def get_env_api_key() -> str:
    global _env_api_key  # noqa: PLW0603 - fetched from the control plane once per process
    if _env_api_key is None or _env_api_key == "":
        try:
            _env_api_key = EnvApiKeyFetcher().get_env_api_key_by_level()
        except Exception as e:
            # The type goes in too: some exceptions carry no message at all.
            logger.error(f"Failed to get Environment API Key: {type(e).__name__}: {e}")
            raise SystemExit(GUNICORN_EXIT_APP) from e
    return _env_api_key


def hand_off_env_api_key() -> None:
    """Write the environment API key to PDP_API_KEY_HANDOFF_FILE, when the PDP front server set it.

    With PDP_PROJECT_API_KEY or PDP_ORG_API_KEY only this process learns the environment API key,
    and the front server needs the same key. It names a file in an owner-only directory, and the
    key is written there on every start, replacing the file an earlier start wrote. The file holds
    just the key, UTF-8 encoded with no trailing newline, with mode 0600. Without the setting this
    does nothing.

    Raises:
        SystemExit: the key could not be derived (see ``get_env_api_key``), it is empty, or the
            file could not be written. The front server cannot serve without the key.
    """
    path = sidecar_config.API_KEY_HANDOFF_FILE
    if not path:
        return
    env_api_key = get_env_api_key()
    if not env_api_key:
        logger.error(
            (
                "The Environment API Key is empty, so it was not written to {path} "
                "(PDP_API_KEY_HANDOFF_FILE) for the PDP front server. Check the API key of "
                "the environment PDP_ACTIVE_ENV names."
            ),
            path=path,
        )
        raise SystemExit(GUNICORN_EXIT_APP)
    try:
        write_owner_only_file_atomically(Path(path), env_api_key)
    except OSError as e:
        logger.error(
            (
                "Failed to write the Environment API Key to {path} "
                "(PDP_API_KEY_HANDOFF_FILE) for the PDP front server: {error_type}: {error}"
            ),
            path=path,
            error_type=type(e).__name__,
            error=e,
        )
        raise SystemExit(GUNICORN_EXIT_APP) from e
