from http import HTTPStatus
from pathlib import Path
from typing import Any, cast

import requests
from opal_common.logger import logger
from pydantic import ValidationError
from tenacity import retry, retry_if_exception_type, retry_if_not_exception_type, stop, wait

from horizon.config import sidecar_config
from horizon.startup.api_keys import get_env_api_key
from horizon.startup.blocking_request import BlockingRequest
from horizon.startup.exceptions import (
    ControlPlaneResponseError,
    IncompleteRemoteConfigError,
    NoRetryError,
)
from horizon.startup.offline_mode import OfflineModeManager
from horizon.startup.schemas import RemoteConfig
from horizon.state import PersistentStateHandler

# The statuses a wrong PDP_CONTROL_PLANE or a key of the wrong kind usually gets.
_WRONG_SETTING = frozenset({HTTPStatus.FORBIDDEN, HTTPStatus.NOT_FOUND})

DEFAULT_RETRY_CONFIG: dict[str, Any] = {
    "retry": retry_if_exception_type(Exception) & retry_if_not_exception_type(NoRetryError),
    "wait": wait.wait_random_exponential(max=5),
    "stop": stop.stop_after_attempt(sidecar_config.CONFIG_FETCH_MAX_RETRIES),
    "reraise": True,
}


class RemoteConfigFetcher:
    """Fetches sidecar configuration from Permit.io cloud (backend).

    The sidecar should give a seamless experience to Permit.io users,
    so they should not worry (or be aware) about OPAL and multiple config options.

    This config fetcher runs before the uvicorn app is running and before the asyncio
    loop is starting (no way around that) so the fetcher uses blocking HTTP requests.
    However this happens once when the sidecar loads, so it's a reasonable tradeoff.

    Main configuration items that must be fetched remotely:

    * OPAL client token - the client token is a JWT signed by the OPAL server and
    must have an `permit_client_id` claim.

    * Client data topics - When the backend is updating a organization-owned object,
    the update event is published to a topic named 'policy_data/{client_id}'
    where client_id belongs to the relevant project that belongs to said organization's pdp.
    Since the sidecar should only subscribe to a single organization (and project), it must
    know the proper topic name. Otherwise opal client will receive updates for all
    organizations (which is not secure).
    """

    def __init__(
        self,
        backend_url: str = sidecar_config.CONTROL_PLANE,
        remote_config_route: str = sidecar_config.REMOTE_CONFIG_ENDPOINT,
        shard_id: str | None = sidecar_config.SHARD_ID,
        timeout: float = sidecar_config.CONTROL_PLANE_TIMEOUT,
        retry_config: dict[str, Any] | None = None,
    ):
        """Inits the RemoteConfigFetcher.

        Args:
            backend_url (string, optional): url of the backend
            remote_config_route (string, optional): api route to fetch sidecar config
            shard_id (string, optional): sent to the backend as the X-Shard-ID header
            timeout (float, optional): timeout in seconds of each request to the backend
            retry_config (dict, optional): keyword arguments for tenacity's retry() around
                the fetch; DEFAULT_RETRY_CONFIG when None
        """
        self._url = f"{backend_url}{remote_config_route}"
        self._backend_url = backend_url
        self._token = get_env_api_key()
        self._timeout = timeout
        self._retry_config = retry_config if retry_config is not None else DEFAULT_RETRY_CONFIG
        self._shard_id = shard_id

    def fetch_config(self) -> RemoteConfig | None:
        """Fetches the sidecar config by identifying with the sidecar access token.

        Only a 2xx answer with a complete config counts. Any other answer but a 401 is retried as
        a failed connection is, up to CONFIG_FETCH_MAX_RETRIES attempts. That includes a 403 and a
        404: they usually mean a wrong setting, but a proxy in front of the control plane can send
        them for a moment, and a PDP that cannot start would otherwise restart, and ask again, at
        once.

        Returns:
            The config, or None when no attempt got one.

        Raises:
            InvalidPDPTokenError: the control plane answered 401, which is not retried.
        """
        logger.info("Fetching PDP config from control plane: {url}", url=self._url)
        fetch_with_retry = retry(**self._retry_config)(self._fetch_config)
        try:
            # retry(**config) is typed Any: the config could hold the function to wrap.
            return cast("RemoteConfig", fetch_with_retry())
        except (requests.RequestException, ValidationError, IncompleteRemoteConfigError) as exc:
            hint = ""
            if isinstance(exc, ControlPlaneResponseError) and exc.status_code in _WRONG_SETTING:
                hint = ". Check PDP_CONTROL_PLANE, and that the API key is an environment's."
            logger.warning(
                "Failed to get PDP config from control plane: {exc}{hint}", exc=exc, hint=hint
            )
            return None

    def _fetch_config(self) -> RemoteConfig:
        """Inner implementation of fetch_config().

        NOTE: This method is using a *blocking* HTTP call.
        This is not ideal, but uvicorn does not currently allow running async code before
        the ASGI app is initialized. Unfortunately we must call the RemoteConfigFetcher before
        initializing opal client, and this is done while initializing the sidecar ASGI app.

        However, this is ok because the RemoteConfigFetcher runs *once* when the sidecar starts.
        """
        try:
            response = BlockingRequest(
                token=self._token,
                extra_headers={"X-Shard-ID": self._shard_id},
                timeout=self._timeout,
            ).post(
                url=self._url,
                payload=PersistentStateHandler.build_state_payload_sync(),
            )
        except requests.RequestException as exc:
            logger.error("Got exception: {exc}", exc=exc)
            raise

        try:
            remote_config = RemoteConfig(**response)
        except ValidationError as exc:
            logger.error("Got invalid config contents: {exc}", exc=exc)
            raise

        # Every section has a default, so any JSON object parses as a config, `{}` included.
        required = {
            "opal_client.CLIENT_TOKEN": bool(remote_config.opal_client.get("CLIENT_TOKEN")),
            "context": bool(remote_config.context),
        }
        missing = [name for name, present in required.items() if not present]
        if missing:
            msg = f"the config has no {' and no '.join(missing)}"
            logger.error("Got an incomplete config: {msg}", msg=msg)
            raise IncompleteRemoteConfigError(msg)

        logger.info(f"Received remote config with the following context: {remote_config.context}")
        return remote_config


_remote_config: RemoteConfig | None = None


def get_remote_config():
    """The PDP's config, fetched once per process.

    In offline mode a fetched config is backed up, and the backup stands in for one that could not
    be fetched.
    """
    global _remote_config  # noqa: PLW0603 - fetched from the control plane once per process
    if _remote_config is None:
        remote_config = RemoteConfigFetcher().fetch_config()
        if sidecar_config.ENABLE_OFFLINE_MODE:
            offline_mode = OfflineModeManager(
                Path(sidecar_config.OFFLINE_MODE_BACKUP_DIR)
                / sidecar_config.OFFLINE_MODE_BACKUP_FILENAME,
                get_env_api_key(),
            )
            remote_config = offline_mode.process_remote_config(remote_config)
        _remote_config = remote_config

    return _remote_config
