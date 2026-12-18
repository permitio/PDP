import threading
import time
from collections.abc import Callable
from concurrent import futures
from concurrent.futures import Future
from http import HTTPStatus
from pathlib import Path
from typing import Any, cast

import requests
from opal_common.logger import logger
from pydantic import ValidationError
from tenacity import retry, retry_if_exception_type, retry_if_not_exception_type, stop, wait

from horizon.config import sidecar_config
from horizon.startup.api_keys import get_env_api_key
from horizon.startup.atomic_file import remove_stale_temp_files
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

# With a backup to start from, the PDP does not wait longer than WITH_BACKUP_DEADLINE seconds for
# the control plane, however it fails to answer. An attempt has WITH_BACKUP_TIMEOUT seconds to make
# progress, so that a lost packet leaves time for another one, and the last attempt has all the
# time that is left, for a control plane that is only slow. The deadline is well within the minute
# that the front server gives Horizon to pass its health check.
WITH_BACKUP_TIMEOUT = 5.0
WITH_BACKUP_DEADLINE = 15.0


def _call_with_deadline[T](function: Callable[[], T], seconds: float) -> T | None:
    """Return what ``function`` returns, or None when it has not returned after ``seconds``.

    The timeouts of ``requests`` cannot promise that: they apply to each address the host name has
    and to each read, so an answer that drips in never hits one. ``function`` runs in a thread of
    its own, which is left to finish by itself and does not keep the process alive.
    """
    result: Future[T] = Future()

    def run() -> None:
        try:
            result.set_result(function())
        except BaseException as e:  # noqa: BLE001 - raised in the caller's thread by result()
            result.set_exception(e)

    threading.Thread(target=run, name="pdp-config-fetch", daemon=True).start()
    done, _ = futures.wait([result], timeout=seconds)
    return result.result() if done else None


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
        *,
        has_backup: bool = False,
    ):
        """Inits the RemoteConfigFetcher.

        Args:
            backend_url (string, optional): url of the backend
            remote_config_route (string, optional): api route to fetch sidecar config
            shard_id (string, optional): sent to the backend as the X-Shard-ID header
            timeout (float, optional): timeout in seconds of each request to the backend
            retry_config (dict, optional): keyword arguments for tenacity's retry() around
                the fetch; DEFAULT_RETRY_CONFIG when None
            has_backup (bool, optional): whether the PDP can start without the fetch, which then
                ends after WITH_BACKUP_DEADLINE seconds
        """
        self._url = f"{backend_url}{remote_config_route}"
        self._backend_url = backend_url
        self._token = get_env_api_key()
        self._timeout = timeout
        self._retry_config: dict[str, Any] = (
            retry_config if retry_config is not None else DEFAULT_RETRY_CONFIG
        )
        self._shard_id = shard_id
        self._has_backup = has_backup
        self._deadline: float | None = None
        if has_backup:
            # So that the thread does not go on asking once nobody waits for the answer.
            self._retry_config = {
                **self._retry_config,
                "stop": stop.stop_any(
                    self._retry_config.get("stop", stop.stop_never),
                    stop.stop_before_delay(WITH_BACKUP_DEADLINE),
                ),
            }

    def fetch_config(self) -> RemoteConfig | None:
        """Fetches the sidecar config by identifying with the sidecar access token.

        Only a 2xx answer with a complete config counts. Any other answer but a 401 is retried as
        a failed connection is, up to CONFIG_FETCH_MAX_RETRIES attempts. That includes a 403 and a
        404: they usually mean a wrong setting, but a proxy in front of the control plane can send
        them for a moment, and a PDP that cannot start would otherwise restart, and ask again, at
        once.

        Returns:
            The config, or None when no attempt got one, or none did in time when there is a
            backup.

        Raises:
            InvalidPDPTokenError: the control plane answered 401, which is not retried.
        """
        logger.info("Fetching PDP config from control plane: {url}", url=self._url)
        if not self._has_backup:
            return self._fetch_with_retries()
        self._deadline = time.monotonic() + WITH_BACKUP_DEADLINE
        config = _call_with_deadline(self._fetch_with_retries, WITH_BACKUP_DEADLINE)
        if config is None and time.monotonic() >= self._deadline:
            logger.warning(
                "Got no PDP config from control plane within {seconds} seconds",
                seconds=WITH_BACKUP_DEADLINE,
            )
        return config

    def _fetch_with_retries(self) -> RemoteConfig | None:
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

    def _attempt_timeout(self) -> float:
        """The timeout in seconds of an attempt that starts now."""
        if self._deadline is None:
            return self._timeout
        left = self._deadline - time.monotonic()
        # With less, another attempt after this one would have no WITH_BACKUP_TIMEOUT any more.
        if left > 2 * WITH_BACKUP_TIMEOUT:
            return min(self._timeout, WITH_BACKUP_TIMEOUT)
        return min(self._timeout, max(left, 0.1))  # requests refuses a timeout of 0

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
                timeout=self._attempt_timeout(),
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
        if sidecar_config.ENABLE_OFFLINE_MODE:
            _remote_config = _get_config_with_backup()
        else:
            _remote_config = RemoteConfigFetcher().fetch_config()

    return _remote_config


def _get_config_with_backup() -> RemoteConfig | None:
    backup_path = (
        Path(sidecar_config.OFFLINE_MODE_BACKUP_DIR) / sidecar_config.OFFLINE_MODE_BACKUP_FILENAME
    )
    remove_stale_temp_files(backup_path)
    offline_mode = OfflineModeManager(backup_path, get_env_api_key())
    # Read first: how long to wait for the control plane depends on whether the backup is usable.
    backup = offline_mode.restore_config()
    remote_config = RemoteConfigFetcher(has_backup=backup is not None).fetch_config()
    if remote_config is not None:
        offline_mode.backup_config(remote_config)
        return remote_config
    if backup is not None:
        logger.warning(
            "Starting from the local backup of the sidecar config, which is used until the next "
            "restart"
        )
    return backup
