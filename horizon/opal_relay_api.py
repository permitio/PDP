import asyncio
import json
import math
import reprlib
import time
from base64 import urlsafe_b64decode
from urllib.parse import urljoin
from uuid import UUID

import aiohttp
from aiohttp import ClientSession
from fastapi import status
from fastapi.encoders import jsonable_encoder
from loguru import logger
from opal_client.client import OpalClient
from opal_client.config import opal_client_config
from pydantic import BaseModel

from horizon.config import sidecar_config
from horizon.startup.api_keys import get_env_api_key
from horizon.state import PersistentStateHandler

# The relay endpoints a RelayAPIError names as its service.
_RELAY_JWT_SERVICE = "relay-jwt-api"
_RELAY_PING_SERVICE = "relay-api"


class RelayAPIError(Exception):
    def __init__(self, service: str, status_code: int, message: str):
        self.service = service
        self.status_code = status_code
        self.reason = message
        self.message = f"Relay API exception from {service} of {status_code}: {message}"
        super().__init__(self.message)


class RelayJWTResponse(BaseModel):
    token: str


class PDPPingPlatformPDPState(BaseModel):
    version: str
    os_name: str
    os_machine: str
    os_version: str
    os_release: str
    os_platform: str
    python_version: str
    python_implementation: str


class PDPPingPlatformOPAState(BaseModel):
    version: str
    go_version: str
    platform: str
    have_webassembly: bool


class PDPPingPlatformState(BaseModel):
    pdp: PDPPingPlatformPDPState
    opa: PDPPingPlatformOPAState


class PDPPingRequest(BaseModel):
    pdp_instance_id: UUID
    topics: list[str]
    timestamp_ns: int
    platform: PDPPingPlatformState


MAX_JWT_EXPIRY_BUFFER_TIME = 60 * 60  # 1 hour, has to be more than the ping interval

# The ping loop logs a RelayAPIError's reason every PING_INTERVAL, so an error body quoted in one is
# escaped onto a single line and, when long, cut to 200 characters taken from its start and end.
_error_body_repr = reprlib.Repr(maxstring=200)


def get_jwt_expiry_time(jwt: str) -> float:
    """The ``exp`` claim of a JWT, read without verifying the token.

    Not verifying it avoids a full JWT library.

    JWT segments are base64url with the padding stripped (RFC 7515), so the padding is put back
    first.

    Raises:
        ValueError: The token has no payload segment, the payload is not base64url-encoded JSON
            (binascii.Error, UnicodeDecodeError and JSONDecodeError are all ValueErrors), or it
            holds no ``exp`` claim that is a finite number.
    """
    try:
        payload = jwt.split(".")[1]
    except IndexError as e:
        msg = "the token is not a JWT: it has no payload segment"
        raise ValueError(msg) from e
    claims = json.loads(urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if not isinstance(claims, dict) or "exp" not in claims:
        msg = "the JWT payload is not a JSON object with an exp claim"
        raise ValueError(msg)
    expiry = claims["exp"]
    # JSON true decodes to a bool, which is an int; Python's json also accepts NaN and Infinity.
    if isinstance(expiry, bool) or not isinstance(expiry, int | float) or not math.isfinite(expiry):
        msg = f"the JWT exp claim is not a finite number: {reprlib.repr(expiry)}"
        raise ValueError(msg)
    return expiry


class OpalRelayAPIClient:
    def __init__(self, context: dict[str, str], opal_client: OpalClient):
        self._relay_session: ClientSession | None = None
        self._api_session: ClientSession | None = None
        self._relay_token_expires_at: float | None = None
        self._available = False
        self._opal_client = opal_client
        # Types of unexpected ping failures already logged with a traceback since the last good
        # ping.
        self._traced_ping_failures: set[type[Exception]] = set()
        self._apply_context(context)

    @property
    def available(self) -> bool:
        return self._available

    def _apply_context(self, context: dict[str, str]):
        if "org_id" in context and "project_id" in context and "env_id" in context:
            try:
                self._org_id = UUID(context["org_id"])
                self._project_id = UUID(context["project_id"])
                self._env_id = UUID(context["env_id"])
                self._available = True
            except TypeError:
                logger.warning("Got bad context from backend. Not enabling OPAL relay client.")

    def api_session(self) -> ClientSession:
        if self._api_session is None:
            env_api_key = get_env_api_key()
            self._api_session = ClientSession(
                headers={"Authorization": f"Bearer {env_api_key}"}, trust_env=True
            )
        return self._api_session

    async def relay_session(self) -> ClientSession:
        session = self._relay_session
        if (
            session is None
            or self._relay_token_expires_at is None
            or self._relay_token_expires_at - time.time() < MAX_JWT_EXPIRY_BUFFER_TIME
        ):
            async with self.api_session().post(
                urljoin(
                    sidecar_config.CONTROL_PLANE_RELAY_JWT_TIER,
                    f"v2/relay_jwt/{self._org_id.hex}/{self._project_id.hex}/{self._env_id.hex}",
                ),
                json={
                    "service_name": "opal_relay_api",
                },
            ) as response:
                if response.status != status.HTTP_200_OK:
                    text = await response.text()
                    raise RelayAPIError(
                        _RELAY_JWT_SERVICE,
                        response.status,
                        (
                            "Server responded to token request with a bad status: "
                            f"{_error_body_repr.repr(text)}"
                        ),
                    )
                try:
                    obj = RelayJWTResponse.model_validate(await response.json())
                # ValueError covers pydantic's ValidationError and a body that is not JSON or not
                # UTF-8.
                except (ValueError, aiohttp.ContentTypeError) as e:
                    # json() above already read the body, so read() only returns it. The body may
                    # hold a token in a shape the PDP does not expect, so the error describes it
                    # rather than quoting it.
                    body = await response.read()
                    raise RelayAPIError(
                        _RELAY_JWT_SERVICE,
                        response.status,
                        (
                            "Server responded to token request with an invalid result: "
                            f"{len(body)} bytes of {response.content_type}"
                        ),
                    ) from e
                # Read on arrival, so a token without a readable expiry is never kept and the next
                # ping asks again.
                try:
                    expires_at = get_jwt_expiry_time(obj.token)
                except ValueError as e:
                    raise RelayAPIError(
                        _RELAY_JWT_SERVICE,
                        response.status,
                        (
                            "Server responded to token request with an invalid result: a "
                            f"token whose expiry cannot be read: {e}"
                        ),
                    ) from e
            session = ClientSession(
                headers={"Authorization": f"Bearer {obj.token}"},
                trust_env=True,
                timeout=aiohttp.ClientTimeout(total=sidecar_config.CONTROL_PLANE_TIMEOUT),
            )
            replaced = self._relay_session
            self._relay_session = session
            self._relay_token_expires_at = expires_at
            if replaced is not None:
                # Only the ping loop uses the relay session, one ping at a time, so nothing still
                # holds this one.
                await replaced.close()
        return session

    async def send_ping(self):
        session = await self.relay_session()
        # OPAL has no policy updater when OPAL_POLICY_UPDATER_ENABLED is false; the PDP then listens
        # on no policy topic.
        policy_updater = self._opal_client.policy_updater or None
        policy_topics = [] if policy_updater is None else policy_updater.topics
        data_topics = opal_client_config.DATA_TOPICS
        if opal_client_config.SCOPE_ID != "default":
            data_topics = [
                f"{opal_client_config.SCOPE_ID}:data:{topic}"
                for topic in opal_client_config.DATA_TOPICS
            ]
        topics = data_topics + policy_topics
        async with session.post(
            urljoin(sidecar_config.CONTROL_PLANE_RELAY_API, "v2/pdp/ping"),
            json=jsonable_encoder(
                PDPPingRequest(
                    pdp_instance_id=PersistentStateHandler.get().pdp_instance_id,
                    topics=topics,
                    timestamp_ns=time.time_ns(),
                    platform=PDPPingPlatformState.model_validate(
                        await asyncio.get_event_loop().run_in_executor(
                            None, PersistentStateHandler.get_runtime_state
                        )
                    ),
                )
            ),
        ) as response:
            if response.status != status.HTTP_202_ACCEPTED:
                try:
                    text = await response.text()
                except (aiohttp.ClientError, TimeoutError, UnicodeDecodeError):
                    text = None

                raise RelayAPIError(
                    _RELAY_PING_SERVICE,
                    response.status,
                    (
                        "Server responded to the ping with a bad status: "
                        f"{_error_body_repr.repr(text)}"
                    ),
                )
        logger.debug("Sent ping.")

    async def _run(self):
        while True:
            try:
                await self.send_ping()
            except RelayAPIError as e:
                logger.warning(
                    "Could not report uptime status to server: got status code {} from {}: {}. "
                    "This does not affect the PDP's operational state or data updates.",
                    e.status_code,
                    e.service,
                    e.reason,
                )
            except (aiohttp.ClientError, TimeoutError) as e:
                logger.warning(
                    (
                        "Could not report uptime status to server: {}: {}. This does not "
                        "affect the PDP's operational state or data updates."
                    ),
                    type(e).__name__,
                    e,
                )
            except Exception as e:  # noqa: BLE001 - keep the ping loop alive: log it, retry next interval
                self._log_unexpected_ping_failure(e)
            else:
                self._traced_ping_failures.clear()

            await asyncio.sleep(sidecar_config.PING_INTERVAL)

    def _log_unexpected_ping_failure(self, error: Exception) -> None:
        """Log a ping failure no handler above expects.

        It is logged with a traceback the first time its type appears.

        Some of these last until a restart, such as a runtime state that does not validate, and the
        loop retries every PING_INTERVAL, so a traceback each time would flood the log. Later
        failures of the same type log one line until a ping succeeds.
        """
        if type(error) in self._traced_ping_failures:
            logger.warning(
                (
                    "Could not report uptime status to server: {}: {}. This does not "
                    "affect the PDP's operational state or data updates."
                ),
                type(error).__name__,
                error,
            )
            return
        self._traced_ping_failures.add(type(error))
        logger.opt(exception=error).warning(
            "Could not report uptime status to server. This does not affect the PDP's "
            "operational state or data updates. Until a ping succeeds, this error is "
            "logged again without its traceback."
        )

    async def start(self):
        self._task = asyncio.create_task(self._run())

    async def initialize(self):
        if self.available:
            await self.start()
