import logging
import math
import os
import socket
import sys
import threading
from pathlib import Path
from typing import Any, Literal, override
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import aiohttp
from fastapi import APIRouter, Depends, FastAPI, HTTPException, status
from fastapi.routing import APIRoute, iter_route_contexts
from loguru import logger
from opal_client.client import OpalClient
from opal_client.config import (
    ConnRetryOptions,
    EngineLogFormat,
    PolicyStoreAuth,
    opal_client_config,
    opal_common_config,
)
from opal_client.engine.options import OpaServerOptions
from opal_common.confi import Confi, UndefinedValueError, cast_boolean, settings_reader
from opal_common.fetcher.providers.http_fetch_provider import (
    HttpFetcherConfig,
    HttpMethods,
)
from opal_common.http_utils import UnexpectedStatusError
from opal_common.local_addresses import is_local_host
from opal_common.logging_utils.formatter import Formatter
from opal_common.logging_utils.scrubbing import CredentialScrubbingStream
from pydantic import BaseModel, ConfigDict, Field
from scalar_fastapi import get_scalar_api_reference
from tenacity import RetryCallState, stop_all
from tenacity.stop import stop_base

from horizon.authentication import enforce_pdp_token
from horizon.central_log import CentralLogHandler
from horizon.config import IGNORED_CALLBACK_URLS_SETTING, OpaPlugins, sidecar_config
from horizon.connectivity.api import init_connectivity_router
from horizon.debounce import MAX_DEBOUNCE_SECONDS, DebouncedTrigger, clamp_window, resolve_window
from horizon.enforcer.api import (
    init_enforcer_api_router,
    init_enforcer_health_router,
    stats_manager,
)
from horizon.enforcer.opa.config_maker import (
    get_opa_authz_policy_file_path,
    get_opa_config_file_path,
)
from horizon.facts.router import facts_router
from horizon.local.api import init_local_cache_api_router
from horizon.log_masking import show_object_keys_in_logs
from horizon.opal_relay_api import OpalRelayAPIClient
from horizon.proxy.api import router as proxy_router
from horizon.startup.api_keys import get_env_api_key, hand_off_env_api_key
from horizon.startup.exceptions import InvalidPDPTokenError
from horizon.startup.remote_config import get_remote_config
from horizon.state import PersistentStateHandler
from horizon.system.api import init_system_api_router
from horizon.system.consts import GUNICORN_EXIT_APP

# OPAL starts OPA on loopback by default. OPA's port is part of the image's interface: applications
# query OPA directly, and OPA asks them for the PDP's token unless PDP_OPA_BEARER_TOKEN_REQUIRED is
# off.
OPA_LISTEN_ADDRESS = "0.0.0.0:8181"

# The control plane registers this default data-update callback. Calling it has OPA rebuild the
# ReBAC cache that the permit_rebac builtins read. The permit_graph OPA plugin keeps that cache
# current by itself; without the plugin, this callback is the only thing that fills it.
REBAC_CACHE_REBUILD_CALLBACK_URL = "http://localhost:8181/v1/data/permit/rebac/cache_rebuild"
PERMIT_GRAPH_PLUGIN = "permit_graph"
# The OPA config template writes each plugin setting unquoted, as str() of its value, and the OPA
# build reads the file as YAML 1.1. These are the values YAML 1.1 reads as false.
YAML_FALSE_SCALARS = frozenset(
    {"n", "N", "no", "No", "NO", "false", "False", "FALSE", "off", "Off", "OFF"}
)


def _permit_graph_runs(plugins: OpaPlugins) -> bool:
    """Whether OPA runs the permit_graph plugin with these OPA_PLUGINS.

    The OPA build reads the plugin's ``enabled`` setting as a bool that defaults to true, so the
    plugin is off when it is not listed, or when ``enabled`` is written as a YAML 1.1 false.
    """
    if PERMIT_GRAPH_PLUGIN not in plugins:
        return False
    return str(plugins[PERMIT_GRAPH_PLUGIN].get("enabled", True)) not in YAML_FALSE_SCALARS


# The range nice(2) accepts on Linux.
MIN_NICENESS = -20
MAX_NICENESS = 19


def set_process_niceness(target_nice: int) -> None:
    """Attempts to set the current process's niceness value to `target_nice`.

    This operation is performed only once during the call.

    This function is idempotent if the current niceness already equals `target_nice`.
    Setting a lower niceness value (increasing priority) may require CAP_SYS_NICE
    capabilities and could fail if the process lacks sufficient privileges.
    """
    if not MIN_NICENESS <= target_nice <= MAX_NICENESS:
        msg = (
            f"Target niceness must be between {MIN_NICENESS} and {MAX_NICENESS}, got {target_nice}"
        )
        raise ValueError(msg)

    try:
        current_niceness = os.nice(0)  # Read current niceness without changing it
        delta = target_nice - current_niceness
        if delta != 0:
            os.nice(delta)  # Apply the change
            new_niceness = os.nice(0)  # Read the new niceness to confirm
            logger.info(
                "Changed the process niceness by {} from {} to {} (target was {}).",
                delta,
                current_niceness,
                new_niceness,
                target_nice,
            )
        else:
            logger.debug(
                "Process niceness is already {}, which matches the target; no change made.",
                current_niceness,
            )
    except OSError as exc:
        logger.warning("Failed to change process niceness to {}: {}", target_nice, exc)


def _comparable_url(url: str) -> tuple[str, str, str]:
    """The parts of a URL an operator usually means.

    Case, query string and trailing slash are ignored.
    """
    parts = urlsplit(url.strip().lower())
    return parts.scheme, parts.netloc, parts.path.rstrip("/")


def _similar_callback_urls(url: str, registered_urls: list[str]) -> list[str]:
    """Registered callback URLs that differ from ``url`` only in ways an operator would not mean.

    Equal once case, query string and trailing slash are dropped, or one contains the other (the
    old substring match accepted those).
    """
    wanted = _comparable_url(url)
    similar = {
        registered
        for registered in registered_urls
        if _comparable_url(registered) == wanted or url in registered or registered in url
    }
    return sorted(similar)


def _report_unmatched_ignored_callback_urls(
    ignored_urls: list[str], registered_urls: list[str]
) -> None:
    """Log each ignored URL that matched no registered callback, with a fix when one is likely.

    Matching is exact, so a near miss (trailing slash, query string, a shortened URL) leaves the
    callback in place. A near miss is logged as a warning naming the URL to use; a URL with nothing
    similar registered is only logged at info, since the shipped default names a callback that a
    control plane does not always register.
    """
    for url in ignored_urls:
        if url in registered_urls:
            continue
        similar = _similar_callback_urls(url, registered_urls)
        if similar:
            logger.warning(
                (
                    "{setting} lists {url!r}, but no registered data-update callback has "
                    "exactly that URL, so that callback is still called. Did you mean "
                    "{similar}? Set the exact URL: scheme, host, port, path, query string "
                    "and trailing slash must all match."
                ),
                setting=IGNORED_CALLBACK_URLS_SETTING,
                url=url,
                similar=" or ".join(repr(candidate) for candidate in similar),
            )
        else:
            logger.info(
                (
                    "{setting} lists {url!r}, which matches no registered data-update "
                    "callback; nothing was dropped for it. Registered callbacks: "
                    "{registered}"
                ),
                setting=IGNORED_CALLBACK_URLS_SETTING,
                url=url,
                registered=registered_urls,
            )


def apply_config(overrides_dict: dict[str, Any], config_object: Confi):
    """Apply config values from dict into a confi object."""
    for key, value in overrides_dict.items():
        prefixed_key = config_object._prefix_key(key)
        if key in config_object.entries:
            try:
                setattr(
                    config_object,
                    key,
                    config_object.entries[key].cast_from_json(value),
                )
            except Exception:  # noqa: BLE001 - a bad control-plane override is logged; the other keys still apply
                logger.opt(exception=True).warning(
                    f"Unable to set config key {prefixed_key} from the control-plane overrides; "
                    "keeping its current value:"
                )
                continue
            logger.info(f"Overridden config key: {prefixed_key}")
            continue
        logger.warning(f"Ignored non-existing config key: {prefixed_key}")


DECISION_LOG_ENABLED_KEY = "OPA_DECISION_LOG_ENABLED"


def apply_pdp_overrides(overrides_dict: dict[str, Any]) -> None:
    """Apply the control plane's PDP config overrides to ``sidecar_config``.

    The control plane sends the same ``OPA_DECISION_LOG_ENABLED`` to every PDP. When
    ``PDP_OPA_DECISION_LOG_ENABLED`` is set to a boolean for this PDP, in its environment or its
    settings file, the local value is kept and that one override is skipped. An empty value is
    logged as a warning and the control plane's value is used; a value that is not a boolean has
    already stopped the start. Which of the two values is used is logged.

    Args:
        overrides_dict: the ``pdp`` section of the remote config.
    """
    overrides = dict(overrides_dict)
    if DECISION_LOG_ENABLED_KEY in overrides:
        env_name = sidecar_config._prefix_key(DECISION_LOG_ENABLED_KEY)
        remote_value = overrides[DECISION_LOG_ENABLED_KEY]
        local_text = settings_reader()(env_name, default=None)
        if local_text is None:
            logger.info(
                "{env_name} is not set for this PDP; using the control plane's value ({remote}).",
                env_name=env_name,
                remote=remote_value,
            )
        else:
            try:
                local_value = cast_boolean(local_text)
            except UndefinedValueError:
                logger.warning(
                    "{env_name} is set to an empty value; "
                    "using the control plane's value ({remote}).",
                    env_name=env_name,
                    remote=remote_value,
                )
            else:
                del overrides[DECISION_LOG_ENABLED_KEY]
                logger.info(
                    "{env_name} is set for this PDP ({local}); "
                    "using it instead of the control plane's value ({remote}).",
                    env_name=env_name,
                    local=local_value,
                    remote=remote_value,
                )
    apply_config(overrides, sidecar_config)


# How long the start waits for the addresses of PDP_CONTROL_PLANE's host. The lookup goes on in its
# own thread after that. A later answer counts for the data loads after it: OPAL does not repeat a
# fetch that it refused.
CONTROL_PLANE_LOOKUP_WAIT_SECONDS = 1
CONTROL_PLANE_LOOKUP_THREAD = "control-plane-lookup"


def _allow_local_data_sources(control_plane_host: str) -> None:
    """Let OPAL fetch data from this machine and its link, where the control plane is."""
    opal_common_config.DATA_UPDATE_ALLOW_LOCAL_ADDRESSES = True
    logger.info(
        "PDP_CONTROL_PLANE's host {host} is on this machine or its link, so data sources on local "
        "addresses are allowed. OPAL_DATA_UPDATE_ALLOW_LOCAL_ADDRESSES=false refuses them.",
        host=control_plane_host,
    )


def _allow_local_data_sources_if_resolved_to_one(control_plane_host: str) -> None:
    """Look the control plane's name up, and allow local data sources when it is a local one.

    One local address among several is enough: OPAL refuses a host for any of its addresses.
    """
    try:
        found = socket.getaddrinfo(control_plane_host, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as error:
        logger.info(
            "Could not resolve PDP_CONTROL_PLANE's host {host} ({error}), so data sources on local "
            "addresses stay refused. If the control plane is on this machine, set "
            "OPAL_DATA_UPDATE_ALLOW_LOCAL_ADDRESSES=true.",
            host=control_plane_host,
            error=error,
        )
        return
    if any(is_local_host(str(info[4][0]).partition("%")[0]) for info in found):
        _allow_local_data_sources(control_plane_host)


# Declared as a ``response_model`` (rather than left as a bare dict) because the trigger routes'
# customer-facing OpenAPI description tells integrators to branch on ``triggered``: without one,
# FastAPI publishes an empty 200 schema, so the prose would reference a field the machine-readable
# contract never describes and typed SDKs would have nothing to bind to. The two
# ``include_in_schema=False`` legacy aliases use it too - not for docs, but because response_model
# also validates at runtime, which is what keeps all four bodies in lockstep as they share one
# debouncer.
#
# NOTE: the class docstring below is PUBLISHED as the schema description in /openapi.json and the
# /scalar explorer - same rule as the route handlers further down. Implementation notes go in
# comments like this one; the docstring is written for integrators.
class TriggerResponse(BaseModel):
    """The result of a forced-reload trigger."""

    status: Literal["ok"] = Field(
        "ok",
        description=(
            "Always `ok`. Retained verbatim from the pre-debounce body so SDKs never error-spiral."
        ),
    )
    triggered: bool = Field(
        ...,
        description=(
            "`true` if this call dispatched a reload, `false` if it was coalesced into a recent or "
            "in-flight one. `false` is a success - see the endpoint description."
        ),
    )

    model_config = ConfigDict(json_schema_extra={"example": {"status": "ok", "triggered": True}})


# OpalClient mounts these two forced-reload trigger routes before PermitPDP gains control.
# Their handlers are OPAL closures that force a FULL reload on every call with no damping, so
# the PDP REPLACES them (see _remove_opal_trigger_routes + the replacements registered in
# _configure_api_routes) with its own gated, debounced handlers at the same paths. Kept as a
# frozenset so the route-audit test (test_route_auth_audit.py) can assert both remain present
# and authenticated after the swap.
OPAL_TRIGGER_ROUTE_PATHS: frozenset[str] = frozenset(
    {"/policy-updater/trigger", "/data-updater/trigger"}
)


def _remove_opal_trigger_routes(app: FastAPI) -> None:
    """Remove the OPAL-mounted forced-reload trigger routes so the PDP can replace them.

    OpalClient mounts ``POST /policy-updater/trigger`` and ``POST /data-updater/trigger`` on the
    app before ``PermitPDP`` gains control (opal_client.client._configure_api_routes). Those
    handlers are closures we cannot cleanly intercept, and a FastAPI dependency cannot
    short-circuit a request to a 200 no-op (it can only raise) - so both gating AND debouncing
    them requires OWNING the handler. We strip the OPAL routes here; the caller immediately
    re-registers gated, debounced replacements at the same two paths.

    Remove-then-add, never add-only: Starlette matches routes first-match-wins, so a lingering
    OPAL route would shadow the replacement AND stay ungated + un-debounced.

    OpalClient mounts each route through ``include_router()``, and from FastAPI 0.137 the app
    keeps an included router as a nested node of ``app.router.routes`` rather than copying its
    routes in, so the removal walks into every included router.

    Fails loud (``SystemExit``) if either path is missing - e.g. an OPAL upgrade renamed a route
    - or if FastAPI still serves one after the removal. FastAPI documents no way to remove a
    route, so the result is checked through ``iter_route_contexts``, its supported view of the
    routes as served. A silently-skipped removal would leave the original ungated, un-debounced
    OPAL handler in place, reopening exactly the amplification/auth hole this replacement closes.
    """
    missing = OPAL_TRIGGER_ROUTE_PATHS - _remove_api_routes(app.router, OPAL_TRIGGER_ROUTE_PATHS)
    if missing:
        logger.critical(
            "Could not find OPAL trigger route(s) {} to replace - not found on the app. Refusing "
            "to start with potentially unauthenticated, un-debounced update-trigger endpoints.",
            ", ".join(sorted(missing)),
        )
        raise SystemExit(GUNICORN_EXIT_APP)

    still_served = {
        context.path
        for context in iter_route_contexts(app.router.routes)
        if isinstance(context.route, APIRoute) and context.path in OPAL_TRIGGER_ROUTE_PATHS
    }
    if still_served:
        logger.critical(
            "OPAL trigger route(s) {} are still served after their removal. Refusing to start "
            "with potentially unauthenticated, un-debounced update-trigger endpoints.",
            ", ".join(sorted(still_served)),
        )
        raise SystemExit(GUNICORN_EXIT_APP)


def _remove_api_routes(router: APIRouter, paths: frozenset[str]) -> set[str]:
    """Remove the APIRoutes at ``paths`` from ``router`` and the routers it includes.

    A route's path is matched as its own router declares it, without the prefix of an
    ``include_router()``: OpalClient includes its routers without one.

    Returns:
        The paths of the routes removed.
    """
    removed: set[str] = set()
    # Iterate over a copy: the loop removes from router.routes.
    for route in list(router.routes):
        if isinstance(route, APIRoute) and route.path in paths:
            router.routes.remove(route)
            removed.add(route.path)
        included_router = getattr(route, "original_router", None)
        if isinstance(included_router, APIRouter):
            removed |= _remove_api_routes(included_router, paths)
    return removed


def _warn_if_opal_verifier_disabled(opal_client: OpalClient) -> None:
    """Warn loudly when the OPAL-authenticated routes are effectively open.

    ``/policy-store``, ``/callbacks`` and ``/opal-server`` defer to OPAL's own JWT verifier,
    but when ``OPAL_AUTH_PUBLIC_KEY`` is unset the verifier is disabled and admits every
    request - leaving those routes unauthenticated. Expected in local/dev; a managed PDP
    must set the key. Accessed defensively so an OPAL API change degrades to silence, not a
    crash.
    """
    enabled = getattr(getattr(opal_client, "verifier", None), "enabled", None)
    if enabled is False:
        logger.warning(
            "The OPAL JWT verifier is DISABLED (OPAL_AUTH_PUBLIC_KEY unset). The "
            "OPAL-authenticated routes /policy-store, /callbacks and /opal-server are "
            "effectively UNAUTHENTICATED. This is expected in local/dev but must never "
            "happen in a managed PDP - set OPAL_AUTH_PUBLIC_KEY."
        )


_RETRIED_BUNDLE_STATUSES = frozenset({status.HTTP_409_CONFLICT, status.HTTP_429_TOO_MANY_REQUESTS})
_SERVER_ERROR_STATUSES = range(500, 600)


def _is_transient_bundle_fetch_failure(error: BaseException | None) -> bool:
    """Whether a policy bundle fetch that failed with ``error`` may succeed when tried again.

    True for a connection error or timeout, and for a 409 (the OPAL server cannot resolve the
    scope's policy branch yet), a 429, or a 5xx other than 501 (the scope's policy source is not
    supported). A 401 or 403, a malformed bundle and anything else are not transient.
    """
    if isinstance(error, aiohttp.ClientConnectionError | TimeoutError):
        return True
    if not isinstance(error, UnexpectedStatusError):
        return False
    if error.status in _RETRIED_BUNDLE_STATUSES:
        return True
    return (
        error.status in _SERVER_ERROR_STATUSES and error.status != status.HTTP_501_NOT_IMPLEMENTED
    )


class _StopOnPermanentFailure(stop_base):
    """A tenacity stop condition that holds when the last attempt's failure is not transient."""

    @override
    def __call__(self, retry_state: RetryCallState) -> bool:
        outcome = retry_state.outcome
        return outcome is None or not _is_transient_bundle_fetch_failure(outcome.exception())


class PolicyFetchRetryOptions(ConnRetryOptions):
    """OPAL's policy bundle fetch retry, without an attempt limit for a transient failure.

    ``attempts`` bounds only a failure that is not transient: OPAL's fetcher stops when it has
    made that many attempts and the last one failed for good. OPAL stops at a 404 at once.
    """

    @override
    def toTenacityConfig(self) -> dict[str, Any]:
        """OPAL's tenacity settings, with the attempt limit applied to permanent failures only."""
        config = super().toTenacityConfig()
        config["stop"] = stop_all(config["stop"], _StopOnPermanentFailure())
        return config


class PermitPDP:
    """Permit.io PDP (Policy Decision Point).

    This process acts as a policy agents that is automatically configured by Permit.io cloud.
    You only need an API key to configure this correctly.

    -----
    Implementation details:
    The PDP is a thin wrapper on top of opal client.

    By extending opal client, it runs:
    - a subprocess running the OPA agent (with opal client's opa runner)
    - policy updater
    - data updater

    It also run directly Permit.io specific apis:
    - proxy api (proxies the REST api at api.permit.io to the sdks)
    - local api (wrappers on top of opa cache)
    - enforcer api (implementation of is_allowed())
    """

    def __init__(self):
        show_object_keys_in_logs()
        self._setup_temp_logger()
        # The front server cannot serve until it has this key: hand it off before the remote config
        # fetch and before OPA and OPAL start.
        hand_off_env_api_key()
        PersistentStateHandler.initialize(get_env_api_key())
        # fetch and apply config override from cloud control plane
        try:
            remote_config = get_remote_config()
        except InvalidPDPTokenError as e:
            logger.critical(
                "An invalid API key was specified. Please verify the PDP_API_KEY "
                "environment variable."
            )
            raise SystemExit(GUNICORN_EXIT_APP) from e

        if not remote_config:
            logger.critical("No cloud configuration found. Exiting.")
            raise SystemExit(GUNICORN_EXIT_APP)

        logger.info("Applying config overrides from cloud control plane...")

        apply_config(remote_config.opal_common or {}, opal_common_config)
        apply_config(remote_config.opal_client or {}, opal_client_config)
        apply_pdp_overrides(remote_config.pdp or {})

        self._log_environment(remote_config.context)

        self._configure_opal_authentication()
        self._configure_opal_data_sources()
        self._configure_inline_opa_config()

        self._configure_opal_data_updater()
        self._configure_opal_policy_updater()
        self._configure_opal_offline_mode()
        self._configure_opal_server_connectivity()

        if sidecar_config.PRINT_CONFIG_ON_STARTUP:
            logger.info(
                "sidecar is loading with the following config:\n\n"
                "{sidecar_config}\n\n"
                "{opal_client_config}\n\n"
                "{opal_common_config}",
                sidecar_config=sidecar_config.debug_repr(),
                opal_client_config=opal_client_config.debug_repr(),
                opal_common_config=opal_common_config.debug_repr(),
            )

        if sidecar_config.ENABLE_MONITORING:
            self._configure_monitoring()

        if sidecar_config.HORIZON_NICENESS:
            set_process_niceness(sidecar_config.HORIZON_NICENESS)

        self._opal = OpalClient(
            shard_id=sidecar_config.SHARD_ID, data_topics=self._fix_data_topics()
        )
        self._inject_extra_callbacks()
        # remove default data update callbacks that are not needed and might be managed by the
        # control plane
        self._remove_ignored_default_callbacks_urls()
        self._configure_cloud_logging(remote_config.context)

        self._opal_relay = OpalRelayAPIClient(remote_config.context, self._opal)
        self._configure_data_update_reports()

        # use opal client app and add sidecar routes on top
        app: FastAPI = self._opal.app
        app.state.opal_client = self._opal
        self._override_app_metadata(app)
        self._configure_api_routes(app)

        self._app: FastAPI = app

        @app.on_event("startup")  # ty: ignore[deprecated]  # event handlers, as OPAL adds to this app
        async def _initialize_opal_relay():
            await self._opal_relay.initialize()

    def _setup_temp_logger(self):
        """Until final config is set, we need to make sure sane defaults are in place."""
        # Clean slate
        logger.remove()
        # Until OpalClient configures logging, this is the only sink: it masks URL userinfo,
        # token query params and Authorization values the way OPAL's own sink does.
        logger.add(
            CredentialScrubbingStream(sys.stdout),
            format=sidecar_config.TEMP_LOG_FORMAT,
            level="INFO",
            backtrace=False,
            diagnose=False,
            colorize=True,
            serialize=False,
        )

    def _log_environment(self, pdp_context: dict[str, str]):
        if (
            "org_id" not in pdp_context
            or "project_id" not in pdp_context
            or "env_id" not in pdp_context
        ):
            logger.warning("Didn't get org_id, project_id, or env_id context from backend.")
            return
        logger.info("PDP started at: ")
        logger.info("  org_id:     {}", UUID(pdp_context["org_id"]))
        logger.info("  project_id: {}", UUID(pdp_context["project_id"]))
        logger.info("  env_id:     {}", UUID(pdp_context["env_id"]))

    def _configure_monitoring(self):
        """Patch fastapi to enable tracing and monitoring."""
        # Imported only when monitoring is on: importing ddtrace has side effects of its own.
        from ddtrace import config, patch  # noqa: PLC0415

        # Datadog APM
        patch(fastapi=True)
        # Override service name
        config.fastapi["service_name"] = "permit-pdp"
        config.fastapi["request_span_name"] = "permit-pdp"

    def _configure_cloud_logging(self, remote_context: dict[str, Any] | None = None):
        if not sidecar_config.CENTRAL_LOG_ENABLED:
            return

        if not sidecar_config.CENTRAL_LOG_TOKEN or len(sidecar_config.CENTRAL_LOG_TOKEN) == 0:
            logger.warning("Centralized log is enabled, but token is not valid. Disabling sink.")
            return

        central_log_handler = CentralLogHandler(
            token=sidecar_config.CENTRAL_LOG_TOKEN,
            logs_drain_timeout=sidecar_config.CENTRAL_LOG_DRAIN_TIMEOUT,
            url=sidecar_config.CENTRAL_LOG_DRAIN_URL,
        )
        formatter = Formatter(opal_common_config.LOG_FORMAT)

        # adds extra context to all loggers, helps identify between different sidecars.
        extra_context = {}
        extra_context["run_id"] = uuid4().hex
        extra_context.update(remote_context or {})

        logger.info(f"Adding the following context to all loggers: {extra_context}")

        logger.configure(extra=extra_context)
        logger.add(
            central_log_handler,
            serialize=True,
            level=logging.INFO,
            format=formatter.format,
            colorize=False,  # no colors
            diagnose=False,  # as OPAL's own sinks: tracebacks without the values of variables
            enqueue=True,  # make sure logging to cloud is done asynchronously and thread-safe
            # The queue is made of multiprocessing locks. With forkserver, Linux's default since
            # Python 3.14, they keep a helper process running that warns about leaked semaphores
            # at every shutdown. No process is ever started from here, so fork is safe.
            context="fork",
            catch=True,  # if sink throws exceptions, swallow them as not critical
        )

    @staticmethod
    def _configure_opal_authentication() -> None:
        """Let a PDP without an OPAL public key start, with OPAL's authentication off.

        OPAL refuses to start without a key unless its authentication is turned off by name. The
        image ships a key and the control plane sends one, so only a PDP that runs from source, or
        whose control plane sends null for the key, has none; ``_warn_if_opal_verifier_disabled``
        warns about it. An empty ``OPAL_AUTH_PUBLIC_KEY`` stops the PDP. With a key nothing
        changes: OPAL refuses the key together with ``OPAL_AUTH_DISABLED=true``.
        """
        if opal_common_config.AUTH_PUBLIC_KEY is None:
            opal_common_config.AUTH_DISABLED = True

    @staticmethod
    def _configure_opal_data_sources() -> None:
        """Allow data sources on local addresses when the control plane itself is on one.

        OPAL refuses to fetch data from this machine or its link, because an update message names
        the URL. PDP_CONTROL_PLANE comes from the operator, so when it is local, the data sources
        that the control plane names are too. OPAL checks both the host in the URL and the
        addresses it resolves to, and so does this.

        ``OPAL_DATA_UPDATE_ALLOW_LOCAL_ADDRESSES``, when the operator sets it, holds instead,
        whatever the control plane sends for it.
        """
        setting = opal_common_config._prefix_key("DATA_UPDATE_ALLOW_LOCAL_ADDRESSES")
        try:
            operators_choice = cast_boolean(settings_reader()(setting, default=""))
        except UndefinedValueError:
            pass
        else:
            opal_common_config.DATA_UPDATE_ALLOW_LOCAL_ADDRESSES = operators_choice
            logger.info(
                "{setting} is set for this PDP ({value}); using it.",
                setting=setting,
                value=operators_choice,
            )
            return

        host = (urlsplit(sidecar_config.CONTROL_PLANE).hostname or "").partition("%")[0]
        if is_local_host(host.rstrip(".")):
            _allow_local_data_sources(host)
        elif host:
            # In a thread, because a name server that does not answer holds a lookup up for longer
            # than the start may wait.
            lookup = threading.Thread(
                target=_allow_local_data_sources_if_resolved_to_one,
                args=(host,),
                name=CONTROL_PLANE_LOOKUP_THREAD,
                daemon=True,
            )
            lookup.start()
            lookup.join(timeout=CONTROL_PLANE_LOOKUP_WAIT_SECONDS)

    @staticmethod
    def _configure_inline_opa_config():
        """Pass OPAL the inline OPA config that OPA's address, config file and bearer auth need.

        OPA listens on ``OPA_LISTEN_ADDRESS`` unless the inline config names an ``addr``.

        OPA reads decision log (upload or console), plugin and Policy API settings only from its
        config file. The file is written with all of them off too: it allows package
        ``system.log``, and OPA 1.23.3 and later refuse a policy in that package without it. A
        different ``config_file`` already in the inline config is replaced, with a warning.

        Only an operator's own config file, named in the inline config or in
        ``OPA_RUN_CONFIG_FILE``, is kept while decision logs, plugins and OPAL's healthcheck policy
        are all off. That file then has to allow ``system.log`` itself.
        """
        # Before anything dumps the config: a dump sets every field, the default address too.
        if "addr" not in opal_client_config.INLINE_OPA_CONFIG.model_fields_set:
            opal_client_config.INLINE_OPA_CONFIG = opal_client_config.INLINE_OPA_CONFIG.model_copy(
                update={"addr": OPA_LISTEN_ADDRESS}
            )

        operator_has_config_file = bool(
            opal_client_config.INLINE_OPA_CONFIG.config_file
            or os.environ.get("OPA_RUN_CONFIG_FILE")
        )
        config_file_needed = (
            not operator_has_config_file
            or sidecar_config.OPA_DECISION_LOG_ENABLED
            or sidecar_config.OPA_DECISION_LOG_CONSOLE
            or bool(sidecar_config.OPA_PLUGINS)
            or opal_client_config.OPA_HEALTH_CHECK_POLICY_ENABLED
        )
        if not (config_file_needed or sidecar_config.OPA_BEARER_TOKEN_REQUIRED):
            return

        # Start from the existing config
        inline_opa_config = opal_client_config.INLINE_OPA_CONFIG.model_dump()

        logger.debug(f"existing OPAL_INLINE_OPA_CONFIG={inline_opa_config}")

        if config_file_needed:
            config_file_path = get_opa_config_file_path(sidecar_config)

            existing_config_file = inline_opa_config.get("config_file")
            if existing_config_file and Path(existing_config_file).expanduser() != Path(
                config_file_path
            ):
                logger.warning(
                    (
                        "OPAL_INLINE_OPA_CONFIG sets config_file={existing}; OPA uses the "
                        "PDP's config file {path} instead, which holds its decision log "
                        "and plugin settings."
                    ),
                    existing=existing_config_file,
                    path=config_file_path,
                )

            # append the config file to inline OPA config
            inline_opa_config.update({"config_file": config_file_path})

        if sidecar_config.OPA_BEARER_TOKEN_REQUIRED:
            # overrides OPAL client config so that OPAL passes the bearer token in requests
            opal_client_config.POLICY_STORE_AUTH_TOKEN = get_env_api_key()
            opal_client_config.POLICY_STORE_AUTH_TYPE = PolicyStoreAuth.TOKEN

            # append the bearer token authz policy to inline OPA config
            auth_policy_file_path = get_opa_authz_policy_file_path(sidecar_config)
            inline_opa_config.update(
                {
                    "authorization": "basic",
                    "authentication": "token",
                    "files": [auth_policy_file_path],
                }
            )

        logger.debug(f"setting OPAL_INLINE_OPA_CONFIG={inline_opa_config}")

        # apply inline OPA config to OPAL client config var
        opal_client_config.INLINE_OPA_CONFIG = OpaServerOptions(**inline_opa_config)

        # override OPAL client default config to show OPA logs
        if sidecar_config.OPA_DECISION_LOG_CONSOLE:
            opal_client_config.INLINE_OPA_LOG_FORMAT = EngineLogFormat.FULL

    def _configure_opal_data_updater(self):
        # Each data source fetch gets at most 14 attempts, with random exponential backoff. The wait
        # after attempt n is random between 0 and min(2**(n-1), 60) s: at most 1, 2, 4, 8, 16 and
        # 32 s, then 60 s for the last 7, so the 13 waits come to at most 483 s (about 8 min).
        # Without max_wait, OPAL's cap is effectively unlimited: the last wait could reach 4096 s
        # (about 68 min) and the 13 together 8191 s (about 2.3 h) (PER-21373).
        #
        # OPAL stops the fetch after OPAL_FETCHING_CALLBACK_TIMEOUT, 10 s by default and 60 s from
        # the control plane, so the 14 are hardly ever reached: when each request fails at once,
        # there are about 5 attempts in 10 s and 7 in 60 s. After that OPAL sends single requests
        # by itself until the data is saved, and gives up on a 4xx other than 408, 425 and 429.
        opal_client_config.DATA_UPDATER_CONN_RETRY = ConnRetryOptions(
            wait_strategy="random_exponential",
            attempts=14,
            wait_time=1,
            max_wait=60,
        )

    def _configure_opal_policy_updater(self) -> None:
        """Retry a policy bundle fetch that fails for a transient reason until it succeeds.

        OPAL gives the fetch POLICY_UPDATER_CONN_RETRY's attempts (5 by default, at most 15 s).
        After them it goes on by itself, unless the server answered with a 4xx other than 408, 425
        and 429. The OPAL server answers 409 while it cannot resolve the scope's policy branch,
        which for a new environment can last longer than the attempts; OPAL would then fetch nothing
        until the next policy update, reconnect or OPA restart, and leave the PDP without a policy
        (PER-21372).

        This keeps OPAL's defaults, random exponential backoff with at most 10 s between attempts
        and 5 attempts, but the 5 bound only a failure that will not pass by itself (a 401 or 403,
        say); a 409, 429, 5xx, connection error or timeout is retried until it succeeds.
        """
        opal_client_config.POLICY_UPDATER_CONN_RETRY = PolicyFetchRetryOptions(
            wait_strategy="random_exponential",
            wait_time=1,
            max_wait=10,
            attempts=5,
        )

    def _configure_data_update_reports(self) -> None:
        """Add the PDP's state to OPAL's data update reports.

        When OPAL's data updater is disabled, say so instead.
        """
        data_updater = self._opal.data_updater or None
        if data_updater is None:
            logger.warning(
                "OPAL's data updater is disabled (OPAL_DATA_UPDATER_ENABLED=false), so "
                "dynamic data updates are off: facts writes are forwarded to the "
                "control plane without waiting for them to apply on this PDP, and "
                "/data-updater/trigger and /update_policy_data answer 503."
            )
            return
        data_updater.callbacks_reporter.set_user_data_handler(
            PersistentStateHandler.get_instance().reporter_user_data_handler
        )

    def _configure_opal_offline_mode(self):
        """Configure opal to use offline mode when enabled."""
        opal_client_config.OFFLINE_MODE_ENABLED = sidecar_config.ENABLE_OFFLINE_MODE
        opal_client_config.STORE_BACKUP_PATH = str(
            Path(sidecar_config.OFFLINE_MODE_BACKUP_DIR)
            / sidecar_config.OFFLINE_MODE_POLICY_BACKUP_FILENAME
        )

    def _configure_opal_server_connectivity(self):
        """Configure control plane connectivity when offline mode is enabled.

        When both offline mode and connectivity disabled are set, the PDP starts
        disconnected from the control plane and serves from a local backup.
        """
        opal_client_config.DEFAULT_OPAL_SERVER_CONNECTIVITY_DISABLED = (
            sidecar_config.ENABLE_OFFLINE_MODE
            and sidecar_config.CONTROL_PLANE_CONNECTIVITY_DISABLED
        )

    def _fix_data_topics(self) -> list[str]:
        """This is a workaround for the following issue.

        Permit backend services use the topic 'policy_data/{client_id}' to configure PDPs and to
        publish data updates. However, opal-server is configured to return DataSourceConfig with the
        topic 'policy_data' (without the client_id suffix) from `/scope/{client_id}/data` endpoint.
        In the new OPAL client, this is an issue since data updater validates DataSourceConfig's
        topics against its configured data topics.

        Simply fixing the backend to use the shorter topic everywhere is problematic since it would
        require a breaking change / migration for all clients.
        The shorter version logically includes the longer version so it's fine having OPAL listen to
        the shorter version when updates are still published to the longer one.

        We don't edit `opal_client_config.DATA_TOPICS` directly because relay's ping reports it -
        and reported subscribed topics are expected to match the topics used in publish.
            (relay ignores the hierarchical structure of topics - this could be fixed in the future)
        """
        data_topics = opal_client_config.DATA_TOPICS
        if opal_client_config.SCOPE_ID == "default":
            return data_topics

        return [
            topic.removesuffix(
                f"/{opal_client_config.SCOPE_ID}"
            )  # Only remove suffix if it's of the expected form
            for topic in data_topics
        ]

    def _override_app_metadata(self, app: FastAPI):
        app.title = "Permit.io PDP"
        app.description = (
            "The PDP (Policy decision point) container wraps Open Policy Agent (OPA) "
            "with a higher-level API intended for fine grained application-level "
            "authorization. The PDP automatically handles pulling policy updates in "
            "real-time from a centrally managed cloud-service (api.permit.io)."
        )
        app.version = "0.2.0"
        app.openapi_tags = sidecar_config.OPENAPI_TAGS_METADATA
        return app

    def _configure_api_routes(self, app: FastAPI):
        """Mounts the api routes on the app object."""
        # Init api routers with required dependencies
        app.on_event("startup")(stats_manager.run)  # ty: ignore[deprecated]  # event handlers, as OPAL adds to this app
        app.on_event("shutdown")(stats_manager.stop_tasks)  # ty: ignore[deprecated]  # event handlers, as OPAL adds to this app

        enforcer_health_router = init_enforcer_health_router()
        enforcer_router = init_enforcer_api_router(policy_store=self._opal.policy_store)
        local_router = init_local_cache_api_router(policy_store=self._opal.policy_store)
        # Init system router
        system_router = init_system_api_router()

        # include the api routes
        # health stays public: k8s/LB liveness probes cannot attach the PDP token
        app.include_router(enforcer_health_router)
        app.include_router(
            enforcer_router,
            tags=["Authorization API"],
            dependencies=[Depends(enforce_pdp_token)],
        )

        app.include_router(
            local_router,
            prefix="/local",
            tags=["Local Queries"],
            dependencies=[Depends(enforce_pdp_token)],
        )
        app.include_router(
            system_router,
            include_in_schema=False,
        )
        app.include_router(
            proxy_router,
            tags=["Cloud API Proxy"],
            dependencies=[Depends(enforce_pdp_token)],
        )
        app.include_router(
            facts_router,
            prefix="/facts",
            tags=["Local Facts API"],
            dependencies=[Depends(enforce_pdp_token)],
        )
        app.include_router(
            facts_router,
            prefix="/v2/facts/{proj_id}/{env_id}",
            tags=["Local Facts API (compat)"],
            include_in_schema=False,
            dependencies=[Depends(enforce_pdp_token)],
        )
        if sidecar_config.ENABLE_OFFLINE_MODE:
            connectivity_router = init_connectivity_router(self._opal)
            app.include_router(
                connectivity_router,
                tags=["Control Plane Connectivity"],
                dependencies=[Depends(enforce_pdp_token)],
            )

        # Forced-reload trigger routes (canonical OPAL routes replaced with debounced,
        # PDP-gated handlers + their legacy aliases). Extracted to keep this method's
        # cyclomatic complexity in check and to co-locate all trigger routes + debounce state.
        self._configure_trigger_routes(app)

        # Registered here, last, rather than in __init__ after this method returns: any route
        # mounted outside _configure_api_routes is invisible to the route-auth audit
        # (horizon/tests/test_route_auth_audit.py builds the app through this method alone), so
        # that trailing block was a permanent blind spot in the guard PER-15249 exists to make
        # airtight. Keep new route registrations inside this method for the same reason.
        # Position is unchanged from the old __init__ registration - it still runs after every
        # include_router above - so no earlier catch-all can shadow it (all three in the app are
        # prefixed: /cloud, /sdk, /facts) and it shadows nothing.
        @app.get("/scalar", include_in_schema=False)
        async def scalar_html():
            return get_scalar_api_reference(
                openapi_url="/openapi.json",
                title="Permit.io PDP API",
            )

        # High-signal warning if the OPAL-authenticated routes are left open by a disabled
        # verifier (must never happen in a managed PDP).
        _warn_if_opal_verifier_disabled(self._opal)

    def _configure_trigger_routes(self, app: FastAPI):
        """Mount the forced-reload trigger routes, debounced and PDP-gated.

        OpalClient mounts ``POST /policy-updater/trigger`` / ``POST /data-updater/trigger`` with
        ungated closures that force a FULL reload on every call. We remove those and register
        PDP-owned replacements at the same paths, plus the two legacy ``/update_policy*`` aliases,
        all routed through per-updater :class:`DebouncedTrigger`s so an authenticated hammer (or a
        buggy SDK) cannot amplify load onto the shared control plane.
        """
        # Per-updater debounce state, owned by this PermitPDP instance (never module-global:
        # production has exactly one instance, and per-instance scope gives each test's fresh
        # MockPermitPDP its own clean state). Each debouncer is shared by a canonical route and
        # its legacy alias (via the _reload helpers below) so an alternating hammer still
        # coalesces into one forced reload.
        self._policy_trigger_debounce = DebouncedTrigger("policy")
        self._data_trigger_debounce = DebouncedTrigger("data")

        # A trailing reload is a background task, so it has to be cancelled on the way down or
        # it outlives the event loop as a "Task was destroyed but it is pending" warning.
        app.on_event("shutdown")(self._policy_trigger_debounce.aclose)  # ty: ignore[deprecated]  # event handlers, as OPAL adds to this app
        app.on_event("shutdown")(self._data_trigger_debounce.aclose)  # ty: ignore[deprecated]  # as above

        # Log the EFFECTIVE window, not the configured one: the value is remote-config
        # overridable, so a fat-fingered override should be visible at startup rather than
        # silently reinterpreted. resolve_window reports WHY the value changed, which matters
        # because the two cases warrant different messages and different severities - and
        # because comparing the coerced float against the raw attribute (as this did before)
        # reported a false "out of range" for a valid override delivered as the JSON string
        # "30": confi's cast_from_json is no_cast, so remote overrides arrive uncast.
        effective_window, problem = resolve_window(sidecar_config.TRIGGER_DEBOUNCE_SECONDS)
        if problem == "unparseable":
            logger.error(
                (
                    "PDP_TRIGGER_DEBOUNCE_SECONDS={!r} is not a usable window; falling "
                    "back to the default {:g}s. Forced-reload trigger debouncing REMAINS "
                    "ENABLED."
                ),
                sidecar_config.TRIGGER_DEBOUNCE_SECONDS,
                effective_window,
            )
        elif problem == "clamped":
            logger.warning(
                (
                    "PDP_TRIGGER_DEBOUNCE_SECONDS={!r} is out of range; clamped to {:g}s "
                    "(allowed 0-{:g}s)."
                ),
                sidecar_config.TRIGGER_DEBOUNCE_SECONDS,
                effective_window,
                MAX_DEBOUNCE_SECONDS,
            )
        elif effective_window > 0:
            logger.info(
                "Forced-reload trigger routes are debounced with a {:g}s window.", effective_window
            )
        else:
            logger.warning(
                "Forced-reload trigger debouncing is DISABLED (PDP_TRIGGER_DEBOUNCE_SECONDS=0)."
            )

        # TODO: remove the two legacy aliases when clients update sdk version.
        @app.post(
            "/update_policy",
            status_code=status.HTTP_200_OK,
            response_model=TriggerResponse,
            include_in_schema=False,
            dependencies=[Depends(enforce_pdp_token)],
        )
        async def legacy_trigger_policy_update() -> TriggerResponse:
            logger.info("triggered policy update from api (legacy route)")
            return TriggerResponse(triggered=await self._debounced_policy_reload())

        @app.post(
            "/update_policy_data",
            status_code=status.HTTP_200_OK,
            response_model=TriggerResponse,
            include_in_schema=False,
            dependencies=[Depends(enforce_pdp_token)],
        )
        async def legacy_trigger_data_update() -> TriggerResponse:
            logger.info("triggered policy data update from api (legacy route)")
            # Preserve the distinct legacy reason string - a test asserts it verbatim.
            return TriggerResponse(
                triggered=await self._debounced_data_reload("request from sdk (legacy alias)")
            )

        # OpalClient mounted POST /policy-updater/trigger and POST /data-updater/trigger before
        # the PDP took over; their closures force a FULL reload on every call with no damping.
        # Remove them and re-register PDP-owned replacements at the same paths that (a) carry the
        # normal Depends(enforce_pdp_token) gate and (b) route through the per-updater debouncers
        # above. Remove-then-add order matters: Starlette is first-match-wins, so a surviving OPAL
        # route would shadow the replacement and stay ungated/un-debounced.
        _remove_opal_trigger_routes(app)

        # NOTE: keep implementation notes in comments, never in these handlers' docstrings -
        # FastAPI publishes a handler docstring as the operation `description` in the
        # customer-facing /openapi.json and /scalar explorer. The explicit summary=/description=
        # below win over the docstring and are written for that audience.
        @app.post(
            "/policy-updater/trigger",
            status_code=status.HTTP_200_OK,
            response_model=TriggerResponse,
            responses={503: {"description": "The policy updater is disabled on this PDP"}},
            tags=["Policy Updater"],
            dependencies=[Depends(enforce_pdp_token)],
            summary="Trigger a full policy reload",
            description=(
                "Requests a full policy reload from the control plane. Redundant triggers are "
                "coalesced: if a reload is already in flight, or one was dispatched within the "
                "debounce window, this call is absorbed into it. Returns 200 either way; "
                "`triggered` reports whether this call dispatched a reload (`true`) or was "
                "coalesced into another one (`false`).\n\n"
                "**`false` is a success, not a failure - do not retry on it.** A coalesced trigger "
                "is not dropped: the PDP schedules a follow-up reload that begins *after* your "
                "call, within `PDP_TRIGGER_DEBOUNCE_SECONDS` (default 10s). Retrying sooner is "
                "coalesced again and only adds load to the control plane.\n\n"
                "This is a best-effort refresh, not a read-your-writes barrier: 200 means the "
                "reload was dispatched, not that the new policy has been loaded.\n\n"
                "Returns 503 if the policy updater is disabled on this PDP - a configuration "
                "state, so retrying will not help."
            ),
        )
        async def trigger_policy_update() -> TriggerResponse:
            # The reload is dispatched, not awaited to completion: the underlying OPAL call only
            # enqueues onto the policy updater's queue. That was already true of the handler this
            # replaces, so a 200 means the same thing it always did. A disabled policy updater
            # returns 503, checked BEFORE the debouncer so a 503 never consumes the window.
            logger.info("triggered policy update from api")
            return TriggerResponse(triggered=await self._debounced_policy_reload())

        @app.post(
            "/data-updater/trigger",
            status_code=status.HTTP_200_OK,
            response_model=TriggerResponse,
            responses={
                502: {
                    "description": (
                        "The control plane rejected or failed the data-source config request"
                    )
                },
                503: {"description": "The data updater is disabled on this PDP"},
                504: {
                    "description": (
                        "The control plane did not answer the data-source config request in time"
                    )
                },
            },
            tags=["Data Updater"],
            dependencies=[Depends(enforce_pdp_token)],
            summary="Trigger a full base-data reload",
            description=(
                "Requests a full reload of base policy data from the control plane. Redundant "
                "triggers are coalesced: if a reload is already in flight, or one was dispatched "
                "within the debounce window, this call is absorbed into it. Returns 200 either "
                "way; `triggered` reports whether this call dispatched a reload (`true`) or was "
                "coalesced into another one (`false`).\n\n"
                "**`false` is a success, not a failure - do not retry on it.** A coalesced trigger "
                "is not dropped: the PDP schedules a follow-up reload that begins *after* your "
                "call, within `PDP_TRIGGER_DEBOUNCE_SECONDS` (default 10s). Retrying sooner is "
                "coalesced again and only adds load to the control plane.\n\n"
                "This is a best-effort refresh, not a read-your-writes barrier: 200 means the "
                "reload was dispatched, not that the new data has been loaded. Use the facts API's "
                "`X-Wait-timeout` when you need to block on a specific write.\n\n"
                "Returns 503 if the data updater is disabled on this PDP - a configuration state, "
                "so retrying will not help. Returns 502 or 504 with a `Retry-After` header if the "
                "control plane could not be reached; honour that header rather than retrying "
                "immediately."
            ),
        )
        async def trigger_data_update() -> TriggerResponse:
            # Like the policy route, this dispatches rather than completes: get_base_policy_data
            # awaits the data-source config GET and then hands the per-entry fetches to a task
            # pool. That was already true of the OPAL handler this replaces - a 200 never meant
            # the data had landed. A disabled data updater still returns 503, checked BEFORE the
            # debouncer so a 503 never consumes the window.
            logger.info("triggered policy data update from api")
            return TriggerResponse(triggered=await self._debounced_data_reload("request from sdk"))

    async def _debounced_policy_reload(self) -> bool:
        """Dispatch a full policy reload through the shared policy debouncer.

        Backs both /policy-updater/trigger and the /update_policy legacy alias so they coalesce
        against each other. Raises 503 when the policy updater is disabled (OPAL builds none when
        OPAL_POLICY_UPDATER_ENABLED is false), checked BEFORE the debouncer so a 503 never consumes
        the window.

        Returns True if this call dispatched a reload, False if it was coalesced.
        """
        policy_updater = self._opal.policy_updater or None
        if policy_updater is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "Policy Updater is currently disabled. Dynamic policy updates are not "
                    "available."
                ),
            )

        async def _run() -> None:
            await policy_updater.trigger_update_policy(force_full_update=True)

        return await self._policy_trigger_debounce.trigger(
            run=_run, window_seconds=sidecar_config.TRIGGER_DEBOUNCE_SECONDS
        )

    async def _debounced_data_reload(self, data_fetch_reason: str) -> bool:
        """Dispatch a full base-data reload through the shared data debouncer.

        Backs both /data-updater/trigger and the /update_policy_data legacy alias (the caller
        passes the route-specific ``data_fetch_reason``). Raises 503 - exact OpalClient parity -
        when the data updater is disabled, checked BEFORE the debouncer so a 503 never consumes
        the window.

        Returns True if this call dispatched a reload, False if it was coalesced.
        """
        data_updater = self._opal.data_updater or None
        if data_updater is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    "Data Updater is currently disabled. Dynamic data updates are not available."
                ),
            )

        async def _run() -> None:
            await data_updater.get_base_policy_data(data_fetch_reason=data_fetch_reason)

        try:
            return await self._data_trigger_debounce.trigger(
                run=_run, window_seconds=sidecar_config.TRIGGER_DEBOUNCE_SECONDS
            )
        except TimeoutError as exc:
            raise self._control_plane_unreachable(
                status.HTTP_504_GATEWAY_TIMEOUT, "timed out", exc
            ) from exc
        except aiohttp.ClientError as exc:
            raise self._control_plane_unreachable(
                status.HTTP_502_BAD_GATEWAY, "failed", exc
            ) from exc

    @staticmethod
    def _control_plane_unreachable(
        status_code: int, verb: str, exc: BaseException
    ) -> HTTPException:
        """Translate a failed data-source config fetch into a gateway error with backoff advice.

        ``get_policy_data_config`` raises ``ClientError`` on any non-200 from the control plane,
        which used to escape the handler as a bare 500 with no body - the one status code SDK and
        service-mesh retry logic always retries, so the failure mode actively recruited clients
        into a retry storm against an already-degraded control plane.

        502/504 rather than 503, for two reasons. It matches the mapping this codebase already
        uses for an upstream failure (horizon/enforcer/api.py: "502 indicates server got an error
        from another server"), and it keeps 503 meaning what it already means on this route -
        "the data updater is disabled", a configuration state where retrying is pointless
        indefinitely. Collapsing both into 503 would leave a client unable to tell "back off ten
        seconds" from "stop forever".

        ``Retry-After`` is the debounce window, because the failed attempt just consumed it: any
        earlier retry is guaranteed to be coalesced, so a smaller value would be the server
        instructing the client to make a provably useless call.
        """
        retry_after = max(1, math.ceil(clamp_window(sidecar_config.TRIGGER_DEBOUNCE_SECONDS)))
        detail = f"Fetching base policy data from the control plane {verb}: {exc!s}"
        logger.warning(detail)
        return HTTPException(
            status_code=status_code,
            detail=detail,
            headers={"Retry-After": str(retry_after)},
        )

    @property
    def app(self):
        return self._app

    def _inject_extra_callbacks(self) -> None:
        register = self._opal._callbacks_register
        default_config = HttpFetcherConfig(
            method=HttpMethods.POST,
            headers={"content-type": "application/json"},
            process_data=False,
            fetcher=None,
        )
        for entry in sidecar_config.DATA_UPDATE_CALLBACKS:
            entry.config = entry.config or default_config
            entry.key = entry.key or register.calc_hash(entry.url, entry.config)

            if register.get(entry.key):
                msg = (
                    f"Callback with key '{entry.key}' already exists. Please specify a "
                    "different key."
                )
                raise RuntimeError(msg)

            logger.info(
                f"Registering data update callback to url '{entry.url}' with key '{entry.key}'"
            )
            register.put(entry.url, entry.config, entry.key)

    def _remove_ignored_default_callbacks_urls(self) -> None:
        """Drop the registered callbacks whose URL IGNORE_DEFAULT_DATA_UPDATE_CALLBACKS_URLS lists.

        The ReBAC cache rebuild callback is kept while OPA_PLUGINS leaves permit_graph off: without
        that plugin nothing else fills OPA's ReBAC cache, and every ReBAC check is denied.
        """
        ignored_urls = sidecar_config.IGNORE_DEFAULT_DATA_UPDATE_CALLBACKS_URLS
        if not ignored_urls:
            return
        register = self._opal._callbacks_register
        # a list, because the loop removes entries from the register it would otherwise iterate
        callbacks = list(register.all())
        dropped = [callback for callback in callbacks if callback.url in ignored_urls]
        if not _permit_graph_runs(sidecar_config.OPA_PLUGINS) and any(
            callback.url == REBAC_CACHE_REBUILD_CALLBACK_URL for callback in dropped
        ):
            logger.info(
                f"Keeping the data-update callback {REBAC_CACHE_REBUILD_CALLBACK_URL!r} although "
                f"{IGNORED_CALLBACK_URLS_SETTING} lists it: PDP_OPA_PLUGINS leaves "
                f"{PERMIT_GRAPH_PLUGIN} off, so this callback is what fills OPA's ReBAC cache, "
                "and without it every ReBAC check is denied."
            )
            dropped = [
                callback for callback in dropped if callback.url != REBAC_CACHE_REBUILD_CALLBACK_URL
            ]
        for callback in dropped:
            logger.info(f"Removing callback '{callback.url}' from the register")
            register.remove(callback.key)  # ty: ignore[invalid-argument-type]  # all() builds each entry from its key
        _report_unmatched_ignored_callback_urls(
            ignored_urls, [callback.url for callback in callbacks]
        )
