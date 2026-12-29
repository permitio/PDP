"""Fail-closed route audit - the structural guarantee behind "default-deny".

Every other auth test proves a *specific* route behaves; this one proves the *whole app*
does. It builds the real app exactly like production (``PermitPDP._configure_api_routes``)
and asserts that every mounted route is either explicitly public (in
``horizon.authentication.PUBLIC_ROUTE_PATHS``) or carries a recognised auth gate. A new
router or a bare ``@app.get`` added anywhere without a dependency therefore fails *this
test* (i.e. CI) instead of silently shipping an unauthenticated endpoint - which is the
only thing that makes the allowlist a real fail-closed boundary rather than a convention
everyone has to remember. This is the test ``PUBLIC_ROUTE_PATHS`` is documented as feeding.

The walk goes through ``fastapi.routing.iter_route_contexts``, FastAPI's supported view of the
routes as they are served: since 0.137 ``app.routes`` keeps every ``include_router()`` as a
nested node rather than a flat list of routes, and only a route's context carries the path and
the dependencies its inclusion adds.

Recognised gates, detected by the presence of the dependency (not by path, so an OPAL
version bump that renames a route can't quietly slip past):
  * ``enforce_pdp_token``        - PDP API key (tier-1 protected: the PDP's own routes)
  * ``enforce_pdp_control_key``  - PDP container-control key (``/_exit``)
  * ``JWTAuthenticator`` / ``require_listener_token`` - OPAL's own auth on the routes it
    mounts (tier-2: ``/policy-store``, ``/callbacks``, ``/opal-server``). This audit checks
    that a gate is *attached*; whether OPAL's verifier is enabled at runtime is a separate
    concern (see ``_warn_if_opal_verifier_disabled`` in horizon/pdp.py).
"""

from collections.abc import Iterator
from typing import Annotated

import pytest
from fastapi import APIRouter, Depends, FastAPI, status
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute, RouteContext, iter_route_contexts
from fastapi.testclient import TestClient
from opal_client.client import OpalClient
from starlette.routing import Route

from horizon.authentication import PUBLIC_ROUTE_PATHS, enforce_pdp_token
from horizon.config import sidecar_config
from horizon.pdp import OPAL_TRIGGER_ROUTE_PATHS, PermitPDP, _remove_opal_trigger_routes
from horizon.system.consts import GUNICORN_EXIT_APP

# Dependency callables that count as authenticating a route. Matched by name so detection
# survives an OPAL path rename; kept deliberately small so an *unrecognised* auth mechanism
# also fails the audit and gets a human's attention.
AUTH_GATE_CALLABLES: frozenset[str] = frozenset(
    {
        "enforce_pdp_token",
        "enforce_pdp_control_key",
        "JWTAuthenticator",
        "require_listener_token",
    }
)


class MockPermitPDP(PermitPDP):
    """Build the app through the real route-configuration path, without lifespan/network."""

    def __init__(self):
        self._setup_temp_logger()
        self._opal = OpalClient()
        sidecar_config.API_KEY = "mock_api_key"
        app: FastAPI = self._opal.app
        self._override_app_metadata(app)
        self._configure_api_routes(app)
        self._app: FastAPI = app


_sidecar = MockPermitPDP()


def _callable_name(call: object) -> str:
    name = getattr(call, "__name__", None)
    return name if isinstance(name, str) and name else type(call).__name__


def _served_routes(app: FastAPI) -> list[RouteContext]:
    """Every route the app serves, with the path and dependencies its inclusion gives it."""
    return list(iter_route_contexts(app.routes))


def _api_routes_at(app: FastAPI, path: str) -> list[RouteContext]:
    return [
        context
        for context in _served_routes(app)
        if isinstance(context.route, APIRoute) and context.path == path
    ]


def _dependency_calls(dependant: Dependant) -> Iterator[object]:
    for sub_dependant in dependant.dependencies:
        if sub_dependant.call is not None:
            yield sub_dependant.call
        yield from _dependency_calls(sub_dependant)


def _route_auth_gates(context: RouteContext) -> set[str]:
    """Names of every dependency callable on a route, nested sub-dependencies included."""
    return {_callable_name(call) for call in _dependency_calls(context.dependant)}


def _find_unprotected_routes(app: FastAPI) -> list[str]:
    """Return a human-readable description of every route missing an auth gate ([] == good)."""
    unprotected: list[str] = []
    for context in _served_routes(app):
        if isinstance(context.route, APIRoute):
            if context.path in PUBLIC_ROUTE_PATHS:
                continue  # explicitly public
            if _route_auth_gates(context) & AUTH_GATE_CALLABLES:
                continue  # carries a recognised gate
            unprotected.append(f"{sorted(context.methods or [])} {context.path}")
        elif isinstance(context.route, Route):
            # Framework routes (Swagger/OpenAPI/redoc) have no dependant, so they can only
            # be justified by the public allowlist.
            if context.path not in PUBLIC_ROUTE_PATHS:
                unprotected.append(f"{sorted(context.methods or [])} {context.path} (no dependant)")
        else:
            # Mounts / sub-apps can't be gated by a route-level dependency at all - a new
            # one must be reviewed explicitly rather than pass through unnoticed.
            unprotected.append(
                f"{type(context.route).__name__} {context.path or '?'} (un-gateable mount)"
            )
    return unprotected


def test_no_route_is_unprotected():
    """The load-bearing guarantee: no non-public route ships without an auth gate."""
    unprotected = _find_unprotected_routes(_sidecar._app)
    assert unprotected == [], (
        "Route(s) reachable without authentication. Add Depends(enforce_pdp_token) (or, if "
        "genuinely public, add the exact path to horizon.authentication.PUBLIC_ROUTE_PATHS):\n  "
        + "\n  ".join(unprotected)
    )


@pytest.mark.parametrize("path", sorted(OPAL_TRIGGER_ROUTE_PATHS))
def test_opal_trigger_route_is_pdp_gated(path: str):
    """Regression guard for the actual fix.

    The OPAL-mounted trigger routes require the PDP token.
    """
    # Collect ALL routes at this path rather than a dict keyed by path: a dict is last-wins and
    # would happily hide a surviving OPAL duplicate behind the PDP replacement, which is the one
    # failure mode this test exists to catch.
    matches = _api_routes_at(_sidecar._app, path)
    assert matches, (
        f"{path} is no longer mounted (OPAL rename?) - _remove_opal_trigger_routes / "
        "_configure_trigger_routes must be updated"
    )
    # Exactly one, because Starlette matches first-wins: a leftover OPAL route at the same path
    # would SHADOW the replacement and stay ungated and un-debounced - the removal silently
    # failing open is indistinguishable from success by any per-route assertion.
    assert len(matches) == 1, (
        f"{len(matches)} routes mounted at {path}; _remove_opal_trigger_routes missed one"
    )

    context = matches[0]
    # ...and the survivor is the PDP's handler, not OPAL's (opal_client.policy.api /
    # opal_client.data.api), so "gated" cannot be satisfied by an OPAL route that merely
    # happens to carry a dependency.
    assert context.endpoint is not None
    assert context.endpoint.__module__ == "horizon.pdp", (
        f"{path} is served by {context.endpoint.__module__}."
        f"{_callable_name(context.endpoint)}, not horizon.pdp"
    )
    assert "enforce_pdp_token" in _route_auth_gates(context)


async def _stub() -> dict[str, str]:
    return {"status": "stub"}


def _app_with_opal_style_trigger_routes() -> FastAPI:
    """Mount the two trigger routes the way OpalClient does: one router each, via include_router.

    The policy router also carries a sibling route, which the removal must leave in place.
    """
    policy_router = APIRouter()
    policy_router.post("/policy-updater/trigger")(_stub)
    policy_router.get("/policy-updater/sibling")(_stub)
    data_router = APIRouter()
    data_router.post("/data-updater/trigger")(_stub)

    app = FastAPI()
    app.include_router(policy_router, tags=["Policy Updater"])
    app.include_router(data_router, tags=["Data Updater"])
    return app


def test_remove_opal_trigger_routes_reaches_routes_inside_an_included_router():
    """OPAL mounts each trigger route through include_router(), so the removal must find it there.

    From FastAPI 0.137 an included router stays a nested node of ``app.routes`` instead of
    being copied into it, and a walk of the top-level list alone finds neither route.
    """
    app = _app_with_opal_style_trigger_routes()

    _remove_opal_trigger_routes(app)

    client = TestClient(app)
    for path in sorted(OPAL_TRIGGER_ROUTE_PATHS):
        assert _api_routes_at(app, path) == []
        assert client.post(path).status_code == status.HTTP_404_NOT_FOUND
    assert client.get("/policy-updater/sibling").json() == {"status": "stub"}


def test_remove_opal_trigger_routes_exits_when_routing_still_serves_a_trigger_route():
    """The removal is checked against what FastAPI serves, not only against the lists it edits.

    FastAPI caches the routes it resolves inside an included router and refreshes that cache
    only when a route is added through its own API. Reading the routes before the removal fills
    the cache, so OPAL's handlers would stay reachable after the lists are edited. The PDP must
    exit then rather than start with them.
    """
    app = _app_with_opal_style_trigger_routes()
    _served_routes(app)

    with pytest.raises(SystemExit) as exit_info:
        _remove_opal_trigger_routes(app)
    assert exit_info.value.code == GUNICORN_EXIT_APP


@pytest.mark.parametrize("present", [(), ("/policy-updater/trigger",), ("/data-updater/trigger",)])
def test_remove_opal_trigger_routes_exits_when_a_path_is_missing(present: tuple[str, ...]):
    """Fail loud, never fail open: a trigger route the PDP cannot find must stop the process.

    If OPAL renames or drops one of these paths, the removal silently no-ops and the caller
    re-registers only its replacement - leaving OPAL's original ungated, un-debounced handler
    mounted under the new name. That reopens exactly the auth + amplification hole this
    replacement closes, so ``_remove_opal_trigger_routes`` exits instead (gunicorn's
    "don't restart me" code, so the container fails rather than crash-loops silently).
    """

    async def _stub() -> dict[str, str]:
        return {}

    app = FastAPI()
    for path in present:
        app.post(path)(_stub)

    with pytest.raises(SystemExit) as exit_info:
        _remove_opal_trigger_routes(app)
    assert exit_info.value.code == GUNICORN_EXIT_APP


def _app_without_docs() -> FastAPI:
    """An app without FastAPI's own docs routes. The audit refuses one: the PDP has no such page."""
    return FastAPI(openapi_url=None)


def test_audit_detects_a_bare_ungated_route():
    """The audit must have teeth: an unguarded route is flagged (guards against a vacuous pass)."""
    app = FastAPI()

    @app.get("/oops-unprotected")
    async def _oops():
        return {}

    assert any("/oops-unprotected" in row for row in _find_unprotected_routes(app))


def test_audit_accepts_a_gated_route():
    app = _app_without_docs()

    @app.get("/guarded", dependencies=[Depends(enforce_pdp_token)])
    async def _guarded():
        return {}

    assert _find_unprotected_routes(app) == []


def test_audit_detects_an_ungated_route_inside_an_included_router():
    router = APIRouter()

    @router.get("/oops-included")
    async def _oops():
        return {}

    app = _app_without_docs()
    app.include_router(router, prefix="/nested")

    assert _find_unprotected_routes(app) == ["['GET'] /nested/oops-included"]


def test_audit_accepts_a_route_gated_by_its_include_router():
    router = APIRouter()

    @router.get("/guarded")
    async def _guarded():
        return {}

    app = _app_without_docs()
    app.include_router(router, dependencies=[Depends(enforce_pdp_token)])

    assert _find_unprotected_routes(app) == []


def test_audit_flags_a_mounted_subapp():
    """A mounted sub-app bypasses route-level dependencies entirely and must not pass silently."""
    app = FastAPI()
    app.mount("/sub", FastAPI())
    assert any("/sub" in row for row in _find_unprotected_routes(app))


def test_allowlist_has_no_dead_entries():
    """Every PUBLIC_ROUTE_PATHS entry must match a mounted route - no exemptions.

    A dead allowlist entry is a pre-authorised hole: it exempts a path from the audit today
    and silently waves through whatever route later claims that path. Matching by set
    membership over ``getattr(route, "path", ...)`` covers the framework Swagger/OpenAPI
    routes (plain starlette ``Route``s, not ``APIRoute``s) and paths shared across methods.

    This check is only total because ``_configure_api_routes`` mounts *every* route,
    ``/scalar`` included. If a route is ever registered outside it again, the honest fix is to
    move that registration back in - not to re-introduce an exemption set here, which would
    reopen the blind spot for the next route added beside it.
    """
    mounted = {context.path for context in _served_routes(_sidecar._app)}
    dead = PUBLIC_ROUTE_PATHS - mounted
    assert dead == set(), (
        f"PUBLIC_ROUTE_PATHS entries that match no route on the audit-built app: {sorted(dead)}. "
        "Either the entry is dead (remove it, or fix the path if a route was renamed), or its "
        "route is registered outside PermitPDP._configure_api_routes - move the registration "
        "into that method so the audit can see it."
    )


def test_router_level_dependencies_surface_in_the_route_dependant():
    """Empirical FastAPI contract the whole audit rests on.

    The audit detects gates by walking the dependant of each route's context, sub-dependencies
    included. That only works if a dependency attached at ``include_router(dependencies=[...])``
    reaches the dependant of the route as served, and if nested sub-dependencies (e.g. OPAL's
    ``require_listener_token`` wrapping the authenticator) are reachable through it. If a
    future FastAPI bump changes that, router-gated routes would read as unprotected and every
    real run would fail for the wrong reason - so pin the assumption here, where the failure is
    legible.
    """

    def fake_gate():  # router-level gate
        pass

    def inner_gate():  # reachable ONLY as wrapper's sub-dependency - see the assertion below
        pass

    # Annotated-Depends (the repo's own convention, see horizon/authentication.py) keeps the
    # sub-dependency in the annotation rather than the argument default - idiomatic FastAPI and
    # B008-clean. inner_gate is nested one level under wrapper and attached nowhere else, so the
    # nested-gated assertion genuinely exercises the audit's recursion instead of
    # passing on a directly-attached copy.
    def wrapper(_: Annotated[None, Depends(inner_gate)] = None):
        pass

    router = APIRouter()

    @router.get("/router-gated")
    async def _router_gated():
        return {}

    @router.get("/nested-gated", dependencies=[Depends(wrapper)])
    async def _nested_gated():
        return {}

    app = FastAPI()
    app.include_router(router, dependencies=[Depends(fake_gate)])
    by_path = {context.path: context for context in _served_routes(app)}

    assert "fake_gate" in _route_auth_gates(by_path["/router-gated"]), (
        "include_router(dependencies=...) no longer surfaces in the route's dependant - the "
        "route audit's gate detection is broken for router-level gates; review it before "
        "trusting a green run on this FastAPI version."
    )
    # inner_gate reaches this route ONLY through wrapper (wrapper is the route-level dep;
    # fake_gate is router-level). If the dependant stops carrying sub-dependencies,
    # inner_gate drops out and this fails - the exact regression the assertion exists to pin.
    assert {"wrapper", "inner_gate"} <= _route_auth_gates(by_path["/nested-gated"]), (
        "nested Depends() no longer reachable from the route's dependant - closure-wrapped "
        "gates (e.g. OPAL's require_listener_token) would go undetected by the audit."
    )
