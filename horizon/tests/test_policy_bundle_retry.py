"""A PDP keeps fetching a policy bundle that fails for a transient reason, until it gets it.

PER-21372: OPAL's scopes API answers 409 while it cannot resolve a new environment's policy
branch. OPAL tries the fetch POLICY_UPDATER_CONN_RETRY's attempts (5 by default) and after them
does not try a 409 again until the next policy update, so the PDP lifts that limit for a transient
failure: a 409, 429, 5xx other than 501, connection error or timeout. Any other failure, such as
the 401 of an expired token, still gets OPAL's 5 attempts, and the 404 of an unknown scope one.

Each test starts a real PermitPDP against a faked control plane and runs one policy update, as
OPAL's update loop does when it connects. Only the boundaries are faked: aioresponses answers the
bundle fetches, a recording store stands in for OPA, and the backoff's sleeps are recorded instead
of waited. The app's lifespan never runs, so no OPA starts and nothing connects to OPAL.

The same startup sets the data updater's retry, and the last test checks it: a data source fetch
gets 14 attempts with at most 60 s between two of them (PER-21373).
"""

import asyncio
import random
import re
from pathlib import Path
from typing import Any, override
from uuid import uuid4

import aiohttp
import opal_client.client
import pytest
import tenacity
from aioresponses import aioresponses
from opal_client.config import opal_client_config
from opal_client.policy.topics import default_subscribed_policy_directories
from opal_client.policy.updater import PolicyUpdater
from opal_client.policy_store.mock_policy_store_client import MockPolicyStoreClient
from opal_client.policy_store.policy_store_client_factory import PolicyStoreClientFactory
from opal_common.schemas.policy import PolicyBundle
from test_data_updater_disabled import OPAL_CLIENT_SETTINGS_SET_AT_STARTUP, SIDECAR_SETTINGS

from horizon.config import sidecar_config
from horizon.pdp import PermitPDP
from horizon.startup import api_keys
from horizon.startup.schemas import RemoteConfig
from horizon.state import PersistentStateHandler

ENV_ID = str(uuid4())
# OPAL's default attempts for the policy fetch, which a failure that is not transient still gets.
OPAL_DEFAULT_ATTEMPTS = 5
# More failed fetches than that: the bundle lands only if the PDP keeps going.
FAILED_FETCHES = 12
# OPAL's own cap on one wait between attempts, which the PDP keeps.
MAX_WAIT_SECONDS = 10
BUNDLE = {
    "manifest": ["policy.rego"],
    "hash": "0123456789abcdef0123456789abcdef01234567",
    "data_modules": [],
    "policy_modules": [
        {"path": "policy.rego", "package_name": "permit", "rego": "package permit\n"}
    ],
}


class RecordingPolicyStore(MockPolicyStoreClient):
    """Stands in for OPA, keeping each policy bundle written to it."""

    def __init__(self) -> None:
        super().__init__()
        self.bundles: list[PolicyBundle] = []

    @override
    async def set_policies(self, bundle: PolicyBundle, transaction_id: str | None = None) -> None:
        """Keep the bundle, as OPA would load it."""
        del transaction_id
        self.bundles.append(bundle)


@pytest.fixture
def policy_store() -> RecordingPolicyStore:
    """The store the PDP's OPAL client writes policy to."""
    return RecordingPolicyStore()


@pytest.fixture
def policy_updater(
    monkeypatch: pytest.MonkeyPatch, policy_store: RecordingPolicyStore, tmp_path: Path
) -> PolicyUpdater:
    """The OPAL policy updater of a real PermitPDP, writing to policy_store.

    The PDP is scoped to its environment, so it fetches the environment's bundle from OPAL's
    scopes API, the endpoint that answers 409.
    """
    remote_config = RemoteConfig(
        context={
            "org_id": str(uuid4()),
            "project_id": str(uuid4()),
            "env_id": ENV_ID,
            "client_id": "pdp",
        }
    )
    monkeypatch.setattr("horizon.startup.remote_config._remote_config", remote_config)
    monkeypatch.setattr(api_keys, "_env_api_key", "policy-bundle-retry-test-token")
    monkeypatch.setattr(PersistentStateHandler, "_instance", None)
    # Both remove every loguru handler, the tests' included.
    monkeypatch.setattr(PermitPDP, "_setup_temp_logger", lambda _self: None)
    monkeypatch.setattr(opal_client.client, "configure_logs", lambda: None)
    for name, value in SIDECAR_SETTINGS.items():
        monkeypatch.setattr(sidecar_config, name, value)
    monkeypatch.setattr(sidecar_config, "OPA_CONFIG_FILE_PATH", str(tmp_path / "opa.yaml"))
    for name in OPAL_CLIENT_SETTINGS_SET_AT_STARTUP:
        monkeypatch.setattr(opal_client_config, name, getattr(opal_client_config, name))
    monkeypatch.setattr(opal_client_config, "SCOPE_ID", ENV_ID)
    monkeypatch.setattr(PolicyStoreClientFactory, "create", lambda *_args, **_kwargs: policy_store)

    updater = PermitPDP().app.state.opal_client.policy_updater
    assert isinstance(updater, PolicyUpdater)
    return updater


@pytest.fixture
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """The waits between fetch attempts, recorded instead of slept.

    tenacity looks asyncio.sleep up each time it waits, so the fetch's backoff comes here.
    """
    recorded: list[float] = []
    sleep = asyncio.sleep

    async def record(delay: float, result: object = None) -> object:
        recorded.append(delay)
        return await sleep(0, result)

    monkeypatch.setattr(asyncio, "sleep", record)
    return recorded


async def _update_policy_after_failed_fetches(
    policy_updater: PolicyUpdater, failure: dict[str, Any]
) -> int:
    """Run one policy update against an OPAL server whose first FAILED_FETCHES fetches fail.

    Returns:
        How many times the PDP fetched the bundle.
    """
    bundle_url = re.compile(
        re.escape(f"{opal_client_config.SERVER_URL}/scopes/{ENV_ID}/policy") + r"\?"
    )
    with aioresponses() as server:
        for _ in range(FAILED_FETCHES):
            server.get(bundle_url, **failure)
        server.get(bundle_url, payload=BUNDLE)

        await policy_updater.update_policy(
            default_subscribed_policy_directories(), force_full_update=False
        )

        return sum(
            len(calls) for (method, _url), calls in server.requests.items() if method == "GET"
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [
        pytest.param({"status": 409}, id="409"),
        pytest.param({"status": 429}, id="429"),
        pytest.param({"status": 500}, id="500"),
        pytest.param({"status": 503}, id="503"),
        pytest.param({"exception": aiohttp.ClientConnectionError()}, id="connection-error"),
        pytest.param({"exception": TimeoutError()}, id="timeout"),
    ],
)
async def test_a_transient_bundle_fetch_failure_is_retried_until_the_bundle_lands(
    policy_updater: PolicyUpdater,
    policy_store: RecordingPolicyStore,
    waits: list[float],
    failure: dict[str, Any],
) -> None:
    """Fetches fail more times than OPAL's default attempts, and the bundle still reaches OPA."""
    fetches = await _update_policy_after_failed_fetches(policy_updater, failure)

    assert [bundle.hash for bundle in policy_store.bundles] == [BUNDLE["hash"]]
    assert fetches == FAILED_FETCHES + 1
    assert len(waits) == FAILED_FETCHES
    assert all(0 <= wait <= MAX_WAIT_SECONDS for wait in waits), waits


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [
        # OPAL's authenticator answers 401 for an expired or invalid token.
        pytest.param({"status": 401}, id="401"),
        # The scopes API answers 403 when the token's allowed_scopes leave the scope out.
        pytest.param({"status": 403}, id="403"),
        # The scope's policy source is not a git repository.
        pytest.param({"status": 501}, id="501"),
    ],
)
async def test_any_other_bundle_fetch_failure_gets_opals_default_attempts(
    policy_updater: PolicyUpdater,
    policy_store: RecordingPolicyStore,
    waits: list[float],
    failure: dict[str, Any],
) -> None:
    """One policy update makes OPAL's 5 attempts and then ends, without a bundle."""
    fetches = await _update_policy_after_failed_fetches(policy_updater, failure)

    assert policy_store.bundles == []
    assert fetches == OPAL_DEFAULT_ATTEMPTS
    assert len(waits) == OPAL_DEFAULT_ATTEMPTS - 1
    assert all(0 <= wait <= MAX_WAIT_SECONDS for wait in waits), waits


@pytest.mark.asyncio
async def test_an_unknown_scope_is_fetched_once(
    policy_updater: PolicyUpdater, policy_store: RecordingPolicyStore, waits: list[float]
) -> None:
    """A 404 means a scope the server does not store, or a path that is not in the policy repo.

    The next attempt would get the same answer, so OPAL makes none.
    """
    fetches = await _update_policy_after_failed_fetches(policy_updater, {"status": 404})

    assert policy_store.bundles == []
    assert fetches == 1
    assert waits == []


@pytest.mark.asyncio
@pytest.mark.usefixtures("policy_updater")
async def test_a_data_source_fetch_waits_at_most_a_minute_between_its_14_attempts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The data updater's retry, set by the PDP's startup, caps each wait at 60 s.

    Each random wait is pinned to its upper bound, so the recorded waits are the longest a data
    source fetch can wait: doubling from 1 s, then 60 s, 483 s in all. Without the cap the last
    wait would be 4096 s.
    """
    monkeypatch.setattr(random, "uniform", lambda _low, high: high)
    waits: list[float] = []
    attempts = 0

    def fail() -> None:
        nonlocal attempts
        attempts += 1
        raise ConnectionError

    retry_config = opal_client_config.DATA_UPDATER_CONN_RETRY.toTenacityConfig()
    with pytest.raises(tenacity.RetryError):
        tenacity.Retrying(sleep=waits.append, **retry_config)(fail)

    assert attempts == 14
    assert waits == [1, 2, 4, 8, 16, 32] + [60] * 7
    assert sum(waits) == 483
