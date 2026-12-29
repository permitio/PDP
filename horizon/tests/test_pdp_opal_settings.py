"""The OPAL settings a PDP starts with: authentication, data sources, retries, booleans, callbacks.

opal-client 0.10.0 refuses to start without a public key, refuses data sources on local addresses
and stops on a boolean it cannot read. Each test starts a real PermitPDP against a faked control
plane, or reads the settings in a new interpreter, because they are read once, at import. The app's
lifespan never runs, so no OPA starts and nothing connects to OPAL.
"""

import asyncio
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from uuid import uuid4

import opal_client.client
import pytest
from aioresponses import aioresponses
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from loguru import logger
from opal_client.config import opal_client_config, opal_common_config
from opal_client.data.updater import DataUpdater
from opal_client.policy_store.mock_policy_store_client import MockPolicyStoreClient
from opal_client.policy_store.policy_store_client_factory import PolicyStoreClientFactory
from opal_common.schemas.data import (
    DataEntryReport,
    DataSourceEntry,
    DataUpdateReport,
    UpdateCallback,
)
from starlette import status
from test_data_updater_disabled import OPAL_CLIENT_SETTINGS_SET_AT_STARTUP, SIDECAR_SETTINGS
from yarl import URL

from horizon.config import sidecar_config
from horizon.pdp import REBAC_CACHE_REBUILD_CALLBACK_URL, PermitPDP
from horizon.startup import api_keys
from horizon.startup.schemas import RemoteConfig
from horizon.state import PersistentStateHandler

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture
def start_pdp(monkeypatch: pytest.MonkeyPatch) -> Callable[[], PermitPDP]:
    """Start a real PermitPDP with the settings as the test left them."""
    remote_config = RemoteConfig(
        context={
            "org_id": str(uuid4()),
            "project_id": str(uuid4()),
            "env_id": str(uuid4()),
            "client_id": "pdp",
        }
    )
    monkeypatch.setattr("horizon.startup.remote_config._remote_config", remote_config)
    monkeypatch.setattr(api_keys, "_env_api_key", "opal-settings-test-token")
    monkeypatch.setattr(PersistentStateHandler, "_instance", None)
    # Both remove every loguru handler, the tests' included.
    monkeypatch.setattr(PermitPDP, "_setup_temp_logger", lambda _self: None)
    monkeypatch.setattr(opal_client.client, "configure_logs", lambda: None)
    for name, value in SIDECAR_SETTINGS.items():
        monkeypatch.setattr(sidecar_config, name, value)
    for name in OPAL_CLIENT_SETTINGS_SET_AT_STARTUP:
        monkeypatch.setattr(opal_client_config, name, getattr(opal_client_config, name))
    # As the image has it: conftest.py turns OPAL's authentication off for every other test.
    monkeypatch.setattr(opal_common_config, "AUTH_DISABLED", False)
    monkeypatch.setattr(opal_common_config, "AUTH_PUBLIC_KEY", None)
    return PermitPDP


@pytest.fixture
def logged_warnings() -> Iterator[list[str]]:
    """Every loguru message at WARNING or above emitted during the test."""
    messages: list[str] = []
    sink_id = logger.add(
        lambda message: messages.append(message.record["message"]), level="WARNING"
    )
    yield messages
    logger.remove(sink_id)


def test_a_pdp_without_a_public_key_starts_and_warns(
    start_pdp: Callable[[], PermitPDP], logged_warnings: list[str]
) -> None:
    """OPAL would refuse to start; a PDP that runs from source has no key."""
    start_pdp()

    assert [text for text in logged_warnings if "The OPAL JWT verifier is DISABLED" in text]


def test_a_public_key_leaves_authentication_on(
    start_pdp: Callable[[], PermitPDP],
    monkeypatch: pytest.MonkeyPatch,
    logged_warnings: list[str],
) -> None:
    """The image always has a key: OPAL's routes keep asking for a token."""
    public_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    monkeypatch.setattr(opal_common_config, "AUTH_PUBLIC_KEY", public_key)

    response = TestClient(start_pdp().app).get("/callbacks")

    assert opal_common_config.AUTH_DISABLED is False
    assert response.status_code == status.HTTP_401_UNAUTHORIZED
    assert not [text for text in logged_warnings if "The OPAL JWT verifier is DISABLED" in text]


@pytest.mark.parametrize(
    ("control_plane", "allowed"),
    [
        ("http://localhost:8000", True),
        ("http://LOCALHOST.:8000", True),
        ("http://127.0.0.1", True),
        ("http://[::1]:8000", True),
        ("https://api.permit.io", False),
        ("http://10.0.0.5", False),
    ],
)
def test_local_data_sources_follow_the_control_plane(
    start_pdp: Callable[[], PermitPDP],
    monkeypatch: pytest.MonkeyPatch,
    control_plane: str,
    *,
    allowed: bool,
) -> None:
    """Data sources on this machine are fetched only when the control plane is on it too."""
    monkeypatch.setattr(opal_common_config, "DATA_UPDATE_ALLOW_LOCAL_ADDRESSES", False)
    monkeypatch.setattr(sidecar_config, "CONTROL_PLANE", control_plane)

    start_pdp()

    assert opal_common_config.DATA_UPDATE_ALLOW_LOCAL_ADDRESSES is allowed


def test_local_data_sources_that_the_operator_allowed_stay_allowed(
    start_pdp: Callable[[], PermitPDP], monkeypatch: pytest.MonkeyPatch
) -> None:
    """OPAL_DATA_UPDATE_ALLOW_LOCAL_ADDRESSES=true holds with a control plane elsewhere."""
    monkeypatch.setattr(opal_common_config, "DATA_UPDATE_ALLOW_LOCAL_ADDRESSES", True)
    monkeypatch.setattr(sidecar_config, "CONTROL_PLANE", "https://api.permit.io")

    start_pdp()

    assert opal_common_config.DATA_UPDATE_ALLOW_LOCAL_ADDRESSES is True


def _read_setting(name: str, value: str) -> subprocess.CompletedProcess[str]:
    """Load the PDP's settings in a new interpreter with PDP_<name> set to value, and print it."""
    return subprocess.run(
        [
            sys.executable,
            "-c",
            f"from horizon.config import sidecar_config; print(sidecar_config.{name})",
        ],
        cwd=REPO_ROOT,
        env={**os.environ, f"PDP_{name}": value},
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )


def test_an_unreadable_boolean_stops_the_start_and_names_the_setting() -> None:
    """A typo must not leave the PDP running with the default instead."""
    result = _read_setting("ENABLE_OFFLINE_MODE", "maybe")

    assert result.returncode != 0
    assert "PDP_ENABLE_OFFLINE_MODE" in result.stderr


@pytest.mark.parametrize(
    ("name", "value", "read"),
    [("ENABLE_OFFLINE_MODE", "yes", "True"), ("OPA_BEARER_TOKEN_REQUIRED", "off", "False")],
    ids=["yes", "off"],
)
def test_yes_and_off_are_read(name: str, value: str, read: str) -> None:
    """Besides true, false, 1 and 0. Each value is the opposite of its setting's default."""
    result = _read_setting(name, value)

    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines()[-1] == read


@pytest.mark.asyncio
async def test_the_cache_rebuild_callback_is_still_sent_to_localhost(
    start_pdp: Callable[[], PermitPDP], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without the graph plugin this callback alone fills OPA's cache of relationships.

    OPAL refuses the callbacks on local addresses that an update message names, not the client's
    own, whatever DATA_UPDATE_ALLOW_LOCAL_ADDRESSES says.
    """
    monkeypatch.setattr(sidecar_config, "CONTROL_PLANE", "https://api.permit.io")
    monkeypatch.setattr(
        sidecar_config,
        "IGNORE_DEFAULT_DATA_UPDATE_CALLBACKS_URLS",
        [REBAC_CACHE_REBUILD_CALLBACK_URL],
    )
    monkeypatch.setattr(
        opal_client_config,
        "DEFAULT_UPDATE_CALLBACKS",
        UpdateCallback(callbacks=[REBAC_CACHE_REBUILD_CALLBACK_URL]),
    )
    updater = start_pdp().app.state.opal_client.data_updater
    assert isinstance(updater, DataUpdater)
    entry = DataSourceEntry(url="https://api.permit.io/facts/users/u1", dst_path="users/u1")
    saved = DataUpdateReport(
        update_id="u-1", reports=[DataEntryReport(entry=entry, fetched=True, saved=True)]
    )

    reporter = updater.callbacks_reporter
    with aioresponses() as http:
        http.post(REBAC_CACHE_REBUILD_CALLBACK_URL, payload={"result": True})
        await reporter.start()
        try:
            await reporter.report_update_results(saved)
        finally:
            await reporter.stop()

        sent = http.requests.get(("POST", URL(REBAC_CACHE_REBUILD_CALLBACK_URL)), [])
    assert len(sent) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("failure", "requests", "stored"),
    [
        pytest.param(500, 21, True, id="500"),
        pytest.param(403, 14, False, id="403"),
    ],
)
async def test_a_data_source_that_fails_is_asked_again_unless_it_refuses(
    start_pdp: Callable[[], PermitPDP],
    monkeypatch: pytest.MonkeyPatch,
    failure: int,
    requests: int,
    *,
    stored: bool,
) -> None:
    """OPAL goes on after the PDP's 14 attempts. It takes a 403 for final then, and stops.

    The source fails twenty times and has the data after that.
    """
    url = "https://data.example.com/all"
    data = {"users": {"alice": {}}}
    store = MockPolicyStoreClient()
    monkeypatch.setattr(PolicyStoreClientFactory, "create", lambda *_args, **_kwargs: store)
    updater = start_pdp().app.state.opal_client.data_updater
    assert isinstance(updater, DataUpdater)
    # There is no OPAL server to connect to.
    monkeypatch.setattr(updater, "_subscriber", asyncio.Event().wait)
    sleep = asyncio.sleep
    monkeypatch.setattr(asyncio, "sleep", lambda _delay, result=None: sleep(0, result))
    source = DataSourceEntry(url=url, topics=["policy_data"], dst_path="users")

    with aioresponses() as http:
        http.get(re.compile(r".*/data/config"), payload={"entries": [source.model_dump()]})
        for _ in range(20):
            http.get(url, status=failure)
        http.get(url, payload=data)
        async with updater:
            await updater.get_base_policy_data()
            async with asyncio.timeout(5):
                while len(http.requests.get(("GET", URL(url)), [])) < requests:
                    await sleep(0.001)
            await sleep(0.05)
        asked = len(http.requests["GET", URL(url)])

    assert asked == requests
    assert await store.get_data() == ({"/users": data} if stored else {})
