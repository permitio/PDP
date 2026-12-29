"""The OPAL settings a PDP starts with: authentication, data sources, retries, booleans, callbacks.

opal-client 0.10.0 refuses to start without a public key, refuses data sources on local addresses
and stops on a boolean it cannot read. Each test starts a real PermitPDP against a faked control
plane, or reads the settings in a new interpreter, because they are read once, at import. The app's
lifespan never runs, so no OPA starts and nothing connects to OPAL.
"""

import asyncio
import os
import re
import socket
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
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
from horizon.pdp import (
    CONTROL_PLANE_LOOKUP_THREAD,
    REBAC_CACHE_REBUILD_CALLBACK_URL,
    PermitPDP,
)
from horizon.startup import api_keys, remote_config
from horizon.startup.schemas import RemoteConfig
from horizon.state import PersistentStateHandler

REPO_ROOT = Path(__file__).resolve().parents[2]
ALLOW_LOCAL_ADDRESSES = "OPAL_DATA_UPDATE_ALLOW_LOCAL_ADDRESSES"


@pytest.fixture
def addresses(monkeypatch: pytest.MonkeyPatch) -> dict[str, list[str]]:
    """The addresses each host resolves to. A host that a test does not add does not resolve."""
    known: dict[str, list[str]] = {}

    def getaddrinfo(
        host: str, port: int | None, *_args: object, **_kwargs: object
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        if host not in known:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return [
            (
                socket.AF_INET6 if ":" in address else socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                (address, port or 0),
            )
            for address in known[host]
        ]

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    return known


@pytest.fixture
def start_pdp(
    monkeypatch: pytest.MonkeyPatch, addresses: dict[str, list[str]], tmp_path: Path
) -> Callable[[], PermitPDP]:
    """Start a real PermitPDP with the settings as the test left them."""
    addresses["api.permit.io"] = ["203.0.113.7"]
    received = RemoteConfig(
        context={
            "org_id": str(uuid4()),
            "project_id": str(uuid4()),
            "env_id": str(uuid4()),
            "client_id": "pdp",
        }
    )
    monkeypatch.setattr(remote_config, "_remote_config", received)
    monkeypatch.setattr(api_keys, "_env_api_key", "opal-settings-test-token")
    monkeypatch.setattr(PersistentStateHandler, "_instance", None)
    # Both remove every loguru handler, the tests' included.
    monkeypatch.setattr(PermitPDP, "_setup_temp_logger", lambda _self: None)
    monkeypatch.setattr(opal_client.client, "configure_logs", lambda: None)
    for name, value in SIDECAR_SETTINGS.items():
        monkeypatch.setattr(sidecar_config, name, value)
    monkeypatch.setattr(sidecar_config, "OPA_CONFIG_FILE_PATH", str(tmp_path / "opa.yaml"))
    for name in OPAL_CLIENT_SETTINGS_SET_AT_STARTUP:
        monkeypatch.setattr(opal_client_config, name, getattr(opal_client_config, name))
    # As the image has it: conftest.py turns OPAL's authentication off for every other test.
    monkeypatch.setattr(opal_common_config, "AUTH_DISABLED", False)
    monkeypatch.setattr(opal_common_config, "AUTH_PUBLIC_KEY", None)
    monkeypatch.delenv(ALLOW_LOCAL_ADDRESSES, raising=False)
    monkeypatch.setattr(opal_common_config, "DATA_UPDATE_ALLOW_LOCAL_ADDRESSES", False)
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
        # A URL without a scheme names no host.
        ("localhost:8000", False),
    ],
)
def test_local_data_sources_follow_the_control_plane(
    start_pdp: Callable[[], PermitPDP],
    addresses: dict[str, list[str]],
    monkeypatch: pytest.MonkeyPatch,
    control_plane: str,
    *,
    allowed: bool,
) -> None:
    """Data sources on this machine are fetched only when the control plane is on it too."""
    addresses["10.0.0.5"] = ["10.0.0.5"]
    monkeypatch.setattr(sidecar_config, "CONTROL_PLANE", control_plane)

    start_pdp()

    assert opal_common_config.DATA_UPDATE_ALLOW_LOCAL_ADDRESSES is allowed


@pytest.mark.parametrize(
    ("resolved", "allowed"),
    [
        pytest.param(["127.0.0.1"], True, id="loopback"),
        pytest.param(["::1"], True, id="ipv6-loopback"),
        # What some container engines give the name of the machine they run on.
        pytest.param(["169.254.1.2"], True, id="link-local"),
        pytest.param(["fe80::1%eth0"], True, id="ipv6-link-local"),
        # OPAL refuses a host for any one of its addresses.
        pytest.param(["192.168.65.254", "fe80::1"], True, id="one-of-two"),
        pytest.param(["203.0.113.7", "2001:db8::7"], False, id="public"),
        pytest.param(["10.0.0.5"], False, id="private"),
    ],
)
def test_local_data_sources_follow_what_the_control_planes_name_resolves_to(
    start_pdp: Callable[[], PermitPDP],
    addresses: dict[str, list[str]],
    monkeypatch: pytest.MonkeyPatch,
    resolved: list[str],
    *,
    allowed: bool,
) -> None:
    """OPAL checks the address of a data source as well as its name, so the PDP does too."""
    addresses["control-plane.example.com"] = resolved
    monkeypatch.setattr(sidecar_config, "CONTROL_PLANE", "https://control-plane.example.com")

    start_pdp()

    assert opal_common_config.DATA_UPDATE_ALLOW_LOCAL_ADDRESSES is allowed


@pytest.mark.parametrize(
    "error",
    [
        socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
        UnicodeError("label too long"),
    ],
    ids=["unknown-name", "not-a-name"],
)
def test_the_pdp_starts_when_the_control_planes_name_does_not_resolve(
    start_pdp: Callable[[], PermitPDP], monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    """A PDP in offline mode starts from its backup without a network. Nothing local is allowed."""

    def fail(*_args: object, **_kwargs: object) -> None:
        raise error

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(sidecar_config, "CONTROL_PLANE", "https://control-plane.example.com")

    start_pdp()

    assert opal_common_config.DATA_UPDATE_ALLOW_LOCAL_ADDRESSES is False


def test_a_slow_lookup_does_not_hold_up_the_start_and_still_counts(
    start_pdp: Callable[[], PermitPDP],
    addresses: dict[str, list[str]],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A name server that does not answer can take a lookup half a minute to give up on."""
    addresses["control-plane.example.com"] = ["127.0.0.1"]
    monkeypatch.setattr(sidecar_config, "CONTROL_PLANE", "https://control-plane.example.com")
    monkeypatch.setattr("horizon.pdp.CONTROL_PLANE_LOOKUP_WAIT_SECONDS", 0.01)
    answer = threading.Event()
    getaddrinfo = socket.getaddrinfo

    def answer_late(host: str, port: int | None, **kwargs: int) -> list[Any]:
        assert answer.wait(timeout=30)
        return getaddrinfo(host, port, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", answer_late)

    start_pdp()

    allowed_at_start = opal_common_config.DATA_UPDATE_ALLOW_LOCAL_ADDRESSES
    (lookup,) = [t for t in threading.enumerate() if t.name == CONTROL_PLANE_LOOKUP_THREAD]
    answer.set()
    lookup.join(timeout=30)
    assert allowed_at_start is False
    assert opal_common_config.DATA_UPDATE_ALLOW_LOCAL_ADDRESSES is True


@pytest.mark.parametrize("sent", [None, True, False], ids=["unsent", "sent-true", "sent-false"])
@pytest.mark.parametrize(
    ("control_plane", "setting", "allowed"),
    [
        ("http://localhost:8000", "false", False),
        ("https://control-plane.example.com", "off", False),
        ("https://api.permit.io", "true", True),
    ],
)
def test_the_operators_choice_on_local_data_sources_holds(
    start_pdp: Callable[[], PermitPDP],
    addresses: dict[str, list[str]],
    monkeypatch: pytest.MonkeyPatch,
    control_plane: str,
    setting: str,
    *,
    allowed: bool,
    sent: bool | None,
) -> None:
    """Wherever the control plane is, and whatever it sends for the setting."""
    addresses["control-plane.example.com"] = ["127.0.0.1"]
    monkeypatch.setattr(sidecar_config, "CONTROL_PLANE", control_plane)
    monkeypatch.setenv(ALLOW_LOCAL_ADDRESSES, setting)
    if sent is not None:
        overrides = {"DATA_UPDATE_ALLOW_LOCAL_ADDRESSES": sent}
        monkeypatch.setattr(remote_config.get_remote_config(), "opal_common", overrides)

    start_pdp()

    assert opal_common_config.DATA_UPDATE_ALLOW_LOCAL_ADDRESSES is allowed


def test_an_empty_choice_on_local_data_sources_counts_as_none(
    start_pdp: Callable[[], PermitPDP], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Compose files and chart templates write an empty value for a setting they leave out."""
    monkeypatch.setattr(sidecar_config, "CONTROL_PLANE", "http://localhost:8000")
    monkeypatch.setenv(ALLOW_LOCAL_ADDRESSES, "")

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
    """OPAL goes on by itself after the fetch. It takes a 403 for final then, and stops.

    The waits are skipped here, so the fetch makes all of the PDP's 14 attempts before OPAL's
    timeout stops it. The source fails twenty times and has the data after that.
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
