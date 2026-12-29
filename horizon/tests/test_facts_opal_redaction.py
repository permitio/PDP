"""A facts write forwarded to OPAL keeps the caller's key out of the logs and reports (PER-17255).

horizon/facts/opal_forwarder.py builds the data update with the caller's Authorization header, so
OPAL fetches the written object with the caller's key. Here that fetch fails, and the test follows
the update the way the PDP handles it: DataUpdateSubscriber publishes it, the OPAL server (faked)
broadcasts it back, the data updater fetches the entry and reports the failure to the callbacks the
PDP registers - the control plane's default callback and PDP_DATA_UPDATE_CALLBACKS. The control
plane and the callback receivers are faked at the HTTP boundary. Every key is fake.
"""

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import pytest
import pytest_asyncio
from aioresponses import aioresponses
from aioresponses.core import RequestCall
from loguru import logger
from opal_client.callbacks.register import CallbackConfig, CallbacksRegister
from opal_client.config import ConnRetryOptions, opal_client_config, opal_common_config
from opal_client.data.fetcher import DataFetcher
from opal_client.data.updater import DataUpdater
from opal_client.policy_store.mock_policy_store_client import MockPolicyStoreClient
from opal_common.logger import configure_logs
from opal_common.schemas.data import (
    CallbackEntry,
    DataUpdate,
    DataUpdateReport,
    UpdateCallback,
)
from yarl import URL

from horizon.config import sidecar_config
from horizon.facts.opal_forwarder import (
    create_data_source_entry,
    create_data_update_entry,
    get_opal_data_base_url,
    get_opal_data_topic,
)
from horizon.facts.update_subscriber import DataUpdateSubscriber
from horizon.pdp import PermitPDP
from horizon.startup.schemas import RemoteConfig
from horizon.state import PersistentStateHandler

# The hyphen after `fake` keeps these fakes from matching the permit-api-key rule in
# .gitleaks.toml, which wants 20 letters or digits after `permit_key_`.
FAKE_CALLER_KEY = "permit_key_fake-caller-key-0123456789"
FAKE_CALLBACK_BEARER = "FakeControlPlaneCallbackBearer0123"
FAKE_OPAL_CLIENT_TOKEN = "fake-opal-client-token-0123456"
DELTAS_API = "http://control-plane.example.invalid/"
CONTROL_PLANE_CALLBACK = "https://control-plane.example.invalid/v2/pdps/me/opal_data_callback"
DATA_CALLBACK = "http://callback.example.invalid/data"


class OpalServerEcho:
    """The OPAL server's part: it broadcasts a published update back to this PDP's updater."""

    def __init__(self, updater: DataUpdater) -> None:
        self._updater = updater

    async def wait_until_ready(self) -> None:
        """The fake server is always connected."""

    async def publish(self, *, data: dict[str, Any], **_kwargs: object) -> bool:
        """Hand the published update straight to the data updater, as a broadcast."""
        await self._updater.trigger_data_update(DataUpdate.model_validate(data))
        return True

    async def disconnect(self) -> None:
        """Nothing to close: the updater calls this when it stops."""


@dataclass
class Logged:
    """What the test run logged, through loguru and the standard library."""

    loguru: list[str] = field(default_factory=list)
    caplog: pytest.LogCaptureFixture | None = None

    @property
    def text(self) -> str:
        """Return loguru records as text and as JSON, extras included, then stdlib logs."""
        return "\n".join([*self.loguru, self.caplog.text if self.caplog else ""])


@pytest.fixture
def logged(caplog: pytest.LogCaptureFixture) -> Iterator[Logged]:
    """Everything logged during the test. diagnose is off, as in the image (OPAL_LOG_DIAGNOSE)."""
    captured = Logged(caplog=caplog)
    text_sink = logger.add(
        captured.loguru.append, format="{message} | {extra}", level="DEBUG", diagnose=False
    )
    json_sink = logger.add(captured.loguru.append, serialize=True, level="DEBUG", diagnose=False)
    caplog.set_level(logging.DEBUG, logger="opal")
    # Another test's OpalClient may have installed OPAL's record patcher, which masks some
    # credentials for every sink: without it, what is captured is what each call site emits.
    logger.configure(patcher=lambda _record: None)
    yield captured
    logger.remove(text_sink)
    logger.remove(json_sink)
    # Leave logging the way an OpalClient leaves it, as the other tests found it.
    configure_logs()


@dataclass
class FactsPath:
    """The OPAL pieces a facts write passes through, wired as the PDP wires them."""

    updater: DataUpdater
    fetcher: DataFetcher
    subscriber: DataUpdateSubscriber
    register: CallbacksRegister
    pdp_state: PersistentStateHandler


@pytest.fixture
def facts_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[FactsPath]:
    """OPAL's data updater wired as the PDP wires it, with one fetch attempt that fails fast."""
    remote_config = RemoteConfig(
        context={"org_id": "org", "project_id": "proj", "env_id": "env", "client_id": "pdp"}
    )
    monkeypatch.setattr("horizon.startup.remote_config._remote_config", remote_config)
    monkeypatch.setattr(sidecar_config, "CONTROL_PLANE_PDP_DELTAS_API", DELTAS_API)
    monkeypatch.setattr(
        opal_client_config, "DATA_UPDATER_CONN_RETRY", ConnRetryOptions(wait_time=0, attempts=1)
    )
    # A failed fetch reaches the data updater as a timeout of the fetch callback.
    monkeypatch.setattr(opal_common_config, "FETCHING_CALLBACK_TIMEOUT", 1)
    # Both are @cache'd off the remote config: start clean and leave nothing built from this fake.
    get_opal_data_base_url.cache_clear()
    get_opal_data_topic.cache_clear()

    # The callbacks the PDP registers: the control plane's default report callback (OpalClient
    # registers DEFAULT_UPDATE_CALLBACKS), then PDP_DATA_UPDATE_CALLBACKS.
    control_plane_callbacks = UpdateCallback.model_validate(
        {
            "callbacks": [
                [
                    CONTROL_PLANE_CALLBACK,
                    {
                        "method": "post",
                        "headers": {
                            "content-type": "application/json",
                            "authorization": f"Bearer {FAKE_CALLBACK_BEARER}",
                        },
                        "process_data": False,
                    },
                ]
            ]
        }
    )
    register = CallbacksRegister(control_plane_callbacks.callbacks)
    monkeypatch.setattr(sidecar_config, "DATA_UPDATE_CALLBACKS", [CallbackEntry(url=DATA_CALLBACK)])
    # The PDP's own registration code, which needs only _opal._callbacks_register.
    PermitPDP._inject_extra_callbacks(  # noqa: SLF001 - no public way to run it alone
        SimpleNamespace(_opal=SimpleNamespace(_callbacks_register=register))  # ty: ignore[invalid-argument-type]
    )

    fetcher = DataFetcher()
    updater = DataUpdater(
        token=FAKE_OPAL_CLIENT_TOKEN,
        pubsub_url="ws://opal-server.invalid/ws",
        data_sources_config_url="http://opal-server.invalid/data/config",
        policy_store=MockPolicyStoreClient(),
        data_fetcher=fetcher,
        data_topics=[get_opal_data_topic()],
        callbacks_register=register,
    )
    pdp_state = PersistentStateHandler(str(tmp_path / "persistent_state.json"), "fake-env-key")
    monkeypatch.setattr(PersistentStateHandler, "_instance", pdp_state)
    updater.callbacks_reporter.set_user_data_handler(pdp_state.reporter_user_data_handler)
    subscriber = DataUpdateSubscriber(updater)
    monkeypatch.setattr(updater, "_client", OpalServerEcho(updater))

    yield FactsPath(
        updater=updater,
        fetcher=fetcher,
        subscriber=subscriber,
        register=register,
        pdp_state=pdp_state,
    )

    get_opal_data_base_url.cache_clear()
    get_opal_data_topic.cache_clear()


@dataclass
class Forwarded:
    """A forwarded facts update and the HTTP requests OPAL sent for it."""

    update: DataUpdate
    #: The GET OPAL sent to fetch the written object.
    fetch: RequestCall
    #: The POST each callback received, by URL.
    reports: dict[str, RequestCall]


def _requests(http: aioresponses, method: str, url: str) -> list[RequestCall]:
    return http.requests.get((method, URL(url)), [])


@pytest_asyncio.fixture
async def forwarded(
    monkeypatch: pytest.MonkeyPatch,
    facts_path: FactsPath,
    logged: Logged,  # noqa: ARG001 - captures the run
) -> AsyncIterator[Forwarded]:
    """Publish the update the facts router forwards for a created user; its fetch gets a 502."""
    update_id = uuid4()
    entry = create_data_source_entry(
        "users", str(uuid4()), "alice", f"Bearer {FAKE_CALLER_KEY}", update_id=update_id
    )
    update = create_data_update_entry([entry], update_id=update_id)
    reporter = facts_path.updater.callbacks_reporter
    # The report goes out in a background task; this tells when every callback got it.
    reported = asyncio.Event()
    report_update_results = reporter.report_update_results

    async def report_update_results_then_signal(
        report: DataUpdateReport,
        extra_callbacks: list[CallbackConfig] | None = None,
        operator_callbacks: list[CallbackConfig] | None = None,
    ) -> None:
        try:
            await report_update_results(report, extra_callbacks, operator_callbacks)
        finally:
            reported.set()

    monkeypatch.setattr(reporter, "report_update_results", report_update_results_then_signal)
    callback_urls = (CONTROL_PLANE_CALLBACK, DATA_CALLBACK)
    with aioresponses() as http:
        http.get(entry.url, status=502, repeat=True)
        for url in callback_urls:
            http.post(url, status=204)
        await facts_path.fetcher.start()
        await reporter.start()
        try:
            assert await facts_path.subscriber.publish_and_wait(update, timeout=10)
            await asyncio.wait_for(reported.wait(), timeout=5)
        finally:
            # Also stops the reporter and the fetcher, and the retries of the entry that failed.
            await facts_path.updater.stop()
        yield Forwarded(
            update=update,
            fetch=_requests(http, "GET", entry.url)[0],
            reports={url: _requests(http, "POST", url)[0] for url in callback_urls},
        )


@pytest.mark.asyncio
async def test_a_failed_fetch_logs_no_caller_key(forwarded: Forwarded, logged: Logged) -> None:
    """OPAL logs the failed fetch, and no log line or log extra holds the caller's key."""
    # The key was in play: OPAL fetched the written object with the caller's Authorization.
    assert forwarded.fetch.kwargs["headers"]["Authorization"] == f"Bearer {FAKE_CALLER_KEY}"

    assert "Failed to fetch data for entry" in logged.text
    assert FAKE_CALLER_KEY not in logged.text


@pytest.mark.asyncio
async def test_the_callback_reports_carry_no_entry_config_or_caller_key(
    forwarded: Forwarded, facts_path: FactsPath
) -> None:
    """Every callback gets the failed entry without its config, so without the key."""
    for post in forwarded.reports.values():
        body = post.kwargs["data"]
        assert FAKE_CALLER_KEY not in body
        report = json.loads(body)
        assert report["update_id"] == forwarded.update.id
        assert report["user_data"] == {
            "pdp_instance_id": str(facts_path.pdp_state.get().pdp_instance_id)
        }
        [entry_report] = report["reports"]
        assert entry_report["fetched"] is False
        assert entry_report["entry"]["dst_path"] == forwarded.update.entries[0].dst_path
        assert "config" not in entry_report["entry"]
        assert "data" not in entry_report["entry"]
    # The control plane's callback still authenticates with its own bearer.
    control_plane_headers = forwarded.reports[CONTROL_PLANE_CALLBACK].kwargs["headers"]
    assert control_plane_headers["authorization"] == f"Bearer {FAKE_CALLBACK_BEARER}"


@pytest.mark.asyncio
@pytest.mark.usefixtures("forwarded")
async def test_reporting_leaves_the_registered_callback_configs_without_the_report(
    facts_path: FactsPath,
) -> None:
    """Building the report writes nothing into the callback configs OPAL keeps."""
    # OPAL's GET /callbacks serves these configs, and PDP_DATA_UPDATE_CALLBACKS entries share one.
    configs = [entry.config for entry in facts_path.register.all() if entry.config is not None]
    assert [config.data for config in configs] == [None, None]
