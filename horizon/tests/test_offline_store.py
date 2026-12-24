"""The PDP's backup of the policy store, and when it may replace the last one.

OPAL's own client and engine runner do the work, against a stand-in for OPA (opa_stand_in.py).
"""

import asyncio
import json
import os
import signal
import socket
import stat
import sys
import threading
import weakref
from asyncio.subprocess import Process
from collections.abc import Callable, Iterable, Iterator
from functools import partial
from pathlib import Path
from types import SimpleNamespace
from typing import Any, override

import pytest
from opal_client.client import OpalClient
from opal_client.config import opal_client_config
from opal_client.data.updater import DataUpdater
from opal_client.engine.options import OpaServerOptions
from opal_client.policy_store.base_policy_store_client import PolicyStoreTransactionContextManager
from opal_client.policy_store.opa_client import OpaClient
from opal_common.logger import logger
from opal_common.schemas.data import DataSourceConfig, DataSourceEntry, JsonableValue
from opal_common.schemas.policy import PolicyBundle, RegoModule
from opal_common.schemas.store import JSONPatchAction, TransactionType
from opal_common.synchronization.hierarchical_lock import HierarchicalLock

from horizon import offline_store
from horizon.offline_store import LoadedStoreBackupClient, UpdateDroppedError
from horizon.tests import opa_stand_in

POLICIES = {f"p{n}.rego": f"package p{n}" for n in range(3)}
DATA = {"users": {"alice": {"roles": ["admin"]}}}
ENV_ID = "00000000-0000-4000-8000-000000000001"
OTHER_ENV_ID = "00000000-0000-4000-8000-000000000002"
BACKUP = {"env_id": ENV_ID, "policies": POLICIES, "data": DATA}
TOPIC = "policy_data"
KEPT = "The last backup is kept."

pytestmark = pytest.mark.asyncio


class OPAProcess:
    """What the client reads of a process that the engine runner started."""

    def __init__(self) -> None:
        self.returncode: int | None = None
        self._exited = asyncio.Event()

    async def wait(self) -> None:
        """Return when the process has ended."""
        await self._exited.wait()

    def end(self) -> None:
        """Exit as a killed process does."""
        self.returncode = -signal.SIGKILL
        self._exited.set()


def _entry(url: str = "http://opal/base", path: str = "", **fields: Any) -> DataSourceEntry:  # noqa: ANN401 - its other fields
    """What OPAL is to write to ``path``: by default all of the data."""
    return DataSourceEntry(url=url, dst_path=path, topics=[TOPIC], **fields)


class Updater(DataUpdater):
    """OPAL's data updater, without its connection to the OPAL server."""

    def __init__(self, policy_store: OpaClient) -> None:
        self._data_topics = [TOPIC]
        self._store = policy_store
        self.base = [_entry()]

    @override
    async def get_policy_data_config(self, url: str | None = None) -> DataSourceConfig:
        return DataSourceConfig(entries=self.base)

    async def update(self, entry: DataSourceEntry, data: JsonableValue) -> None:
        """Write what was fetched for an entry, in a transaction of its own."""
        async with self._store.transaction_context("data", TransactionType.data) as transaction:
            await self.write(entry, data, transaction)

    async def write(
        self,
        entry: DataSourceEntry,
        data: JsonableValue,
        transaction: PolicyStoreTransactionContextManager,
    ) -> None:
        """Write what was fetched for an entry, in this transaction."""
        await self._store_fetched_data(entry, data, transaction)


class PDP(LoadedStoreBackupClient):
    """The PDP's OPAL client and its OPA, without OPAL's background tasks."""

    def __init__(self, backup: Path, port: int) -> None:
        self.store_backup_path = str(backup)
        self.policy_store = OpaClient(f"http://127.0.0.1:{port}", cache_policy_data=True)
        self.policy_updater = object()  # only compared to None
        self.data_updater = self.updater = Updater(self.policy_store)
        self._base_data = {}
        self._backup_lock = asyncio.Lock()
        self._reload_lock = asyncio.Lock()
        self._backup_loaded = False
        self.offline_mode_enabled = True
        self._report_the_health_of_the_running_opa()
        self._follow_the_base_data()
        self._env_id = ENV_ID
        self._port = port
        self.after_the_answer: Callable[[], None] = lambda: None
        self.start_opa()

    def start_opa(self, *, answers: bool = True) -> None:
        """Start an OPA process. It is empty, as OPA always is then, and may not answer yet."""
        self.opa_policies: dict[str, str] = {}
        self._server = opa_stand_in.server(self._port, self.opa_policies)
        threading.Thread(target=self._server.serve_forever, kwargs={"poll_interval": 0.01}).start()
        self._process = OPAProcess()
        self.opa_answers = answers
        self.opa_was_asked = asyncio.Event()
        # All that the client reads of the runner.
        self.engine_runner = SimpleNamespace(
            _process=self._process, _should_stop=None, health_check=self._health_check
        )

    async def _health_check(self) -> bool:
        answer = self.opa_answers
        self.opa_was_asked.set()
        self.after_the_answer()
        return answer

    def stop_opa(self) -> None:
        """End the OPA process, as a crash does."""
        self._process.end()
        self._server.shutdown()
        self._server.server_close()

    def restart_opa(self, *, answers: bool = True) -> None:
        """Replace the OPA process by a new one."""
        self.stop_opa()
        self.start_opa(answers=answers)

    async def is_reloaded_on_its_own(self) -> None:
        """Wait for the import into the running OPA process, which the PDP starts by itself."""
        while not self._is_reloaded():
            assert self._next_reload is not None
            await asyncio.shield(self._next_reload)

    async def is_ready(self) -> bool:
        """What OPAL's /ready answers."""
        ready = await self._is_ready()
        assert isinstance(ready, bool)
        return ready

    async def sync_policy(self, policies: dict[str, str], *, since: str | None = None) -> None:
        """Apply a policy bundle, as OPAL's policy updater does: a full one, or a change."""
        bundle = PolicyBundle(
            manifest=list(policies),
            hash="new",
            old_hash=since,
            data_modules=[],
            policy_modules=[
                RegoModule(path=path, package_name=path, rego=rego)
                for path, rego in policies.items()
            ],
        )
        store = self.policy_store
        async with store.transaction_context("new", TransactionType.policy) as transaction:
            await transaction.set_policies(bundle)

    async def sync_data(self, data: dict[str, Any]) -> None:
        """Ask for the base data, which is ``data``, and apply it."""
        config = await self.updater.get_policy_data_config()
        for entry in config.entries:
            await self.updater.update(entry, data)


class CutShortImports:
    """Stops OPA during each import for as long as ``left`` is not 0."""

    def __init__(self, pdp: PDP, monkeypatch: pytest.MonkeyPatch, left: int) -> None:
        self.left = left
        self.begun = 0
        original = OpaClient.full_import

        async def full_import(store: OpaClient, reader: Any) -> None:  # noqa: ANN401 - OPAL reads a file here
            self.begun += 1
            if self.left > 0:
                self.left -= 1
                await store.set_policy(policy_id="p0.rego", policy_code=POLICIES["p0.rego"])
                pdp.restart_opa()
                await asyncio.Event().wait()
            await original(store, reader)

        monkeypatch.setattr(OpaClient, "full_import", full_import)


class OrderedPDP(PDP):
    """A PDP whose updates wait for the reload, as they do in offline mode."""

    def __init__(self, backup: Path, port: int) -> None:
        super().__init__(backup, port)
        self.opal_server_connectivity_disabled = False
        self._updates_lock = asyncio.Lock()
        self._connectivity_lock = asyncio.Lock()
        self._enable_task = None
        self._updater_tasks = []
        self._waiting = asyncio.Event()
        self._apply_updates_after_the_reload()

    @override
    def _limit_the_import(self) -> None:
        self._waiting.set()
        super()._limit_the_import()

    async def is_held_back(self, *updates: asyncio.Task[Any]) -> bool:
        """Whether the updates wait, rather than end, whichever happens first."""
        waiting = asyncio.create_task(self._waiting.wait())
        await asyncio.wait({waiting, *updates}, return_when=asyncio.FIRST_COMPLETED)
        waiting.cancel()
        return not any(update.done() for update in updates)

    def shut_down(self) -> None:
        """Tell the engine runner to stop, as OPAL does before it stops the updaters."""
        stop = asyncio.Event()
        stop.set()
        self.engine_runner = SimpleNamespace(
            _process=self._process, _should_stop=stop, health_check=self._health_check
        )

    def data_syncs(self) -> int:
        """How many data updates count as successful."""
        state = self._opa_client._transaction_state  # noqa: SLF001 - OPAL's own count
        return int(state.transaction_data_statistics["successful"])

    async def repeated_sync(self) -> None:
        """Wait until the PDP does not ask the OPAL server again."""
        assert self._resync is not None
        await self._resync


class PausedImport:
    """Holds the next import after its first policy, until the test lets it go on."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.halfway = asyncio.Event()
        self.go_on = asyncio.Event()
        original = OpaClient.full_import

        async def full_import(store: OpaClient, reader: Any) -> None:  # noqa: ANN401 - OPAL reads a file here
            if not self.halfway.is_set():
                await store.set_policy(policy_id="p0.rego", policy_code=POLICIES["p0.rego"])
                self.halfway.set()
                await self.go_on.wait()
            await original(store, reader)

        monkeypatch.setattr(OpaClient, "full_import", full_import)


class RealPDP(LoadedStoreBackupClient):
    """OPAL's client with its engine runner, which starts and restarts OPA."""

    EXPORT_TASK = LoadedStoreBackupClient.periodically_backup_store.__name__

    def reloaded_opa(self) -> Process | None:
        """The OPA process that a backup was imported into, while it runs."""
        engine = self._running_engine()
        return engine if engine is self._reloaded_engine else None


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    assert isinstance(port, int)
    return port


@pytest.fixture
def backup(tmp_path: Path) -> Path:
    """The backup's path, in a directory that does not exist yet."""
    return tmp_path / "backup" / "policy_store_backup.json"


@pytest.fixture
def pdp(backup: Path) -> Iterator[PDP]:
    """A PDP whose OPA has just started for the first time."""
    running = PDP(backup, _free_port())
    yield running
    running.stop_opa()


@pytest.fixture
def ordered(backup: Path) -> Iterator[OrderedPDP]:
    """A PDP that loads the backup before the updates from the OPAL server."""
    running = OrderedPDP(backup, _free_port())
    yield running
    running.stop_opa()


@pytest.fixture
def logged() -> Iterator[list[str]]:
    """Every log line."""
    lines: list[str] = []
    sink = logger.add(lines.append, format="{level} {message}", level="INFO")
    yield lines
    logger.remove(sink)


def _write(backup: Path, content: object = BACKUP) -> bytes:
    backup.parent.mkdir(exist_ok=True)
    backup.write_text(content if isinstance(content, str) else json.dumps(content))
    return backup.read_bytes()


# ----------------------------------------------------------------------------- what is backed up


async def test_a_synced_store_is_backed_up(pdp: PDP, backup: Path) -> None:
    """The first backup makes the directory, and only its owner can read it."""
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    await pdp.sync_data(DATA)

    await pdp.backup_store()

    assert json.loads(backup.read_text()) == BACKUP
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600
    assert list(backup.parent.iterdir()) == [backup]


async def test_a_store_filled_from_the_backup_is_backed_up_with_its_updates(
    pdp: PDP, backup: Path
) -> None:
    """A policy update that arrives later does not wait for a data update, nor the reverse."""
    _write(backup)
    await pdp.load_store_from_backup()
    assert pdp.opa_policies == POLICIES
    await pdp.sync_policy({"new.rego": "package new"}, since="new")

    await pdp.backup_store()

    saved = json.loads(backup.read_text())
    assert saved == {**BACKUP, "policies": {**POLICIES, "new.rego": "package new"}}


# ------------------------------------------------------------------------ when the last one stays


async def _nothing(_pdp: PDP) -> None: ...


async def _only_a_policy(pdp: PDP) -> None:
    await pdp.sync_policy(POLICIES)


async def _only_data(pdp: PDP) -> None:
    await pdp.sync_data(DATA)


async def _only_a_change_of_the_data(pdp: PDP) -> None:
    await pdp.sync_policy(POLICIES)
    await pdp.updater.get_policy_data_config()
    await pdp.updater.update(_entry("http://opal/alice", "/users/alice"), {"roles": ["admin"]})


async def _a_policy_without_modules(pdp: PDP) -> None:
    await pdp.sync_policy({})
    await pdp.sync_data(DATA)


async def _no_opa(pdp: PDP) -> None:
    await pdp.sync_policy(POLICIES)
    await pdp.sync_data(DATA)
    pdp.stop_opa()


@pytest.mark.parametrize(
    "fill",
    [
        _nothing,
        _only_a_policy,
        _only_data,
        _only_a_change_of_the_data,
        _a_policy_without_modules,
        _no_opa,
    ],
)
async def test_a_store_that_may_not_be_whole_is_not_backed_up(
    pdp: PDP, backup: Path, logged: list[str], fill: Callable[[PDP], Any]
) -> None:
    """Whatever the last backup is, here one that failed to load, it is better than a part."""
    before = _write(backup, "not a backup")
    await pdp.load_store_from_backup()
    await fill(pdp)

    await pdp.backup_store()

    assert backup.read_bytes() == before
    assert list(backup.parent.iterdir()) == [backup]
    assert any(KEPT in line for line in logged)


async def test_an_empty_answer_for_the_data_does_not_replace_a_backup_that_has_some(
    pdp: PDP, backup: Path, logged: list[str]
) -> None:
    """Every environment has data, so an empty answer does not stand for it."""
    before = _write(backup)
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    await pdp.sync_data({})

    await pdp.backup_store()

    assert backup.read_bytes() == before
    assert any(f"OPA holds no data. {KEPT}" in line for line in logged)


@pytest.mark.parametrize("reloaded", [False, True], ids=["before-the-reload", "failed-reload"])
async def test_a_restarted_opa_is_not_backed_up_until_it_is_filled_again(
    pdp: PDP, backup: Path, *, reloaded: bool
) -> None:
    """What this OPA process got counts, and not what the last one did."""
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    await pdp.sync_data(DATA)
    await pdp.backup_store()
    before = backup.read_bytes()

    pdp.restart_opa(answers=reloaded)
    if reloaded:
        backup.rename(backup.with_suffix(".away"))
        await pdp.load_store_from_backup()
        backup.with_suffix(".away").rename(backup)
    # An update for a store that should have had the rest already.
    await pdp.sync_policy({"p0.rego": "package p0"}, since="new")
    await pdp.backup_store()
    assert backup.read_bytes() == before

    pdp.restart_opa()
    await pdp.load_store_from_backup()
    assert pdp.opa_policies == POLICIES
    await pdp.sync_policy({"new.rego": "package new"}, since="new")
    await pdp.backup_store()
    assert json.loads(backup.read_text())["policies"] == {**POLICIES, "new.rego": "package new"}


async def test_an_opa_that_restarts_during_the_export_is_not_backed_up(
    pdp: PDP, backup: Path, logged: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The policies then come from an OPA that was not reloaded."""
    before = _write(backup)
    await pdp.load_store_from_backup()

    async def a_part(_store: OpaClient) -> dict[str, str]:
        pdp.restart_opa()
        return {"p0.rego": "package p0"}

    monkeypatch.setattr(OpaClient, "get_policies", a_part)
    await pdp.backup_store()

    assert backup.read_bytes() == before
    assert any(f"OPA stopped. {KEPT}" in line for line in logged)


async def test_an_import_that_fails_midway_does_not_count(
    pdp: PDP, backup: Path, logged: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """OPA then holds only some of the policies, so the last backup stays."""
    before = _write(backup)

    async def cut_short(store: OpaClient, _reader: object) -> None:
        await store.set_policy(policy_id="p0.rego", policy_code="package p0")
        raise TimeoutError

    monkeypatch.setattr(OpaClient, "full_import", cut_short)
    await pdp.load_store_from_backup()
    await pdp.backup_store()

    assert not await pdp.is_ready()
    assert backup.read_bytes() == before
    assert any("Failed to import the policy store backup" in line for line in logged)


# ------------------------------------------------- one import for each OPA process, in this order


async def test_an_export_during_the_import_is_skipped(
    pdp: PDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OPA then holds only one of the policies."""
    before = _write(backup)
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    await pdp.sync_data(DATA)
    pdp.restart_opa()
    paused = PausedImport(monkeypatch)
    reload = asyncio.create_task(pdp.load_store_from_backup())
    await paused.halfway.wait()
    file = backup.stat().st_ino

    await pdp.backup_store()
    assert pdp.opa_policies == {"p0.rego": "package p0"}
    assert (backup.stat().st_ino, backup.read_bytes()) == (file, before)

    paused.go_on.set()
    await reload
    await pdp.backup_store()
    assert backup.stat().st_ino != file
    assert json.loads(backup.read_text()) == BACKUP


async def test_an_import_ends_with_its_opa_process(
    pdp: PDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It writes nothing to the next one, and what it would have recorded is not recorded."""
    _write(backup)
    await pdp.load_store_from_backup()
    pdp.restart_opa()
    paused = PausedImport(monkeypatch)
    of_the_stopped_opa = asyncio.create_task(pdp.load_store_from_backup())
    await paused.halfway.wait()

    pdp.restart_opa()
    await pdp.load_store_from_backup()
    assert pdp.opa_policies == POLICIES
    new = {"new.rego": "package new"}
    await pdp.sync_policy(new)
    paused.go_on.set()
    await of_the_stopped_opa
    await pdp.backup_store()

    assert pdp.opa_policies == new
    assert json.loads(backup.read_text()) == {**BACKUP, "policies": new}


async def test_a_start_goes_on_when_the_next_opa_process_has_the_backup(
    pdp: PDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """What counts is the OPA process that runs when the start goes on."""
    _write(backup)
    paused = PausedImport(monkeypatch)
    start = asyncio.create_task(pdp.load_store_from_backup())
    await paused.halfway.wait()

    pdp.restart_opa()
    reload = asyncio.create_task(pdp.load_store_from_backup())
    await start

    assert await pdp.is_ready()
    assert pdp.opa_policies == POLICIES
    await reload


async def test_the_import_waits_until_opa_answers(pdp: PDP, backup: Path) -> None:
    """Whoever asks for it, also when that was about a process that has stopped since."""
    _write(backup)
    await pdp.load_store_from_backup()
    pdp.restart_opa(answers=False)
    reload = asyncio.create_task(pdp.load_store_from_backup())
    await pdp.opa_was_asked.wait()
    assert pdp.opa_policies == {}
    assert not await pdp.is_ready()

    pdp.opa_answers = True
    await reload

    assert pdp.opa_policies == POLICIES
    assert await pdp.is_ready()


async def test_an_opa_that_stops_right_before_the_import_does_not_get_it(
    pdp: PDP, backup: Path, logged: list[str]
) -> None:
    """Nor does that count against the backup, however often it happens."""
    _write(backup)
    await pdp.load_store_from_backup()
    left = 4

    def stop() -> None:
        nonlocal left
        if left > 0:
            left -= 1
            pdp.restart_opa()

    pdp.after_the_answer = stop
    pdp.restart_opa()
    await pdp.load_store_from_backup()

    assert left == 0
    assert pdp.opa_policies == POLICIES
    assert sum("Importing the policy store backup" in line for line in logged) == 2


async def test_each_opa_process_is_reloaded_without_being_asked(pdp: PDP, backup: Path) -> None:
    """The PDP does it for every process that follows."""
    _write(backup)
    await pdp.load_store_from_backup()
    for _ in range(2):
        pdp.restart_opa()
        await pdp.is_reloaded_on_its_own()
        assert pdp.opa_policies == POLICIES


async def test_a_backup_that_opa_stops_on_three_times_counts_as_missing(
    pdp: PDP, backup: Path, logged: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """The start goes on to sync with the OPAL server, and the next backup is imported again."""
    _write(backup)
    imports = CutShortImports(pdp, monkeypatch, left=10)

    await pdp.load_store_from_backup()

    assert imports.begun == 3
    assert pdp.opa_policies == {}
    assert not await pdp.is_ready()
    assert not await pdp.policy_store.is_healthy()
    assert any("ERROR" in x and "its last 3 imports were cut short" in x for x in logged)
    assert sum("OPA stopped while it was reloaded" in x for x in logged) == 3

    new = {"new.rego": "package new"}
    await pdp.sync_policy(new)
    await pdp.sync_data(DATA)
    assert await pdp.is_ready()
    await pdp.backup_store()
    assert json.loads(backup.read_text())["policies"] == new

    imports.left = 2
    pdp.restart_opa()
    await pdp.load_store_from_backup()
    assert pdp.opa_policies == new


async def test_only_imports_in_a_row_count_against_the_backup(
    pdp: PDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OPA can also stop for a reason of its own."""
    _write(backup)
    imports = CutShortImports(pdp, monkeypatch, left=0)
    for _ in range(3):
        imports.left = 2
        await pdp.load_store_from_backup()
        assert pdp.opa_policies == POLICIES
        pdp.restart_opa()
    assert imports.begun == 9


async def test_a_restarted_opa_without_a_policy_is_not_ready(pdp: PDP) -> None:
    """The PDP is ready while the OPA process that runs has both a policy and data."""
    await pdp.load_store_from_backup()
    assert not await pdp.is_ready()
    for _ in range(2):
        await pdp.sync_policy(POLICIES)
        await pdp.sync_data(DATA)
        assert await pdp.is_ready()
        assert await pdp.policy_store.is_healthy()

        pdp.restart_opa()
        await pdp.is_reloaded_on_its_own()
        assert not await pdp.is_ready()
        assert not await pdp.policy_store.is_healthy()
        await pdp.sync_data(DATA)
        assert not await pdp.is_ready()


async def test_without_offline_mode_the_pdp_is_ready_once_it_synced(pdp: PDP) -> None:
    """Nothing is reloaded then."""
    pdp.offline_mode_enabled = False
    assert not await pdp.is_ready()
    await pdp.sync_policy(POLICIES)
    await pdp.sync_data(DATA)
    assert await pdp.is_ready()


async def test_a_restarted_opa_starts_with_no_data_of_the_last_one(
    pdp: PDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With nothing imported, and split data, which no write replaces whole, a key can go away."""
    monkeypatch.setattr(opal_client_config, "SPLIT_ROOT_DATA", True)
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    await pdp.sync_data({**DATA, "gone": {"at": "the source"}})

    pdp.restart_opa()
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    await pdp.sync_data(DATA)
    await pdp.backup_store()

    assert json.loads(backup.read_text()) == BACKUP


@pytest.mark.parametrize("usable", [True, False], ids=["backup", "no-backup"])
async def test_the_first_policy_update_of_a_restarted_opa_is_a_complete_one(
    pdp: PDP, backup: Path, *, usable: bool
) -> None:
    """The policy version of the last process does not apply to this one."""
    if usable:
        _write(backup)
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    assert await pdp.policy_store.get_policy_version() == "new"

    pdp.restart_opa()
    await pdp.load_store_from_backup()

    assert await pdp.policy_store.get_policy_version() is None


async def test_the_import_keeps_one_copy_of_the_backup_in_memory(
    pdp: PDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A parsed backup takes several times the size of its text."""

    class Parsed(dict[str, Any]):
        """A dict that a weak reference can point to."""

    _write(backup)
    checked: list[weakref.ref[Parsed]] = []
    alive: list[bool] = []

    def parse_backup(text: str) -> dict[str, Any]:
        parsed = Parsed(json.loads(text))
        checked.append(weakref.ref(parsed))
        return parsed

    async def full_import(_store: OpaClient, reader: Any) -> None:  # noqa: ANN401 - OPAL reads a file here
        assert json.loads(await reader.read()) == BACKUP
        alive.extend(ref() is not None for ref in checked)

    monkeypatch.setattr(offline_store, "_parse_backup", parse_backup)
    monkeypatch.setattr(OpaClient, "full_import", full_import)
    await pdp.load_store_from_backup()

    assert await pdp.is_ready()
    assert alive == [False]


# ----------------------------------------------------------------- what counts as the base data


CUSTOM = "http://custom/data"


@pytest.mark.parametrize("split", [False, True], ids=["whole", "split"])
@pytest.mark.parametrize(
    ("base", "stored", "synced"),
    [
        pytest.param([_entry()], [_entry()], True, id="root"),
        pytest.param([_entry(path="/")], [_entry(path="/")], True, id="root-as-a-slash"),
        pytest.param([_entry()], [], False, id="nothing"),
        pytest.param([_entry()], [_entry(CUSTOM, "/users")], False, id="change"),
        pytest.param(
            [_entry()], [_entry("http://opal/base", "/users")], False, id="change-from-the-source"
        ),
        # A custom source adds to the root, and may be out of order.
        pytest.param([_entry(), _entry(CUSTOM, "/c")], [_entry()], True, id="custom-source-fails"),
        pytest.param(
            [_entry(), _entry(CUSTOM, "/c")], [_entry(CUSTOM, "/c")], False, id="root-fails"
        ),
        pytest.param([_entry(), _entry(CUSTOM)], [_entry(CUSTOM)], False, id="one-of-two-roots"),
        pytest.param([_entry(), _entry(CUSTOM)], [_entry(), _entry(CUSTOM)], True, id="two-roots"),
        pytest.param(
            [_entry(path="/a"), _entry(path="/b")], [_entry(path="/a")], False, id="part-of-no-root"
        ),
        pytest.param(
            [_entry(path="/a"), _entry(path="/b")],
            [_entry(path="/b"), _entry(path="/a")],
            True,
            id="no-root",
        ),
        pytest.param(
            [_entry(), DataSourceEntry(url=CUSTOM, topics=["another"])],
            [_entry()],
            True,
            id="not-for-this-pdp",
        ),
        pytest.param([], [_entry(CUSTOM, "/users")], False, id="no-sources"),
    ],
)
async def test_only_the_base_data_counts_as_a_data_sync(
    pdp: PDP,
    backup: Path,
    monkeypatch: pytest.MonkeyPatch,
    base: list[DataSourceEntry],
    stored: list[DataSourceEntry],
    *,
    synced: bool,
    split: bool,
) -> None:
    """The PDP is ready with it, and the backup may be replaced."""
    monkeypatch.setattr(opal_client_config, "SPLIT_ROOT_DATA", split)
    pdp.updater.base = base
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    await pdp.updater.get_policy_data_config()
    for entry in stored:
        await pdp.updater.update(entry, DATA)

    assert await pdp.is_ready() is synced
    await pdp.backup_store()
    assert backup.exists() is synced


@pytest.mark.parametrize("split", [False, True], ids=["whole", "split"])
async def test_an_environment_without_data_counts_as_synced(
    pdp: PDP, backup: Path, monkeypatch: pytest.MonkeyPatch, *, split: bool
) -> None:
    """Its base data is there, and holds nothing."""
    monkeypatch.setattr(opal_client_config, "SPLIT_ROOT_DATA", split)
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    await pdp.sync_data({})

    await pdp.backup_store()
    assert json.loads(backup.read_text()) == {**BACKUP, "data": {}}


class Clock:
    """The time that the PDP reads, which a test moves on."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        """The time now, in seconds."""
        return self.now


@pytest.fixture
def clock(monkeypatch: pytest.MonkeyPatch) -> Clock:
    """The time, from 0 on."""
    moved = Clock()
    monkeypatch.setattr(offline_store, "_now", moved)
    return moved


@pytest.mark.parametrize("split", [False, True], ids=["whole", "split"])
async def test_the_backup_waits_for_the_data_that_other_sources_add(
    pdp: PDP,
    backup: Path,
    logged: list[str],
    clock: Clock,
    monkeypatch: pytest.MonkeyPatch,
    *,
    split: bool,
) -> None:
    """The root's data replaces it, and comes first. A source that stays down waits 15 minutes."""
    monkeypatch.setattr(opal_client_config, "SPLIT_ROOT_DATA", split)
    root, added = _entry(), _entry(CUSTOM, "/c")
    pdp.updater.base = [root, added]
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    await pdp.updater.get_policy_data_config()
    await pdp.updater.update(root, DATA)
    await pdp.updater.update(added, {"v": 1})
    await pdp.backup_store()
    whole = backup.read_bytes()
    assert json.loads(whole)["data"] == {**DATA, "c": {"v": 1}}

    # The source of /c is down. Root writes that follow do not make it wait longer.
    await pdp.updater.update(root, NEW_DATA)
    await pdp.backup_store()
    clock.now = 600
    await pdp.updater.update(root, NEW_DATA)
    clock.now = 899
    await pdp.backup_store()
    assert backup.read_bytes() == whole
    kept = "the data of /c has not come again since the root path was written. The last backup "
    assert sum(kept in line for line in logged) == 2

    clock.now = 900
    await pdp.backup_store()
    left = {"c": {"v": 1}} if split else {}  # split data leaves the rest of the root as it is
    assert json.loads(backup.read_text())["data"] == {**NEW_DATA, **left}
    assert any("Backing up the policy store without the data of /c" in line for line in logged)

    await pdp.updater.update(added, {"v": 2})
    await pdp.backup_store()
    assert json.loads(backup.read_text())["data"] == {**NEW_DATA, "c": {"v": 2}}


async def test_without_a_backup_to_keep_the_data_that_other_sources_add_is_not_waited_for(
    pdp: PDP, backup: Path, logged: list[str]
) -> None:
    """A backup without it is better than none, and the PDP logs what it lacks."""
    root, added = _entry(), _entry(CUSTOM, "/c")
    pdp.updater.base = [root, added]
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    await pdp.updater.get_policy_data_config()
    await pdp.updater.update(root, DATA)

    await pdp.backup_store()

    assert json.loads(backup.read_text()) == BACKUP
    assert any("Backing up the policy store without the data of /c" in line for line in logged)


@pytest.mark.parametrize("during", [False, True], ids=["after-the-write", "during-the-write"])
async def test_the_base_data_counts_for_the_opa_that_got_all_of_it(
    pdp: PDP, monkeypatch: pytest.MonkeyPatch, *, during: bool
) -> None:
    """And not for the process that replaces it."""

    async def restart_first(_store: OpaClient) -> dict[str, str]:
        monkeypatch.undo()
        pdp.restart_opa()
        return {}

    await pdp.load_store_from_backup()
    if during:
        monkeypatch.setattr(OpaClient, "_get_auth_headers", restart_first)
    await pdp.sync_data(DATA)
    if not during:
        pdp.restart_opa()
    await pdp.is_reloaded_on_its_own()
    await pdp.sync_policy(POLICIES)
    assert not await pdp.is_ready()

    await pdp.sync_data(DATA)
    assert await pdp.is_ready()
    # A new connection asks for it again. Until it comes, OPA has what it had.
    await pdp.updater.get_policy_data_config()
    assert await pdp.is_ready()


# --------------------------------------------------------------------- the order on a restart

NEW_POLICIES = {"p0.rego": "package p0\n\nnew = true"}
NEW_DATA = {"users": {"bob": {"roles": ["viewer"]}}}


async def _restarted_with_a_paused_import(
    pdp: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[PausedImport, asyncio.Task[None]]:
    _write(backup)
    await pdp.load_store_from_backup()
    await pdp.sync_policy(POLICIES)
    await pdp.sync_data(DATA)
    pdp.restart_opa()
    paused = PausedImport(monkeypatch)
    reload = asyncio.create_task(pdp.load_store_from_backup())
    await paused.halfway.wait()
    return paused, reload


async def test_updates_wait_for_the_import(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Each update comes after the import, however long that takes."""
    paused, reload = await _restarted_with_a_paused_import(ordered, backup, monkeypatch)
    policy = asyncio.create_task(ordered.sync_policy(NEW_POLICIES))
    data = asyncio.create_task(ordered.sync_data(NEW_DATA))
    assert await ordered.is_held_back(policy, data)

    paused.go_on.set()
    await asyncio.gather(reload, policy, data)
    await ordered.backup_store()

    assert ordered.opa_policies == NEW_POLICIES
    new = {"env_id": ENV_ID, "policies": NEW_POLICIES, "data": NEW_DATA}
    assert json.loads(backup.read_text()) == new


async def test_updates_wait_from_the_moment_opa_stops(ordered: OrderedPDP, backup: Path) -> None:
    """The backup is the first thing that the next process gets."""
    _write(backup)
    await ordered.load_store_from_backup()
    ordered.stop_opa()
    data = asyncio.create_task(ordered.sync_data(NEW_DATA))
    assert await ordered.is_held_back(data)

    ordered.start_opa()
    await ordered.load_store_from_backup()
    await data
    await ordered.backup_store()

    assert json.loads(backup.read_text()) == {**BACKUP, "data": NEW_DATA}


async def test_updates_that_waited_are_applied_in_the_order_they_came(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Also when a later one is the first to look whether the reload is over."""
    paused, reload = await _restarted_with_a_paused_import(ordered, backup, monkeypatch)
    applied: list[int] = []
    # OPAL's data updater writes one update at a time to a path.
    of_the_path = HierarchicalLock()

    async def update(number: int) -> None:
        transaction = ordered.policy_store.transaction_context(str(number), TransactionType.data)
        async with transaction as store, of_the_path.lock("/"):
            await store.set_policy_data({"users": {"number": number}})
            applied.append(number)

    monkeypatch.setattr(offline_store, "_POLL_SECONDS", 0.3)
    first = asyncio.create_task(update(0))
    assert await ordered.is_held_back(first)
    monkeypatch.setattr(offline_store, "_POLL_SECONDS", 0)
    later = [asyncio.create_task(update(number)) for number in range(1, 5)]
    paused.go_on.set()
    await asyncio.gather(reload, first, *later)
    await ordered.backup_store()

    assert applied == list(range(5))
    assert json.loads(backup.read_text())["data"] == {"users": {"number": 4}}


@pytest.mark.parametrize("content", [None, "not a backup"], ids=["no-backup", "damaged"])
async def test_a_restart_without_a_usable_backup_still_syncs(
    ordered: OrderedPDP, backup: Path, content: str | None
) -> None:
    """The updates wait for the end of the reload, not for its success."""
    await ordered.load_store_from_backup()
    ordered.restart_opa(answers=False)
    if content is not None:
        _write(backup, content)
    policy = asyncio.create_task(ordered.sync_policy(NEW_POLICIES))
    assert await ordered.is_held_back(policy)

    ordered.opa_answers = True
    await policy
    await ordered.sync_data(NEW_DATA)
    await ordered.backup_store()

    new = {"env_id": ENV_ID, "policies": NEW_POLICIES, "data": NEW_DATA}
    assert json.loads(backup.read_text()) == new


async def test_an_import_that_hangs_is_given_up_for_an_update(
    ordered: OrderedPDP, backup: Path, logged: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """What the import still had to write does not come after the update either."""
    paused, reload = await _restarted_with_a_paused_import(ordered, backup, monkeypatch)
    monkeypatch.setattr(offline_store, "_IMPORT_LIMIT_SECONDS", 0)
    before = backup.read_bytes()

    await ordered.sync_policy(NEW_POLICIES)
    paused.go_on.set()
    await reload
    assert ordered.opa_policies == NEW_POLICIES
    await ordered.backup_store()
    assert backup.read_bytes() == before

    await ordered.sync_data(NEW_DATA)
    await ordered.backup_store()
    assert json.loads(backup.read_text())["data"] == NEW_DATA
    assert any("import of the policy store backup did not end within 0" in x for x in logged)


@pytest.mark.parametrize("update", ["data", "change-of-the-policy"])
async def test_an_update_with_nothing_to_write_yet_does_not_cut_the_import_short(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch, update: str
) -> None:
    """A data update fetches its data once it began, and a change of a lost version is dropped."""
    paused, reload = await _restarted_with_a_paused_import(ordered, backup, monkeypatch)
    monkeypatch.setattr(offline_store, "_IMPORT_LIMIT_SECONDS", 0)
    if update == "data":
        waiting = asyncio.create_task(ordered.sync_data(NEW_DATA))
    else:
        waiting = asyncio.create_task(ordered.sync_policy(NEW_POLICIES, since="new"))
    assert await ordered.is_held_back(waiting)

    paused.go_on.set()
    await reload
    assert ordered.opa_policies == POLICIES
    assert await ordered.is_ready()
    if update == "data":
        await waiting
        await ordered.backup_store()
        assert json.loads(backup.read_text()) == {**BACKUP, "data": NEW_DATA}
    else:
        with pytest.raises(UpdateDroppedError, match="does not have"):
            await waiting


async def test_an_import_that_hangs_is_given_up_for_data_that_was_fetched(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The data update began before OPA restarted, and has its data when it waits."""
    _write(backup)
    await ordered.load_store_from_backup()
    paused = PausedImport(monkeypatch)
    transaction = ordered.policy_store.transaction_context("data", TransactionType.data)
    async with transaction as store:
        ordered.restart_opa()
        reload = asyncio.create_task(ordered.load_store_from_backup())
        await paused.halfway.wait()
        monkeypatch.setattr(offline_store, "_IMPORT_LIMIT_SECONDS", 0)
        # It does not wait for the paused import to go on.
        await asyncio.wait_for(ordered.updater.write(_entry(), NEW_DATA, store), timeout=10)

    paused.go_on.set()
    await reload
    assert ordered.opa_policies == {"p0.rego": POLICIES["p0.rego"]}
    assert not await ordered.is_ready()


async def test_updates_wait_for_an_opa_that_takes_long_to_start(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the import has a limit, and it did not begin."""
    monkeypatch.setattr(offline_store, "_IMPORT_LIMIT_SECONDS", 0)
    _write(backup)
    await ordered.load_store_from_backup()
    ordered.restart_opa(answers=False)
    update = {"users": {"bob": {}}}
    data = asyncio.create_task(ordered.sync_data(update))
    assert await ordered.is_held_back(data)
    await ordered.opa_was_asked.wait()
    assert not data.done()

    monkeypatch.undo()
    ordered.opa_answers = True
    await data
    await ordered.backup_store()
    assert json.loads(backup.read_text()) == {**BACKUP, "data": update}


@pytest.mark.parametrize("stopped", ["connection", "pdp"])
async def test_updates_do_not_wait_when_the_updaters_are_stopped(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch, stopped: str
) -> None:
    """They end as stopped tasks do, however many. A new connection fetches everything again."""
    paused, reload = await _restarted_with_a_paused_import(ordered, backup, monkeypatch)
    data = [asyncio.create_task(ordered.sync_data(NEW_DATA)) for _ in range(300)]
    assert await ordered.is_held_back(*data)

    if stopped == "connection":
        ordered.opal_server_connectivity_disabled = True
    else:
        ordered.shut_down()
    await asyncio.wait(data)
    assert all(update.cancelled() for update in data)
    with pytest.raises(UpdateDroppedError, match="was stopped"):
        await ordered.sync_policy(NEW_POLICIES)

    paused.go_on.set()
    await reload
    assert ordered.opa_policies == POLICIES


async def test_a_change_of_a_version_that_opa_lost_is_dropped(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It was fetched before OPA stopped. The reload is followed by a complete update."""
    paused, reload = await _restarted_with_a_paused_import(ordered, backup, monkeypatch)
    change = asyncio.create_task(ordered.sync_policy(NEW_POLICIES, since="new"))
    assert await ordered.is_held_back(change)
    paused.go_on.set()
    await reload
    with pytest.raises(UpdateDroppedError, match="does not have"):
        await change
    assert ordered.opa_policies == POLICIES

    await ordered.sync_policy(NEW_POLICIES)
    assert ordered.opa_policies == NEW_POLICIES
    more = {"more.rego": "package more"}
    await ordered.sync_policy(more, since="new")
    assert ordered.opa_policies == {**NEW_POLICIES, **more}


async def test_a_policy_that_opa_lost_a_part_of_does_not_count(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Nor does the rest of it reach the next process."""
    _write(backup)
    await ordered.load_store_from_backup()
    original = OpaClient.set_policy

    async def reload_after_the_first(store: OpaClient, *args: object, **kwargs: object) -> None:
        await original(store, *args, **kwargs)
        if kwargs["policy_id"] == "a.rego":
            ordered.restart_opa()
            await ordered.is_reloaded_on_its_own()

    monkeypatch.setattr(OpaClient, "set_policy", reload_after_the_first)
    with pytest.raises(UpdateDroppedError, match="while it was written"):
        await ordered.sync_policy({"a.rego": "package a", "b.rego": "package b"})

    await ordered.is_reloaded_on_its_own()
    assert ordered.opa_policies == POLICIES
    assert await ordered.policy_store.get_policy_version() is None


async def test_an_export_during_a_policy_update_waits_for_all_of_it(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """OPAL writes a bundle module by module, and deletes the modules of the last version last."""
    await ordered.load_store_from_backup()
    await ordered.sync_policy(POLICIES)
    await ordered.sync_data(DATA)
    halfway, go_on = asyncio.Event(), asyncio.Event()
    set_policy = OpaClient.set_policy

    async def pause_after_the_first(store: OpaClient, *args: object, **kwargs: object) -> None:
        await set_policy(store, *args, **kwargs)
        if kwargs["policy_id"] == "a.rego":
            halfway.set()
            await go_on.wait()

    async def what_opa_holds_now(_store: OpaClient) -> dict[str, str]:
        return dict(ordered.opa_policies)

    monkeypatch.setattr(OpaClient, "set_policy", pause_after_the_first)
    monkeypatch.setattr(OpaClient, "get_policies", what_opa_holds_now)
    new = {"a.rego": "package a", "b.rego": "package b"}
    update = asyncio.create_task(ordered.sync_policy(new))
    await halfway.wait()
    assert ordered.opa_policies == {**POLICIES, "a.rego": "package a"}

    export = asyncio.create_task(ordered.backup_store())
    go_on.set()
    await asyncio.gather(update, export)

    assert ordered.opa_policies == new
    assert json.loads(backup.read_text()) == {**BACKUP, "policies": new}


async def test_a_policy_update_that_failed_midway_is_not_backed_up(
    ordered: OrderedPDP, backup: Path, logged: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """OPA then holds a part of the new version beside the last one, until an update succeeds."""
    await ordered.load_store_from_backup()
    await ordered.sync_policy(POLICIES)
    await ordered.sync_data(DATA)
    await ordered.backup_store()
    before = backup.read_bytes()
    set_policy = OpaClient.set_policy

    async def fail_on_the_second(store: OpaClient, *args: object, **kwargs: object) -> None:
        if kwargs["policy_id"] == "b.rego":
            msg = "OPA rejected the module"
            raise RuntimeError(msg)
        await set_policy(store, *args, **kwargs)

    monkeypatch.setattr(OpaClient, "set_policy", fail_on_the_second)
    new = {"a.rego": "package a", "b.rego": "package b"}
    with pytest.raises(RuntimeError, match="rejected"):
        await ordered.sync_policy(new)
    assert ordered.opa_policies == {**POLICIES, "a.rego": "package a"}

    await ordered.backup_store()
    assert backup.read_bytes() == before
    assert any(f"a policy update that failed. {KEPT[:-1]} until" in line for line in logged)

    monkeypatch.undo()
    await ordered.sync_policy(new)
    await ordered.backup_store()
    assert json.loads(backup.read_text()) == {**BACKUP, "policies": new}


WRITES = pytest.mark.parametrize("write", ["whole", "split", "change"])


def _new_data(write: str, monkeypatch: pytest.MonkeyPatch) -> tuple[DataSourceEntry, JsonableValue]:
    """NEW_DATA, as a whole, as a write for each of its keys, or as a change of DATA."""
    monkeypatch.setattr(opal_client_config, "SPLIT_ROOT_DATA", write == "split")
    if write != "change":
        return _entry(), NEW_DATA
    changes = [
        JSONPatchAction(op="remove", path="/alice"),
        JSONPatchAction(op="add", path="/bob", value=NEW_DATA["users"]["bob"]),
    ]
    return _entry(path="/users", save_method="PATCH"), changes


@WRITES
async def test_a_data_update_that_opa_stops_during_does_not_count(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch, write: str
) -> None:
    """Nor does the next process get it, which starts with the backup."""
    _write(backup)
    await ordered.load_store_from_backup()
    entry, data = _new_data(write, monkeypatch)
    if write == "split":
        assert isinstance(data, dict)
        data = {**data, "more": {}}

    async def restart_first(_store: OpaClient) -> dict[str, str]:
        monkeypatch.undo()
        ordered.restart_opa()
        await ordered.is_reloaded_on_its_own()
        return {}

    monkeypatch.setattr(OpaClient, "_get_auth_headers", restart_first)
    with pytest.raises(UpdateDroppedError, match="while it was written"):
        await ordered.updater.update(entry, data)

    assert ordered.data_syncs() == 0
    await ordered.is_reloaded_on_its_own()
    await ordered.backup_store()
    assert json.loads(backup.read_text()) == BACKUP


@WRITES
async def test_a_data_update_that_began_before_a_restart_is_written_after_the_reload(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch, write: str
) -> None:
    """Its data is fetched within the transaction, which can take longer than a restart."""
    _write(backup)
    await ordered.load_store_from_backup()
    entry, data = _new_data(write, monkeypatch)
    transaction = ordered.policy_store.transaction_context("data", TransactionType.data)
    async with transaction as store:
        ordered.restart_opa(answers=False)
        written = asyncio.create_task(ordered.updater.write(entry, data, store))
        assert await ordered.is_held_back(written)
        ordered.opa_answers = True
        await written

    assert ordered.data_syncs() == 1
    await ordered.backup_store()
    assert json.loads(backup.read_text()) == {**BACKUP, "data": NEW_DATA}


async def test_a_policy_that_could_not_be_fetched_is_recorded_at_once(
    ordered: OrderedPDP,
) -> None:
    """It has nothing to write, so it must not make a long import end."""
    no_hash: Any = None
    async with ordered.policy_store.transaction_context(no_hash, TransactionType.policy):
        assert not ordered.opa_policies


class Updaters:
    """OPAL's two updaters. The OPAL server answers their requests for everything from one on."""

    def __init__(self, pdp: OrderedPDP, *, answered_from: int) -> None:
        self._pdp = pdp
        self._answered_from = answered_from
        self._policy_update_queue = asyncio.Queue[object]()
        self._tasks = SimpleNamespace(_tasks=set())
        self.policy_requests: list[bool] = []
        self.policy_fetches = 0
        self.data_requests = 0
        self.asked = asyncio.Event()
        # Set to hold the next fetch until the test lets it go on.
        self.hold: asyncio.Event | None = None
        both: Any = self
        pdp.policy_updater = pdp.data_updater = both
        pdp._count_the_fetches_under_way()  # noqa: SLF001 - as the PDP does with OPAL's updaters

    async def _held(self) -> None:
        hold, self.hold = self.hold, None
        if hold is not None:
            await hold.wait()

    def is_syncing(self, *, underway: bool) -> None:
        """Have a request for the policy and a data update that did not end yet, or neither."""
        self._policy_update_queue = asyncio.Queue()
        self._tasks = SimpleNamespace(_tasks={"an update"} if underway else set())
        if underway:
            self._policy_update_queue.put_nowait("a request")

    async def trigger_update_policy(self, *, force_full_update: bool) -> None:
        """Ask for the policy, which is fetched at once."""
        self.policy_requests.append(force_full_update)
        await self.update_policy(None, force_full_update)

    async def update_policy(self, directories: object, force_full_update: bool) -> None:  # noqa: FBT001 - OPAL's signature
        """Fetch the policy, as OPAL does once it took a request off its queue."""
        assert directories is None
        assert force_full_update
        self.policy_fetches += 1
        await self._held()
        if self.policy_fetches >= self._answered_from:
            await self._pdp.sync_policy(NEW_POLICIES)

    async def get_base_policy_data(self, *, data_fetch_reason: str) -> None:
        """Ask for the data: first for the list of the data sources, and then for their data."""
        assert data_fetch_reason
        self.data_requests += 1
        self.asked.set()
        await self._held()
        if self.data_requests < self._answered_from:
            raise ConnectionError
        await self._pdp.sync_data(NEW_DATA)

    async def stop(self) -> None:
        """Stop nothing: the requests are answered at once."""

    def reset(self) -> None:
        """Get ready for a new connection."""


@pytest.fixture
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """The waits of a second or more, which take no time."""
    long: list[float] = []
    original = asyncio.sleep

    async def sleep(seconds: float) -> None:
        if seconds >= 1:
            long.append(seconds)
            seconds = 0
        await original(seconds)

    monkeypatch.setattr(asyncio, "sleep", sleep)
    return long


@pytest.mark.parametrize("pick", [min, max])
async def test_the_sync_after_a_reload_is_repeated_until_opa_has_everything(
    ordered: OrderedPDP,
    backup: Path,
    waits: list[float],
    monkeypatch: pytest.MonkeyPatch,
    pick: Callable[[float, float], float],
) -> None:
    """The policy as a complete one, and less and less often, at moments that differ by PDP."""
    monkeypatch.setattr(offline_store, "_RANDOM", SimpleNamespace(uniform=pick))
    _write(backup)
    server = Updaters(ordered, answered_from=8)

    await ordered.load_store_from_backup()
    await ordered.repeated_sync()

    assert server.policy_requests == [True] * 8
    assert server.data_requests == 8
    share = pick(0.5, 1.5)
    assert waits == [share * wait for wait in (10, 20, 40, 80, 160, 300, 300, 300, 300)]
    assert ordered.opa_policies == NEW_POLICIES


async def test_a_sync_that_is_under_way_is_not_asked_for_again(
    ordered: OrderedPDP, backup: Path, waits: list[float]
) -> None:
    """A large one can take longer than the wait."""
    _write(backup)
    server = Updaters(ordered, answered_from=1)
    server.is_syncing(underway=True)
    await ordered.load_store_from_backup()
    await _until(lambda: len(waits) > 3)
    assert server.policy_requests == []
    assert server.data_requests == 0

    server.is_syncing(underway=False)
    await ordered.repeated_sync()
    assert server.policy_requests == [True]
    assert server.data_requests == 1


@pytest.mark.parametrize("fetch", ["policy", "data"])
async def test_a_fetch_that_is_under_way_is_not_asked_for_again(
    ordered: OrderedPDP, backup: Path, waits: list[float], fetch: str
) -> None:
    """Also once OPAL took the request off its queue, or while it waits for the data sources."""
    _write(backup)
    server = Updaters(ordered, answered_from=1)
    server.hold = asyncio.Event()
    held = server.hold
    if fetch == "policy":
        first = asyncio.create_task(server.update_policy(None, force_full_update=True))
    else:
        first = asyncio.create_task(server.get_base_policy_data(data_fetch_reason="initial load"))
    await ordered.load_store_from_backup()
    await _until(lambda: len(waits) > 3)

    assert server.policy_requests == ([] if fetch == "policy" else [True])
    assert server.data_requests == 1
    held.set()
    await first
    await ordered.repeated_sync()
    assert ordered.opa_policies == NEW_POLICIES
    assert server.policy_fetches == 1


@pytest.mark.parametrize("stopped", ["connection", "pdp"])
@pytest.mark.usefixtures("waits")
async def test_the_sync_is_not_repeated_once_the_updaters_are_stopped(
    ordered: OrderedPDP, backup: Path, monkeypatch: pytest.MonkeyPatch, stopped: str
) -> None:
    """With a new connection it begins again."""

    async def started(_client: OpalClient, *, shutdown_on_failure: bool) -> None:
        assert not shutdown_on_failure

    monkeypatch.setattr(OpalClient, "_start_updaters", started)
    _write(backup)
    server = Updaters(ordered, answered_from=sys.maxsize)
    await ordered.load_store_from_backup()
    await server.asked.wait()

    if stopped == "pdp":
        ordered.shut_down()
        await ordered.repeated_sync()
        return
    await ordered.disable_opal_server_connectivity()
    with pytest.raises(asyncio.CancelledError):
        await ordered.repeated_sync()
    server.asked.clear()
    await ordered.enable_opal_server_connectivity()
    await server.asked.wait()


async def test_without_the_updaters_nothing_is_asked_for(
    ordered: OrderedPDP, backup: Path, waits: list[float]
) -> None:
    """The PDP can run without either."""
    _write(backup)
    ordered.policy_updater = ordered.data_updater = None
    await ordered.load_store_from_backup()
    await ordered.repeated_sync()
    assert len(waits) == 1


async def test_a_change_of_the_data_does_not_end_the_repeated_sync(
    ordered: OrderedPDP, backup: Path, waits: list[float]
) -> None:
    """It is not the base data."""
    _write(backup)
    server = Updaters(ordered, answered_from=3)
    await ordered.load_store_from_backup()
    await ordered.updater.get_policy_data_config()
    await ordered.updater.update(_entry("http://opal/bob", "/users/bob"), {"roles": []})

    await ordered.repeated_sync()

    assert server.data_requests == 3
    assert len(waits) == 4


# ---------------------------------------------------------------------- without a policy updater


@pytest.mark.parametrize(
    ("last", "saved"),
    [
        pytest.param(None, {**BACKUP, "policies": {}}, id="no-backup"),
        pytest.param({"policies": {}, "data": {}}, {**BACKUP, "policies": {}}, id="no-policy"),
        pytest.param(BACKUP, BACKUP, id="a-policy"),
    ],
)
async def test_without_a_policy_updater_the_data_is_backed_up(
    pdp: PDP, backup: Path, last: object, saved: object
) -> None:
    """Nothing gives OPA a policy then, so it may lack one, but not lose the one it had."""
    pdp.policy_updater = None
    await pdp.load_store_from_backup()
    if last is not None:
        _write(backup, last)
    await pdp.sync_data(DATA)

    await pdp.backup_store()

    assert json.loads(backup.read_text()) == saved


# ----------------------------------------------------------------------------- a backup it ignores


@pytest.mark.parametrize(
    ("content", "reason"),
    [
        pytest.param('{"policies": {"p.re', "is damaged", id="truncated"),
        pytest.param("", "is damaged", id="empty-file"),
        pytest.param([], "is damaged", id="list"),
        pytest.param({"policies": POLICIES}, "is damaged", id="no-data"),
        pytest.param({"policies": None, "data": {}}, "is damaged", id="null-policies"),
        pytest.param({**BACKUP, "env_id": 1}, "is damaged", id="env-id-of-another-type"),
        pytest.param({"policies": {}, "data": DATA}, "holds no policy", id="no-policies"),
    ],
)
async def test_an_unusable_backup_is_reported_and_counts_as_missing(
    pdp: PDP, backup: Path, logged: list[str], content: object, reason: str
) -> None:
    """The PDP does not call itself ready on it."""
    _write(backup, content)

    await pdp.load_store_from_backup()

    assert not await pdp.is_ready()
    assert pdp.opa_policies == {}
    assert any(f"ERROR The policy store backup at {backup} {reason}." in line for line in logged)


# ------------------------------------------------------- a backup belongs to one environment


async def test_a_backup_of_another_environment_counts_as_missing_until_the_next_full_sync(
    pdp: PDP, backup: Path, logged: list[str]
) -> None:
    """The PDP starts as it would without a backup, and the other one stays until it has its own."""
    before = _write(backup, {**BACKUP, "env_id": OTHER_ENV_ID})

    await pdp.load_store_from_backup()
    await pdp.backup_store()

    assert not await pdp.is_ready()
    assert pdp.opa_policies == {}
    assert backup.read_bytes() == before
    assert any(f"{backup} belongs to another environment." in line for line in logged)

    await pdp.sync_policy({"new.rego": "package new"})
    await pdp.sync_data({})
    await pdp.backup_store()

    new = {"env_id": ENV_ID, "policies": {"new.rego": "package new"}, "data": {}}
    assert json.loads(backup.read_text()) == new


@pytest.mark.parametrize("record", [{}, {"env_id": None}], ids=["none", "null"])
async def test_a_backup_without_a_record_is_used_and_gets_one_after_a_full_sync(
    pdp: PDP, backup: Path, record: dict[str, None]
) -> None:
    """Once a full sync replaced what came from it, the environment is known."""
    _write(backup, {"policies": POLICIES, "data": DATA, **record})

    await pdp.load_store_from_backup()
    assert pdp.opa_policies == POLICIES
    await pdp.sync_policy(POLICIES)
    await pdp.backup_store()
    assert json.loads(backup.read_text()) == {**BACKUP, "env_id": None}

    await pdp.sync_data(DATA)
    await pdp.backup_store()
    assert json.loads(backup.read_text()) == BACKUP


async def test_opal_itself_can_import_a_backup_with_a_record(pdp: PDP, backup: Path) -> None:
    """So can a PDP that goes back to an earlier version, which uses OPAL's client as it is."""
    _write(backup)

    await OpalClient.load_store_from_backup(pdp)

    pdp.offline_mode_enabled = False  # so that OPAL itself says whether it is ready
    assert await pdp.is_ready()
    assert pdp.opa_policies == POLICIES


# ------------------------------------------------------------------------------- a failed export


async def test_a_failed_export_leaves_the_last_backup_and_no_partial_file(
    pdp: PDP, backup: Path, logged: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """A full volume must not stay full because of the export that did not fit."""
    before = _write(backup)
    await pdp.load_store_from_backup()
    old = backup.with_name("tmpab_12xyz.json.tmp")
    old.touch()
    os.utime(old, (0, 0))

    def disk_full(_fd: int) -> None:
        raise OSError

    monkeypatch.setattr(os, "fsync", disk_full)
    await pdp.backup_store()

    assert backup.read_bytes() == before
    assert list(backup.parent.iterdir()) == [backup]
    assert any(f"Failed to back up the policy store. {KEPT}" in line for line in logged)


async def test_partial_files_of_a_killed_pdp_are_deleted_at_startup(pdp: PDP, backup: Path) -> None:
    """Also when no export follows, and only those that nobody writes to any more."""
    _write(backup)
    left = backup.with_name(f"{backup.name}.ab_12xyz.tmp")
    in_use = backup.with_name(f"{backup.name}.cd_34uvw.tmp")
    left.touch()
    os.utime(left, (0, 0))
    in_use.touch()

    await pdp.load_store_from_backup()

    assert set(backup.parent.iterdir()) == {backup, in_use}


# ------------------------------------------------------------------------- a crash, for real


async def _until(condition: Callable[[], bool]) -> None:
    for _ in range(4000):
        if condition():
            return
        await asyncio.sleep(0.005)
    pytest.fail("OPA or its backup did not get there within 20 seconds")


def _runs(task: asyncio.Task[Any], name: str) -> bool:
    running: object = getattr(task.get_coro(), "__name__", None)
    return running == name


async def _cancel(tasks: Iterable[asyncio.Task[Any]]) -> None:
    """End what is left of the tasks, with the connections that they hold."""
    left = list(tasks)
    for task in left:
        task.cancel()
    await asyncio.gather(*left, return_exceptions=True)


async def test_the_backup_stays_whole_while_opa_crashes_and_restarts(
    tmp_path: Path, backup: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The exports go on all the while."""
    port = _free_port()
    opa = tmp_path / "opa"
    opa.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{opa_stand_in.__file__}" "$@"\n')
    opa.chmod(0o755)
    settings = {
        "POLICY_STORE_URL": f"http://127.0.0.1:{port}",
        "INLINE_OPA_ENABLED": True,
        "INLINE_OPA_EXEC_PATH": str(opa),
        "INLINE_OPA_CONFIG": OpaServerOptions(addr=f"127.0.0.1:{port}"),
        "OFFLINE_MODE_ENABLED": True,
        "DEFAULT_OPAL_SERVER_CONNECTIVITY_DISABLED": True,
        "STORE_BACKUP_PATH": str(backup),
        "STORE_BACKUP_INTERVAL": 0.01,
    }
    for name, value in settings.items():
        monkeypatch.setattr(opal_client_config, name, value)
    # It removes every loguru handler.
    monkeypatch.setattr("opal_client.client.configure_logs", lambda: None)
    _write(backup)
    client = RealPDP(env_id=ENV_ID, data_topics=["policy_data"])
    # With offline mode on, the updates from the OPAL server wait for the reload.
    assert {"transaction_context", "set_policies"} <= vars(client.policy_store).keys()
    seen: list[dict[str, Any]] = []

    def watch(condition: Callable[[], bool]) -> Callable[[], bool]:
        def check() -> bool:
            seen.append(json.loads(backup.read_text()))
            return condition()

        return check

    def exported_since(inode: int) -> bool:
        return backup.stat().st_ino != inode

    others = asyncio.all_tasks()
    start = asyncio.create_task(client.start_client_background_tasks())
    try:
        await _until(lambda: client.reloaded_opa() is not None)
        first = client.reloaded_opa()
        assert first is not None
        await _until(watch(partial(exported_since, backup.stat().st_ino)))
        os.kill(first.pid, signal.SIGKILL)
        await _until(watch(lambda: client.reloaded_opa() not in {None, first}))
        await _until(watch(partial(exported_since, backup.stat().st_ino)))
    finally:
        await _cancel(task for task in asyncio.all_tasks() if _runs(task, client.EXPORT_TASK))
        await client.stop_client_background_tasks()
        await start
        await _cancel(asyncio.all_tasks() - others)

    assert all(backup == BACKUP for backup in seen)
