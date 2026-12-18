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
from opal_client.policy_store.opa_client import OpaClient
from opal_common.logger import logger
from opal_common.schemas.data import DataSourceConfig, DataSourceEntry, JsonableValue
from opal_common.schemas.policy import PolicyBundle, RegoModule
from opal_common.schemas.store import TransactionType

from horizon import offline_store
from horizon.offline_store import LoadedStoreBackupClient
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

    async def sync_policy(self, policies: dict[str, str], *, full: bool = True) -> None:
        """Apply a policy bundle, as OPAL's policy updater does: a full one, or a change."""
        bundle = PolicyBundle(
            manifest=list(policies),
            hash="new",
            old_hash=None if full else "old",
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
    await pdp.sync_policy({"new.rego": "package new"}, full=False)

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
    await pdp.sync_policy({"p0.rego": "package p0"}, full=False)
    await pdp.backup_store()
    assert backup.read_bytes() == before

    pdp.restart_opa()
    await pdp.load_store_from_backup()
    assert pdp.opa_policies == POLICIES
    await pdp.sync_policy({"new.rego": "package new"}, full=False)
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
