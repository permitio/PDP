import asyncio
import json
from asyncio.subprocess import Process
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple, cast, override

from opal_client.client import OpalClient
from opal_client.policy_store.base_policy_store_client import PolicyStoreTransactionContextManager
from opal_common.logger import logger
from opal_common.schemas.data import DataSourceConfig, DataSourceEntry, JsonableValue

from horizon.startup.atomic_file import remove_stale_temp_files, write_owner_only_file_atomically

if TYPE_CHECKING:
    from opal_client.policy_store.opa_client import OpaClient

_ENV_ID = "env_id"

# How often to look whether OPA is up.
_POLL_SECONDS = 0.1

# OPA can stop during an import for a reason of its own, but hardly this often in a row.
_MAX_IMPORTS_CUT_SHORT = 3


class _Source(NamedTuple):
    """Where a part of the data comes from, and the path in OPA that it fills."""

    url: str
    path: str

    @classmethod
    def of(cls, entry: DataSourceEntry) -> "_Source":
        return cls(entry.url, f"/{(entry.dst_path or '').strip('/')}")


def _sources_of_the_base_data(config: DataSourceConfig, topics: Iterable[str]) -> set[_Source]:
    """The sources that fill OPA: those of the root path, or all when there is none.

    The others only add to the root, and one of them can be out of order for long.
    """
    sources = {
        _Source.of(entry)
        for entry in config.entries
        if entry.save_method == "PUT" and not set(entry.topics).isdisjoint(topics)
    }
    return {source for source in sources if source.path == "/"} or sources


class _CheckedBackup:
    """Hands full_import() the text that was checked, once, and does not hold on to it."""

    def __init__(self, text: str, env_id: str | None) -> None:
        self._text = text
        self.env_id = env_id

    async def read(self) -> str:
        text, self._text = self._text, ""
        return text


def _parse_backup(text: str) -> dict[str, Any] | None:
    """The backup that ``text`` holds, or None when it is not a whole one."""
    try:
        backup = json.loads(text)
    except ValueError:
        return None
    if not isinstance(backup, dict):
        return None
    whole = (
        isinstance(backup.get("policies"), dict)
        and isinstance(backup.get("data"), dict)
        and isinstance(backup.get(_ENV_ID), str | None)
    )
    return backup if whole else None


def _write_backup(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    remove_stale_temp_files(path)
    write_owner_only_file_atomically(path, text)


class LoadedStoreBackupClient(OpalClient):
    """OPAL's client for the PDP. Replaces the policy backup only with a complete policy store.

    An OPA process counts as filled once it has the backup, or the whole policy and the base data
    from the OPAL server. Only what a filled process holds is backed up.

    A backup belongs to one environment, whose ID is in it. full_import() ignores that key, so
    earlier PDP versions can still import the file.
    """

    # The OPA process that the last import was for, and the policy syncs there were when it began.
    _reloaded_engine: Process | None = None
    _policy_syncs_at_reload = 0
    _next_reload: asyncio.Task[None] | None = None
    # How many imports in a row were cut short, because OPA stopped for example.
    _imports_cut_short = 0
    # The environment recorded in the backup that was imported last.
    _imported_env_id: str | None = None

    def __init__(
        self, *, env_id: str | None, shard_id: str | None = None, data_topics: list[str]
    ) -> None:
        """Build OPAL's client for a PDP of the environment ``env_id``."""
        self._env_id = env_id
        self._reload_lock = asyncio.Lock()
        # Each source of the base data, and the OPA process that got it last.
        self._base_data: dict[_Source, Process | None] = {}
        super().__init__(shard_id=shard_id, data_topics=data_topics)
        if self.offline_mode_enabled:
            self._report_the_health_of_the_running_opa()
            self._follow_the_base_data()

    @override
    async def load_store_from_backup(self) -> None:
        """Import the backup into the running OPA, when there is a usable one.

        Each OPA process gets one import, once it answers. This returns when the process that runs
        then had its import, also when that is a later one, so that a start goes on from what the
        running OPA got.
        """
        while not self._is_reloaded() and not self._is_stopping():
            async with self._reload_lock:
                engine = self._running_engine()
                if (
                    engine is not None
                    and engine is not self._reloaded_engine
                    and await self._does_opa_answer()
                ):
                    await self._reload(engine)
                else:
                    await asyncio.sleep(_POLL_SECONDS)

    @override
    async def backup_store(self) -> None:
        """Replace the backup with what OPA holds, or keep it when that may not be everything."""
        async with self._backup_lock:
            try:
                await self._export(Path(self.store_backup_path))
            except Exception:  # noqa: BLE001 - best-effort: the PDP runs on with the last backup
                logger.exception("Failed to back up the policy store. The last backup is kept.")

    @override
    async def _is_ready(self) -> bool:
        """Whether the PDP has a policy and data, in the OPA that runs now."""
        ready: object = await super()._is_ready()
        return bool(ready) and (not self.offline_mode_enabled or self._is_running_opa_filled())

    def _report_the_health_of_the_running_opa(self) -> None:
        """Let /healthy answer 503, as after a start, while a restarted OPA holds nothing yet."""
        store = self._opa_client
        is_healthy = store.is_healthy

        async def is_healthy_and_filled() -> bool:
            return await is_healthy() and self._is_running_opa_filled()

        store.is_healthy = is_healthy_and_filled

    def _follow_the_base_data(self) -> None:
        """Know which OPA process got the base data: other updates change only a part of it."""
        updater = self.data_updater
        if updater is None:
            return
        get_config = updater.get_policy_data_config
        store_fetched_data = updater._store_fetched_data  # noqa: SLF001 - one call for each entry, also when it is split

        async def get_config_of_the_base_data(url: str | None = None) -> DataSourceConfig:
            config: DataSourceConfig = await get_config(url)  # ty: ignore[invalid-argument-type]  # OPAL's own default is None
            sources = _sources_of_the_base_data(config, updater._data_topics)  # noqa: SLF001 - with the scope that OPAL adds
            self._base_data = {source: self._base_data.get(source) for source in sources}
            return config

        async def store_data_of_an_entry(
            entry: DataSourceEntry,
            result: JsonableValue,
            store_transaction: PolicyStoreTransactionContextManager,
        ) -> None:
            engine = self._running_engine()
            await store_fetched_data(entry, result, store_transaction)
            if _Source.of(entry) in self._base_data and engine is self._running_engine():
                self._base_data[_Source.of(entry)] = engine

        updater.get_policy_data_config = get_config_of_the_base_data
        updater._store_fetched_data = store_data_of_an_entry  # noqa: SLF001

    async def _reload(self, engine: Process) -> None:
        syncs = self._successful_policy_syncs()
        # The policy version of the last process does not apply to this one.
        self._opa_client._policy_version = None  # noqa: SLF001
        imported = await self._import_while_running(engine)
        if self._running_engine() is not engine:
            logger.warning("OPA stopped while it was reloaded. Its next process is reloaded again.")
            return
        self._policy_syncs_at_reload = syncs
        self._backup_loaded = imported is not None
        self._imported_env_id = None if imported is None else imported.env_id
        self._reloaded_engine = engine
        self._next_reload = asyncio.create_task(self._reload_after(engine))

    async def _reload_after(self, engine: Process) -> None:
        """Reload the process that follows ``engine``, however long that one takes to start."""
        await engine.wait()
        await self.load_store_from_backup()

    async def _import_while_running(self, engine: Process) -> _CheckedBackup | None:
        """Import the backup, but stop when the OPA process does.

        The next process gets an import of its own, and nothing that was meant for this one.
        """
        importing = asyncio.create_task(self._import_backup(Path(self.store_backup_path)))
        stopped = asyncio.create_task(engine.wait())
        try:
            await asyncio.wait({importing, stopped}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            importing.cancel()
            stopped.cancel()
            await asyncio.gather(importing, stopped, return_exceptions=True)
        return None if importing.cancelled() else importing.result()

    async def _import_backup(self, path: Path) -> _CheckedBackup | None:
        await asyncio.to_thread(remove_stale_temp_files, path)
        if self._imports_cut_short >= _MAX_IMPORTS_CUT_SHORT:
            return self._reject_backup(
                path, f"was not imported: its last {self._imports_cut_short} imports were cut short"
            )
        backup = await self._read_backup(path)
        if backup is None:
            return None
        logger.info("Importing the policy store backup at {path}", path=path)
        try:
            await self.policy_store.full_import(backup)  # ty: ignore[invalid-argument-type]  # it only calls read()
        except asyncio.CancelledError:
            self._imports_cut_short += 1
            raise
        except Exception:  # noqa: BLE001 - the PDP can still sync with the OPAL server
            logger.exception("Failed to import the policy store backup")
            return None
        self._imports_cut_short = 0
        return backup

    async def _read_backup(self, path: Path) -> _CheckedBackup | None:
        """Only the text: full_import() parses it again, and a large backup would be there twice."""
        try:
            text = await asyncio.to_thread(path.read_text)
        except FileNotFoundError:
            logger.warning("There is no policy store backup at {path}", path=path)
            return None
        except (OSError, ValueError) as e:
            return self._reject_backup(path, f"cannot be read ({type(e).__name__})")
        backup = _parse_backup(text)
        if backup is None:
            return self._reject_backup(path, "is damaged")
        reason = self._why_unusable(backup)
        if reason is not None:
            return self._reject_backup(path, reason)
        return _CheckedBackup(text, env_id=backup.get(_ENV_ID))

    def _reject_backup(self, path: Path, reason: str) -> None:
        logger.error(
            "The policy store backup at {path} {reason}. It counts as missing; the next full sync "
            "with the OPAL server replaces it.",
            path=path,
            reason=reason,
        )

    def _why_unusable(self, backup: dict[str, Any]) -> str | None:
        # An environment always has a policy, so such a backup is not a whole one.
        if self.policy_updater is not None and not backup["policies"]:
            return "holds no policy"
        # A backup without a record of its environment is still used.
        if backup.get(_ENV_ID) not in {None, self._env_id}:
            return "belongs to another environment"
        return None

    async def _export(self, path: Path) -> None:
        engine = self._running_engine()
        if engine is None or not self._is_filled(engine):
            logger.warning(
                "Not backing up the policy store: OPA has neither a backup nor a full sync with "
                "the OPAL server since it started. The last backup is kept."
            )
            return
        policies = await self._opa_client.get_policies() or {}
        if self._running_engine() is not engine:
            logger.warning("Not backing up the policy store: OPA stopped. The last backup is kept.")
            return
        # Not full_export(), which gives the two as one text.
        cache = self._opa_client._policy_data_cache  # noqa: SLF001
        data = cache.get_data() if cache is not None else {}
        missing = await self._what_only_the_last_backup_holds(path, policies, data)
        if missing is not None:
            logger.warning(
                "Not backing up the policy store: OPA holds no {missing}. The last backup is kept.",
                missing=missing,
            )
            return
        # In the same file as what it describes, so that the two cannot get out of step. What came
        # from a backup without a record gets one only once a full sync replaced it.
        known = self._imported_env_id == self._env_id or self._is_synced()
        backup = {_ENV_ID: self._env_id if known else None, "policies": policies, "data": data}
        text = json.dumps(backup, default=str)
        await asyncio.to_thread(_write_backup, path, text)
        self._imports_cut_short = 0  # this is another backup

    async def _what_only_the_last_backup_holds(
        self, path: Path, policies: dict[str, str], data: dict[str, Any]
    ) -> str | None:
        """Name what the new backup would lose: an environment always has a policy and data.

        So an empty policy or empty data never replaces a usable backup that has some. Without a
        policy updater OPA may hold no policy, as long as that backup has none either.
        """
        if not policies and self.policy_updater is not None:
            return "policies"
        if policies and data:
            return None
        try:
            last = _parse_backup(await asyncio.to_thread(path.read_text))
        except (OSError, ValueError):
            return None
        if last is None or self._why_unusable(last) is not None:
            return None
        if last["policies"] and not policies:
            return "policies"
        return "data" if last["data"] and not data else None

    @property
    def _opa_client(self) -> "OpaClient":
        # Offline mode runs only with OPA as the policy store.
        return cast("OpaClient", self.policy_store)

    def _running_engine(self) -> Process | None:
        """The OPA process, or None while there is none. A restarted OPA is another process."""
        if not self.engine_runner:
            return None
        process = self.engine_runner._process  # noqa: SLF001 - the process that runs now
        return process if process is not None and process.returncode is None else None

    async def _does_opa_answer(self) -> bool:
        return bool(self.engine_runner) and await self.engine_runner.health_check()

    def _is_reloaded(self) -> bool:
        """Whether an OPA process is running, and its import is over."""
        engine = self._running_engine()
        return engine is not None and engine is self._reloaded_engine

    def _is_stopping(self) -> bool:
        """Whether OPA has stopped for good, because the PDP is shutting down."""
        if not self.engine_runner:
            return True
        stop = self.engine_runner._should_stop  # noqa: SLF001 - None until the runner starts
        return stop is not None and stop.is_set()

    def _is_running_opa_filled(self) -> bool:
        engine = self._running_engine()
        return engine is not None and self._is_filled(engine)

    def _is_filled(self, engine: Process) -> bool:
        """Whether a backup, or a full sync with the OPAL server, reached this OPA process."""
        return engine is self._reloaded_engine and (self._backup_loaded or self._is_synced())

    def _is_synced(self) -> bool:
        """Whether both updaters synced with the OPAL server since the last reload of OPA began."""
        return (
            self.policy_updater is None
            or self._successful_policy_syncs() > self._policy_syncs_at_reload
        ) and self._has_the_base_data()

    def _has_the_base_data(self) -> bool:
        """Whether the running OPA got all of it."""
        engine = self._running_engine()
        return self.data_updater is None or (
            engine is not None and set(self._base_data.values()) == {engine}
        )

    def _successful_policy_syncs(self) -> int:
        state = self._opa_client._transaction_state  # noqa: SLF001 - the number, to compare it with an earlier one
        return int(state.transaction_policy_statistics["successful"])
