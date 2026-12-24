import asyncio
import json
import time
from asyncio.subprocess import Process
from collections import Counter
from collections.abc import Awaitable, Callable, Coroutine, Iterable
from contextlib import suppress
from functools import partial
from pathlib import Path
from random import SystemRandom
from types import CoroutineType
from typing import TYPE_CHECKING, Any, NamedTuple, cast, override

from opal_client.client import OpalClient
from opal_client.policy_store.base_policy_store_client import (
    BasePolicyStoreClient,
    PolicyStoreTransactionContextManager,
)
from opal_client.policy_store.opa_client import OpaStaticDataCache
from opal_common.logger import logger
from opal_common.schemas.data import DataSourceConfig, DataSourceEntry, JsonableValue
from opal_common.schemas.policy import PolicyBundle
from opal_common.schemas.store import TransactionType

from horizon.startup.atomic_file import remove_stale_temp_files, write_owner_only_file_atomically

if TYPE_CHECKING:
    from opal_client.policy_store.opa_client import OpaClient

_ENV_ID = "env_id"

# How often to look whether OPA is up.
_POLL_SECONDS = 0.1

# OPA can stop during an import for a reason of its own, but hardly this often in a row.
_MAX_IMPORTS_CUT_SHORT = 3

# How long an import may still take once an update from the OPAL server waits for it with something
# to write. Most imports take seconds. Without such an update, OPA has as long as the health check
# allows. The README and values.yaml say so.
_IMPORT_LIMIT_SECONDS = 60.0

# How long the last backup is kept, at most, while the data that other sources add to the root path
# has not come again since the root path was written. A source that stays down does not hold the
# backup back for longer.
_ADDED_DATA_WAIT_SECONDS = 900.0

# How long to wait before asking the OPAL server again for what OPA lacks. It doubles each time.
_FIRST_RESYNC_SECONDS = 10.0
_LAST_RESYNC_SECONDS = 300.0
_RANDOM = SystemRandom()


class UpdateDroppedError(Exception):
    """An update from the OPAL server was not applied. A complete one takes its place."""


class _Source(NamedTuple):
    """Where a part of the data comes from, and the path in OPA that it fills."""

    url: str
    path: str

    @classmethod
    def of(cls, entry: DataSourceEntry) -> "_Source":
        return cls(entry.url, f"/{(entry.dst_path or '').strip('/')}")


def _now() -> float:
    return time.monotonic()


def _sources_of_the_data(
    config: DataSourceConfig, topics: Iterable[str]
) -> tuple[set[_Source], set[_Source]]:
    """The sources that fill OPA, and those that add to the root path that the first ones fill.

    The first are the sources of the root path, or all when there is none. They are the base data.
    The others only add to the root, and one of them can be out of order for long.
    """
    sources = {
        _Source.of(entry)
        for entry in config.entries
        if entry.save_method == "PUT" and not set(entry.topics).isdisjoint(topics)
    }
    roots = {source for source in sources if source.path == "/"}
    return (roots, sources - roots) if roots else (sources, set())


class _CheckedBackup:
    """Hands full_import() the text that was checked, once, and does not hold on to it."""

    def __init__(self, text: str, env_id: str | None) -> None:
        self._text = text
        self.env_id = env_id

    async def read(self) -> str:
        text, self._text = self._text, ""
        return text


class _DataUpdateAfterReload(PolicyStoreTransactionContextManager):
    """A data update from the OPAL server, which begins once ``wait`` returns.

    It fetches its data only after that.
    """

    def __init__(
        self,
        store: BasePolicyStoreClient,
        transaction_id: str,
        transaction_type: str,
        wait: Callable[[], Awaitable[object]],
    ) -> None:
        super().__init__(store, transaction_id, transaction_type)
        self._wait = wait

    @override
    async def __aenter__(self) -> PolicyStoreTransactionContextManager:
        try:
            await self._wait()
        except UpdateDroppedError as e:
            # A task of its own, which ends as any other task that is stopped.
            raise asyncio.CancelledError from e
        await super().__aenter__()
        return self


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
    _import_limit: asyncio.Timeout | None = None
    # How many updates wait for the reload with something to write.
    _writes_waiting = 0
    _resync: asyncio.Task[None] | None = None
    # The OPA process that a policy update began to write to and did not finish. It may hold some
    # modules of the new version beside those of the last one.
    _unfinished_policy: Process | None = None
    # The sources that add to the root path, those whose data did not come again since the root
    # path was written to the running OPA, and since when some of them have been missing.
    _added_sources: frozenset[_Source] = frozenset()
    _added_data_missing: frozenset[_Source] = frozenset()
    _added_data_missing_since: float | None = None

    def __init__(
        self, *, env_id: str | None, shard_id: str | None = None, data_topics: list[str]
    ) -> None:
        """Build OPAL's client for a PDP of the environment ``env_id``."""
        self._env_id = env_id
        self._reload_lock = asyncio.Lock()
        self._updates_lock = asyncio.Lock()
        # Each source of the base data, and the OPA process that got it last.
        self._base_data: dict[_Source, Process | None] = {}
        super().__init__(shard_id=shard_id, data_topics=data_topics)
        if self.offline_mode_enabled:
            self._report_the_health_of_the_running_opa()
            self._follow_the_base_data()
            self._apply_updates_after_the_reload()
            self._count_the_fetches_under_way()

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
            base, added = _sources_of_the_data(config, updater._data_topics)  # noqa: SLF001 - with the scope that OPAL adds
            self._base_data = {source: self._base_data.get(source) for source in base}
            self._added_sources = frozenset(added)
            self._expect_the_added_data(self._added_data_missing & added)
            return config

        async def store_data_of_an_entry(
            entry: DataSourceEntry,
            result: JsonableValue,
            store_transaction: PolicyStoreTransactionContextManager,
        ) -> None:
            engine = self._running_engine()
            await store_fetched_data(entry, result, store_transaction)
            source = _Source.of(entry)
            if engine is not self._running_engine():
                return
            if source in self._base_data:
                self._base_data[source] = engine
            if entry.save_method != "PUT":
                return
            if source.path == "/":
                # It replaces what the other sources added, and OPAL writes theirs after it.
                self._expect_the_added_data(self._added_sources)
            else:
                self._expect_the_added_data(self._added_data_missing - {source})

        updater.get_policy_data_config = get_config_of_the_base_data
        updater._store_fetched_data = store_data_of_an_entry  # noqa: SLF001

    def _expect_the_added_data(self, missing: Iterable[_Source]) -> None:
        """Record the sources whose data the running OPA lacks since the root path was written."""
        missing = frozenset(missing)
        if not missing:
            self._added_data_missing_since = None
        elif not self._added_data_missing:
            self._added_data_missing_since = _now()
        self._added_data_missing = missing

    async def _reload(self, engine: Process) -> None:
        syncs = self._successful_policy_syncs()
        # Neither the policy version nor the data of the last process apply to this one, which
        # starts empty. The export reads the data from this copy.
        store = self._opa_client
        store._policy_version = None  # noqa: SLF001
        if store._policy_data_cache is not None:  # noqa: SLF001
            store._policy_data_cache = OpaStaticDataCache()  # noqa: SLF001
        self._expect_the_added_data(())
        imported = None
        with suppress(UpdateDroppedError):
            imported = await self._while_running(engine, self._import_within_the_limit())
        if self._running_engine() is not engine:
            logger.warning("OPA stopped while it was reloaded. Its next process is reloaded again.")
            return
        self._policy_syncs_at_reload = syncs
        self._backup_loaded = imported is not None
        self._imported_env_id = None if imported is None else imported.env_id
        self._reloaded_engine = engine
        self._next_reload = asyncio.create_task(self._reload_after(engine))
        self._repeat_the_sync()

    async def _reload_after(self, engine: Process) -> None:
        """Reload the process that follows ``engine``, however long that one takes to start."""
        await engine.wait()
        await self.load_store_from_backup()

    async def _while_running[T](self, engine: Process, work: Coroutine[Any, Any, T]) -> T:
        """Do ``work``, which writes to OPA, but stop when the OPA process does.

        The next process gets the backup first, and nothing that was meant for this one.
        """
        working = asyncio.create_task(work)
        stopped = asyncio.create_task(engine.wait())
        try:
            await asyncio.wait({working, stopped}, return_when=asyncio.FIRST_COMPLETED)
        finally:
            working.cancel()
            stopped.cancel()
            await asyncio.gather(working, stopped, return_exceptions=True)
        if working.cancelled():
            msg = "OPA stopped while it was written"
            raise UpdateDroppedError(msg)
        return working.result()

    def _count_the_fetches_under_way(self) -> None:
        """Count the fetches of the whole policy and of the base data, whoever asked for them.

        OPAL takes a request for the policy off its queue before it fetches the policy, and a data
        update is a task only once the list of the data sources came.
        """
        self._fetches_under_way = Counter[str]()
        if self.policy_updater is not None:
            policy = self.policy_updater
            policy.update_policy = self._counted("policy", policy.update_policy)
        if self.data_updater is not None:
            data = self.data_updater
            data.get_base_policy_data = self._counted("data", data.get_base_policy_data)

    def _counted[**P, T](
        self, fetch: str, call: Callable[P, Awaitable[T]]
    ) -> Callable[P, CoroutineType[Any, Any, T]]:
        async def counted(*args: P.args, **kwargs: P.kwargs) -> T:
            self._fetches_under_way[fetch] += 1
            try:
                return await call(*args, **kwargs)
            finally:
                self._fetches_under_way[fetch] -= 1

        return counted

    def _apply_updates_after_the_reload(self) -> None:
        """Keep one order for each OPA process: its reload, and then the updates, as they came.

        Each data update is a transaction of the policy store, and waits for the reload when it
        begins. A policy update has its bundle when it begins, and waits when it writes it. Each
        write waits too, as OPA can have restarted since. The reload is no transaction, so it waits
        for nothing here.
        """
        store = self._opa_client
        transaction_context, set_policies = store.transaction_context, store.set_policies

        def after_the_reload(
            transaction_id: str, transaction_type: str
        ) -> PolicyStoreTransactionContextManager:
            if transaction_type == TransactionType.policy:
                return transaction_context(transaction_id, transaction_type)
            wait = partial(self._wait_for_reload, with_a_write=False)
            return _DataUpdateAfterReload(store, transaction_id, transaction_type, wait)

        async def set_policies_of_this_version(
            bundle: PolicyBundle, transaction_id: str | None = None
        ) -> None:
            # A change of a version is dropped after a reload, which forgets the version, so it
            # does not cut the import short.
            engine = await self._wait_for_reload(with_a_write=bundle.old_hash is None)
            if bundle.old_hash not in {None, await store.get_policy_version()}:
                msg = "It changes a version of the policy that OPA does not have"
                raise UpdateDroppedError(msg)

            async def write_all_of_it() -> None:
                await set_policies(bundle, transaction_id)
                # In the step that releases OPAL's lock, so that an export that waits for it
                # already sees the update as finished.
                self._unfinished_policy = None

            self._unfinished_policy = engine
            await self._while_running(engine, write_all_of_it())

        store.transaction_context = after_the_reload
        store.set_policies = set_policies_of_this_version
        updater = self.data_updater
        if updater is None:
            return
        store_fetched_data = updater._store_fetched_data  # noqa: SLF001 - all writes of one entry

        async def store_into_one_opa(
            entry: DataSourceEntry,
            result: JsonableValue,
            store_transaction: PolicyStoreTransactionContextManager,
        ) -> None:
            # OPA can have restarted during the fetch.
            engine = await self._wait_for_reload(with_a_write=True)
            await self._while_running(engine, store_fetched_data(entry, result, store_transaction))

        updater._store_fetched_data = store_into_one_opa  # noqa: SLF001

    async def _wait_for_reload(self, *, with_a_write: bool) -> Process:
        """Return the running OPA process, once it was reloaded.

        ``with_a_write`` says whether the update has something to write, which is newer than the
        backup. That limits the import. An update that is still to fetch its data does not: it may
        have nothing to write when the import is over.
        """
        self._writes_waiting += int(with_a_write)
        try:
            async with self._updates_lock:  # it lets the updates through in the order they came
                while True:
                    engine = self._running_engine()
                    if engine is not None and engine is self._reloaded_engine:
                        return engine
                    if self._is_stopping() or self.opal_server_connectivity_disabled:
                        msg = "OPA or the connection to the OPAL server was stopped"
                        raise UpdateDroppedError(msg)
                    self._limit_the_import()
                    await asyncio.sleep(_POLL_SECONDS)
        finally:
            self._writes_waiting -= int(with_a_write)

    def _limit_the_import(self) -> None:
        """Let the import go on for _IMPORT_LIMIT_SECONDS more, once a write waits for it."""
        limit = self._import_limit
        if self._writes_waiting and limit is not None and limit.when() is None:
            limit.reschedule(asyncio.get_running_loop().time() + _IMPORT_LIMIT_SECONDS)

    async def _import_within_the_limit(self) -> _CheckedBackup | None:
        try:
            async with asyncio.timeout(None) as self._import_limit:
                return await self._import_backup(Path(self.store_backup_path))
        except TimeoutError:
            logger.error(
                "The import of the policy store backup did not end within {seconds} seconds. The "
                "updates from the OPAL server go on without it.",
                seconds=_IMPORT_LIMIT_SECONDS,
            )
            return None
        finally:
            self._import_limit = None

    @override
    async def _start_updaters(self, shutdown_on_failure: bool = True) -> None:
        if self.offline_mode_enabled:
            self._repeat_the_sync()
        await super()._start_updaters(shutdown_on_failure=shutdown_on_failure)

    def _repeat_the_sync(self) -> None:
        if self._resync is not None:
            self._resync.cancel()
        self._resync = asyncio.create_task(self._sync_until_complete())

    async def _sync_until_complete(self) -> None:
        """Ask the OPAL server for the whole policy and data until OPA got both."""
        delay = _FIRST_RESYNC_SECONDS
        while True:
            # Not all the PDPs that lost the server together ask at the same moment.
            await asyncio.sleep(delay * _RANDOM.uniform(0.5, 1.5))
            delay = min(2 * delay, _LAST_RESYNC_SECONDS)
            if (
                not self._is_reloaded()  # the next reload is followed by a task like this one
                or self._is_stopping()
                or self.opal_server_connectivity_disabled
                or not await self._ask_for_what_opa_lacks()
            ):
                return

    async def _ask_for_what_opa_lacks(self) -> bool:
        """Say whether OPA lacks something, and ask for it, unless an update is on its way."""
        policy, data = self.policy_updater, self.data_updater
        lacks_policy = policy is not None and await self._opa_client.get_policy_version() is None
        lacks_data = not self._has_the_base_data()
        if lacks_policy or lacks_data:
            logger.info("OPA still lacks a policy or data from the OPAL server. Asking again.")
        if policy is not None and lacks_policy:
            asked = not policy._policy_update_queue.empty()  # noqa: SLF001
            if not asked and not self._fetches_under_way["policy"]:
                await policy.trigger_update_policy(force_full_update=True)
        if data is not None and lacks_data:
            updating = bool(data._tasks._tasks)  # noqa: SLF001
            if not updating and not self._fetches_under_way["data"]:
                with suppress(Exception):  # OPAL logs it
                    await data.get_base_policy_data(data_fetch_reason="repeated sync")
        return lacks_policy or lacks_data

    @override
    async def _stop_updaters(self) -> None:
        if self._resync is not None:
            self._resync.cancel()
            await asyncio.gather(self._resync, return_exceptions=True)
        await super()._stop_updaters()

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
        if await self._waits_for_the_added_data(path):
            return
        store = self._opa_client
        # OPAL writes a policy bundle module by module while it holds this lock, and deletes the
        # modules of the last version last. So the policy and the data are read between two
        # updates of the policy, and not in the middle of one.
        async with store._lock:  # noqa: SLF001
            if self._unfinished_policy is engine:
                logger.warning(
                    "Not backing up the policy store: OPA holds a part of a policy update that "
                    "failed. The last backup is kept until a policy update succeeds."
                )
                return
            policies = await store.get_policies() or {}
            if self._running_engine() is not engine:
                logger.warning(
                    "Not backing up the policy store: OPA stopped. The last backup is kept."
                )
                return
            # Not full_export(), which gives the two as one text.
            cache = store._policy_data_cache  # noqa: SLF001
            data = cache.get_data() if cache is not None else {}
            # In the same file as what it describes, so that the two cannot get out of step. What
            # came from a backup without a record gets one only once a full sync replaced it.
            known = self._imported_env_id == self._env_id or self._is_synced()
            backup = {_ENV_ID: self._env_id if known else None, "policies": policies, "data": data}
            # Serialized under the lock too, so that the data is what OPA held with this policy.
            text = json.dumps(backup, default=str)
        missing = await self._what_only_the_last_backup_holds(path, policies, has_data=bool(data))
        if missing is not None:
            logger.warning(
                "Not backing up the policy store: OPA holds no {missing}. The last backup is kept.",
                missing=missing,
            )
            return
        if self._added_data_missing:
            logger.warning(
                "Backing up the policy store without the data of {paths}, which has not come "
                "again since the root path was written.",
                paths=self._paths_of_the_missing_added_data(),
            )
        await asyncio.to_thread(_write_backup, path, text)
        self._imports_cut_short = 0  # this is another backup

    async def _waits_for_the_added_data(self, path: Path) -> bool:
        """Say whether to keep the last backup until the data that other sources add comes again.

        The root path's data replaced it in OPA, unless OPAL splits that data, and OPAL writes it
        after the root's. So a new backup could lose it, while that source is down for example.
        It waits _ADDED_DATA_WAIT_SECONDS at most, and only while there is a usable backup to keep.
        """
        since = self._added_data_missing_since
        if since is None or _now() - since >= _ADDED_DATA_WAIT_SECONDS:
            return False
        if await self._last_usable_backup(path) is None:
            return False
        logger.warning(
            "Not backing up the policy store: the data of {paths} has not come again since the "
            "root path was written. The last backup is kept, for {seconds:.0f} seconds at most.",
            paths=self._paths_of_the_missing_added_data(),
            seconds=_ADDED_DATA_WAIT_SECONDS,
        )
        return True

    def _paths_of_the_missing_added_data(self) -> str:
        return ", ".join(sorted({source.path for source in self._added_data_missing}))

    async def _last_usable_backup(self, path: Path) -> dict[str, Any] | None:
        try:
            last = _parse_backup(await asyncio.to_thread(path.read_text))
        except (OSError, ValueError):
            return None
        return last if last is not None and self._why_unusable(last) is None else None

    async def _what_only_the_last_backup_holds(
        self, path: Path, policies: dict[str, str], *, has_data: bool
    ) -> str | None:
        """Name what the new backup would lose: an environment always has a policy and data.

        So an empty policy or empty data never replaces a usable backup that has some. Without a
        policy updater OPA may hold no policy, as long as that backup has none either.
        """
        if not policies and self.policy_updater is not None:
            return "policies"
        if policies and has_data:
            return None
        last = await self._last_usable_backup(path)
        if last is None:
            return None
        if last["policies"] and not policies:
            return "policies"
        return "data" if last["data"] and not has_data else None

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
