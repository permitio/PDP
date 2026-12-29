"""The policy backup that OPAL writes for offline mode, with a real OPAL client (PER-22169).

``OpalClient.backup_store()`` catches every exception and only logs it, so a backup that breaks
never raises. Every assertion is therefore on the file on disk, never on whether the call raised.
The client is never started, so no OPA and no connection to the OPAL server.
"""

import json
from pathlib import Path
from typing import override

import pytest
from aiofiles.threadpool.text import AsyncTextIOWrapper
from loguru import logger
from opal_client.client import OpalClient
from opal_client.policy_store.mock_policy_store_client import MockPolicyStoreClient

EXPORT = {"policies": {"p.rego": "package p"}, "data": {"k": "v"}}


class ExportingPolicyStore(MockPolicyStoreClient):
    """Stands in for OPA: it exports a fixed policy, and takes no backup back."""

    @override
    async def full_export(self, writer: AsyncTextIOWrapper) -> None:
        """Write EXPORT, as OPAL's OPA client writes what OPA holds."""
        await writer.write(json.dumps(EXPORT))  # ty: ignore[missing-attribute]  # aiofiles adds the file's methods at run time

    @override
    async def full_import(self, reader: AsyncTextIOWrapper) -> None:
        """Refuse the backup, as OPA refuses a policy that it cannot compile."""
        del reader
        message = "the policy does not compile"
        raise ValueError(message)


def _offline_client(backup_path: Path) -> OpalClient:
    """An OPAL client in offline mode that keeps its backup at backup_path."""
    return OpalClient(
        policy_store=ExportingPolicyStore(),
        store_backup_path=str(backup_path),
        offline_mode_enabled=True,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("previous", [None, '{"stale": true}'], ids=["first", "replaces-one"])
async def test_a_backup_is_written_whole(tmp_path: Path, previous: str | None) -> None:
    """The file holds the whole export, and the temporary file it was written to is gone."""
    backup_path = tmp_path / "backup" / "opa_backup.json"
    if previous is not None:
        backup_path.parent.mkdir()
        backup_path.write_text(previous)

    await _offline_client(backup_path).backup_store()

    assert json.loads(backup_path.read_text()) == EXPORT
    assert [path.name for path in backup_path.parent.iterdir()] == [backup_path.name]


@pytest.mark.asyncio
async def test_no_backup_before_a_policy_is_loaded(tmp_path: Path) -> None:
    """OPA took neither the backup nor a policy yet: its empty state must not replace the file."""
    backup_path = tmp_path / "opa_backup.json"
    backup_path.write_text("the last good backup")
    client = _offline_client(backup_path)
    assert await client.load_store_from_backup() is False
    # Added after the client, which configures OPAL's logging and removes every sink.
    warnings: list[str] = []
    sink_id = logger.add(
        lambda message: warnings.append(message.record["message"]),
        level="WARNING",
        filter=lambda record: record["level"].name == "WARNING",
    )

    try:
        await client.backup_store()
    finally:
        logger.remove(sink_id)

    assert backup_path.read_text() == "the last good backup"
    assert [path.name for path in tmp_path.iterdir()] == [backup_path.name]
    assert [text for text in warnings if "not backing up the policy store" in text]
