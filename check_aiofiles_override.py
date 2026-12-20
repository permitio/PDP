"""Build-time check for the aiofiles override in pyproject.toml's [tool.uv] (PER-16234).

The Dockerfile's Python dependency layer bind-mounts and runs this as its last step, so it sees
exactly what ships. It fails the image build if:

1. opal-client is no longer the version EXPECTED_OPAL_CLIENT names. uv's override-dependencies
   replaces opal-client's aiofiles<1 outright, so a bumped opal-client would keep the overridden
   aiofiles whatever it declares.
   Re-evaluate the override first; this check goes away with it (see the exit note next to
   override-dependencies in pyproject.toml).
2. OPAL's offline-mode backup does not work in the image: the real OpalClient.backup_store() must
   write the backup and leave no *.json.tmp behind - the same call path that broke on aiofiles
   0.8.0 (delete=False/dir=/suffix= temp file, write, os.replace). backup_store() swallows its own
   exceptions, so this checks the files it leaves, not whether it raised. This check stays after
   the override is gone: it exercises the installed image, which pytests never does.

horizon/tests/test_offline_backup.py covers (2) in the pytests job; this covers the image itself.
"""

import asyncio
import importlib.metadata
import json
import sys
import tempfile
from pathlib import Path
from typing import Protocol

EXPECTED_OPAL_CLIENT = "0.10.0rc2"
EXPORT = {"policies": {}, "data": {}}


class _AsyncWriter(Protocol):
    """What backup_store() hands full_export(): an aiofiles text file, of which only write()."""

    async def write(self, data: str, /) -> int: ...


class _StubPolicyStore:
    async def full_export(self, writer: _AsyncWriter) -> None:
        await writer.write(json.dumps(EXPORT))


def check_opal_client_pin() -> None:
    """Exit non-zero unless the installed opal-client is the one the override was checked for."""
    version = importlib.metadata.version("opal-client")
    if version != EXPECTED_OPAL_CLIENT:
        sys.exit(
            f"opal-client is {version}, not {EXPECTED_OPAL_CLIENT}: re-evaluate the aiofiles "
            "override in pyproject.toml [tool.uv] override-dependencies (PER-16234)"
        )


def check_backup_store() -> None:
    """Exit non-zero unless OPAL's real backup_store() leaves exactly the backup it should."""
    # Imported here, after the pin check, so a moved opal-client fails with the message above.
    from opal_client.client import OpalClient  # noqa: PLC0415

    with tempfile.TemporaryDirectory() as backup_dir:
        backup_path = Path(backup_dir) / "policy_store_backup.json"
        client = object.__new__(OpalClient)  # skip __init__: no policy engine, no updaters
        # backup_store() takes the lock __init__ would have created.
        client._backup_lock = asyncio.Lock()  # noqa: SLF001
        client.store_backup_path = str(backup_path)
        # backup_store() only calls full_export().
        client.policy_store = _StubPolicyStore()  # ty: ignore[invalid-assignment]
        asyncio.run(client.backup_store())

        left = sorted(path.name for path in Path(backup_dir).iterdir())
        if left != [backup_path.name] or json.loads(backup_path.read_text()) != EXPORT:
            sys.exit(f"OPAL backup_store() is broken in this image (PER-16234): left {left}")


if __name__ == "__main__":
    check_opal_client_pin()
    check_backup_store()
