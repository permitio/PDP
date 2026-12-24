"""Build-time check for the aiofiles override in pyproject.toml's [tool.uv] (PER-16234).

The Dockerfile's Python dependency layer bind-mounts and runs this as its last step, so it sees
exactly what ships. It fails the image build if opal-client is no longer the version
EXPECTED_OPAL_CLIENT names. uv's override-dependencies replaces opal-client's aiofiles<1 outright,
so a bumped opal-client would keep the overridden aiofiles whatever it declares. Re-evaluate the
override first; this check goes away with it (see the exit note next to override-dependencies in
pyproject.toml).

It used to run OPAL's own backup_store() too. The PDP no longer calls that: it writes its offline
backup itself, and check_offline_backup.py checks that writer in the image.
"""

import importlib.metadata
import sys

EXPECTED_OPAL_CLIENT = "0.10.0rc2"


def check_opal_client_pin() -> None:
    """Exit non-zero unless the installed opal-client is the one the override was checked for."""
    version = importlib.metadata.version("opal-client")
    if version != EXPECTED_OPAL_CLIENT:
        sys.exit(
            f"opal-client is {version}, not {EXPECTED_OPAL_CLIENT}: re-evaluate the aiofiles "
            "override in pyproject.toml [tool.uv] override-dependencies (PER-16234)"
        )


if __name__ == "__main__":
    check_opal_client_pin()
