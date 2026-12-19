"""The image runs under any user ID in group 0: that group can write wherever the PDP does."""

import re
from pathlib import Path

import pytest

from horizon.config import sidecar_config
from horizon.state import PERSISTENT_STATE_FILENAME

DOCKERFILE = (Path(__file__).resolve().parents[2] / "Dockerfile").read_text()


def _in_the_dockerfile(pattern: str) -> str:
    match = re.search(pattern, DOCKERFILE, re.MULTILINE)
    assert match is not None, f"The Dockerfile has no line like {pattern}"
    value = match.group(1)
    assert isinstance(value, str)
    return value


def test_group_0_gets_the_directories_that_the_pdp_writes_to(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With the rights of their owner, and with a home directory that is one of them."""
    directories = _in_the_dockerfile(r"^\s+chgrp -R 0 ([^&]+) &&")
    assert _in_the_dockerfile(r" && chmod -R g=u ([^&\n]+)$") == directories

    monkeypatch.setenv("HOME", _in_the_dockerfile(r"^ENV HOME=(\S+)$"))
    written = [
        PERSISTENT_STATE_FILENAME,
        sidecar_config.OPA_CONFIG_FILE_PATH,
        sidecar_config.OPA_AUTH_POLICY_FILE_PATH,
        f"{sidecar_config.OFFLINE_MODE_BACKUP_DIR}/a-backup",
    ]
    for path in written:
        parents = {str(parent) for parent in Path(path).expanduser().parents}
        assert parents & set(directories.split()), f"{path} is in none of {directories}"
