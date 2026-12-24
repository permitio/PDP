"""check_offline_backup.py, the image build's check of the writer of the offline backup.

The image runs it against its own backup directory, where it should pass. These tests also give it
a directory that it cannot write to, and read the Dockerfile for where it runs.
"""

import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

import check_offline_backup
from horizon.config import sidecar_config

ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = (ROOT / "Dockerfile").read_text()
NOT_AS_ROOT = pytest.mark.skipif(os.getuid() == 0, reason="root can write anywhere")


def _run(directory: Path) -> subprocess.CompletedProcess[str]:
    """Run the script as the Dockerfile does, with horizon from the repository's root."""
    script = str(Path(check_offline_backup.__file__))
    return subprocess.run(
        [sys.executable, "-B", "-P", script, str(directory)],
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        capture_output=True,
        text=True,
        check=False,
    )


def test_a_directory_the_pdp_can_write_to_passes_and_keeps_nothing(tmp_path: Path) -> None:
    """The image ships its backup directory empty."""
    result = _run(tmp_path)

    assert result.returncode == 0, result.stderr
    assert list(tmp_path.iterdir()) == []


@NOT_AS_ROOT
def test_a_directory_the_pdp_cannot_write_to_fails_the_build(tmp_path: Path) -> None:
    """The error names the directory and the user."""
    tmp_path.chmod(stat.S_IRUSR | stat.S_IXUSR)
    try:
        result = _run(tmp_path)
    finally:
        tmp_path.chmod(stat.S_IRWXU)

    assert result.returncode == 1
    assert f"cannot write a backup into {tmp_path}: PermissionError" in result.stderr
    assert f"(uid {os.getuid()}, gid {os.getgid()})" in result.stderr


def test_a_backup_others_can_read_fails_the_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The backup holds the policy and the data, which only the PDP's own user may read."""

    def readable_by_all(path: Path, content: str) -> None:
        path.write_text(content)
        path.chmod(0o644)

    monkeypatch.setattr(check_offline_backup, "write_owner_only_file_atomically", readable_by_all)

    assert check_offline_backup.check(tmp_path) == f"the backup in {tmp_path} has mode 644, not 600"
    assert list(tmp_path.iterdir()) == []


def test_a_temp_file_left_behind_fails_the_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It would ship in the image, and fill the volume of a PDP over time."""
    write = check_offline_backup.write_owner_only_file_atomically

    def leave_a_temp_file(path: Path, content: str) -> None:
        write(path, content)
        path.with_name(f"{path.name}.ab_12xyz.tmp").touch()

    monkeypatch.setattr(check_offline_backup, "write_owner_only_file_atomically", leave_a_temp_file)

    problem = check_offline_backup.check(tmp_path)
    assert problem is not None
    assert problem.startswith("the backup left ['build-check-")


def test_the_image_build_runs_it_as_each_user_after_horizon_is_in() -> None:
    """As the image's user and as an assigned user ID in group 0, on the PDP's backup directory."""
    horizon_in = DOCKERFILE.index("\nCOPY ./horizon /app/horizon\n")
    users = []
    user = None
    instructions = re.compile(r"^USER (\S+)$|check_offline_backup\.py (\S+) &&", re.MULTILINE)
    for match in instructions.finditer(DOCKERFILE):
        if match.group(1) is not None:
            user = match.group(1)
            continue
        assert match.start() > horizon_in
        assert match.group(2) == sidecar_config.OFFLINE_MODE_BACKUP_DIR
        users.append(user)

    assert len(users) == 2
    assert users[0] == "permit"
    assert re.fullmatch(r"[1-9][0-9]+:0", users[1] or "")
    # And the image goes on as its own user.
    assert re.findall(r"^USER (\S+)$", DOCKERFILE, re.MULTILINE)[-1] == "permit"
