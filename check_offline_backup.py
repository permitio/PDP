"""Build-time check that the PDP can write its offline backup in the image (PER-21520).

In offline mode the PDP writes its policy store backup itself, with the writer in
horizon/startup/atomic_file.py, into PDP_OFFLINE_MODE_BACKUP_DIR. The Dockerfile runs this once
horizon/ is in the image, as the image's user and as a user ID that a cluster assigns, in group 0.
It fails the image build unless the code that ships can write a backup into that directory,
replace it with another, and read it back, with mode 0600 and no temp file left. It deletes what
it writes, so nothing of it ships. horizon/tests/test_check_offline_backup.py covers it.
"""

import os
import stat
import sys
from pathlib import Path

from horizon.startup.atomic_file import write_owner_only_file_atomically

# A new backup, and the one that replaces it.
BACKUPS = ('{"policies": {}, "data": {}}', '{"policies": {}, "data": {"replaced": true}}')
# Only the PDP's own user may read the policy and the data.
OWNER_ONLY = 0o600


def check(directory: Path) -> str | None:
    """Say what is wrong with a backup written into ``directory``, or None when nothing is."""
    path = directory / f"build-check-{os.getuid()}.json"
    try:
        try:
            for backup in BACKUPS:
                write_owner_only_file_atomically(path, backup)
                if path.read_text() != backup:
                    return f"{path} does not hold the backup that was written to it"
            mode = stat.S_IMODE(path.stat().st_mode)
        finally:
            path.unlink(missing_ok=True)
        left = sorted(file.name for file in directory.iterdir() if file.name.startswith(path.name))
    except OSError as e:
        return f"cannot write a backup into {directory}: {type(e).__name__}: {e}"
    if left:
        return f"the backup left {left} in {directory}"
    if mode != OWNER_ONLY:
        return f"the backup in {directory} has mode {mode:o}, not {OWNER_ONLY:o}"
    return None


def main(argv: list[str]) -> int:
    """Check the directory that ``argv`` names. Return the exit status."""
    [directory] = argv[1:]
    problem = check(Path(directory))
    if problem is None:
        return 0
    sys.stderr.write(f"check_offline_backup: {problem} (uid {os.getuid()}, gid {os.getgid()})\n")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
