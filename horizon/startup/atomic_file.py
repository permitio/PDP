import os
import re
import stat
import tempfile
import time
from pathlib import Path

from opal_common.logger import logger

_TEMP_SUFFIX = ".tmp"
# The eight characters that tempfile puts in a name.
_RANDOM_PART = "[a-z0-9_]{8}"
# OPAL's name for the temp file of a policy store export.
_OPAL_TEMP_NAME = re.compile(rf"tmp{_RANDOM_PART}\.json\.tmp")
# Whoever is still writing a temp file has written to it more recently than this.
STALE_AFTER_SECONDS = 300


def write_owner_only_file_atomically(path: Path, content: str) -> None:
    """Write ``content`` to ``path`` with mode 0600, so that ``path`` never holds part of it.

    The content goes to a new file beside ``path`` whose name is unique to this writer, is flushed
    to disk, and is then renamed over ``path``. Whatever stops the write, ``path`` holds either
    what it held before or all of ``content``. Workers writing at the same time each use their own
    file. A file system without POSIX modes keeps its own permissions.
    """
    data = content.encode()
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f"{path.name}.", suffix=_TEMP_SUFFIX)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as tmp_file:
            tmp_file.write(data)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        tmp_path.replace(path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def remove_stale_temp_files(path: Path) -> None:
    """Delete the old temp files of a backup in the directory of ``path``.

    Those are the files write_owner_only_file_atomically() makes for ``path``, and the ones that
    have OPAL's name for them. Nothing else is deleted, and neither is a file written to in the
    last STALE_AFTER_SECONDS: a PDP that shares the directory may still be at it.
    """
    own_name = re.compile(rf"{re.escape(path.name)}\.{_RANDOM_PART}{re.escape(_TEMP_SUFFIX)}")
    try:
        left = [
            file
            for file in path.parent.iterdir()
            if own_name.fullmatch(file.name) or _OPAL_TEMP_NAME.fullmatch(file.name)
        ]
    except FileNotFoundError:
        return
    except OSError as e:
        logger.warning("Cannot look for old temp files in {path}: {e}", path=path.parent, e=e)
        return
    for file in left:
        _remove_if_stale(file)


def _remove_if_stale(file: Path) -> None:
    try:
        info = file.lstat()
        if stat.S_ISREG(info.st_mode) and info.st_mtime < time.time() - STALE_AFTER_SECONDS:
            file.unlink()
            logger.info("Deleted an unfinished backup: {file}", file=file)
    except FileNotFoundError:
        return
    except OSError as e:
        logger.warning("Cannot delete the old temp file {file}: {e}", file=file, e=e)
