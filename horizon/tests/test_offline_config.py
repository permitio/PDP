"""How the PDP gets its remote config at startup, and its offline-mode backup of it.

A local HTTP server stands in for the control plane, so the real ``requests`` parses every answer,
and ``get_remote_config()`` runs whole: the fetch, its retries, and the backup on disk.
"""

import errno
import json
import os
import stat
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, override

import pytest
from opal_common.logger import logger
from tenacity import wait

from horizon.config import sidecar_config
from horizon.startup import api_keys, remote_config
from horizon.startup.atomic_file import STALE_AFTER_SECONDS, write_owner_only_file_atomically
from horizon.startup.offline_mode import OfflineModeManager
from horizon.startup.remote_config import RemoteConfigFetcher, get_remote_config
from horizon.startup.schemas import RemoteConfig
from horizon.state import PersistentStateHandler

ENV_API_KEY = "fake-env-api-key-0123456789"
CLIENT_TOKEN = "fake-opal-client-token-0123456789"
# In every error body, so that a logged body shows.
BODY_MARKER = "text-of-the-error-body"

CONFIG = {
    "opal_common": {"AUTH_PUBLIC_KEY": "fake-public-key"},
    "opal_client": {"CLIENT_TOKEN": CLIENT_TOKEN, "DATA_TOPICS": ["policy_data/pdp"]},
    "pdp": {"OPA_DECISION_LOG_ENABLED": True},
    "context": {"org_id": "org", "project_id": "project", "env_id": "env", "client_id": "pdp"},
}
OLD_CONFIG = {**CONFIG, "context": {**CONFIG["context"], "client_id": "the-backed-up-pdp"}}

HTML_PAGE = f"<html><body>{BODY_MARKER}</body></html>"


@dataclass(frozen=True)
class Answer:
    """One HTTP answer of the control plane."""

    status: int
    body: str

    @classmethod
    def of_json(cls, status: int, body: object) -> "Answer":
        """An answer whose body is ``body`` as JSON."""
        return cls(status, json.dumps(body))


OK = Answer.of_json(HTTPStatus.OK, CONFIG)


@dataclass
class ControlPlane:
    """What the server answers, the last answer repeating, and how many requests it got."""

    answers: list[Answer] = field(default_factory=lambda: [OK])
    requests: int = 0

    def next_answer(self) -> Answer:
        """Count a request and return its answer."""
        self.requests += 1
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


@pytest.fixture
def server() -> Iterator[tuple[ThreadingHTTPServer, ControlPlane]]:
    """A local HTTP server that answers every POST with the control plane's next answer."""
    plane = ControlPlane()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            answer = plane.next_answer()
            body = answer.body.encode()
            self.send_response(answer.status)
            if answer.status not in {HTTPStatus.NO_CONTENT, HTTPStatus.NOT_MODIFIED}:
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        @override
        def log_message(self, format: str, *args: object) -> None: ...

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as httpd:
        thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.01})
        thread.start()
        yield httpd, plane
        httpd.shutdown()
        thread.join()


@pytest.fixture
def backup_file(tmp_path: Path) -> Path:
    """The backup's path, in a directory that does not exist yet, as on a first run."""
    return tmp_path / "backup" / sidecar_config.OFFLINE_MODE_BACKUP_FILENAME


@pytest.fixture
def control_plane(
    server: tuple[ThreadingHTTPServer, ControlPlane],
    backup_file: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> ControlPlane:
    """A PDP process that has not fetched its config yet, and the control plane it asks."""
    httpd, plane = server
    _point_the_pdp_at(f"http://127.0.0.1:{httpd.server_port}", backup_file, monkeypatch)
    return plane


def _point_the_pdp_at(url: str, backup_file: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sidecar_config, "OFFLINE_MODE_BACKUP_DIR", str(backup_file.parent))
    monkeypatch.setattr(api_keys, "_env_api_key", ENV_API_KEY)
    monkeypatch.setattr(remote_config, "_remote_config", None)
    monkeypatch.setattr(PersistentStateHandler, "build_state_payload_sync", dict)
    fetcher = partial(
        RemoteConfigFetcher,
        backend_url=url,
        # The default retries, without their waits.
        retry_config={**remote_config.DEFAULT_RETRY_CONFIG, "wait": wait.wait_none()},
    )
    monkeypatch.setattr(remote_config, "RemoteConfigFetcher", fetcher)


@pytest.fixture
def offline_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    """Turn offline mode on."""
    monkeypatch.setattr(sidecar_config, "ENABLE_OFFLINE_MODE", True)


@pytest.fixture
def logged() -> Iterator[list[str]]:
    """Every log line, as text and as the JSON a serializing sink writes, extras included."""
    lines: list[str] = []
    sinks = [
        logger.add(lines.append, format="{level} {message}", level="TRACE"),
        logger.add(lines.append, serialize=True, level="TRACE"),
    ]
    yield lines
    for sink in sinks:
        logger.remove(sink)


def _write_backup(
    backup_file: Path, config: dict[str, Any] | None = None, api_key: str = ENV_API_KEY
) -> bytes:
    content = RemoteConfig.model_validate(OLD_CONFIG if config is None else config)
    OfflineModeManager(backup_file, api_key).backup_config(content)
    return backup_file.read_bytes()


# ------------------------------------------------------------------------------ a fetched config


@pytest.mark.usefixtures("offline_mode", "control_plane")
def test_the_backup_is_readable_by_its_owner_only(backup_file: Path) -> None:
    """Also when the file that it replaces had a wider mode."""
    _write_backup(backup_file)
    backup_file.chmod(0o644)

    get_remote_config()

    assert stat.S_IMODE(backup_file.stat().st_mode) == 0o600
    assert list(backup_file.parent.iterdir()) == [backup_file]


# ------------------------------------------------------------------------------ a damaged backup


def _damage(**changes: Callable[[str], str]) -> Callable[[Path], None]:
    def damage(backup_file: Path) -> None:
        backup = json.loads(backup_file.read_text())
        backup.update({name: change(backup[name]) for name, change in changes.items()})
        backup_file.write_text(json.dumps(backup))

    return damage


def _truncate(backup_file: Path) -> None:
    content = backup_file.read_bytes()
    backup_file.write_bytes(content[: len(content) // 2])


def _replace_with_a_directory(backup_file: Path) -> None:
    backup_file.unlink()
    backup_file.mkdir()


UNUSABLE_BACKUPS = [
    pytest.param(_truncate, "is damaged", id="truncated"),
    pytest.param(lambda file: file.write_bytes(b""), "is damaged", id="empty-file"),
    pytest.param(lambda file: file.write_bytes(b"\x00\xff"), "is damaged", id="binary"),
    pytest.param(lambda file: file.write_text("{}"), "is damaged", id="empty-object"),
    pytest.param(
        _damage(enc_remote_config=lambda text: text[:-9]), "is damaged, or", id="cut-ciphertext"
    ),
    pytest.param(_damage(key_derivation_salt=lambda _: "x"), "is damaged", id="bad-salt"),
    pytest.param(
        lambda file: _write_backup(file, api_key="another-key"),
        "is damaged, or was written with another API key",
        id="another-api-key",
    ),
    pytest.param(
        lambda file: _write_backup(file, config={}), "holds an empty config", id="empty-config"
    ),
    pytest.param(_replace_with_a_directory, "cannot be read", id="unreadable"),
]


@pytest.mark.usefixtures("offline_mode")
@pytest.mark.parametrize(("damage", "reason"), UNUSABLE_BACKUPS)
def test_an_unusable_backup_is_reported_and_counts_as_missing(
    control_plane: ControlPlane,
    backup_file: Path,
    logged: list[str],
    damage: Callable[[Path], object],
    reason: str,
) -> None:
    """The log names the file and what is wrong with it, and the PDP does not crash on it."""
    _write_backup(backup_file)
    damage(backup_file)
    control_plane.answers = [Answer(503, HTML_PAGE)]

    assert get_remote_config() is None
    [line] = [line for line in logged if line.startswith("ERROR The sidecar config backup")]
    assert f"{backup_file} {reason}" in line


@pytest.mark.usefixtures("offline_mode", "control_plane")
def test_a_fetched_config_replaces_a_damaged_backup(backup_file: Path) -> None:
    """The next good answer repairs the backup."""
    _write_backup(backup_file)
    _truncate(backup_file)

    config = get_remote_config()

    assert OfflineModeManager(backup_file, ENV_API_KEY).restore_config() == config


# ------------------------------------------------------------------------- an interrupted backup


def _disk_full(*_args: object) -> None:
    raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))


@pytest.mark.usefixtures("offline_mode", "control_plane")
@pytest.mark.parametrize(
    ("owner", "step"), [(os, "fsync"), (Path, "replace")], ids=["flush", "rename"]
)
def test_a_backup_that_fails_midway_leaves_the_last_one_and_the_pdp_starts(
    backup_file: Path,
    logged: list[str],
    monkeypatch: pytest.MonkeyPatch,
    owner: object,
    step: str,
) -> None:
    """A full disk costs the new backup only, and leaves no partial file behind."""
    before = _write_backup(backup_file)
    monkeypatch.setattr(owner, step, _disk_full)

    config = get_remote_config()

    assert config is not None
    assert config.model_dump() == CONFIG
    assert backup_file.read_bytes() == before
    assert list(backup_file.parent.iterdir()) == [backup_file]
    assert any("Failed to backup sidecar config" in line for line in logged)


def test_the_file_holds_the_old_content_until_the_new_one_is_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A process stopped before the rename leaves the old file, and no copy when it can clean up."""
    path = tmp_path / "file"
    path.write_text("old")
    seen: list[str] = []

    def stopped(_fd: int) -> None:
        seen.append(path.read_text())
        raise SystemExit

    monkeypatch.setattr(os, "fsync", stopped)
    with pytest.raises(SystemExit):
        write_owner_only_file_atomically(path, "new")

    assert seen == ["old"]
    assert path.read_text() == "old"
    assert list(tmp_path.iterdir()) == [path]


@pytest.mark.usefixtures("offline_mode", "control_plane")
def test_a_backup_directory_that_cannot_be_made_does_not_stop_the_pdp(
    backup_file: Path, logged: list[str]
) -> None:
    """The PDP has its config already, so a failed backup is only logged."""
    backup_file.parent.write_text("a file where the directory goes")

    config = get_remote_config()

    assert config is not None
    assert config.model_dump() == CONFIG
    assert any("Failed to backup sidecar config" in line for line in logged)


def test_the_new_content_is_written_beside_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rename is atomic only within one file system, and the backup is on a volume of its own."""
    path = tmp_path / "file"
    renamed: list[Path] = []
    replace = Path.replace

    def recorded(source: Path, target: Path) -> Path:
        renamed.append(source)
        return replace(source, target)

    monkeypatch.setattr(Path, "replace", recorded)
    write_owner_only_file_atomically(path, "new")

    assert [source.parent for source in renamed] == [tmp_path]


# ------------------------------------------------------------------- what a killed writer leaves

CONFIG_BACKUP_NAME = "pdp_cloud_config_backup.json"


@pytest.mark.usefixtures("offline_mode", "control_plane")
@pytest.mark.parametrize(
    ("name", "age", "kept"),
    [
        pytest.param(f"{CONFIG_BACKUP_NAME}.ab_12xyz.tmp", STALE_AFTER_SECONDS + 60, False),
        pytest.param("tmpab_12xyz.json.tmp", STALE_AFTER_SECONDS + 60, False),
        # Another PDP on the same volume may still be writing these.
        pytest.param(f"{CONFIG_BACKUP_NAME}.ab_12xyz.tmp", 0, True),
        pytest.param("tmpab_12xyz.json.tmp", 0, True),
        # Not files that a PDP makes.
        pytest.param(f"{CONFIG_BACKUP_NAME}.20261218", STALE_AFTER_SECONDS + 60, True),
        pytest.param("notes.json.tmp", STALE_AFTER_SECONDS + 60, True),
        pytest.param("tmpab_12xyz.json", STALE_AFTER_SECONDS + 60, True),
    ],
    ids=["own", "opal", "own-new", "opal-new", "dated-copy", "other-tmp", "other-json"],
)
def test_a_start_deletes_only_old_temp_files_of_a_backup(
    backup_file: Path, name: str, age: float, *, kept: bool
) -> None:
    """Every other file in the directory stays."""
    assert backup_file.name == CONFIG_BACKUP_NAME
    backup_file.parent.mkdir()
    leftover = backup_file.with_name(name)
    leftover.write_text("half of a backup")
    written = time.time() - age
    os.utime(leftover, (written, written))

    get_remote_config()

    assert leftover.exists() is kept
    assert backup_file.exists()


@pytest.mark.usefixtures("offline_mode", "control_plane")
def test_a_temp_file_that_cannot_be_deleted_does_not_stop_the_pdp(
    backup_file: Path, logged: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """It is logged, and the new backup is written all the same."""
    backup_file.parent.mkdir()
    leftover = backup_file.with_name(f"{backup_file.name}.ab_12xyz.tmp")
    leftover.touch()
    os.utime(leftover, (0, 0))

    def refused(_path: Path, *, missing_ok: bool = False) -> None:  # noqa: ARG001 - Path.unlink's signature
        raise PermissionError

    monkeypatch.setattr(Path, "unlink", refused)

    assert get_remote_config() is not None
    assert backup_file.exists()
    assert any("Cannot delete the old temp file" in line for line in logged)
