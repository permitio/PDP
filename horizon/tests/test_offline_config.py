"""How the PDP gets its remote config at startup, and its offline-mode backup of it.

A local HTTP server stands in for the control plane, so the real ``requests`` parses every answer,
and ``get_remote_config()`` runs whole: the fetch, its retries, and the backup on disk.
"""

import errno
import io
import json
import os
import stat
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import suppress
from dataclasses import dataclass, field
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, override

import pytest
import requests
from opal_common.logger import logger
from tenacity import stop, wait

from horizon import pdp
from horizon.config import sidecar_config
from horizon.startup import api_keys, remote_config
from horizon.startup.atomic_file import STALE_AFTER_SECONDS, write_owner_only_file_atomically
from horizon.startup.exceptions import InvalidPDPTokenError
from horizon.startup.offline_mode import OfflineModeManager
from horizon.startup.remote_config import RemoteConfigFetcher, get_remote_config
from horizon.startup.schemas import RemoteConfig
from horizon.state import PersistentStateHandler
from horizon.system.consts import GUNICORN_EXIT_APP

ENV_API_KEY = "fake-env-api-key-0123456789"
CLIENT_TOKEN = "fake-opal-client-token-0123456789"
# In every error body, so that a logged body shows.
BODY_MARKER = "text-of-the-error-body"
MAX_ATTEMPTS = 6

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
# The server takes the request and sends nothing until the test ends.
NO_ANSWER = Answer(0, "")
# The server sends one byte of a header after another until the test ends.
SLOW_DRIP = Answer(0, "drip")
UNUSABLE_ANSWERS = [
    pytest.param(Answer.of_json(status, {"detail": BODY_MARKER}), id=str(status))
    for status in (402, 403, 404, 408, 429, 500, 502, 503, 504, 599)
] + [
    pytest.param(Answer(404, HTML_PAGE), id="404-html"),
    pytest.param(Answer(502, HTML_PAGE), id="502-html"),
    # A whole config does not make an error status a success.
    pytest.param(Answer(503, OK.body), id="503-with-a-config"),
    pytest.param(Answer(304, ""), id="304"),
    pytest.param(Answer(204, ""), id="204"),
    pytest.param(Answer(200, HTML_PAGE), id="200-html"),
    pytest.param(Answer(200, ""), id="200-empty-body"),
    pytest.param(Answer(200, OK.body[: len(OK.body) // 2]), id="200-truncated"),
    pytest.param(Answer(200, "{}"), id="200-empty-object"),
    pytest.param(Answer(200, "null"), id="200-null"),
    pytest.param(Answer.of_json(200, [BODY_MARKER]), id="200-list"),
    pytest.param(Answer.of_json(200, {"detail": BODY_MARKER}), id="200-error-object"),
    pytest.param(Answer.of_json(200, {**CONFIG, "context": {}}), id="200-no-context"),
    pytest.param(Answer.of_json(200, {**CONFIG, "opal_client": {}}), id="200-no-opal-client"),
    pytest.param(
        Answer.of_json(200, {**CONFIG, "opal_client": {"CLIENT_TOKEN": ""}}),
        id="200-empty-client-token",
    ),
    pytest.param(
        Answer.of_json(200, {**CONFIG, "opal_client": BODY_MARKER}), id="200-invalid-section"
    ),
]


@dataclass
class ControlPlane:
    """What the server answers, the last answer repeating, and how many requests it got."""

    answers: list[Answer] = field(default_factory=lambda: [OK])
    requests: int = 0
    test_ended: threading.Event = field(default_factory=threading.Event)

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
            if answer == NO_ANSWER:
                plane.test_ended.wait()
                return
            if answer == SLOW_DRIP:
                self.wfile.write(b"HTTP/1.1 200 OK\r\nX-Slow: ")
                with suppress(ConnectionError):
                    while not plane.test_ended.wait(0.02):
                        self.wfile.write(b"a")
                return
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
        plane.test_ended.set()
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


def _assert_nothing_secret_is_logged(lines: list[str]) -> None:
    for secret in (BODY_MARKER, CLIENT_TOKEN, ENV_API_KEY):
        assert not [line for line in lines if secret in line]


# ----------------------------------------------------------------------- answers without a config


@pytest.mark.usefixtures("offline_mode")
@pytest.mark.parametrize("answer", UNUSABLE_ANSWERS)
def test_offline_mode_starts_from_the_backup_and_keeps_it(
    control_plane: ControlPlane, backup_file: Path, logged: list[str], answer: Answer
) -> None:
    """Any answer without a config is retried, then the backup is used and left as it was."""
    before = _write_backup(backup_file)
    control_plane.answers = [answer]

    config = get_remote_config()

    assert config is not None
    assert config.model_dump() == OLD_CONFIG
    assert control_plane.requests == MAX_ATTEMPTS
    assert backup_file.read_bytes() == before
    _assert_nothing_secret_is_logged(logged)


@pytest.mark.usefixtures("offline_mode")
@pytest.mark.parametrize("answer", UNUSABLE_ANSWERS)
def test_offline_mode_never_backs_up_an_answer_without_a_config(
    control_plane: ControlPlane, backup_file: Path, answer: Answer
) -> None:
    """With no backup to start from there is no config, and none is made up."""
    control_plane.answers = [answer]

    assert get_remote_config() is None
    assert not backup_file.exists()


@pytest.mark.parametrize("answer", UNUSABLE_ANSWERS)
def test_without_offline_mode_there_is_no_config(
    control_plane: ControlPlane, backup_file: Path, answer: Answer
) -> None:
    """A backup an earlier run left is not used, and the PDP does not start on an empty config."""
    before = _write_backup(backup_file)
    control_plane.answers = [answer]

    assert get_remote_config() is None
    assert control_plane.requests == MAX_ATTEMPTS
    assert backup_file.read_bytes() == before


@pytest.mark.parametrize("offline", [True, False], ids=["offline-on", "offline-off"])
def test_a_refused_connection_uses_the_backup_only_in_offline_mode(
    backup_file: Path, monkeypatch: pytest.MonkeyPatch, *, offline: bool
) -> None:
    """An unreachable control plane is handled as before."""
    monkeypatch.setattr(sidecar_config, "ENABLE_OFFLINE_MODE", offline)
    with ThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler) as closed:
        url = f"http://127.0.0.1:{closed.server_port}"
    _point_the_pdp_at(url, backup_file, monkeypatch)
    before = _write_backup(backup_file)

    config = get_remote_config()

    assert (config.model_dump() if config else None) == (OLD_CONFIG if offline else None)
    assert backup_file.read_bytes() == before


@pytest.mark.parametrize("offline", [True, False], ids=["offline-on", "offline-off"])
def test_a_401_is_an_invalid_key_at_once_whatever_the_backup_holds(
    control_plane: ControlPlane,
    backup_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    offline: bool,
) -> None:
    """A rejected key is not an outage: the PDP never starts from the backup on one."""
    monkeypatch.setattr(sidecar_config, "ENABLE_OFFLINE_MODE", offline)
    before = _write_backup(backup_file)
    control_plane.answers = [Answer.of_json(HTTPStatus.UNAUTHORIZED, {"detail": BODY_MARKER})]

    with pytest.raises(InvalidPDPTokenError, match="401 Unauthorized"):
        get_remote_config()
    assert control_plane.requests == 1
    assert backup_file.read_bytes() == before


@pytest.mark.parametrize("stopped", [KeyboardInterrupt, SystemExit])
def test_a_stopped_pdp_does_not_keep_fetching(
    control_plane: ControlPlane, monkeypatch: pytest.MonkeyPatch, stopped: type[BaseException]
) -> None:
    """Only errors are retried: a Ctrl-C ends the fetch at once."""

    def interrupted() -> dict[str, Any]:
        raise stopped

    monkeypatch.setattr(PersistentStateHandler, "build_state_payload_sync", interrupted)

    with pytest.raises(stopped):
        get_remote_config()
    assert control_plane.requests == 0


@pytest.mark.parametrize(
    ("status", "line"),
    [
        (403, "returned HTTP 403 Forbidden. Check PDP_CONTROL_PLANE"),
        (404, "returned HTTP 404 Not Found. Check PDP_CONTROL_PLANE"),
        (503, "returned HTTP 503 Service Unavailable\n"),
        (599, "returned HTTP 599\n"),
    ],
)
def test_the_log_names_the_status_and_what_to_check(
    control_plane: ControlPlane, logged: list[str], status: int, line: str
) -> None:
    """The last line says why there is no config, and for a 403 or 404 which settings to check."""
    control_plane.answers = [Answer.of_json(status, {"detail": BODY_MARKER})]
    get_remote_config()
    [last] = [entry for entry in logged if entry.startswith("WARNING Failed to get PDP config")]
    assert line in last


@pytest.mark.parametrize("status", [403, 404, 503])
def test_a_pdp_without_a_config_exits_with_the_app_exit_code(
    control_plane: ControlPlane, logged: list[str], monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    """The exit code is the one a failed connection gives."""
    control_plane.answers = [Answer.of_json(status, {"detail": BODY_MARKER})]
    # It removes every loguru handler, this test's included.
    monkeypatch.setattr(pdp.PermitPDP, "_setup_temp_logger", lambda _self: None)
    monkeypatch.setattr(PersistentStateHandler, "_instance", None)

    with pytest.raises(SystemExit) as exc_info:
        pdp.PermitPDP()

    assert exc_info.value.code == GUNICORN_EXIT_APP
    assert "CRITICAL No cloud configuration found. Exiting.\n" in logged


# ----------------------------------------------------------- how long to wait for an answer


@pytest.mark.timeout(10)
@pytest.mark.usefixtures("offline_mode")
@pytest.mark.parametrize("answer", [NO_ANSWER, SLOW_DRIP], ids=["hangs", "drips"])
def test_a_control_plane_that_never_finishes_does_not_keep_the_pdp_from_its_backup(
    control_plane: ControlPlane,
    backup_file: Path,
    logged: list[str],
    monkeypatch: pytest.MonkeyPatch,
    answer: Answer,
) -> None:
    """The deadline covers the whole fetch. No timeout of a connection or a read could end it here.

    One attempt may take longer than this test, so without the deadline the test times out.
    """
    before = _write_backup(backup_file)
    control_plane.answers = [answer]
    monkeypatch.setattr(remote_config, "WITH_BACKUP_TIMEOUT", 60)
    monkeypatch.setattr(remote_config, "WITH_BACKUP_DEADLINE", 0.3)

    config = get_remote_config()

    assert config is not None
    assert config.model_dump() == OLD_CONFIG
    assert backup_file.read_bytes() == before
    assert "WARNING Got no PDP config from control plane within 0.3 seconds\n" in logged


@pytest.mark.usefixtures("offline_mode")
@pytest.mark.parametrize(
    ("damage", "deadlines"),
    [
        pytest.param(lambda _: None, [15], id="usable-backup"),
        pytest.param(lambda file: file.unlink(), [], id="no-backup"),
        pytest.param(lambda file: file.write_text("{}"), [], id="damaged-backup"),
    ],
)
def test_only_a_usable_backup_puts_a_deadline_on_the_fetch(
    control_plane: ControlPlane,
    backup_file: Path,
    monkeypatch: pytest.MonkeyPatch,
    damage: Callable[[Path], object],
    deadlines: list[float],
) -> None:
    """15 s, well within the minute the front server gives Horizon.

    With nothing to start from, the PDP keeps trying as it does without offline mode.
    """
    _write_backup(backup_file)
    damage(backup_file)
    control_plane.answers = [Answer(503, HTML_PAGE)]
    used: list[float] = []

    def call[T](function: Callable[[], T], seconds: float) -> T:
        used.append(seconds)
        return function()

    monkeypatch.setattr(remote_config, "_call_with_deadline", call)

    get_remote_config()

    assert used == deadlines
    assert control_plane.requests == MAX_ATTEMPTS


def test_no_attempt_starts_after_the_deadline(
    control_plane: ControlPlane, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The thread that nobody waits for any more must not keep asking the control plane."""
    control_plane.answers = [Answer(503, HTML_PAGE)]
    monkeypatch.setattr(remote_config, "WITH_BACKUP_DEADLINE", 0)
    monkeypatch.setattr(remote_config, "_call_with_deadline", lambda function, _: function())

    assert remote_config.RemoteConfigFetcher(has_backup=True).fetch_config() is None
    assert control_plane.requests == 1


@pytest.mark.parametrize(
    ("configured", "has_backup", "answers_after", "used", "fetched"),
    [
        pytest.param(75, True, 6, [5, 10], True, id="slow-answer-is-used"),
        pytest.param(75, True, 60, [5, 10], False, id="nothing-after-the-deadline"),
        pytest.param(2, True, 60, [2, 2, 2], False, id="lower-setting-kept"),
        pytest.param(75, False, 60, [75], True, id="no-backup"),
    ],
)
def test_the_timeout_of_each_attempt(
    monkeypatch: pytest.MonkeyPatch,
    configured: float,
    *,
    has_backup: bool,
    answers_after: float,
    used: list[float],
    fetched: bool,
) -> None:
    """A backup caps CONTROL_PLANE_TIMEOUT, and the last attempt gets what is left of the 15 s."""
    clock = [0.0]
    timeouts: list[float] = []

    def post(*_args: object, timeout: float, **_kwargs: object) -> requests.Response:
        timeouts.append(timeout)
        clock[0] += min(timeout, answers_after)
        if timeout < answers_after:
            raise requests.ReadTimeout
        response = requests.Response()
        response.status_code = OK.status
        response.raw = io.BytesIO(OK.body.encode())
        return response

    monkeypatch.setattr(time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(api_keys, "_env_api_key", ENV_API_KEY)
    monkeypatch.setattr(PersistentStateHandler, "build_state_payload_sync", dict)
    monkeypatch.setattr(requests, "post", post)
    three_attempts = {"stop": stop.stop_after_attempt(3), "reraise": True}

    fetcher = RemoteConfigFetcher(
        timeout=configured, retry_config=three_attempts, has_backup=has_backup
    )

    assert (fetcher.fetch_config() is not None) is fetched
    assert timeouts == used


# ------------------------------------------------------------------------------ a fetched config


@pytest.mark.usefixtures("offline_mode")
def test_a_retry_that_gets_a_config_replaces_the_backup(
    control_plane: ControlPlane, backup_file: Path
) -> None:
    """Error answers before the config do not count against it."""
    _write_backup(backup_file)
    control_plane.answers = [Answer(502, HTML_PAGE), Answer(200, "{}"), OK]

    config = get_remote_config()

    assert config is not None
    assert config.model_dump() == CONFIG
    assert control_plane.requests == 3
    assert OfflineModeManager(backup_file, ENV_API_KEY).restore_config() == config


@pytest.mark.usefixtures("offline_mode", "control_plane")
def test_the_backup_is_readable_by_its_owner_only(backup_file: Path) -> None:
    """Also when the file that it replaces had a wider mode."""
    _write_backup(backup_file)
    backup_file.chmod(0o644)

    get_remote_config()

    assert stat.S_IMODE(backup_file.stat().st_mode) == 0o600
    assert list(backup_file.parent.iterdir()) == [backup_file]


@pytest.mark.usefixtures("offline_mode")
def test_the_config_is_fetched_and_backed_up_once(
    control_plane: ControlPlane, backup_file: Path
) -> None:
    """Request handlers call get_remote_config() too, so later calls must not write to disk."""
    config = get_remote_config()
    written = backup_file.read_bytes()

    assert get_remote_config() is config
    assert control_plane.requests == 1
    # Each backup has its own salt, so a second one would differ.
    assert backup_file.read_bytes() == written


def test_without_offline_mode_nothing_is_backed_up(
    control_plane: ControlPlane, backup_file: Path
) -> None:
    """With offline mode off, the PDP writes nothing to the backup directory."""
    config = get_remote_config()
    assert config is not None
    assert config.model_dump() == CONFIG
    assert control_plane.requests == 1
    assert not backup_file.parent.exists()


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
