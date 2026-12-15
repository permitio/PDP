"""Tests for .github/scripts/scratch_envs.py, against a stand-in for the Permit API on localhost.

The stand-in holds one project's environments and answers as the API does: the scope of the
key, which names that project, a list by page, and a GET or DELETE of one environment by id or
by key, which answers 404 when it finds none. A test can queue answers for one environment ahead
of that (a status with headers and a body, or no answer at all: the connection closes), make an
answer stick, or make an environment that a DELETE answers 204 for but does not remove, or set
the answer to every list request or to the scope. Each request is recorded with its
Authorization header. Time is a fake clock: the tests never sleep, and see each wait the script
asks for. The ids, the keys and the project's key here are made up.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
import threading
import urllib.request
from collections import defaultdict
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any, override
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

if TYPE_CHECKING:
    from collections.abc import Generator, Iterator
    from types import ModuleType

SCRIPT = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "scratch_envs.py"


def _load_script() -> ModuleType:
    """The script as a module, loaded by path once: .github/scripts is not a package."""
    spec = importlib.util.spec_from_file_location("scratch_envs", SCRIPT)
    assert spec is not None, f"cannot load {SCRIPT}"
    assert spec.loader is not None, f"cannot load {SCRIPT}"
    module = importlib.util.module_from_spec(spec)
    # Registered before it runs: its dataclasses look their module up by name.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


if TYPE_CHECKING:
    import scratch_envs
else:
    scratch_envs = sys.modules.get("scratch_envs") or _load_script()

ORGANIZATION = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
PROJECT = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
DASHED_PROJECT = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
SCOPE = {"organization_id": ORGANIZATION, "project_id": PROJECT, "environment_id": None}
PROJECT_API_KEY = "permit_key_not-a-real-project-key"
ENV_ID = "0123456789abcdef0123456789abcdef"
ENV_KEY = "pdp-ci-123-1-tester"
ERROR_ID = "eeee0000eeee0000eeee0000eeee0000"
ENVS = f"/v2/projects/{PROJECT}/envs"
LEAKED = "::warning title=Scratch env leaked::"
NOW = datetime.now(UTC)
OLD = timedelta(hours=10)
NO_ANSWER = 0


@dataclass
class Canned:
    """An answer a test chose: a status (NO_ANSWER closes the connection), headers, body."""

    status: int
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""


def json_answer(status: int, body: object) -> Canned:
    """An answer with a JSON body."""
    return Canned(status, {"Content-Type": "application/json"}, json.dumps(body).encode())


class FakeApi:
    """The environments of PROJECT, and the requests the script sent for them.

    `requests` holds the requests for the environments; `scope_asks` counts the asks for the
    key's scope, which `scope` answers once `queued` answers for it are used.
    """

    def __init__(self) -> None:
        self.scope = json_answer(200, SCOPE)
        self.scope_asks = 0
        self.envs: list[dict[str, Any]] = []
        self.queued: dict[tuple[str, str], list[Canned]] = defaultdict(list)
        self.stuck: dict[tuple[str, str], Canned] = {}
        self.undeletable: set[str] = set()
        self.ignores_pages = False
        self.listing: Canned | None = None
        self.requests: list[str] = []
        self.authorizations: list[str | None] = []
        self.lock = threading.Lock()

    def add(self, key: str, *, env_id: str | None = None, age: timedelta = OLD) -> None:
        """Adds an environment created `age` ago."""
        self.envs.append(
            {
                "key": key,
                "id": env_id or f"{len(self.envs):032x}",
                "name": key,
                "created_at": (NOW - age).isoformat(),
            }
        )

    def queue(self, method: str, ref: str, *answers: Canned) -> None:
        """Answers the next requests for `ref` with `answers`, in order."""
        self.queued[method, ref].extend(answers)

    def keys(self) -> list[str]:
        """The keys of the environments that are left."""
        return [env["key"] for env in self.envs]

    def find(self, ref: str) -> dict[str, Any] | None:
        """The environment whose id or key is `ref`."""
        return next((env for env in self.envs if ref in (env["id"], env["key"])), None)

    def answer(self, method: str, target: str, authorization: str | None) -> Canned:
        """What the API answers a request."""
        with self.lock:
            self.authorizations.append(authorization)
            url = urlsplit(target)
            if url.path == scratch_envs.SCOPE_PATH and method == "GET":
                self.scope_asks += 1
                queued = self.queued["GET", scratch_envs.SCOPE_PATH]
                return queued.pop(0) if queued else self.scope
            self.requests.append(f"{method} {target}")
            if url.path == ENVS and method == "GET":
                return self.page(parse_qs(url.query))
            if not url.path.startswith(f"{ENVS}/"):
                return json_answer(404, {"detail": "Not Found"})
            ref = unquote(url.path.removeprefix(f"{ENVS}/"))
            if self.queued[method, ref]:
                return self.queued[method, ref].pop(0)
            return self.stuck.get((method, ref)) or self.one(method, ref)

    def one(self, method: str, ref: str) -> Canned:
        """What the API answers a GET or DELETE of one environment."""
        env = self.find(ref)
        if env is None:
            return json_answer(404, {"id": ERROR_ID, "error_code": "NOT_FOUND"})
        if method == "GET":
            return json_answer(200, env)
        if env["id"] not in self.undeletable:
            self.envs.remove(env)
        return Canned(204)

    def page(self, query: dict[str, list[str]]) -> Canned:
        """One page of the listing."""
        if self.listing is not None:
            return self.listing
        page, per_page = int(query["page"][0]), int(query["per_page"][0])
        if self.ignores_pages:
            return json_answer(200, self.envs[:per_page])
        return json_answer(200, self.envs[(page - 1) * per_page : page * per_page])


def _handler_for(fake: FakeApi) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.reply()

        def do_DELETE(self) -> None:
            self.reply()

        def reply(self) -> None:
            canned = fake.answer(self.command, self.path, self.headers.get("Authorization"))
            if canned.status == NO_ANSWER:
                self.close_connection = True
                return
            self.send_response(canned.status)
            for name, value in canned.headers.items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(canned.body)))
            self.end_headers()
            self.wfile.write(canned.body)

        @override
        def log_message(self, format: str, *args: object) -> None:
            del format, args

    return Handler


@pytest.fixture
def fake() -> FakeApi:
    """The stand-in API's state."""
    return FakeApi()


@contextmanager
def _served(fake: FakeApi) -> Generator[str]:
    """Serves `fake` on a free port of localhost, and yields its URL."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), _handler_for(fake))
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


@pytest.fixture
def api_url(fake: FakeApi) -> Iterator[str]:
    """The stand-in API, served on localhost for the test."""
    with _served(fake) as url:
        yield url


@pytest.fixture
def elsewhere() -> Iterator[tuple[FakeApi, str]]:
    """A second stand-in on another port, and its URL: where a redirect would take the key."""
    other = FakeApi()
    with _served(other) as url:
        yield other, url


class FakeTime:
    """A clock that only moves when the script sleeps."""

    def __init__(self) -> None:
        self.now = 0.0
        self.waits: list[float] = []

    def clock(self) -> float:
        """The fake time."""
        return self.now

    def sleep(self, seconds: float) -> None:
        """Records the wait and moves the clock by it."""
        self.waits.append(seconds)
        self.now += seconds


@dataclass
class Run:
    """How one command ended."""

    code: int
    out: str
    err: str


class Script:
    """Runs scratch_envs.main in this process, against the stand-in, on the fake clock."""

    def __init__(self, api_url: str, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
        self.api_url = api_url
        self.capsys = capsys
        self.time = FakeTime()
        self.summary = tmp_path / "summary.md"
        self.output = tmp_path / "github_output"

    def run(self, *args: str) -> Run:
        """Runs the script with `args`."""
        argv = ["--api-url", self.api_url, *args]
        code = scratch_envs.main(argv, sleep=self.time.sleep, clock=self.time.clock)
        captured = self.capsys.readouterr()
        return Run(code, captured.out, captured.err)

    def delete(self, *, env_id: str = ENV_ID, env_key: str = ENV_KEY) -> Run:
        """Runs ``delete`` as the workflows do."""
        return self.run("delete", "--id", env_id, "--key", env_key, "--summary", str(self.summary))

    def sweep(self, *extra: str, hours: str = "6") -> Run:
        """Runs ``sweep`` as scratch-env-sweep.yml does."""
        return self.run(
            "sweep",
            "--older-than-hours",
            hours,
            "--summary",
            str(self.summary),
            "--github-output",
            str(self.output),
            *extra,
        )

    def summary_text(self) -> str:
        """What the script wrote to the job summary."""
        return self.summary.read_text(encoding="utf-8") if self.summary.exists() else ""

    def outputs(self) -> dict[str, str]:
        """What the script wrote to $GITHUB_OUTPUT."""
        lines = self.output.read_text(encoding="utf-8").splitlines()
        return dict(line.split("=", 1) for line in lines)


@pytest.fixture
def script(
    api_url: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> Script:
    """The script, with the project's key in PROJECT_API_KEY."""
    monkeypatch.setenv("PROJECT_API_KEY", PROJECT_API_KEY)
    return Script(api_url, capsys, tmp_path)


def env_url(ref: str) -> str:
    """The path of one environment of PROJECT."""
    return f"{ENVS}/{ref}"


# --- delete: the usual case -----------------------------------------------------


def test_it_deletes_by_id_then_checks_the_id_and_the_key_are_gone(
    script: Script, fake: FakeApi
) -> None:
    """One DELETE by id, then a GET by id and one by key, both 404."""
    fake.add(ENV_KEY, env_id=ENV_ID)

    run = script.delete()

    assert run.code == 0, run.out + run.err
    assert fake.scope_asks == 1
    assert fake.requests == [
        f"DELETE {env_url(ENV_ID)}",
        f"GET {env_url(ENV_ID)}",
        f"GET {env_url(ENV_KEY)}",
    ]
    assert fake.envs == []
    assert run.out.splitlines()[-1] == f"Deleted scratch environment {ENV_KEY}."
    assert script.time.waits == []
    assert script.summary_text() == ""


def test_every_request_carries_the_key_in_its_header_and_nothing_prints_it(
    script: Script, fake: FakeApi
) -> None:
    """The key goes in the Authorization header alone, whatever the API answers."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    fake.queue("DELETE", ENV_ID, json_answer(429, {"detail": "Too Many Requests"}))
    fake.stuck["GET", ENV_KEY] = json_answer(500, {"detail": "boom"})

    run = script.delete()

    assert run.code == 1
    assert len(fake.authorizations) > 3
    assert set(fake.authorizations) == {f"Bearer {PROJECT_API_KEY}"}
    assert PROJECT_API_KEY not in run.out + run.err + script.summary_text()


@pytest.mark.parametrize("env_id", ["", "null"])
def test_with_no_recorded_id_it_deletes_and_checks_by_the_key(
    script: Script, fake: FakeApi, env_id: str
) -> None:
    """The create step records the key before its POST and the id after it."""
    fake.add(ENV_KEY, env_id=ENV_ID)

    run = script.delete(env_id=env_id)

    assert run.code == 0, run.out + run.err
    assert fake.requests == [f"DELETE {env_url(ENV_KEY)}", f"GET {env_url(ENV_KEY)}"]
    assert fake.envs == []


def test_with_neither_id_nor_key_it_sends_nothing(script: Script, fake: FakeApi) -> None:
    """The job stopped before its create step recorded anything."""
    run = script.delete(env_id="", env_key="")

    assert run.code == 0
    assert fake.scope_asks == 0
    assert fake.requests == []
    assert "nothing to delete" in run.out


def test_with_no_project_key_it_sends_nothing(
    script: Script, fake: FakeApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run with no secret (Dependabot's, a fork's) created nothing, so it deletes nothing."""
    monkeypatch.setenv("PROJECT_API_KEY", "")

    run = script.delete()

    assert run.code == 0
    assert fake.scope_asks == 0
    assert fake.requests == []
    assert "PERMITIO_SDK_CI_PROJECT_API_KEY is empty" in run.out


@pytest.mark.parametrize(
    "key", ["production", "default", "python-sdk-ci-49056408497-1-pytest", "pdp-ci-1-Tester"]
)
def test_it_refuses_a_key_that_is_not_a_scratch_environments(
    script: Script, fake: FakeApi, key: str
) -> None:
    """tests.yml makes only CI keys, so another key is a mistake; it sends nothing, by id either."""
    fake.add(key, env_id=ENV_ID)

    run = script.delete(env_key=key)

    assert run.code == 2
    assert fake.scope_asks == 0
    assert fake.requests == []
    assert fake.keys() == [key]
    assert run.out.startswith("::error title=Not a scratch environment::")


# --- delete: 404 ------------------------------------------------------------------


def test_a_404_by_id_falls_back_to_the_key(script: Script, fake: FakeApi) -> None:
    """An id an error answer carried finds nothing, while the key still finds the environment."""
    fake.add(ENV_KEY, env_id=ENV_ID)

    run = script.delete(env_id=ERROR_ID)

    assert run.code == 0, run.out + run.err
    assert fake.requests == [
        f"DELETE {env_url(ERROR_ID)}",
        f"DELETE {env_url(ENV_KEY)}",
        f"GET {env_url(ERROR_ID)}",
        f"GET {env_url(ENV_KEY)}",
    ]
    assert fake.envs == []
    assert f"Deleted scratch environment {ENV_KEY}." in run.out


def test_404_by_id_and_by_key_means_there_is_nothing_to_delete(
    script: Script, fake: FakeApi
) -> None:
    """The POST failed, or the job stopped before it, or an earlier try deleted it."""
    run = script.delete()

    assert run.code == 0, run.out + run.err
    assert fake.requests == [
        f"DELETE {env_url(ENV_ID)}",
        f"DELETE {env_url(ENV_KEY)}",
        f"GET {env_url(ENV_ID)}",
        f"GET {env_url(ENV_KEY)}",
    ]
    assert f"{ENV_KEY} does not exist" in run.out
    assert LEAKED not in run.out


# --- delete: answers worth another try ------------------------------------------


def test_a_429_with_a_body_is_sent_again_after_its_retry_after(
    script: Script, fake: FakeApi
) -> None:
    """The API's rate limit answers 429 right after a test suite; the delete waits and retries."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    too_many = json_answer(429, {"detail": "Too Many Requests"})
    too_many.headers["Retry-After"] = "7"
    fake.queue("DELETE", ENV_ID, too_many)

    run = script.delete()

    assert run.code == 0, run.out + run.err
    assert script.time.waits == [7.0]
    assert fake.requests.count(f"DELETE {env_url(ENV_ID)}") == 2
    assert f'DELETE {env_url(ENV_ID)}: HTTP 429: {{"detail": "Too Many Requests"}}' in run.out
    assert f"Deleted scratch environment {ENV_KEY}." in run.out


@pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 504])
def test_each_transient_status_is_sent_again_with_a_doubling_backoff(
    script: Script, fake: FakeApi, status: int
) -> None:
    """Without Retry-After the waits are 2, 4 and 8 seconds, each logged with its status."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    fake.queue("DELETE", ENV_ID, Canned(status), Canned(status), Canned(status))

    run = script.delete()

    assert run.code == 0, run.out + run.err
    assert script.time.waits == [2.0, 4.0, 8.0]
    assert run.out.count(f"HTTP {status}") == 3


def test_a_request_that_gets_no_answer_is_sent_again_and_says_why(
    script: Script, fake: FakeApi
) -> None:
    """A closed connection counts as transient, and the log names the error."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    fake.queue("DELETE", ENV_ID, Canned(NO_ANSWER))
    fake.queue("GET", ENV_KEY, Canned(NO_ANSWER))

    run = script.delete()

    assert run.code == 0, run.out + run.err
    assert script.time.waits == [2.0, 2.0]
    assert "no answer (RemoteDisconnected:" in run.out
    assert fake.envs == []


def test_a_transient_answer_until_the_time_is_up_is_a_leak(script: Script, fake: FakeApi) -> None:
    """The retries stop within the environment's three minutes, and report the last answer."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    fake.stuck["DELETE", ENV_ID] = json_answer(429, {"detail": "Too Many Requests"})

    run = script.delete()

    assert run.code == 1
    assert sum(script.time.waits) <= scratch_envs.ENVIRONMENT_SECONDS
    assert sum(script.time.waits) > scratch_envs.ENVIRONMENT_SECONDS / 2
    leak = next(line for line in run.out.splitlines() if line.startswith(LEAKED))
    assert f"Deleting {ENV_KEY} by id got HTTP 429" in leak
    assert fake.keys() == [ENV_KEY]


def test_the_wait_is_never_shorter_than_the_backoff_or_longer_than_a_minute(
    script: Script, fake: FakeApi
) -> None:
    """Retry-After raises the wait above the backoff, up to a minute, and never lowers it."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    asks_now = Canned(503, {"Retry-After": "0"})
    asks_a_second = Canned(503, {"Retry-After": "1"})
    asks_an_hour = Canned(503, {"Retry-After": "3600"})
    fake.queue("DELETE", ENV_ID, asks_now, asks_now, asks_a_second, asks_an_hour)

    run = script.delete()

    assert run.code == 0, run.out + run.err
    assert script.time.waits == [2.0, 4.0, 8.0, scratch_envs.MAX_RETRY_AFTER]


@pytest.mark.parametrize(
    ("value", "seconds"),
    [
        (None, None),
        ("12", 12.0),
        (" 3 ", 3.0),
        ("0", 0.0),
        ("86400", 60.0),
        ("soon", None),
        ("-5", None),
        ((NOW + timedelta(seconds=30)).strftime("%a, %d %b %Y %H:%M:%S GMT"), 30.0),
        ((NOW - timedelta(seconds=30)).strftime("%a, %d %b %Y %H:%M:%S GMT"), 0.0),
    ],
)
def test_parse_retry_after(value: str | None, seconds: float | None) -> None:
    """Seconds or an HTTP date, kept between 0 and a minute; anything else is no header."""
    parsed = scratch_envs.parse_retry_after(value, NOW.replace(microsecond=0))
    assert parsed == (None if seconds is None else pytest.approx(seconds, abs=1))


# --- delete: confirming it is gone ---------------------------------------------


def test_an_environment_still_there_after_a_2xx_is_deleted_again(
    script: Script, fake: FakeApi
) -> None:
    """A DELETE that answered 204 but left the environment is sent again after a backoff."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    fake.queue("DELETE", ENV_ID, Canned(204))

    run = script.delete()

    assert run.code == 0, run.out + run.err
    assert fake.requests == [
        f"DELETE {env_url(ENV_ID)}",
        f"GET {env_url(ENV_ID)}",
        f"GET {env_url(ENV_KEY)}",
        f"DELETE {env_url(ENV_ID)}",
        f"GET {env_url(ENV_ID)}",
        f"GET {env_url(ENV_KEY)}",
    ]
    assert script.time.waits == [2.0]
    assert f"{ENV_KEY} still exists; deleting it again in 2s." in run.out
    assert fake.envs == []


def test_an_environment_that_never_goes_is_a_leak_in_the_log_and_the_summary(
    script: Script, fake: FakeApi
) -> None:
    """One warning annotation, a job summary entry, and exit 1."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    fake.undeletable.add(ENV_ID)

    run = script.delete()

    assert run.code == 1
    leaks = [line for line in run.out.splitlines() if line.startswith(LEAKED)]
    assert len(leaks) == 1
    assert f"{ENV_KEY} still exists after its delete" in leaks[0]
    assert sum(script.time.waits) <= scratch_envs.ENVIRONMENT_SECONDS
    summary = script.summary_text()
    assert summary.startswith("### Scratch environment leaked\n")
    assert f"{ENV_KEY} still exists after its delete" in summary


def test_a_check_that_cannot_tell_is_a_leak(script: Script, fake: FakeApi) -> None:
    """Only a 404 shows the environment gone; a refused GET does not."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    fake.stuck["GET", ENV_KEY] = json_answer(403, {"detail": "Forbidden"})

    run = script.delete()

    assert run.code == 1
    assert f"Checking that {ENV_KEY} is gone, a GET by key got HTTP 403" in run.out


@pytest.mark.parametrize("status", [400, 401, 403, 409, 422])
def test_a_delete_the_api_refuses_is_a_leak_without_another_try(
    script: Script, fake: FakeApi, status: int
) -> None:
    """An answer that is not transient is final."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    fake.queue("DELETE", ENV_ID, json_answer(status, {"detail": "no"}))

    run = script.delete()

    assert run.code == 1
    assert fake.requests == [f"DELETE {env_url(ENV_ID)}"]
    assert f"Deleting {ENV_KEY} by id got HTTP {status}" in run.out
    assert script.time.waits == []


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_is_not_followed(
    script: Script, fake: FakeApi, elsewhere: tuple[FakeApi, str], status: int
) -> None:
    """Following it would send the request to wherever the Location header points.

    urllib follows each of these for a GET, and the scope is the first GET of every command.
    """
    other, other_url = elsewhere
    fake.add(ENV_KEY, env_id=ENV_ID)
    moved = Canned(status, {"Location": f"{other_url}{scratch_envs.SCOPE_PATH}"})
    fake.queue("GET", scratch_envs.SCOPE_PATH, moved)

    run = script.delete()

    assert other.authorizations == []
    assert run.code == 1
    assert f"HTTP {status}" in run.out
    assert fake.keys() == [ENV_KEY]


def test_a_followed_redirect_would_not_carry_the_key(
    api_url: str,
    fake: FakeApi,
    elsewhere: tuple[FakeApi, str],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The key is an unredirected header, so a redirect that is followed sends no key.

    The guard behind the one above: this swaps in urllib's own redirect handler, which follows.
    """
    other, other_url = elsewhere
    moved = Canned(307, {"Location": f"{other_url}{scratch_envs.SCOPE_PATH}"})
    fake.queue("GET", scratch_envs.SCOPE_PATH, moved)
    monkeypatch.setattr(scratch_envs, "_NoRedirect", urllib.request.HTTPRedirectHandler)

    answer = scratch_envs.Api(api_url, PROJECT_API_KEY).send("GET", scratch_envs.SCOPE_PATH)

    assert answer.status == 200
    assert fake.authorizations == [f"Bearer {PROJECT_API_KEY}"]
    assert other.authorizations == [None]


def test_without_summary_or_output_files_it_reports_on_stdout_only(
    script: Script, fake: FakeApi, tmp_path: Path
) -> None:
    """Run by hand, with no --summary or --github-output, it writes no file."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    fake.undeletable.add(ENV_ID)
    _plant(fake)

    leak = script.run("delete", "--id", ENV_ID, "--key", ENV_KEY)
    sweep = script.run("sweep", "--older-than-hours", "6")

    assert leak.code == 1
    assert f"{LEAKED}{ENV_KEY} still exists after its delete" in leak.out
    assert sweep.code == 0, sweep.out + sweep.err
    assert "Leftovers: 3 found, 0 deleted, 0 failed." in sweep.out
    assert sorted(path.name for path in tmp_path.iterdir()) == []


def test_the_script_runs_isolated_as_the_workflows_run_it(api_url: str, fake: FakeApi) -> None:
    """With python3 -I -S, as tests.yml runs it, it needs no PYTHON* variable or site-packages.

    It prints only the masks and the result.
    """
    fake.add(ENV_KEY, env_id=ENV_ID)
    completed = subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            str(SCRIPT),
            "--api-url",
            api_url,
            "delete",
            "--id",
            ENV_ID,
            "--key",
            ENV_KEY,
        ],
        env={"PROJECT_API_KEY": PROJECT_API_KEY, "PYTHONPATH": "/nonexistent"},
        capture_output=True,
        text=True,
        check=False,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    forms = (*scratch_envs.uuid_forms(ORGANIZATION), *scratch_envs.uuid_forms(PROJECT))
    masks = [f"::add-mask::{form}" for form in forms]
    assert completed.stdout.splitlines() == [*masks, f"Deleted scratch environment {ENV_KEY}."]
    assert fake.envs == []


# --- sweep: which keys are CI's -------------------------------------------------


@pytest.mark.parametrize(
    "key",
    [
        "pdp-ci-49056408497-1-tester",
        "pdp-ci-49056408497-2-tester",
        "pdp-ci-49056408497-1-helm",
        "pdp-ci-1-1-helm",
    ],
)
def test_the_keys_ci_makes_are_ci_keys(key: str) -> None:
    """Each form tests.yml gives a key (test_scratch_env_steps.py runs its steps for them)."""
    assert scratch_envs.is_ci_key(key)


@pytest.mark.parametrize(
    "key",
    [
        "python-sdk-ci-49056408497-1-pytest",
        "python-sdk-ci-pdp-ci-1-1-tester",
        "node-acceptance-49056408497-1",
        "cloud-pdp-ci-1-1-tester",
        "pdp-ci",
        "pdp-ci-",
        "pdp-ci-49056408497",
        "pdp-ci-49056408497-",
        "pdp-ci-run-1-tester",
        "pdp-ci--1-tester",
        "pdp-ci-1--tester",
        "pdp-ci-1-Tester",
        "pdp-ci-1-pdp_tester",
        "pdp-ci-1-tester\n",
        " pdp-ci-1-tester",
        "my-pdp-ci-1-tester",
        "pdp-cli-1-tester",
        "pdp_ci-1-tester",
        "production",
        "default",
        "",
    ],
)
def test_other_keys_are_not_ci_keys(key: str) -> None:
    """Other repositories' CI keys and every near miss of the prefix are left alone."""
    assert not scratch_envs.is_ci_key(key)


def test_a_change_to_any_character_of_the_prefix_makes_a_key_not_a_ci_key() -> None:
    """The pattern is anchored and exact: it is no wider than the prefix by any character."""
    prefix = f"{scratch_envs.ENV_PREFIX}-"
    for index in range(len(prefix)):
        for replacement in ("x", "-", "_", "0", "A", ""):
            changed = ENV_KEY[:index] + replacement + ENV_KEY[index + 1 :]
            if changed[: len(prefix)] != prefix:
                assert not scratch_envs.is_ci_key(changed), changed


# --- sweep: which environments are leftovers ------------------------------------


def _env(key: str, created: object) -> dict[str, Any]:
    return {"key": key, "id": f"id-{key}", "created_at": created}


def test_select_takes_ci_environments_older_than_the_age_only() -> None:
    """Older than the age: leftovers. Younger, or created later: kept. No date: kept, named."""
    hours = timedelta(hours=6)
    envs = [
        _env("pdp-ci-1-1-tester", (NOW - timedelta(hours=7)).isoformat()),
        _env("pdp-ci-2-1-tester", (NOW - timedelta(hours=5, minutes=59)).isoformat()),
        _env("pdp-ci-3-1-tester", (NOW - hours).isoformat()),
        _env("pdp-ci-4-1-tester", (NOW + timedelta(hours=1)).isoformat()),
        _env("pdp-ci-5-1-tester", None),
        _env("pdp-ci-6-1-tester", "yesterday"),
        _env("pdp-ci-7-1-helm", (NOW - timedelta(days=60)).replace(tzinfo=None).isoformat()),
        _env("pdp-ci-8-1-helm", "2020-01-01T00:00:00Z"),
        _env("python-sdk-ci-1-1-pytest", (NOW - timedelta(days=60)).isoformat()),
        _env("production", (NOW - timedelta(days=600)).isoformat()),
        {"key": 7, "created_at": (NOW - timedelta(days=60)).isoformat()},
        {"created_at": (NOW - timedelta(days=60)).isoformat()},
    ]

    selection = scratch_envs.select_leftovers(envs, NOW, hours)

    leftovers = [leftover.key for leftover in selection.leftovers]
    assert leftovers == ["pdp-ci-1-1-tester", "pdp-ci-7-1-helm", "pdp-ci-8-1-helm"]
    assert selection.young == ["pdp-ci-2-1-tester", "pdp-ci-3-1-tester", "pdp-ci-4-1-tester"]
    assert selection.undated == ["pdp-ci-5-1-tester", "pdp-ci-6-1-tester"]
    assert selection.leftovers[0].id == "id-pdp-ci-1-1-tester"


# --- sweep: listing, dry run and delete ------------------------------------------


def _plant(fake: FakeApi) -> None:
    fake.add("pdp-ci-1-1-tester", env_id="a" * 32, age=timedelta(days=80))
    fake.add("pdp-ci-2-1-helm", env_id="b" * 32, age=timedelta(hours=7))
    fake.add("pdp-ci-3-1-tester", env_id="c" * 32, age=timedelta(minutes=20))
    fake.add("python-sdk-ci-4-1-pytest", env_id="d" * 32, age=timedelta(days=80))
    fake.add("production", env_id="e" * 32, age=timedelta(days=900))


def test_a_dry_run_lists_the_leftovers_and_deletes_nothing(script: Script, fake: FakeApi) -> None:
    """Without --delete: one listing, a warning, the leftovers in the summary, nothing deleted."""
    _plant(fake)

    run = script.sweep()

    assert run.code == 0, run.out + run.err
    assert [request.split()[0] for request in fake.requests] == ["GET"]
    assert len(fake.envs) == 5
    assert script.outputs() == {"found": "2", "deleted": "0", "failed": "0"}
    assert "::warning title=Leftover scratch environments::2 found" in run.out
    summary = script.summary_text()
    assert "Mode: dry run" in summary
    assert "A leftover is a `pdp-ci-<run id>-...` environment" in summary
    assert "| `pdp-ci-1-1-tester` | `" + "a" * 32 + "` |" in summary
    assert "pdp-ci-2-1-helm" in summary
    assert "pdp-ci-3-1-tester" not in summary
    assert "python-sdk-ci" not in summary
    assert "Kept 1 younger CI environment(s)" in summary


def test_delete_removes_old_ci_environments_and_nothing_else(script: Script, fake: FakeApi) -> None:
    """With --delete: the old pdp-ci environments go; the young one and the others stay."""
    _plant(fake)

    run = script.sweep("--delete")

    assert run.code == 0, run.out + run.err
    assert fake.keys() == ["pdp-ci-3-1-tester", "python-sdk-ci-4-1-pytest", "production"]
    deletes = [request for request in fake.requests if request.startswith("DELETE")]
    assert deletes == [f"DELETE {env_url('a' * 32)}", f"DELETE {env_url('b' * 32)}"]
    assert script.outputs() == {"found": "2", "deleted": "2", "failed": "0"}
    assert "Mode: delete" in script.summary_text()
    assert LEAKED not in run.out


def test_a_leftover_that_will_not_go_fails_the_sweep(script: Script, fake: FakeApi) -> None:
    """Exit 1, a warning for it, and the counts say which."""
    _plant(fake)
    fake.undeletable.add("b" * 32)

    run = script.sweep("--delete")

    assert run.code == 1
    assert script.outputs() == {"found": "2", "deleted": "1", "failed": "1"}
    assert run.out.count(LEAKED) == 1
    assert "still exists" in script.summary_text()


def test_with_nothing_left_over_the_sweep_says_so(script: Script, fake: FakeApi) -> None:
    """No leftover: exit 0, zero counts, no warning."""
    fake.add("pdp-ci-3-1-tester", age=timedelta(minutes=5))

    run = script.sweep("--delete")

    assert run.code == 0, run.out + run.err
    assert script.outputs() == {"found": "0", "deleted": "0", "failed": "0"}
    assert "No leftover." in script.summary_text()
    assert "::warning" not in run.out


def test_the_sweep_reads_every_page(script: Script, fake: FakeApi) -> None:
    """A full page is followed by the next, until a short one."""
    for number in range(2 * scratch_envs.PER_PAGE + 50):
        fake.add(f"other-{number}", age=timedelta(days=30))
    for number in range(3):
        fake.add(f"pdp-ci-{number}-1-tester", age=timedelta(days=30))

    run = script.sweep()

    assert run.code == 0, run.out + run.err
    assert script.outputs()["found"] == "3"
    per_page = scratch_envs.PER_PAGE
    assert fake.requests == [f"GET {ENVS}?page={page}&per_page={per_page}" for page in (1, 2, 3)]


def test_the_sweep_stops_on_an_api_that_ignores_the_page(script: Script, fake: FakeApi) -> None:
    """A page that repeats the one before ends the listing."""
    fake.ignores_pages = True
    for number in range(scratch_envs.PER_PAGE):
        fake.add(f"pdp-ci-{number}-1-tester", age=timedelta(days=30))

    run = script.sweep()

    assert run.code == 0, run.out + run.err
    assert script.outputs()["found"] == str(scratch_envs.PER_PAGE)
    assert len(fake.requests) == 2


@pytest.mark.parametrize(
    "answer",
    [
        json_answer(401, {"detail": "Unauthorized"}),
        Canned(200, body=b"not json"),
        json_answer(200, {"data": []}),
        json_answer(200, ["pdp-ci-1-1-tester"]),
    ],
)
def test_a_listing_that_cannot_be_read_stops_the_sweep(
    script: Script, fake: FakeApi, answer: Canned
) -> None:
    """Exit 2, an error annotation, nothing deleted and no counts."""
    _plant(fake)
    fake.listing = answer

    run = script.sweep("--delete")

    assert run.code == 2
    assert "::error title=Scratch env sweep failed::" in run.out
    assert len(fake.envs) == 5
    assert not script.output.exists()


@pytest.mark.parametrize("hours", ["0", "0.5", "-6"])
def test_the_sweep_refuses_an_age_a_live_run_could_have(
    script: Script, fake: FakeApi, hours: str
) -> None:
    """Under an hour a running job's environment could be a leftover."""
    _plant(fake)

    run = script.sweep("--delete", hours=hours)

    assert run.code == 2
    assert fake.requests == []


def test_the_sweep_needs_the_project_key(
    script: Script, fake: FakeApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no key it sends nothing and exits 2."""
    monkeypatch.setenv("PROJECT_API_KEY", "")
    _plant(fake)

    run = script.sweep("--delete")

    assert run.code == 2
    assert fake.scope_asks == 0
    assert fake.requests == []


# --- the project the key belongs to ---------------------------------------------

ENVIRONMENT_SCOPE = {**SCOPE, "environment_id": ENV_ID}
ORGANIZATION_SCOPE = {**SCOPE, "project_id": None}
ENVIRONMENT_KEY = "holds an environment's key; set it to the CI project's key."
ORGANIZATION_KEY = "holds an organization's key; set it to the CI project's key."
NO_SCOPE = "The API gave no valid scope for PERMITIO_SDK_CI_PROJECT_API_KEY"


def test_project_writes_the_id_and_masks_both_forms_of_each(script: Script, fake: FakeApi) -> None:
    """The ids of the organization and the project are masked, with and without dashes."""
    run = script.run("project", "--github-output", str(script.output))

    assert run.code == 0, run.out + run.err
    assert script.outputs() == {"id": PROJECT}
    assert fake.scope_asks == 1
    assert fake.requests == []
    assert set(fake.authorizations) == {f"Bearer {PROJECT_API_KEY}"}
    dashed_organization = "a1b2c3d4-e5f6-0718-293a-4b5c6d7e8f90"
    assert run.out.splitlines() == [
        f"::add-mask::{ORGANIZATION}",
        f"::add-mask::{dashed_organization}",
        f"::add-mask::{PROJECT}",
        f"::add-mask::{DASHED_PROJECT}",
        "Found the CI project.",
    ]


def test_project_takes_an_id_with_dashes(script: Script, fake: FakeApi) -> None:
    """An id in the UUID form is taken as it is, and masked in both forms."""
    fake.scope = json_answer(200, {**SCOPE, "project_id": DASHED_PROJECT.upper()})

    run = script.run("project", "--github-output", str(script.output))

    assert run.code == 0, run.out + run.err
    assert script.outputs() == {"id": DASHED_PROJECT.upper()}
    assert f"::add-mask::{PROJECT.upper()}" in run.out.splitlines()


def test_project_asks_again_after_a_transient_answer(script: Script, fake: FakeApi) -> None:
    """The scope request is retried like any other."""
    fake.queue(
        "GET",
        scratch_envs.SCOPE_PATH,
        json_answer(503, {"detail": "unavailable"}),
        Canned(NO_ANSWER),
    )

    run = script.run("project", "--github-output", str(script.output))

    assert run.code == 0, run.out + run.err
    assert fake.scope_asks == 3
    assert script.time.waits == [2.0, 4.0]
    assert script.outputs() == {"id": PROJECT}


@pytest.mark.parametrize(
    ("answer", "problem"),
    [
        (json_answer(200, ENVIRONMENT_SCOPE), ENVIRONMENT_KEY),
        (json_answer(200, ORGANIZATION_SCOPE), ORGANIZATION_KEY),
        (json_answer(200, {**SCOPE, "project_id": "project-id"}), NO_SCOPE),
        (json_answer(200, {**SCOPE, "organization_id": None}), NO_SCOPE),
        (json_answer(200, [SCOPE]), NO_SCOPE),
        (Canned(200, body=b"not json"), NO_SCOPE),
        (json_answer(401, {"detail": "Unauthorized"}), "got HTTP 401: "),
        (json_answer(503, {"detail": "unavailable"}), "got HTTP 503: "),
    ],
    ids=[
        "environment key",
        "organization key",
        "project not an id",
        "no organization",
        "not an object",
        "not json",
        "refused",
        "unavailable until the time is up",
    ],
)
def test_project_fails_on_any_key_but_a_project_s_and_writes_nothing(
    script: Script, fake: FakeApi, answer: Canned, problem: str
) -> None:
    """Exit 2 with an error annotation that says why; no mask, no output."""
    fake.scope = answer

    run = script.run("project", "--github-output", str(script.output))

    assert run.code == 2
    error = run.out.splitlines()[-1]
    assert error.startswith("::error title=No CI project::"), run.out
    assert problem in error
    assert "::add-mask::" not in run.out
    assert not script.output.exists()


def test_project_needs_the_project_key(
    script: Script, fake: FakeApi, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A run with no secret fails here, naming the secret, before anything is created."""
    monkeypatch.setenv("PROJECT_API_KEY", "")

    run = script.run("project", "--github-output", str(script.output))

    assert run.code == 2
    assert run.out == "::error title=No CI project::PERMITIO_SDK_CI_PROJECT_API_KEY is not set.\n"
    assert fake.scope_asks == 0
    assert not script.output.exists()


def test_a_delete_that_cannot_find_the_project_is_a_leak(script: Script, fake: FakeApi) -> None:
    """The environment may exist, so the step reports it, as for any delete that failed."""
    fake.add(ENV_KEY, env_id=ENV_ID)
    fake.scope = json_answer(200, ORGANIZATION_SCOPE)

    run = script.delete()

    assert run.code == 1
    assert fake.requests == []
    assert f"{LEAKED}{ENV_KEY} was not deleted: PERMITIO_SDK_CI_PROJECT_API_KEY " in run.out
    assert ORGANIZATION_KEY in script.summary_text()
    assert fake.keys() == [ENV_KEY]


def test_a_sweep_that_cannot_find_the_project_lists_nothing(script: Script, fake: FakeApi) -> None:
    """A key of the wrong kind stops the sweep before it lists anything."""
    _plant(fake)
    fake.scope = json_answer(200, ENVIRONMENT_SCOPE)

    run = script.sweep("--delete")

    assert run.code == 2
    assert (
        f"::error title=Scratch env sweep failed::PERMITIO_SDK_CI_PROJECT_API_KEY {ENVIRONMENT_KEY}"
        in run.out
    )
    assert fake.requests == []
    assert len(fake.envs) == 5
    assert not script.output.exists()


@pytest.mark.parametrize(
    "scope",
    [
        SCOPE,
        {**SCOPE, "project_id": DASHED_PROJECT},
        {**SCOPE, "organization_id": ORGANIZATION.upper()},
        {"organization_id": ORGANIZATION, "project_id": PROJECT},
    ],
)
def test_project_of_scope_takes_a_project_s_key(scope: dict[str, Any]) -> None:
    """A scope with an organization and a project, and no environment, is a project's."""
    assert scratch_envs.project_of_scope(scope) == (scope["organization_id"], scope["project_id"])


@pytest.mark.parametrize(
    ("scope", "problem"),
    [
        (ENVIRONMENT_SCOPE, ENVIRONMENT_KEY),
        ({**ENVIRONMENT_SCOPE, "project_id": None}, ENVIRONMENT_KEY),
        (ORGANIZATION_SCOPE, ORGANIZATION_KEY),
        ({"organization_id": ORGANIZATION}, ORGANIZATION_KEY),
        ({**SCOPE, "project_id": PROJECT[:-1]}, NO_SCOPE),
        ({**SCOPE, "project_id": f"{PROJECT}0"}, NO_SCOPE),
        ({**SCOPE, "project_id": PROJECT.replace("0", "g", 1)}, NO_SCOPE),
        ({**SCOPE, "project_id": 7}, NO_SCOPE),
        ({**SCOPE, "organization_id": "org"}, NO_SCOPE),
        ({}, NO_SCOPE),
        (None, NO_SCOPE),
    ],
)
def test_project_of_scope_refuses_any_other(scope: object, problem: str) -> None:
    """An environment's or an organization's key, or ids that are not ids, are refused."""
    with pytest.raises(scratch_envs.UnusableInputError, match=re.escape(problem)):
        scratch_envs.project_of_scope(scope)
