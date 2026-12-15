"""Tests for the scratch-environment steps of .github/workflows/tests.yml, and the sweep's fit.

pdp-tester and helm_test each find the CI project, create a scratch Permit environment, read
its API key, and delete it in a last step that runs whatever happened before it. These tests
read each of those steps from tests.yml and run its bash as the workflow's default shell does,
with stand-ins on PATH: a curl that answers with a chosen HTTP status and body, or fails as a
timeout does, and records each request, its arguments, the headers it read from stdin and the
names $GITHUB_ENV held when it ran; and a python3 that records the arguments and key it was
given and exits with a chosen code. The project's API key must reach curl only through stdin,
and scratch_envs.py only through its environment, never on a command line. The steps that run
scratch_envs.py are checked for the arguments they give it, read with the script's own parser;
test_scratch_envs.py tests the script itself against a stand-in API. The environment's key is
the fetch step's output, which only the step that needs it reads.

The sweep (.github/workflows/scratch-env-sweep.yml) is checked against tests.yml and the
script: it uses the same project key, takes every key tests.yml makes, waits past the end of
any job that makes one, and runs the script with arguments its parser reads.
test_scratch_env_sweep.py tests the sweep workflow on its own. The last tests check that the
curl commands of these steps have a time limit and that no curl, docker or scratch_envs.py
command line in any workflow carries a Permit key. The ids and keys here are made up.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

import pytest
import yaml

if TYPE_CHECKING:
    import argparse
    from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
SCRIPT_PATH = REPO_ROOT / ".github" / "scripts" / "scratch_envs.py"


def _load_script() -> ModuleType:
    """The script as a module, loaded by path once: .github/scripts is not a package."""
    spec = importlib.util.spec_from_file_location("scratch_envs", SCRIPT_PATH)
    assert spec is not None, f"cannot load {SCRIPT_PATH}"
    assert spec.loader is not None, f"cannot load {SCRIPT_PATH}"
    module = importlib.util.module_from_spec(spec)
    # Registered before it runs: its dataclasses look their module up by name.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


if TYPE_CHECKING:
    import scratch_envs
else:
    scratch_envs = sys.modules.get("scratch_envs") or _load_script()

STRICT_BASH = ("--noprofile", "--norc", "-euo", "pipefail")
# The jobs that create a scratch environment, and the suffix each gives its key.
JOBS = {"pdp-tester": "tester", "helm_test": "helm"}
PROJECT_STEP = "Find the CI project"
CREATE_STEP = "Create the scratch environment"
FETCH_STEP = "Fetch the scratch environment's API key"
DELETE_STEP = "Delete the scratch environment"
PROJECT_OUTPUT = "${{ steps.project.outputs.id }}"
PROJECT_SECRET = "${{ secrets.PERMITIO_SDK_CI_PROJECT_API_KEY }}"
PROJECT_ID = "project-id"
ENV_ID = "0123456789abcdef0123456789abcdef"
ERROR_ID = "eeee0000eeee0000eeee0000eeee0000"
ENV_KEY = "pdp-ci-123-1-tester"
ENVS_URL = f"https://api.permit.io/v2/projects/{PROJECT_ID}/envs"
PROJECT_API_KEY = "permit_key_not-a-real-project-key"
ENV_API_KEY = "permit_key_not-a-real-environment-key"
SCRIPT = ".github/scripts/scratch_envs.py"
# How tests.yml runs scratch_envs.py: isolated, and without site-packages, which the script,
# needing only the standard library, does without.
TESTS_YML_FLAGS = ["-I", "-S"]

# Answers like curl: the body (CURL_BODY, or {}) goes to stdout or to -o's file, -w's
# %{http_code} to stdout after it, and -f turns a status of 400 or more into exit 22. `-H @-`
# reads header lines from stdin. CURL_EXIT set stands for a transfer that got no usable
# response: curl reports status 000 for it (28 is a timeout), except for exit 23, which curl
# 8.5.0 gives with --retry and -o /dev/null before it writes -w's output. Each call appends its
# method and URL to CURL_LOG, and its arguments, its headers and the names $GITHUB_ENV already
# held, as JSON, to CURL_CALLS.
FAKE_CURL = """\
import json
import os
import sys

args = sys.argv[1:]
method, url, out, write_out, fail, headers = "GET", None, None, "", False, []
i = 0
while i < len(args):
    arg = args[i]
    if arg == "-X":
        i += 1
        method = args[i]
    elif arg == "-o":
        i += 1
        out = args[i]
    elif arg == "-w":
        i += 1
        write_out = args[i]
    elif arg == "-H":
        i += 1
        if args[i] == "@-":
            headers.extend(line.rstrip("\\r\\n") for line in sys.stdin if line.strip())
        else:
            headers.append(args[i])
    elif arg in ("-d", "--max-time", "--retry"):
        i += 1
    elif arg == "--fail" or (arg[:1] == "-" and arg[1:2] != "-" and "f" in arg):
        fail = True
    elif arg.startswith("http"):
        url = arg
    i += 1
with open(os.environ["CURL_LOG"], "a", encoding="utf-8") as log:
    log.write(f"{method} {url}\\n")
recorded = []
if os.path.exists(os.environ["GITHUB_ENV"]):
    with open(os.environ["GITHUB_ENV"], encoding="utf-8") as github_env:
        recorded = [line.split("=", 1)[0] for line in github_env.read().splitlines()]
with open(os.environ["CURL_CALLS"], "a", encoding="utf-8") as calls:
    call = {"argv": args, "headers": headers, "github_env": recorded}
    calls.write(json.dumps(call) + "\\n")
code = int(os.environ.get("CURL_EXIT", "0"))
status = "000" if code else os.environ["CURL_STATUS"]
if not code:
    body = os.environ.get("CURL_BODY", "{}")
    if out is None:
        sys.stdout.write(body)
    elif out != "/dev/null":
        with open(out, "w", encoding="utf-8") as file:
            file.write(body)
if code != 23:
    sys.stdout.write(write_out.replace("%{http_code}", status))
if code:
    sys.stderr.write(f"curl: ({code}) the transfer failed\\n")
    sys.exit(code)
if fail and int(status) >= 400:
    sys.stderr.write(f"curl: (22) The requested URL returned error: {status}\\n")
    sys.exit(22)
"""

# Stands in for python3: appends its arguments and the PROJECT_API_KEY it was given, as JSON,
# to PYTHON_CALLS, and exits with the next of PYTHON_EXITS (0 once they run out).
FAKE_PYTHON = """\
import json
import os
import sys

with open(os.environ["PYTHON_CALLS"], "a", encoding="utf-8") as calls:
    call = {"argv": sys.argv[1:], "PROJECT_API_KEY": os.environ.get("PROJECT_API_KEY")}
    calls.write(json.dumps(call) + "\\n")
with open(os.environ["PYTHON_CALLS"], encoding="utf-8") as calls:
    count = len(calls.readlines())
exits = os.environ.get("PYTHON_EXITS", "").split()
sys.exit(int(exits[count - 1]) if count <= len(exits) else 0)
"""


def _tool(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        pytest.fail(f"{name} is not on PATH; these tests run the workflow's bash, which needs it")
    return path


def _read_workflow(name: str) -> dict[str, Any]:
    document = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    assert isinstance(document, dict), f"{name} is not a YAML mapping"
    return document


TESTS = _read_workflow("tests.yml")
SWEEP = _read_workflow("scratch-env-sweep.yml")


def find_step(workflow: dict[str, Any], job: str, name: str) -> dict[str, Any]:
    """The one step of `job` named `name`, which runs in the workflow's default shell."""
    steps = [step for step in workflow["jobs"][job]["steps"] if step.get("name") == name]
    assert len(steps) == 1, f"expected one step named {name!r} in job {job!r}"
    step: dict[str, Any] = steps[0]
    assert "shell" not in step, "the tests run the step as the workflow's default shell does"
    return step


@dataclass(frozen=True)
class Stubs:
    """What the stand-ins answer: curl's status, body and exit, and python3's exits."""

    status: str = "200"
    body: str = "{}"
    curl_exit: int = 0
    python_exits: tuple[int, ...] = ()


OK = Stubs()


class Step:
    """Runs a step's bash against stand-ins for curl and python3, and keeps what they got."""

    def __init__(self, workflow: dict[str, Any], step: dict[str, Any], tmp_path: Path) -> None:
        assert workflow["defaults"]["run"]["shell"] == f"bash {' '.join(STRICT_BASH)} {{0}}"
        self.inherited = {name: str(value) for name, value in workflow.get("env", {}).items()}
        self.step = step
        self.tmp_path = tmp_path
        self.log = tmp_path / "curl.log"
        self.calls_log = tmp_path / "curl-calls.jsonl"
        self.python_log = tmp_path / "python-calls.jsonl"
        self.github_env = tmp_path / "github_env"
        self.summary = tmp_path / "summary.md"
        self.output = tmp_path / "github_output"
        self.tmp_dir = tmp_path / "tmp"
        self.tmp_dir.mkdir(parents=True)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        for name, source in (("curl", FAKE_CURL), ("python3", FAKE_PYTHON)):
            stand_in = bin_dir / name
            stand_in.write_text(f"#!{sys.executable}\n{source}", encoding="utf-8")
            stand_in.chmod(0o755)
        self.path = f"{bin_dir}{os.pathsep}{os.environ['PATH']}"

    def run_with(self, env: dict[str, str], stubs: Stubs = OK) -> subprocess.CompletedProcess[str]:
        """Runs the step with `env` as its own env:, under the workflow's env."""
        script = self.tmp_path / "step.sh"
        script.write_text(self.step["run"], encoding="utf-8")
        # The step's own env: names what it reads; the values stand in for its expressions.
        assert set(self.step["env"]) == set(env)
        full_env = {
            **self.inherited,
            **env,
            "PATH": self.path,
            "TMPDIR": str(self.tmp_dir),
            "RUNNER_TEMP": str(self.tmp_dir),
            "GITHUB_ENV": str(self.github_env),
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "GITHUB_OUTPUT": str(self.output),
            "CURL_LOG": str(self.log),
            "CURL_CALLS": str(self.calls_log),
            "CURL_STATUS": stubs.status,
            "CURL_BODY": stubs.body,
            "PYTHON_CALLS": str(self.python_log),
            "PYTHON_EXITS": " ".join(str(code) for code in stubs.python_exits),
        }
        if stubs.curl_exit:
            full_env["CURL_EXIT"] = str(stubs.curl_exit)
        return subprocess.run(
            [_tool("bash"), *STRICT_BASH, str(script)],
            env=full_env,
            cwd=self.tmp_path,
            capture_output=True,
            text=True,
            check=False,
        )

    def requests(self) -> list[str]:
        """The method and URL of each curl call."""
        if not self.log.exists():
            return []
        return self.log.read_text(encoding="utf-8").splitlines()

    def calls(self) -> list[dict[str, list[str]]]:
        """The arguments, stdin headers and names already in $GITHUB_ENV of each curl call."""
        if not self.calls_log.exists():
            return []
        lines = self.calls_log.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines]

    def python_calls(self) -> list[dict[str, Any]]:
        """The arguments and PROJECT_API_KEY of each python3 call."""
        if not self.python_log.exists():
            return []
        lines = self.python_log.read_text(encoding="utf-8").splitlines()
        return [json.loads(line) for line in lines]

    def exported(self) -> dict[str, str]:
        """What the step wrote to $GITHUB_ENV."""
        if not self.github_env.exists():
            return {}
        lines = self.github_env.read_text(encoding="utf-8").splitlines()
        return dict(line.split("=", 1) for line in lines)

    def outputs(self) -> dict[str, str]:
        """What the step wrote to $GITHUB_OUTPUT, one name=value a line."""
        if not self.output.exists():
            return {}
        lines = self.output.read_text(encoding="utf-8").splitlines()
        return dict(line.split("=", 1) for line in lines)

    def temporary_files(self) -> list[str]:
        """The files the step left in $RUNNER_TEMP."""
        return sorted(path.name for path in self.tmp_dir.iterdir())


def assert_key_only_on_stdin(step: Step) -> None:
    """Every request sent the project key in a header curl read from stdin, never in argv."""
    calls = step.calls()
    assert calls, "the step sent no request"
    for call in calls:
        assert f"Authorization: Bearer {PROJECT_API_KEY}" in call["headers"]
        assert not [arg for arg in call["argv"] if PROJECT_API_KEY in arg], call["argv"]
        assert "@-" in call["argv"]


def interpreter_flags(call: dict[str, Any]) -> list[str]:
    """The options a step gave python3 before scratch_envs.py."""
    argv = [str(arg) for arg in call["argv"]]
    assert SCRIPT in argv, argv
    return argv[: argv.index(SCRIPT)]


def script_args(call: dict[str, Any]) -> argparse.Namespace:
    """The arguments a step gave scratch_envs.py, as the script's own parser reads them.

    The script holds the key, so it must run isolated (-I), and get the key in its environment
    and never on its command line.
    """
    argv = [str(arg) for arg in call["argv"]]
    assert "-I" in interpreter_flags(call), argv
    assert not [arg for arg in argv if PROJECT_API_KEY in arg], argv
    assert call["PROJECT_API_KEY"] == PROJECT_API_KEY
    return scratch_envs.build_parser().parse_args(argv[argv.index(SCRIPT) + 1 :])


def job_step(job: str, name: str, tmp_path: Path) -> Step:
    """A step of tests.yml, ready to run."""
    return Step(TESTS, find_step(TESTS, job, name), tmp_path)


# --- deleting the scratch environment -------------------------------------------


@pytest.fixture(params=sorted(JOBS))
def job(request: pytest.FixtureRequest) -> str:
    """Each job that creates a scratch environment."""
    job = request.param
    assert isinstance(job, str)
    return job


def run_delete(
    step: Step, *, env_id: str, env_key: str, exit_code: int = 0
) -> subprocess.CompletedProcess[str]:
    """Runs a delete step against the stand-in python3."""
    env = {"ENV_ID": env_id, "ENV_KEY": env_key, "PROJECT_API_KEY": PROJECT_API_KEY}
    return step.run_with(env, Stubs(python_exits=(exit_code,)))


@pytest.mark.parametrize(("env_id", "env_key"), [(ENV_ID, ENV_KEY), ("", ENV_KEY), ("", "")])
def test_the_delete_step_hands_the_script_the_recorded_id_and_key(
    job: str, tmp_path: Path, env_id: str, env_key: str
) -> None:
    """With no id or no key the script deletes by the other, or sends nothing.

    It finds the project from the key itself, so the step depends on no other step's output.
    """
    step = job_step(job, DELETE_STEP, tmp_path)

    result = run_delete(step, env_id=env_id, env_key=env_key)

    assert result.returncode == 0, result.stdout + result.stderr
    assert step.requests() == []
    [call] = step.python_calls()
    assert interpreter_flags(call) == TESTS_YML_FLAGS
    args = script_args(call)
    assert (args.command, args.id, args.key) == ("delete", env_id, env_key)
    assert args.summary == str(step.summary)
    assert args.api_url == "https://api.permit.io"


@pytest.mark.parametrize("exit_code", [1, 2])
def test_a_leak_fails_the_delete_step(job: str, tmp_path: Path, exit_code: int) -> None:
    """The step fails with the script's exit, so a leak shows on the run."""
    step = job_step(job, DELETE_STEP, tmp_path)

    result = run_delete(step, env_id=ENV_ID, env_key=ENV_KEY, exit_code=exit_code)

    assert result.returncode == exit_code


def test_the_delete_step_runs_last_whatever_happened_and_outlasts_the_script(job: str) -> None:
    """always(), even after a cancel; continue-on-error, as a leak says nothing about the PDP.

    The step's timeout would stop the script before it reports a leak.
    """
    steps = TESTS["jobs"][job]["steps"]
    delete = find_step(TESTS, job, DELETE_STEP)
    assert steps[-1] == delete
    assert delete["if"] == "always()"
    assert delete["continue-on-error"] is True
    assert delete["env"] == {
        "ENV_ID": "${{ env.ENV_ID }}",
        "ENV_KEY": "${{ env.ENV_KEY }}",
        "PROJECT_API_KEY": PROJECT_SECRET,
    }
    seconds = scratch_envs.SCOPE_SECONDS + scratch_envs.ENVIRONMENT_SECONDS
    assert delete["timeout-minutes"] * 60 > seconds + 60


# --- finding the project, creating the environment and reading its key ----------


def test_the_project_is_found_before_the_environment_is_created_and_its_key_read(
    job: str,
) -> None:
    """The three steps run in order, under one condition, before the job's other work.

    The project step's output is the only place the other two get the project's id.
    """
    steps = TESTS["jobs"][job]["steps"]
    project = find_step(TESTS, job, PROJECT_STEP)
    create = find_step(TESTS, job, CREATE_STEP)
    fetch = find_step(TESTS, job, FETCH_STEP)
    assert project["id"] == "project"
    assert project.get("if") == create.get("if") == fetch.get("if")
    assert steps.index(project) == 1, "first after the checkout"
    assert steps.index(project) + 2 == steps.index(create) + 1 == steps.index(fetch)
    assert project["env"] == {"PROJECT_API_KEY": PROJECT_SECRET}
    assert create["env"]["PROJECT_ID"] == PROJECT_OUTPUT
    assert fetch["env"]["PROJECT_ID"] == PROJECT_OUTPUT
    assert fetch["env"]["ENV_ID"] == "${{ env.ENV_ID }}"
    assert create["env"]["ENV_SUFFIX"] == JOBS[job]
    assert create["env"]["RUN_ID"] == "${{ github.run_id }}"
    assert create["env"]["RUN_ATTEMPT"] == "${{ github.run_attempt }}"
    # The script asks for the scope once, and retries for at most SCOPE_SECONDS.
    assert project["timeout-minutes"] * 60 > scratch_envs.SCOPE_SECONDS + 60


def test_pdp_tester_always_makes_its_environment() -> None:
    """pdp-tester never runs on a pull request, so no run of it is Dependabot's."""
    for name in (PROJECT_STEP, CREATE_STEP, FETCH_STEP):
        assert "if" not in find_step(TESTS, "pdp-tester", name)


def test_helm_test_makes_its_environment_except_on_a_dependabot_pull_request() -> None:
    """On Dependabot's pull requests the three steps skip; the delete step then sends nothing."""
    for name in (PROJECT_STEP, CREATE_STEP, FETCH_STEP):
        assert find_step(TESTS, "helm_test", name)["if"] == "env.WITH_SCRATCH_ENV == 'true'"


@pytest.mark.parametrize("exit_code", [0, 2])
def test_the_project_step_runs_the_script_and_fails_with_it(
    job: str, tmp_path: Path, exit_code: int
) -> None:
    """Exit 2, the script's for a missing or wrong key, fails the step and so the job."""
    step = job_step(job, PROJECT_STEP, tmp_path)

    result = step.run_with({"PROJECT_API_KEY": PROJECT_API_KEY}, Stubs(python_exits=(exit_code,)))

    assert result.returncode == exit_code
    assert step.requests() == []
    [call] = step.python_calls()
    assert interpreter_flags(call) == TESTS_YML_FLAGS
    args = script_args(call)
    assert args.command == "project"
    assert args.github_output == str(step.output)
    assert args.api_url == "https://api.permit.io"


CREATED_KEY = "pdp-ci-123-1-leg"
ANOTHER_ENV = "pdp-ci-123-1-other"
CREATED = json.dumps({"id": ENV_ID, "key": CREATED_KEY, "name": CREATED_KEY})


def run_create(
    step: Step, stubs: Stubs, *, run: tuple[str, str] = ("123", "1"), suffix: str = "leg"
) -> subprocess.CompletedProcess[str]:
    """Runs a create step for a run id and attempt, with ENV_SUFFIX at `suffix`."""
    env = {
        "PROJECT_ID": PROJECT_ID,
        "RUN_ID": run[0],
        "RUN_ATTEMPT": run[1],
        "ENV_SUFFIX": suffix,
        "PROJECT_API_KEY": PROJECT_API_KEY,
    }
    return step.run_with(env, stubs)


def run_fetch(step: Step, stubs: Stubs) -> subprocess.CompletedProcess[str]:
    """Runs a fetch step for ENV_ID."""
    env = {"PROJECT_ID": PROJECT_ID, "ENV_ID": ENV_ID, "PROJECT_API_KEY": PROJECT_API_KEY}
    return step.run_with(env, stubs)


@pytest.fixture
def create(job: str, tmp_path: Path) -> Step:
    """The job's create step."""
    return job_step(job, CREATE_STEP, tmp_path)


@pytest.fixture
def fetch(job: str, tmp_path: Path) -> Step:
    """The job's fetch step."""
    return job_step(job, FETCH_STEP, tmp_path)


@pytest.mark.parametrize("status", ["200", "201"])
def test_create_records_the_key_and_the_id_and_sends_the_project_key_on_stdin(
    create: Step, status: str
) -> None:
    """A 2xx naming the key: both recorded for the later steps, no file left behind."""
    result = run_create(create, Stubs(status=status, body=CREATED))

    assert result.returncode == 0, result.stdout + result.stderr
    assert create.requests() == [f"POST {ENVS_URL}"]
    assert [call["github_env"] for call in create.calls()] == [["ENV_KEY"]]
    assert create.exported() == {"ENV_KEY": CREATED_KEY, "ENV_ID": ENV_ID}
    assert create.temporary_files() == []
    assert_key_only_on_stdin(create)


@pytest.mark.parametrize(
    "body",
    [
        "{}",
        json.dumps({"id": None, "key": CREATED_KEY}),
        json.dumps({"id": ENV_ID}),
        json.dumps({"id": ENV_ID, "key": ANOTHER_ENV}),
        "not json",
        "",
    ],
)
def test_create_fails_on_a_2xx_without_this_keys_id_having_recorded_the_key(
    create: Step, body: str
) -> None:
    """The key comes first, so the delete step can still find what the POST created."""
    result = run_create(create, Stubs(status="200", body=body))

    assert result.returncode == 1
    assert [call["github_env"] for call in create.calls()] == [["ENV_KEY"]]
    assert create.exported() == {"ENV_KEY": CREATED_KEY}
    assert "::error title=Env creation failed::" in result.stdout
    assert create.temporary_files() == []


@pytest.mark.parametrize("status", ["409", "422", "429", "500", "503"])
@pytest.mark.parametrize(
    "error",
    [
        {"id": ERROR_ID, "error_code": "DUPLICATE_ENTITY", "title": "x"},
        {"id": ERROR_ID, "key": CREATED_KEY, "error_code": "UNEXPECTED_ERROR"},
    ],
    ids=["error", "error naming the key"],
)
def test_create_takes_no_id_from_an_error_answer(
    create: Step, status: str, error: dict[str, str]
) -> None:
    """The API's error answers carry an id of their own, which finds no environment."""
    result = run_create(create, Stubs(status=status, body=json.dumps(error)))

    assert result.returncode == 1
    assert create.exported() == {"ENV_KEY": CREATED_KEY}
    assert result.stdout.strip() == (
        f"::error title=Env creation failed::Creating {CREATED_KEY} got HTTP {status}"
        " (curl_exit=0)."
    )


@pytest.mark.parametrize(("curl_exit", "status"), [(28, "000"), (23, "none"), (6, "000")])
def test_create_that_gets_no_answer_names_curls_exit(
    create: Step, curl_exit: int, status: str
) -> None:
    """A timeout or a failed transfer is named in the error, with the key still recorded."""
    result = run_create(create, Stubs(curl_exit=curl_exit))

    assert result.returncode == 1
    assert create.exported() == {"ENV_KEY": CREATED_KEY}
    assert f"got HTTP {status} (curl_exit={curl_exit})." in result.stdout
    assert create.temporary_files() == []


def test_fetch_masks_the_environment_key_and_makes_it_the_steps_output(fetch: Step) -> None:
    """Masked before it is an output, printed nowhere else, and not put in $GITHUB_ENV.

    The project key goes to curl on stdin.
    """
    result = run_fetch(fetch, Stubs(body=json.dumps({"secret": ENV_API_KEY})))

    assert result.returncode == 0, result.stdout + result.stderr
    assert fetch.requests() == [f"GET https://api.permit.io/v2/api-key/{PROJECT_ID}/{ENV_ID}"]
    assert result.stdout.splitlines() == [f"::add-mask::{ENV_API_KEY}"]
    assert fetch.outputs() == {"key": ENV_API_KEY}
    assert fetch.exported() == {}
    assert fetch.temporary_files() == []
    assert_key_only_on_stdin(fetch)


@pytest.mark.parametrize("secret", [f"{ENV_API_KEY}\nkey=another", f"{ENV_API_KEY}\r"])
def test_fetch_refuses_a_key_of_more_than_one_line(fetch: Step, secret: str) -> None:
    """A mask covers one line, and a second line in $GITHUB_OUTPUT would be an output of its own."""
    result = run_fetch(fetch, Stubs(body=json.dumps({"secret": secret})))

    assert result.returncode == 1
    assert result.stdout.strip() == (
        "::error title=API key fetch failed::The scratch environment's key is not one line."
    )
    assert fetch.outputs() == {}
    assert fetch.temporary_files() == []


@pytest.mark.parametrize("body", ["{}", '{"secret": null}', '{"secret": ""}', "not json"])
def test_fetch_fails_without_a_key(fetch: Step, body: str) -> None:
    """A 200 with no key in it fails the step and gives no output."""
    result = run_fetch(fetch, Stubs(body=body))

    assert result.returncode == 1
    assert "::error title=API key fetch failed::" in result.stdout
    assert "got HTTP 200 (curl_exit=0)." in result.stdout
    assert fetch.outputs() == {}
    assert fetch.temporary_files() == []


@pytest.mark.parametrize("status", ["201", "403", "404", "500"])
def test_fetch_takes_no_key_from_an_answer_other_than_200(fetch: Step, status: str) -> None:
    """Only a 200 carries the key; nothing else is read, printed or given as output."""
    result = run_fetch(fetch, Stubs(status=status, body=json.dumps({"secret": ENV_API_KEY})))

    assert result.returncode == 1
    assert f"got HTTP {status} (curl_exit=0)." in result.stdout
    assert ENV_API_KEY not in result.stdout + result.stderr
    assert fetch.outputs() == {}


KEY_OUTPUT = "${{ steps.env-api-key.outputs.key }}"
# The one step of each job that needs the scratch environment's key, and the variable it reads.
KEY_READERS = {
    "pdp-tester": ("Run PDP tester against the local Docker PDP image", "TOKEN"),
    "helm_test": ("Deploy Helm Chart in Kind Cluster", "PDP_API_KEY"),
}


def test_only_the_step_that_needs_the_environment_key_gets_it(job: str) -> None:
    """The fetch step's output reaches one step, in its env; no other step has the key."""
    assert find_step(TESTS, job, FETCH_STEP)["id"] == "env-api-key"
    readers = [
        (step.get("name"), name)
        for step in TESTS["jobs"][job]["steps"]
        for name, value in (step.get("env") or {}).items()
        if "ENV_API_KEY" in str(value) or "steps.env-api-key" in str(value)
    ]
    assert readers == [KEY_READERS[job]]
    name, variable = KEY_READERS[job]
    assert find_step(TESTS, job, name)["env"][variable] == KEY_OUTPUT
    assert yaml.safe_dump(TESTS["jobs"][job]).count("steps.env-api-key") == 1


def test_fetch_that_gets_no_answer_names_curls_exit(fetch: Step) -> None:
    """A timeout is named in the error."""
    result = run_fetch(fetch, Stubs(curl_exit=28))

    assert result.returncode == 1
    assert "got HTTP 000 (curl_exit=28)." in result.stdout
    assert fetch.outputs() == {}
    assert fetch.temporary_files() == []


# --- the sweep, against tests.yml and the script ----------------------------------

# GitHub stops a job on its hosted runners after 6 hours.
LONGEST_JOB_MINUTES = 360


def test_the_sweep_works_on_the_project_and_keys_of_tests_yml() -> None:
    """The project is the one the key belongs to, which the script asks the API for.

    No workflow names it, and the prefix tests.yml gives its keys is the one the script sweeps.
    """
    sweep_step = find_step(SWEEP, "sweep", "Sweep")
    for job in JOBS:
        project_step = find_step(TESTS, job, PROJECT_STEP)
        assert sweep_step["env"]["PROJECT_API_KEY"] == project_step["env"]["PROJECT_API_KEY"]
    assert "PROJECT_ID" not in SWEEP.get("env", {})
    assert "PROJECT_ID" not in TESTS["env"]
    assert TESTS["env"]["SCRATCH_ENV_PREFIX"] == scratch_envs.ENV_PREFIX


def test_the_sweep_age_is_past_the_end_of_any_run_that_could_use_the_environment() -> None:
    """No job that creates an environment can still be running when the sweep takes it."""
    hours = float(SWEEP["env"]["MAX_AGE_HOURS"])
    assert hours >= scratch_envs.MIN_AGE_HOURS
    assert hours * 60 >= LONGEST_JOB_MINUTES
    for job in JOBS:
        assert TESTS["jobs"][job]["timeout-minutes"] < hours * 60
        assert TESTS["jobs"][job]["timeout-minutes"] < scratch_envs.MIN_AGE_HOURS * 60


def test_every_scratch_environment_key_tests_yml_makes_is_one_the_sweep_takes(
    tmp_path: Path,
) -> None:
    """Each create step's key, built by its own bash, has the run's id and is a CI key."""
    run = ("49056408497", "2")
    keys = []
    for job in JOBS:
        step = job_step(job, CREATE_STEP, tmp_path / job)
        suffix = step.step["env"]["ENV_SUFFIX"]
        run_create(step, Stubs(status="500"), run=run, suffix=suffix)
        keys.append(step.exported()["ENV_KEY"])

    assert keys == [f"pdp-ci-{run[0]}-{run[1]}-{JOBS[job]}" for job in JOBS]
    for key in keys:
        assert scratch_envs.is_ci_key(key), key


def run_sweep(step: Step, *, delete: str) -> subprocess.CompletedProcess[str]:
    """Runs the sweep step against the stand-in python3."""
    return step.run_with({"PROJECT_API_KEY": PROJECT_API_KEY, "DELETE": delete})


@pytest.fixture
def sweep(tmp_path: Path) -> Step:
    """The sweep step of scratch-env-sweep.yml."""
    return Step(SWEEP, find_step(SWEEP, "sweep", "Sweep"), tmp_path)


@pytest.mark.parametrize("delete", ["true", "false"])
def test_the_sweep_step_runs_the_script_with_arguments_its_parser_reads(
    sweep: Step, delete: str
) -> None:
    """The sweep step's command is one scratch_envs.py takes, with the key in its environment."""
    result = run_sweep(sweep, delete=delete)

    assert result.returncode == 0, result.stdout + result.stderr
    [call] = sweep.python_calls()
    args = script_args(call)
    assert args.command == "sweep"
    assert args.delete is (delete == "true")
    assert args.older_than_hours == float(sweep.inherited["MAX_AGE_HOURS"])
    assert args.summary == str(sweep.summary)
    assert args.github_output == str(sweep.output)
    assert args.api_url == "https://api.permit.io"


# --- curl time limits and secrets on command lines --------------------------------

CURL = re.compile(r"(?<![\w-])curl(?![\w-])")
TIME_LIMIT = re.compile(r"(?<!\S)(--max-time|-m)(\s|=)")
DOCKER = re.compile(r"(?<![\w-])docker(?![\w-])")
SCRATCH_ENVS = re.compile(r"scratch_envs\.py")
# The variables the workflows hold a Permit key in: the CI project's, or a scratch environment's.
# A process's command line is readable by every other process on the runner, and shows in error
# messages and traces.
PERMIT_KEY_VARIABLES = [
    "PROJECT_API_KEY",
    "PERMITIO_SDK_CI_PROJECT_API_KEY",
    "ENV_API_KEY",
    "PDP_API_KEY",
    "TOKEN",
]
PERMIT_KEY_VARIABLE = re.compile(rf"\$\{{?({'|'.join(PERMIT_KEY_VARIABLES)})\b")


def commands(script: str, program: re.Pattern[str]) -> list[str]:
    """Each command line of a bash script that runs `program`, continuations joined."""
    joined = re.sub(r"\\\n", " ", script)
    return [
        line.strip()
        for line in joined.splitlines()
        if not line.lstrip().startswith("#") and program.search(line)
    ]


def test_every_curl_of_the_scratch_environment_steps_has_a_time_limit(job: str) -> None:
    """With none, a call that hangs holds the job until the job's timeout."""
    found = []
    for name in (CREATE_STEP, FETCH_STEP):
        for command in commands(find_step(TESTS, job, name)["run"], CURL):
            assert TIME_LIMIT.search(command), f"{job}: {name}: {command}"
            found.append(command)
    assert len(found) == 2, found


def test_commands_finds_continued_lines_and_skips_comments() -> None:
    """A command split with backslashes is one line; a comment is none."""
    script = "# curl in a comment\nx=$(curl -sS \\\n  --max-time 5 https://a)\necho curly\n"

    assert commands(script, CURL) == ["x=$(curl -sS    --max-time 5 https://a)"]


def test_no_curl_docker_or_scratch_envs_command_line_holds_a_permit_key() -> None:
    """The Permit keys reach these programs through stdin or the environment only.

    Other secrets are not checked. The "Post that the run failed" fallback step, which is the
    same in each of the organization's repositories and is kept so, passes its Slack webhook
    URL to curl as an argument (`${webhook}`).
    """
    checked: list[str] = []
    for path in sorted(WORKFLOWS.glob("*.y*ml")):
        workflow = _read_workflow(path.name)
        for job_id, job in workflow["jobs"].items():
            for step in job.get("steps", []):
                run = str(step.get("run", ""))
                found = [commands(run, program) for program in (CURL, DOCKER, SCRATCH_ENVS)]
                for command in [line for lines in found for line in lines]:
                    where = f"{path.name}: {job_id}: {step.get('name')}"
                    assert not PERMIT_KEY_VARIABLE.search(command), f"{where}: {command}"
                    checked.append(command)
    # The project, delete and sweep steps' scratch_envs.py, and the create and fetch curls.
    assert len([command for command in checked if SCRATCH_ENVS.search(command)]) >= 5, checked
    assert len([command for command in checked if CURL.search(command)]) >= 4, checked


@pytest.mark.parametrize(
    "command",
    [
        'curl -H "Authorization: Bearer ${PROJECT_API_KEY}" https://a',
        'docker run -e PDP_API_KEY="$ENV_API_KEY" image',
        'docker run -e "PDP_API_KEY=${PDP_API_KEY}" image',
        'curl -H "Authorization: Bearer ${PERMITIO_SDK_CI_PROJECT_API_KEY}" https://a',
        "python3 -I -S .github/scripts/scratch_envs.py delete --key $TOKEN",
    ],
)
def test_the_key_check_finds_a_permit_key_on_a_command_line(command: str) -> None:
    """Each form a Permit key on a command line takes is caught."""
    assert PERMIT_KEY_VARIABLE.search(command)


def test_the_key_check_passes_a_variable_docker_reads_from_the_environment() -> None:
    """`-e NAME` with no value makes docker read the variable from its own environment."""
    assert not PERMIT_KEY_VARIABLE.search("docker run -d -e PDP_API_KEY -e PDP_DEBUG=true image")
