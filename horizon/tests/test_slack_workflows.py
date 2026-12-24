"""The rules every Slack post in the workflows follows (repo standard NOTIF-2).

Every message is posted with the shared Slack action, permitio/actions/slack-notify, from a notify
job (`notify` or `notify-*`) that runs whatever ended before it, except where the verified secrets
are, which the job that found them posts. The action's own tests check what a message says; these
check what each workflow hands it. The last step of a notify job, "Post that the message was not
posted", is bash that posts with curl when the action did not start; it is the same in every notify
job, and these tests run it with a stand-in curl.
"""

import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any, NamedTuple

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
STRICT_BASH = ("--noprofile", "--norc", "-euo", "pipefail")

SLACK_ACTION = "permitio/actions/slack-notify@"
SECURITY = "PERMITIO_SECURITY_ALERTS_SLACK_WEBHOOK_URL"
RND = "PERMITIO_RND_SLACK_WEBHOOK_URL"


class Post(NamedTuple):
    """The message a job posts, and the secret of the channel it belongs in (NOTIF-6)."""

    message: str
    secret: str


# Every notify job, by workflow file and job.
NOTIFY_JOBS = {
    ("scheduled-security-scan.yml", "notify"): Post("security-scan", SECURITY),
    ("release.yml", "notify"): Post("release", RND),
    ("tests.yml", "notify-gate-failure"): Post("checks", RND),
    ("tests.yml", "notify-ci-failure"): Post("checks", RND),
    ("workflow-hardening.yml", "notify-hardening-failure"): Post("checks", RND),
    ("scratch-env-sweep.yml", "notify"): Post("sweep", RND),
}
POSTS = {
    **NOTIFY_JOBS,
    ("scheduled-security-scan.yml", "trufflehog"): Post("verified-secrets", SECURITY),
}
NOTIFY_JOB = re.compile(r"notify(?:-[\w-]+)?")
NOT_POSTED = "Post that the message was not posted"
SLACK_HOOK = "https://hooks.slack.com/services/T000/B000/planted"
UPSTREAM = "permitio/PDP"
RUN_URL = f"https://github.com/{UPSTREAM}/actions/runs/42"
# Records its arguments, its --config file and the body on stdin in CURL_LOG, prints FAKE_STDERR
# to stderr and exits FAKE_EXIT: the network, which these tests do not reach.
FAKE_CURL = """\
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
config = Path(args[args.index("--config") + 1]).read_text(encoding="utf-8")
call = {"args": args, "config": config, "payload": json.load(sys.stdin)}
with open(os.environ["CURL_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps(call) + "\\n")
sys.stderr.write(os.environ.get("FAKE_STDERR", ""))
sys.exit(int(os.environ.get("FAKE_EXIT", "0")))
"""


def _tool(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        msg = f"{name} is not on PATH; these tests run the workflow's bash, which needs it"
        raise FileNotFoundError(msg)
    return path


DOCS = {
    path.name: yaml.safe_load(path.read_text(encoding="utf-8"))
    for path in sorted(WORKFLOWS.glob("*.y*ml"))
}


def _jobs() -> Iterator[tuple[tuple[str, str], dict[str, Any]]]:
    """Every job, by workflow file and job."""
    for name, document in DOCS.items():
        for job_id, job in document["jobs"].items():
            yield (name, job_id), job


def _job(where: tuple[str, str]) -> dict[str, Any]:
    name, job_id = where
    job: dict[str, Any] = DOCS[name]["jobs"][job_id]
    return job


def _post(where: tuple[str, str]) -> dict[str, Any]:
    """The one step of a job that posts with the action."""
    [post] = [
        step for step in _job(where)["steps"] if str(step.get("uses", "")).startswith(SLACK_ACTION)
    ]
    return post


def _needs(job: dict[str, Any]) -> list[str]:
    needs = job.get("needs") or []
    return [needs] if isinstance(needs, str) else list(needs)


def _config(where: tuple[str, str]) -> dict[str, Any]:
    config: dict[str, Any] = json.loads(_post(where)["with"]["config"])
    return config


every_post = pytest.mark.parametrize("where", sorted(POSTS), ids=":".join)
every_notify_job = pytest.mark.parametrize("where", sorted(NOTIFY_JOBS), ids=":".join)


def test_every_slack_webhook_goes_to_a_post_with_the_action_or_to_its_last_step() -> None:
    """A new post uses the action, and is listed in POSTS with its message and its channel."""
    posts: dict[tuple[str, str], Post] = {}
    for where, job in _jobs():
        for step in job.get("steps") or []:
            text = json.dumps(step)
            if str(step.get("uses", "")).startswith(SLACK_ACTION):
                assert where not in posts, f"{where}: two posts in one job"
                secret = re.fullmatch(r"\$\{\{ secrets\.(\w+) \}\}", step["with"]["webhook-url"])
                assert secret is not None, where
                assert text.count("secrets.") == 1, f"{where}: the post holds another secret"
                posts[where] = Post(step["with"]["message"], secret[1])
            elif step.get("name") != NOT_POSTED:
                assert "SLACK" not in text.upper(), f"{where}: {step.get('name')}: use the action"
    assert posts == POSTS


def test_every_notify_job_is_listed() -> None:
    """The rules below hold for each job named `notify` or `notify-*`."""
    found = {where for where, _ in _jobs() if NOTIFY_JOB.fullmatch(where[1])}
    assert found == set(NOTIFY_JOBS)


@every_post
def test_a_post_that_slack_refuses_fails_its_job(where: tuple[str, str]) -> None:
    """The action fails its step then; continue-on-error would hide that."""
    assert "continue-on-error" not in _job(where)
    assert "continue-on-error" not in _post(where)


@every_post
def test_a_post_is_no_dry_run_and_writes_no_job_summary(where: tuple[str, str]) -> None:
    """A dry run posts nothing. Anybody can read the job summary of a public repository."""
    assert {"dry-run", "job-summary"}.isdisjoint(_post(where)["with"])


@every_post
def test_only_a_scheduled_workflow_says_itself_when_a_missing_webhook_is_an_error(
    where: tuple[str, str],
) -> None:
    """The event of a schedule may not say that the repository is a fork; every other event does.

    So the action itself warns in a fork and fails on permitio/PDP, except where it cannot tell.
    """
    triggers = DOCS[where[0]].get("on") or DOCS[where[0]].get(True)
    by_repository = f"${{{{ github.repository == '{UPSTREAM}' && 'error' || 'warn' }}}}"
    expected = by_repository if "schedule" in triggers else None
    assert _post(where)["with"].get("if-no-webhook") == expected


PLACEHOLDER = re.compile(r"\{(needs|steps|env)\.([\w-]+)(?:\.([\w.-]+))?\}")


@every_post
def test_a_message_reads_only_jobs_steps_and_outputs_that_exist(where: tuple[str, str]) -> None:
    """A renamed job, step or output would leave the message without its value."""
    job, post = _job(where), _post(where)
    needs = _needs(job)
    jobs = DOCS[where[0]]["jobs"]
    steps = {step["id"] for step in job["steps"] if "id" in step}
    if needs:
        assert post["with"]["needs"] == "${{ toJSON(needs) }}"
    for kind, name, rest in PLACEHOLDER.findall(post["with"]["config"]):
        if kind == "env":
            assert name in (post.get("env") or {}) | (DOCS[where[0]].get("env") or {}), name
        elif kind == "needs":
            assert name in needs, name
            assert rest.removeprefix("outputs.") in jobs[name]["outputs"], f"{name}.{rest}"
        else:
            assert name in steps, name
            assert post["with"]["steps"] == "${{ toJSON(steps) }}"
    config = _config(where)
    for part in [config, *config.get("parts", []), *config.get("jobs", [])]:
        if not isinstance(part, dict):
            assert part in needs, part
            continue
        for key, known in (("job", set(needs)), ("step", steps)):
            named = part.get(key, [])
            assert set([named] if isinstance(named, str) else named) <= known, part


@every_notify_job
def test_a_notify_job_runs_after_anything_with_no_rights(where: tuple[str, str]) -> None:
    """It runs whatever ended before it, and holds only what its own steps read."""
    job = _job(where)
    assert str(job.get("if", "")).startswith("${{ always()")
    reads = {"contents": "read", "pull-requests": "read", "security-events": "read"}
    expected = reads if where == ("scheduled-security-scan.yml", "notify") else {}
    assert job["permissions"] == expected


@every_notify_job
def test_a_notify_job_ends_with_the_post_and_the_step_for_an_action_that_did_not_start(
    where: tuple[str, str],
) -> None:
    """The last step needs nothing that another step brings, and posts to the same channel."""
    post, last = _job(where)["steps"][-2:]
    assert (post["id"], post["if"]) == ("post", "${{ always() }}")
    assert post == _post(where)
    assert last["name"] == NOT_POSTED
    assert last["if"] == "${{ always() && steps.post.outputs.outcome == '' }}"
    assert "continue-on-error" not in last
    assert last["run"] == _job(("scheduled-security-scan.yml", "notify"))["steps"][-1]["run"]
    assert last["env"]["WEBHOOK"] == post["with"]["webhook-url"]
    # Nothing escapes the text, so it holds no branch, tag or other text from outside.
    expressions = set(re.findall(r"\$\{\{ (.+?) \}\}", last["env"]["TEXT"]))
    allowed = {"github.repository"} | {f"needs.{needed}.result" for needed in _needs(_job(where))}
    assert expressions <= allowed


def test_the_live_credentials_are_the_first_part_of_the_security_message() -> None:
    """The message says the parts in this order, so a live credential comes before a CVE."""
    [first, *_] = _config(("scheduled-security-scan.yml", "notify"))["parts"]
    assert (first["type"], first["job"]) == ("trufflehog", "trufflehog")


def test_the_places_of_the_verified_secrets_are_posted_from_the_file_the_scan_writes() -> None:
    """The scan fails when it verified a secret, and only then is there a place to post."""
    where = ("scheduled-security-scan.yml", "trufflehog")
    post = _post(where)
    assert post["if"] == "${{ failure() }}"
    [scan] = [step for step in _job(where)["steps"] if step.get("id") == "scan"]
    assert _config(where)["file"] == scan["env"]["LOCATIONS_FILE"]
    assert _job(where)["outputs"]["locations_post"] == f"${{{{ steps.{post['id']}.outcome }}}}"


def test_no_job_needs_a_slack_notify_job() -> None:
    """A notify job comes last and gates nothing, so a post that fails cannot stop a release."""
    for (name, job_id), job in _jobs():
        for needed in _needs(job):
            assert (name, needed) not in NOTIFY_JOBS, f"{name}: {job_id}: {needed}"


# A step's `if:` that starts with always(), alone or before the step's own gate.
STARTS_WITH_ALWAYS = re.compile(r"\$\{\{ always\(\)(?: && .+)? \}\}")


def _runs_whatever_came_before(step: dict[str, Any]) -> bool:
    """Whether `step` runs after a cancel and after a step before it failed, its gate aside."""
    return STARTS_WITH_ALWAYS.fullmatch(str(step.get("if", ""))) is not None


@every_notify_job
def test_every_step_of_a_slack_notify_job_runs_whatever_came_before(
    where: tuple[str, str],
) -> None:
    """A step with no `if:` runs on success(), so after a cancel or a failure it would not."""
    for step in _job(where)["steps"]:
        assert _runs_whatever_came_before(step), f"{step['name']}: {step.get('if')}"


@pytest.mark.parametrize(
    "condition",
    [
        "${{ always() }}",
        "${{ always() && steps.download.outcome == 'success' }}",
        "${{ always() && steps.post.outputs.outcome == '' }}",
    ],
)
def test_runs_whatever_came_before_takes_always_first(condition: str) -> None:
    """always() first, alone or before the step's own gate."""
    assert _runs_whatever_came_before({"name": "s", "if": condition})


@pytest.mark.parametrize(
    "step",
    [
        {"name": "s"},
        {"name": "s", "if": "always()"},
        {"name": "s", "if": "${{ !cancelled() }}"},
        {"name": "s", "if": "${{ failure() && always() }}"},
        {"name": "s", "if": "${{ always() || failure() }}"},
        {"name": "s", "if": "${{ steps.always.outcome == 'success' }}"},
    ],
)
def test_runs_whatever_came_before_needs_always_first(step: dict[str, Any]) -> None:
    """Anything but always() first, joined with &&, can skip the step."""
    assert not _runs_whatever_came_before(step)


class LastStep:
    """Runs a notify job's last step, with a stand-in curl."""

    def __init__(self, tmp_path: Path, where: tuple[str, str]) -> None:
        self.tmp_path = tmp_path
        step = _job(where)["steps"][-1]
        self.bash = step["run"]
        self.text = re.sub(
            r"\$\{\{ needs\.[\w-]+\.result \}\}",
            "failure",
            step["env"]["TEXT"].replace("${{ github.repository }}", UPSTREAM),
        )
        assert "${{" not in self.text
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        curl = bin_dir / "curl"
        curl.write_text(f"#!{_tool('python3')}\n{FAKE_CURL}", encoding="utf-8")
        curl.chmod(0o755)
        self.path = f"{bin_dir}{os.pathsep}{os.environ['PATH']}"
        self.log = tmp_path / "curl.jsonl"

    def run(self, **env: str) -> subprocess.CompletedProcess[str]:
        """Run the step's bash as the workflow's default shell does, with `env` on top."""
        script = self.tmp_path / "step.sh"
        script.write_text(self.bash, encoding="utf-8")
        return subprocess.run(
            [_tool("bash"), *STRICT_BASH, str(script)],
            env={
                "PATH": self.path,
                "CURL_LOG": str(self.log),
                "WEBHOOK": SLACK_HOOK,
                "TEXT": self.text,
                "RUN": RUN_URL,
                **env,
            },
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def calls(self) -> list[dict[str, Any]]:
        """What the stand-in curl was asked to post."""
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]


@pytest.fixture(params=sorted(NOTIFY_JOBS), ids=":".join)
def last_step(request: pytest.FixtureRequest, tmp_path: Path) -> LastStep:
    """The last step of each notify job."""
    return LastStep(tmp_path, request.param)


def test_the_last_step_posts_what_failed_and_the_run_link(last_step: LastStep) -> None:
    """One line with the run's link, over HTTPS only, with retries and a time limit."""
    result = last_step.run()

    assert result.returncode == 0, result.stdout + result.stderr
    (call,) = last_step.calls()
    assert call["payload"] == {"text": f"{last_step.text} <{RUN_URL}|View the run>"}
    assert re.match(r":(?:x|rotating_light): [A-Z][\w ]+ alert: ", last_step.text)
    assert UPSTREAM in last_step.text
    assert {"--fail", "--max-time", "--retry"} <= set(call["args"])
    assert call["args"][call["args"].index("--proto") + 1] == "=https"


def test_the_last_step_shows_the_webhook_to_curl_only(last_step: LastStep) -> None:
    """Not on curl's command line, which other processes read, and not in the public log."""
    result = last_step.run()

    (call,) = last_step.calls()
    assert call["config"] == f'url = "{SLACK_HOOK}"\n'
    assert not any(SLACK_HOOK in argument for argument in call["args"])
    assert result.stdout + result.stderr == ""


def test_the_last_step_fails_when_slack_refuses_it(last_step: LastStep) -> None:
    """A refused post fails the step, without printing the webhook."""
    refused = "curl: (22) The requested URL returned error: 403\n"
    result = last_step.run(FAKE_EXIT="22", FAKE_STDERR=refused)

    assert result.returncode == 22
    assert (result.stdout, result.stderr) == ("", refused)
    assert len(last_step.calls()) == 1
