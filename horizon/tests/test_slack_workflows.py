"""The rules every Slack post in the workflows follows (repo standard NOTIF-2).

The security scan and the release post through a TypeScript script in .github/scripts
(`node .github/scripts/<message>-slack.ts`), from a `notify` job that runs whatever ended
before it. The job's last step, "Post that the run failed", is bash that posts with curl when
the script's post did not succeed; it is the same in every notify job, and these tests run it
with a stand-in curl. The gate alerts on main and the production redeploy's notice keep their
reusable notifier, notify-slack.yml (NOTIF-3 and NOTIF-5 keep an existing alert as it is),
which is the one Slack action left.
"""

import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
STRICT_BASH = ("--noprofile", "--norc", "-euo", "pipefail")

SLACK_ACTION = "slackapi/slack-github-action@"
# The Slack scripts (.github/scripts/slack.ts) exit 1 when Slack refuses a post.
SLACK_SCRIPT = re.compile(r"\bnode \.github/scripts/[\w-]+-slack\.ts\b")
# The one step that still posts with the Slack action: the reusable notifier the gate alerts on
# main and the redeploy's notice call.
SLACK_ACTION_EXCEPTIONS = {"notify-slack.yml: notify: Send Slack notification"}

# Every `notify` job whose post is a Slack script, and the secret it posts with (NOTIF-6).
NOTIFY_JOBS = {
    "scheduled-security-scan.yml": "SECURITY_SLACK_WEBHOOK_URL",
    "release.yml": "SLACK_WEBHOOK_URL",
}
RUN_FAILED = "Post that the run failed"
SLACK_HOOK = "https://hooks.slack.com/services/T000/B000/planted"
UPSTREAM = "permitio/PDP"
# Records its arguments and the file --data-binary names in CURL_LOG, prints FAKE_STDERR to
# stderr and exits FAKE_EXIT: the network, which these tests do not reach.
FAKE_CURL = """\
import json
import os
import sys

args = sys.argv[1:]
data = args[args.index("--data-binary") + 1]
with open(data.removeprefix("@"), encoding="utf-8") as payload:
    body = json.load(payload)
with open(os.environ["CURL_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps({"args": args, "payload": body}) + "\\n")
sys.stderr.write(os.environ.get("FAKE_STDERR", ""))
sys.exit(int(os.environ.get("FAKE_EXIT", "0")))
"""


def _tool(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        msg = f"{name} is not on PATH; these tests run the workflow's bash, which needs it"
        raise FileNotFoundError(msg)
    return path


def _jobs(path: Path) -> dict[str, dict[str, Any]]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    jobs: dict[str, dict[str, Any]] = document["jobs"]
    return jobs


def _workflow_files() -> list[Path]:
    return sorted(WORKFLOWS.glob("*.y*ml"))


def _slack_notify_jobs() -> dict[str, dict[str, Any]]:
    """The `notify` job of each workflow whose post is a Slack script, by workflow file."""
    found: dict[str, dict[str, Any]] = {}
    for path in _workflow_files():
        job = _jobs(path).get("notify")
        if job is None:
            continue
        if any(SLACK_SCRIPT.search(str(step.get("run", ""))) for step in job["steps"]):
            found[path.name] = job
    return found


def _run_failed_step(workflow_file: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The notify job of `workflow_file` and its step that posts that the run failed."""
    job = _jobs(WORKFLOWS / workflow_file)["notify"]
    steps = [step for step in job["steps"] if step.get("name") == RUN_FAILED]
    assert len(steps) == 1, f"{workflow_file}: expected one {RUN_FAILED!r} step"
    return job, steps[0]


def test_every_slack_post_is_a_script_that_fails_its_job_when_slack_rejects_it() -> None:
    """A new post goes through a *-slack.ts script, and nothing turns its failure into a pass.

    slack.ts exits 1 when Slack refuses a post; continue-on-error would hide that.
    """
    scripts: list[str] = []
    actions: set[str] = set()
    for path in _workflow_files():
        for job_id, job in _jobs(path).items():
            for step in job.get("steps") or []:
                where = f"{path.name}: {job_id}: {step.get('name', step.get('uses'))}"
                if str(step.get("uses", "")).startswith(SLACK_ACTION):
                    actions.add(where)
                if SLACK_SCRIPT.search(str(step.get("run", ""))):
                    assert "continue-on-error" not in step, where
                    assert "continue-on-error" not in job, where
                    scripts.append(where)
    assert actions == SLACK_ACTION_EXCEPTIONS
    # The security message, where verified secrets are, and the release's outcome.
    assert len(scripts) >= 3, f"expected at least 3 Slack scripts in the workflows: {scripts}"


def test_every_slack_notify_job_runs_after_anything_and_says_when_it_did_not_post() -> None:
    """The notify job runs whatever ended before it, and its last step is the same fallback."""
    jobs = _slack_notify_jobs()
    assert set(jobs) == set(NOTIFY_JOBS)
    bash = _run_failed_step("scheduled-security-scan.yml")[1]["run"]
    for name, job in jobs.items():
        assert str(job.get("if", "")).startswith("${{ always()"), name
        assert "continue-on-error" not in job, name
        (post,) = [step for step in job["steps"] if step.get("id") == "post"]
        assert SLACK_SCRIPT.search(post["run"]), name
        step = job["steps"][-1]
        assert step["name"] == RUN_FAILED, name
        assert step["if"] == "${{ always() && steps.post.outcome != 'success' }}", name
        assert "continue-on-error" not in step, name
        assert step["run"] == bash, name
        # It uses nothing the checkout brings: no repository script, no action.
        assert "uses" not in step, name
        assert ".github/" not in step["run"], name
        # The same webhook as the script's post, and the channel the message belongs in.
        secret = step["env"]["SECRET_NAME"]
        assert secret == NOTIFY_JOBS[name], name
        assert step["env"]["WEBHOOK"] == post["env"][secret] == f"${{{{ secrets.{secret} }}}}"


# A step's `if:` that starts with always(), alone or before the step's own gate.
STARTS_WITH_ALWAYS = re.compile(r"\$\{\{ always\(\)(?: && .+)? \}\}")


def _runs_whatever_came_before(step: dict[str, Any]) -> bool:
    """Whether `step` runs after a cancel and after a step before it failed, its gate aside."""
    return STARTS_WITH_ALWAYS.fullmatch(str(step.get("if", ""))) is not None


def test_every_step_of_a_slack_notify_job_runs_whatever_came_before() -> None:
    """A step with no `if:` runs on success(), so after a cancel or a failure it would not."""
    for name, job in _slack_notify_jobs().items():
        for step in job["steps"]:
            assert _runs_whatever_came_before(step), f"{name}: {step['name']}: {step.get('if')}"


@pytest.mark.parametrize(
    "condition",
    [
        "${{ always() }}",
        "${{ always() && steps.download.outcome == 'success' }}",
        "${{ always() && steps.post.outcome != 'success' }}",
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


class RunFailedPost:
    """Runs a workflow's step that posts that the run failed, with a stand-in curl."""

    def __init__(self, tmp_path: Path, workflow_file: str) -> None:
        self.tmp_path = tmp_path
        _, self.step = _run_failed_step(workflow_file)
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
        script.write_text(self.step["run"], encoding="utf-8")
        step_env = {key: str(value) for key, value in self.step.get("env", {}).items()}
        planted = {
            "PATH": self.path,
            "CURL_LOG": str(self.log),
            "RUNNER_TEMP": str(self.tmp_path),
            "GITHUB_SERVER_URL": "https://github.com",
            "GITHUB_REPOSITORY": UPSTREAM,
            "GITHUB_RUN_ID": "42",
            "GITHUB_EVENT_NAME": "schedule",
            "WEBHOOK": SLACK_HOOK,
            "DETAIL": "The detail.",
            # No job result to add, so DETAIL is what the section shows.
            "RESULT_OF": "",
            **env,
        }
        return subprocess.run(
            [_tool("bash"), *STRICT_BASH, str(script)],
            env={**step_env, **planted},
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def calls(self) -> list[dict[str, Any]]:
        """What the stand-in curl was asked to post."""
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]


@pytest.fixture(params=sorted(NOTIFY_JOBS))
def run_failed(request: pytest.FixtureRequest, tmp_path: Path) -> RunFailedPost:
    """The fallback step of each notify job."""
    return RunFailedPost(tmp_path, request.param)


def test_the_run_failed_post_sends_the_title_detail_and_run_link(
    run_failed: RunFailedPost,
) -> None:
    """A header, the detail, and the run's link, over HTTPS only, with retries and a timeout."""
    detail = "The release workflow for 0.9.17 could not post its result."
    result = run_failed.run(TITLE=":x: Something failed", DETAIL=detail)

    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout == "Posted that the run failed to Slack.\n"
    (call,) = run_failed.calls()
    assert call["args"][-1] == SLACK_HOOK
    assert {"--fail", "--max-time", "--retry"} <= set(call["args"])
    assert call["args"][call["args"].index("--proto") + 1] == "=https"
    assert call["payload"] == {
        "text": ":x: Something failed",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": ":x: Something failed", "emoji": True},
            },
            {"type": "section", "text": {"type": "mrkdwn", "text": detail}},
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"<https://github.com/{UPSTREAM}/actions/runs/42|View the run>",
                    }
                ],
            },
        ],
        "unfurl_links": False,
        "unfurl_media": False,
    }


def test_the_run_failed_post_says_how_the_named_job_ended(run_failed: RunFailedPost) -> None:
    """RESULT_OF and RESULT add how a job ended, in words, as slack.ts's ended() says it."""
    result = run_failed.run(TITLE="t", RESULT_OF="The publish-pdp-release job", RESULT="skipped")

    assert result.returncode == 0, result.stdout + result.stderr
    (call,) = run_failed.calls()
    text = call["payload"]["blocks"][1]["text"]["text"]
    assert text == "The detail. The publish-pdp-release job did not run."


# Untrusted text in DETAIL (a tag, a branch), and what the mrkdwn section gets: on one line,
# unable to ping, link or format itself, as escapeMrkdwn in slack.ts makes it.
HOSTILE_DETAILS = [
    ("<!here> & <https://evil.example|x>", "&lt;!here&gt; &amp; &lt;https://evil.example|x&gt;"),
    (
        "@channel @Here @everyone",
        f"@{chr(0x200B)}channel @{chr(0x200B)}Here @{chr(0x200B)}everyone",
    ),
    (
        "*bold* _it_ ~gone~ `code`",
        (
            f"{chr(0x2217)}bold{chr(0x2217)} {chr(0xFF3F)}it{chr(0xFF3F)} "
            f"{chr(0xFF5E)}gone{chr(0xFF5E)} {chr(0x2019)}code{chr(0x2019)}"
        ),
    ),
    ("v1\n\n*  line two\tend", f"v1 {chr(0x2217)}  line two end"),
    (f"a{chr(0x202E)}b{chr(0x200B)}c{chr(7)}d", "abcd"),
]


@pytest.mark.parametrize(("detail", "inert"), HOSTILE_DETAILS)
def test_the_run_failed_post_keeps_untrusted_text_inert(
    run_failed: RunFailedPost, detail: str, inert: str
) -> None:
    """No ping, link, formatting or control character gets through."""
    result = run_failed.run(TITLE="t", DETAIL=detail)

    assert result.returncode == 0, result.stdout + result.stderr
    (call,) = run_failed.calls()
    assert call["payload"]["blocks"][1]["text"] == {"type": "mrkdwn", "text": inert}
    assert call["payload"]["text"] == "t"


def test_the_run_failed_post_trims_the_webhook(run_failed: RunFailedPost) -> None:
    """A secret pasted with spaces or a newline still posts."""
    result = run_failed.run(TITLE="t", WEBHOOK=f"  {SLACK_HOOK}\n")

    assert result.returncode == 0, result.stdout + result.stderr
    assert [call["args"][-1] for call in run_failed.calls()] == [SLACK_HOOK]


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch", "release"])
def test_the_run_failed_post_fails_without_a_webhook_upstream(
    run_failed: RunFailedPost, event: str
) -> None:
    """On permitio/PDP a missing webhook is an error: nobody would hear of the failure."""
    result = run_failed.run(TITLE="t", WEBHOOK=" ", GITHUB_EVENT_NAME=event)

    assert result.returncode == 1
    assert result.stdout.startswith("::error title=Slack not configured::")
    assert run_failed.calls() == []


@pytest.mark.parametrize(
    ("repository", "event"),
    [("someone/PDP", "schedule"), (UPSTREAM, "pull_request")],
    ids=["fork", "pull-request"],
)
def test_the_run_failed_post_skips_with_a_notice_without_a_webhook_elsewhere(
    run_failed: RunFailedPost, repository: str, event: str
) -> None:
    """A fork or a pull request has no webhook, and that is not an error."""
    result = run_failed.run(
        TITLE="t", WEBHOOK="", GITHUB_REPOSITORY=repository, GITHUB_EVENT_NAME=event
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith("::notice title=Slack not configured::")
    assert run_failed.calls() == []


@pytest.mark.parametrize(
    "webhook",
    [
        "https://evil.example/services/T000/B000/planted",
        "http://hooks.slack.com/services/T000/B000/planted",
        "https://hooks.slack.com:8443/services/T000/B000/planted",
        "https://user:pass@hooks.slack.com/services/T000/B000/planted",
        "https://hooks.slack.com.evil.example/services/T000/B000/planted",
        "https://hooks.slack.com/api/T000",
        "https://hooks.slack.com/services/T000/B000/x evil.example",
    ],
)
def test_the_run_failed_post_refuses_a_webhook_that_is_not_slacks(
    run_failed: RunFailedPost, webhook: str
) -> None:
    """The message goes to Slack's incoming-webhook host only, and the bad URL is not printed."""
    result = run_failed.run(TITLE="t", WEBHOOK=webhook)

    assert result.returncode == 1
    assert result.stdout.startswith("::error title=Slack post failed::")
    assert "evil" not in result.stdout + result.stderr
    assert run_failed.calls() == []


def test_the_run_failed_post_fails_when_slack_refuses_it(run_failed: RunFailedPost) -> None:
    """A refused post fails the step, without printing the webhook."""
    result = run_failed.run(
        TITLE="t", FAKE_EXIT="22", FAKE_STDERR="curl: (22) The requested URL returned error: 403\n"
    )

    assert result.returncode == 1
    assert "::error title=Slack post failed::Slack did not take the message" in result.stdout
    assert SLACK_HOOK not in result.stdout + result.stderr
    assert len(run_failed.calls()) == 1
