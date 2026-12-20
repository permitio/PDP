"""The daily sweep of leftover scratch environments, .github/workflows/scratch-env-sweep.yml.

These tests read the workflow: when it runs, when it deletes, what its sweep step hands
.github/scripts/scratch_envs.py, and when its notify job runs scratch-env-sweep-slack.ts and what
it hands it. The sweep step's bash runs as the workflow's default shell runs it, with a stand-in
python3 that records its arguments and exits with a chosen code. scratch_envs.py's own tests
check what the sweep does, and scratch-env-sweep-slack.test.ts what the message says.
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
SWEEP_WORKFLOW = WORKFLOWS / "scratch-env-sweep.yml"
SLACK_SCRIPT = REPO_ROOT / ".github" / "scripts" / "scratch-env-sweep-slack.ts"
STRICT_BASH = ("--noprofile", "--norc", "-euo", "pipefail")
SWEEP_DELETES = (
    "${{ (github.event_name == 'workflow_dispatch' && inputs.delete) || "
    "(github.event_name == 'schedule' && vars.SCRATCH_ENV_SWEEP == 'delete') }}"
)
SWEEP_OUTPUTS = ("exit", "found", "deleted", "failed", "mode")
PROJECT_API_KEY = "permit_key_not-a-real-project-key"
SLACK_PREFIX = re.compile(r'^const ENV_PREFIX = "([\w-]+)";$', re.MULTILINE)
# Records its arguments and whether PROJECT_API_KEY reached it in PYTHON_LOG, and exits with
# PYTHON_EXIT: the sweep, which these tests do not run.
FAKE_PYTHON = """\
import json
import os
import sys

with open(os.environ["PYTHON_LOG"], "a", encoding="utf-8") as log:
    key = os.environ.get("PROJECT_API_KEY", "")
    log.write(json.dumps({"argv": sys.argv[1:], "key": key}) + "\\n")
sys.exit(int(os.environ.get("PYTHON_EXIT", "0")))
"""


def _tool(name: str) -> str:
    path = shutil.which(name)
    if path is None:
        msg = f"{name} is not on PATH; these tests run the workflow's bash, which needs it"
        raise FileNotFoundError(msg)
    return path


def _load(path: Path) -> dict[str, Any]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(document, dict), f"{path.name} is not a YAML mapping"
    return document


@pytest.fixture(scope="module")
def workflow() -> dict[str, Any]:
    """scratch-env-sweep.yml, as PyYAML reads it."""
    return _load(SWEEP_WORKFLOW)


def _triggers(workflow: dict[str, Any]) -> dict[str, Any]:
    """The `on:` block. YAML 1.1, which PyYAML reads, parses a bare `on` key as True."""
    triggers = workflow["on"] if "on" in workflow else workflow.get(True)
    assert isinstance(triggers, dict), "scratch-env-sweep.yml has no `on:` block"
    return triggers


def _step(workflow: dict[str, Any], job: str, step_id: str) -> dict[str, Any]:
    (step,) = [step for step in workflow["jobs"][job]["steps"] if step.get("id") == step_id]
    return step


def test_the_sweep_runs_on_a_schedule_or_by_hand_only(workflow: dict[str, Any]) -> None:
    """A push or a pull request never runs it, so merging it deletes nothing."""
    triggers = _triggers(workflow)
    assert set(triggers) == {"schedule", "workflow_dispatch"}
    assert triggers["workflow_dispatch"]["inputs"] == {
        "delete": {
            "description": "Delete the leftovers. Unticked, the run only lists them.",
            "type": "boolean",
            "default": False,
        }
    }
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["concurrency"]["cancel-in-progress"] is False


def test_the_sweep_deletes_only_when_a_person_asked(workflow: dict[str, Any]) -> None:
    """A manual run with `delete` ticked, or a scheduled run once SCRATCH_ENV_SWEEP is `delete`.

    Anything else lists the leftovers.
    """
    assert _step(workflow, "sweep", "sweep")["env"]["DELETE"] == SWEEP_DELETES


def test_the_sweep_job_hands_the_scripts_counts_to_its_outputs(workflow: dict[str, Any]) -> None:
    """The notify job reads the counts, the mode and the exit code from the sweep job."""
    assert workflow["jobs"]["sweep"]["outputs"] == {
        name: f"${{{{ steps.sweep.outputs.{name} }}}}" for name in SWEEP_OUTPUTS
    }


class SweepStep:
    """Runs the sweep step's bash against a stand-in python3."""

    def __init__(self, workflow: dict[str, Any], tmp_path: Path) -> None:
        self.tmp_path = tmp_path
        self.step = _step(workflow, "sweep", "sweep")
        self.max_age_hours = str(workflow["env"]["MAX_AGE_HOURS"])
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        python = bin_dir / "python3"
        python.write_text(f"#!{_tool('python3')}\n{FAKE_PYTHON}", encoding="utf-8")
        python.chmod(0o755)
        self.path = f"{bin_dir}{os.pathsep}{os.environ['PATH']}"
        self.log = tmp_path / "python.jsonl"
        self.output = tmp_path / "github_output"
        self.summary = tmp_path / "step_summary"

    def run(self, *, delete: str, exit_code: int = 0) -> subprocess.CompletedProcess[str]:
        """Run the step's bash with DELETE as the workflow's expression gave it."""
        script = self.tmp_path / "step.sh"
        script.write_text(self.step["run"], encoding="utf-8")
        env = {
            "PATH": self.path,
            "MAX_AGE_HOURS": self.max_age_hours,
            "GITHUB_OUTPUT": str(self.output),
            "GITHUB_STEP_SUMMARY": str(self.summary),
            "PROJECT_API_KEY": PROJECT_API_KEY,
            "DELETE": delete,
            "PYTHON_LOG": str(self.log),
            "PYTHON_EXIT": str(exit_code),
        }
        return subprocess.run(
            [_tool("bash"), *STRICT_BASH, str(script)],
            env=env,
            cwd=self.tmp_path,
            capture_output=True,
            text=True,
            check=False,
        )

    def calls(self) -> list[dict[str, Any]]:
        """What the stand-in python3 was run with."""
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]

    def outputs(self) -> dict[str, str]:
        """The step's outputs, as GITHUB_OUTPUT holds them."""
        lines = self.output.read_text(encoding="utf-8").splitlines()
        return dict(line.split("=", 1) for line in lines)


@pytest.fixture
def sweep(workflow: dict[str, Any], tmp_path: Path) -> SweepStep:
    """The sweep step, ready to run."""
    return SweepStep(workflow, tmp_path)


@pytest.mark.parametrize(
    ("delete", "mode"),
    [("true", "delete"), ("false", "dry-run"), ("", "dry-run"), ("TRUE", "dry-run")],
)
def test_the_sweep_step_passes_delete_only_when_delete_is_true(
    sweep: SweepStep, delete: str, mode: str
) -> None:
    """--delete only for the expression's `true`, and the key only in the environment."""
    result = sweep.run(delete=delete)

    assert result.returncode == 0, result.stdout + result.stderr
    (call,) = sweep.calls()
    argv = [
        "-I",
        ".github/scripts/scratch_envs.py",
        "sweep",
        "--older-than-hours",
        sweep.max_age_hours,
        "--summary",
        str(sweep.summary),
        "--github-output",
        str(sweep.output),
    ]
    if mode == "delete":
        argv.append("--delete")
    assert call == {"argv": argv, "key": PROJECT_API_KEY}
    assert sweep.outputs() == {"mode": mode, "exit": "0"}


@pytest.mark.parametrize("exit_code", [1, 2])
def test_the_sweep_step_fails_with_the_scripts_exit_and_records_it(
    sweep: SweepStep, exit_code: int
) -> None:
    """Exit 1, a leftover may still exist, and exit 2, no sweep, fail the job and reach Slack."""
    result = sweep.run(delete="true", exit_code=exit_code)

    assert result.returncode == exit_code
    assert sweep.outputs() == {"mode": "delete", "exit": str(exit_code)}


def test_the_sweep_posts_to_slack_when_a_person_should_look(workflow: dict[str, Any]) -> None:
    """A scheduled run that found a leftover or did not pass, and every manual run.

    always() rather than !cancelled(), so that a cancelled sweep, the run cancelled included,
    still posts that it did not complete.
    """
    notify = workflow["jobs"]["notify"]
    assert notify["needs"] == ["sweep"]
    assert " ".join(notify["if"].split()) == (
        "${{ always() && (github.event_name == 'workflow_dispatch' || "
        "(github.event_name == 'schedule' && "
        "(needs.sweep.result != 'success' || needs.sweep.outputs.found != '0'))) }}"
    )


def test_the_post_step_hands_the_slack_script_the_sweep_jobs_result_and_counts(
    workflow: dict[str, Any],
) -> None:
    """scratch-env-sweep-slack.test.ts tests what the script posts for each."""
    steps = workflow["jobs"]["notify"]["steps"]
    post = _step(workflow, "notify", "post")
    assert post["run"] == "node .github/scripts/scratch-env-sweep-slack.ts"
    outputs = {"SWEEP_EXIT": "exit", "FOUND": "found", "DELETED": "deleted"}
    outputs |= {"FAILED": "failed", "MODE": "mode"}
    assert post["env"] == {
        "SWEEP_RESULT": "${{ needs.sweep.result }}",
        **{name: f"${{{{ needs.sweep.outputs.{output} }}}}" for name, output in outputs.items()},
        "PERMITIO_RND_SLACK_WEBHOOK_URL": "${{ secrets.PERMITIO_RND_SLACK_WEBHOOK_URL }}",
    }
    # The script reads MAX_AGE_HOURS from the workflow's env, as the sweep step does.
    assert "MAX_AGE_HOURS" in workflow["env"]
    (node,) = [
        step for step in steps if str(step.get("uses", "")).startswith("actions/setup-node@")
    ]
    assert node["with"]["node-version-file"] == ".nvmrc"
    assert steps.index(node) < steps.index(post)


def test_the_message_names_the_prefix_tests_yml_gives_its_scratch_environments() -> None:
    """The message's prefix is the one tests.yml's keys start with, which the sweep matches."""
    tests = _load(WORKFLOWS / "tests.yml")
    source = SLACK_SCRIPT.read_text(encoding="utf-8")
    assert SLACK_PREFIX.findall(source) == [tests["env"]["SCRATCH_ENV_PREFIX"]]
