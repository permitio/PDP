"""tests.yml's pdp-tester-key-modes job: the PDP on a project key and on an organization key.

pdp-tester runs the PDP on an environment key. This job runs the same image and cases with the
PDP on the other two kinds of key, on environments the end-to-end tester creates and deletes
itself (TEMP_ENV). These tests pin what the job hands the tester, that its environments fall
under the same cleanup as pdp-tester's, and that the keys the tester masks stay out of the log
file the case check reads.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
SCRATCH_ENVS = REPO_ROOT / ".github" / "scripts" / "scratch_envs.py"
JOB = "pdp-tester-key-modes"
TESTER_STEP = "Run PDP tester with the PDP on a ${{ matrix.mode }} key"
KEYS_STEP = "Check the keys this leg needs"
SHELL = ["bash", "--noprofile", "--norc", "-euo", "pipefail", "-c"]


def _workflow(name: str) -> dict[Any, Any]:
    # dict[Any, Any]: YAML 1.1 reads the `on:` key as True.
    return yaml.safe_load((WORKFLOWS / name).read_text())


def _job(name: str = JOB) -> dict[str, Any]:
    return _workflow("tests.yml")["jobs"][name]


def _step(job: dict[str, Any], name: str) -> dict[str, Any]:
    [step] = [step for step in job["steps"] if step.get("name") == name]
    return step


def _tester_checkout_ref(job: dict[str, Any]) -> str:
    [step] = [
        step
        for step in job["steps"]
        if step.get("with", {}).get("repository") == "permitio/pdp-tester"
    ]
    ref = step["with"]["ref"]
    assert isinstance(ref, str)
    return ref


def _pdp_tester_run_step(job: dict[str, Any]) -> dict[str, Any]:
    [step] = [step for step in job["steps"] if "-m pdp_tester " in str(step.get("run", ""))]
    return step


def test_the_job_runs_each_key_mode_where_pdp_tester_runs() -> None:
    """Both legs run where pdp-tester runs, and one leg failing does not cancel the other."""
    job = _job()
    assert job["if"] == _job("pdp-tester")["if"]
    assert job["needs"] == "build-pdp-image"
    assert job["strategy"] == {"fail-fast": False, "matrix": {"mode": ["project", "org"]}}
    assert "concurrency" not in job


def test_the_tester_creates_its_own_environment_in_production_with_the_ci_project_key() -> None:
    """The tester gets the project key and a mode, never a fixed environment key."""
    job = _job()
    step = _step(job, TESTER_STEP)
    assert job["env"]["API_URL"] == "https://api.permit.io"
    assert step["env"]["TEMP_ENV"] == "true"
    assert step["env"]["PDP_AUTH_MODE"] == "${{ matrix.mode }}"
    assert step["env"]["PROJECT_API_KEY"] == "${{ secrets.PERMITIO_SDK_CI_PROJECT_API_KEY }}"
    assert "TOKEN" not in step["env"]
    assert "--skip-generate" not in step["run"]


def test_only_the_org_leg_gets_the_organization_key() -> None:
    """The organization key reaches the tester step on the org leg, and no other step."""
    job = _job()
    step = _step(job, TESTER_STEP)
    assert step["env"]["ORG_API_KEY"] == (
        "${{ matrix.mode == 'org' && secrets.PDP_TESTER_ORG_API_KEY || '' }}"
    )
    holders = [
        other.get("name")
        for other in job["steps"]
        if "secrets.PDP_TESTER_ORG_API_KEY" in str(other.get("env", {}))
    ]
    assert holders == [KEYS_STEP, TESTER_STEP]
    assert "secrets.PDP_TESTER_ORG_API_KEY != ''" in job["steps"][1]["env"]["HAS_ORG_KEY"]


def test_the_project_and_organization_ids_are_masked_before_the_tester_runs() -> None:
    """The tester logs the CI project's id, and the run log is public.

    The step pdp-tester uses to find the CI project masks both ids for the rest of the job, so it
    runs, the same way, before the tester does.
    """
    job = _job()
    names = [step.get("name") for step in job["steps"]]
    find = _step(job, "Find the CI project")
    env_mode_find = _step(_job("pdp-tester"), "Find the CI project")
    assert find["run"] == env_mode_find["run"]
    assert find["env"] == {"PROJECT_API_KEY": "${{ secrets.PERMITIO_SDK_CI_PROJECT_API_KEY }}"}
    assert "if" not in find
    assert names.index(KEYS_STEP) < names.index("Find the CI project") < names.index(TESTER_STEP)


def test_the_legs_run_the_cases_and_the_pinned_tester_pdp_tester_runs() -> None:
    """Same tester commit, same exclusions, same floor: only the PDP's key differs."""
    job, env_mode = _job(), _job("pdp-tester")
    assert _tester_checkout_ref(job) == _tester_checkout_ref(env_mode)
    tester, env_tester = _step(job, TESTER_STEP), _pdp_tester_run_step(env_mode)
    for name in ("EXCLUDE_TESTS", "MIN_PDP_TESTER_CASES", "LOCAL_IMAGE", "START_TIMEOUT"):
        assert tester["env"][name] == env_tester["env"][name], name
    assert "check_pdp_tester.py" in tester["run"]


def test_the_tester_names_its_environments_so_the_scratch_sweep_finds_them() -> None:
    """<TEMP_ENV_PREFIX><run id>-<8 chars> is a key scratch-env-sweep.yml's sweep matches.

    The run id carries the leg, so one leg's cleanup cannot reach the other leg's environment.
    """
    spec = importlib.util.spec_from_file_location("scratch_envs_for_key_modes", SCRATCH_ENVS)
    assert spec is not None
    assert spec.loader is not None
    scratch_envs = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = scratch_envs
    spec.loader.exec_module(scratch_envs)

    env = _job()["env"]
    assert env["TEMP_ENV_PREFIX"] == f"{_workflow('tests.yml')['env']['SCRATCH_ENV_PREFIX']}-"
    assert env["TEMP_ENV_RUN_ID"].endswith("-${{ matrix.mode }}")
    run_id = env["TEMP_ENV_RUN_ID"].replace("${{ github.run_id }}", "49679785254")
    run_id = run_id.replace("${{ github.run_attempt }}", "1")
    for mode in ("project", "org"):
        key = f"{env['TEMP_ENV_PREFIX']}{run_id.replace('${{ matrix.mode }}', mode)}-k2v9q0xa"
        assert scratch_envs.CI_KEY.fullmatch(key), key


def test_the_last_step_deletes_what_a_killed_run_left_without_failing_the_job() -> None:
    """The cleanup runs after a failure or a cancel, by this leg's run id, within the job's time."""
    job = _job()
    cleanup = job["steps"][-1]
    assert "always()" in cleanup["if"]
    assert cleanup["continue-on-error"] is True
    assert "-m pdp_tester.sweep_temp_envs" in cleanup["run"]
    assert '--run-id "${TEMP_ENV_RUN_ID}" --older-than 0s' in cleanup["run"]
    assert cleanup["env"] == {"PROJECT_API_KEY": "${{ secrets.PERMITIO_SDK_CI_PROJECT_API_KEY }}"}
    tester = _step(job, TESTER_STEP)
    assert tester["timeout-minutes"] + cleanup["timeout-minutes"] < job["timeout-minutes"]


def test_the_organization_key_reaches_the_workflow_from_every_caller() -> None:
    """tests.yml declares the secret for workflow_call, and release.yml passes it."""
    declared = _workflow("tests.yml")[True]["workflow_call"]["secrets"]
    assert declared["PDP_TESTER_ORG_API_KEY"] == {"required": False}
    passed = _workflow("release.yml")["jobs"]["pdp-tests"]["secrets"]
    assert passed["PDP_TESTER_ORG_API_KEY"] == "${{ secrets.PDP_TESTER_ORG_API_KEY }}"


@pytest.mark.parametrize(
    ("mode", "has_project", "has_org", "missing"),
    [
        pytest.param("project", "true", "false", None, id="project-leg-needs-no-org-key"),
        pytest.param("org", "true", "true", None, id="org-leg-with-both"),
        pytest.param("org", "true", "false", "PDP_TESTER_ORG_API_KEY", id="org-leg-no-org-key"),
        pytest.param(
            "project", "false", "true", "PERMITIO_SDK_CI_PROJECT_API_KEY", id="no-project-key"
        ),
    ],
)
def test_a_leg_without_a_key_it_needs_fails_naming_the_secret(
    mode: str, has_project: str, has_org: str, missing: str | None
) -> None:
    """Only the org leg needs the organization key; every leg needs the project key."""
    step = _step(_job(), KEYS_STEP)
    env = {
        "PATH": os.environ["PATH"],
        "MODE": mode,
        "HAS_PROJECT_KEY": has_project,
        "HAS_ORG_KEY": has_org,
    }
    result = subprocess.run(
        [*SHELL, step["run"]], env=env, capture_output=True, text=True, check=False
    )
    if missing is None:
        assert result.returncode == 0, result.stdout
        assert result.stdout == ""
    else:
        assert result.returncode == 1
        assert missing in result.stdout
        assert result.stdout.startswith("::error title=Missing secret::")


FAKE_KEY = "permit_key_not-a-real-derived-key"


def _run_tester_step(
    tmp_path: Path, output: str, exit_code: int
) -> subprocess.CompletedProcess[str]:
    """Run the tester step with a stand-in tester that prints `output` and exits `exit_code`."""
    runner_temp = tmp_path / "runner"
    fake = runner_temp / "pdp-tester-venv" / "bin" / "python"
    fake.parent.mkdir(parents=True)
    (tmp_path / "tester-output.txt").write_text(output)
    fake.write_text(f'#!/bin/sh\ncat "{tmp_path / "tester-output.txt"}"\nexit {exit_code}\n')
    fake.chmod(0o755)
    step = _step(_job(), TESTER_STEP)
    env = {
        "PATH": f"{Path(shutil.which('python3') or 'python3').parent}:/usr/bin:/bin",
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_WORKSPACE": str(REPO_ROOT),
        "MIN_PDP_TESTER_CASES": step["env"]["MIN_PDP_TESTER_CASES"],
    }
    return subprocess.run(
        [*SHELL, step["run"]], env=env, cwd=tmp_path, capture_output=True, text=True, check=False
    )


def test_masked_keys_reach_the_runner_but_not_the_log_file(tmp_path: Path) -> None:
    """The runner needs each ::add-mask:: line; the log file the check reads must not keep one."""
    output = f"::add-mask::{FAKE_KEY}\nGenerating environment\nAll 28 tests passed!\n"
    result = _run_tester_step(tmp_path, output, 0)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"::add-mask::{FAKE_KEY}" in result.stdout
    log = (tmp_path / "runner" / "pdp-tester.log").read_text()
    assert FAKE_KEY not in log
    assert "All 28 tests passed!" in log


def test_the_check_gets_the_testers_exit_status_through_the_filter(tmp_path: Path) -> None:
    """A tester that fails fails the step, though the filter after it exits 0."""
    result = _run_tester_step(tmp_path, "All 28 tests passed!\n", 3)
    assert result.returncode != 0
    assert "exit status 3" in result.stdout


def test_a_run_below_the_floor_fails_the_step(tmp_path: Path) -> None:
    """Fewer cases than pdp-tester's floor fails the leg, as it fails pdp-tester."""
    result = _run_tester_step(tmp_path, "All 5 tests passed!\n", 0)
    assert result.returncode != 0
    assert "below the floor of 28" in result.stdout
