"""Workflow facts the repository relies on, pinned so an edit that breaks one fails pytests.

Each fact is one a workflow edit could break with nothing else noticing: a trigger that stops a
required check from reporting, a job with no time limit, a widened permission, an action with no
version comment, a gate CI stops waiting for. The workflows are read with PyYAML; only the
version comments on `uses:` lines are read from the raw text, because YAML drops comments.
"""

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
FILES = sorted(WORKFLOWS.glob("*.y*ml"))
STRICT_BASH = "bash --noprofile --norc -euo pipefail {0}"

# Every workflow and the events that start it. A new workflow or a new trigger has to be added
# here, which is where a reviewer sees it.
TRIGGERS = {
    "api_reference.yml": {"release", "workflow_dispatch"},
    "helm_release.yml": {"push"},
    "release.yml": {"release", "pull_request"},
    "scheduled-security-scan.yml": {"schedule", "workflow_dispatch"},
    "scratch-env-sweep.yml": {"schedule", "workflow_dispatch"},
    "tests.yml": {"pull_request", "push", "workflow_call"},
    "workflow-hardening.yml": {"pull_request", "push"},
}
# Pull requests and pushes are unfiltered except where these filters say. release.yml runs its
# build, which never pushes, on a pull request that changes the release path; it holds no
# required check. helm_release.yml publishes only when the chart's version file changes.
PULL_REQUEST_FILTERS: dict[str, dict[str, Any]] = {
    "release.yml": {"paths": [".github/workflows/release.yml", "Dockerfile"]},
}
PUSH_FILTERS: dict[str, dict[str, Any]] = {
    "helm_release.yml": {"paths": ["charts/pdp/Chart.yaml"]},
}

# The checks the main branch rules require, and CI, the aggregate that replaces them.
REQUIRED_CHECKS = (
    "Rust CI",
    "helm_test",
    "pdp-tester",
    "pytests",
    "pre-commit",
    "Workflow Hardening",
    "cargo audit",
    "CI",
)

# tests.yml jobs that report on the gates rather than being one, so CI does not wait for them.
NOT_GATES = {
    "CI": "the aggregate itself",
    "notify-gate-failure": "posts the image gate's failure on main to Slack",
    "notify-ci-failure": "posts the other gates' failures on main to Slack",
}

# always() keeps a job running after the run is cancelled. Only these jobs may use it.
ALWAYS = {
    ("tests.yml", "CI"): "a cancelled run must fail CI, never leave it skipped (skipped passes)",
    ("tests.yml", "notify-gate-failure"): "a cancelled image gate on main still alerts (NOTIF-3)",
    ("tests.yml", "notify-ci-failure"): "a cancelled gate on main still alerts (NOTIF-3)",
    ("tests.yml", "pdp-tester"): "a cancelled run still deletes its scratch environment (QA-12)",
    ("tests.yml", "helm_test"): "a cancelled run still deletes its scratch environment (QA-12)",
    ("tests.yml", "pdp-tester-key-modes"): (
        "a cancelled run still deletes the tester's temporary environment (QA-12)"
    ),
    ("workflow-hardening.yml", "notify-hardening-failure"): (
        "every notify job's if: calls always(); it reads the check's result itself (NOTIF-2)"
    ),
    ("release.yml", "notify"): "a failed or cancelled release still posts its outcome (NOTIF-5)",
    ("release.yml", "notify-deploy"): "an interrupted production redeploy is reported (NOTIF-5)",
    ("scheduled-security-scan.yml", "notify"): (
        "a cancelled or failed scan still posts its security message, or that it failed (NOTIF-1)"
    ),
    ("scratch-env-sweep.yml", "notify"): (
        "a failed or cancelled sweep still posts that it did not complete (QA-12, NOTIF-2)"
    ),
}

# Each gate alert on main and the alert it posts with gate-alert-slack.ts (GATE_ALERT).
GATE_ALERTS = {
    ("tests.yml", "notify-gate-failure"): "image-gate",
    ("tests.yml", "notify-ci-failure"): "ci",
    ("workflow-hardening.yml", "notify-hardening-failure"): "workflow-hardening",
}

# Every write permission a job holds. Workflows default to read-only; a new grant goes here.
WRITE_GRANTS = {
    ("api_reference.yml", "publish", "contents"),
    ("helm_release.yml", "helm-release", "contents"),
    ("release.yml", "pdp-tests", "id-token"),
    ("release.yml", "pdp-tests", "pull-requests"),
    ("release.yml", "pdp-tests", "security-events"),
    ("release.yml", "scan-pdp-release", "id-token"),
    ("release.yml", "scan-pdp-release", "security-events"),
    ("release.yml", "publish-pdp-release", "artifact-metadata"),
    ("release.yml", "publish-pdp-release", "attestations"),
    ("release.yml", "publish-pdp-release", "id-token"),
    ("release.yml", "update-pdp-api-ecs-service", "id-token"),
    ("scheduled-security-scan.yml", "scan", "security-events"),
    ("scheduled-security-scan.yml", "scout-latest", "id-token"),
    ("scheduled-security-scan.yml", "scout-latest", "security-events"),
    ("tests.yml", "cargo-audit", "pull-requests"),
    ("tests.yml", "dependency-review", "pull-requests"),
    ("tests.yml", "docker-scout", "id-token"),
    ("tests.yml", "docker-scout", "pull-requests"),
    ("tests.yml", "docker-scout", "security-events"),
}

USES_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*(?P<ref>[^\s#]+)\s*(?:#\s*(?P<comment>.*))?$")
PINNED_ACTION = re.compile(r"[\w.-]+/[\w.-]+(?:/[\w./-]+)?@[0-9a-f]{40}")
VERSION_COMMENT = re.compile(r"v\d+\.\d+\.\d+")

OPA_BUILD_PIN_WORKFLOWS = ("tests.yml", "release.yml")


def _load(path: Path) -> dict[str, Any]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(document, dict), f"{path.name} is not a YAML mapping"
    return document


DOCS = {path.name: _load(path) for path in FILES}


def _triggers(name: str) -> dict[str, Any]:
    """The `on:` block. YAML 1.1, which PyYAML reads, parses a bare `on` key as True."""
    document = DOCS[name]
    triggers = document["on"] if "on" in document else document.get(True)
    if isinstance(triggers, str):
        return {triggers: None}
    if isinstance(triggers, list):
        return dict.fromkeys(triggers)
    assert isinstance(triggers, dict), f"{name} has no `on:` block"
    return triggers


def _jobs(name: str) -> dict[str, dict[str, Any]]:
    return DOCS[name]["jobs"]


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    return job.get("steps") or []


def _needs(job: dict[str, Any]) -> set[str]:
    needs = job.get("needs") or []
    return {needs} if isinstance(needs, str) else set(needs)


def _check_name(job_id: str, job: dict[str, Any]) -> str:
    return str(job.get("name", job_id))


def test_every_workflow_is_listed_with_its_triggers() -> None:
    """A workflow added or removed has to be reflected in TRIGGERS, with its events."""
    assert set(DOCS) == set(TRIGGERS)
    actual = {name: set(_triggers(name)) for name in DOCS}
    assert actual == TRIGGERS


@pytest.mark.parametrize("name", [name for name in DOCS if "pull_request" in _triggers(name)])
def test_pull_requests_run_unfiltered(name: str) -> None:
    """A filter keeps a check from reporting, which blocks a merge or leaves a PR untested.

    A required check that never reports blocks the merge, and a stacked PR gets no CI at all.
    """
    assert (_triggers(name)["pull_request"] or {}) == PULL_REQUEST_FILTERS.get(name, {})


@pytest.mark.parametrize("name", [name for name in DOCS if "push" in _triggers(name)])
def test_pushes_run_on_main_only(name: str) -> None:
    """No push trigger runs on another branch or on tags."""
    expected = {"branches": ["main"], **PUSH_FILTERS.get(name, {})}
    assert _triggers(name)["push"] == expected


@pytest.mark.parametrize("name", [name for name in DOCS if "release" in _triggers(name)])
def test_release_workflows_run_only_when_a_release_is_published(name: str) -> None:
    """A bare `release:` would also publish and deploy when a release is edited or deleted."""
    assert _triggers(name)["release"] == {"types": ["published"]}


def test_the_api_reference_publishes_only_from_a_release_or_main() -> None:
    """A run started by hand from another branch builds the spec but never pushes to gh-pages.

    Without the condition, any branch's copy of the publish scripts would run with the write token.
    """
    publish = _jobs("api_reference.yml")["publish"]
    assert publish["if"] == "github.event_name == 'release' || github.ref == 'refs/heads/main'"
    assert publish["permissions"] == {"contents": "write"}


@pytest.mark.parametrize("name", list(DOCS))
def test_top_level_permissions_are_read_only(name: str) -> None:
    """Every workflow states its default token scope, and that default writes nothing."""
    permissions = DOCS[name].get("permissions")
    assert isinstance(permissions, dict), f"{name} needs a top-level `permissions:` mapping"
    assert set(permissions.values()) <= {"read", "none"}, permissions


def test_write_permissions_are_the_known_ones() -> None:
    """Each job's write grants are listed in WRITE_GRANTS, so a widened token is a visible change.

    The shorthand forms (`read-all`, `write-all`) are refused: they grant every scope at once.
    """
    shorthand = []
    granted = set()
    for name in DOCS:
        for job_id, job in _jobs(name).items():
            permissions = job.get("permissions", {})
            if not isinstance(permissions, dict):
                shorthand.append(f"{name}: {job_id}: {permissions}")
                continue
            granted |= {
                (name, job_id, scope) for scope, level in permissions.items() if level == "write"
            }
    assert shorthand == []
    assert sorted(granted - WRITE_GRANTS) == [], "new write grants: add them to WRITE_GRANTS"
    assert sorted(WRITE_GRANTS - granted) == [], "grants no longer held: remove them"


@pytest.mark.parametrize(("name", "job_id"), sorted(GATE_ALERTS))
def test_every_gate_alert_reads_only_the_repository_and_names_its_alert(
    name: str, job_id: str
) -> None:
    """A gate alert checks out gate-alert-slack.ts and posts the gates it needs; nothing more."""
    job = _jobs(name)[job_id]
    assert job["permissions"] == {"contents": "read"}
    [post] = [step for step in _steps(job) if step.get("id") == "post"]
    assert post["run"] == "node .github/scripts/gate-alert-slack.ts"
    assert post["env"]["GATE_ALERT"] == GATE_ALERTS[(name, job_id)]
    assert post["env"]["GATES"] == "${{ toJSON(needs) }}"


def test_every_qemu_setup_pins_its_binfmt_image_by_digest() -> None:
    """The action's default image is the floating `latest` tag, and the image runs privileged."""
    pinned = []
    for name, document in DOCS.items():
        for job_id, job in document["jobs"].items():
            for step in _steps(job):
                if "setup-qemu-action" not in str(step.get("uses", "")):
                    continue
                image = str((step.get("with") or {}).get("image", ""))
                assert re.search(r"@sha256:[0-9a-f]{64}$", image), f"{name}: {job_id}: {image!r}"
                pinned.append(f"{name}: {job_id}")
    assert pinned, "no setup-qemu-action step found"


def test_the_redis_test_server_comes_from_an_image_pinned_by_digest() -> None:
    """The Redis tests spawn `redis-server` from PATH; an apt install floats with the archive."""
    steps = _steps(_jobs("tests.yml")["rust-ci"])
    image = [str((step.get("env") or {}).get("REDIS_IMAGE", "")) for step in steps]
    assert [ref for ref in image if re.search(r"@sha256:[0-9a-f]{64}$", ref)], image
    apt = [
        f"{name}: {job_id}"
        for name, document in DOCS.items()
        for job_id, job in document["jobs"].items()
        for step in _steps(job)
        if "apt-get install" in str(step.get("run", ""))
    ]
    assert apt == []


def test_a_failed_workflow_hardening_on_main_alerts_slack() -> None:
    """The lint check's name is required, so only its alert job is added, and only on a push.

    It alerts when the check failed or was cancelled, which is how a timeout ends.
    """
    jobs = _jobs("workflow-hardening.yml")
    assert jobs["workflow-hardening"]["name"] == "Workflow Hardening"
    alert = jobs["notify-hardening-failure"]
    assert alert["needs"] == "workflow-hardening"
    assert alert["if"] == (
        "${{ always() && github.event_name == 'push' "
        "&& (needs.workflow-hardening.result == 'failure' "
        "|| needs.workflow-hardening.result == 'cancelled') }}"
    )


@pytest.mark.parametrize("name", list(DOCS))
def test_every_job_that_runs_steps_has_a_timeout(name: str) -> None:
    """Without timeout-minutes a stuck job holds a runner for six hours.

    A `uses:` job cannot set one; the called workflow's jobs carry their own.
    """
    missing = []
    for job_id, job in _jobs(name).items():
        if "uses" in job:
            continue
        timeout = job.get("timeout-minutes")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0:
            missing.append(job_id)
    assert missing == [], f"{name}: jobs without a positive timeout-minutes"


@pytest.mark.parametrize("name", list(DOCS))
def test_every_run_step_uses_strict_bash(name: str) -> None:
    """The workflow default is bash with -euo pipefail, and no job or step replaces it."""
    assert DOCS[name].get("defaults", {}).get("run", {}).get("shell") == STRICT_BASH
    overrides = []
    for job_id, job in _jobs(name).items():
        if "shell" in job.get("defaults", {}).get("run", {}):
            overrides.append(job_id)
        overrides += [f"{job_id}: {step.get('name')}" for step in _steps(job) if "shell" in step]
    assert overrides == []


def test_always_appears_only_where_a_cancelled_run_must_still_report() -> None:
    """always() keeps a job or step running after a cancel, so only the ALWAYS jobs use it.

    Every other condition that must survive a failed dependency says `!cancelled()`.
    """
    found = set()
    for name in DOCS:
        for job_id, job in _jobs(name).items():
            conditions = [job.get("if", "")] + [step.get("if", "") for step in _steps(job)]
            if any("always()" in str(condition) for condition in conditions):
                found.add((name, job_id))
    assert sorted(found) == sorted(ALWAYS)


def test_pdp_tester_runs_on_main_and_releases_but_not_on_pull_requests() -> None:
    """pdp-tester stays off pull requests for now (PER-20486).

    Each run tests against its own scratch environment, so runs do not wait for one another: no
    concurrency group holds them.
    """
    job = _jobs("tests.yml")["pdp-tester"]
    assert job["if"] == "github.event_name != 'pull_request'"
    assert "concurrency" not in job


def test_pdp_tester_runs_on_its_own_scratch_environment_in_production() -> None:
    """The tester's TOKEN is the key of the environment the job created, on the production API.

    That environment starts empty, so the tester generates the schema its cases need: no
    --skip-generate. The PDP containers' state is captured before the environment is deleted.
    A hung tester stops at its own limit, which leaves the delete step its time within the job's.
    """
    job = _jobs("tests.yml")["pdp-tester"]
    steps = _steps(job)
    names = [step.get("name") for step in steps]
    [tester] = [step for step in steps if "-m pdp_tester" in str(step.get("run", ""))]
    assert tester["env"]["TOKEN"] == "${{ steps.env-api-key.outputs.key }}"
    assert tester["env"]["API_URL"] == "https://api.permit.io"
    assert "--skip-generate" not in tester["run"]
    assert "SKIP_GENERATE" not in tester["env"]
    assert names.index("Fetch the scratch environment's API key") < steps.index(tester)
    assert names[-2:] == ["Capture PDP container state and logs", "Delete the scratch environment"]
    delete = steps[-1]
    assert tester["timeout-minutes"] + delete["timeout-minutes"] < job["timeout-minutes"]


TESTER_LOCK = REPO_ROOT / ".github" / "pdp-tester" / "requirements.txt"
TESTER_VENV = "$RUNNER_TEMP/pdp-tester-venv"
# A requirement as `uv pip compile --generate-hashes` writes it, continuation lines joined: one
# exact version, no marker, and at least one sha256.
HASHED_PIN = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9._-]*==[A-Za-z0-9.+!_-]+(\s+--hash=sha256:[0-9a-f]{64})+"
)


def test_pdp_tester_runs_the_tester_on_its_hash_locked_dependencies_only() -> None:
    """Every package the tester runs on is one TESTER_LOCK names, with its hash.

    The job holds the CI project's key, and any code it runs can read that. The packages go into
    a virtual environment of their own, not the python3 the scratch environment steps run, and
    the tester is not built, which would pull unpinned build dependencies: it runs from its
    checkout.
    """
    steps = _steps(_jobs("tests.yml")["pdp-tester"])
    assert ".github/pdp-tester" in steps[0]["with"]["sparse-checkout"].split()
    runs = [str(step.get("run", "")).replace("${RUNNER_TEMP}", "$RUNNER_TEMP") for step in steps]
    [install] = [run for run in runs if "pip install" in run]
    assert f'uv venv --no-config --python "${{PYTHON}}" "{TESTER_VENV}"' in install
    assert f'uv pip install --no-config --python "{TESTER_VENV}/bin/python"' in install
    assert "--require-hashes --requirement .github/pdp-tester/requirements.txt" in install
    assert "--system" not in install
    assert "--editable" not in install
    [tester] = [step for step in steps if "-m pdp_tester" in str(step.get("run", ""))]
    assert tester["working-directory"] == "./pdp-tester"
    assert f'"{TESTER_VENV}/bin/python" -m pdp_tester' in runs[steps.index(tester)]


def test_the_tester_lock_is_for_the_checked_out_commit_and_pins_every_package_by_hash() -> None:
    """A tester bump without a regenerated lock fails here, as does a requirement with no hash."""
    text = TESTER_LOCK.read_text(encoding="utf-8")
    [commit] = re.findall(r"^# pdp-tester commit: ([0-9a-f]{40})$", text, re.MULTILINE)
    steps = _steps(_jobs("tests.yml")["pdp-tester"])
    [checkout] = [step for step in steps if step.get("with", {}).get("repository")]
    assert checkout["with"]["repository"] == "permitio/pdp-tester"
    assert checkout["with"]["ref"] == commit
    lines = re.sub(r"\\\n", " ", text).splitlines()
    requirements = [line for line in lines if line.strip() and not line.lstrip().startswith("#")]
    for requirement in requirements:
        assert HASHED_PIN.fullmatch(requirement), requirement
    names = {requirement.split("==", 1)[0] for requirement in requirements}
    assert {"aiodocker", "permit"} <= names, "the tester's docker extra and its dependencies"


def test_ci_needs_every_gate_in_tests_yml() -> None:
    """A job CI does not need can fail, or be skipped, without failing CI."""
    jobs = _jobs("tests.yml")
    assert jobs["CI"]["name"] == "CI"
    assert jobs["CI"]["if"] == "always()"
    assert sorted(set(NOT_GATES) - set(jobs)) == [], "NOT_GATES names jobs that no longer exist"
    assert _needs(jobs["CI"]) == set(jobs) - set(NOT_GATES)


def test_the_main_failure_alert_covers_every_gate_but_the_image_scan() -> None:
    """notify-ci-failure names any gate that failed on main, except the image scan.

    docker-scout is left to notify-gate-failure, whose message carries the CVE counts.
    """
    jobs = _jobs("tests.yml")
    assert _needs(jobs["notify-ci-failure"]) == _needs(jobs["CI"]) - {"docker-scout"}
    assert jobs["notify-ci-failure"]["if"] == (
        "${{ always() && github.event_name == 'push' "
        "&& (contains(needs.*.result, 'failure') || contains(needs.*.result, 'cancelled')) }}"
    )


def test_a_failed_image_gate_alerts_once() -> None:
    """The image-gate alert runs on pushes only; on a release, release.yml's notify reports it.

    It reads docker-scout's own result, not failure(), which a build break that skipped the
    scan would also set.
    """
    job = _jobs("tests.yml")["notify-gate-failure"]
    assert _needs(job) == {"docker-scout"}
    assert job["if"] == (
        "${{ always() && github.event_name == 'push' "
        "&& (needs.docker-scout.result == 'failure' || needs.docker-scout.result == 'cancelled') }}"
    )
    assert "pdp-tests" in _needs(_jobs("release.yml")["notify"])


@pytest.mark.parametrize(
    ("name", "job_id"), [("tests.yml", "notify-gate-failure"), ("tests.yml", "notify-ci-failure")]
)
def test_a_timed_out_gate_alerts_as_well_as_a_failed_one(name: str, job_id: str) -> None:
    """A job that hits timeout-minutes reports `cancelled`, not `failure`, so the alert matches it.

    Pushes to main are never cancelled by concurrency, so a cancelled gate there is a timeout.
    always() first lets the alert run after a cancel at all.
    """
    condition = str(_jobs(name)[job_id]["if"])
    assert condition.startswith("${{ always() && github.event_name == 'push' && ("), condition
    assert "'failure'" in condition
    assert "'cancelled'" in condition


def test_helm_test_installs_the_pr_image_with_the_api_key_on_stdin() -> None:
    """On a pull request that changes the chart, helm_test installs it with the PR's image.

    The key is the one of the scratch environment the job created. It reaches helm on stdin from
    the step's env, never on a command line. --dry-run and --debug both make helm print the
    rendered manifest, whose Secret holds the key in base64 that the log masking does not catch.
    This repository's logs are public, so no step uses either.
    """
    job = _jobs("tests.yml")["helm_test"]
    assert _needs(job) == {"changes", "build-pdp-image"}
    assert job["if"] == (
        "github.event_name == 'pull_request' && needs.changes.outputs.charts == 'true'"
    )
    steps = {step.get("name"): step for step in _steps(job)}
    deploy = steps["Deploy Helm Chart in Kind Cluster"]
    assert deploy["if"] == "env.WITH_SCRATCH_ENV == 'true'"
    assert deploy["env"] == {"PDP_API_KEY": "${{ steps.env-api-key.outputs.key }}"}
    run = deploy["run"]
    assert "${{" not in run
    assert '"$PDP_API_KEY" | helm install pdp . -f -' in run
    assert "--set pdp.image.tag=next" in run
    assert "--set pdp.image.pullPolicy=Never" in run
    assert "--wait" in run
    verbose = [
        step.get("name")
        for step in _steps(job)
        if re.search(r"--debug|--dry-run", str(step.get("run", "")))
    ]
    assert verbose == []


def test_helm_test_on_a_dependabot_pull_request_installs_without_a_key() -> None:
    """Dependabot's runs get none of the repository's secrets, and Dependabot updates the chart.

    There helm_test makes no scratch environment and installs the chart with its placeholder key,
    without waiting for the PDP, so the required check still passes. Any other pull request,
    one Dependabot last pushed to included, installs with a key.
    """
    job = _jobs("tests.yml")["helm_test"]
    assert job["env"]["WITH_SCRATCH_ENV"] == (
        "${{ !(github.actor == 'dependabot[bot]' "
        "&& github.event.pull_request.user.login == 'dependabot[bot]') }}"
    )
    steps = {step.get("name"): step for step in _steps(job)}
    keyless = steps["Install the chart without a key (Dependabot pull request)"]
    assert keyless["if"] == "env.WITH_SCRATCH_ENV != 'true'"
    assert "env" not in keyless
    run = keyless["run"]
    assert "helm install pdp ." in run
    assert "--set pdp.image.tag=next --set pdp.image.pullPolicy=Never" in run
    assert "--wait" not in run
    assert "ApiKey" not in run
    assert "GITHUB_STEP_SUMMARY" in run


@pytest.mark.parametrize("check", REQUIRED_CHECKS)
def test_each_required_check_reports_from_one_unfiltered_pull_request_job(check: str) -> None:
    """Each required check name belongs to one job, in a workflow no filter keeps from running.

    Two jobs with the name make two check runs, and the one that always passes can satisfy the
    rule; a job under a path filter does not report at all.
    """
    hosts = [
        (name, job_id)
        for name in DOCS
        if "pull_request" in _triggers(name)
        for job_id, job in _jobs(name).items()
        if _check_name(job_id, job) == check
    ]
    assert len(hosts) == 1, f"{check!r} comes from {hosts}"
    [(name, _)] = hosts
    assert not _triggers(name)["pull_request"], f"{name} filters its pull_request trigger"


@pytest.mark.parametrize("name", list(DOCS))
def test_steps_that_read_a_repository_file_run_after_the_checkout(name: str) -> None:
    """A `*-file` input and a `.github/scripts` script are repository files: checkout comes first.

    Before the checkout the step fails: pytests went red on a missing .python-version, and CI and
    the release publish ran scripts no step had checked out.
    """
    early = []
    for job_id, job in _jobs(name).items():
        checked_out = False
        for step in _steps(job):
            if str(step.get("uses", "")).startswith("actions/checkout@"):
                checked_out = True
            reads_file = any(key.endswith("-file") for key in step.get("with") or {})
            runs_script = ".github/scripts/" in str(step.get("run", ""))
            if (reads_file or runs_script) and not checked_out:
                early.append(f"{job_id}: {step.get('name') or step.get('uses')}")
    assert early == []


@pytest.mark.parametrize("name", list(DOCS))
def test_actions_are_pinned_to_a_full_sha_with_a_version_comment(name: str) -> None:
    """Each action carries a comment naming its release, for Dependabot and for a reviewer.

    zizmor and the repository's SHA-pinning setting already reject an action pinned by tag; neither
    checks the comment after the SHA.
    """
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    lines = [match for line in text.splitlines() if (match := USES_LINE.match(line))]
    jobs = _jobs(name).values()
    uses = [job["uses"] for job in jobs if "uses" in job]
    uses += [step["uses"] for job in jobs for step in _steps(job) if "uses" in step]
    assert sorted(match["ref"] for match in lines) == sorted(uses), "a `uses:` this test misread"
    unpinned = [
        line.group(0).strip()
        for line in lines
        if not line["ref"].startswith("./")
        and not (
            PINNED_ACTION.fullmatch(line["ref"]) and VERSION_COMMENT.match(line["comment"] or "")
        )
    ]
    assert unpinned == []


def _opa_build_refs(name: str) -> list[object]:
    """The `ref:` of every OPA build repo checkout in one workflow, None where it has none."""
    return [
        (step.get("with") or {}).get("ref")
        for job in _jobs(name).values()
        for step in _steps(job)
        if (step.get("with") or {}).get("repository") == "permitio/permit-opa"
    ]


def test_both_workflows_pin_the_opa_build_repo_to_one_full_sha() -> None:
    """The image tested on a PR and the image released compile the same OPA build repo commit.

    classify_image_cves.py sends a human to these two pins for a Go-module finding. The
    pre-build step in tests.yml checks them too, but in build-pdp-image, which is not a required
    check: when it fails, the required pdp-tester is skipped, and a skipped required check does
    not block a merge. This does.
    """
    refs = {name: _opa_build_refs(name) for name in OPA_BUILD_PIN_WORKFLOWS}
    assert all(len(found) == 1 for found in refs.values()), (
        f"one OPA build repo checkout per workflow: {refs}"
    )
    pins = {str(ref) for found in refs.values() for ref in found}
    assert len(pins) == 1, (
        f"tests.yml and release.yml must pin the OPA build repo to the same commit: {refs}"
    )
    [pin] = pins
    assert re.fullmatch(r"[0-9a-f]{40}", pin), (
        f"the OPA build repo must be pinned to a full commit SHA, not {pin!r}"
    )
