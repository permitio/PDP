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
    "helm_release.yml": {"push"},
    "notify-slack.yml": {"workflow_call"},
    "release.yml": {"release", "pull_request"},
    "scheduled-security-scan.yml": {"schedule", "workflow_dispatch"},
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
    "failed-gates": "lists the gates that failed on main, for the alert",
    "notify-ci-failure": "posts that list to Slack",
}

# always() keeps a job running after the run is cancelled. Only these jobs may use it.
ALWAYS = {
    ("tests.yml", "CI"): "a cancelled run must fail CI, never leave it skipped (skipped passes)",
    ("tests.yml", "failed-gates"): "the main-failure alert must name failed gates (NOTIF-3)",
    ("release.yml", "notify"): "a failed or cancelled release still posts its outcome (NOTIF-5)",
    ("release.yml", "notify-deploy"): "an interrupted production redeploy is reported (NOTIF-5)",
    ("scheduled-security-scan.yml", "notify"): (
        "a cancelled or failed scan still posts its security message, or that it failed (NOTIF-1)"
    ),
}

# Every write permission a job holds. Workflows default to read-only; a new grant goes here.
WRITE_GRANTS = {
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


def test_the_release_workflow_runs_only_when_a_release_is_published() -> None:
    """A bare `release:` would also publish and deploy when a release is edited or deleted."""
    assert _triggers("release.yml")["release"] == {"types": ["published"]}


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


def test_every_notifier_call_lets_it_read_the_repository() -> None:
    """notify-slack.yml checks out its payload script, so each caller grants `contents: read`.

    A called workflow's token gets no more than the calling job allows.
    """
    blocked = []
    for name, document in DOCS.items():
        default = document.get("permissions", {})
        for job_id, job in document["jobs"].items():
            if job.get("uses") != "./.github/workflows/notify-slack.yml":
                continue
            permissions = job.get("permissions", default)
            if not isinstance(permissions, dict) or permissions.get("contents") != "read":
                blocked.append(f"{name}: {job_id}")
    assert blocked == []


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
    """The lint check's name is required, so only its alert job is added, and only on a push."""
    jobs = _jobs("workflow-hardening.yml")
    assert jobs["workflow-hardening"]["name"] == "Workflow Hardening"
    alert = jobs["notify-hardening-failure"]
    assert alert["needs"] == "workflow-hardening"
    assert alert["if"] == "${{ failure() && github.event_name == 'push' }}"
    assert alert["uses"] == "./.github/workflows/notify-slack.yml"
    assert alert["permissions"] == {"contents": "read"}
    assert set(alert["with"]) == {"subject", "status", "summary"}
    assert alert["secrets"] == {"SLACK_WEBHOOK_URL": "${{ secrets.SLACK_WEBHOOK_URL }}"}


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
    """A pull request must not write to the shared staging environment the tester uses."""
    job = _jobs("tests.yml")["pdp-tester"]
    assert job["if"] == "github.event_name != 'pull_request'"
    assert job["concurrency"]["group"] == "pdp-tester-staging"


def test_ci_needs_every_gate_in_tests_yml() -> None:
    """A job CI does not need can fail, or be skipped, without failing CI."""
    jobs = _jobs("tests.yml")
    assert jobs["CI"]["name"] == "CI"
    assert jobs["CI"]["if"] == "always()"
    assert sorted(set(NOT_GATES) - set(jobs)) == [], "NOT_GATES names jobs that no longer exist"
    assert _needs(jobs["CI"]) == set(jobs) - set(NOT_GATES)


def test_the_main_failure_alert_covers_every_gate_but_the_image_scan() -> None:
    """failed-gates names any gate that failed on main, except the image scan.

    docker-scout is left to notify-gate-failure, whose message carries the CVE counts.
    """
    jobs = _jobs("tests.yml")
    assert _needs(jobs["failed-gates"]) == _needs(jobs["CI"]) - {"docker-scout"}


def test_a_failed_image_gate_alerts_once() -> None:
    """The image-gate alert runs on pushes only; on a release, release.yml's notify reports it."""
    assert "github.event_name == 'push'" in _jobs("tests.yml")["notify-gate-failure"]["if"]
    assert "pdp-tests" in _needs(_jobs("release.yml")["notify"])


@pytest.mark.parametrize("job_id", ["failed-gates", "notify-gate-failure"])
def test_a_timed_out_gate_alerts_as_well_as_a_failed_one(job_id: str) -> None:
    """A job that hits timeout-minutes reports `cancelled`, not `failure`, so the alert matches it.

    Pushes to main are never cancelled by concurrency, so a cancelled gate there is a timeout.
    """
    assert "'cancelled'" in str(_jobs("tests.yml")[job_id]["if"])


def test_helm_test_installs_the_pr_image_with_the_api_key_on_stdin() -> None:
    """On a pull request that changes the chart, helm_test installs it with the PR's image.

    The API key reaches helm on stdin from the step's env, never on a command line. --dry-run and
    --debug both make helm print the rendered manifest, whose Secret holds the key in base64 that
    the log masking does not catch. This repository's logs are public, so no step uses either.
    """
    job = _jobs("tests.yml")["helm_test"]
    assert _needs(job) == {"changes", "build-pdp-image"}
    assert job["if"] == (
        "github.event_name == 'pull_request' && needs.changes.outputs.charts == 'true'"
    )
    [deploy] = [step for step in _steps(job) if "helm install" in str(step.get("run", ""))]
    assert deploy["env"] == {"PDP_API_KEY": "${{ secrets.PDP_API_KEY }}"}
    run = deploy["run"]
    assert "${{" not in run
    assert '"$PDP_API_KEY" | helm install pdp . -f -' in run
    assert "--set pdp.image.tag=next" in run
    assert "--set pdp.image.pullPolicy=Never" in run
    verbose = [
        step.get("name")
        for step in _steps(job)
        if re.search(r"--debug|--dry-run", str(step.get("run", "")))
    ]
    assert verbose == []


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
