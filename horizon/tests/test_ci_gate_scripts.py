"""Behaviour tests for the shell scripts the tests.yml gates call from .github/scripts/.

Each script runs as a child process with an explicit environment (the same variables the workflow
step passes it) and a temporary PATH. External tools that need the network or a registry are
replaced by small fakes placed first on PATH; jq, git, yq and python3 are the real ones.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / ".github" / "scripts"
ZERO_SHA = "0" * 40
OPA_BUILD_SHA = "1234567890abcdef1234567890abcdef12345678"


def _tool(name: str) -> str:
    """Return the absolute path of a tool the test host must provide."""
    found = shutil.which(name)
    assert found is not None, f"{name} must be on PATH to run these tests"
    return found


def _fake(bin_dir: Path, name: str, body: str) -> None:
    """Install an executable fake of an external tool into bin_dir."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    tool = bin_dir / name
    tool.write_text(f"#!/usr/bin/env bash\n{body}\n", encoding="utf-8")
    tool.chmod(0o755)


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    """Return the environment a gate step runs with, rooted in tmp_path."""
    (tmp_path / "bin").mkdir(exist_ok=True)
    (tmp_path / "runner-temp").mkdir(exist_ok=True)
    env = {
        "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "ci",
        "GIT_AUTHOR_EMAIL": "ci@example.invalid",
        "GIT_COMMITTER_NAME": "ci",
        "GIT_COMMITTER_EMAIL": "ci@example.invalid",
        "GITHUB_OUTPUT": str(tmp_path / "github-output"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "step-summary"),
        "GITHUB_RUN_ID": "42",
        "RUNNER_TEMP": str(tmp_path / "runner-temp"),
    }
    env.update(extra)
    return env


def _run(script: str, cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    """Run one script from .github/scripts/ and capture its output."""
    return subprocess.run(
        [_tool("bash"), str(SCRIPTS / script)],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _outputs(env: dict[str, str]) -> dict[str, str]:
    """Return the key=value pairs a script wrote to GITHUB_OUTPUT."""
    path = Path(env["GITHUB_OUTPUT"])
    if not path.exists():
        return {}
    return dict(line.split("=", 1) for line in path.read_text(encoding="utf-8").splitlines())


def _git(repo: Path, *args: str, env: dict[str, str]) -> str:
    """Run git in repo and return its trimmed stdout."""
    result = subprocess.run(
        [_tool("git"), "-C", str(repo), *args],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _commit(repo: Path, name: str, content: str, env: dict[str, str]) -> str:
    """Commit one file to repo and return the new commit's SHA."""
    (repo / name).parent.mkdir(parents=True, exist_ok=True)
    (repo / name).write_text(content, encoding="utf-8")
    _git(repo, "add", name, env=env)
    _git(repo, "commit", "-q", "-m", f"add {name}", env=env)
    return _git(repo, "rev-parse", "HEAD", env=env)


def _init_repo(path: Path, env: dict[str, str]) -> None:
    """Create an empty git repository at path with main as its branch."""
    path.mkdir(parents=True)
    _git(path, "-c", "init.defaultBranch=main", "init", "-q", env=env)


# A workflow command that text from a pull request or a scanner could print at the start of a line.
FORGED = "::error title=Forged::printed from scanned text"
STOP_COMMANDS = "::stop-commands::"


def _output_after_commands_resume(stdout: str) -> str:
    """Return what a gate prints once workflow commands are back on.

    Asserts the gate printed FORGED, and only between `::stop-commands::<token>` and the
    `::<token>::` line that turns commands back on, so the runner never ran it as a command.
    """
    lines = stdout.splitlines()
    forged = [index for index, line in enumerate(lines) if line.startswith(FORGED)]
    assert forged, f"the gate did not print the scanned text:\n{stdout}"
    stops = [index for index, line in enumerate(lines) if line.startswith(STOP_COMMANDS)]
    assert len(stops) == 1, f"expected one {STOP_COMMANDS} line:\n{stdout}"
    [stop] = stops
    token = lines[stop].removeprefix(STOP_COMMANDS)
    assert token, "an empty stop-commands token"
    resume_line = f"::{token}::"
    assert resume_line in lines, f"commands were never turned back on:\n{stdout}"
    resume = lines.index(resume_line)
    assert all(stop < index < resume for index in forged), stdout
    return "\n".join(lines[resume + 1 :])


# ------------------------------ scan_new_commits.sh

# Records its arguments, the config it was given and the .gitleaksignore it would load from the
# checkout, so a test can check what the real gitleaks would have read.
GITLEAKS_FAKE = """\
printf '%s\\0' "$@" > "$FAKE_GITLEAKS_ARGS"
report=""
config=""
while [ $# -gt 0 ]; do
  case "$1" in
    --report-path) report=$2 ;;
    --config) config=$2 ;;
  esac
  shift
done
if [ -f "$config" ]; then cp "$config" "$RUNNER_TEMP/gitleaks-config-read"; fi
if [ -f .gitleaksignore ]; then cp .gitleaksignore "$RUNNER_TEMP/gitleaksignore-read"; fi
printf '%s' "$FAKE_GITLEAKS_REPORT" > "$report"
exit "${FAKE_GITLEAKS_EXIT:-0}"
"""


def _read_by_gitleaks(env: dict[str, str], name: str) -> str | None:
    """Return a file the fake gitleaks copied as it ran, or None if there was none to copy."""
    path = Path(env["RUNNER_TEMP"]) / name
    return path.read_text(encoding="utf-8") if path.exists() else None


def _pull_request(env: dict[str, str], base: str, head: str) -> dict[str, str]:
    """Return env as the gitleaks step sees it for a pull request from base to head."""
    return env | {
        "EVENT_NAME": "pull_request",
        "PR_BASE": base,
        "PR_HEAD": head,
        "SHA": head,
        "FAKE_GITLEAKS_REPORT": "[]",
    }


@pytest.fixture
def scan_repo(tmp_path: Path) -> tuple[Path, dict[str, str], str, str]:
    """Two-commit repository with a fake gitleaks; returns repo, env, base and head SHAs."""
    env = _env(tmp_path, FAKE_GITLEAKS_ARGS=str(tmp_path / "gitleaks-args"))
    repo = tmp_path / "repo"
    _init_repo(repo, env)
    base = _commit(repo, "a.txt", "one\n", env)
    head = _commit(repo, "b.txt", "two\n", env)
    _fake(repo, "gitleaks", GITLEAKS_FAKE)
    return repo, env, base, head


def _gitleaks_args(env: dict[str, str]) -> list[str]:
    """Return the arguments the fake gitleaks was called with."""
    recorded = Path(env["FAKE_GITLEAKS_ARGS"]).read_text(encoding="utf-8")
    return recorded.split("\0")[:-1]


def _option(args: list[str], name: str) -> str:
    """Return the value that follows option name in args."""
    assert args.count(name) == 1, args
    return args[args.index(name) + 1]


def _assert_scanned_redacted(env: dict[str, str], log_opts: str) -> list[str]:
    """Assert gitleaks scanned log_opts alone, with secrets redacted and no verbose output.

    --verbose prints every finding to the public log; --redact keeps the secret out of the log
    and the report.
    """
    args = _gitleaks_args(env)
    assert [arg for arg in args if arg.startswith("--log-opts")] == [f"--log-opts={log_opts}"]
    assert "--redact" in args, args
    assert not {"--verbose", "-v"} & set(args), args
    return args


def test_scan_pull_request_scans_the_base_to_head_range(
    scan_repo: tuple[Path, dict[str, str], str, str],
) -> None:
    """A pull request scans the commits between its base and head, never the whole history."""
    repo, env, base, head = scan_repo
    env |= {"EVENT_NAME": "pull_request", "PR_BASE": base, "PR_HEAD": head, "SHA": head}
    env |= {"FAKE_GITLEAKS_REPORT": "[]"}
    result = _run("scan_new_commits.sh", repo, env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"Scanning 1 commit(s): {base}..{head}" in result.stdout
    assert "gitleaks: no secrets in the new commits." in result.stdout
    _assert_scanned_redacted(env, f"{base}..{head}")


def test_scan_push_creating_a_branch_scans_the_head_alone(
    scan_repo: tuple[Path, dict[str, str], str, str],
) -> None:
    """A push with no earlier commit scans the pushed commit alone, with the checked-out rules."""
    repo, env, _, head = scan_repo
    env |= {"EVENT_NAME": "push", "PUSH_BEFORE": ZERO_SHA, "SHA": head}
    env |= {"FAKE_GITLEAKS_REPORT": "[]"}
    result = _run("scan_new_commits.sh", repo, env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"No earlier commit to compare with; scanning {head} alone." in result.stdout
    args = _assert_scanned_redacted(env, f"-1 {head}")
    assert _option(args, "--config") == ".gitleaks.toml"


def test_scan_does_not_honour_inline_allow_comments(
    scan_repo: tuple[Path, dict[str, str], str, str],
) -> None:
    """A gitleaks:allow comment on a line does not hide the secret on it."""
    repo, env, base, head = scan_repo
    env = _pull_request(env, base, head)
    result = _run("scan_new_commits.sh", repo, env)
    assert result.returncode == 0, result.stdout + result.stderr
    args = _assert_scanned_redacted(env, f"{base}..{head}")
    assert "--ignore-gitleaks-allow" in args, args


def test_scan_reads_its_rules_from_the_base_commit(
    scan_repo: tuple[Path, dict[str, str], str, str],
) -> None:
    """A pull request that edits .gitleaks.toml is scanned with the base commit's rules.

    Otherwise a pull request could add an allowlist entry for the secret it adds.
    """
    repo, env, _, _ = scan_repo
    base_rules = "[extend]\nuseDefault = true\n"
    base = _commit(repo, ".gitleaks.toml", base_rules, env)
    head = _commit(repo, ".gitleaks.toml", base_rules + '[allowlist]\npaths = [".*"]\n', env)
    env = _pull_request(env, base, head)
    result = _run("scan_new_commits.sh", repo, env)
    assert result.returncode == 0, result.stdout + result.stderr
    _assert_scanned_redacted(env, f"{base}..{head}")
    assert _read_by_gitleaks(env, "gitleaks-config-read") == base_rules


def test_scan_ignores_a_gitleaksignore_the_pull_request_adds(
    scan_repo: tuple[Path, dict[str, str], str, str],
) -> None:
    """Fingerprints a pull request lists in .gitleaksignore do not exempt its own findings."""
    repo, env, base, _ = scan_repo
    head = _commit(repo, ".gitleaksignore", f"{base}:app.env:permit-api-key:1\n", env)
    env = _pull_request(env, base, head)
    result = _run("scan_new_commits.sh", repo, env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert _read_by_gitleaks(env, "gitleaksignore-read") is None


def test_scan_reads_the_gitleaksignore_from_the_base_commit(
    scan_repo: tuple[Path, dict[str, str], str, str],
) -> None:
    """A pull request that edits .gitleaksignore is scanned with the base's copy."""
    repo, env, _, _ = scan_repo
    base = _commit(repo, ".gitleaksignore", "base-fingerprint\n", env)
    head = _commit(repo, ".gitleaksignore", "base-fingerprint\npr-fingerprint\n", env)
    env = _pull_request(env, base, head)
    result = _run("scan_new_commits.sh", repo, env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert _read_by_gitleaks(env, "gitleaksignore-read") == "base-fingerprint\n"


def test_scan_reports_each_finding_and_fails(
    scan_repo: tuple[Path, dict[str, str], str, str],
) -> None:
    """Each finding prints its rule and location, with workflow commands off, and fails the scan.

    File names come from the pull request, and one with a newline could start a workflow command.
    """
    repo, env, base, head = scan_repo
    findings = [
        {"RuleID": "generic-api-key", "File": "app.env", "StartLine": 3},
        {"RuleID": "generic-api-key", "File": f"notes\n{FORGED}", "StartLine": 7},
    ]
    env |= {"EVENT_NAME": "pull_request", "PR_BASE": base, "PR_HEAD": head, "SHA": head}
    env |= {"FAKE_GITLEAKS_REPORT": json.dumps(findings), "FAKE_GITLEAKS_EXIT": "1"}
    result = _run("scan_new_commits.sh", repo, env)
    assert result.returncode == 1
    assert "generic-api-key\tapp.env:3" in result.stdout
    after = _output_after_commands_resume(result.stdout)
    assert "::error title=Secret in a new commit::gitleaks found 2 secret(s)" in after
    # The scan reads .gitleaks.toml from the base, so an entry added in this range does nothing.
    assert "merge the entry in its own pull request first" in after


def test_scan_fails_when_a_range_end_is_missing_from_the_checkout(
    scan_repo: tuple[Path, dict[str, str], str, str],
) -> None:
    """A base commit absent from the checkout fails the scan instead of scanning nothing."""
    repo, env, _, head = scan_repo
    env |= {"EVENT_NAME": "pull_request", "PR_BASE": "f" * 40, "PR_HEAD": head, "SHA": head}
    env |= {"FAKE_GITLEAKS_REPORT": "[]"}
    result = _run("scan_new_commits.sh", repo, env)
    assert result.returncode == 2
    assert "Secret scan did not run" in result.stdout


def test_scan_fails_closed_when_gitleaks_writes_no_readable_report(
    scan_repo: tuple[Path, dict[str, str], str, str],
) -> None:
    """An unreadable gitleaks report fails the scan rather than reading as clean."""
    repo, env, base, head = scan_repo
    env |= {"EVENT_NAME": "pull_request", "PR_BASE": base, "PR_HEAD": head, "SHA": head}
    env |= {"FAKE_GITLEAKS_REPORT": "", "FAKE_GITLEAKS_EXIT": "1"}
    result = _run("scan_new_commits.sh", repo, env)
    assert result.returncode == 2
    assert "Secret scan did not complete" in result.stdout


def test_scan_fails_when_gitleaks_errors_without_findings(
    scan_repo: tuple[Path, dict[str, str], str, str],
) -> None:
    """A gitleaks error exit with an empty report fails the scan."""
    repo, env, base, head = scan_repo
    env |= {"EVENT_NAME": "pull_request", "PR_BASE": base, "PR_HEAD": head, "SHA": head}
    env |= {"FAKE_GITLEAKS_REPORT": "[]", "FAKE_GITLEAKS_EXIT": "3"}
    result = _run("scan_new_commits.sh", repo, env)
    assert result.returncode == 2
    assert "gitleaks exited 3 but reported no findings" in result.stdout


# ------------------------------ prepare_pdp_build.sh


def _workflow_with_opa_pin(sha: str) -> str:
    """Return a workflow fragment with one OPA build repo checkout pinned to sha."""
    return (
        "jobs:\n"
        "  build:\n"
        "    steps:\n"
        "      - name: Checkout\n"
        "        with:\n"
        "          repository: permitio/permit-opa\n"
        f"          ref: {sha}\n"
    )


@pytest.fixture
def build_repo(tmp_path: Path) -> Path:
    """Repository with both workflows pinning the OPA build repo and a small checkout of it."""
    repo = tmp_path / "repo"
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "tests.yml").write_text(
        _workflow_with_opa_pin(OPA_BUILD_SHA), encoding="utf-8"
    )
    (repo / ".github" / "workflows" / "release.yml").write_text(
        _workflow_with_opa_pin(OPA_BUILD_SHA), encoding="utf-8"
    )
    opa = repo / "permit-opa"
    opa.mkdir()
    (opa / "go.mod").write_text("module example\n", encoding="utf-8")
    (opa / "LICENSE.md").write_text("license\n", encoding="utf-8")
    (opa / "README.md").write_text("not archived\n", encoding="utf-8")
    (opa / ".hidden-go").write_text("dot files are excluded\n", encoding="utf-8")
    return repo


def test_prepare_build_archives_the_go_sources_and_selects_next(
    build_repo: Path, tmp_path: Path
) -> None:
    """The build archives the Go sources and license, skips other files, and selects next."""
    result = _run("prepare_pdp_build.sh", build_repo, _env(tmp_path))
    assert result.returncode == 0, result.stderr
    assert (build_repo / "permit_pdp_version").read_text(encoding="utf-8") == "next\n"
    listing = subprocess.run(
        [_tool("tar"), "-tzf", str(build_repo / "custom" / "custom_opa.tar.gz")],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.split()
    assert "go.mod" in listing
    assert "LICENSE.md" in listing
    assert not any("README.md" in name for name in listing)
    assert not any(".hidden-go" in name for name in listing)


def test_prepare_build_fails_when_the_two_workflows_pin_different_shas(
    build_repo: Path, tmp_path: Path
) -> None:
    """Pins that differ between tests.yml and release.yml stop the build."""
    other = "abcdef1234567890abcdef1234567890abcdef12"
    (build_repo / ".github" / "workflows" / "release.yml").write_text(
        _workflow_with_opa_pin(other), encoding="utf-8"
    )
    result = _run("prepare_pdp_build.sh", build_repo, _env(tmp_path))
    assert result.returncode == 1
    assert "The OPA build repo must be pinned to the same full SHA" in result.stdout


def test_prepare_build_fails_on_a_pin_that_is_not_a_full_sha(
    build_repo: Path, tmp_path: Path
) -> None:
    """A short SHA pin, even identical in both workflows, stops the build."""
    for name in ("tests.yml", "release.yml"):
        (build_repo / ".github" / "workflows" / name).write_text(
            _workflow_with_opa_pin("1234567"), encoding="utf-8"
        )
    result = _run("prepare_pdp_build.sh", build_repo, _env(tmp_path))
    assert result.returncode == 1
    assert "The OPA build repo must be pinned" in result.stdout


# ------------------------------ capture_pdp_containers.sh

DOCKER_FAKE = """\
case "$1" in
  ps)
    case "$*" in
      *Status*) printf 'pdp-a\\tExited (1) 3 seconds ago\\n' ;;
      *) printf 'pdp-a\\n' ;;
    esac
    ;;
  logs) echo "log line from ${*: -1}" ;;
esac
"""


def test_capture_prints_each_pdp_container_state_and_logs(tmp_path: Path) -> None:
    """Every PDP container is listed with its status and its recent log lines."""
    _fake(tmp_path / "bin", "docker", DOCKER_FAKE)
    result = _run("capture_pdp_containers.sh", tmp_path, _env(tmp_path))
    assert result.returncode == 0, result.stderr
    assert "=== PDP containers (all states) ===" in result.stdout
    assert "pdp-a\tExited (1) 3 seconds ago" in result.stdout
    assert "--- pdp-a ---" in result.stdout
    assert "log line from pdp-a" in result.stdout


def test_capture_never_fails_when_docker_is_broken(tmp_path: Path) -> None:
    """A failing docker command is logged as information and never fails the step."""
    _fake(tmp_path / "bin", "docker", "echo 'daemon unreachable' >&2\nexit 1\n")
    result = _run("capture_pdp_containers.sh", tmp_path, _env(tmp_path))
    assert result.returncode == 0, result.stderr
    assert "=== PDP container logs ===" in result.stdout


# ------------------------------ format_image_report.sh


@pytest.fixture
def report_dir(tmp_path: Path) -> Path:
    """Working directory that exposes the real .github/scripts to the formatter."""
    work = tmp_path / "work"
    work.mkdir()
    (work / ".github").mkdir()
    (work / ".github" / "scripts").symlink_to(SCRIPTS)
    return work


def test_format_report_writes_an_empty_sarif_when_scout_passed_without_one(
    report_dir: Path, tmp_path: Path
) -> None:
    """A passing Scout gate that wrote no SARIF is reported as zero findings."""
    (report_dir / "trivy-pr.json").write_text("{}", encoding="utf-8")
    env = _env(tmp_path, SCOUT_GATE_OUTCOME="success", IMAGE="permitio/pdp-v2")
    result = _run("format_image_report.sh", report_dir, env)
    assert result.returncode == 0, result.stderr
    assert json.loads((report_dir / "scout-gate.sarif").read_text(encoding="utf-8")) == {
        "version": "2.1.0",
        "runs": [],
    }
    assert "Docker Scout wrote no SARIF" in result.stdout
    assert (report_dir / "scan-comment.md").exists()


def test_format_report_leaves_scout_absent_when_its_gate_did_not_succeed(
    report_dir: Path, tmp_path: Path
) -> None:
    """A Scout gate that did not succeed leaves the SARIF absent and parse_ok false."""
    (report_dir / "trivy-pr.json").write_text("{}", encoding="utf-8")
    env = _env(tmp_path, SCOUT_GATE_OUTCOME="failure", IMAGE="permitio/pdp-v2")
    result = _run("format_image_report.sh", report_dir, env)
    assert result.returncode == 0, result.stderr
    assert not (report_dir / "scout-gate.sarif").exists()
    assert _outputs(env)["parse_ok"] == "false"


# ------------------------------ fail_on_image_findings.sh


def _image_gate_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    """Return the environment of the image gate with a clean report by default."""
    env = _env(tmp_path, IMAGE="permitio/pdp-v2", TOTAL="0", PARSE_OK="true")
    env |= {"REPORT_OUTCOME": "success", "CRITICAL": "0", "HIGH": "0"}
    env.update(extra)
    return env


@pytest.fixture
def image_gate_dir(tmp_path: Path) -> Path:
    """Working directory holding a clean image report for the image gate."""
    work = tmp_path / "gate"
    work.mkdir()
    (work / "scan-comment.md").write_text("<!-- pdp-image-scan -->\nclean\n", encoding="utf-8")
    (work / "trivy-pr.json").write_text('{"Results": []}', encoding="utf-8")
    return work


def test_image_gate_passes_a_clean_report(image_gate_dir: Path, tmp_path: Path) -> None:
    """A clean image report passes the gate and is copied to the job summary."""
    result = _run("fail_on_image_findings.sh", image_gate_dir, _image_gate_env(tmp_path))
    assert result.returncode == 0, result.stdout
    assert "No unwaived CRITICAL or HIGH findings" in result.stdout
    assert "clean" in (tmp_path / "step-summary").read_text(encoding="utf-8")


def test_image_gate_fails_closed_when_the_report_did_not_complete(
    image_gate_dir: Path, tmp_path: Path
) -> None:
    """A scanner step that did not succeed fails the gate with an explicit summary."""
    env = _image_gate_env(tmp_path, REPORT_OUTCOME="failure")
    result = _run("fail_on_image_findings.sh", image_gate_dir, env)
    assert result.returncode == 1
    summary = (tmp_path / "step-summary").read_text(encoding="utf-8")
    assert "the scan did not complete" in summary
    assert "Image scan did not complete" in result.stdout


def test_image_gate_fails_when_the_report_is_unparseable(
    image_gate_dir: Path, tmp_path: Path
) -> None:
    """A report the formatter could not parse fails the gate even with no findings counted."""
    env = _image_gate_env(tmp_path, PARSE_OK="false")
    result = _run("fail_on_image_findings.sh", image_gate_dir, env)
    assert result.returncode == 1


def test_image_gate_fails_on_an_unwaived_critical_and_annotates_it(
    image_gate_dir: Path, tmp_path: Path
) -> None:
    """An unwaived CRITICAL fails the gate, with its annotation escaped for the log.

    The report's log copy holds scanner text such as CVE titles, so it prints with commands off.
    """
    report = f"<!-- pdp-image-scan -->\n{FORGED}\n"
    (image_gate_dir / "scan-comment.md").write_text(report, encoding="utf-8")
    finding = {
        "Results": [
            {
                "Vulnerabilities": [
                    {
                        "Severity": "CRITICAL",
                        "PkgName": "pkg:x",
                        "VulnerabilityID": "CVE-2026-0001",
                        "InstalledVersion": "1.0",
                        "FixedVersion": "1.1",
                        "Title": "bad, thing",
                    }
                ]
            }
        ]
    }
    (image_gate_dir / "trivy-pr.json").write_text(json.dumps(finding), encoding="utf-8")
    env = _image_gate_env(tmp_path, CRITICAL="1", TOTAL="1")
    result = _run("fail_on_image_findings.sh", image_gate_dir, env)
    assert result.returncode == 1
    after = _output_after_commands_resume(result.stdout)
    assert "::error title=Trivy CRITICAL - pkg%3Ax::CVE-2026-0001 in pkg:x 1.0" in after
    assert "1 CRITICAL and 0 HIGH unwaived finding(s)" in after


# ------------------------------ fail_on_python_audit.sh


def _python_audit_dir(tmp_path: Path, *, dev_packages: bool) -> Path:
    """Working directory with a Trivy uv report, with or without dev dependencies."""
    work = tmp_path / "audit"
    work.mkdir()
    (work / "python-audit.md").write_text("| table |\n", encoding="utf-8")
    packages = [{"Name": "pytest", "Dev": True}] if dev_packages else [{"Name": "fastapi"}]
    report = {"Results": [{"Type": "uv", "Packages": packages}]}
    (work / "trivy-fs.json").write_text(json.dumps(report), encoding="utf-8")
    return work


def _audit_env(tmp_path: Path, **extra: str) -> dict[str, str]:
    """Return the python-audit environment with a clean, complete report by default."""
    env = _env(tmp_path, REPORT_OUTCOME="success", PARSE_OK="true", CRITICAL="0", HIGH="0")
    env.update(extra)
    return env


def test_python_audit_passes_when_the_whole_lockfile_was_read_and_clean(tmp_path: Path) -> None:
    """A complete Trivy read of uv.lock with no HIGH or CRITICAL advisory passes."""
    work = _python_audit_dir(tmp_path, dev_packages=True)
    result = _run("fail_on_python_audit.sh", work, _audit_env(tmp_path))
    assert result.returncode == 0, result.stdout
    assert "no unwaived HIGH or CRITICAL advisories" in result.stdout


def test_python_audit_fails_closed_when_the_scan_did_not_complete(tmp_path: Path) -> None:
    """A Trivy step that did not succeed fails the python audit with exit 2."""
    work = _python_audit_dir(tmp_path, dev_packages=True)
    result = _run("fail_on_python_audit.sh", work, _audit_env(tmp_path, REPORT_OUTCOME="failure"))
    assert result.returncode == 2


def test_python_audit_fails_closed_when_trivy_skipped_the_dev_dependencies(tmp_path: Path) -> None:
    """A report without uv dev dependencies means the lockfile was not read whole."""
    work = _python_audit_dir(tmp_path, dev_packages=False)
    result = _run("fail_on_python_audit.sh", work, _audit_env(tmp_path))
    assert result.returncode == 2
    assert "did not read the whole lockfile" in result.stdout


def test_python_audit_fails_on_a_high_advisory(tmp_path: Path) -> None:
    """A HIGH advisory with no waiver fails the python audit.

    The report's log copy holds advisory text, so it prints with workflow commands off.
    """
    work = _python_audit_dir(tmp_path, dev_packages=True)
    (work / "python-audit.md").write_text(f"| table |\n{FORGED}\n", encoding="utf-8")
    result = _run("fail_on_python_audit.sh", work, _audit_env(tmp_path, HIGH="2"))
    assert result.returncode == 1
    assert "2 HIGH unwaived" in _output_after_commands_resume(result.stdout)


# ------------------------------ fail_on_cargo_audit.sh


@pytest.mark.parametrize(
    ("extra", "code"),
    [
        pytest.param({}, 2, id="no-readable-report"),
        pytest.param({"PARSE_OK": "true", "VULNERABLE": "3"}, 1, id="vulnerable-crates"),
        pytest.param({"PARSE_OK": "true", "VULNERABLE": "0"}, 0, id="clean"),
        pytest.param({"PARSE_OK": "true", "VULNERABLE": ""}, 2, id="empty-count"),
        pytest.param({"PARSE_OK": "true", "VULNERABLE": "x"}, 2, id="non-integer-count"),
        pytest.param({"PARSE_OK": "true", "VULNERABLE": "-1"}, 2, id="negative-count"),
        pytest.param({"PARSE_OK": "true"}, 2, id="unset-count"),
    ],
)
def test_cargo_audit_gate(tmp_path: Path, extra: dict[str, str], code: int) -> None:
    """The cargo audit gate fails closed on no report, on a bad count and on vulnerable crates."""
    result = _run("fail_on_cargo_audit.sh", tmp_path, _env(tmp_path, **extra))
    assert result.returncode == code, result.stdout + result.stderr
    if code == 2:
        assert "::error::" in result.stdout + result.stderr, result.stdout + result.stderr


# ------------------------------ check_charts_changed.sh


def test_charts_output_is_false_for_a_push(tmp_path: Path) -> None:
    """A push never sets the charts output, so helm_test does not run on it."""
    env = _env(tmp_path, EVENT_NAME="push", BASE_SHA="")
    result = _run("check_charts_changed.sh", tmp_path, env)
    assert result.returncode == 0, result.stderr
    assert _outputs(env) == {"charts": "false"}


@pytest.mark.parametrize(
    ("changed_file", "expected"),
    [
        pytest.param("charts/pdp/values.yaml", "true", id="chart-changed"),
        pytest.param("README.md", "false", id="unrelated-change"),
    ],
)
def test_charts_output_follows_the_pull_request_diff(
    tmp_path: Path, changed_file: str, expected: str
) -> None:
    """A pull request sets charts to true only when its diff touches charts/pdp."""
    env = _env(tmp_path)
    repo = tmp_path / "repo"
    _init_repo(repo, env)
    _commit(repo, "charts/pdp/Chart.yaml", "name: pdp\n", env)
    base = _commit(repo, "README.md", "base\n", env)
    _commit(repo, changed_file, "change\n", env)
    _git(repo, "remote", "add", "origin", str(repo), env=env)
    env |= {"EVENT_NAME": "pull_request", "BASE_SHA": base}
    result = _run("check_charts_changed.sh", repo, env)
    assert result.returncode == 0, result.stderr
    assert _outputs(env) == {"charts": expected}


# ------------------------------ check_needed_jobs.sh


def _ci_needs() -> list[str]:
    """Return the jobs the CI aggregate declares in tests.yml."""
    jobs = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "tests.yml").read_text())["jobs"]
    return list(jobs["CI"]["needs"])


def _needs(results: dict[str, str]) -> str:
    """Return a needs context with every CI need succeeded except the given results."""
    return json.dumps({name: {"result": results.get(name, "success")} for name in _ci_needs()})


def _gate_env(tmp_path: Path, needs: str, event: str, charts: str) -> dict[str, str]:
    """Return the aggregate's environment for one event and chart-change value."""
    return _env(tmp_path, NEEDS=needs, EVENT_NAME=event, CHARTS_CHANGED=charts)


def test_ci_passes_when_every_needed_job_passed_or_was_expectedly_skipped(tmp_path: Path) -> None:
    """A pull request skips both pdp-tester jobs, and helm_test when it changes no chart."""
    needs = _needs(
        {"helm_test": "skipped", "pdp-tester": "skipped", "pdp-tester-key-modes": "skipped"}
    )
    env = _gate_env(tmp_path, needs, "pull_request", "false")
    result = _run("check_needed_jobs.sh", tmp_path, env)
    assert result.returncode == 0, result.stdout
    assert "Every PR gate passed." in result.stdout


def test_ci_fails_when_a_pull_request_skips_dependency_review(tmp_path: Path) -> None:
    """Dependency review must run on every pull request."""
    needs = _needs({"dependency-review": "skipped"})
    env = _gate_env(tmp_path, needs, "pull_request", "false")
    result = _run("check_needed_jobs.sh", tmp_path, env)
    assert result.returncode == 1
    assert "dependency-review finished as 'skipped'" in result.stdout


def test_ci_allows_a_push_to_skip_dependency_review(tmp_path: Path) -> None:
    """Dependency review runs only on pull requests, so a push may skip it."""
    needs = _needs({"dependency-review": "skipped", "helm_test": "skipped"})
    env = _gate_env(tmp_path, needs, "push", "false")
    result = _run("check_needed_jobs.sh", tmp_path, env)
    assert result.returncode == 0, result.stdout


@pytest.mark.parametrize("job", ["pdp-tester", "pdp-tester-key-modes"])
def test_ci_fails_when_a_push_skips_a_pdp_tester_job(tmp_path: Path, job: str) -> None:
    """Both pdp-tester jobs skip only pull requests; on main a skip means the image build failed."""
    needs = _needs({job: "skipped"})
    env = _gate_env(tmp_path, needs, "push", "false")
    result = _run("check_needed_jobs.sh", tmp_path, env)
    assert result.returncode == 1
    assert f"{job} finished as 'skipped'" in result.stdout


def test_ci_fails_when_a_chart_change_skips_helm_test(tmp_path: Path) -> None:
    """A pull request that changes the chart must run helm_test."""
    needs = _needs({"helm_test": "skipped"})
    env = _gate_env(tmp_path, needs, "pull_request", "true")
    result = _run("check_needed_jobs.sh", tmp_path, env)
    assert result.returncode == 1
    assert "helm_test finished as 'skipped'" in result.stdout


def test_ci_fails_on_a_failed_gate(tmp_path: Path) -> None:
    """A gate that failed fails the aggregate."""
    needs = _needs({"pytests": "failure"})
    env = _gate_env(tmp_path, needs, "push", "false")
    result = _run("check_needed_jobs.sh", tmp_path, env)
    assert result.returncode == 1
    assert "pytests finished as 'failure'" in result.stdout


def test_ci_fails_when_needs_names_a_job_it_does_not_check(tmp_path: Path) -> None:
    """A new CI need that the script does not check fails the aggregate until it is added."""
    payload = json.loads(_needs({}))
    payload["mystery-job"] = {"result": "success"}
    env = _gate_env(tmp_path, json.dumps(payload), "push", "false")
    result = _run("check_needed_jobs.sh", tmp_path, env)
    assert result.returncode == 1
    assert "CI needs 'mystery-job' but does not check it" in result.stdout


def test_ci_fails_when_the_changes_output_is_not_a_boolean(tmp_path: Path) -> None:
    """A malformed charts output fails the aggregate instead of passing silently."""
    env = _gate_env(tmp_path, _needs({}), "push", "maybe")
    result = _run("check_needed_jobs.sh", tmp_path, env)
    assert result.returncode == 1
    assert "not true or false" in result.stdout
