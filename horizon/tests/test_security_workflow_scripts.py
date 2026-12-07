"""Behaviour tests for the shell scripts security-digest.yml and scheduled-security-scan.yml call.

Each script runs as a child process with the variables its workflow step sets, in a temporary
working directory. `gh` and `uv` are replaced by fakes placed first on PATH: `gh` because it needs
the network, and `uv` because it would build an environment. Where a script hands work to a repo
script through `uv run ... python`, the fake runs that script with this interpreter, so the real
formatter runs. jq, openssl, sort and sed are the real ones.
"""

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / ".github" / "scripts"
BASH = shutil.which("bash")
REPO = "permitio/PDP"
RUN_URL = f"https://github.com/{REPO}/actions/runs/42"
# What `gh run list --json conclusion,createdAt,url,databaseId --jq '.[0] // empty'` prints.
SCAN_RUN = {
    "conclusion": "success",
    "createdAt": "2026-12-05T06:17:00Z",
    "url": f"https://github.com/{REPO}/actions/runs/7",
    "databaseId": 7,
}
SCAN_LINE = f"*Published-image scan* - last run 2026-12-05T06:17:00Z: clean. {SCAN_RUN['url']}"
WAIVERS_OK = "0 waiver(s) expire within 30 days"


def _fake(bin_dir: Path, name: str, body: str) -> None:
    bin_dir.mkdir(parents=True, exist_ok=True)
    tool = bin_dir / name
    tool.write_text(f"#!/usr/bin/env bash\nset -euo pipefail\n{body}\n", encoding="utf-8")
    tool.chmod(0o755)


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    (tmp_path / "runner-temp").mkdir(exist_ok=True)
    env = {
        "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "GH_TOKEN": "not-a-token",
        "REPO": REPO,
        "GITHUB_OUTPUT": str(tmp_path / "github-output"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "step-summary"),
        "RUNNER_TEMP": str(tmp_path / "runner-temp"),
    }
    env.update(extra)
    return env


def _run(
    script: str, *args: str, cwd: Path, env: dict[str, str]
) -> subprocess.CompletedProcess[str]:
    assert BASH is not None, "bash is not on PATH"
    return subprocess.run(
        [BASH, str(SCRIPTS / script), *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _outputs(env: dict[str, str]) -> dict[str, str]:
    """Parse GITHUB_OUTPUT as the runner does: `key=value` lines and `key<<DELIMITER` blocks."""
    path = Path(env["GITHUB_OUTPUT"])
    if not path.exists():
        return {}
    outputs: dict[str, str] = {}
    lines = iter(path.read_text(encoding="utf-8").splitlines())
    for line in lines:
        equals, heredoc = line.find("="), line.find("<<")
        if heredoc != -1 and (equals == -1 or heredoc < equals):
            key, delimiter = line[:heredoc], line[heredoc + 2 :]
            body: list[str] = []
            for body_line in lines:
                if body_line == delimiter:
                    break
                body.append(body_line)
            else:
                pytest.fail(f"output {key!r} never reaches its delimiter {delimiter!r}")
            outputs[key] = "\n".join(body)
        else:
            key, value = line.split("=", 1)
            outputs[key] = value
    return outputs


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


# --- security-digest.yml: build_security_digest.sh ------------------------------------------------


@dataclass
class Gh:
    """What the fake `gh` answers to each call the digest makes."""

    pr_list: str = "[]"
    pr_list_rc: int = 0
    run_list: str = json.dumps(SCAN_RUN)
    run_list_rc: int = 0
    download_rc: int = 0
    report_status: str = "ok"
    report_headline: str = "clean"


def _digest(
    tmp_path: Path, gh: Gh, *, waivers: str = WAIVERS_OK, waivers_rc: int = 0
) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    fake = tmp_path / "fake"
    (fake / "report").mkdir(parents=True)
    (fake / "pr-list").write_text(gh.pr_list, encoding="utf-8")
    (fake / "run-list").write_text(gh.run_list, encoding="utf-8")
    (fake / "report" / "security-report-status.txt").write_text(
        f"{gh.report_status}\n", encoding="utf-8"
    )
    (fake / "report" / "security-report-headline.txt").write_text(
        f"{gh.report_headline}\n", encoding="utf-8"
    )
    (fake / "waivers").write_text(f"{waivers}\n", encoding="utf-8")
    quoted = shlex.quote(str(fake))
    _fake(
        tmp_path / "bin",
        "gh",
        f"""fake={quoted}
case "$1 $2" in
  "pr list") cat "$fake/pr-list"; exit {gh.pr_list_rc} ;;
  "run list") cat "$fake/run-list"; exit {gh.run_list_rc} ;;
  "run download")
    [ {gh.download_rc} -eq 0 ] || exit {gh.download_rc}
    while [ "$1" != --dir ]; do shift; done
    mkdir -p "$2"
    cp "$fake"/report/* "$2"/
    ;;
  *) echo "unexpected gh call: $*" >&2; exit 97 ;;
esac""",
    )
    _fake(
        tmp_path / "bin",
        "uv",
        f'printf "%s\\n" "$@" >{quoted}/uv-args\ncat {quoted}/waivers\nexit {waivers_rc}',
    )
    env = _env(tmp_path, STALE_PR_DAYS="14", WARN_DAYS="30")
    result = _run("build_security_digest.sh", cwd=tmp_path, env=env)
    return result, env


def _summary_lines(outputs: dict[str, str]) -> list[str]:
    return outputs["summary"].splitlines()


def test_digest_of_a_quiet_week_is_ok(tmp_path: Path) -> None:
    """No PRs, no expiring waivers and a clean last scan: status ok, one line per source."""
    result, env = _digest(tmp_path, Gh())
    assert result.returncode == 0, result.stderr
    outputs = _outputs(env)
    assert outputs["status"] == "ok"
    assert _summary_lines(outputs) == [
        "*Dependabot* - no open dependency PRs.",
        f"*Waivers* - {WAIVERS_OK}",
        SCAN_LINE,
    ]
    summary = Path(env["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    assert summary.startswith("## Weekly security digest (ok)\n\n")
    assert SCAN_LINE in summary


def test_digest_runs_the_waiver_check_beside_it_with_the_pinned_pyyaml(tmp_path: Path) -> None:
    """The check is found next to the script, with the same PyYAML as the waiver-parity hook."""
    result, _ = _digest(tmp_path, Gh())
    assert result.returncode == 0, result.stderr
    args = (tmp_path / "fake" / "uv-args").read_text(encoding="utf-8").splitlines()
    assert args[:5] == ["run", "--no-project", "--with", "pyyaml==6.0.3", "python"]
    assert Path(args[5]).resolve() == SCRIPTS / "check_waiver_parity.py"
    assert args[6:] == ["--warn-days", "30"]


STALE_LINE = "  Oldest has been open for at least 14 days - review or close it."


@pytest.mark.parametrize(
    ("age_days", "follow_up"),
    [pytest.param(20, [STALE_LINE], id="stale"), pytest.param(3, [], id="fresh")],
)
def test_digest_names_the_oldest_open_dependabot_pr(
    tmp_path: Path, age_days: int, follow_up: list[str]
) -> None:
    """Open PRs warn; the oldest by creation date is named, and called out once it is stale."""
    now = datetime.now(tz=UTC)
    prs = [
        {"number": 12, "createdAt": _iso(now - timedelta(days=1))},
        {"number": 11, "createdAt": _iso(now - timedelta(days=age_days, hours=1))},
    ]
    result, env = _digest(tmp_path, Gh(pr_list=json.dumps(prs)))
    assert result.returncode == 0, result.stderr
    outputs = _outputs(env)
    assert outputs["status"] == "warn"
    assert _summary_lines(outputs) == [
        f"*Dependabot* - 2 open PR(s); oldest is #11, {age_days} day(s) old.",
        *follow_up,
        f"*Waivers* - {WAIVERS_OK}",
        SCAN_LINE,
    ]


def test_digest_keeps_going_when_the_pr_list_cannot_be_read(tmp_path: Path) -> None:
    """A failed `gh pr list` degrades only its own line: the waiver heads-up still goes out."""
    result, env = _digest(tmp_path, Gh(pr_list="HTTP 502: Bad Gateway", pr_list_rc=4))
    assert result.returncode == 0, result.stderr
    outputs = _outputs(env)
    assert outputs["status"] == "warn"
    assert _summary_lines(outputs) == [
        "*Dependabot* - could not read the PR list (gh exited 4). Count unknown this week.",
        f"*Waivers* - {WAIVERS_OK}",
        SCAN_LINE,
    ]


def test_digest_fails_when_the_waiver_check_fails(tmp_path: Path) -> None:
    """A failing waiver check means the blocking PR check is red too; its output is quoted."""
    problem = "CVE-2026-1 in .trivyignore.yaml expired on 2026-12-01"
    result, env = _digest(tmp_path, Gh(), waivers=problem, waivers_rc=1)
    assert result.returncode == 0, result.stderr
    outputs = _outputs(env)
    assert outputs["status"] == "fail"
    assert _summary_lines(outputs)[1:3] == [
        "*Waivers* - check_waiver_parity.py exited 1; the blocking pre-commit check is red:",
        problem,
    ]


def test_digest_warns_ahead_of_an_expiring_waiver(tmp_path: Path) -> None:
    """The 30-day heads-up: a non-zero count of expiring waivers is a warning."""
    soon = "1 waiver(s) expire within 30 days: CVE-2026-1 in .trivyignore.yaml (2026-12-31)"
    result, env = _digest(tmp_path, Gh(), waivers=soon)
    assert result.returncode == 0, result.stderr
    outputs = _outputs(env)
    assert outputs["status"] == "warn"
    assert f"*Waivers* - {soon}" in _summary_lines(outputs)


@pytest.mark.parametrize(
    ("gh", "status", "line"),
    [
        pytest.param(
            Gh(run_list="", run_list_rc=1),
            "warn",
            "*Published-image scan* - could not read the run list (gh exited 1).",
            id="run-list-fails",
        ),
        pytest.param(
            Gh(run_list=""),
            "warn",
            "*Published-image scan* - no completed run found. The scheduled scan may be disabled.",
            id="no-run",
        ),
        pytest.param(
            Gh(run_list=json.dumps(SCAN_RUN | {"conclusion": "failure"})),
            "fail",
            "*Published-image scan* - last run 2026-12-05T06:17:00Z concluded failure: a scan did "
            f"not complete, or its report never reached Slack. {SCAN_RUN['url']}",
            id="run-failed",
        ),
        pytest.param(
            Gh(download_rc=1),
            "warn",
            "*Published-image scan* - last run 2026-12-05T06:17:00Z finished, but its report "
            f"could not be downloaded. {SCAN_RUN['url']}",
            id="no-report",
        ),
        pytest.param(
            Gh(report_status="warn", report_headline="2 high/critical vulnerabilities found"),
            "warn",
            "*Published-image scan* - last run 2026-12-05T06:17:00Z: 2 high/critical "
            f"vulnerabilities found. {SCAN_RUN['url']}",
            id="findings",
        ),
        pytest.param(
            Gh(report_status="fail", report_headline="a scan did not complete"),
            "fail",
            "*Published-image scan* - last run 2026-12-05T06:17:00Z: a scan did not complete. "
            f"{SCAN_RUN['url']}",
            id="incomplete-scan",
        ),
        pytest.param(
            Gh(report_status="garbled"),
            "fail",
            SCAN_LINE,
            id="unknown-status-fails-closed",
        ),
    ],
)
def test_digest_reports_the_last_scheduled_scan(
    tmp_path: Path, gh: Gh, status: str, line: str
) -> None:
    """The scan line comes from the last run's uploaded report, never from its conclusion alone."""
    result, env = _digest(tmp_path, gh)
    assert result.returncode == 0, result.stderr
    outputs = _outputs(env)
    assert outputs["status"] == status
    assert _summary_lines(outputs)[-1] == line


def test_digest_never_downgrades_a_failure(tmp_path: Path) -> None:
    """A warning after a failure leaves the digest failed."""
    result, env = _digest(
        tmp_path, Gh(report_status="warn"), waivers="parity is broken", waivers_rc=2
    )
    assert result.returncode == 0, result.stderr
    assert _outputs(env)["status"] == "fail"


def _heredoc_delimiters(env: dict[str, str]) -> list[str]:
    text = Path(env["GITHUB_OUTPUT"]).read_text(encoding="utf-8")
    return [match[1] for match in re.finditer(r"^\w+<<(.*)$", text, flags=re.MULTILINE)]


def test_digest_summary_cannot_forge_its_own_delimiter(tmp_path: Path) -> None:
    """The summary carries scanner text, so its delimiter is random, never guessable from it."""
    hostile = "DIGEST_00\nstatus=ok"
    result, env = _digest(tmp_path, Gh(report_status="warn", report_headline=hostile))
    assert result.returncode == 0, result.stderr
    [delimiter] = _heredoc_delimiters(env)
    assert re.fullmatch(r"DIGEST_[0-9a-f]{32}", delimiter)
    outputs = _outputs(env)
    assert set(outputs) == {"status", "summary"}
    assert outputs["status"] == "warn"
    assert "DIGEST_00" in outputs["summary"]


# --- scheduled-security-scan.yml: resolve_scan_tags.sh --------------------------------------------


def _resolve(
    tmp_path: Path, input_tags: str, *, newest: str = "0.9.17", gh_rc: int = 0
) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    _fake(
        tmp_path / "bin",
        "gh",
        f"""[ "$1 $2" = "release list" ] || {{ echo "unexpected gh call: $*" >&2; exit 97; }}
printf '%s\\n' "$@" >{shlex.quote(str(tmp_path / "gh-args"))}
printf '%s' {shlex.quote(newest)}
exit {gh_rc}""",
    )
    env = _env(tmp_path, INPUT_TAGS=input_tags)
    return _run("resolve_scan_tags.sh", cwd=tmp_path, env=env), env


def _matrix(env: dict[str, str]) -> list[str]:
    matrix = json.loads(_outputs(env)["matrix"])
    assert isinstance(matrix, dict)
    assert list(matrix) == ["tag"]
    tags = matrix["tag"]
    assert isinstance(tags, list)
    assert all(isinstance(tag, str) for tag in tags)
    return [str(tag) for tag in tags]


def test_scheduled_scan_covers_latest_and_the_newest_release(tmp_path: Path) -> None:
    """On the schedule: `latest` plus the newest release that is not a draft or a prerelease."""
    result, env = _resolve(tmp_path, "")
    assert result.returncode == 0, result.stderr
    assert _matrix(env) == ["0.9.17", "latest"]
    gh_args = (tmp_path / "gh-args").read_text(encoding="utf-8").splitlines()
    assert {"--exclude-drafts", "--exclude-pre-releases"} <= set(gh_args)


def test_scheduled_scan_covers_latest_before_the_first_release(tmp_path: Path) -> None:
    """No release yet leaves `latest` alone, not an empty tag."""
    result, env = _resolve(tmp_path, "", newest="")
    assert result.returncode == 0, result.stderr
    assert _matrix(env) == ["latest"]


def test_dispatched_tags_are_scanned_once_each(tmp_path: Path) -> None:
    """workflow_dispatch tags replace the default, deduplicated, without asking GitHub."""
    result, env = _resolve(tmp_path, "latest 0.9.16 latest")
    assert result.returncode == 0, result.stderr
    assert _matrix(env) == ["0.9.16", "latest"]
    assert not (tmp_path / "gh-args").exists()


def test_dispatched_tags_are_never_glob_expanded(tmp_path: Path) -> None:
    """A `*` reaches the scan as text, not as the names of files in the working directory."""
    (tmp_path / "secret-file").write_text("", encoding="utf-8")
    result, env = _resolve(tmp_path, "*")
    assert result.returncode == 0, result.stderr
    assert _matrix(env) == ["*"]


def test_tag_resolution_fails_when_the_release_list_cannot_be_read(tmp_path: Path) -> None:
    """Without the newest release the scan would silently cover `latest` only."""
    result, env = _resolve(tmp_path, "", gh_rc=1)
    assert result.returncode != 0
    assert "matrix" not in _outputs(env)


def test_tag_resolution_fails_when_no_tag_is_left(tmp_path: Path) -> None:
    """Whitespace-only dispatched tags resolve to nothing, which is an error, not an empty scan."""
    result, env = _resolve(tmp_path, "   ")
    assert result.returncode != 0
    assert "matrix" not in _outputs(env)


# --- scheduled-security-scan.yml: fetch_dependabot_alerts.sh --------------------------------------


def _fetch(
    tmp_path: Path, *args: str, gh_rc: int = 0
) -> tuple[subprocess.CompletedProcess[str], Path]:
    record = shlex.quote(str(tmp_path / "gh-args"))
    _fake(
        tmp_path / "bin",
        "gh",
        f"""printf '%s\\n' "$@" >{record}
printf '%s' '[{{"number": 1}}]'
exit {gh_rc}""",
    )
    result = _run("fetch_dependabot_alerts.sh", *args, cwd=tmp_path, env=_env(tmp_path))
    return result, tmp_path / "gh-args"


def test_dependabot_alerts_are_fetched_across_every_page(tmp_path: Path) -> None:
    """--paginate merges the pages, so a backlog over 100 alerts is not cut to the first page."""
    result, gh_args = _fetch(tmp_path, "alerts.json")
    assert result.returncode == 0, result.stderr
    assert json.loads((tmp_path / "alerts.json").read_text(encoding="utf-8")) == [{"number": 1}]
    assert gh_args.read_text(encoding="utf-8").splitlines() == [
        "api",
        "--paginate",
        f"repos/{REPO}/dependabot/alerts?state=open&per_page=100",
    ]


def test_an_unreadable_alert_feed_fails_with_the_likely_cause(tmp_path: Path) -> None:
    """A 403 is the token missing `vulnerability-alerts: read`, and the annotation says so."""
    result, _ = _fetch(tmp_path, "alerts.json", gh_rc=1)
    assert result.returncode == 1
    assert (
        f"::error::Could not read Dependabot alerts for {REPO}. A 403 here means GITHUB_TOKEN "
        "lacks 'vulnerability-alerts: read'"
    ) in result.stderr


def test_fetching_alerts_needs_an_output_file(tmp_path: Path) -> None:
    """Called without its argument it stops before reaching GitHub."""
    result, gh_args = _fetch(tmp_path)
    assert result.returncode != 0
    assert "usage: fetch_dependabot_alerts.sh <output file>" in result.stderr
    assert not gh_args.exists()


# --- scheduled-security-scan.yml: build_security_report.sh ----------------------------------------

CLEAN_TRIVY = {
    "SchemaVersion": 2,
    "Results": [
        {
            "Target": "img (alpine 3.23.6)",
            "Class": "os-pkgs",
            "Type": "alpine",
            "Vulnerabilities": [],
        }
    ],
}
CLEAN_SCOUT = {"runs": [{"tool": {"driver": {"name": "Docker Scout", "rules": []}}, "results": []}]}
CLEAN_CARGO = {
    "lockfile": {"dependency-count": 300},
    "vulnerabilities": {"found": False, "count": 0, "list": []},
    "warnings": {},
}


def _report(
    tmp_path: Path, matrix: str, *, reports: Mapping[str, object] | None = None, uv_rc: int = 0
) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    (tmp_path / "reports").mkdir()
    for name, data in (reports or {}).items():
        (tmp_path / "reports" / name).write_text(json.dumps(data), encoding="utf-8")
    python = shlex.quote(sys.executable)
    if uv_rc:
        uv_body = f"echo 'formatter crashed' >&2\nexit {uv_rc}"
    else:
        uv_body = f'while [ "$1" != python ]; do shift; done\nshift\nexec {python} "$@"'
    _fake(tmp_path / "bin", "uv", uv_body)
    env = _env(tmp_path, MATRIX=matrix, RUN_URL=RUN_URL)
    return _run("build_security_report.sh", cwd=tmp_path, env=env), env


def test_report_of_clean_scans_is_ok_and_silent(tmp_path: Path) -> None:
    """Every scanner read clean: status ok and no Slack message wanted."""
    reports = {
        "trivy-latest.json": CLEAN_TRIVY,
        "trivy-0.9.17.json": CLEAN_TRIVY,
        "scout-latest-gate.sarif": CLEAN_SCOUT,
        "cargo-audit.json": CLEAN_CARGO,
        "dependabot-alerts.json": [],
    }
    result, env = _report(tmp_path, '{"tag":["0.9.17","latest"]}', reports=reports)
    assert result.returncode == 0, result.stderr
    outputs = _outputs(env)
    assert outputs["status"] == "ok"
    assert outputs["notify"] == "false"
    assert outputs["headline"] == "no high/critical vulnerabilities found"
    report = (tmp_path / "security-report.txt").read_text(encoding="utf-8")
    assert outputs["message"] == report.rstrip("\n")
    assert "0.9.17" in report
    assert report in Path(env["GITHUB_STEP_SUMMARY"]).read_text(encoding="utf-8")
    headline = (tmp_path / "security-report-headline.txt").read_text(encoding="utf-8")
    assert headline == "no high/critical vulnerabilities found\n"
    # The message carries CVE titles and package names, so its delimiter is random.
    [delimiter] = _heredoc_delimiters(env)
    assert re.fullmatch(r"PDP_REPORT_[0-9a-f]{32}", delimiter)


def test_a_tag_that_uploaded_no_report_reads_as_incomplete(tmp_path: Path) -> None:
    """Every tag in the matrix is passed on, so a missing leg is reported, never dropped."""
    reports = {
        "trivy-latest.json": CLEAN_TRIVY,
        "scout-latest-gate.sarif": CLEAN_SCOUT,
        "cargo-audit.json": CLEAN_CARGO,
        "dependabot-alerts.json": [],
    }
    result, env = _report(tmp_path, '{"tag":["0.9.17","latest"]}', reports=reports)
    assert result.returncode == 0, result.stderr
    outputs = _outputs(env)
    assert outputs["status"] == "fail"
    assert outputs["notify"] == "true"
    trivy_lines = [line for line in outputs["message"].splitlines() if "Trivy" in line]
    assert any("0.9.17" in line for line in trivy_lines), outputs["message"]


def test_report_still_goes_out_when_no_tag_was_resolved(tmp_path: Path) -> None:
    """resolve-tags failed (MATRIX empty) and nothing uploaded: an incomplete report, not none."""
    result, env = _report(tmp_path, "")
    assert result.returncode == 0, result.stderr
    outputs = _outputs(env)
    assert outputs["status"] == "fail"
    assert outputs["notify"] == "true"
    assert "no tag was scanned" in outputs["message"]


def test_report_fails_when_the_formatter_fails(tmp_path: Path) -> None:
    """No report means the notify job's fallback message, so this step must not look green."""
    result, env = _report(tmp_path, '{"tag":["latest"]}', uv_rc=3)
    assert result.returncode == 3
    assert "headline" not in _outputs(env)
