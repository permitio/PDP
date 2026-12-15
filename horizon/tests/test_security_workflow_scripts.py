"""Behaviour tests for the shell scripts scheduled-security-scan.yml calls.

Each script runs as a child process with the variables its workflow step sets, in a temporary
working directory. `gh` and `uv` are replaced by fakes placed first on PATH: `gh` because it needs
the network, and `uv` because it would build an environment. Where a script hands work to a repo
script through `uv run ... python`, the fake runs that script with this interpreter, so the real
formatter runs. jq, openssl, sort and sed are the real ones.
"""

import json
import os
import shlex
import shutil
import subprocess
import sys
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / ".github" / "scripts"
BASH = shutil.which("bash")
REPO = "permitio/PDP"
RUN_URL = f"https://github.com/{REPO}/actions/runs/42"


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
CLEAN_PYTHON_TRIVY = {
    "SchemaVersion": 2,
    "Results": [
        {
            "Target": "uv.lock",
            "Class": "lang-pkgs",
            "Type": "uv",
            "Packages": [{"Name": "pytest", "Version": "9.0.2", "Dev": True}],
        }
    ],
}
CLEAN_PIP_AUDIT = {"dependencies": [{"name": "httpx", "version": "0.28.1", "vulns": []}]}
CLEAN_SCOUT = {"runs": [{"tool": {"driver": {"name": "Docker Scout", "rules": []}}, "results": []}]}
CLEAN_CARGO = {
    "lockfile": {"dependency-count": 300},
    "vulnerabilities": {"found": False, "count": 0, "list": []},
    "warnings": {},
}
CLEAN_REPORTS: Mapping[str, object] = {
    "trivy-latest.json": CLEAN_TRIVY,
    "trivy-0.9.17.json": CLEAN_TRIVY,
    "scout-latest-gate.sarif": CLEAN_SCOUT,
    "trivy-python.json": CLEAN_PYTHON_TRIVY,
    "pip-audit-uv-lock.json": CLEAN_PIP_AUDIT,
    "pip-audit-offline-mode.json": CLEAN_PIP_AUDIT,
    "cargo-audit.json": CLEAN_CARGO,
    "dependabot-alerts.json": [],
}


def _summarise(
    tmp_path: Path, matrix: str, *, reports: Mapping[str, object] | None = None, uv_rc: int = 0
) -> tuple[subprocess.CompletedProcess[str], Path]:
    (tmp_path / "reports").mkdir()
    for name, data in (reports or {}).items():
        (tmp_path / "reports" / name).write_text(json.dumps(data), encoding="utf-8")
    python = shlex.quote(sys.executable)
    if uv_rc:
        uv_body = f"echo 'formatter crashed' >&2\nexit {uv_rc}"
    else:
        uv_body = f'while [ "$1" != python ]; do shift; done\nshift\nexec {python} "$@"'
    _fake(tmp_path / "bin", "uv", uv_body)
    summary = tmp_path / "runner-temp" / "summary.json"
    env = _env(tmp_path, MATRIX=matrix, SUMMARY_FILE=str(summary))
    return _run("build_security_report.sh", cwd=tmp_path, env=env), summary


def _sources(summary: Path) -> list[tuple[str, str, bool]]:
    data = json.loads(summary.read_text(encoding="utf-8"))
    return [(s["part"], s["scope"], s["complete"]) for s in data["sources"]]


def test_summary_of_clean_scans_has_every_source_complete(tmp_path: Path) -> None:
    """Every report the workflow uploads is passed to the formatter, under its scope."""
    result, summary = _summarise(tmp_path, '{"tag":["0.9.17","latest"]}', reports=CLEAN_REPORTS)
    assert result.returncode == 0, result.stderr
    assert _sources(summary) == [
        ("trivy", "pdp-v2:0.9.17", True),
        ("trivy", "pdp-v2:latest", True),
        ("scout", "pdp-v2:latest", True),
        ("python-audit", "uv.lock and requirements files", True),
        ("python-audit", "uv.lock", True),
        ("python-audit", "test_offline_mode/requirements.txt", True),
        ("cargo-audit", "Cargo.lock", True),
        ("dependabot-alerts", "all ecosystems", True),
    ]
    assert json.loads(summary.read_text(encoding="utf-8"))["findings"] == []


def test_a_tag_that_uploaded_no_report_reads_as_incomplete(tmp_path: Path) -> None:
    """Every tag in the matrix is passed on, so a missing leg is reported, never dropped."""
    reports = {k: v for k, v in CLEAN_REPORTS.items() if k != "trivy-0.9.17.json"}
    result, summary = _summarise(tmp_path, '{"tag":["0.9.17","latest"]}', reports=reports)
    assert result.returncode == 0, result.stderr
    assert ("trivy", "pdp-v2:0.9.17", False) in _sources(summary)


def test_summary_still_goes_out_when_no_tag_was_resolved(tmp_path: Path) -> None:
    """resolve-tags failed (MATRIX empty) and nothing uploaded: every source is incomplete."""
    result, summary = _summarise(tmp_path, "")
    assert result.returncode == 0, result.stderr
    sources = _sources(summary)
    assert sources[0] == ("trivy", "published tags", False)
    assert not any(complete for _, _, complete in sources)


def test_summary_fails_when_the_formatter_fails(tmp_path: Path) -> None:
    """No summary means the message says the scanners' parts could not be read."""
    result, summary = _summarise(tmp_path, '{"tag":["latest"]}', uv_rc=3)
    assert result.returncode == 3
    assert not summary.exists()


# --- scheduled-security-scan.yml: the GitHub alert fetchers ---------------------------------------


CODE_SCANNING_PAGES = [
    [
        {
            "tool": {"name": "CodeQL"},
            "rule": {
                "id": "py/sql-injection",
                "severity": "error",
                "security_severity_level": "high",
            },
            "html_url": f"https://github.com/{REPO}/security/code-scanning/1",
        }
    ],
    [
        {
            "tool": {"name": "Trivy"},
            "rule": {"id": "CVE-2026-1", "severity": "warning"},
            "html_url": f"https://github.com/{REPO}/security/code-scanning/2",
        }
    ],
]
SECRET_SCANNING_PAGES = [
    [
        {
            "secret_type": "slack_incoming_webhook_url",
            "secret_type_display_name": "Slack Incoming Webhook URL",
            "validity": "active",
            "html_url": f"https://github.com/{REPO}/security/secret-scanning/3",
            "secret": "must never be saved",
        }
    ],
    [{"secret_type": "custom_pattern", "html_url": ""}],
]


def _alerts(
    tmp_path: Path, script: str, pages: Sequence[object], *args: str, gh_rc: int = 0
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run a fetcher with a fake `gh` that prints `pages` as --paginate does, one array a page."""
    record = shlex.quote(str(tmp_path / "gh-args"))
    printed = shlex.quote("".join(json.dumps(page) for page in pages))
    _fake(
        tmp_path / "bin",
        "gh",
        f"""printf '%s\\n' "$@" >{record}
printf '%s' {printed}
exit {gh_rc}""",
    )
    result = _run(script, *args, cwd=tmp_path, env=_env(tmp_path))
    return result, tmp_path / "gh-args"


def test_code_scanning_alerts_are_read_across_pages_with_their_security_severity(
    tmp_path: Path,
) -> None:
    """Every page is kept, and an alert carries its rule's security severity when it has one."""
    result, gh_args = _alerts(
        tmp_path, "fetch_code_scanning_alerts.sh", CODE_SCANNING_PAGES, "alerts.json"
    )
    assert result.returncode == 0, result.stderr
    assert json.loads((tmp_path / "alerts.json").read_text(encoding="utf-8")) == {
        "alerts": [
            {
                "tool": "CodeQL",
                "severity": "high",
                "rule": "py/sql-injection",
                "url": f"https://github.com/{REPO}/security/code-scanning/1",
            },
            {
                "tool": "Trivy",
                "severity": "warning",
                "rule": "CVE-2026-1",
                "url": f"https://github.com/{REPO}/security/code-scanning/2",
            },
        ]
    }
    assert gh_args.read_text(encoding="utf-8").splitlines() == [
        "api",
        "--paginate",
        f"repos/{REPO}/code-scanning/alerts?state=open&per_page=100",
    ]
    # The repository's logs are public: nothing about the alerts is printed.
    assert result.stdout == ""


def test_secret_scanning_alerts_are_read_without_the_secrets(tmp_path: Path) -> None:
    """hide_secret=true is asked for, and a secret in the answer is still never saved."""
    result, gh_args = _alerts(
        tmp_path, "fetch_secret_scanning_alerts.sh", SECRET_SCANNING_PAGES, "alerts.json"
    )
    assert result.returncode == 0, result.stderr
    saved = (tmp_path / "alerts.json").read_text(encoding="utf-8")
    assert "must never be saved" not in saved
    assert json.loads(saved) == {
        "alerts": [
            {
                "type": "Slack Incoming Webhook URL",
                "validity": "active",
                "url": f"https://github.com/{REPO}/security/secret-scanning/3",
            },
            {"type": "custom_pattern", "validity": "unknown", "url": ""},
        ]
    }
    assert gh_args.read_text(encoding="utf-8").splitlines() == [
        "api",
        "--paginate",
        f"repos/{REPO}/secret-scanning/alerts?state=open&hide_secret=true&per_page=100",
    ]
    assert result.stdout == ""


@pytest.mark.parametrize(
    ("script", "cause"),
    [
        ("fetch_code_scanning_alerts.sh", "GITHUB_TOKEN lacks 'security-events: read'"),
        (
            "fetch_secret_scanning_alerts.sh",
            "lacks 'Secret scanning alerts: read' on this repository",
        ),
    ],
)
def test_an_unreadable_alert_api_fails_with_the_likely_cause(
    tmp_path: Path, script: str, cause: str
) -> None:
    """A failed API call fails the step, names the likely cause, and saves nothing."""
    result, _ = _alerts(tmp_path, script, [], "alerts.json", gh_rc=1)
    assert result.returncode == 1
    assert cause in result.stderr
    assert not (tmp_path / "alerts.json").exists()


@pytest.mark.parametrize(
    "script", ["fetch_code_scanning_alerts.sh", "fetch_secret_scanning_alerts.sh"]
)
def test_fetching_github_alerts_needs_an_output_file(tmp_path: Path, script: str) -> None:
    """Called without its argument it stops before reaching GitHub."""
    result, gh_args = _alerts(tmp_path, script, [])
    assert result.returncode != 0
    assert f"usage: {script} <output file>" in result.stderr
    assert not gh_args.exists()
