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
import yaml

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


def _matrix(env: dict[str, str]) -> list[dict[str, str]]:
    matrix = json.loads(_outputs(env)["matrix"])
    assert isinstance(matrix, dict)
    assert list(matrix) == ["include"]
    entries = matrix["include"]
    assert isinstance(entries, list)
    for entry in entries:
        assert isinstance(entry, dict)
        assert sorted(entry) == ["category", "tag"]
        assert all(isinstance(value, str) for value in entry.values())
    return [{"tag": entry["tag"], "category": entry["category"]} for entry in entries]


def _tags(env: dict[str, str]) -> list[str]:
    """The matrix's tags, which the `tags` output, a JSON list on one line, must repeat."""
    tags = [entry["tag"] for entry in _matrix(env)]
    assert _outputs(env)["tags"] == json.dumps(tags, separators=(",", ":"))
    return tags


def test_scheduled_scan_covers_latest_and_the_newest_release(tmp_path: Path) -> None:
    """On the schedule: `latest` plus the newest release that is not a draft or a prerelease."""
    result, env = _resolve(tmp_path, "")
    assert result.returncode == 0, result.stderr
    assert _tags(env) == ["0.9.17", "latest"]
    gh_args = (tmp_path / "gh-args").read_text(encoding="utf-8").splitlines()
    assert {"--exclude-drafts", "--exclude-pre-releases"} <= set(gh_args)


def test_scheduled_scan_covers_latest_before_the_first_release(tmp_path: Path) -> None:
    """No release yet leaves `latest` alone, not an empty tag."""
    result, env = _resolve(tmp_path, "", newest="")
    assert result.returncode == 0, result.stderr
    assert _tags(env) == ["latest"]


def test_dispatched_tags_are_scanned_once_each(tmp_path: Path) -> None:
    """workflow_dispatch tags replace the default, deduplicated, without asking GitHub."""
    result, env = _resolve(tmp_path, "latest 0.9.16 latest")
    assert result.returncode == 0, result.stderr
    assert _tags(env) == ["0.9.16", "latest"]
    assert not (tmp_path / "gh-args").exists()


def test_dispatched_tags_are_never_glob_expanded(tmp_path: Path) -> None:
    """A `*` reaches the scan as text, not as the names of files in the working directory."""
    (tmp_path / "secret-file").write_text("", encoding="utf-8")
    result, env = _resolve(tmp_path, "*")
    assert result.returncode == 0, result.stderr
    assert _tags(env) == ["*"]


def test_scheduled_scan_uploads_each_tag_under_its_role(tmp_path: Path) -> None:
    """Categories name the role, so the next release's upload replaces this one's alerts."""
    result, env = _resolve(tmp_path, "")
    assert result.returncode == 0, result.stderr
    assert _matrix(env) == [
        {"tag": "0.9.17", "category": "published-image-release"},
        {"tag": "latest", "category": "published-image-latest"},
    ]


def test_a_dispatched_release_tag_uploads_nothing(tmp_path: Path) -> None:
    """Only the schedule knows the newest release, so any other tag has no category to replace."""
    result, env = _resolve(tmp_path, "latest 0.9.16")
    assert result.returncode == 0, result.stderr
    assert _matrix(env) == [
        {"tag": "0.9.16", "category": ""},
        {"tag": "latest", "category": "published-image-latest"},
    ]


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


# The release list as `gh release list` gives it: newest first, the drafts and prereleases
# dropped, the limit applied to what is left, and the --jq filter run on the result.
RELEASE_LIST_GH = """#!{python}
import json
import os
import subprocess
import sys

args = sys.argv[1:]
if args[:2] != ["release", "list"]:
    sys.stderr.write(f"unexpected gh call: {{args}}\\n")
    sys.exit(97)


def value(flag):
    return args[args.index(flag) + 1]


with open(os.environ["FAKE_RELEASES"], encoding="utf-8") as releases_file:
    releases = json.load(releases_file)
if "--exclude-drafts" in args:
    releases = [release for release in releases if not release["isDraft"]]
if "--exclude-pre-releases" in args:
    releases = [release for release in releases if not release["isPrerelease"]]
releases = releases[: int(value("--limit"))]
filtered = subprocess.run(
    ["jq", "-r", value("--jq")],
    input=json.dumps(releases),
    capture_output=True,
    text=True,
    check=True,
)
sys.stdout.write(filtered.stdout)
"""


def _release(tag: str, *, prerelease: bool = False) -> dict[str, object]:
    return {"tagName": tag, "isDraft": False, "isPrerelease": prerelease}


def _resolve_with_release_list(
    tmp_path: Path, releases: list[dict[str, object]]
) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    gh = bin_dir / "gh"
    gh.write_text(RELEASE_LIST_GH.format(python=sys.executable), encoding="utf-8")
    gh.chmod(0o755)
    releases_file = tmp_path / "releases.json"
    releases_file.write_text(json.dumps(releases), encoding="utf-8")
    env = _env(tmp_path, INPUT_TAGS="", FAKE_RELEASES=str(releases_file))
    return _run("resolve_scan_tags.sh", cwd=tmp_path, env=env), env


def test_scheduled_scan_skips_a_chart_release_for_the_newest_pdp_release(tmp_path: Path) -> None:
    """A chart release is not a PDP image, so the newest PDP release is the one scanned."""
    releases = [_release("pdp-0.2.0"), _release("0.9.17"), _release("0.9.16")]
    result, env = _resolve_with_release_list(tmp_path, releases)
    assert result.returncode == 0, result.stderr
    assert _tags(env) == ["0.9.17", "latest"]


def test_scheduled_scan_covers_latest_when_only_chart_releases_exist(tmp_path: Path) -> None:
    """With no PDP release yet, the scan covers `latest` alone, as before the first release."""
    releases = [_release("pdp-0.0.6"), _release("pdp-0.0.5")]
    result, env = _resolve_with_release_list(tmp_path, releases)
    assert result.returncode == 0, result.stderr
    assert _tags(env) == ["latest"]


def test_scheduled_scan_finds_the_newest_pdp_release_past_thirty_entries(tmp_path: Path) -> None:
    """Chart releases count toward the limit, so a long run of them must not hide the newest PDP."""
    releases = [_release(f"pdp-0.0.{number}") for number in range(40)] + [_release("0.9.17")]
    result, env = _resolve_with_release_list(tmp_path, releases)
    assert result.returncode == 0, result.stderr
    assert _tags(env) == ["0.9.17", "latest"]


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


TWO_TAGS = json.dumps(
    {
        "include": [
            {"tag": "0.9.17", "category": "published-image-release"},
            {"tag": "latest", "category": "published-image-latest"},
        ]
    }
)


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
    findings = tmp_path / "runner-temp" / "findings"
    env = _env(tmp_path, MATRIX=matrix, FINDINGS_DIR=str(findings))
    return _run("build_security_report.sh", cwd=tmp_path, env=env), findings


def _sources(findings: Path) -> dict[str, tuple[str, bool]]:
    """What each file says was scanned, and whether that scan completed."""
    files = {path.name: json.loads(path.read_text(encoding="utf-8")) for path in findings.iterdir()}
    assert all(source["findings"] == [] for source in files.values())
    return {name: (source["scanned"], not source["incomplete"]) for name, source in files.items()}


def test_clean_scans_have_a_file_for_every_source(tmp_path: Path) -> None:
    """Every report the workflow uploads is passed to the formatter, under its scope."""
    result, findings = _summarise(tmp_path, TWO_TAGS, reports=CLEAN_REPORTS)
    assert result.returncode == 0, result.stderr
    assert _sources(findings) == {
        "trivy-0.9.17.json": ("pdp-v2:0.9.17", True),
        "trivy-latest.json": ("pdp-v2:latest", True),
        "scout-latest-gate.json": ("pdp-v2:latest", True),
        "trivy-python.json": ("uv.lock and requirements files", True),
        "pip-audit-uv-lock.json": ("uv.lock", True),
        "pip-audit-offline-mode.json": ("test_offline_mode/requirements.txt", True),
        "cargo-audit.json": ("Cargo.lock", True),
        "dependabot-alerts.json": ("all ecosystems", True),
    }


def test_the_message_reads_every_file_that_is_written(tmp_path: Path) -> None:
    """A file under a name the message does not read would leave its findings out."""
    _, findings = _summarise(tmp_path, TWO_TAGS, reports=CLEAN_REPORTS)
    workflow = REPO_ROOT / ".github" / "workflows" / "scheduled-security-scan.yml"
    notify = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]["notify"]
    [post] = [step for step in notify["steps"] if step.get("id") == "post"]
    read: set[str] = set()
    for part in json.loads(post["with"]["config"])["parts"]:
        for file in [part, *part.get("files", [])]:
            directory, _, name = file.get("file", "").rpartition("/")
            if directory == "${{ runner.temp }}/findings":
                read |= {name.replace("{name}", tag) for tag in ("0.9.17", "latest")}
    assert read == {path.name for path in findings.iterdir()}


def test_a_tag_that_uploaded_no_report_reads_as_incomplete(tmp_path: Path) -> None:
    """Every tag in the matrix is passed on, so a missing leg is reported, never dropped."""
    reports = {k: v for k, v in CLEAN_REPORTS.items() if k != "trivy-0.9.17.json"}
    result, findings = _summarise(tmp_path, TWO_TAGS, reports=reports)
    assert result.returncode == 0, result.stderr
    assert _sources(findings)["trivy-0.9.17.json"] == ("pdp-v2:0.9.17", False)


def test_the_files_are_written_when_no_tag_was_resolved(tmp_path: Path) -> None:
    """resolve-tags failed (MATRIX empty) and nothing uploaded: every source is incomplete."""
    result, findings = _summarise(tmp_path, "")
    assert result.returncode == 0, result.stderr
    sources = _sources(findings)
    assert len(sources) == 6
    assert not any(complete for _, complete in sources.values())


def test_building_the_findings_fails_when_the_formatter_fails(tmp_path: Path) -> None:
    """No file means the message says the scanners' parts could not be read."""
    result, findings = _summarise(tmp_path, '{"tag":["latest"]}', uv_rc=3)
    assert result.returncode == 3
    assert not findings.exists()


# --- scheduled-security-scan.yml: fetch_code_scanning_alerts.sh -----------------------------------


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


def _alerts(
    tmp_path: Path, script: str, pages: Sequence[object], *args: str, gh_rc: int = 0
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run a fetcher with a fake `gh` that prints `pages` as --paginate --slurp does, in a list."""
    record = shlex.quote(str(tmp_path / "gh-args"))
    printed = shlex.quote(json.dumps(pages))
    _fake(
        tmp_path / "bin",
        "gh",
        f"""printf '%s\\n' "$@" >{record}
printf '%s' {printed}
exit {gh_rc}""",
    )
    result = _run(script, *args, cwd=tmp_path, env=_env(tmp_path))
    return result, tmp_path / "gh-args"


def test_every_page_of_the_code_scanning_alerts_is_saved_as_the_api_gives_it(
    tmp_path: Path,
) -> None:
    """The Slack action reads the pages of the API, so none of them is cut or reworded."""
    result, gh_args = _alerts(
        tmp_path, "fetch_code_scanning_alerts.sh", CODE_SCANNING_PAGES, "alerts.json"
    )
    assert result.returncode == 0, result.stderr
    saved = json.loads((tmp_path / "alerts.json").read_text(encoding="utf-8"))
    assert saved == CODE_SCANNING_PAGES
    assert gh_args.read_text(encoding="utf-8").splitlines() == [
        "api",
        "--paginate",
        "--slurp",
        f"repos/{REPO}/code-scanning/alerts?state=open&per_page=100",
    ]
    # The repository's logs are public: nothing about the alerts is printed.
    assert result.stdout == ""


def test_an_unreadable_code_scanning_api_fails_with_the_likely_cause(tmp_path: Path) -> None:
    """A failed API call fails the step, names the likely cause, and saves nothing."""
    result, _ = _alerts(tmp_path, "fetch_code_scanning_alerts.sh", [], "alerts.json", gh_rc=1)
    assert result.returncode == 1
    assert "GITHUB_TOKEN lacks 'security-events: read'" in result.stderr
    assert not (tmp_path / "alerts.json").exists()


def test_fetching_code_scanning_alerts_needs_an_output_file(tmp_path: Path) -> None:
    """Called without its argument it stops before reaching GitHub."""
    result, gh_args = _alerts(tmp_path, "fetch_code_scanning_alerts.sh", [])
    assert result.returncode != 0
    assert "usage: fetch_code_scanning_alerts.sh <output file>" in result.stderr
    assert not gh_args.exists()
