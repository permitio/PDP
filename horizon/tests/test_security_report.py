"""Tests for .github/scripts/format_security_report.py, the scheduled scan's findings."""

import importlib.util
import json
import shutil
import subprocess
import sys
from collections.abc import Callable
from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / ".github" / "scripts" / "format_security_report.py"


def _load():
    spec = importlib.util.spec_from_file_location("ci_scripts_format_security_report", SCRIPT)
    assert spec is not None, f"cannot load {SCRIPT}"
    assert spec.loader is not None, f"cannot load {SCRIPT}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


report = _load()

type Files = dict[str, dict[str, Any]]
# The `run` fixture: write the reports given by keyword, run the CLI, return the files it wrote.
type RunReport = Callable[..., Files]


# The `Results` entry Trivy writes for an image whose OS it detected, findings or not.
OS_RESULT = {"Target": "img (alpine 3.23.6)", "Class": "os-pkgs", "Type": "alpine"}


def _trivy(*vulns, result_type="alpine"):
    """An image report: `vulns` in its OS result, or in a language-package result of that type."""
    if result_type == "alpine":
        return {"SchemaVersion": 2, "Results": [OS_RESULT | {"Vulnerabilities": list(vulns)}]}
    language = {"Target": "img", "Class": "lang-pkgs", "Type": result_type}
    return {
        "SchemaVersion": 2,
        "Results": [OS_RESULT, language | {"Vulnerabilities": list(vulns)}],
    }


def _vuln(
    cve,
    severity="HIGH",
    *,
    pkg="libssl3",
    installed="3.5.7-r0",
    fixed="3.5.8-r0",
    title="OpenSSL issue",
    score=7.5,
):
    return {
        "VulnerabilityID": cve,
        "PkgName": pkg,
        "InstalledVersion": installed,
        "FixedVersion": fixed,
        "Severity": severity,
        "SeveritySource": "nvd",
        "Title": title,
        "PrimaryURL": f"https://avd.aquasec.com/nvd/{cve.lower()}",
        "CVSS": {"nvd": {"V3Score": score}},
    }


def _sarif(*results):
    rules = [
        {
            "id": r["id"],
            "helpUri": f"https://scout.docker.com/v/{r['id']}",
            "help": {"text": r.get("help", "")},
        }
        for r in results
    ]
    return {
        "runs": [
            {
                "tool": {"driver": {"name": "Docker Scout", "rules": rules}},
                "results": [
                    {
                        "ruleId": r["id"],
                        "message": {
                            "text": (
                                f"Vulnerability    :{r['id']}\nSeverity         "
                                f":{r.get('severity', 'HIGH')}\nPackage          "
                                f":{r.get('purl', 'pkg:golang/golang.org/x/crypto@0.55.0')}\nFixed "
                                f"version    :{r.get('fixed', '0.56.0')}\nCVSS "
                                f"Score       :{r.get('score', '7.5')}\n"
                            )
                        },
                    }
                    for r in results
                ],
            }
        ]
    }


def _alert(
    number, cve, severity="high", *, ghsa=None, package="starlette", summary="Starlette bug"
):
    return {
        "number": number,
        "state": "open",
        "created_at": "2026-10-01T00:00:00Z",
        "html_url": f"https://github.com/permitio/PDP/security/dependabot/{number}",
        "dependency": {"package": {"name": package, "ecosystem": "pip"}},
        "security_advisory": {
            "severity": severity,
            "cve_id": cve,
            "ghsa_id": ghsa or f"GHSA-{number:04d}-aaaa-bbbb",
            "summary": summary,
            "cvss": {"score": 7.5},
        },
        "security_vulnerability": {"first_patched_version": {"identifier": "1.3.1"}},
    }


UV_RESULT = {
    "Target": "uv.lock",
    "Class": "lang-pkgs",
    "Type": "uv",
    "Packages": [
        {"Name": "httpx", "Version": "0.28.1"},
        {"Name": "pytest", "Version": "9.0.2", "Dev": True},
    ],
}


def _python_trivy(*vulns, result=UV_RESULT):
    """A Trivy filesystem report over uv.lock with `vulns` in it."""
    return {"SchemaVersion": 2, "Results": [result | {"Vulnerabilities": list(vulns)}]}


CLEAN_PYTHON_TRIVY = _python_trivy()
CLEAN_SCOUT = _sarif()


def _pip_audit(*vulns, name="httpx", version="0.28.1"):
    """A pip-audit JSON report: one audited dependency carrying `vulns`, and one clean."""
    return {
        "dependencies": [
            {"name": name, "version": version, "vulns": list(vulns)},
            {"name": "pytest", "version": "9.0.2", "vulns": []},
        ],
        "fixes": [],
    }


def _pysec(
    advisory_id, *, aliases=(), fixes=("0.28.2",), description="### Summary\nhttpx flaw\nmore"
):
    return {
        "id": advisory_id,
        "fix_versions": list(fixes),
        "aliases": list(aliases),
        "description": description,
    }


CLEAN_PIP_AUDIT = _pip_audit()


CLEAN_CARGO = {
    "lockfile": {"dependency-count": 300},
    "vulnerabilities": {"found": False, "count": 0, "list": []},
    "warnings": {},
}


def _cargo(*vulns, warnings=None):
    return {
        "lockfile": {"dependency-count": 300},
        "vulnerabilities": {"count": len(vulns), "list": list(vulns)},
        "warnings": warnings or {},
    }


def _crate(rustsec, cvss=None, *, name="rmcp", version="0.12.0", aliases=(), patched=(">=1.4.0",)):
    return {
        "advisory": {
            "id": rustsec,
            "title": f"{name} advisory",
            "cvss": cvss,
            "aliases": list(aliases),
        },
        "package": {"name": name, "version": version},
        "versions": {"patched": list(patched)},
    }


@pytest.fixture
def run(tmp_path, monkeypatch):
    """Write the given reports, run the CLI, and return the files it wrote, by name."""
    monkeypatch.setattr(report.dependabot, "waived_cve_ids", lambda: {"CVE-2099-0001"})
    reports = tmp_path / "reports"
    reports.mkdir()

    def _write(name: str, data: object) -> str:
        """Write one report, unless it is None: that one is missing."""
        path = reports / name
        if data is not None:
            text = data if isinstance(data, str) else json.dumps(data)
            path.write_text(text, encoding="utf-8")
        return str(path)

    def _run(
        *,
        trivy=None,
        scout=CLEAN_SCOUT,
        alerts=(),
        cargo=CLEAN_CARGO,
        python_trivy=CLEAN_PYTHON_TRIVY,
        pip_audit=CLEAN_PIP_AUDIT,
    ):
        args = []
        for tag, data in (trivy or {}).items():
            args += ["--trivy", f"{tag}={_write(f'trivy-{tag}.json', data)}"]
        args += ["--scout", f"latest={_write('scout-latest-gate.sarif', scout)}"]
        args += ["--python-trivy", _write("trivy-python.json", python_trivy)]
        args += ["--pip-audit", f"uv.lock={_write('pip-audit-uv-lock.json', pip_audit)}"]
        args += ["--cargo", _write("cargo-audit.json", cargo)]
        args += ["--dependabot", _write("dependabot-alerts.json", alerts)]
        out = tmp_path / "findings"
        assert report.main([*args, "--findings-dir", str(out)]) == 0
        return {
            path.stem: json.loads(path.read_text(encoding="utf-8")) for path in out.glob("*.json")
        }

    return _run


def _finding(files: Files, name: str, advisory: str) -> dict[str, Any]:
    """The one finding of the file `name` that has the id `advisory`."""
    [finding] = [f for f in files[name]["findings"] if advisory in f["ids"]]
    return finding


def _remediations(files: Files, advisory: str) -> list[tuple[str | None, str]]:
    """The fix and the advice of each finding of `advisory`, over every file."""
    return [
        (finding["fix"], finding["advice"])
        for name in sorted(files)
        for finding in files[name]["findings"]
        if advisory in finding["ids"]
    ]


def _incomplete(files: Files, name: str) -> str:
    """The one reason why the source of the file `name` did not complete."""
    [reason] = files[name]["incomplete"]
    assert files[name]["findings"] == []
    assert isinstance(reason, str)
    return reason


def test_a_clean_source_says_what_it_scanned_and_nothing_else(run):
    files = run(trivy={"latest": _trivy()})
    assert files == {
        name: {"scanned": scanned, "incomplete": [], "notes": [], "findings": []}
        for name, scanned in (
            ("trivy-latest", "pdp-v2:latest"),
            ("scout-latest-gate", "pdp-v2:latest"),
            ("trivy-python", "uv.lock and requirements files"),
            ("pip-audit-uv-lock", "uv.lock"),
            ("cargo-audit", "Cargo.lock"),
            ("dependabot-alerts", "all ecosystems"),
        )
    }


def test_a_finding_has_every_field_the_message_shows(run, monkeypatch):
    monkeypatch.setattr(report.classifier, "locked_versions", dict)
    files = run(trivy={"latest": _trivy(_vuln("CVE-2026-0001"))})
    assert files["trivy-latest"]["findings"] == [
        {
            "severity": "HIGH",
            "score": 7.5,
            "ids": ["CVE-2026-0001"],
            "url": "https://avd.aquasec.com/nvd/cve-2026-0001",
            "title": "OpenSSL issue",
            "package": "libssl3",
            "installed": ["3.5.7-r0"],
            "fix": "3.5.8-r0",
            "advice": "a release rebuild picks it up",
            "where": [],
        }
    ]


def test_same_cve_from_every_source_has_one_fix_and_one_advice(run):
    cve = "CVE-2026-0001"
    files = run(
        trivy={"latest": _trivy(_vuln(cve)), "0.9.16": _trivy(_vuln(cve, pkg="libcrypto3"))},
        scout=_sarif({"id": cve, "purl": "pkg:apk/alpine/libssl3@3.5.7-r0"}),
        alerts=[_alert(7, cve, package="openssl")],
    )
    packages = {
        name: (_finding(files, name, cve)["package"], _finding(files, name, cve)["installed"])
        for name in ("trivy-latest", "trivy-0.9.16", "scout-latest-gate", "dependabot-alerts")
    }
    assert packages == {
        "trivy-latest": ("libssl3", ["3.5.7-r0"]),
        "trivy-0.9.16": ("libcrypto3", ["3.5.7-r0"]),
        "scout-latest-gate": ("alpine/libssl3", ["3.5.7-r0"]),
        "dependabot-alerts": ("openssl", []),
    }
    # No classifier owns the Dependabot alert, so nothing says that a rebuild clears it.
    assert _remediations(files, cve) == [("1.3.1", "")] * 4


def test_a_dependabot_alert_has_the_ghsa_and_the_cve_of_its_advisory(run):
    files = run(
        alerts=[_alert(3, None, ghsa="GHSA-zzzz-0002-cccc"), _alert(4, "CVE-2026-0002")],
    )
    alone, both = files["dependabot-alerts"]["findings"]
    assert alone["ids"] == ["GHSA-zzzz-0002-cccc"]
    assert sorted(both["ids"]) == ["CVE-2026-0002", "GHSA-0004-aaaa-bbbb"]
    assert (both["package"], both["installed"], both["where"]) == ("starlette", [], ["pip"])
    assert both["url"] == "https://github.com/permitio/PDP/security/dependabot/4"


def test_each_source_keeps_its_own_severity(run):
    cve = "CVE-2026-0003"
    files = run(
        trivy={"latest": _trivy(_vuln(cve, severity="HIGH", score=7.5))},
        scout=_sarif({"id": cve, "severity": "CRITICAL", "score": "9.8"}),
    )
    rated = [
        (_finding(files, name, cve)["severity"], _finding(files, name, cve)["score"])
        for name in ("trivy-latest", "scout-latest-gate")
    ]
    assert rated == [("HIGH", 7.5), ("CRITICAL", 9.8)]


def test_missing_report_is_incomplete_never_clean(run, tmp_path):
    files = run(trivy={"latest": _trivy(), "0.9.16": None})
    reason = _incomplete(files, "trivy-0.9.16")
    assert "trivy-0.9.16.json" in reason
    # The reason names the file, not the runner's path to it.
    assert str(tmp_path) not in reason
    assert files["trivy-latest"]["incomplete"] == []


@pytest.mark.parametrize(
    ("payload", "why"),
    [
        pytest.param(
            {},
            "trivy-latest.json is not a Trivy JSON report: it has no `SchemaVersion`",
            id="empty-object",
        ),
        pytest.param(
            {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Trivy"}}, "results": []}]},
            "trivy-latest.json is not a Trivy JSON report: it has no `SchemaVersion`",
            id="sarif",
        ),
        pytest.param(
            {"SchemaVersion": 2, "Results": ["img"]},
            (
                "trivy-latest.json is not laid out as a Trivy JSON report: a `Results` "
                "entry is a JSON str"
            ),
            id="result-not-an-object",
        ),
        pytest.param(
            {
                "SchemaVersion": 2,
                "Results": [OS_RESULT | {"Vulnerabilities": [_vuln("CVE-2026-0013"), "x"]}],
            },
            (
                "trivy-latest.json is not laid out as a Trivy JSON report: a "
                "`Vulnerabilities` entry is a JSON str"
            ),
            id="one-vulnerability-not-an-object",
        ),
    ],
)
def test_a_trivy_report_the_classifier_refuses_is_incomplete_never_clean(run, payload, why):
    # The classifier refuses the whole report, so no row of it is reported either.
    assert _incomplete(run(trivy={"latest": payload}), "trivy-latest").startswith(why)


def test_unparseable_sarif_and_feed_are_incomplete(run):
    files = run(scout="{not json", alerts="also not json")
    assert _incomplete(files, "scout-latest-gate")
    assert _incomplete(files, "dependabot-alerts")


def test_every_missing_report_is_incomplete(run):
    files = run(
        trivy={"latest": None},
        scout=None,
        alerts=None,
        cargo=None,
        python_trivy=None,
        pip_audit=None,
    )
    assert len(files) == 6
    reasons = [_incomplete(files, name) for name in files]
    # The action ends each reason with a full stop.
    assert all(reason and not reason.endswith(".") for reason in reasons)


def test_no_tag_to_scan_writes_no_trivy_file(run):
    # The message reads the tags from the job that resolves them, and says that there is none.
    assert sorted(run()) == [
        "cargo-audit",
        "dependabot-alerts",
        "pip-audit-uv-lock",
        "scout-latest-gate",
        "trivy-python",
    ]


def test_a_python_trivy_finding_names_the_lockfile_and_who_acts(run, monkeypatch):
    monkeypatch.setattr(report.classifier, "exact_pins", lambda *_a, **_k: {"examplepkg"})
    vulns = (
        _vuln("CVE-2026-0020", pkg="httpx", installed="0.28.1", fixed="0.28.2"),
        _vuln("CVE-2026-0021", pkg="examplepkg", installed="1.0.0", fixed="1.0.1", score=9.8),
    )
    files = run(python_trivy=_python_trivy(*vulns))
    httpx = _finding(files, "trivy-python", "CVE-2026-0020")
    assert (httpx["fix"], httpx["advice"]) == ("0.28.2", "update it in uv.lock")
    assert (httpx["package"], httpx["installed"]) == ("httpx", ["0.28.1"])
    assert httpx["where"] == ["uv.lock"]
    pinned = _finding(files, "trivy-python", "CVE-2026-0021")
    assert (pinned["fix"], pinned["advice"]) == (
        "1.0.1",
        "bump the exact pin in pyproject.toml",
    )


@pytest.mark.parametrize(
    ("payload", "why"),
    [
        pytest.param(
            {"SchemaVersion": 2, "Results": []},
            "Trivy scanned no language packages",
            id="no-lockfile-result",
        ),
        pytest.param(
            _python_trivy(result=UV_RESULT | {"Packages": [{"Name": "httpx", "Version": "1"}]}),
            "trivy-python.json lists no uv.lock dev dependencies",
            id="no-dev-group",
        ),
        pytest.param({}, "trivy-python.json is not a Trivy JSON report", id="not-trivy"),
        pytest.param("{not json", "trivy-python.json", id="not-json"),
    ],
)
def test_a_python_trivy_report_that_did_not_read_the_lock_is_incomplete(run, payload, why):
    assert why in _incomplete(run(python_trivy=payload), "trivy-python")


def test_a_pip_audit_finding_has_no_severity_and_every_alias(run):
    alone = _pysec("PYSEC-2026-1", aliases=("CVE-2026-0030",))
    files = run(pip_audit=_pip_audit(alone))
    assert files["pip-audit-uv-lock"]["findings"] == [
        {
            "severity": "UNKNOWN",
            "score": None,
            "ids": ["PYSEC-2026-1", "CVE-2026-0030"],
            "url": "https://osv.dev/vulnerability/PYSEC-2026-1",
            "title": "httpx flaw",
            "package": "httpx",
            "installed": ["0.28.1"],
            "fix": "0.28.2",
            "advice": "",
            "where": [],
        }
    ]


def test_a_pip_audit_finding_shares_the_remediation_of_its_alias(run):
    shared = _pysec("GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-0031",), fixes=())
    files = run(
        python_trivy=_python_trivy(_vuln("CVE-2026-0031", pkg="httpx", fixed="0.28.2")),
        pip_audit=_pip_audit(shared),
    )
    assert _remediations(files, "CVE-2026-0031") == [("0.28.2", "update it in uv.lock")] * 2


def test_a_pip_audit_advisory_waived_under_an_alias_is_left_out(run):
    waived = _pysec("PYSEC-2026-2", aliases=("CVE-2099-0001",))
    files = run(pip_audit=_pip_audit(waived))
    assert files["pip-audit-uv-lock"]["findings"] == []
    assert files["pip-audit-uv-lock"]["incomplete"] == []


@pytest.mark.parametrize(
    ("description", "title"),
    [
        ("### Summary\nOn Windows, a path escapes.\nMore.", "On Windows, a path escapes."),
        ("### Summary  On Windows, a path escapes.", "On Windows, a path escapes."),
        ("## Impact\nA flaw.", "Impact"),
        ("", ""),
    ],
)
def test_a_pip_audit_title_is_its_first_line_of_prose(description, title):
    assert report._first_prose_line(description) == title


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"dependencies": [], "fixes": []}, id="nothing-audited"),
        pytest.param({"fixes": []}, id="no-dependency-list"),
        pytest.param("", id="empty-file"),
    ],
)
def test_a_pip_audit_report_that_audited_nothing_is_incomplete(run, payload):
    assert _incomplete(run(pip_audit=payload), "pip-audit-uv-lock")


def test_cargo_finding_is_scored_from_its_vector_and_linked_to_rustsec(run):
    crate = _crate(
        "RUSTSEC-2026-0189",
        cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        aliases=["CVE-2026-0189"],
    )
    finding = _finding(run(cargo=_cargo(crate)), "cargo-audit", "RUSTSEC-2026-0189")
    assert (finding["severity"], finding["score"]) == ("HIGH", 7.5)
    assert finding["ids"] == ["RUSTSEC-2026-0189", "CVE-2026-0189"]
    assert finding["url"] == "https://rustsec.org/advisories/RUSTSEC-2026-0189"
    assert (finding["fix"], finding["advice"]) == (">=1.4.0", "")


def test_unscored_cargo_advisory_is_kept_as_unknown(run):
    crate = _crate("RUSTSEC-2026-0258", cvss=None, name="h2", version="0.3.27")
    finding = _finding(run(cargo=_cargo(crate)), "cargo-audit", "RUSTSEC-2026-0258")
    assert (finding["severity"], finding["score"]) == ("UNKNOWN", None)
    assert (finding["package"], finding["installed"]) == ("h2", ["0.3.27"])


@pytest.mark.parametrize(
    ("yanked", "note"),
    [
        pytest.param([], "1 cargo audit warning: unmaintained or yanked crates", id="one"),
        pytest.param(
            [{"package": {"name": "h2"}}],
            "2 cargo audit warnings: unmaintained or yanked crates",
            id="two",
        ),
    ],
)
def test_cargo_warnings_are_counted_not_listed(run, yanked, note):
    warnings = {"unmaintained": [{"advisory": {"id": "RUSTSEC-2024-0436"}}], "yanked": yanked}
    cargo = run(cargo=_cargo(warnings=warnings))["cargo-audit"]
    assert (cargo["notes"], cargo["findings"]) == ([note], [])


def test_unreadable_cargo_report_is_incomplete(run):
    reason = _incomplete(run(cargo="{}"), "cargo-audit")
    assert reason.startswith("The report has no vulnerability list")


def test_a_cargo_report_that_scanned_no_dependencies_is_incomplete(run: RunReport) -> None:
    """A cargo audit report that scanned no dependencies leaves the scan incomplete."""
    cargo = CLEAN_CARGO | {"lockfile": {"dependency-count": 0}}
    reason = _incomplete(run(cargo=cargo), "cargo-audit")
    assert reason.startswith("cargo audit scanned no dependencies")


@pytest.mark.parametrize(
    "results",
    [
        pytest.param(None, id="null-results"),
        pytest.param([{"Target": "Python", "Class": "lang-pkgs"}], id="language-packages-only"),
    ],
)
def test_a_trivy_report_that_scanned_no_os_packages_is_incomplete_never_clean(
    run: RunReport, results: list[dict[str, str]] | None
) -> None:
    """A Trivy report without an os-pkgs result leaves the scan incomplete, never clean."""
    trivy = {"SchemaVersion": 2, "Results": results}
    assert _incomplete(run(trivy={"latest": trivy}), "trivy-latest").startswith(
        "Trivy scanned no OS packages: trivy-latest.json has no `Results` entry with `Class` "
        "os-pkgs."
    )


def test_findings_are_kept_beside_an_incomplete_source(run):
    files = run(trivy={"latest": _trivy(_vuln("CVE-2026-0004")), "0.9.16": None})
    assert _finding(files, "trivy-latest", "CVE-2026-0004")["severity"] == "HIGH"
    assert _incomplete(files, "trivy-0.9.16")


def test_waived_alerts_are_counted_not_listed(run):
    alerts = [_alert(1, "CVE-2099-0001"), _alert(2, "CVE-2026-0005")]
    dependabot = run(alerts=alerts)["dependabot-alerts"]
    assert ["CVE-2026-0005" in f["ids"] for f in dependabot["findings"]] == [True]
    assert dependabot["notes"] == ["1 waived Dependabot alert"]


def test_medium_findings_keep_their_severity(run):
    files = run(trivy={"latest": _trivy(_vuln("CVE-2026-0006", severity="MEDIUM", score=5.0))})
    assert _finding(files, "trivy-latest", "CVE-2026-0006")["severity"] == "MEDIUM"


@pytest.mark.parametrize(
    ("pkg", "result_type", "hint"),
    [
        ("libssl3", "alpine", "a release rebuild picks it up"),
        (
            "golang.org/x/net",
            "gobinary",
            (
                "bump it in the OPA build repo's go.mod, then move its pin in "
                "tests.yml and release.yml, unless main's pin already has the fix"
            ),
        ),
        ("stdlib", "gobinary", "needs the golang base-image digest bump"),
        ("examplepkg", "python-pkg", "bump the exact pin in pyproject.toml"),
        ("httpx", "python-pkg", "update it in uv.lock"),
    ],
)
def test_trivy_advice_names_who_acts(run, monkeypatch, pkg, result_type, hint):
    # A synthetic `==` pin, so this test does not depend on which package the real pyproject.toml
    # pins exactly (test_ci_scripts.py's test_exact_pins_reads_the_repo_pyproject covers that).
    monkeypatch.setattr(report.classifier, "exact_pins", lambda *_a, **_k: {"examplepkg"})
    monkeypatch.setattr(report.classifier, "locked_versions", dict)
    vuln = _vuln("CVE-2026-0007", pkg=pkg)
    files = run(trivy={"latest": _trivy(vuln, result_type=result_type)})
    assert _remediations(files, "CVE-2026-0007") == [("3.5.8-r0", hint)]


def _in_mains_lock(pkg: str) -> str:
    [version] = report.classifier.locked_versions()[pkg]
    assert isinstance(version, str)
    return version


HTTPX = _in_mains_lock("httpx")
UPGRADE_HTTPX = "run `uv lock --upgrade-package httpx`"
HTTPX_MAYBE = (
    f"main's uv.lock has httpx {HTTPX} - cutting a release clears each finding whose "
    f"fix that version carries; for the rest, {UPGRADE_HTTPX}, then cut a release"
)
HTTPX_HELD = (
    f"main's uv.lock still holds httpx {HTTPX}, the version Trivy flagged - "
    f"{UPGRADE_HTTPX}, then cut a release"
)


@pytest.mark.parametrize(
    ("installed", "fixed", "note"),
    [
        pytest.param(HTTPX, "99.0.0", HTTPX_HELD, id="lock-holds-the-image-version"),
        pytest.param("0.0.1", "99.0.0", HTTPX_MAYBE, id="lock-below-the-fix"),
        pytest.param("0.0.1", HTTPX, HTTPX_MAYBE, id="lock-at-the-fix"),
        pytest.param("0.0.1", "0.0.2", HTTPX_MAYBE, id="lock-above-the-fix"),
    ],
)
def test_a_python_finding_names_mains_locked_version_and_is_never_a_rebuild(
    run, installed, fixed, note
):
    vuln = _vuln("CVE-2026-0010", pkg="httpx", installed=installed, fixed=fixed)
    files = run(trivy={"latest": _trivy(vuln, result_type="python-pkg")})
    assert _remediations(files, "CVE-2026-0010") == [(fixed, note)]


@pytest.mark.parametrize(
    ("installed", "held"),
    [
        pytest.param("2.3.0", False, id="pin-moved"),
        pytest.param("2.4.0", True, id="pin-holds-the-image-version"),
    ],
)
def test_a_pinned_python_finding_names_mains_pinned_version(run, monkeypatch, installed, held):
    # A synthetic package pinned ==2.4.0 in a synthetic lock: the real pyproject.toml's exact pins
    # change as caps lift (starlette, ddtrace), and this test is about the report, not them.
    monkeypatch.setattr(report.classifier, "exact_pins", lambda *_a, **_k: {"examplepkg"})
    monkeypatch.setattr(
        report.classifier, "locked_versions", lambda *_a, **_k: {"examplepkg": {"2.4.0"}}
    )
    vuln = _vuln("CVE-2026-0011", pkg="examplepkg", installed=installed, fixed="2.4.1")
    files = run(trivy={"latest": _trivy(vuln, result_type="python-pkg")})
    [(fix, advice)] = _remediations(files, "CVE-2026-0011")
    assert fix == "2.4.1"
    if held:
        assert advice.startswith(
            "main's uv.lock still holds examplepkg 2.4.0, the version Trivy flagged - "
        )
    else:
        assert advice.startswith(
            "main's uv.lock has examplepkg 2.4.0 - cutting a release clears each "
        )
    assert (
        "raise the `==` pin for examplepkg in pyproject.toml and run `uv lock`, then cut a release"
        in advice
    )


@pytest.mark.parametrize(
    "tags",
    [
        pytest.param(("0.9.14", "latest"), id="older-tag-first"),
        pytest.param(("latest", "0.9.14"), id="latest-first"),
    ],
)
def test_a_tag_still_on_mains_locked_version_settles_the_advice_of_both(run, tags):
    # The same CVE on two tags is one finding. latest holds the version main's lock still has, so
    # a release cannot clear it, whichever tag is read first.
    installed = {"0.9.14": "0.0.1", "latest": HTTPX}
    vulns = {
        tag: _vuln("CVE-2026-0012", pkg="httpx", installed=installed[tag], fixed="99.0.0")
        for tag in tags
    }
    trivy = {tag: _trivy(vuln, result_type="python-pkg") for tag, vuln in vulns.items()}
    files = run(trivy=trivy)
    assert _remediations(files, "CVE-2026-0012") == [("99.0.0", HTTPX_HELD)] * 2
    for tag in tags:
        finding = _finding(files, f"trivy-{tag}", "CVE-2026-0012")
        assert finding["installed"] == [installed[tag]]


MIXED_CVE = "CVE-2026-0014"
ALPINE_RESULT = OS_RESULT | {"Vulnerabilities": [_vuln(MIXED_CVE, pkg="libexpat")]}
PYTHON_RESULT = {
    "Target": "Python",
    "Class": "lang-pkgs",
    "Type": "python-pkg",
    "Vulnerabilities": [_vuln(MIXED_CVE, pkg="httpx", fixed="0.28.2")],
}
ALPINE_TAG = {"SchemaVersion": 2, "Results": [ALPINE_RESULT]}
PYTHON_TAG = {"SchemaVersion": 2, "Results": [OS_RESULT, PYTHON_RESULT]}


@pytest.mark.parametrize(
    "trivy",
    [
        pytest.param({"latest": ALPINE_TAG, "0.9.16": PYTHON_TAG}, id="alpine-tag-first"),
        pytest.param({"0.9.16": PYTHON_TAG, "latest": ALPINE_TAG}, id="python-tag-first"),
        pytest.param(
            {"latest": {"SchemaVersion": 2, "Results": [ALPINE_RESULT, PYTHON_RESULT]}},
            id="one-report",
        ),
    ],
)
def test_a_cve_in_an_alpine_and_a_python_package_keeps_the_python_remediation(
    run, monkeypatch, trivy
):
    # One CVE id, two owners: a release rebuild clears the Alpine package, never the Python one.
    monkeypatch.setattr(report.classifier, "locked_versions", dict)
    files = run(trivy=trivy)
    assert _remediations(files, MIXED_CVE) == [("0.28.2", "update it in uv.lock")] * 2
    packages = [f["package"] for file in files.values() for f in file["findings"]]
    assert sorted(packages) == ["httpx", "libexpat"]


# One advisory, a release rebuild for the Alpine package Trivy flags, and another source on a
# package no classifier owns: both take that source's remediation, never the rebuild hint.
@pytest.mark.parametrize(
    ("other", "fix"),
    [
        pytest.param(
            {"alerts": [_alert(9, MIXED_CVE, package="cryptography")]}, "1.3.1", id="dependabot"
        ),
        pytest.param(
            {"cargo": _cargo(_crate("RUSTSEC-2026-0014", aliases=(MIXED_CVE,)))},
            ">=1.4.0",
            id="cargo-audit",
        ),
        pytest.param(
            {
                "scout": _sarif(
                    {"id": MIXED_CVE, "purl": "pkg:pypi/cryptography@46.0.0", "fixed": "46.0.1"}
                )
            },
            "46.0.1",
            id="scout-python-package",
        ),
    ],
)
def test_a_release_rebuild_never_speaks_for_a_package_another_source_reports(run, other, fix):
    files = run(trivy={"latest": _trivy(_vuln(MIXED_CVE, pkg="libexpat"))}, **other)
    assert _remediations(files, MIXED_CVE) == [(fix, "")] * 2


def test_scout_agreeing_on_an_alpine_package_keeps_the_rebuild_hint(run):
    scout = _sarif(
        {
            "id": MIXED_CVE,
            "purl": "pkg:apk/alpine/libexpat@3.5.7-r0?os_name=alpine",
            "fixed": "3.5.8-r0",
        }
    )
    files = run(trivy={"latest": _trivy(_vuln(MIXED_CVE, pkg="libexpat"))}, scout=scout)
    assert _remediations(files, MIXED_CVE) == [("3.5.8-r0", "a release rebuild picks it up")] * 2


def test_a_go_cve_in_stdlib_and_an_opa_build_module_keeps_the_digest_remediation(
    run: RunReport,
) -> None:
    """A Go CVE in stdlib and an OPA build module keeps the base-image digest remediation."""
    # Go HTTP/2 CVEs hit net/http and golang.org/x/net alike. main's pin for the OPA build repo
    # may already carry the x/net fix, and that hint says so, but a release never clears the
    # stdlib one.
    shared = [
        _vuln(MIXED_CVE, pkg="golang.org/x/net", installed="0.61.0", fixed="0.62.0"),
        _vuln(MIXED_CVE, pkg="stdlib", installed="1.27.1", fixed="1.27.2"),
    ]
    files = run(trivy={"latest": _trivy(*shared, result_type="gobinary")})
    assert (
        _remediations(files, MIXED_CVE)
        == [("1.27.2", "needs the golang base-image digest bump")] * 2
    )


# Owners of one advisory, most work first: (classifier action, lock still holds the flagged
# version). A release certainly leaves the first three in place; main may already have fixed the
# next three. "" is a finding no classifier owns: a Dependabot alert, a cargo audit advisory, or a
# Docker Scout finding outside an Alpine package.
OWNERS_BY_WORK = [
    ("no-fix", False),
    ("base-digest", False),
    ("lock", True),
    ("permit-opa", False),
    ("pinned", False),
    ("lock", False),
    ("", False),
    ("rebuild", False),
]


def _owner_id(owner: tuple[str, bool]) -> str:
    action, held = owner
    return f"{action or 'other'}{'-held' if held else ''}"


def _owned(owner: tuple[str, bool], *ids: str):
    action, held = owner
    name = _owner_id(owner)
    return report.Finding(
        ids=list(ids or ("CVE-2026-0015",)),
        severity="high",
        score=7.5,
        title="",
        url="",
        package=f"{name}-pkg",
        fix=f"fix of {name}",
        advice=f"advice of {name}",
        action=action,
        lock_still_flagged=held,
    )


def _shared(findings: list[Any]) -> list[tuple[str, str]]:
    """The fix and the advice of each finding, after share_remediation() over one source each."""
    report.share_remediation(
        [report.Source(name=f"source-{n}", scope="", findings=[f]) for n, f in enumerate(findings)]
    )
    return [(finding.fix, finding.advice) for finding in findings]


@pytest.mark.parametrize(
    "first_is_more_work", [True, False], ids=["more-work-first", "more-work-second"]
)
@pytest.mark.parametrize(
    ("more", "less"),
    [
        pytest.param(more, less, id=f"{_owner_id(more)}-over-{_owner_id(less)}")
        for more, less in pairwise(OWNERS_BY_WORK)
    ],
)
def test_the_owner_with_the_most_work_gives_the_remediation(more, less, first_is_more_work):
    findings = [_owned(more), _owned(less)]
    if not first_is_more_work:
        findings.reverse()
    name = _owner_id(more)
    assert _shared(findings) == [(f"fix of {name}", f"advice of {name}")] * 2


def test_the_most_work_wins_among_three_owners():
    findings = [_owned(("lock", False)), _owned(("lock", True)), _owned(("pinned", False))]
    assert _shared(findings) == [("fix of lock-held", "advice of lock-held")] * 3


def test_the_first_remediation_wins_among_owners_with_equal_work():
    first, second = _owned(("rebuild", False)), _owned(("rebuild", False))
    first.fix, second.fix = "3.5.8-r0", "3.5.9-r0"
    assert _shared([first, second]) == [("3.5.8-r0", "advice of rebuild")] * 2


def test_an_alias_connects_findings_that_share_no_id():
    cve, ghsa = "CVE-2026-0016", "GHSA-aaaa-bbbb-dddd"
    findings = [
        _owned(("base-digest", False), cve),
        _owned(("rebuild", False), ghsa),
        _owned(("rebuild", False), ghsa, cve),
    ]
    assert _shared(findings) == [("fix of base-digest", "advice of base-digest")] * 3


@pytest.mark.parametrize(
    ("one", "other"),
    [
        pytest.param("CVE-2026-0017", "CVE-2026-0018", id="two-advisories"),
        pytest.param("?", "?", id="no-id"),
    ],
)
def test_findings_of_no_shared_advisory_keep_their_own_remediation(one, other):
    findings = [_owned(("base-digest", False), one), _owned(("rebuild", False), other)]
    assert _shared(findings) == [
        ("fix of base-digest", "advice of base-digest"),
        ("fix of rebuild", "advice of rebuild"),
    ]


def test_a_missing_fix_is_null(run):
    files = run(trivy={"latest": _trivy(_vuln("CVE-2026-0008", fixed=""))})
    assert _remediations(files, "CVE-2026-0008") == [(None, "")]


def test_a_package_without_a_fix_speaks_for_the_whole_advisory(run):
    # The packages of one advisory are one line of the message, which must not name a fix that
    # one of them does not have.
    cve = "CVE-2026-0019"
    vulns = [_vuln(cve, pkg="libssl3"), _vuln(cve, pkg="libcrypto3", fixed="")]
    assert _remediations(run(trivy={"latest": _trivy(*vulns)}), cve) == [(None, "")] * 2


def test_scanner_text_is_written_as_given_for_the_message_to_escape(run):
    # The Slack action escapes every scanner string and links only an https URL.
    title = "<!channel> pwn | <https://evil.example|click>"
    hostile = _vuln("CVE-2026-0009", title=title, pkg="pkg`x")
    hostile["PrimaryURL"] = "javascript:alert(1)"
    finding = _finding(run(trivy={"latest": _trivy(hostile)}), "trivy-latest", "CVE-2026-0009")
    assert finding["title"] == title
    assert finding["url"] == "javascript:alert(1)"
    assert finding["package"] == "pkg`x"


def test_every_finding_is_written(run):
    vulns = [_vuln(f"CVE-2026-{1000 + i}") for i in range(200)]
    files = run(trivy={"latest": _trivy(*vulns)})
    assert len(files["trivy-latest"]["findings"]) == 200


def test_scout_title_drops_markdown_links_and_code_spans():
    rule = {
        "help": {"text": "> ### Summary\nUses [`os.path.realpath`](https://docs.python.org) badly."}
    }
    assert report._scout_title(rule) == "Uses os.path.realpath badly."


@pytest.mark.parametrize(
    ("value", "score", "expected"),
    [
        ("CRITICAL", None, "critical"),
        ("moderate", None, "medium"),
        ("UNSPECIFIED", 9.1, "critical"),
        ("UNKNOWN", 7.0, "high"),
        ("", 4.0, "medium"),
        ("", 0.5, "low"),
        ("", None, "unscored"),
    ],
)
def test_normalise_severity(value, score, expected):
    assert report.normalise_severity(value, score) == expected


ARGUMENTS = {
    "--scout": "latest=scout.sarif",
    "--python-trivy": "trivy.json",
    "--pip-audit": "uv.lock=pip-audit.json",
    "--cargo": "cargo.json",
    "--dependabot": "alerts.json",
    "--findings-dir": "findings",
}


def _argv(arguments: dict[str, str]) -> list[str]:
    return [word for argument in arguments.items() for word in argument]


@pytest.mark.parametrize("missing", ARGUMENTS)
def test_a_source_left_off_the_command_line_is_a_usage_error(missing, capsys):
    arguments = {flag: value for flag, value in ARGUMENTS.items() if flag != missing}
    with pytest.raises(SystemExit) as exc:
        report.parse_args(_argv(arguments))
    assert exc.value.code == 2
    assert f"the following arguments are required: {missing}" in capsys.readouterr().err


def test_bad_trivy_argument_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as exc:
        report.parse_args([*_argv(ARGUMENTS), "--trivy", "no-equals-sign"])
    assert exc.value.code == 2
    assert "expected TAG=PATH, got 'no-equals-sign'" in capsys.readouterr().err


def test_a_missing_sibling_script_is_named_not_a_traceback(tmp_path):
    shutil.copy(SCRIPT, tmp_path)

    result = subprocess.run(
        [sys.executable, str(tmp_path / SCRIPT.name), "--help"],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )

    assert result.returncode == 1
    assert (
        f"{tmp_path / 'format_scan_report.py'} is missing; format_security_report.py needs it."
        in result.stderr
    )
    assert "Traceback" not in result.stderr
