"""Tests for .github/scripts/format_security_report.py, the scheduled scan's Slack report."""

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

# The `run` fixture: write the inputs given by keyword, run the CLI, return (message,
# headline, outputs).
type RunReport = Callable[..., tuple[str, str, dict[str, str]]]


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
    """Write the given inputs, run the CLI, and return (message, headline, outputs)."""
    monkeypatch.setattr(report.dependabot, "waived_cve_ids", lambda: {"CVE-2099-0001"})

    def _run(trivy=None, scout=None, alerts=None, cargo=CLEAN_CARGO, extra_args=()):
        args = [
            "--repo",
            "permitio/PDP",
            "--run-url",
            "https://github.com/permitio/PDP/actions/runs/1",
        ]
        for tag, data in (trivy or {}).items():
            path = tmp_path / f"trivy-{tag}.json"
            if data is not None:
                path.write_text(
                    json.dumps(data) if isinstance(data, dict) else data, encoding="utf-8"
                )
            args += ["--trivy", f"{tag}={path}"]
        if scout is not None:
            path = tmp_path / "scout.sarif"
            path.write_text(
                json.dumps(scout) if isinstance(scout, dict) else scout, encoding="utf-8"
            )
            args += ["--scout", f"latest={path}"]
        if alerts is not None:
            path = tmp_path / "alerts.json"
            path.write_text(
                json.dumps(alerts) if isinstance(alerts, list) else alerts, encoding="utf-8"
            )
            args += ["--dependabot", str(path)]
        if cargo is not None:
            path = tmp_path / "cargo-audit.json"
            path.write_text(
                json.dumps(cargo) if isinstance(cargo, dict) else cargo, encoding="utf-8"
            )
            args += ["--cargo", str(path)]
        out, headline, gh = tmp_path / "slack.txt", tmp_path / "headline.txt", tmp_path / "gh.txt"
        args += [
            "--out",
            str(out),
            "--headline-out",
            str(headline),
            "--github-output",
            str(gh),
            *extra_args,
        ]
        assert report.main(args) == 0
        outputs = dict(line.split("=", 1) for line in gh.read_text(encoding="utf-8").splitlines())
        return (
            out.read_text(encoding="utf-8"),
            headline.read_text(encoding="utf-8").strip(),
            outputs,
        )

    return _run


def test_all_clean_is_silent_and_green(run):
    message, headline, outputs = run(trivy={"latest": _trivy()}, scout=_sarif(), alerts=[])
    assert message.startswith(
        ":white_check_mark: *permitio/PDP: no high/critical vulnerabilities found*"
    )
    assert headline == "no high/critical vulnerabilities found"
    assert outputs == {"notify": "false", "status": "ok", "severe": "0", "unscored": "0"}


def test_same_cve_from_every_source_is_one_line_naming_all_sources(run):
    cve = "CVE-2026-0001"
    message, headline, outputs = run(
        trivy={"latest": _trivy(_vuln(cve)), "0.9.16": _trivy(_vuln(cve, pkg="libcrypto3"))},
        scout=_sarif({"id": cve, "purl": "pkg:apk/alpine/libssl3@3.5.7-r0"}),
        alerts=[_alert(7, cve, package="openssl")],
    )
    listed = [line for line in message.splitlines() if cve in line and line.startswith("• *high")]
    assert len(listed) == 1
    assert "Trivy latest, Trivy 0.9.16, Docker Scout latest, Dependabot" in listed[0]
    assert "libssl3@3.5.7-r0" in listed[0]
    assert "libcrypto3@3.5.7-r0" in listed[0]
    assert headline == "1 high/critical vulnerability found"
    assert outputs == {"notify": "true", "status": "warn", "severe": "1", "unscored": "0"}


def test_ghsa_alias_merges_a_dependabot_alert_into_the_scanner_finding(run):
    message, _, outputs = run(
        trivy={"latest": _trivy(_vuln("CVE-2026-0002"))},
        scout=_sarif(),
        alerts=[_alert(3, None, ghsa="GHSA-zzzz-0002-cccc"), _alert(4, "CVE-2026-0002")],
    )
    assert outputs["severe"] == "2"
    assert "GHSA-zzzz-0002-cccc" in message


def test_worst_severity_wins_on_merge(run):
    cve = "CVE-2026-0003"
    message, _, _ = run(
        trivy={"latest": _trivy(_vuln(cve, severity="HIGH", score=7.5))},
        scout=_sarif({"id": cve, "severity": "CRITICAL", "score": "9.8"}),
        alerts=[],
    )
    assert "*critical 9.8*" in message
    assert "*high" not in message


def test_missing_report_is_incomplete_never_clean(run):
    message, headline, outputs = run(
        trivy={"latest": _trivy(), "0.9.16": None}, scout=_sarif(), alerts=[]
    )
    assert message.startswith(":warning: *permitio/PDP: security scan incomplete*")
    assert "*Trivy* (`pdp-v2:0.9.16`): :warning: did not complete" in message
    assert str(Path("/")) + "private" not in message
    assert headline == "security scan incomplete"
    assert outputs["status"] == "fail"
    assert outputs["notify"] == "true"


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
    message, headline, outputs = run(trivy={"latest": payload}, scout=_sarif(), alerts=[])
    assert message.startswith(":warning: *permitio/PDP: security scan incomplete*")
    [trivy] = [line for line in message.splitlines() if line.startswith("• *Trivy*")]
    assert trivy.startswith(f"• *Trivy* (`pdp-v2:latest`): :warning: did not complete: {why}")
    # The classifier refuses the whole report, so no row of it is reported either.
    assert "CVE-2026-0013" not in message
    assert headline == "security scan incomplete"
    assert outputs == {"notify": "true", "status": "fail", "severe": "0", "unscored": "0"}


def test_unparseable_sarif_and_feed_are_incomplete(run):
    message, _, outputs = run(trivy={"latest": _trivy()}, scout="{not json", alerts="also not json")
    assert "*Docker Scout* (`pdp-v2:latest`): :warning: did not complete" in message
    assert "*Dependabot alerts* (`all ecosystems`): :warning: did not complete" in message
    assert outputs["status"] == "fail"


def test_no_scout_cargo_or_dependabot_argument_reads_as_incomplete(run):
    message, _, outputs = run(trivy={"latest": _trivy()}, cargo=None)
    incomplete = [
        line
        for line in message.splitlines()
        if line.startswith("• ") and "did not complete" in line
    ]
    assert len(incomplete) == 3
    assert outputs["status"] == "fail"


def test_cargo_finding_is_scored_from_its_vector_and_linked_to_rustsec(run):
    crate = _crate("RUSTSEC-2026-0189", cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
    message, _, outputs = run(
        trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], cargo=_cargo(crate)
    )
    line = next(line for line in message.splitlines() if "RUSTSEC-2026-0189" in line)
    assert line.startswith("• *high 7.5*")
    assert "<https://rustsec.org/advisories/RUSTSEC-2026-0189|RUSTSEC-2026-0189>" in line
    assert "fix: &gt;=1.4.0" in line
    assert "_(cargo audit)_" in line
    assert outputs["severe"] == "1"


def test_cargo_alias_merges_with_the_dependabot_alert(run):
    crate = _crate(
        "RUSTSEC-2026-0190",
        cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        aliases=["CVE-2026-0190"],
    )
    message, _, _ = run(
        trivy={"latest": _trivy()},
        scout=_sarif(),
        alerts=[_alert(9, "CVE-2026-0190", package="rmcp")],
        cargo=_cargo(crate),
    )
    listed = [
        line
        for line in message.splitlines()
        if "CVE-2026-0190" in line or "RUSTSEC-2026-0190" in line
    ]
    assert len(listed) == 1
    assert "cargo audit, Dependabot" in listed[0]


def test_unscored_cargo_advisory_is_listed_and_notifies(run):
    crate = _crate("RUSTSEC-2026-0258", cvss=None, name="h2", version="0.3.27")
    message, headline, outputs = run(
        trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], cargo=_cargo(crate)
    )
    assert message.startswith(
        ":large_yellow_circle: *permitio/PDP: no high/critical vulnerabilities; 1 unscored"
    )
    assert "*Unscored* (the advisory has no CVSS v3 score; triage manually)" in message
    assert "• *unscored* — `h2@0.3.27`" in message
    assert headline == "no high/critical vulnerabilities; 1 unscored to triage"
    assert outputs == {"notify": "true", "status": "warn", "severe": "0", "unscored": "1"}


def test_cargo_warnings_are_counted_not_alerted(run):
    warnings = {"unmaintained": [{"advisory": {"id": "RUSTSEC-2024-0436"}}], "yanked": []}
    message, _, outputs = run(
        trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], cargo=_cargo(warnings=warnings)
    )
    assert (
        "*cargo audit* (`Cargo.lock`): clean · 1 warning(s): unmaintained or yanked crates"
        in message
    )
    assert outputs["notify"] == "false"


def test_unreadable_cargo_report_is_incomplete(run):
    message, _, outputs = run(trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], cargo="{}")
    assert (
        "*cargo audit* (`Cargo.lock`): :warning: did not complete: The report has no "
        "vulnerability list."
    ) in message
    assert outputs["status"] == "fail"


def test_a_cargo_report_that_scanned_no_dependencies_is_incomplete(run: RunReport) -> None:
    """A cargo audit report that scanned no dependencies leaves the scan incomplete."""
    cargo = CLEAN_CARGO | {"lockfile": {"dependency-count": 0}}
    message, _, outputs = run(trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], cargo=cargo)
    assert (
        "*cargo audit* (`Cargo.lock`): :warning: did not complete: cargo audit scanned no "
        "dependencies"
    ) in message
    assert outputs["status"] == "fail"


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
    message, headline, outputs = run(trivy={"latest": trivy}, scout=_sarif(), alerts=[])
    [line] = [line for line in message.splitlines() if line.startswith("• *Trivy*")]
    assert line.startswith(
        "• *Trivy* (`pdp-v2:latest`): :warning: did not complete: Trivy scanned no OS packages: "
        "trivy-latest.json has no `Results` entry with `Class` os-pkgs."
    )
    assert headline == "security scan incomplete"
    assert outputs["status"] == "fail"


def test_findings_and_an_incomplete_source_still_lead_with_the_count(run):
    message, headline, outputs = run(
        trivy={"latest": _trivy(_vuln("CVE-2026-0004")), "0.9.16": None}
    )
    assert message.startswith(
        ":rotating_light: *permitio/PDP: 1 high/critical vulnerability found*"
    )
    assert ":warning: Some scans did not complete" in message
    assert headline == "1 high/critical vulnerability found (some scans did not complete)"
    assert outputs["status"] == "fail"


def test_waived_alerts_are_counted_not_listed(run):
    message, _, outputs = run(
        trivy={"latest": _trivy()},
        scout=_sarif(),
        alerts=[_alert(1, "CVE-2099-0001"), _alert(2, "CVE-2026-0005")],
    )
    assert "CVE-2099-0001" not in message
    assert "CVE-2026-0005" in message
    assert "1 waived in .trivyignore.yaml" in message
    assert outputs["severe"] == "1"


def test_medium_findings_are_counted_but_not_alerted(run):
    message, _, outputs = run(
        trivy={"latest": _trivy(_vuln("CVE-2026-0006", severity="MEDIUM", score=5.0))}
    )
    assert "1 medium" in message
    assert "*High / critical*" not in message
    assert outputs["severe"] == "0"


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
def test_trivy_remediation_names_who_acts(run, monkeypatch, pkg, result_type, hint):
    # A synthetic `==` pin, so this test does not depend on which package the real pyproject.toml
    # pins exactly (test_ci_scripts.py's test_exact_pins_reads_the_repo_pyproject covers that).
    monkeypatch.setattr(report.classifier, "exact_pins", lambda *_a, **_k: {"examplepkg"})
    monkeypatch.setattr(report.classifier, "locked_versions", dict)
    vuln = _vuln("CVE-2026-0007", pkg=pkg)
    message, _, _ = run(
        trivy={"latest": _trivy(vuln, result_type=result_type)}, scout=_sarif(), alerts=[]
    )
    assert f"fix: 3.5.8-r0, {hint}" in message
    assert "main's uv.lock has" not in message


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
    message, _, _ = run(
        trivy={"latest": _trivy(vuln, result_type="python-pkg")}, scout=_sarif(), alerts=[]
    )
    line = next(line for line in message.splitlines() if "CVE-2026-0010" in line)
    assert f"fix: {fixed}, {note}" in line
    assert "a release rebuild picks it up" not in line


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
    message, _, _ = run(
        trivy={"latest": _trivy(vuln, result_type="python-pkg")}, scout=_sarif(), alerts=[]
    )
    line = next(line for line in message.splitlines() if "CVE-2026-0011" in line)
    if held:
        assert (
            "fix: 2.4.1, main's uv.lock still holds examplepkg 2.4.0, the version Trivy flagged - "
            in line
        )
    else:
        assert (
            "fix: 2.4.1, main's uv.lock has examplepkg 2.4.0 - cutting a release clears each "
            in line
        )
    assert (
        "raise the `==` pin for examplepkg in pyproject.toml and run `uv lock`, then cut a release"
        in line
    )


@pytest.mark.parametrize(
    "tags",
    [
        pytest.param(("0.9.14", "latest"), id="older-tag-first"),
        pytest.param(("latest", "0.9.14"), id="latest-first"),
    ],
)
def test_a_tag_still_on_mains_locked_version_settles_the_merged_line(run, tags):
    # The same CVE on two tags is one line. latest holds the version main's lock still has, so
    # a release cannot clear it, whichever tag the line was started from.
    installed = {"0.9.14": "0.0.1", "latest": HTTPX}
    vulns = {
        tag: _vuln("CVE-2026-0012", pkg="httpx", installed=installed[tag], fixed="99.0.0")
        for tag in tags
    }
    trivy = {tag: _trivy(vuln, result_type="python-pkg") for tag, vuln in vulns.items()}
    message, _, _ = run(trivy=trivy, scout=_sarif(), alerts=[])
    [line] = [line for line in message.splitlines() if "CVE-2026-0012" in line]
    assert f"fix: 99.0.0, {HTTPX_HELD} " in line
    assert "cutting a release clears" not in line
    assert f"httpx@0.0.1, httpx@{HTTPX}" in line or f"httpx@{HTTPX}, httpx@0.0.1" in line


MIXED_CVE = "CVE-2026-0014"
ALPINE_RESULT = OS_RESULT | {"Vulnerabilities": [_vuln(MIXED_CVE, pkg="libexpat")]}
PYTHON_RESULT = {
    "Target": "Python",
    "Class": "lang-pkgs",
    "Type": "python-pkg",
    "Vulnerabilities": [_vuln(MIXED_CVE, pkg="httpx")],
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
    message, _, _ = run(trivy=trivy, scout=_sarif(), alerts=[])
    [line] = [line for line in message.splitlines() if MIXED_CVE in line]
    assert "fix: 3.5.8-r0, update it in uv.lock" in line
    assert "a release rebuild picks it up" not in line
    assert "libexpat@3.5.7-r0" in line
    assert "httpx@3.5.7-r0" in line


# One advisory, a release rebuild for the Alpine package Trivy flags, and another source on a
# package no classifier owns: the line takes that source's remediation, never the rebuild hint.
@pytest.mark.parametrize(
    "other",
    [
        pytest.param({"alerts": [_alert(9, MIXED_CVE, package="cryptography")]}, id="dependabot"),
        pytest.param(
            {"cargo": _cargo(_crate("RUSTSEC-2026-0014", aliases=(MIXED_CVE,)))}, id="cargo-audit"
        ),
        pytest.param(
            {
                "scout": _sarif(
                    {"id": MIXED_CVE, "purl": "pkg:pypi/cryptography@46.0.0", "fixed": "46.0.1"}
                )
            },
            id="scout-python-package",
        ),
    ],
)
def test_a_release_rebuild_never_speaks_for_a_package_another_source_reports(run, other):
    inputs = {"scout": _sarif(), "alerts": [], **other}
    message, _, _ = run(trivy={"latest": _trivy(_vuln(MIXED_CVE, pkg="libexpat"))}, **inputs)
    [line] = [
        line for line in message.splitlines() if MIXED_CVE in line or "RUSTSEC-2026-0014" in line
    ]
    assert "a release rebuild picks it up" not in line
    assert "libexpat@3.5.7-r0" in line


def test_scout_agreeing_on_an_alpine_package_keeps_the_rebuild_hint(run):
    scout = _sarif(
        {
            "id": MIXED_CVE,
            "purl": "pkg:apk/alpine/libexpat@3.5.7-r0?os_name=alpine",
            "fixed": "3.5.8-r0",
        }
    )
    message, _, _ = run(
        trivy={"latest": _trivy(_vuln(MIXED_CVE, pkg="libexpat"))}, scout=scout, alerts=[]
    )
    [line] = [line for line in message.splitlines() if MIXED_CVE in line]
    assert "fix: 3.5.8-r0, a release rebuild picks it up" in line
    assert "Trivy latest, Docker Scout latest" in line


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
    message, _, _ = run(
        trivy={"latest": _trivy(*shared, result_type="gobinary")}, scout=_sarif(), alerts=[]
    )
    [line] = [line for line in message.splitlines() if MIXED_CVE in line]
    assert "`golang.org/x/net@0.61.0, stdlib@1.27.1`" in line
    assert "fix: 1.27.2, needs the golang base-image digest bump" in line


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


def _owned(owner: tuple[str, bool]):
    action, held = owner
    return report.Finding(
        id="CVE-2026-0015",
        severity="high",
        score=7.5,
        title="",
        url="",
        remediation=f"remediation of {action or 'another scanner'}{' (held)' if held else ''}",
        packages=[f"{action or 'other'}-pkg"],
        sources=[f"source of {action or 'another scanner'}"],
        action=action,
        lock_still_flagged=held,
    )


def _owner_id(owner: tuple[str, bool]) -> str:
    action, held = owner
    return f"{action or 'other'}{'-held' if held else ''}"


def _merge_one(findings: list[Any]):
    """merge() over one source per finding, all for the same advisory."""
    [merged] = report.merge(
        [report.Source(name=f"source {n}", scope="", findings=[f]) for n, f in enumerate(findings)]
    )
    return merged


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
def test_merge_keeps_the_remediation_of_the_owner_with_the_most_work(
    more, less, first_is_more_work
):
    findings = [_owned(more), _owned(less)]
    if not first_is_more_work:
        findings.reverse()
    merged = _merge_one(findings)
    assert merged.remediation == _owned(more).remediation
    assert merged.packages == [f.packages[0] for f in findings]


def test_merge_ranks_each_finding_against_the_owner_it_kept():
    # The held lock replaces the plain one; the pinned package after it needs less work than that.
    merged = _merge_one(
        [_owned(("lock", False)), _owned(("lock", True)), _owned(("pinned", False))]
    )
    assert merged.remediation == _owned(("lock", True)).remediation


def test_merge_keeps_the_first_remediation_among_owners_with_equal_work():
    first, second = _owned(("rebuild", False)), _owned(("rebuild", False))
    first.remediation, second.remediation = "fix: 3.5.8-r0, first", "fix: 3.5.9-r0, second"
    assert _merge_one([first, second]).remediation == "fix: 3.5.8-r0, first"


def test_no_fix_is_said_out_loud(run):
    message, _, _ = run(
        trivy={"latest": _trivy(_vuln("CVE-2026-0008", fixed=""))}, scout=_sarif(), alerts=[]
    )
    assert "no fix released" in message


def test_untrusted_text_cannot_ping_link_or_break_formatting(run):
    hostile = _vuln(
        "CVE-2026-0009", title="<!channel> pwn | <https://evil.example|click>", pkg="pkg`x"
    )
    hostile["PrimaryURL"] = "javascript:alert(1)"
    message, _, _ = run(trivy={"latest": _trivy(hostile)}, scout=_sarif(), alerts=[])
    line = next(line for line in message.splitlines() if "CVE-2026-0009" in line)
    assert "<!channel>" not in line
    assert "&lt;!channel&gt;" in line
    assert "<https://evil.example" not in line
    assert "javascript:" not in line
    assert "pkg'x" in line


def test_listing_is_capped(run):
    vulns = [_vuln(f"CVE-2026-{1000 + i}") for i in range(report.MAX_LISTED + 4)]
    message, headline, _ = run(trivy={"latest": _trivy(*vulns)}, scout=_sarif(), alerts=[])
    assert (
        sum(1 for line in message.splitlines() if line.startswith("• *high")) == report.MAX_LISTED
    )
    assert "…and 4 more (see the run)" in message
    assert headline.startswith(f"{report.MAX_LISTED + 4} high/critical")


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


def test_bad_trivy_argument_is_a_usage_error():
    with pytest.raises(SystemExit) as exc:
        report.parse_args(
            ["--repo", "r", "--run-url", "u", "--out", "o", "--trivy", "no-equals-sign"]
        )
    assert exc.value.code == 2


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
