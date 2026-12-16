"""Tests for .github/scripts/format_security_report.py, the scheduled scan's JSON summary."""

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

# The `run` fixture: write the inputs given by keyword, run the CLI, return the summary.
type RunReport = Callable[..., dict[str, Any]]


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
    """Write the given inputs, run the CLI, and return the summary it wrote."""
    monkeypatch.setattr(report.dependabot, "waived_cve_ids", lambda: {"CVE-2099-0001"})

    def _run(
        *,
        trivy=None,
        scout=None,
        alerts=None,
        cargo=CLEAN_CARGO,
        python_trivy=CLEAN_PYTHON_TRIVY,
        pip_audit=CLEAN_PIP_AUDIT,
    ):
        args = []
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
        for flag, data, name in (("--python-trivy", python_trivy, "trivy-python.json"),):
            if data is not None:
                path = tmp_path / name
                path.write_text(
                    json.dumps(data) if isinstance(data, dict) else data, encoding="utf-8"
                )
                args += [flag, str(path)]
        if pip_audit is not None:
            path = tmp_path / "pip-audit.json"
            path.write_text(
                json.dumps(pip_audit) if isinstance(pip_audit, dict) else pip_audit,
                encoding="utf-8",
            )
            args += ["--pip-audit", f"uv.lock={path}"]
        if cargo is not None:
            path = tmp_path / "cargo-audit.json"
            path.write_text(
                json.dumps(cargo) if isinstance(cargo, dict) else cargo, encoding="utf-8"
            )
            args += ["--cargo", str(path)]
        out = tmp_path / "summary.json"
        assert report.main([*args, "--json", str(out)]) == 0
        return json.loads(out.read_text(encoding="utf-8"))

    return _run


NO_FINDINGS = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}


def _source(summary: dict[str, Any], part: str, scope: str | None = None) -> dict[str, Any]:
    """The summary's one source of `part`, or of `part` and `scope`."""
    [source] = [
        s
        for s in summary["sources"]
        if s["part"] == part and (scope is None or s["scope"] == scope)
    ]
    return source


def _finding(summary: dict[str, Any], *ids: str) -> dict[str, Any]:
    """The summary's one finding whose id is one of `ids`."""
    [finding] = [f for f in summary["findings"] if f["id"] in ids]
    return finding


def _severe(summary: dict[str, Any]) -> int:
    return sum(1 for f in summary["findings"] if f["severity"] in ("CRITICAL", "HIGH"))


def test_all_clean_has_no_finding_and_every_source_complete(run):
    summary = run(trivy={"latest": _trivy()}, scout=_sarif(), alerts=[])
    assert summary["findings"] == []
    assert summary["cargo_warnings"] == 0
    assert summary["dependabot_waived"] == 0
    assert [(s["part"], s["scope"]) for s in summary["sources"]] == [
        ("trivy", "pdp-v2:latest"),
        ("scout", "pdp-v2:latest"),
        ("python-audit", "uv.lock and requirements files"),
        ("python-audit", "uv.lock"),
        ("cargo-audit", "Cargo.lock"),
        ("dependabot-alerts", "all ecosystems"),
    ]
    for source in summary["sources"]:
        assert source["complete"] is True
        assert source["note"] == ""
        assert source["counts"] == NO_FINDINGS


def test_same_cve_from_every_source_is_one_finding_naming_all_sources(run):
    cve = "CVE-2026-0001"
    summary = run(
        trivy={"latest": _trivy(_vuln(cve)), "0.9.16": _trivy(_vuln(cve, pkg="libcrypto3"))},
        scout=_sarif({"id": cve, "purl": "pkg:apk/alpine/libssl3@3.5.7-r0"}),
        alerts=[_alert(7, cve, package="openssl")],
    )
    finding = _finding(summary, cve)
    assert finding["severity"] == "HIGH"
    assert finding["sources"] == [
        "Trivy latest",
        "Trivy 0.9.16",
        "Docker Scout latest",
        "Dependabot",
    ]
    assert "libssl3@3.5.7-r0" in finding["packages"]
    assert "libcrypto3@3.5.7-r0" in finding["packages"]
    assert _severe(summary) == 1
    # Each source counts what it saw, before the merge.
    assert _source(summary, "trivy", "pdp-v2:latest")["counts"] == NO_FINDINGS | {"HIGH": 1}
    assert _source(summary, "trivy", "pdp-v2:0.9.16")["counts"] == NO_FINDINGS | {"HIGH": 1}


def test_ghsa_alias_merges_a_dependabot_alert_into_the_scanner_finding(run):
    summary = run(
        trivy={"latest": _trivy(_vuln("CVE-2026-0002"))},
        scout=_sarif(),
        alerts=[_alert(3, None, ghsa="GHSA-zzzz-0002-cccc"), _alert(4, "CVE-2026-0002")],
    )
    assert _severe(summary) == 2
    assert _finding(summary, "GHSA-zzzz-0002-cccc")["sources"] == ["Dependabot"]
    assert _finding(summary, "CVE-2026-0002")["sources"] == ["Trivy latest", "Dependabot"]


def test_worst_severity_wins_on_merge(run):
    cve = "CVE-2026-0003"
    summary = run(
        trivy={"latest": _trivy(_vuln(cve, severity="HIGH", score=7.5))},
        scout=_sarif({"id": cve, "severity": "CRITICAL", "score": "9.8"}),
        alerts=[],
    )
    finding = _finding(summary, cve)
    assert (finding["severity"], finding["score"]) == ("CRITICAL", 9.8)


def test_missing_report_is_incomplete_never_clean(run, tmp_path):
    summary = run(trivy={"latest": _trivy(), "0.9.16": None}, scout=_sarif(), alerts=[])
    source = _source(summary, "trivy", "pdp-v2:0.9.16")
    assert source["complete"] is False
    assert source["note"] != ""
    # The note names the file, not the runner's path to it.
    assert str(tmp_path) not in source["note"]
    assert _source(summary, "trivy", "pdp-v2:latest")["complete"] is True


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
    summary = run(trivy={"latest": payload}, scout=_sarif(), alerts=[])
    source = _source(summary, "trivy")
    assert source["complete"] is False
    assert source["note"].startswith(why)
    # The classifier refuses the whole report, so no row of it is reported either.
    assert summary["findings"] == []


def test_unparseable_sarif_and_feed_are_incomplete(run):
    summary = run(trivy={"latest": _trivy()}, scout="{not json", alerts="also not json")
    assert _source(summary, "scout")["complete"] is False
    assert _source(summary, "dependabot-alerts")["complete"] is False


def test_no_report_argument_reads_as_incomplete(run):
    summary = run(trivy={"latest": _trivy()}, cargo=None, python_trivy=None, pip_audit=None)
    incomplete = [(s["part"], s["name"]) for s in summary["sources"] if not s["complete"]]
    assert incomplete == [
        ("scout", "Docker Scout"),
        ("python-audit", "Trivy"),
        ("python-audit", "pip-audit"),
        ("cargo-audit", "cargo audit"),
        ("dependabot-alerts", "Dependabot alerts"),
    ]


def test_a_python_trivy_finding_names_the_lockfile_and_who_acts(run, monkeypatch):
    monkeypatch.setattr(report.classifier, "exact_pins", lambda *_a, **_k: {"examplepkg"})
    vulns = (
        _vuln("CVE-2026-0020", pkg="httpx", installed="0.28.1", fixed="0.28.2"),
        _vuln("CVE-2026-0021", pkg="examplepkg", installed="1.0.0", fixed="1.0.1", score=9.8),
    )
    summary = run(
        trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], python_trivy=_python_trivy(*vulns)
    )
    httpx = _finding(summary, "CVE-2026-0020")
    assert httpx["remediation"] == "fix: 0.28.2, update it in uv.lock"
    assert httpx["sources"] == ["Trivy uv.lock"]
    assert httpx["packages"] == ["httpx@0.28.1"]
    pinned = _finding(summary, "CVE-2026-0021")
    assert pinned["remediation"] == "fix: 1.0.1, bump the exact pin in pyproject.toml"
    trivy = _source(summary, "python-audit", "uv.lock and requirements files")
    assert trivy["counts"] == NO_FINDINGS | {"HIGH": 2}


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
    summary = run(trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], python_trivy=payload)
    source = _source(summary, "python-audit", "uv.lock and requirements files")
    assert source["complete"] is False
    assert why in source["note"]


def test_a_pip_audit_finding_is_unscored_until_another_source_scores_it(run):
    alone = _pysec("PYSEC-2026-1", aliases=("CVE-2026-0030",))
    shared = _pysec("GHSA-aaaa-bbbb-cccc", aliases=("CVE-2026-0031",), fixes=())
    summary = run(
        trivy={"latest": _trivy()},
        scout=_sarif(),
        alerts=[],
        python_trivy=_python_trivy(_vuln("CVE-2026-0031", pkg="httpx", installed="0.28.1")),
        pip_audit=_pip_audit(alone, shared),
    )
    finding = _finding(summary, "PYSEC-2026-1")
    assert (finding["severity"], finding["score"]) == ("UNKNOWN", None)
    assert finding["title"] == "httpx flaw"
    assert finding["url"] == "https://osv.dev/vulnerability/PYSEC-2026-1"
    assert finding["remediation"] == "fix: 0.28.2"
    assert finding["packages"] == ["httpx@0.28.1"]
    merged = _finding(summary, "CVE-2026-0031", "GHSA-aaaa-bbbb-cccc")
    assert merged["severity"] == "HIGH"
    assert merged["sources"] == ["Trivy uv.lock", "pip-audit"]
    pip = _source(summary, "python-audit", "uv.lock")
    assert pip["counts"] == NO_FINDINGS | {"UNKNOWN": 2}


def test_a_pip_audit_advisory_waived_under_an_alias_is_left_out(run):
    waived = _pysec("PYSEC-2026-2", aliases=("CVE-2099-0001",))
    summary = run(
        trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], pip_audit=_pip_audit(waived)
    )
    assert summary["findings"] == []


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


def test_each_pip_audit_report_is_its_own_source(monkeypatch, tmp_path):
    monkeypatch.setattr(report.dependabot, "waived_cve_ids", set)
    offline = tmp_path / "offline.json"
    offline.write_text(json.dumps(_pip_audit(_pysec("PYSEC-2026-3"), name="permit")), "utf-8")
    lock = tmp_path / "lock.json"
    lock.write_text(json.dumps(CLEAN_PIP_AUDIT), "utf-8")
    out = tmp_path / "summary.json"
    args = ["--pip-audit", f"uv.lock={lock}", "--pip-audit", f"offline mode={offline}"]
    assert report.main([*args, "--json", str(out)]) == 0
    summary = json.loads(out.read_text(encoding="utf-8"))
    pip = [s for s in summary["sources"] if s["name"] == "pip-audit"]
    assert [(s["scope"], s["counts"]["UNKNOWN"]) for s in pip] == [
        ("uv.lock", 0),
        ("offline mode", 1),
    ]
    assert _finding(summary, "PYSEC-2026-3")["packages"] == ["permit@0.28.1"]


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"dependencies": [], "fixes": []}, id="nothing-audited"),
        pytest.param({"fixes": []}, id="no-dependency-list"),
        pytest.param("", id="empty-file"),
    ],
)
def test_a_pip_audit_report_that_audited_nothing_is_incomplete(run, payload):
    summary = run(trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], pip_audit=payload)
    assert _source(summary, "python-audit", "uv.lock")["complete"] is False


def test_no_tag_to_scan_reads_as_an_incomplete_trivy_scan(run):
    summary = run(scout=_sarif(), alerts=[])
    source = _source(summary, "trivy")
    assert (source["scope"], source["complete"], source["note"]) == (
        "published tags",
        False,
        "no tag was scanned",
    )


def test_cargo_finding_is_scored_from_its_vector_and_linked_to_rustsec(run):
    crate = _crate("RUSTSEC-2026-0189", cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")
    summary = run(trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], cargo=_cargo(crate))
    finding = _finding(summary, "RUSTSEC-2026-0189")
    assert (finding["severity"], finding["score"]) == ("HIGH", 7.5)
    assert finding["url"] == "https://rustsec.org/advisories/RUSTSEC-2026-0189"
    assert finding["remediation"] == "fix: >=1.4.0"
    assert finding["sources"] == ["cargo audit"]
    assert _source(summary, "cargo-audit")["counts"] == NO_FINDINGS | {"HIGH": 1}


def test_cargo_alias_merges_with_the_dependabot_alert(run):
    crate = _crate(
        "RUSTSEC-2026-0190",
        cvss="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        aliases=["CVE-2026-0190"],
    )
    summary = run(
        trivy={"latest": _trivy()},
        scout=_sarif(),
        alerts=[_alert(9, "CVE-2026-0190", package="rmcp")],
        cargo=_cargo(crate),
    )
    finding = _finding(summary, "CVE-2026-0190", "RUSTSEC-2026-0190")
    assert finding["sources"] == ["cargo audit", "Dependabot"]


def test_unscored_cargo_advisory_is_kept_as_unknown(run):
    crate = _crate("RUSTSEC-2026-0258", cvss=None, name="h2", version="0.3.27")
    summary = run(trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], cargo=_cargo(crate))
    finding = _finding(summary, "RUSTSEC-2026-0258")
    assert (finding["severity"], finding["score"]) == ("UNKNOWN", None)
    assert finding["packages"] == ["h2@0.3.27"]
    assert _source(summary, "cargo-audit")["counts"] == NO_FINDINGS | {"UNKNOWN": 1}


def test_cargo_warnings_are_counted_not_listed(run):
    warnings = {"unmaintained": [{"advisory": {"id": "RUSTSEC-2024-0436"}}], "yanked": []}
    summary = run(
        trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], cargo=_cargo(warnings=warnings)
    )
    assert summary["cargo_warnings"] == 1
    assert summary["findings"] == []


def test_unreadable_cargo_report_is_incomplete(run):
    summary = run(trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], cargo="{}")
    source = _source(summary, "cargo-audit")
    assert source["complete"] is False
    assert source["note"].startswith("The report has no vulnerability list.")


def test_a_cargo_report_that_scanned_no_dependencies_is_incomplete(run: RunReport) -> None:
    """A cargo audit report that scanned no dependencies leaves the scan incomplete."""
    cargo = CLEAN_CARGO | {"lockfile": {"dependency-count": 0}}
    summary = run(trivy={"latest": _trivy()}, scout=_sarif(), alerts=[], cargo=cargo)
    source = _source(summary, "cargo-audit")
    assert source["complete"] is False
    assert source["note"].startswith("cargo audit scanned no dependencies")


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
    summary = run(trivy={"latest": trivy}, scout=_sarif(), alerts=[])
    source = _source(summary, "trivy")
    assert source["complete"] is False
    assert source["note"].startswith(
        "Trivy scanned no OS packages: trivy-latest.json has no `Results` entry with `Class` "
        "os-pkgs."
    )


def test_findings_are_kept_beside_an_incomplete_source(run):
    summary = run(trivy={"latest": _trivy(_vuln("CVE-2026-0004")), "0.9.16": None})
    assert _finding(summary, "CVE-2026-0004")["severity"] == "HIGH"
    assert _source(summary, "trivy", "pdp-v2:0.9.16")["complete"] is False


def test_waived_alerts_are_counted_not_listed(run):
    summary = run(
        trivy={"latest": _trivy()},
        scout=_sarif(),
        alerts=[_alert(1, "CVE-2099-0001"), _alert(2, "CVE-2026-0005")],
    )
    assert [f["id"] for f in summary["findings"]] == ["CVE-2026-0005"]
    assert summary["dependabot_waived"] == 1


def test_medium_findings_keep_their_severity(run):
    summary = run(trivy={"latest": _trivy(_vuln("CVE-2026-0006", severity="MEDIUM", score=5.0))})
    assert _finding(summary, "CVE-2026-0006")["severity"] == "MEDIUM"
    assert _source(summary, "trivy")["counts"] == NO_FINDINGS | {"MEDIUM": 1}
    assert _severe(summary) == 0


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
    summary = run(
        trivy={"latest": _trivy(vuln, result_type=result_type)}, scout=_sarif(), alerts=[]
    )
    assert _finding(summary, "CVE-2026-0007")["remediation"] == f"fix: 3.5.8-r0, {hint}"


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
    summary = run(
        trivy={"latest": _trivy(vuln, result_type="python-pkg")}, scout=_sarif(), alerts=[]
    )
    remediation = _finding(summary, "CVE-2026-0010")["remediation"]
    assert remediation == f"fix: {fixed}, {note}"
    assert "a release rebuild picks it up" not in remediation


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
    summary = run(
        trivy={"latest": _trivy(vuln, result_type="python-pkg")}, scout=_sarif(), alerts=[]
    )
    remediation = _finding(summary, "CVE-2026-0011")["remediation"]
    if held:
        assert remediation.startswith(
            "fix: 2.4.1, main's uv.lock still holds examplepkg 2.4.0, the version Trivy flagged - "
        )
    else:
        assert remediation.startswith(
            "fix: 2.4.1, main's uv.lock has examplepkg 2.4.0 - cutting a release clears each "
        )
    assert (
        "raise the `==` pin for examplepkg in pyproject.toml and run `uv lock`, then cut a release"
        in remediation
    )


@pytest.mark.parametrize(
    "tags",
    [
        pytest.param(("0.9.14", "latest"), id="older-tag-first"),
        pytest.param(("latest", "0.9.14"), id="latest-first"),
    ],
)
def test_a_tag_still_on_mains_locked_version_settles_the_merged_finding(run, tags):
    # The same CVE on two tags is one finding. latest holds the version main's lock still has, so
    # a release cannot clear it, whichever tag the finding was started from.
    installed = {"0.9.14": "0.0.1", "latest": HTTPX}
    vulns = {
        tag: _vuln("CVE-2026-0012", pkg="httpx", installed=installed[tag], fixed="99.0.0")
        for tag in tags
    }
    trivy = {tag: _trivy(vuln, result_type="python-pkg") for tag, vuln in vulns.items()}
    summary = run(trivy=trivy, scout=_sarif(), alerts=[])
    finding = _finding(summary, "CVE-2026-0012")
    assert finding["remediation"] == f"fix: 99.0.0, {HTTPX_HELD}"
    assert sorted(finding["packages"]) == sorted(["httpx@0.0.1", f"httpx@{HTTPX}"])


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
    summary = run(trivy=trivy, scout=_sarif(), alerts=[])
    finding = _finding(summary, MIXED_CVE)
    assert finding["remediation"] == "fix: 3.5.8-r0, update it in uv.lock"
    assert "libexpat@3.5.7-r0" in finding["packages"]
    assert "httpx@3.5.7-r0" in finding["packages"]


# One advisory, a release rebuild for the Alpine package Trivy flags, and another source on a
# package no classifier owns: the finding takes that source's remediation, never the rebuild hint.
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
    summary = run(trivy={"latest": _trivy(_vuln(MIXED_CVE, pkg="libexpat"))}, **inputs)
    finding = _finding(summary, MIXED_CVE, "RUSTSEC-2026-0014")
    assert "a release rebuild picks it up" not in finding["remediation"]
    assert "libexpat@3.5.7-r0" in finding["packages"]


def test_scout_agreeing_on_an_alpine_package_keeps_the_rebuild_hint(run):
    scout = _sarif(
        {
            "id": MIXED_CVE,
            "purl": "pkg:apk/alpine/libexpat@3.5.7-r0?os_name=alpine",
            "fixed": "3.5.8-r0",
        }
    )
    summary = run(
        trivy={"latest": _trivy(_vuln(MIXED_CVE, pkg="libexpat"))}, scout=scout, alerts=[]
    )
    finding = _finding(summary, MIXED_CVE)
    assert finding["remediation"] == "fix: 3.5.8-r0, a release rebuild picks it up"
    assert finding["sources"] == ["Trivy latest", "Docker Scout latest"]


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
    summary = run(
        trivy={"latest": _trivy(*shared, result_type="gobinary")}, scout=_sarif(), alerts=[]
    )
    finding = _finding(summary, MIXED_CVE)
    assert finding["packages"] == ["golang.org/x/net@0.61.0", "stdlib@1.27.1"]
    assert finding["remediation"] == "fix: 1.27.2, needs the golang base-image digest bump"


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
        [
            report.Source(part="trivy", name=f"source {n}", scope="", findings=[f])
            for n, f in enumerate(findings)
        ]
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
    summary = run(
        trivy={"latest": _trivy(_vuln("CVE-2026-0008", fixed=""))}, scout=_sarif(), alerts=[]
    )
    assert _finding(summary, "CVE-2026-0008")["remediation"] == "no fix released"


def test_scanner_text_is_written_as_given_for_the_message_to_escape(run):
    # security-slack.ts escapes every scanner string and links only an https URL; the summary
    # keeps them as the scanner gave them.
    title = "<!channel> pwn | <https://evil.example|click>"
    hostile = _vuln("CVE-2026-0009", title=title, pkg="pkg`x")
    hostile["PrimaryURL"] = "javascript:alert(1)"
    summary = run(trivy={"latest": _trivy(hostile)}, scout=_sarif(), alerts=[])
    finding = _finding(summary, "CVE-2026-0009")
    assert finding["title"] == title
    assert finding["url"] == "javascript:alert(1)"
    assert finding["packages"] == ["pkg`x@3.5.7-r0"]


def test_every_finding_is_summarised_worst_first(run):
    vulns = [_vuln(f"CVE-2026-{1000 + i}", score=7.0 + i / 10) for i in range(20)]
    vulns.append(_vuln("CVE-2026-0999", severity="CRITICAL", score=9.1))
    summary = run(trivy={"latest": _trivy(*vulns)}, scout=_sarif(), alerts=[])
    ids = [f["id"] for f in summary["findings"]]
    assert len(ids) == 21
    assert ids[0] == "CVE-2026-0999"
    # Among the HIGH ones, the higher score first.
    assert ids[1:] == [f"CVE-2026-{1000 + i}" for i in reversed(range(20))]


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
        report.parse_args(["--json", "o", "--trivy", "no-equals-sign"])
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
