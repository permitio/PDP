"""Tests for the CI security-scan helper scripts under .github/scripts/.

They live here on purpose: the required `pytests` job runs pytest on all of `horizon/tests/`,
so a test anywhere else would never run in CI.
The scripts are standalone CLI tools rather than a package, so they are loaded by path.
"""

import importlib.util
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
from datetime import date, timedelta
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Any, cast

import pytest
import yaml

if TYPE_CHECKING:
    # The script types, imported by name for ty; the tests load the scripts by path.
    from check_junit import Tally
    from check_pdp_tester import Run
    from check_waiver_parity import Waiver

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = REPO_ROOT / ".github" / "scripts"


def _load(name: str):
    path = SCRIPTS / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"ci_scripts_{name}", path)
    assert spec is not None, f"cannot load {path}"
    assert spec.loader is not None, f"cannot load {path}"
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fmt = _load("format_scan_report")
classifier = _load("classify_image_cves")
parity = _load("check_waiver_parity")
junit = _load("check_junit")
cargo_test = _load("check_cargo_test")
tester = _load("check_pdp_tester")
contents = _load("check_image_contents")


def _vuln(
    cve,
    severity="HIGH",
    pkg="openssl",
    fixed="3.5.5-r0",
    title="something",
    *,
    installed="3.5.4-r0",
):
    return {
        "VulnerabilityID": cve,
        "PkgName": pkg,
        "InstalledVersion": installed,
        "FixedVersion": fixed,
        "Severity": severity,
        "Title": title,
        "PrimaryURL": f"https://avd.aquasec.com/nvd/{cve.lower()}",
    }


# The `Results` entry Trivy writes for an image whose OS it detected, findings or not.
OS_RESULT = {"Target": "img (alpine 3.23.6)", "Class": "os-pkgs", "Type": "alpine"}


def _trivy(*vulns, target_type="alpine"):
    """An image report: `vulns` in its OS result, or in a language-package result of that type."""
    if target_type == "alpine":
        return {"SchemaVersion": 2, "Results": [OS_RESULT | {"Vulnerabilities": list(vulns)}]}
    language = {"Target": "img", "Class": "lang-pkgs", "Type": target_type}
    return {
        "SchemaVersion": 2,
        "Results": [OS_RESULT, language | {"Vulnerabilities": list(vulns)}],
    }


# What `trivy image --format sarif` writes: valid JSON, but not the JSON format.
TRIVY_SARIF = {
    "version": "2.1.0",
    "$schema": "https://json.schemastore.org/sarif-2.1.0-rtm.5.json",
    "runs": [{"tool": {"driver": {"name": "Trivy", "rules": []}}, "results": []}],
}

# Every layout Trivy's JSON format cannot produce, with the part of the error that names it. The
# classifier and the scan gate refuse the same set.
NOT_TRIVY_LAYOUTS = [
    pytest.param({}, "it has no `SchemaVersion`", id="empty-object"),
    pytest.param(TRIVY_SARIF, "it has no `SchemaVersion`", id="sarif"),
    pytest.param(
        {"SchemaVersion": None, "Results": []},
        "it has no `SchemaVersion`",
        id="null-schema-version",
    ),
    pytest.param(
        {"SchemaVersion": 1, "Results": []}, "has `SchemaVersion` 1,", id="older-schema-version"
    ),
    pytest.param(
        {"SchemaVersion": "2", "Results": []},
        "a `SchemaVersion` that is a JSON str",
        id="schema-as-text",
    ),
    pytest.param(
        {"SchemaVersion": 2, "Results": "img"}, "`Results` is a JSON str", id="results-not-a-list"
    ),
    pytest.param(
        {"SchemaVersion": 2, "Results": {}},
        "`Results` is a JSON dict",
        id="results-an-empty-object",
    ),
    pytest.param(
        {"SchemaVersion": 2, "Results": ["img"]},
        "a `Results` entry is a JSON str",
        id="result-not-object",
    ),
    pytest.param(
        {
            "SchemaVersion": 2,
            "Results": [{"Type": "alpine", "Vulnerabilities": {"CVE-2026-1": {}}}],
        },
        "`Vulnerabilities` is a JSON dict",
        id="vulnerabilities-not-a-list",
    ),
    pytest.param(
        {
            "SchemaVersion": 2,
            "Results": [{"Type": "alpine", "Vulnerabilities": [_vuln("CVE-2026-1"), "CVE-2026-2"]}],
        },
        "a `Vulnerabilities` entry is a JSON str",
        id="vulnerability-not-an-object",
    ),
]


def _realistic_vuln(cve, severity, *, pkg="libssl3"):
    """One `Vulnerabilities` entry as Trivy 0.70 writes it for an Alpine package.

    The values are made up.
    """
    return {
        "VulnerabilityID": cve,
        "PkgID": f"{pkg}@3.5.4-r0",
        "PkgName": pkg,
        "PkgIdentifier": {
            "PURL": f"pkg:apk/alpine/{pkg}@3.5.4-r0?arch=x86_64&distro=3.23.6",
            "UID": "5f2c0a1b",
        },
        "InstalledVersion": "3.5.4-r0",
        "FixedVersion": "3.5.5-r0",
        "Status": "fixed",
        "Layer": {"Digest": "sha256:" + "a" * 64, "DiffID": "sha256:" + "b" * 64},
        "SeveritySource": "nvd",
        "PrimaryURL": f"https://avd.aquasec.com/nvd/{cve.lower()}",
        "DataSource": {
            "ID": "alpine",
            "Name": "Alpine Secdb",
            "URL": "https://secdb.alpinelinux.org/",
        },
        "Fingerprint": "sha256:" + "c" * 64,
        "Title": "openssl: out-of-bounds write",
        "Description": "An out-of-bounds write in OpenSSL.",
        "Severity": severity,
        "CweIDs": ["CWE-787"],
        "VendorSeverity": {"alpine": 3, "nvd": 4},
        "CVSS": {
            "nvd": {"V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "V3Score": 9.8}
        },
        "References": [f"https://www.cve.org/CVERecord?id={cve}"],
        "PublishedDate": "2026-09-01T00:00:00Z",
        "LastModifiedDate": "2026-09-02T00:00:00Z",
    }


def _realistic_trivy(*vulns, results=True):
    """A report laid out as `trivy image --format json` (Trivy 0.70) writes it, values made up.

    Trivy keeps a `Results` entry per target even when it has nothing to list, leaving out
    `Vulnerabilities`, and leaves out `Results` altogether when it found no target.
    """
    report = {
        "SchemaVersion": 2,
        "Trivy": {"Version": "0.70.0"},
        "ReportID": "019a5c1e-7b3d-7c2e-9a41-3f6d2e8b1c05",
        "CreatedAt": "2026-10-04T17:09:00.123456789Z",
        "ArtifactID": "sha256:" + "d" * 64,
        "ArtifactName": "permitio/pdp-v2:next",
        "ArtifactType": "container_image",
        "Metadata": {
            "Size": 412345678,
            "OS": {"Family": "alpine", "Name": "3.23.6"},
            "ImageID": "sha256:" + "e" * 64,
            "DiffIDs": ["sha256:" + "b" * 64],
            "RepoTags": ["permitio/pdp-v2:next"],
            "RepoDigests": ["permitio/pdp-v2@sha256:" + "f" * 64],
            "Reference": "permitio/pdp-v2:next",
            "ImageConfig": {
                "architecture": "amd64",
                "os": "linux",
                "config": {"Entrypoint": ["/app/start.sh"]},
            },
            "Layers": [
                {"Size": 412345678, "Digest": "sha256:" + "a" * 64, "DiffID": "sha256:" + "b" * 64}
            ],
        },
    }
    if not results:
        return report
    alpine = {
        "Target": "permitio/pdp-v2:next (alpine 3.23.6)",
        "Class": "os-pkgs",
        "Type": "alpine",
    }
    if vulns:
        alpine["Vulnerabilities"] = list(vulns)
    python = {"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg"}
    opa = {"Target": "app/bin/opa", "Class": "lang-pkgs", "Type": "gobinary"}
    return report | {"Results": [alpine, python, opa]}


def _write(path: Path, payload) -> Path:
    path.write_text(payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8")
    return path


# --------------------------------------------------------------------------- format_scan_report


def test_marker_is_the_very_first_thing_in_the_body():
    body, _ = fmt.format_report(_trivy(_vuln("CVE-2026-1")), None, "permitio/pdp-v2:next")
    assert body.startswith(fmt.MARKER + "\n")


def test_findings_render_a_table_and_correct_counts():
    report = _trivy(
        _vuln("CVE-2026-1", "CRITICAL"),
        _vuln("CVE-2026-2", "HIGH", pkg="libssl3"),
    )
    body, counts = fmt.format_report(report, None, "permitio/pdp-v2:next")
    assert counts == {"critical": 1, "high": 1, "total": 2, "parse_ok": True}
    assert "1 CRITICAL / 1 HIGH" in body
    assert "| CRITICAL | `openssl` | `3.5.4-r0` | [CVE-2026-1]" in body
    assert "https://avd.aquasec.com/nvd/cve-2026-2" in body


def test_clean_report_says_clean():
    body, counts = fmt.format_report(_trivy(), None, "permitio/pdp-v2:next")
    assert counts["total"] == 0
    assert counts["parse_ok"] is True
    assert ":white_check_mark:" in body


def test_results_null_is_a_parse_failure() -> None:
    """A report with `Results: null` is unavailable, never clean.

    Trivy exits 0 with `Results: null` when it read no OS packages: nothing was scanned, so
    nothing is clean.
    """
    body, counts = fmt.format_report(
        {"SchemaVersion": 2, "Results": None}, None, "permitio/pdp-v2:next"
    )
    assert counts["parse_ok"] is False
    assert ":x: **Trivy report unavailable.** Trivy scanned no OS packages" in body
    assert ":white_check_mark:" not in body


def test_os_pkgs_result_without_vulnerabilities_is_clean() -> None:
    """An os-pkgs result without `Vulnerabilities` is a clean scan."""
    body, counts = fmt.format_report(
        {"SchemaVersion": 2, "Results": [OS_RESULT]}, None, "permitio/pdp-v2:next"
    )
    assert counts == {"critical": 0, "high": 0, "total": 0, "parse_ok": True}
    assert ":white_check_mark: **No CRITICAL or HIGH findings** after waivers." in body


@pytest.mark.parametrize(
    "results",
    [
        pytest.param([], id="no-results"),
        pytest.param(
            [{"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg"}],
            id="language-packages-only",
        ),
        pytest.param([{"Target": "img", "Type": "alpine"}], id="result-without-a-class"),
    ],
)
def test_os_pkgs_missing_is_a_parse_failure_whatever_else_the_report_holds(
    results: list[dict[str, str]],
) -> None:
    """A report without an os-pkgs result is a parse failure, whatever else it holds."""
    _, counts = fmt.format_report(
        {"SchemaVersion": 2, "Results": results}, None, "permitio/pdp-v2:next"
    )
    assert counts["parse_ok"] is False


def test_a_filesystem_scan_needs_a_lockfile_result_not_an_os_one() -> None:
    """A lang-pkgs scan needs a language-package result; an OS result does not count."""
    lockfile = {"SchemaVersion": 2, "Results": [{"Target": "uv.lock", "Class": "lang-pkgs"}]}
    _, counts = fmt.format_report(lockfile, None, "uv.lock", scan_class="lang-pkgs")
    assert counts["parse_ok"] is True

    body, counts = fmt.format_report(_trivy(), None, "uv.lock", scan_class="lang-pkgs")
    assert counts["parse_ok"] is False
    assert "Trivy scanned no language packages" in body


def test_below_high_findings_are_folded_away():
    report = _trivy(_vuln("CVE-2026-1", "HIGH"), _vuln("CVE-2026-9", "MEDIUM", pkg="busybox"))
    body, counts = fmt.format_report(report, None, "permitio/pdp-v2:next")
    top, fold = body.split("<details>")
    assert "CVE-2026-1" in top
    assert "CVE-2026-1" not in fold
    assert "CVE-2026-9" in fold
    assert counts["high"] == 1


def test_duplicate_rows_are_collapsed_once_not_double_counted():
    report = {
        "SchemaVersion": 2,
        "Results": [
            OS_RESULT | {"Vulnerabilities": [_vuln("CVE-2026-1", "CRITICAL")]},
            {"Type": "python-pkg", "Vulnerabilities": [_vuln("CVE-2026-1", "CRITICAL")]},
        ],
    }
    _, counts = fmt.format_report(report, None, "permitio/pdp-v2:next")
    assert counts["total"] == 1


def test_non_string_trivy_fields_are_read_as_text():
    vuln = {"VulnerabilityID": 2026, "PkgName": 7, "InstalledVersion": 1, "FixedVersion": 2.5}
    vuln |= {"Severity": 9, "Title": 4}
    [row] = fmt.collect_trivy(
        {"SchemaVersion": 2, "Results": [{"Type": 0, "Vulnerabilities": [vuln]}]}
    )
    assert row == {
        "pkg": "7",
        "cve": "2026",
        "severity": "9",
        "installed": "1",
        "fixed": "2.5",
        "title": "4",
        "type": "?",
    }


@pytest.mark.parametrize(
    ("payload", "needle"),
    [
        ("", "is empty"),
        ("   \n", "is empty"),
        ('{"Results": [', "not valid JSON"),
        ("[1, 2, 3]", "expected an object"),
    ],
)
def test_unparseable_reports_fail_closed(tmp_path, payload, needle):
    report = _write(tmp_path / "trivy.json", payload)
    data, error = fmt.read_json(report)
    assert data is None
    assert needle in error
    body, counts = fmt.format_report(None, None, "permitio/pdp-v2:next", trivy_error=error)
    assert counts["parse_ok"] is False
    assert body.startswith(fmt.MARKER + "\n")
    assert "could not be parsed" in body
    assert ":white_check_mark:" not in body


def test_missing_report_file_fails_closed(tmp_path):
    data, error = fmt.read_json(tmp_path / "nope.json")
    assert data is None
    assert "does not exist" in error


def test_table_cells_survive_a_hostile_cve_title():
    hostile = "pipe | newline\nand <img src=x onerror=alert(1)> & more"
    cell = fmt.escape_cell(hostile)
    assert "\n" not in cell
    assert "|" not in cell.replace("\\|", "")
    assert "<img" not in cell
    assert "&amp;lt;" not in cell


def test_hostile_package_name_does_not_add_table_columns():
    report = _trivy(_vuln("CVE-2026-1", "HIGH", pkg="evil | col | col"))
    body, _ = fmt.format_report(report, None, "permitio/pdp-v2:next")
    row = next(line for line in body.splitlines() if "CVE-2026-1" in line and line.startswith("|"))
    assert row.replace("\\|", "").count("|") == 7  # 6 columns -> 7 delimiters


def test_hostile_cve_id_never_becomes_a_markdown_link():
    # escape_cell protects the link TEXT; the TARGET used to be interpolated raw, so an id
    # carrying `)` closed the link early and `|` sheared the cell.
    hostile = "CVE-9999-1|EXTRA) [x](http://evil"
    report = _trivy(_vuln(hostile, "CRITICAL"))
    body, counts = fmt.format_report(report, None, "permitio/pdp-v2:next")
    assert counts["critical"] == 1
    # The id is still SHOWN - it is just never a link TARGET and never live link syntax.
    assert "](https://avd.aquasec.com/nvd/cve-9999-1" not in body
    assert "\\[x\\](http://evil" in body
    row = next(line for line in body.splitlines() if "EXTRA" in line and line.startswith("|"))
    assert row.replace("\\|", "").count("|") == 7  # 6 columns -> 7 delimiters


def test_hostile_scanner_text_cannot_plant_its_own_link():
    # A live [Looks safe](https://evil.example) inside a comment posted under this repo's
    # bot identity is a phishing primitive, so link syntax is escaped in every cell.
    # Uses the Scout `detail` column: the Trivy table renders no free-text field at all.
    rules = [{"id": "CVE-2026-3", "properties": {"security-severity": "9.1"}}]
    sarif = {
        "runs": [
            {
                "tool": {"driver": {"rules": rules}},
                "results": [
                    {
                        "ruleId": "CVE-2026-3",
                        "message": {"text": "[Click here](https://evil.example)"},
                    }
                ],
            }
        ]
    }
    body, _ = fmt.format_report(_trivy(), sarif, "img:next")
    assert "Click here" in body
    assert "\\[Click here\\]" in body


def test_non_cve_advisory_ids_render_as_plain_text_not_links():
    body, _ = fmt.format_report(_trivy(_vuln("GHSA-jm78-9fvv-mhgr", "HIGH")), None, "img:next")
    assert "GHSA-jm78-9fvv-mhgr" in body
    assert "](https://avd.aquasec.com/nvd/ghsa" not in body


def test_well_formed_cve_ids_still_link_to_the_advisory():
    assert (
        fmt.cve_link("CVE-2026-50271")
        == "[CVE-2026-50271](https://avd.aquasec.com/nvd/cve-2026-50271)"
    )


def test_scout_rule_without_a_security_severity_falls_back_instead_of_crashing():
    # `security-severity` is an OPTIONAL SARIF property: absent is normal, not an error.
    sarif = {
        "runs": [
            {
                "tool": {"driver": {"rules": [{"id": "CVE-2026-3", "properties": {}}]}},
                "results": [{"ruleId": "CVE-2026-3", "level": "error"}],
            }
        ]
    }
    _, counts = fmt.format_report(_trivy(), sarif, "img:next")
    assert counts == {"critical": 0, "high": 1, "total": 1, "parse_ok": True}


def test_huge_report_is_truncated_under_githubs_comment_size_limit():
    # GitHub 422s an issue-comment body over 65536 characters, which would turn the
    # comment step red on a report that is merely large.
    report = _trivy(
        *(
            _vuln(f"CVE-2026-{n}", "CRITICAL", pkg=f"package-number-{n}", title="x" * 120)
            for n in range(4000)
        )
    )
    body, counts = fmt.format_report(report, None, "permitio/pdp-v2:next")
    # The COUNTS are never capped - only the rows are.
    assert counts == {"critical": 4000, "high": 0, "total": 4000, "parse_ok": True}
    assert "4000 CRITICAL / 0 HIGH" in body
    assert len(body) <= fmt.MAX_BODY_CHARS
    assert "more finding(s), omitted to fit GitHub" in body
    assert body.startswith(fmt.MARKER + "\n")


def test_a_report_that_fits_is_not_truncated():
    report = _trivy(*(_vuln(f"CVE-2026-{n}", "CRITICAL") for n in range(20)))
    body, counts = fmt.format_report(report, None, "permitio/pdp-v2:next")
    assert counts["total"] == 20
    assert "omitted to fit GitHub" not in body
    assert "CVE-2026-19" in body


def test_missing_scout_sarif_is_unavailable_not_clean():
    body, counts = fmt.format_report(
        _trivy(), None, "permitio/pdp-v2:next", scout_error="`scout.sarif` does not exist"
    )
    assert counts["parse_ok"] is False
    assert "Docker Scout results unavailable" in body
    assert "did not run" not in body


def test_scout_not_requested_says_so_without_failing():
    body, counts = fmt.format_report(_trivy(), None, "permitio/pdp-v2:next")
    assert counts["parse_ok"] is True
    assert "Docker Scout did not run" in body


def test_scout_sarif_findings_are_rendered_and_deduplicated_against_trivy():
    sarif = {
        "runs": [
            {
                "tool": {
                    "driver": {
                        "rules": [
                            {"id": "CVE-2026-1", "properties": {"security-severity": "9.8"}},
                            {"id": "CVE-2026-7", "properties": {"security-severity": "7.5"}},
                        ]
                    }
                },
                "results": [
                    {"ruleId": "CVE-2026-1", "message": {"text": "openssl 3.5.4-r0"}},
                    {"ruleId": "CVE-2026-7", "message": {"text": "starlette 0.50.0"}},
                ],
            }
        ]
    }
    body, counts = fmt.format_report(_trivy(_vuln("CVE-2026-1", "CRITICAL")), sarif, "img:next")
    assert counts == {"critical": 1, "high": 1, "total": 2, "parse_ok": True}
    assert "### Docker Scout" in body
    assert "starlette 0.50.0" in body
    assert "Scanned by Trivy, Docker Scout" in body


def test_scout_severity_falls_back_to_the_result_level():
    sarif = {
        "runs": [{"tool": {"driver": {}}, "results": [{"ruleId": "CVE-2026-3", "level": "error"}]}]
    }
    _, counts = fmt.format_report(_trivy(), sarif, "img:next")
    assert counts["high"] == 1


def test_format_cli_writes_outputs_and_exits_zero(tmp_path):
    report = _write(tmp_path / "trivy.json", _trivy(_vuln("CVE-2026-1", "CRITICAL")))
    out = tmp_path / "body.md"
    gh_out = tmp_path / "gh_output"
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "format_scan_report.py"),
            "--trivy",
            str(report),
            "--image",
            "permitio/pdp-v2:next",
            "--out",
            str(out),
            "--github-output",
            str(gh_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert out.read_text(encoding="utf-8").startswith(fmt.MARKER)
    outputs = dict(line.split("=", 1) for line in gh_out.read_text().splitlines())
    assert outputs == {"critical": "1", "high": "0", "total": "1", "parse_ok": "true"}


def test_format_cli_still_exits_zero_on_a_zero_byte_report(tmp_path):
    report = _write(tmp_path / "trivy.json", "")
    gh_out = tmp_path / "gh_output"
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "format_scan_report.py"),
            "--trivy",
            str(report),
            "--image",
            "permitio/pdp-v2:next",
            "--github-output",
            str(gh_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith(fmt.MARKER)
    assert "parse_ok=false" in gh_out.read_text()


def _format_cli(
    report: Path, script: Path = SCRIPTS / "format_scan_report.py", extra: tuple[str, ...] = ()
) -> tuple[dict[str, str], str]:
    """Run the gate's formatter on a Trivy report alone; return its outputs and the comment body."""
    gh_out, body = report.parent / "gh_output", report.parent / "body.md"
    result = subprocess.run(
        [
            sys.executable,
            str(script),
            "--trivy",
            str(report),
            "--image",
            "permitio/pdp-v2:next",
            "--out",
            str(body),
            "--github-output",
            str(gh_out),
            *extra,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    outputs = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines())
    return outputs, body.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("payload", "outputs", "headline"),
    [
        pytest.param(
            _realistic_trivy(
                _realistic_vuln("CVE-2026-1", "CRITICAL"), _realistic_vuln("CVE-2026-2", "HIGH")
            ),
            {"critical": "1", "high": "1", "total": "2", "parse_ok": "true"},
            ":x: **1 CRITICAL / 1 HIGH** finding(s) after waivers.",
            id="findings",
        ),
        pytest.param(
            _realistic_trivy(),
            {"critical": "0", "high": "0", "total": "0", "parse_ok": "true"},
            ":white_check_mark: **No CRITICAL or HIGH findings** after waivers.",
            id="targets-with-nothing-to-list",
        ),
    ],
)
def test_gate_reads_a_real_trivy_report_layout(tmp_path, payload, outputs, headline):
    gate, body = _format_cli(_write(tmp_path / "trivy.json", payload))
    assert gate == outputs
    assert f"\n{headline}\n" in body
    assert "Trivy report unavailable" not in body


def test_gate_fails_closed_on_a_real_report_that_scanned_no_os_packages(
    tmp_path: Path,
) -> None:
    """The gate reports a real report with no `Results` as unavailable, never clean."""
    # What Trivy writes when it found no target to read: no `Results` at all, and exit code 0.
    outputs, body = _format_cli(_write(tmp_path / "trivy.json", _realistic_trivy(results=False)))
    assert outputs["parse_ok"] == "false"
    assert ":x: **Trivy report unavailable.** Trivy scanned no OS packages" in body
    assert ":white_check_mark:" not in body


@pytest.mark.parametrize(
    ("extra", "parse_ok"),
    [
        pytest.param(("--require-class", "lang-pkgs"), "true", id="lang-pkgs-required"),
        pytest.param((), "false", id="os-pkgs-by-default"),
    ],
)
def test_gate_cli_requires_the_class_it_is_given(
    tmp_path: Path, extra: tuple[str, ...], parse_ok: str
) -> None:
    """The gate requires an os-pkgs result unless `--require-class` names another class."""
    lockfile = {
        "SchemaVersion": 2,
        "Results": [{"Target": "uv.lock", "Class": "lang-pkgs", "Type": "uv"}],
    }
    outputs, _ = _format_cli(_write(tmp_path / "trivy-fs.json", lockfile), extra=extra)
    assert outputs["parse_ok"] == parse_ok


@pytest.mark.parametrize(("payload", "what"), NOT_TRIVY_LAYOUTS)
def test_gate_fails_closed_on_a_report_not_laid_out_as_trivys(tmp_path, payload, what):
    outputs, body = _format_cli(_write(tmp_path / "trivy.json", payload))
    assert outputs["parse_ok"] == "false"
    assert body.startswith(fmt.MARKER + "\n")
    assert (
        ":x: **Scan report could not be parsed - treat this as a FAILURE, not as clean.**" in body
    )
    assert f":x: **Trivy report unavailable.** {tmp_path / 'trivy.json'}" in body
    assert what in body
    assert ":white_check_mark:" not in body


@pytest.mark.parametrize(("payload", "what"), NOT_TRIVY_LAYOUTS)
def test_collect_trivy_never_skips_what_does_not_fit(payload, what):
    # The CLI refuses these before collect_trivy() sees them; a direct caller gets the same answer.
    with pytest.raises(fmt.load_classifier().ReportUnreadableError, match=what):
        fmt.collect_trivy(payload)


@pytest.mark.parametrize(
    ("classifier_source", "why"),
    [
        pytest.param(None, "FileNotFoundError", id="missing"),
        pytest.param("def broken(:\n", "SyntaxError", id="broken"),
    ],
)
def test_gate_fails_closed_with_its_comment_when_the_classifier_does_not_load(
    tmp_path, classifier_source, why
):
    # The comment step runs only when the formatter succeeds, so failing to load the classifier
    # has to surface as parse_ok=false and a red body, not as a crash.
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    shutil.copy(SCRIPTS / "format_scan_report.py", scripts)
    if classifier_source is not None:
        (scripts / "classify_image_cves.py").write_text(classifier_source, encoding="utf-8")
    report = _write(
        tmp_path / "trivy.json", _realistic_trivy(_realistic_vuln("CVE-2026-1", "CRITICAL"))
    )

    outputs, body = _format_cli(report, script=scripts / "format_scan_report.py")

    assert outputs["parse_ok"] == "false"
    assert body.startswith(fmt.MARKER + "\n")
    assert (
        ":x: **Scan report could not be parsed - treat this as a FAILURE, not as clean.**" in body
    )
    assert f"classify_image_cves.py, which checks the report's layout, did not load: {why}" in body


# --------------------------------------------------------------------------- classify_image_cves


def test_os_package_with_a_fix_is_rebuildable(tmp_path):
    report = _write(tmp_path / "t.json", _trivy(_vuln("CVE-2026-1", "CRITICAL")))
    findings = classifier.collect(report)
    assert [f["action"] for f in findings] == ["rebuild"]


def test_opa_build_go_module_forces_source(tmp_path: Path) -> None:
    """A fixable Go module in the OPA binary takes an OPA build fix, not a rebuild."""
    report = _write(
        tmp_path / "t.json",
        _trivy(
            _vuln("CVE-2026-2", "HIGH", pkg="golang.org/x/crypto", fixed="0.56.0"),
            target_type="gobinary",
        ),
    )
    findings = classifier.collect(report)
    assert findings[0]["action"] == "permit-opa"


@pytest.mark.parametrize(
    ("pkg", "shown"),
    [
        pytest.param(
            "github.com/containerd/containerd/v2",
            "github.com/containerd/containerd/v2",
            id="containerd",
        ),
        # Unescaped, the newline would end the step and start a forged "- Cut a release" one.
        pytest.param(
            "evil|mod`\n- Cut a release", "evil\\|mod' - Cut a release", id="hostile-name"
        ),
    ],
)
def test_a_go_module_in_the_opa_binary_says_to_move_the_opa_build_pin(
    tmp_path: Path, pkg: str, shown: str
) -> None:
    """A Go module in the OPA binary is fixed in the OPA build repo, then by a pin move."""
    # The image compiles the OPA build repo at the SHA tests.yml and release.yml pin. That repo
    # fixed CVE-2026-95839, but the image kept it until a PR here moved both pins (PER-19768).
    # The scan reads published tags, which can predate main's pin, so a release alone may clear it.
    vuln = _vuln("CVE-2026-9", pkg=pkg, fixed="2.2.10", installed="2.2.9")
    report = _write(tmp_path / "t.json", _trivy(vuln, target_type="gobinary"))
    body = classifier.render("latest", classifier.collect(report), "SOURCE")
    lines = body.splitlines()
    assert _headline(body) == (
        MIGHT_NOT
        + (
            "1 finding(s) are in Go modules linked into `/app/bin/opa`, which is built "
            "from the **OPA build repo** commit this repo's workflows pin - unless main's pin "
            "already carries the fix, it takes a `go.mod` bump in that repo, then a PR "
            "here moving the pin."
        )
    )
    assert (
        "- Need an OPA build repo `go.mod` bump and a pin move here, unless main's pin "
        "already has the fix: **1**"
    ) in lines
    assert (
        f"- For {shown}: a release clears each finding whose fix the OPA build repo's "
        "`go.mod` already carries at the commit `.github/workflows/tests.yml` pins, since "
        "the published image was built from an older pin. For the rest, bump the module in "
        "the OPA build repo's `go.mod` and merge that there, unless its main already has "
        "the bump. Then move the OPA build repo `ref:` pin in "
        "`.github/workflows/tests.yml` and `.github/workflows/release.yml` to a main "
        "commit of that repo that has the bump (the comment above that checkout in "
        "`tests.yml` says how), and cut a release once that PR merges. Without the pin "
        "move, a rebuild compiles the old `go.mod`."
    ) in lines
    assert not any(line.startswith("- Cut a release") for line in lines)


def test_go_stdlib_needs_the_golang_base_digest_to_move(tmp_path):
    # The golang build stage is digest-pinned, so a rebuild reuses the same toolchain.
    report = _write(
        tmp_path / "t.json",
        _trivy(_vuln("CVE-2026-3", "HIGH", pkg="stdlib", fixed="1.26.9"), target_type="gobinary"),
    )
    assert classifier.collect(report, pins=set())[0]["action"] == "base-digest"


# A uv.lock as main might hold it; "forked" is locked at two versions, one per resolution fork.
MAINS_LOCK = {
    "httpx": {"0.28.1"},
    "starlette": {"0.50.0"},
    "typing-extensions": {"4.14.0"},
    "forked": {"1.0", "2.0"},
}


@pytest.mark.parametrize(
    ("pkg", "installed", "fixed", "action"),
    [
        # Trivy's FixedVersion does not say which versions above it are still vulnerable, so
        # however main's uv.lock compares to it, a fixed Python package is never a rebuild.
        pytest.param("httpx", "0.28.1", "0.28.2", "lock", id="lock-holds-the-image-version"),
        pytest.param("httpx", "0.28.0", "9.9.9", "lock", id="lock-below-the-fix"),
        pytest.param("httpx", "0.28.0", "0.28.1", "lock", id="lock-at-the-fix"),
        pytest.param("httpx", "0.27.0", "0.27.5", "lock", id="lock-above-the-fix"),
        pytest.param(
            "httpx", "0.27.0", "0.27.2, 0.28.1", "lock", id="lock-at-one-of-several-fixes"
        ),
        pytest.param("forked", "0.1", "0.5", "lock", id="every-fork-above-the-fix"),
        pytest.param("httpx", "0.28.0", "not a version", "lock", id="unparsable-fix"),
        pytest.param(
            "Typing_Extensions", "4.13.0", "4.14.0", "lock", id="name-spelled-differently"
        ),
        pytest.param("not-locked", "1.0.0", "1.0.1", "lock", id="not-in-the-lock"),
        # An `==` pin makes the owner the pin, wherever main's pinned version stands.
        pytest.param("Starlette", "0.49.0", "0.51.0", "pinned", id="pin-below-the-fix"),
        pytest.param("starlette", "0.49.0", "0.50.0", "pinned", id="pin-at-the-fix"),
        pytest.param("starlette", "0.49.0", "0.49.1", "pinned", id="pin-above-the-fix"),
    ],
)
def test_a_fixed_python_package_is_lock_or_pinned_whatever_mains_lock_holds(
    tmp_path, pkg, installed, fixed, action
):
    report = _write(
        tmp_path / "t.json",
        _trivy(
            _vuln("CVE-2026-5", pkg=pkg, fixed=fixed, installed=installed), target_type="python-pkg"
        ),
    )
    assert classifier.collect(report, pins={"starlette"}, locked=MAINS_LOCK)[0]["action"] == action


def test_a_python_package_without_a_fix_still_needs_a_decision(tmp_path):
    report = _write(
        tmp_path / "t.json",
        _trivy(
            _vuln("CVE-2026-5", pkg="httpx", fixed="", installed="0.28.1"), target_type="python-pkg"
        ),
    )
    [finding] = classifier.collect(report, pins=set(), locked=MAINS_LOCK)
    assert finding["action"] == "no-fix"
    assert finding["lock_note"] == ""


def _upgrade(name: str) -> str:
    return f"run `uv lock --upgrade-package {name}`"


def _raise_pin(name: str) -> str:
    return f"raise the `==` pin for {name} in pyproject.toml and run `uv lock`"


def _maybe_note(held: str, judged: str, update: str) -> str:
    """The note for a lock that may carry the fix: whether it does is a human's call."""
    return (
        f"main's uv.lock has {held} - cutting a release clears each finding whose fix {judged}; "
        f"for the rest, {update}, then cut a release"
    )


def _held_note(held: str, update: str) -> str:
    """The note for a lock that still holds the version Trivy flagged: a release cannot clear it."""
    return (
        f"main's uv.lock still holds {held}, the version Trivy flagged - {update}, then cut "
        "a release"
    )


ONE_VERSION = "that version carries"
EVERY_VERSION = "every one of those versions carries"


@pytest.mark.parametrize(
    ("pkg", "action", "installed", "note"),
    [
        pytest.param(
            "httpx",
            "lock",
            "0.28.0",
            _maybe_note("httpx 0.28.1", ONE_VERSION, _upgrade("httpx")),
            id="lock-moved",
        ),
        # Trivy's spelling is looked up, and named, the way uv.lock normalises it.
        pytest.param(
            "Typing_Extensions",
            "lock",
            "4.13.0",
            _maybe_note("typing-extensions 4.14.0", ONE_VERSION, _upgrade("typing-extensions")),
            id="lock-moved-name-spelled-differently",
        ),
        pytest.param(
            "starlette",
            "pinned",
            "0.49.0",
            _maybe_note("starlette 0.50.0", ONE_VERSION, _raise_pin("starlette")),
            id="pin-moved",
        ),
        pytest.param(
            "forked",
            "lock",
            "3.0",
            _maybe_note("forked 1.0, 2.0", EVERY_VERSION, _upgrade("forked")),
            id="every-fork-moved",
        ),
        # One fork still holds the flagged version, the other may carry the fix.
        pytest.param(
            "forked",
            "lock",
            "1.0",
            _maybe_note("forked 1.0, 2.0", EVERY_VERSION, _upgrade("forked")),
            id="one-fork-holds-the-flagged-version",
        ),
        # Versions that may differ from main's are never read as the same one.
        pytest.param(
            "httpx",
            "lock",
            "0.28.1rc1",
            _maybe_note("httpx 0.28.1", ONE_VERSION, _upgrade("httpx")),
            id="pre-release",
        ),
        pytest.param(
            "httpx",
            "lock",
            "0.28.1+local",
            _maybe_note("httpx 0.28.1", ONE_VERSION, _upgrade("httpx")),
            id="local-version",
        ),
        pytest.param(
            "httpx",
            "lock",
            "?",
            _maybe_note("httpx 0.28.1", ONE_VERSION, _upgrade("httpx")),
            id="installed-version-unknown",
        ),
        # main's lock holds the version Trivy flagged, so a release would reinstall it.
        pytest.param(
            "httpx",
            "lock",
            "0.28.1",
            _held_note("httpx 0.28.1", _upgrade("httpx")),
            id="lock-holds-it",
        ),
        pytest.param(
            "Typing_Extensions",
            "lock",
            "4.14.0",
            _held_note("typing-extensions 4.14.0", _upgrade("typing-extensions")),
            id="lock-holds-it-name-spelled-differently",
        ),
        pytest.param(
            "httpx",
            "lock",
            "0.28.1.0",
            _held_note("httpx 0.28.1", _upgrade("httpx")),
            id="lock-holds-it-padded",
        ),
        pytest.param(
            "starlette",
            "pinned",
            "0.50.0",
            _held_note("starlette 0.50.0", _raise_pin("starlette")),
            id="pin-holds-it",
        ),
        pytest.param(
            "starlette",
            "pinned",
            "0.50",
            _held_note("starlette 0.50.0", _raise_pin("starlette")),
            id="pin-holds-it-unpadded",
        ),
    ],
)
def test_lock_note_names_mains_locked_version(pkg, action, installed, note):
    assert classifier.lock_note(pkg, action, MAINS_LOCK, installed=installed) == note


@pytest.mark.parametrize(
    ("locked", "installed", "held"),
    [
        pytest.param("0.28.1rc1", "0.28.1RC1", True, id="case"),
        pytest.param("0.28.1", " 0.28.1\n", True, id="surrounding-space"),
        pytest.param("0.28.1", "0.28.01", True, id="leading-zero-in-a-part"),
        pytest.param("1.0", "1.0.0", True, id="trailing-zero-part"),
        # Controls: a pre-release, or space inside the string, is never read as the same version.
        pytest.param("0.28.1rc1", "0.28.1rc2", False, id="other-pre-release"),
        pytest.param("0.28.1", "0.28 .1", False, id="inner-space"),
        pytest.param("0.28.10", "0.28.1", False, id="trailing-zero-digit"),
    ],
)
def test_lock_still_flagged_matches_versions_that_are_certainly_the_same(locked, installed, held):
    assert (
        classifier.lock_still_flagged("httpx", "lock", {"httpx": {locked}}, installed=installed)
        is held
    )


@pytest.mark.parametrize(
    ("pkg", "action"),
    [
        # Not in main's lock: say nothing about the lock at all.
        ("not-locked", "lock"),
        ("not-locked", "pinned"),
        # In main's lock, at the version the image has, but not a finding the lock decides.
        ("httpx", "rebuild"),
        ("httpx", "no-fix"),
        ("httpx", "permit-opa"),
    ],
)
def test_lock_note_is_empty_when_mains_lock_has_nothing_to_say(pkg, action):
    assert classifier.lock_note(pkg, action, MAINS_LOCK, installed="0.28.1") == ""


def test_collect_reads_non_string_report_fields_as_text(tmp_path):
    numbers = {
        "VulnerabilityID": 2026,
        "PkgName": 7,
        "InstalledVersion": 1,
        "FixedVersion": [2],
        "Title": 404,
    }
    httpx = _vuln("CVE-2026-5", pkg="httpx", fixed=0.29, installed=28) | {"Severity": 7}
    report = _write(tmp_path / "t.json", _trivy(numbers, httpx, target_type="python-pkg"))

    findings = classifier.collect(report, pins=set(), locked=MAINS_LOCK)

    rows = {
        f["cve"]: {k: f[k] for k in ("pkg", "severity", "installed", "fixed", "title", "action")}
        for f in findings
    }
    assert rows == {
        "2026": {
            "pkg": "7",
            "severity": "UNKNOWN",
            "installed": "1",
            "fixed": "[2]",
            "title": "404",
            "action": "lock",
        },
        "CVE-2026-5": {
            "pkg": "httpx",
            "severity": "7",
            "installed": "28",
            "fixed": "0.29",
            "title": "something",
            "action": "lock",
        },
    }
    assert "main's uv.lock has httpx 0.28.1" in classifier.render("latest", findings, "SOURCE")


def test_locked_versions_reads_every_package_by_normalised_name(tmp_path):
    lock = _write(
        tmp_path / "uv.lock",
        "version = 1\n"
        "[[package]]\n"
        'name = "typing-extensions"\n'
        'version = "4.14.0"\n'
        "[[package]]\n"
        'name = "Foo_Bar"\n'
        'version = "1.0"\n'
        "[[package]]\n"
        'name = "foo-bar"\n'
        'version = "2.0"\n',
    )
    assert classifier.locked_versions(lock) == {
        "typing-extensions": {"4.14.0"},
        "foo-bar": {"1.0", "2.0"},
    }


def test_pins_and_lock_default_to_the_repo_files_from_any_working_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert "websockets" in classifier.exact_pins()
    assert classifier.locked_versions()["websockets"]


@pytest.mark.parametrize(
    ("requirement", "pins"),
    [
        ("foo==1.0", {"foo"}),
        ("foo == 1.0", {"foo"}),
        ("foo[extra]==1.0", {"foo"}),
        ("foo [extra] == 1.0", {"foo"}),
        ("Foo.Bar==1.0 ; python_version >= '3.13'", {"foo-bar"}),
        ("foo>=1.0", set()),
        ("foo~=1.0", set()),
    ],
)
def test_exact_pins_follows_pep_508_spacing(tmp_path, requirement, pins):
    pyproject = _write(
        tmp_path / "pyproject.toml", f"[project]\ndependencies = [{json.dumps(requirement)}]\n"
    )
    assert classifier.exact_pins(pyproject) == pins


def test_exact_pins_reads_dependencies_and_uv_overrides(tmp_path):
    pyproject = _write(
        tmp_path / "pyproject.toml",
        (
            "[project]\n"
            'dependencies = ["starlette==0.50.0", "ddtrace[opentracing]==3.19.8", "httpx>=0.27",\n'
            '  # "pydantic==2",\n'
            "]\n"
            "[dependency-groups]\n"
            'dev = ["pytest==8.0.0"]\n'
            "[tool.uv]\n"
            'override-dependencies = ["aiofiles==24.1.0",\n'
            '  { package = { name = "opal-common", version = "0.9.6" }, dependencies = '
            '["wrapt==2.0.0", "x>=1"] },\n'
            "]\n"
        ),
    )
    assert classifier.exact_pins(pyproject) == {"starlette", "ddtrace", "aiofiles", "wrapt"}


def test_exact_pins_reads_the_repo_pyproject():
    pins = classifier.exact_pins(REPO_ROOT / "pyproject.toml")
    assert {"websockets", "aiofiles"} <= pins
    # ddtrace and starlette were pinned exactly to bind their waivers, until PER-17853 and PER-16197
    # replaced the pins with floors that carry the fixes.
    assert "fastapi" not in pins
    assert "ddtrace" not in pins
    assert "starlette" not in pins


def test_classifier_table_cells_survive_hostile_scanner_text(tmp_path):
    report = _write(
        tmp_path / "t.json",
        _trivy(_vuln("CVE-2026-7|x", "HIGH", pkg="evil|pkg`\nrow", fixed="1|2")),
    )
    body = classifier.render("next", classifier.collect(report, pins=set()), "REBUILD")
    row = next(line for line in body.splitlines() if "evil" in line)
    assert row.count(" | ") == 5  # still exactly six cells
    assert "](https://" not in row  # a malformed id is not turned into a link


def test_finding_without_a_fix_needs_a_decision(tmp_path):
    report = _write(tmp_path / "t.json", _trivy(_vuln("CVE-2026-4", "HIGH", fixed="")))
    assert classifier.collect(report)[0]["action"] == "no-fix"


def test_severity_breakdown_counts_each_severity_not_just_critical():
    findings = [
        {"severity": "CRITICAL"},
        {"severity": "HIGH"},
        {"severity": "HIGH"},
        {"severity": "MEDIUM"},
    ]
    assert classifier.severity_breakdown(findings) == "1 CRITICAL, 2 HIGH, 1 MEDIUM"


def test_render_reports_medium_findings_as_medium(tmp_path):
    report = _write(
        tmp_path / "t.json",
        _trivy(_vuln("CVE-2026-1", "CRITICAL"), _vuln("CVE-2026-9", "MEDIUM", pkg="busybox")),
    )
    findings = classifier.collect(report)
    body = classifier.render("latest", findings, "REBUILD")
    assert "1 CRITICAL, 1 MEDIUM" in body


@pytest.mark.parametrize("payload", ["", "not json at all", '{"Results": ['])
def test_classifier_refuses_to_call_an_unreadable_report_clean(tmp_path, payload):
    report = _write(tmp_path / "trivy.json", payload)
    with pytest.raises(classifier.ReportUnreadableError):
        classifier.collect(report)


@pytest.mark.parametrize(("payload", "what"), NOT_TRIVY_LAYOUTS)
def test_classifier_refuses_a_report_that_is_not_shaped_like_trivys(tmp_path, payload, what):
    report = _write(tmp_path / "trivy.json", payload)
    with pytest.raises(classifier.ReportUnreadableError, match=what):
        classifier.collect(report, pins=set(), locked={})


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"SchemaVersion": 2, "Results": [OS_RESULT]}, id="no-vulnerabilities"),
        pytest.param(
            {"SchemaVersion": 2, "Results": [OS_RESULT | {"Vulnerabilities": None}]},
            id="null-vulnerabilities",
        ),
    ],
)
def test_a_report_with_nothing_to_list_is_clean(tmp_path, payload):
    # Trivy leaves out `Vulnerabilities` on a target with no findings; that is not a malformed
    # report.
    report = _write(tmp_path / "trivy.json", payload)
    assert classifier.collect(report, pins=set(), locked={}) == []


@pytest.mark.parametrize(
    "payload",
    [
        pytest.param({"SchemaVersion": 2}, id="no-results"),
        pytest.param({"SchemaVersion": 2, "Results": None}, id="null-results"),
        pytest.param(
            {"SchemaVersion": 2, "Results": [{"Target": "app/bin/opa", "Class": "lang-pkgs"}]},
            id="language-packages-only",
        ),
    ],
)
def test_classifier_refuses_a_report_that_scanned_no_os_packages(
    tmp_path: Path, payload: dict[str, object]
) -> None:
    """The classifier refuses a report without an os-pkgs result instead of finding none."""
    # Trivy leaves out `Results`, and exits 0, when it read nothing in the image.
    report = _write(tmp_path / "trivy.json", payload)
    with pytest.raises(classifier.ReportUnreadableError, match="Trivy scanned no OS packages"):
        classifier.collect(report, pins=set(), locked={})


def test_classifier_cli_reports_a_scan_of_no_os_packages_as_failed(tmp_path: Path) -> None:
    """The classifier CLI reports a scan of no OS packages as failed, never clean."""
    report = _write(tmp_path / "trivy.json", {"SchemaVersion": 2, "Results": None})
    summary = tmp_path / "summary.md"
    result = _classify_cli(report, summary)
    assert result.returncode == classifier.EXIT_UNREADABLE_REPORT
    assert "Trivy scanned no OS packages" in result.stderr
    assert summary.read_text().startswith("## `permitio/pdp-v2:latest` - SCAN FAILED\n")
    assert "CLEAN" not in result.stdout


@pytest.mark.parametrize(
    ("payload", "what"),
    [
        pytest.param({}, "it has no `SchemaVersion`", id="empty-object"),
        pytest.param(TRIVY_SARIF, "it has no `SchemaVersion`", id="sarif"),
        pytest.param(
            {"SchemaVersion": 2, "Results": ["img"]},
            "a `Results` entry is a JSON str",
            id="result-entry",
        ),
    ],
)
def test_classifier_cli_fails_loudly_on_a_report_that_is_not_shaped_like_trivys(
    tmp_path, payload, what
):
    report = _write(tmp_path / "trivy.json", payload)
    summary = tmp_path / "summary.md"
    result = _classify_cli(report, summary)
    assert result.returncode == classifier.EXIT_UNREADABLE_REPORT
    assert "Traceback" not in result.stderr
    assert what in result.stderr
    assert summary.read_text().startswith("## `permitio/pdp-v2:latest` - SCAN FAILED\n")
    assert "CLEAN" not in result.stdout


def _python_report(tmp_path, *cves, pkg="httpx", fixed="0.28.1", installed="0.28.0"):
    vulns = [_vuln(cve, pkg=pkg, fixed=fixed, installed=installed) for cve in cves]
    return _write(tmp_path / "t.json", _trivy(*vulns, target_type="python-pkg"))


def _headline(body: str) -> str:
    return next(line for line in body.splitlines() if line.startswith("**A rebuild alone"))


MIGHT_NOT = "**A rebuild alone might not clear this image.** "
WILL_NOT = "**A rebuild alone will NOT clear this image.** "


def test_a_lock_only_report_names_uv_lock_and_mains_locked_version_once_per_package(tmp_path):
    # main's lock moved past the image's version to the fix, and the finding is still the lock's to
    # settle.
    report = _python_report(tmp_path, "CVE-2026-6", "CVE-2026-7")
    findings = classifier.collect(report, pins=set(), locked={"httpx": {"0.28.1"}})
    body = classifier.render("latest", findings, "SOURCE")
    rows = [line for line in body.splitlines() if "`httpx`" in line]
    assert len(rows) == 2
    assert all(row.endswith("| **uv.lock** |") for row in rows)
    assert _headline(body).startswith(
        MIGHT_NOT + "2 finding(s) are in Python packages, which a rebuild installs"
    )
    assert "- Need a uv.lock update, unless main's lock already has the fix: **2**" in body
    assert "- Cleared by rebuilding this repo: **0**" in body
    assert body.count("- " + _maybe_note("httpx 0.28.1", ONE_VERSION, _upgrade("httpx")) + ".") == 1
    assert "still holds" not in body
    assert "Update httpx in uv.lock" not in body


@pytest.mark.parametrize(
    ("pins", "owner", "update"),
    [
        pytest.param(set(), "| **uv.lock** |", _upgrade("httpx"), id="lock"),
        pytest.param({"httpx"}, "| **pyproject.toml pin** |", _raise_pin("httpx"), id="pinned"),
    ],
)
def test_a_lock_still_holding_the_flagged_version_will_not_clear_on_a_rebuild(
    tmp_path, pins, owner, update
):
    # The usual case when scanning `latest`: main's lock has not moved since the image was built.
    report = _python_report(
        tmp_path, "CVE-2026-6", "CVE-2026-7", fixed="0.28.2", installed="0.28.1"
    )
    findings = classifier.collect(report, pins=pins, locked={"httpx": {"0.28.1"}})
    body = classifier.render("latest", findings, "SOURCE")
    assert all(row.endswith(owner) for row in body.splitlines() if "`httpx`" in row)
    assert _headline(body) == (
        WILL_NOT
        + (
            "2 finding(s) are in Python packages whose flagged version main's uv.lock "
            "still holds, so a release reinstalls it - the lock, or the `==` pin in "
            "pyproject.toml, has to move first."
        )
    )
    assert body.count("- " + _held_note("httpx 0.28.1", update) + ".") == 1
    assert "main's uv.lock has" not in body


def test_a_fork_still_holding_the_flagged_version_leaves_the_call_to_a_human(tmp_path):
    # The other fork may be the one the image installs next time, and may carry the fix.
    report = _python_report(tmp_path, "CVE-2026-6", fixed="0.28.2", installed="0.28.1")
    findings = classifier.collect(report, pins=set(), locked={"httpx": {"0.28.1", "0.29.0"}})
    body = classifier.render("latest", findings, "SOURCE")
    assert _headline(body).startswith(
        MIGHT_NOT + "1 finding(s) are in Python packages, which a rebuild installs"
    )
    assert (
        "- " + _maybe_note("httpx 0.28.1, 0.29.0", EVERY_VERSION, _upgrade("httpx")) + "." in body
    )
    assert "still holds" not in body


def test_each_finding_gets_the_note_for_its_own_installed_version(tmp_path):
    # anyio's lock moved on; httpx's did not. The httpx finding alone settles the headline.
    vulns = [
        _vuln("CVE-2026-6", pkg="httpx", fixed="0.28.2", installed="0.28.1"),
        _vuln("CVE-2026-7", pkg="anyio", fixed="4.9.0", installed="4.8.0"),
    ]
    report = _write(tmp_path / "t.json", _trivy(*vulns, target_type="python-pkg"))
    findings = classifier.collect(
        report, pins=set(), locked={"httpx": {"0.28.1"}, "anyio": {"4.9.0"}}
    )
    body = classifier.render("latest", findings, "SOURCE")
    assert _headline(body) == (
        WILL_NOT
        + (
            "1 finding(s) are in Python packages whose flagged version main's uv.lock "
            "still holds, so a release reinstalls it - the lock, or the `==` pin in "
            "pyproject.toml, has to move first; 1 finding(s) are in Python packages, which "
            "a rebuild installs from main's uv.lock as it is - unless main's locked "
            "version carries the fix, the lock has to be updated (Next step names each "
            "locked version)."
        )
    )
    assert "- " + _held_note("httpx 0.28.1", _upgrade("httpx")) + "." in body
    assert "- " + _maybe_note("anyio 4.9.0", ONE_VERSION, _upgrade("anyio")) + "." in body


@pytest.mark.parametrize(
    ("pins", "locked", "step"),
    [
        pytest.param(
            set(),
            {},
            (
                "- Update httpx in uv.lock (merge Dependabot's `uv` PR, or `uv lock "
                "--upgrade-package NAME`), then cut a release."
            ),
            id="lock",
        ),
        pytest.param(
            {"httpx"},
            {},
            (
                "- Raise the `==` pin for httpx in pyproject.toml and run `uv lock` (or "
                "waive it with a reachability argument)."
            ),
            id="pinned",
        ),
    ],
)
def test_a_package_mains_lock_does_not_hold_gets_no_word_about_the_lock(
    tmp_path, pins, locked, step
):
    findings = classifier.collect(_python_report(tmp_path, "CVE-2026-6"), pins=pins, locked=locked)
    body = classifier.render("latest", findings, "SOURCE")
    assert step in body
    assert "main's uv.lock has" not in body


def test_a_pinned_report_names_mains_pinned_version(tmp_path):
    report = _python_report(tmp_path, "CVE-2026-6", pkg="starlette", fixed="0.50.0")
    findings = classifier.collect(report, pins={"starlette"}, locked={"starlette": {"0.50.0"}})
    body = classifier.render("latest", findings, "SOURCE")
    row = next(line for line in body.splitlines() if "`starlette`" in line)
    assert row.endswith("| **pyproject.toml pin** |")
    assert _headline(body).startswith(
        MIGHT_NOT + "1 finding(s) are in Python packages pinned with `==`"
    )
    assert (
        "- " + _maybe_note("starlette 0.50.0", ONE_VERSION, _raise_pin("starlette")) + "." in body
    )
    assert "Raise the `==` pin" not in body


@pytest.mark.parametrize(
    ("result_type", "vuln", "certainly", "part"),
    [
        pytest.param(
            "alpine",
            _vuln("CVE-2026-8", pkg="busybox", fixed=""),
            WILL_NOT,
            "1 finding(s) have **no upstream fix at all**",
            id="no-fix",
        ),
        pytest.param(
            "gobinary",
            _vuln("CVE-2026-8", pkg="stdlib", fixed="1.26.9"),
            WILL_NOT,
            "1 finding(s) are in the Go stdlib",
            id="base-digest",
        ),
        # main's pin for the OPA build repo may already carry the fix, which the classifier
        # cannot see.
        pytest.param(
            "gobinary",
            _vuln("CVE-2026-8", pkg="golang.org/x/net", fixed="0.41.0"),
            MIGHT_NOT,
            "1 finding(s) are in Go modules linked into `/app/bin/opa`",
            id="permit-opa",
        ),
        pytest.param(
            "python-pkg",
            _vuln("CVE-2026-8", pkg="anyio", fixed="4.9.0", installed="4.8.0"),
            WILL_NOT,
            "1 finding(s) are in Python packages whose flagged version main's uv.lock still holds",
            id="lock-still-flagged",
        ),
        pytest.param(
            "python-pkg",
            _vuln("CVE-2026-8", pkg="starlette", fixed="0.51.0", installed="0.50.0"),
            WILL_NOT,
            "1 finding(s) are in Python packages whose flagged version main's uv.lock still holds",
            id="pin-still-flagged",
        ),
        # Control: a second Python finding whose lock moved on leaves the call open.
        pytest.param(
            "python-pkg",
            _vuln("CVE-2026-8", pkg="anyio", fixed="4.9.0", installed="4.7.0"),
            MIGHT_NOT,
            "2 finding(s) are in Python packages, which a rebuild installs",
            id="lock-moved",
        ),
    ],
)
def test_a_finding_a_rebuild_cannot_clear_outranks_the_python_maybe(
    tmp_path, result_type, vuln, certainly, part
):
    maybe = _vuln("CVE-2026-6", pkg="httpx", fixed="0.28.2", installed="0.28.0")
    report = _write(
        tmp_path / "t.json",
        {
            "SchemaVersion": 2,
            "Results": [
                OS_RESULT,
                {"Target": "py", "Type": "python-pkg", "Vulnerabilities": [maybe]},
                {"Target": "other", "Type": result_type, "Vulnerabilities": [vuln]},
            ],
        },
    )
    locked = {"httpx": {"0.28.1"}, "anyio": {"4.8.0"}, "starlette": {"0.50.0"}}
    body = classifier.render(
        "latest", classifier.collect(report, pins={"starlette"}, locked=locked), "SOURCE"
    )
    headline = _headline(body)
    assert headline.startswith(certainly)
    assert part in headline
    assert (
        "finding(s) are in Python packages, which a rebuild installs from main's uv.lock as it is"
        in headline
    )


def _classify_cli(report: Path, summary: Path) -> subprocess.CompletedProcess[str]:
    """Run the classifier the way the scheduled scan does, from a directory outside the repo."""
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "classify_image_cves.py"),
            "--report",
            str(report),
            "--tag",
            "latest",
            "--summary",
            str(summary),
        ],
        capture_output=True,
        text=True,
        cwd=report.parent,
        check=False,
    )


def test_classifier_cli_fails_loudly_on_a_zero_byte_report(tmp_path):
    report = _write(tmp_path / "trivy.json", "")
    summary = tmp_path / "summary.md"
    result = _classify_cli(report, summary)
    assert result.returncode == classifier.EXIT_UNREADABLE_REPORT
    assert "::error::" in result.stdout
    assert "is empty" in result.stderr
    assert summary.read_text().startswith("## `permitio/pdp-v2:latest` - SCAN FAILED\n")
    assert "has NOT been cleared" in summary.read_text()


def test_classifier_cli_reports_a_verdict_and_exits_zero(tmp_path):
    report = _write(
        tmp_path / "trivy.json",
        _trivy(_vuln("CVE-2026-1", "CRITICAL"), _vuln("CVE-2026-4", "HIGH", fixed="")),
    )
    summary = tmp_path / "summary.md"
    result = _classify_cli(report, summary)
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("## `permitio/pdp-v2:latest` - SOURCE\n")
    assert "- Findings: **2** (1 CRITICAL, 1 HIGH)" in result.stdout
    assert summary.read_text() == result.stdout


[HTTPX_IN_MAINS_LOCK] = classifier.locked_versions()["httpx"]
HTTPX_MAYBE = _maybe_note(f"httpx {HTTPX_IN_MAINS_LOCK}", ONE_VERSION, _upgrade("httpx"))
HTTPX_HELD = _held_note(f"httpx {HTTPX_IN_MAINS_LOCK}", _upgrade("httpx"))


@pytest.mark.parametrize(
    ("installed", "fixed", "note", "certainly"),
    [
        pytest.param(
            HTTPX_IN_MAINS_LOCK, "99.0.0", HTTPX_HELD, WILL_NOT, id="lock-holds-the-image-version"
        ),
        pytest.param("0.0.1", "99.0.0", HTTPX_MAYBE, MIGHT_NOT, id="lock-below-the-fix"),
        pytest.param("0.0.1", HTTPX_IN_MAINS_LOCK, HTTPX_MAYBE, MIGHT_NOT, id="lock-at-the-fix"),
        pytest.param("0.0.1", "0.0.2", HTTPX_MAYBE, MIGHT_NOT, id="lock-above-the-fix"),
    ],
)
def test_classifier_cli_never_calls_a_python_finding_a_rebuild(
    tmp_path, installed, fixed, note, certainly
):
    report = _write(
        tmp_path / "trivy.json",
        _trivy(
            _vuln("CVE-2026-6", pkg="httpx", fixed=fixed, installed=installed),
            target_type="python-pkg",
        ),
    )
    result = _classify_cli(report, tmp_path / "summary.md")
    assert result.returncode == 0, result.stderr
    assert result.stdout.startswith("## `permitio/pdp-v2:latest` - SOURCE\n")
    row = next(line for line in result.stdout.splitlines() if "`httpx`" in line)
    assert row.endswith("| **uv.lock** |")
    assert _headline(result.stdout).startswith(certainly)
    assert f"- {note}." in result.stdout


# --------------------------------------------------------------------------- check_waiver_parity


DEPENDENCY_REVIEW_STEP = "actions/dependency-review-action@a1d282b36b6f3519aa1f3fc636f609c47dddb294"
GHSA_1 = "GHSA-aaaa-bbbb-cccc"
GHSA_2 = "GHSA-dddd-eeee-ffff"


def _review_workflow(
    allow_ghsas: str | None = None, *, steps: int = 1, extra: dict[str, str] | None = None
) -> str:
    """A workflow with `steps` dependency-review steps, each allowing `allow_ghsas`."""
    inputs = {"fail-on-severity": "high"} | (extra or {})
    if allow_ghsas is not None:
        inputs["allow-ghsas"] = allow_ghsas
    step = {"name": "Review dependency changes", "uses": DEPENDENCY_REVIEW_STEP, "with": inputs}
    return cast(
        "str",
        yaml.safe_dump(
            {"jobs": {"dependency-review": {"steps": [{"run": "true"}] + [step] * steps}}}
        ),
    )


def _waiver_tree(
    tmp_path: Path,
    expires: str = "2030-01-01",
    *,
    statement: str | None = "not reachable",
    ghsa: str | None = None,
    allow_ghsas: str | None = None,
) -> Path:
    """A minimal repo tree with one waiver in both image files and the workflow beside them.

    The real waiver files are checked by the pre-commit hook. The unit tests use their
    own, so they never fail because a real waiver expired or was removed.
    """
    entry = {"id": "CVE-2026-1", "expired_at": date.fromisoformat(expires)}
    if statement is not None:
        entry["statement"] = statement
    if ghsa is not None:
        entry["ghsa"] = ghsa
    _write(tmp_path / parity.TRIVYIGNORE, yaml.safe_dump({"vulnerabilities": [entry]}))
    (tmp_path / parity.VEX).parent.mkdir(parents=True)
    _write(tmp_path / parity.VEX, {"statements": [{"vulnerability": {"name": "CVE-2026-1"}}]})
    (tmp_path / parity.WORKFLOW).parent.mkdir(parents=True)
    _write(tmp_path / parity.WORKFLOW, _review_workflow(allow_ghsas))
    return tmp_path


def _cargo_audit(tmp_path: Path, ignore_lines: list[str]) -> Path:
    """Write a `.cargo/audit.toml` whose `ignore` list holds `ignore_lines` verbatim."""
    (tmp_path / parity.CARGO_AUDIT).parent.mkdir(parents=True, exist_ok=True)
    body = "".join(f"    {line}\n" for line in ignore_lines)
    return _write(tmp_path / parity.CARGO_AUDIT, f"[advisories]\nignore = [\n{body}]\n")


def _run_parity(*args):
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "check_waiver_parity.py"), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _waiver(
    waived_id: str,
    expires: date | None,
    reason: str = "not reachable",
    where: Path = parity.TRIVYIGNORE,
) -> "Waiver":
    return cast("Waiver", parity.Waiver(id=waived_id, where=where, reason=reason, expires=expires))


def test_parity_cli_passes_on_matching_files(tmp_path):
    root = _waiver_tree(tmp_path, ghsa=GHSA_1, allow_ghsas=GHSA_1)
    _cargo_audit(root, ['"RUSTSEC-2026-0001",  # needs feature x; expires 2030-01-01'])
    result = _run_parity("--root", str(root), "--today", "2026-10-01")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.startswith(
        "Waivers OK: 1 CVE(s) in both .trivyignore.yaml and .docker/scout/pdp-v2.vex.json, "
        "1 GHSA(s) allowed in .github/workflows/tests.yml, 1 advisory(ies) ignored in "
        ".cargo/audit.toml"
    )


def test_parity_cli_fails_once_a_waiver_has_expired(tmp_path):
    root = _waiver_tree(tmp_path, expires="2026-09-30")
    result = _run_parity("--root", str(root), "--today", "2026-10-01")
    assert result.returncode == 1
    assert "CVE-2026-1" in result.stdout
    assert "expired on 2026-09-30" in result.stdout


@pytest.mark.parametrize(
    ("tree", "needle"),
    [
        pytest.param(
            {"allow_ghsas": GHSA_1},
            f"{GHSA_1} is allowed by the dependency-review step's `allow-ghsas`",
            id="allowed-ghsa-without-a-trivy-entry",
        ),
        pytest.param(
            {"ghsa": GHSA_1},
            f"CVE-2026-1 in .trivyignore.yaml names {GHSA_1}, but the dependency-review step",
            id="trivy-ghsa-not-allowed",
        ),
        pytest.param(
            {"statement": None},
            "CVE-2026-1 in .trivyignore.yaml has no reason",
            id="trivy-entry-without-a-statement",
        ),
    ],
)
def test_parity_cli_fails_when_the_surfaces_disagree(
    tmp_path: Path, tree: dict[str, Any], needle: str
) -> None:
    """The parity CLI fails on each way the Trivy waivers and allowed GHSAs disagree."""
    root = _waiver_tree(tmp_path, **tree)
    result = _run_parity("--root", str(root), "--today", "2026-10-01")
    assert result.returncode == 1
    assert result.stdout.startswith("Waiver check failed (1 problem(s)):")
    assert needle in result.stdout


def test_parity_cli_fails_on_a_cargo_ignore_without_a_reason_and_an_expiry(
    tmp_path: Path,
) -> None:
    """A cargo audit ignore without a reason and an expiry fails the parity CLI."""
    root = _waiver_tree(tmp_path)
    _cargo_audit(root, ['"RUSTSEC-2026-0001",'])
    result = _run_parity("--root", str(root), "--today", "2026-10-01")
    assert result.returncode == 1
    assert (
        "RUSTSEC-2026-0001 in .cargo/audit.toml has no reason and no expiry date" in result.stdout
    )
    assert "`# <reason>; expires YYYY-MM-DD`" in result.stdout


def test_warn_days_prints_one_line_and_still_exits_zero(tmp_path):
    root = _waiver_tree(tmp_path)
    result = _run_parity("--root", str(root), "--today", "2026-10-01", "--warn-days", "36500")
    assert result.returncode == 0, result.stdout + result.stderr
    assert (
        "1 waiver(s) expire within 36500 days: CVE-2026-1 in .trivyignore.yaml (2030-01-01)"
        in result.stdout
    )
    assert len(result.stdout.strip().splitlines()) == 1


def test_warn_days_counts_cargo_ignores_too(tmp_path: Path) -> None:
    """`--warn-days` also lists the cargo audit ignores that expire inside the window."""
    root = _waiver_tree(tmp_path, expires="2030-01-01")
    _cargo_audit(root, ['"RUSTSEC-2026-0001",  # needs feature x; expires 2026-10-20'])
    result = _run_parity("--root", str(root), "--today", "2026-10-01", "--warn-days", "30")
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip() == (
        "1 waiver(s) expire within 30 days: RUSTSEC-2026-0001 in .cargo/audit.toml (2026-10-20)"
    )


def test_json_lists_every_waiver_and_those_expiring_soon(tmp_path: Path) -> None:
    """`--json` writes each waiver, and the ones inside the window with their days left."""
    root = _waiver_tree(tmp_path, expires="2030-01-01")
    _cargo_audit(root, ['"RUSTSEC-2026-0001",  # needs feature x; expires 2026-10-20'])
    out = tmp_path / "waivers.json"
    result = _run_parity(
        "--root", str(root), "--today", "2026-10-01", "--warn-days", "30", "--json", str(out)
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert json.loads(out.read_text(encoding="utf-8")) == {
        "waivers": [
            {
                "id": "RUSTSEC-2026-0001",
                "where": ".cargo/audit.toml",
                "expires": "2026-10-20",
                "accepted": True,
                "reason": "needs feature x",
            },
            {
                "id": "CVE-2026-1",
                "where": ".trivyignore.yaml",
                "expires": "2030-01-01",
                "accepted": True,
                "reason": "not reachable",
            },
        ],
        "errors": [],
        "expiring": [
            {
                "id": "RUSTSEC-2026-0001",
                "where": ".cargo/audit.toml",
                "expires": "2026-10-20",
                "days": 19,
            }
        ],
        "warn_days": 30,
    }


def test_json_carries_the_problems_and_still_exits_zero(tmp_path: Path) -> None:
    """With `--json`, an expired waiver is written as a problem for Slack, not an exit code."""
    root = _waiver_tree(tmp_path, expires="2026-09-01")
    out = tmp_path / "waivers.json"
    result = _run_parity("--root", str(root), "--today", "2026-10-01", "--json", str(out))
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(out.read_text(encoding="utf-8"))
    [error] = report["errors"]
    assert "CVE-2026-1" in error
    [waiver] = report["waivers"]
    assert (waiver["accepted"], waiver["reason"]) == (False, "not reachable")
    assert report["expiring"] == []
    assert report["warn_days"] == 0


def test_json_accepts_only_the_waivers_no_problem_is_about(tmp_path: Path) -> None:
    """`--json` accepts a waiver only when no problem is about it, whatever names the others."""
    later = date(2030, 1, 1)
    entries = [
        {"id": "CVE-2026-1", "statement": "not reachable", "expired_at": later},
        {"id": "CVE-2026-2", "expired_at": later},
        {"id": "CVE-2026-3", "statement": "expired", "expired_at": date(2026, 9, 1)},
        {"id": "CVE-2026-4", "statement": "undated"},
        {"id": "CVE-2026-5", "statement": "not in the VEX doc", "expired_at": later},
        {"id": "CVE-2026-6", "statement": "one GHSA", "expired_at": later, "ghsa": GHSA_1},
        {"id": "CVE-2026-7", "statement": "the same GHSA", "expired_at": later, "ghsa": GHSA_1},
        {"id": "CVE-2026-8", "statement": "not allowed", "expired_at": later, "ghsa": GHSA_2},
    ]
    _write(tmp_path / parity.TRIVYIGNORE, yaml.safe_dump({"vulnerabilities": entries}))
    (tmp_path / parity.VEX).parent.mkdir(parents=True)
    vex_only = "CVE-2026-9"
    vex_ids = [entry["id"] for entry in entries if entry["id"] != "CVE-2026-5"] + [vex_only]
    statements = [{"vulnerability": {"name": cve}} for cve in vex_ids]
    _write(tmp_path / parity.VEX, {"statements": statements})
    (tmp_path / parity.WORKFLOW).parent.mkdir(parents=True)
    allowed_only = "GHSA-gggg-hhhh-jjjj"
    _write(tmp_path / parity.WORKFLOW, _review_workflow(f"{GHSA_1}, {allowed_only}"))
    _cargo_audit(
        tmp_path,
        ['"RUSTSEC-2026-0001",  # needs feature x; expires 2030-01-01', '"RUSTSEC-2026-0002",'],
    )
    out = tmp_path / "waivers.json"
    result = _run_parity("--root", str(tmp_path), "--today", "2026-10-01", "--json", str(out))
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(out.read_text(encoding="utf-8"))
    accepted = {waiver["id"]: waiver["accepted"] for waiver in report["waivers"]}
    assert accepted == {
        "CVE-2026-1": True,
        "CVE-2026-2": False,
        "CVE-2026-3": False,
        "CVE-2026-4": False,
        "CVE-2026-5": False,
        "CVE-2026-6": False,
        "CVE-2026-7": False,
        "CVE-2026-8": False,
        "RUSTSEC-2026-0001": True,
        "RUSTSEC-2026-0002": False,
    }
    # The VEX-only id and the GHSA only `allow-ghsas` allows are problems about no waiver.
    assert len(report["errors"]) == 9
    assert any(error.startswith(vex_only) for error in report["errors"])
    assert any(error.startswith(allowed_only) for error in report["errors"])
    reasons = {waiver["id"]: waiver["reason"] for waiver in report["waivers"]}
    assert (reasons["CVE-2026-1"], reasons["CVE-2026-2"]) == ("not reachable", "")
    assert reasons["RUSTSEC-2026-0001"] == "needs feature x"


def test_parity_break_names_the_cve_and_the_file_to_fix():
    [problem] = parity.parity_errors({"CVE-A"}, {"CVE-A", "CVE-B"})
    assert "CVE-B" in problem.message
    assert ".trivyignore.yaml" in problem.message
    # CVE-B is in the VEX doc alone, so the problem is about no listed waiver.
    assert problem.waivers == frozenset()

    [problem] = parity.parity_errors({"CVE-A", "CVE-C"}, {"CVE-A"})
    assert "CVE-C" in problem.message
    assert "pdp-v2.vex.json" in problem.message
    assert problem.waivers == {("CVE-C", parity.TRIVYIGNORE)}


def test_expired_undated_and_unexplained_waivers_are_errors() -> None:
    """A waiver that has expired, or has no expiry date or no reason, is an error."""
    today = date(2026, 9, 16)
    waivers = [
        _waiver("CVE-A", date(2026, 9, 15)),
        _waiver("CVE-B", None),
        _waiver("CVE-C", today, reason=""),
        _waiver("RUSTSEC-2026-0001", None, reason="", where=parity.CARGO_AUDIT),
    ]
    problems = parity.waiver_errors(waivers, today)
    errors = [problem.message for problem in problems]
    assert len(errors) == 4
    assert any("CVE-A" in e and "expired on 2026-09-15" in e for e in errors)
    assert any("CVE-B" in e and "has no expiry date" in e and "`expired_at:" in e for e in errors)
    assert any("CVE-C" in e and "has no reason:" in e and "`statement:`" in e for e in errors)
    assert any(
        "RUSTSEC-2026-0001 in .cargo/audit.toml has no reason and no expiry date" in e
        for e in errors
    )
    # Each is about the one waiver it names.
    assert {problem.message.split()[0]: problem.waivers for problem in problems} == {
        waiver.id: {waiver.key} for waiver in waivers
    }
    assert parity.waiver_errors([_waiver("CVE-A", today)], today) == []


def test_expiring_soon_only_lists_waivers_inside_the_window():
    today = date(2026, 9, 16)
    waivers = [
        _waiver("CVE-SOON", today + timedelta(days=10)),
        _waiver("CVE-LATER", today + timedelta(days=90)),
        _waiver("CVE-NONE", None),
        _waiver("RUSTSEC-2026-0001", today + timedelta(days=5), where=parity.CARGO_AUDIT),
    ]
    assert parity.expiring_soon(waivers, today, 30) == [
        "RUSTSEC-2026-0001 in .cargo/audit.toml (2026-09-21)",
        "CVE-SOON in .trivyignore.yaml (2026-09-26)",
    ]
    assert parity.expiring_soon(waivers, today, 0) == []


def test_loaders_reject_malformed_waiver_files(tmp_path):
    bad_yaml = _write(tmp_path / "bad.yaml", "vulnerabilities: not-a-list\n")
    with pytest.raises(SystemExit, match="vulnerabilities"):
        parity.load_trivyignore(bad_yaml)

    no_id = _write(tmp_path / "noid.yaml", "vulnerabilities:\n  - statement: hi\n")
    with pytest.raises(SystemExit, match="without an `id:`"):
        parity.load_trivyignore(no_id)

    bad_date = _write(
        tmp_path / "date.yaml", "vulnerabilities:\n  - id: CVE-A\n    expired_at: 'soon'\n"
    )
    with pytest.raises(SystemExit, match="not a YYYY-MM-DD date"):
        parity.load_trivyignore(bad_date)

    bad_ghsa = _write(
        tmp_path / "ghsa.yaml", "vulnerabilities:\n  - id: CVE-A\n    ghsa: [GHSA-1]\n"
    )
    with pytest.raises(SystemExit, match="is not a GHSA id"):
        parity.load_trivyignore(bad_ghsa)

    twice = _write(
        tmp_path / "twice.yaml",
        "vulnerabilities:\n"
        "  - id: CVE-A\n"
        "  - id: CVE-A\n    statement: fine\n    expired_at: 2030-01-31\n",
    )
    with pytest.raises(SystemExit, match="lists CVE-A more than once"):
        parity.load_trivyignore(twice)

    with pytest.raises(SystemExit, match="does not exist"):
        parity.load_vex(tmp_path / "missing.json")

    bad_vex = _write(tmp_path / "vex.json", {"statements": [{"vulnerability": {}}]})
    with pytest.raises(SystemExit, match=r"vulnerability\.name"):
        parity.load_vex(bad_vex)


def test_a_trivy_entry_names_its_ghsa_by_key_or_by_id(tmp_path: Path) -> None:
    """A Trivy waiver names its GHSA in a `ghsa` key, or is a GHSA id itself."""
    path = _write(
        tmp_path / "t.yaml",
        yaml.safe_dump(
            {
                "vulnerabilities": [
                    {"id": "CVE-A", "ghsa": [GHSA_1], "statement": "x"},
                    {"id": GHSA_2, "statement": "y"},
                    {"id": "CVE-C", "statement": "z"},
                ]
            }
        ),
    )
    waivers = parity.load_trivyignore(path)
    assert waivers["CVE-A"].ghsas == {GHSA_1}
    assert waivers[GHSA_2].ghsas == {GHSA_2}
    assert waivers["CVE-C"].ghsas == frozenset()
    assert waivers["CVE-A"].reason == "x"
    assert parity.ghsa_errors(waivers, [GHSA_1, GHSA_2]) == []


def test_one_ghsa_on_two_trivy_entries_is_an_error() -> None:
    """Two Trivy waivers that name the same GHSA are an error."""
    waivers = {
        "CVE-A": parity.Waiver("CVE-A", parity.TRIVYIGNORE, "x", None, frozenset({GHSA_1})),
        "CVE-B": parity.Waiver("CVE-B", parity.TRIVYIGNORE, "y", None, frozenset({GHSA_1})),
    }
    [problem] = parity.ghsa_errors(waivers, [GHSA_1])
    assert f"{GHSA_1} is named by both CVE-A and CVE-B" in problem.message
    # Which entry the GHSA belongs to is for a human to say, so neither is accepted.
    assert problem.waivers == {("CVE-A", parity.TRIVYIGNORE), ("CVE-B", parity.TRIVYIGNORE)}


@pytest.mark.parametrize(
    ("allow_ghsas", "expected"),
    [
        pytest.param(None, [], id="no-input"),
        pytest.param("", [], id="empty"),
        pytest.param(GHSA_1, [GHSA_1], id="one"),
        pytest.param(f"{GHSA_1}, {GHSA_2}", [GHSA_1, GHSA_2], id="comma-and-space"),
        pytest.param(f"{GHSA_1},\n{GHSA_2},\n", [GHSA_1, GHSA_2], id="block-with-newlines"),
    ],
)
def test_allow_ghsas_are_read_as_the_action_splits_them(
    tmp_path: Path, allow_ghsas: str | None, expected: list[str]
) -> None:
    """`allow-ghsas` is split into GHSA ids the way dependency-review-action splits it."""
    workflow = _write(tmp_path / "tests.yml", _review_workflow(allow_ghsas))
    assert parity.load_allow_ghsas(workflow) == expected


@pytest.mark.parametrize(
    ("workflow", "needle"),
    [
        pytest.param(None, "does not exist", id="missing"),
        pytest.param("jobs: [\n", "is not valid YAML", id="not-yaml"),
        pytest.param(_review_workflow(steps=0), "has 0 steps that use", id="no-step"),
        pytest.param(_review_workflow(steps=2), "has 2 steps that use", id="two-steps"),
        pytest.param(
            _review_workflow(extra={"config-file": "./.github/dependency-review.yml"}),
            "reads a `config-file`",
            id="config-file",
        ),
        pytest.param(
            _review_workflow("CVE-2026-1"), "'CVE-2026-1', which is not a GHSA id", id="cve-id"
        ),
    ],
)
def test_allow_ghsas_loader_refuses_what_it_cannot_read(
    tmp_path: Path, workflow: str | None, needle: str
) -> None:
    """The `allow-ghsas` loader stops with a message on a workflow it cannot read."""
    path = tmp_path / "tests.yml"
    if workflow is not None:
        _write(path, workflow)
    with pytest.raises(SystemExit, match=re.escape(needle)):
        parity.load_allow_ghsas(path)


@pytest.mark.parametrize(
    ("lines", "reason", "expires"),
    [
        pytest.param(
            ['"RUSTSEC-2026-0001",  # needs feature x; expires 2030-01-31'],
            "needs feature x",
            date(2030, 1, 31),
            id="reason-and-expiry",
        ),
        pytest.param(
            ['"RUSTSEC-2026-0001",  # parser only; never fed input; expires 2030-01-31'],
            "parser only; never fed input",
            date(2030, 1, 31),
            id="reason-with-a-semicolon",
        ),
        pytest.param(['"RUSTSEC-2026-0001",'], "", None, id="no-comment"),
        pytest.param(
            ['"RUSTSEC-2026-0001",  # needs feature x'], "", None, id="comment-without-expiry"
        ),
        pytest.param(
            ['"RUSTSEC-2026-0001", "RUSTSEC-2026-0002",  # one reason; expires 2030-01-31'],
            "",
            None,
            id="two-ids-on-one-line",
        ),
        pytest.param(
            [
                '# "RUSTSEC-2026-0001",  # an example; expires 2030-01-31',
                '"RUSTSEC-2026-0001",',
            ],
            "",
            None,
            id="mentioned-only-in-a-comment",
        ),
        pytest.param(
            [
                '# "RUSTSEC-2026-0001",  # an example; expires 2030-01-31',
                '"RUSTSEC-2026-0001",  # needs feature x; expires 2031-02-01',
            ],
            "needs feature x",
            date(2031, 2, 1),
            id="a-comment-mention-does-not-hide-the-real-line",
        ),
    ],
)
def test_cargo_ignores_take_their_reason_and_expiry_from_their_own_line(
    tmp_path: Path, lines: list[str], reason: str, expires: date | None
) -> None:
    """Each cargo audit ignore takes its reason and expiry from the comment on its line."""
    waivers = parity.load_cargo_ignores(_cargo_audit(tmp_path, lines))
    waiver = waivers["RUSTSEC-2026-0001"]
    assert waiver.where == parity.CARGO_AUDIT
    assert (waiver.reason, waiver.expires) == (reason, expires)


def test_cargo_loader_refuses_what_it_cannot_read(tmp_path: Path) -> None:
    """A missing audit.toml waives nothing; one the loader cannot read stops it."""
    assert parity.load_cargo_ignores(tmp_path / "missing.toml") == {}

    not_toml = _write(tmp_path / "a.toml", "[advisories\n")
    with pytest.raises(SystemExit, match="is not valid TOML"):
        parity.load_cargo_ignores(not_toml)

    not_a_list = _write(tmp_path / "b.toml", '[advisories]\nignore = "RUSTSEC-2026-0001"\n')
    with pytest.raises(SystemExit, match="must be a list of advisory ids"):
        parity.load_cargo_ignores(not_a_list)

    bad_date = _cargo_audit(tmp_path, ['"RUSTSEC-2026-0001",  # needs x; expires soon'])
    with pytest.raises(SystemExit, match="not a YYYY-MM-DD date"):
        parity.load_cargo_ignores(bad_date)

    twice = _cargo_audit(
        tmp_path,
        [
            '"RUSTSEC-2026-0001",  # needs x; expires 2030-01-31',
            '"RUSTSEC-2026-0001",  # needs y; expires 2031-01-31',
        ],
    )
    with pytest.raises(SystemExit, match="lists RUSTSEC-2026-0001 more than once"):
        parity.load_cargo_ignores(twice)


def test_waiver_loaders_agree_on_the_real_files():
    trivy = parity.load_trivyignore(REPO_ROOT / parity.TRIVYIGNORE)
    vex_ids = parity.load_vex(REPO_ROOT / parity.VEX)
    allowed = parity.load_allow_ghsas(REPO_ROOT / parity.WORKFLOW)
    cargo = parity.load_cargo_ignores(REPO_ROOT / parity.CARGO_AUDIT)
    assert (REPO_ROOT / parity.CARGO_AUDIT).is_file()
    assert parity.parity_errors(trivy, vex_ids) == []
    assert parity.ghsa_errors(trivy, allowed) == []
    # Reason and expiry only: whether a real waiver has expired is the hook's call, not the date
    # this test happens to run on.
    for waiver in [*trivy.values(), *cargo.values()]:
        assert waiver.reason, waiver
        assert waiver.expires is not None, waiver


def test_waiver_parity_hook_runs_on_every_file_the_check_reads():
    """Editing a file the check reads must run the hook, or a stale waiver passes unseen."""
    config = yaml.safe_load((REPO_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8"))
    hooks = [hook for repo in config["repos"] for hook in repo["hooks"]]
    (hook,) = [hook for hook in hooks if hook["id"] == "waiver-parity"]
    files = re.compile(hook["files"])
    read = (parity.TRIVYIGNORE, parity.VEX, parity.WORKFLOW, parity.CARGO_AUDIT)
    unmatched = [str(path) for path in read if not files.search(path.as_posix())]
    assert unmatched == []


def _pre_commit_config() -> dict[str, Any]:
    return yaml.safe_load((REPO_ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8"))


def test_uv_run_hooks_fail_on_a_stale_lock():
    """A hook that runs under uv must fail on a stale uv.lock, not sync to it with --frozen."""
    hooks = [hook for repo in _pre_commit_config()["repos"] for hook in repo["hooks"]]
    uv_runs = [hook["entry"] for hook in hooks if "uv run" in hook.get("entry", "")]
    assert uv_runs
    for entry in uv_runs:
        assert "--locked" in entry, entry
        assert "--frozen" not in entry, entry


def test_prek_update_freezes_hashes_and_waits_a_week():
    """`prek update` reads these keys; the release pin in pyproject.toml supports them."""
    assert _pre_commit_config()["update"] == {"cooldown_days": 7, "freeze": True}


# --------------------------------------------------------------------------- check_junit

SAMPLE_TESTS = """
import pytest


def test_passes():
    assert True


def test_fails():
    assert False


def test_skips():
    pytest.skip("redis-server is not on PATH")


@pytest.mark.xfail(reason="known bug")
def test_xfails():
    assert False
"""


@pytest.fixture(scope="module")
def sample_report(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A JUnit report written by a real pytest run: one pass, one fail, one skip, one xfail."""
    root = tmp_path_factory.mktemp("junit")
    _write(root / "test_sample.py", SAMPLE_TESTS)
    report = root / "report.xml"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "no:cacheprovider",
            "-p",
            "no:randomly",
            f"--junitxml={report}",
            "test_sample.py",
        ],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert report.is_file()
    return report


def _junit_cli(report: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "check_junit.py"), "--report", str(report)],
        capture_output=True,
        text=True,
        check=False,
    )


def _junit_xml(*cases: str) -> str:
    return f'<?xml version="1.0"?><testsuites><testsuite>{"".join(cases)}</testsuite></testsuites>'


PASSED_CASE = '<testcase classname="horizon.tests.test_a" name="test_ok" time="0.1"/>'


def test_junit_reads_ran_and_skipped_tests_from_a_real_pytest_report(
    sample_report: Path,
) -> None:
    """A real report counts passes and failures as run, and skips and xfails by reason."""
    tally = junit.read_report(sample_report)
    assert tally.ran == 2
    assert tally.skipped == {
        "test_sample::test_skips": "skipped: redis-server is not on PATH",
        "test_sample::test_xfails": "xfail: known bug",
    }


def test_junit_names_each_skip_not_in_the_allowlist(sample_report: Path) -> None:
    """Each skip the allowlist does not name is its own problem, with the fix."""
    found = junit.problems(junit.read_report(sample_report), {})
    skips = [
        ("test_sample::test_skips", "skipped: redis-server is not on PATH"),
        ("test_sample::test_xfails", "xfail: known bug"),
    ]
    assert found == [
        f"{test_id} did not run ({why}). Make it run in CI, or add it to ALLOWED_SKIPS in "
        f'.github/scripts/check_junit.py as "{test_id}": "TICKET-123: why it cannot run here".'
        for test_id, why in skips
    ]


def test_junit_accepts_allowlisted_skips_with_a_ticket(sample_report: Path) -> None:
    """Skips the allowlist names with a ticket are no problem."""
    allowed = {
        "test_sample::test_skips": "TICKET-1: no redis on the runner",
        "test_sample::test_xfails": "TICKET-2: fixed upstream next release",
    }
    assert junit.problems(junit.read_report(sample_report), allowed) == []


@pytest.mark.parametrize(
    ("tally", "allowed", "needle"),
    [
        pytest.param(junit.Tally(), {}, "No test ran", id="nothing-ran"),
        pytest.param(
            junit.Tally(ran=0, skipped={"a::b": "skipped"}),
            {"a::b": "TICKET-1: x"},
            "No test ran",
            id="everything-skipped",
        ),
        pytest.param(
            junit.Tally(ran=1, skipped={"a::b": "skipped"}),
            {"a::b": "no redis"},
            'ALLOWED_SKIPS entry "a::b" does not start with a ticket',
            id="entry-without-a-ticket",
        ),
        pytest.param(
            junit.Tally(ran=1),
            {"a::b": "TICKET-1: no redis"},
            'ALLOWED_SKIPS entry "a::b" names a test that did not skip. Delete the entry.',
            id="stale-entry",
        ),
    ],
)
def test_junit_problems(tally: "Tally", allowed: dict[str, str], needle: str) -> None:
    """No test run, an allowlist entry without a ticket and a stale entry are problems."""
    found = junit.problems(tally, allowed)
    assert len(found) == 1
    assert needle in found[0]


def test_junit_cli_passes_a_report_where_everything_ran(tmp_path: Path) -> None:
    """The CLI passes a report in which every test ran, and prints the count."""
    result = _junit_cli(_write(tmp_path / "r.xml", _junit_xml(PASSED_CASE, PASSED_CASE)))
    assert result.returncode == 0, result.stdout
    assert result.stdout == "pytest: 2 test(s) ran, 0 skipped (0 allowed).\n"


def test_junit_cli_fails_on_a_skip_with_one_annotation_per_problem(
    sample_report: Path,
) -> None:
    """The CLI fails on skips the allowlist does not name, with one annotation each."""
    result = _junit_cli(sample_report)
    assert result.returncode == junit.EXIT_PROBLEMS
    errors = [line for line in result.stdout.splitlines() if line.startswith("::error ")]
    assert len(errors) == 2
    assert errors[0].startswith("::error title=pytest did not test everything::test_sample::")


def test_junit_cli_fails_when_no_test_ran(tmp_path: Path) -> None:
    """The CLI fails on a report in which no test ran."""
    result = _junit_cli(_write(tmp_path / "r.xml", _junit_xml()))
    assert result.returncode == junit.EXIT_PROBLEMS
    assert "No test ran" in result.stdout


def test_junit_cli_escapes_what_the_tests_control(tmp_path: Path) -> None:
    """Test ids and skip messages are escaped in the workflow annotation."""
    case = (
        '<testcase classname="m" name="t[a%b]"><skipped type="pytest.skip" '
        'message="line1&#10;line2"/></testcase>'
    )
    result = _junit_cli(_write(tmp_path / "r.xml", _junit_xml(PASSED_CASE, case)))
    [error] = [line for line in result.stdout.splitlines() if line.startswith("::error ")]
    assert "m::t[a%25b] did not run (skipped: line1%0Aline2)" in error


@pytest.mark.parametrize(
    ("payload", "needle"),
    [
        pytest.param(None, "does not exist", id="missing"),
        pytest.param("", "is not valid XML", id="empty"),
        pytest.param("<testsuites><testsuite>", "is not valid XML", id="truncated"),
        pytest.param("<html/>", "its root element is <html>", id="not-junit"),
    ],
)
def test_junit_cli_reports_an_unreadable_report_as_unreadable(
    tmp_path: Path, payload: str | None, needle: str
) -> None:
    """A missing, empty, truncated or non-JUnit report exits as unreadable."""
    report = tmp_path / "r.xml"
    if payload is not None:
        _write(report, payload)
    result = _junit_cli(report)
    assert result.returncode == junit.EXIT_UNREADABLE
    assert result.stdout.startswith("::error title=pytest report unreadable::")
    assert needle in result.stdout


# --------------------------------------------------------------------------- check_cargo_test

CARGO_LOG = """\
     Running unittests src/main.rs (target/debug/deps/pdp_server-0123)

running 3 tests
test a ... ok
test b ... ok
test c ... ok

\x1b[32mtest result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\x1b[0m
     Running tests/api.rs (target/debug/deps/api-4567)
test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s
   Doc-tests pdp_server
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
"""


def _cargo_cli(log: Path, floor: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "check_cargo_test.py"),
            "--log",
            str(log),
            "--min-passed",
            str(floor),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def test_cargo_test_sums_every_test_result_line() -> None:
    """Every `test result:` line in the log adds to the run and passed counts."""
    tally = cargo_test.tally(CARGO_LOG)
    assert (tally.runs, tally.passed, tally.failed) == (3, 5, 0)
    assert cargo_test.problems(tally, 5) == []


def test_cargo_test_reads_the_job_log_github_serves() -> None:
    """Timestamped lines, as GitHub serves a job log, read like plain ones."""
    stamped = "".join(f"2026-11-27T15:20:14.4579979Z {line}\n" for line in CARGO_LOG.splitlines())
    tally = cargo_test.tally(stamped)
    assert (tally.runs, tally.passed) == (3, 5)


def test_cargo_test_ignores_result_lines_a_test_prints() -> None:
    """A result line a test prints, indented or mid-line, is not counted."""
    tally = cargo_test.tally("  test result: ok. 900 passed; 0 failed;\nsay test result: ok. 9\n")
    assert tally.runs == 0


@pytest.mark.parametrize(
    ("log", "floor", "needle"),
    [
        pytest.param("error: could not compile\n", 1, "no `test result:` line", id="nothing-ran"),
        pytest.param(
            CARGO_LOG,
            6,
            "passed 5 test(s) in 3 test run(s), below the floor of 6",
            id="below-floor",
        ),
        pytest.param(
            "test result: FAILED. 4 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n",
            4,
            "reported 1 failed test(s)",
            id="failed",
        ),
    ],
)
def test_cargo_test_problems(log: str, floor: int, needle: str) -> None:
    """No result line, a pass count below the floor and a failed test are problems."""
    [problem] = cargo_test.problems(cargo_test.tally(log), floor)
    assert needle in problem


def test_cargo_test_cli(tmp_path: Path) -> None:
    """The CLI passes at the floor, fails below it, and reports a missing log as unreadable."""
    log = _write(tmp_path / "cargo-test.log", CARGO_LOG)
    result = _cargo_cli(log, 5)
    assert result.returncode == 0, result.stdout
    assert result.stdout == "cargo test: 5 passed, 0 failed in 3 test run(s); floor 5.\n"

    result = _cargo_cli(log, 6)
    assert result.returncode == cargo_test.EXIT_PROBLEMS
    assert result.stdout.startswith("::error title=cargo test::cargo test passed 5 test(s)")

    result = _cargo_cli(tmp_path / "missing.log", 5)
    assert result.returncode == cargo_test.EXIT_UNREADABLE


# --------------------------------------------------------------------------- check_pdp_tester

TESTER_LOG_HEAD = (
    "\x1b[36m[04:00:59.120] \x1b[90mpdp_tester.main:400 \x1b[1;37m|\x1b[0m Running 28 test cases\n"
)
TESTER_PASSED = TESTER_LOG_HEAD + (
    "╭─────────────────────────╮\n"
    "│ All 28 tests passed! 🎉 │\n"
    "╰─────────────────────────╯\n"
    "\x1b[36m[04:03:35.829] \x1b[90mpdp_tester.main:471 \x1b[1;37m|\x1b[32m All test cases "
    "passed\x1b[0m\n"
)
TESTER_FAILED = TESTER_LOG_HEAD + (
    "\x1b[1mSummary:\x1b[0m 26/28 tests passed, 2 failed (1 tests were retried)\n"
    "\x1b[36m[04:03:35.829] \x1b[90mpdp_tester.main:457 \x1b[1;37m|\x1b[31m 2/28 test cases "
    "failed\x1b[0m\n"
)
TESTER_STOPPED = TESTER_LOG_HEAD + (
    "\x1b[31m SIGTERM received: 5/28 test cases did not run\x1b[0m\n"
    "\x1b[1mSummary:\x1b[0m 23/23 tests passed, 0 failed\n"
)


def _tester_cli(log: Path, status: int, floor: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "check_pdp_tester.py"),
            "--log",
            str(log),
            "--exit-status",
            str(status),
            "--min-cases",
            str(floor),
        ],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    ("log", "run"),
    [
        pytest.param(
            TESTER_PASSED,
            tester.Run(28, 0, cases_failed=False, cases_not_run=False),
            id="all-passed",
        ),
        pytest.param(
            TESTER_FAILED,
            tester.Run(28, 2, cases_failed=True, cases_not_run=False),
            id="some-failed",
        ),
        pytest.param(
            TESTER_STOPPED, tester.Run(23, 0, cases_failed=False, cases_not_run=True), id="stopped"
        ),
        pytest.param(
            TESTER_LOG_HEAD,
            tester.Run(None, 0, cases_failed=False, cases_not_run=False),
            id="no-summary",
        ),
        pytest.param(
            "│ All 0 tests passed! 🎉 │\n",
            tester.Run(0, 0, cases_failed=False, cases_not_run=False),
            id="nothing-to-run",
        ),
    ],
)
def test_tester_log_is_read_from_its_summary(log: str, run: "Run") -> None:
    """The case counts and failure flags come from the tester's summary lines."""
    assert tester.read_log(log) == run


@pytest.mark.parametrize(
    ("log", "status", "needles"),
    [
        pytest.param(
            TESTER_FAILED, 1, ["Some test cases failed", "exited with status 1"], id="failed"
        ),
        pytest.param(
            TESTER_STOPPED,
            143,
            ["did not run", "exited with status 143", "executed 23 case(s), below the floor of 28"],
            id="stopped",
        ),
        pytest.param(TESTER_LOG_HEAD, 1, ["exited with status 1", "no summary line"], id="crashed"),
        pytest.param(TESTER_LOG_HEAD, 0, ["no summary line"], id="no-summary-exit-zero"),
        pytest.param(
            TESTER_PASSED.replace("28", "20"),
            0,
            ["executed 20 case(s), below the floor of 28"],
            id="below-floor",
        ),
    ],
)
def test_tester_problems(log: str, status: int, needles: list[str]) -> None:
    """Failed or unrun cases, a nonzero exit, no summary and too few cases are problems."""
    found = tester.problems(tester.read_log(log), status, 28)
    assert len(found) == len(needles)
    for problem, needle in zip(found, needles, strict=True):
        assert needle in problem


def test_tester_passes_a_full_green_run() -> None:
    """A run in which every case passed and the tester exited 0 has no problem."""
    assert tester.problems(tester.read_log(TESTER_PASSED), 0, 28) == []


def test_tester_cli(tmp_path: Path) -> None:
    """The CLI passes a green run, fails a failed one, and reports a missing log as unreadable."""
    log = _write(tmp_path / "pdp-tester.log", TESTER_PASSED)
    result = _tester_cli(log, 0, 28)
    assert result.returncode == 0, result.stdout
    assert result.stdout == "pdp-tester: 28 case(s) executed, floor 28, exit status 0.\n"

    result = _tester_cli(_write(tmp_path / "failed.log", TESTER_FAILED), 1, 28)
    assert result.returncode == tester.EXIT_PROBLEMS
    assert result.stdout.startswith("::error title=pdp-tester::Some test cases failed.")

    result = _tester_cli(tmp_path / "missing.log", 0, 28)
    assert result.returncode == tester.EXIT_UNREADABLE


# --------------------------------------------------------------------------- check_image_contents

# The PDP image as the Dockerfile builds it: its own paths under /app and /config (a trailing `/`
# marks an empty directory), beside a sample of what the base image and the Python packages put
# elsewhere, which the check leaves alone, third-party tests included.
IMAGE_PATHS = (
    ".dockerenv",
    "etc/hostname",
    "home/permit/",
    "usr/local/bin/python3",
    "usr/local/lib/python3.13/site-packages/aiohttp/__init__.py",
    "usr/local/lib/python3.13/site-packages/yarl/tests/test_url.py",
    "app/backup/",
    "app/bin/opa",
    "app/horizon/__init__.py",
    "app/horizon/enforcer/api.py",
    "app/horizon/static/templates/authz.rego.template",
    "app/pdp",
    "app/permit_pdp_version",
    "config/kong_routes.json",
)
# What the check sees of IMAGE_PATHS: everything under app/ and config/, directories included.
IMAGE_SHIPPED = {
    "app",
    "app/backup",
    "app/bin",
    "app/bin/opa",
    "app/horizon",
    "app/horizon/__init__.py",
    "app/horizon/enforcer",
    "app/horizon/enforcer/api.py",
    "app/horizon/static",
    "app/horizon/static/templates",
    "app/horizon/static/templates/authz.rego.template",
    "app/pdp",
    "app/permit_pdp_version",
    "config",
    "config/kong_routes.json",
}


def _image_listing(tmp_path: Path, paths: tuple[str, ...]) -> str:
    """What `docker export <container> | tar -t` prints for an image holding `paths`.

    The archive has docker export's layout, each directory an entry of its own ahead of what it
    holds, and the system's tar lists it from stdin, as the workflows do.
    """
    tar = shutil.which("tar")
    assert tar is not None, "tar is not on PATH"
    files = [path for path in paths if not path.endswith("/")]
    directories = {path.rstrip("/") for path in paths if path.endswith("/")}
    directories |= {str(parent) for path in paths for parent in PurePosixPath(path).parents}
    archive = tmp_path / "rootfs.tar"
    with tarfile.open(archive, "w") as image:
        for name in sorted(directories - {"."}):
            entry = tarfile.TarInfo(name)
            entry.type = tarfile.DIRTYPE
            entry.mode = 0o755
            image.addfile(entry)
        for name in files:
            entry = tarfile.TarInfo(name)
            entry.size = 1
            image.addfile(entry, io.BytesIO(b"x"))
    with archive.open("rb") as stream:
        listed = subprocess.run([tar, "-t"], stdin=stream, capture_output=True, check=True)
    return listed.stdout.decode()


def _image_entries(*extra: str, without: str = "") -> list[str]:
    """The listing of IMAGE_PATHS plus `extra`, less `without` and everything in it."""
    entries = [path.rstrip("/") for path in (*IMAGE_PATHS, *extra)]
    if without:
        entries = [path for path in entries if path != without]
        entries = [path for path in entries if not path.startswith(f"{without}/")]
    return entries


def _contents_cli(listing: str | bytes) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, str(SCRIPTS / "check_image_contents.py")],
        input=listing.encode() if isinstance(listing, str) else listing,
        capture_output=True,
        check=False,
    )


def test_image_contents_pass_the_image_the_dockerfile_builds(tmp_path: Path) -> None:
    """The image the Dockerfile builds ships the expected paths and has no problem."""
    entries = contents.read_listing(_image_listing(tmp_path, IMAGE_PATHS))
    assert contents.shipped(entries) == IMAGE_SHIPPED
    assert contents.problems(IMAGE_SHIPPED) == []


def test_image_contents_read_every_form_tar_prints_a_path() -> None:
    """Each form in which tar prints a path reads as one relative path."""
    listing = "./\n./app/\n/app/pdp\napp/bin/opa\r\n\n//config//./kong_routes.json\n"
    assert contents.read_listing(listing) == [
        "app",
        "app/pdp",
        "app/bin/opa",
        "config/kong_routes.json",
    ]


def test_image_contents_see_the_directories_a_listing_leaves_out() -> None:
    """A file's parent directories count as shipped when the listing leaves them out."""
    assert contents.shipped(["app/horizon/enforcer/api.py"]) == {
        "app",
        "app/horizon",
        "app/horizon/enforcer",
        "app/horizon/enforcer/api.py",
    }


def test_image_contents_check_only_app_and_config() -> None:
    """Only /app and /config are checked, not paths that merely start with those names."""
    elsewhere = [
        ".env",
        "etc/ssl/private/server.key",
        "application/notes.txt",
        "configs/server.pem",
        "usr/local/lib/python3.13/site-packages/yarl/tests/test_url.py",
    ]
    assert contents.shipped(elsewhere) == set()


def test_image_contents_fail_once_when_dockerignore_lets_the_tests_in(tmp_path: Path) -> None:
    """horizon/tests in the image is one problem, not one for each file."""
    # What the image gains when .dockerignore loses `**/tests/`: `**/test_*.py` and `**/*.pem`
    # still keep those out, and the rest of horizon/tests ships.
    leaked = (
        "app/horizon/tests/conftest.py",
        "app/horizon/tests/fixtures/persistent_state_pydantic1.json",
        "app/horizon/tests/fixtures/remote_config_backup_pydantic1.json",
    )
    entries = contents.read_listing(_image_listing(tmp_path, (*IMAGE_PATHS, *leaked)))
    [problem] = contents.problems(contents.shipped(entries))
    assert problem.startswith("app/horizon/tests is in the image, and `tests` matches")


@pytest.mark.parametrize(
    ("extra", "subject", "needle"),
    [
        pytest.param(
            ("app/horizon/enforcer/test_api.py",),
            "app/horizon/enforcer/test_api.py",
            "`test_*.py`",
            id="test-module",
        ),
        pytest.param(
            ("app/horizon/fixtures/policy.json",),
            "app/horizon/fixtures",
            "`fixtures`",
            id="fixtures",
        ),
        pytest.param(
            ("app/horizon/certs/ca.pem",), "app/horizon/certs/ca.pem", "`*.pem`", id="pem"
        ),
        pytest.param(("config/tls.key",), "config/tls.key", "`*.key`", id="key"),
        pytest.param(("app/.env",), "app/.env", "`.env*`", id="env"),
        pytest.param(
            ("app/horizon/.env.local",), "app/horizon/.env.local", "`.env*`", id="env-local"
        ),
        pytest.param(("app/.git/", "app/.git/config"), "app/.git", "`.git`", id="git"),
        pytest.param(
            ("app/notes.txt",), "app/notes.txt", "not on its allowlist", id="unknown-file"
        ),
        pytest.param(
            ("app/backup/pdp_cloud_config_backup.json",),
            "app/backup/pdp_cloud_config_backup.json",
            "not on its allowlist",
            id="backup-ships-empty",
        ),
        pytest.param(
            ("app/node_modules/left-pad/index.js", "app/node_modules/left-pad/package.json"),
            "app/node_modules",
            "not on its allowlist",
            id="unknown-directory-once",
        ),
        pytest.param(
            ("app/horizonx/main.py",), "app/horizonx", "not on its allowlist", id="tree-prefix"
        ),
        pytest.param(("app/bin/sh",), "app/bin/sh", "not on its allowlist", id="bin"),
        pytest.param(
            ("config/kong_routes.json.bak",),
            "config/kong_routes.json.bak",
            "not on its allowlist",
            id="config",
        ),
    ],
)
def test_image_contents_problems(extra: tuple[str, ...], subject: str, needle: str) -> None:
    """Each kind of path the image must not ship is one problem naming its rule."""
    [problem] = contents.problems(contents.shipped(_image_entries(*extra)))
    assert problem.startswith(f"{subject} is in the image")
    assert needle in problem


@pytest.mark.parametrize(
    "missing",
    ["app/pdp", "app/bin/opa", "app/horizon", "app/permit_pdp_version", "config/kong_routes.json"],
)
def test_image_contents_need_every_path_the_dockerfile_copies(missing: str) -> None:
    """Each path the Dockerfile copies must be in the image."""
    [problem] = contents.problems(contents.shipped(_image_entries(without=missing)))
    assert problem.startswith(f"{missing} is not in the image.")


def test_image_contents_cli(tmp_path: Path) -> None:
    """The CLI passes the expected image and fails another with one annotation a problem."""
    listing = _image_listing(tmp_path, IMAGE_PATHS)
    result = _contents_cli(listing)
    assert result.returncode == 0, result.stdout
    assert result.stdout == b"image contents: 15 path(s) under /app and /config, 0 problem(s).\n"

    result = _contents_cli(listing + "app/horizon/tests/conftest.py\napp/.env\n")
    assert result.returncode == contents.EXIT_PROBLEMS
    *errors, summary = result.stdout.decode().splitlines()
    assert [error.split(" is in the image")[0] for error in errors] == [
        "::error title=image contents::app/.env",
        "::error title=image contents::app/horizon/tests",
    ]
    assert summary == "image contents: 18 path(s) under /app and /config, 2 problem(s)."


def test_image_contents_cli_fails_on_a_list_without_the_image_files() -> None:
    """A listing without the image's own files reports each of them as missing."""
    result = _contents_cli("etc/hostname\nusr/local/bin/python3\n")
    assert result.returncode == contents.EXIT_PROBLEMS
    assert result.stdout.decode().count("is not in the image.") == 5


def test_image_contents_cli_escapes_what_the_image_controls(tmp_path: Path) -> None:
    """Image paths are escaped in the annotation, including bytes that are not UTF-8."""
    listing = _image_listing(tmp_path, IMAGE_PATHS).encode() + b"app/50%0A::x\napp/caf\xe9\n"
    result = _contents_cli(listing)
    assert result.returncode == contents.EXIT_PROBLEMS
    out = result.stdout.decode()
    assert "::error title=image contents::app/50%250A::x is in the image" in out
    assert "::error title=image contents::app/caf\\xe9 is in the image" in out


@pytest.mark.parametrize("listing", ["", "\n\n", "./\n"], ids=["empty", "blank", "root-only"])
def test_image_contents_cli_reports_an_empty_list_as_unreadable(listing: str) -> None:
    """An empty listing exits as unreadable, not as a clean image."""
    result = _contents_cli(listing)
    assert result.returncode == contents.EXIT_UNREADABLE
    assert result.stdout.startswith(b"::error title=image contents unreadable::")


# --------------------------------------------------------------------------- workflow wiring


def _job_steps(job: str, workflow: str = "tests.yml") -> list[dict[str, Any]]:
    jobs = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / workflow).read_text())["jobs"]
    return jobs[job]["steps"]


def test_pytests_job_checks_the_report_it_writes() -> None:
    """The pytests job checks the JUnit report at the path its pytest step writes."""
    steps = _job_steps("pytests")
    [run] = [step["run"] for step in steps if "pytest " in step.get("run", "")]
    [check] = [step["run"] for step in steps if "check_junit.py" in step.get("run", "")]
    report = re.search(r'--junitxml="([^"]+)"', run)
    assert report is not None
    assert f'--report "{report[1]}"' in check


@pytest.mark.parametrize(
    ("job", "script", "floor"),
    [
        pytest.param("rust-ci", "check_cargo_test.py", "MIN_RUST_TESTS", id="rust-ci"),
        pytest.param("pdp-tester", "check_pdp_tester.py", "MIN_PDP_TESTER_CASES", id="pdp-tester"),
        pytest.param(
            "pdp-tester-key-modes",
            "check_pdp_tester.py",
            "MIN_PDP_TESTER_CASES",
            id="pdp-tester-key-modes",
        ),
    ],
)
def test_test_jobs_hold_their_run_to_a_floor(job: str, script: str, floor: str) -> None:
    """The rust-ci and both pdp-tester jobs give their check a positive floor."""
    [step] = [step for step in _job_steps(job) if script in step.get("run", "")]
    assert int(step["env"][floor]) > 0
    assert f'"${floor}"' in step["run"]


@pytest.mark.parametrize(
    ("workflow", "job", "load", "image"),
    [
        pytest.param(
            "tests.yml", "docker-scout", "Load Docker image", '"${IMAGE}:next"', id="pr-image"
        ),
        pytest.param(
            "release.yml",
            "scan-pdp-release",
            "Load the image for Docker Scout",
            '"${IMAGE}:release-scan"',
            id="release-image",
        ),
    ],
)
def test_scan_jobs_check_the_contents_of_the_image_they_scan(
    workflow: str, job: str, load: str, image: str
) -> None:
    """Each scan job checks what the image it loaded ships."""
    steps = _job_steps(job, workflow)
    [check] = [
        i for i, step in enumerate(steps) if "check_image_contents.py" in step.get("run", "")
    ]
    assert [step.get("name") for step in steps].index(load) < check
    run = steps[check]["run"]
    assert re.search(rf'container="\$\(docker create --platform \S+ {re.escape(image)}\)"', run)
    assert (
        'docker export "$container" | tar -t | python3 .github/scripts/check_image_contents.py'
        in run
    )


def test_docker_scout_checks_the_image_contents_whatever_the_scanners_say() -> None:
    """The contents check runs even when a scanner failed, and its failure is alerted."""
    jobs = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "tests.yml").read_text())["jobs"]
    scout = jobs["docker-scout"]
    [step] = [step for step in scout["steps"] if "check_image_contents.py" in step.get("run", "")]
    assert step["if"] == "${{ !cancelled() }}"
    assert scout["outputs"]["image_contents"] == f"${{{{ steps.{step['id']}.outcome }}}}"
    [post] = [step for step in jobs["notify-gate-failure"]["steps"] if step.get("id") == "post"]
    assert post["env"]["IMAGE_CONTENTS"] == "${{ needs.docker-scout.outputs.image_contents }}"
    # The report's counts reach the alert with whether the report was read at all.
    for name, output in {
        "SCOUT_PARSE_OK": "parse_ok",
        "SCOUT_CRITICAL": "critical",
        "SCOUT_HIGH": "high",
        "SCOUT_TOTAL": "total",
    }.items():
        assert post["env"][name] == f"${{{{ needs.docker-scout.outputs.{output} }}}}"
        assert output in scout["outputs"]


def _workflow_jobs(workflow: str) -> dict[str, Any]:
    return yaml.safe_load((REPO_ROOT / ".github" / "workflows" / workflow).read_text())["jobs"]


def _every_step(workflow: str) -> list[tuple[str, dict[str, Any]]]:
    return [
        (f"{workflow} {job} / {step.get('name', step.get('uses'))}", step)
        for job, spec in _workflow_jobs(workflow).items()
        for step in spec.get("steps", [])
    ]


OFF_ON_RELEASE = "${{ github.event_name != 'release' }}"


def test_release_yml_restores_and_saves_no_cache() -> None:
    """No release.yml step restores or saves a build cache."""
    for where, step in _every_step("release.yml"):
        uses = step.get("uses", "")
        inputs = step.get("with") or {}
        assert "cache-from" not in inputs, where
        assert "cache-to" not in inputs, where
        if "trivy-action" in uses:
            assert inputs.get("cache") is False, where
        if "setup-qemu-action" in uses:
            assert inputs.get("cache-image") is False, where
        if "setup-buildx-action" in uses:
            assert inputs.get("cache-binary") is False, where
        assert not uses.startswith(("actions/cache@", "swatinem/rust-cache@")), where


def test_tests_yml_caches_are_off_when_release_yml_runs_it() -> None:
    """Every cache in tests.yml is off when release.yml runs it."""
    for where, step in _every_step("tests.yml"):
        uses = step.get("uses", "")
        inputs = step.get("with") or {}
        guarded = "github.event_name != 'release'" in str(step.get("if", ""))
        if uses.startswith(("actions/cache@", "swatinem/rust-cache@")) or "cache-to" in inputs:
            assert guarded, where
        if "cache-from" in inputs and not guarded:
            assert "github.event_name != 'release' &&" in inputs["cache-from"], where
        if "trivy-action" in uses:
            assert inputs.get("cache") in {"false", OFF_ON_RELEASE}, where
        if "setup-qemu-action" in uses:
            assert inputs.get("cache-image") == OFF_ON_RELEASE, where
        if "setup-buildx-action" in uses:
            assert inputs.get("cache-binary") == OFF_ON_RELEASE, where
        if "setup-uv" in uses:
            assert inputs.get("enable-cache") is False, where
        if "setup-python" in uses:
            assert "cache" not in inputs, where


def test_release_yml_builds_only_after_the_gate_and_publishes_only_on_a_release() -> None:
    """The build waits for the tag gate and the tests; publishing runs only on a release."""
    jobs = _workflow_jobs("release.yml")
    [gate] = [
        step
        for step in jobs["check-release"]["steps"]
        if "check_release_tag.sh" in step.get("run", "")
    ]
    assert "${{" not in gate["run"]
    assert jobs["check-release"]["steps"][0]["with"]["fetch-depth"] == 0
    assert jobs["pdp-tests"]["needs"] == "check-release"
    build = jobs["build-pdp-release"]
    assert set(build["needs"]) == {"check-release", "pdp-tests"}
    assert "needs.check-release.result == 'success'" in build["if"]
    assert "needs.pdp-tests.result == 'success'" in build["if"]
    assert "!= 'failure'" not in build["if"]
    for job in (
        "pdp-tests",
        "publish-pdp-release",
        "verify-pdp-release",
        "notify",
        "update-pdp-api-ecs-service",
    ):
        assert "github.event_name == 'release'" in jobs[job]["if"], job
    assert "verify-pdp-release" in jobs["update-pdp-api-ecs-service"]["needs"]
    assert jobs["update-pdp-api-ecs-service"]["environment"] == "production"


def test_release_yml_jobs_that_run_on_a_pull_request_have_explicit_conditions() -> None:
    """A PR run reaches the build, the scan and the notices through explicit gates.

    A same-repository PR builds, Dependabot's included: Dependabot's secret store holds the clone
    App secrets the build reads. A fork's PR gets no secrets and is skipped.
    """
    jobs = _workflow_jobs("release.yml")
    build_if = jobs["build-pdp-release"]["if"]
    assert "github.event.pull_request.head.repo.full_name == github.repository" in build_if
    assert "dependabot" not in build_if
    build_secrets = set(re.findall(r"secrets\.(\w+)", str(jobs["build-pdp-release"])))
    assert build_secrets == {"CLONE_APP_CLIENT_ID", "CLONE_APP_PRIVATE_KEY"}
    assert "secrets." not in str(jobs["scan-pdp-release"])
    scan_if = jobs["scan-pdp-release"]["if"]
    assert "!cancelled()" in scan_if
    assert "needs.build-pdp-release.result == 'success'" in scan_if
    deploy_if = jobs["notify-deploy"]["if"]
    assert "github.event_name == 'release'" in deploy_if
    assert "!github.event.release.prerelease" in deploy_if
    assert "check-release" in jobs["notify"]["needs"]
    assert jobs["notify"]["if"] == "${{ always() && github.event_name == 'release' }}"


def test_a_release_job_that_times_out_alerts_once() -> None:
    """A timed-out job ends `cancelled`, which notify reports; the redeploy has its own notice.

    notify waits for every job before the redeploy and runs whatever their results.
    notify-deploy waits for the redeploy, runs whatever its result, and posts it with the tag.
    """
    jobs = _workflow_jobs("release.yml")
    notify = jobs["notify"]
    assert set(notify["needs"]) == {
        "check-release",
        "pdp-tests",
        "build-pdp-release",
        "scan-pdp-release",
        "publish-pdp-release",
        "verify-pdp-release",
    }
    assert "always()" in notify["if"]
    deploy = jobs["notify-deploy"]
    assert deploy["needs"] == "update-pdp-api-ecs-service"
    assert "always()" in deploy["if"]
    assert "needs.update-pdp-api-ecs-service.result != 'skipped'" in deploy["if"]
    (post,) = [step for step in deploy["steps"] if step.get("id") == "post"]
    assert post["env"]["DEPLOY_RESULT"] == "${{ needs.update-pdp-api-ecs-service.result }}"
    assert post["env"]["RELEASE_TAG"] == "${{ github.event.release.tag_name }}"


def test_release_yml_keeps_the_account_id_and_the_service_description_out_of_the_log() -> None:
    """The public release log shows neither the AWS account ID nor the whole ECS service object."""
    jobs = _workflow_jobs("release.yml")
    [configure] = [
        step
        for step in jobs["update-pdp-api-ecs-service"]["steps"]
        if str(step.get("uses", "")).startswith("aws-actions/configure-aws-credentials@")
    ]
    assert configure["with"]["mask-aws-account-id"] is True
    [redeploy] = [
        step
        for step in jobs["update-pdp-api-ecs-service"]["steps"]
        if "update-service" in step.get("run", "")
    ]
    assert "--output text" in redeploy["run"]
    assert "--query" in redeploy["run"]


def test_release_yml_ecs_redeploy_session_lasts_15_minutes() -> None:
    """The ECS redeploy asks AWS for the shortest role session, not the default hour."""
    jobs = _workflow_jobs("release.yml")
    [configure] = [
        step
        for step in jobs["update-pdp-api-ecs-service"]["steps"]
        if str(step.get("uses", "")).startswith("aws-actions/configure-aws-credentials@")
    ]
    assert configure["with"]["role-duration-seconds"] == 900


def test_release_scan_uploads_overwrite_so_a_re_run_leg_can_upload_again() -> None:
    """A failed scan leg leaves its artifacts behind; a re-run must not fail on the same names."""
    scan = _workflow_jobs("release.yml")["scan-pdp-release"]
    uploads = [
        step
        for step in scan["steps"]
        if str(step.get("uses", "")).startswith("actions/upload-artifact@")
    ]
    assert len(uploads) == 2
    for step in uploads:
        assert step["with"].get("overwrite") is True, step.get("name")
