#!/usr/bin/env python3
"""Summarise the scheduled security scan for its Slack message, as JSON.

Its sources: Trivy over each published tag, Docker Scout over `latest`, and the
repository's open Dependabot alerts - each reporting CRITICAL/HIGH findings that the
waiver list (.trivyignore.yaml / the OpenVEX doc) does not already answer - plus Trivy and
pip-audit over uv.lock and the requirements files, and cargo audit over Cargo.lock, which
report every advisory they know. The same advisory seen by
several sources or tags is ONE finding, naming every source that saw it, so agreeing
scanners never read as several problems.

The summary holds one entry per source (its part of the message, its findings by severity,
or why it did not complete) and the merged findings, worst first, each with its packages,
advisory link and remediation. .github/scripts/security-slack.ts words the Slack message
from it, and escapes every scanner-supplied string there: this script writes them as the
scanners gave them.

A source whose report is missing or unreadable is marked incomplete, never clean. Findings
are not failures: this script exits 0 once it has written the summary, and the workflow
keeps the run green when the scans ran. Only a usage error exits non-zero.
"""

import argparse
import importlib.util
import json
import re
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING, Any, cast

SCRIPTS = Path(__file__).resolve().parent

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unscored": 4}
# The severity names the summary uses: security-slack.ts's Severity.
SEVERITY_LABEL = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "unscored": "UNKNOWN",
}

_SCOUT_FIELD = re.compile(r"^\s*([A-Za-z][A-Za-z ]*?)\s*:(.*)$")
_PURL = re.compile(r"^pkg:(?P<type>[^/]+)/(?P<name>[^@?#]+)(?:@(?P<version>[^?#]+))?")
_MARKDOWN_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")

# What has to happen for a Trivy finding to go away, keyed by classify_image_cves.classify().
# A 'lock' or 'pinned' finding whose package main's uv.lock holds gets
# classify_image_cves.lock_note() instead, which names main's locked version.
_ACTION_HINT = {
    "rebuild": "a release rebuild picks it up",
    "permit-opa": (
        "bump it in the OPA build repo's go.mod, then move its pin in tests.yml and "
        "release.yml, unless main's pin already has the fix"
    ),
    "base-digest": "needs the golang base-image digest bump",
    "lock": "update it in uv.lock",
    "pinned": "bump the exact pin in pyproject.toml",
}


def _sibling(name: str) -> ModuleType:
    """Load another script from .github/scripts by path; the directory is not a package."""
    path = SCRIPTS / f"{name}.py"
    # spec_from_file_location returns a spec for any .py path, so it cannot tell that one is
    # missing.
    if not path.is_file():
        msg = f"{path} is missing; format_security_report.py needs it."
        raise SystemExit(msg)
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        msg = f"{path} cannot be loaded as a module; format_security_report.py needs it."
        raise SystemExit(msg)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


if TYPE_CHECKING:
    # The same modules, imported by name so their functions keep their declared types.
    import check_dependabot_alerts as dependabot
    import classify_image_cves as classifier
    import format_cargo_audit as cargo_audit
    import format_scan_report as scan_report
else:
    scan_report = _sibling("format_scan_report")
    classifier = _sibling("classify_image_cves")
    dependabot = _sibling("check_dependabot_alerts")
    cargo_audit = _sibling("format_cargo_audit")


@dataclass
class Finding:
    """One advisory affecting one or more packages, as seen by one or more sources."""

    id: str
    severity: str
    score: float | None
    title: str
    url: str
    remediation: str
    packages: list[str] = field(default_factory=list)
    sources: list[str] = field(default_factory=list)
    aliases: set[str] = field(default_factory=set)
    # Who has to act (classify_image_cves.classify): set on a Trivy finding and on a Docker Scout
    # one in an Alpine package, '' on any other.
    action: str = ""
    # A Trivy finding whose image holds the version main's uv.lock still has: its remediation
    # says a release cannot clear it (classify_image_cves.lock_still_flagged).
    lock_still_flagged: bool = False


@dataclass
class Source:
    """One scanner run: its findings, or why it has none to give.

    `part` is the part of the Slack message it belongs to: trivy, scout, python-audit,
    cargo-audit or dependabot-alerts.
    """

    part: str
    name: str
    scope: str
    findings: list[Finding] = field(default_factory=list)
    complete: bool = True
    note: str = ""


def normalise_severity(value: object, score: float | None = None) -> str:
    """Map any scanner's severity word to critical/high/medium/low/unscored."""
    word = str(value or "").strip().lower()
    if word == "moderate":
        word = "medium"
    if word in SEVERITY_ORDER and word != "unscored":
        return word
    if score is None or score <= 0:
        return "unscored"
    for floor, name in ((9.0, "critical"), (7.0, "high"), (4.0, "medium")):
        if score >= floor:
            return name
    return "low"


def _float(value: object) -> float | None:
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _remediation(fixed: str, hint: str = "") -> str:
    if not fixed:
        return "no fix released"
    return f"fix: {fixed}, {hint}" if hint else f"fix: {fixed}"


# --- Trivy -------------------------------------------------------------------------


def _trivy_score(vuln: dict[str, Any]) -> float | None:
    """The CVSS base score Trivy carries, preferring the source its severity came from."""
    cvss = vuln.get("CVSS") or {}
    if not isinstance(cvss, dict):
        return None
    preferred = [vuln.get("SeveritySource"), "nvd", "ghsa", *cvss.keys()]
    for source in preferred:
        entry = cvss.get(source) if isinstance(source, str) else None
        if isinstance(entry, dict):
            score = _float(entry.get("V3Score")) or _float(entry.get("V40Score"))
            if score is not None:
                return score
    return None


def trivy_source(tag: str, report: Path, pins: set[str], locked: dict[str, set[str]]) -> Source:
    """Findings from one Trivy JSON report on `permitio/pdp-v2:<tag>`.

    The report is walked with classify_image_cves.vulnerabilities(), so a layout the classifier
    refuses - no `SchemaVersion` 2, or an entry that is not an object - makes the source
    incomplete rather than a clean one, as does a report with no OS-package result
    (classify_image_cves.require_scanned()). Skipping what does not fit would report a broken
    scan as "no high/critical vulnerabilities found" and keep Slack quiet.
    """
    source = Source(part="trivy", name="Trivy", scope=f"pdp-v2:{tag}")
    data, error = scan_report.read_json(report)
    if data is None:
        source.complete, source.note = False, _unreadable(report, error)
        return source
    try:
        rows = list(classifier.vulnerabilities(data, report))
        classifier.require_scanned(data, report)
    except classifier.ReportUnreadableError as exc:
        source.complete, source.note = False, _unreadable(report, str(exc))
        return source
    seen: set[tuple[str, str]] = set()
    for result, vuln in rows:
        pkg = str(vuln.get("PkgName") or "?")
        cve = str(vuln.get("VulnerabilityID") or "?")
        if (pkg, cve) in seen:
            continue
        seen.add((pkg, cve))
        fixed = str(vuln.get("FixedVersion") or "")
        installed = str(vuln.get("InstalledVersion") or "?")
        action = classifier.classify(
            {"pkg": pkg, "fixed": fixed, "type": str(result.get("Type") or "?")}, pins
        )
        hint = classifier.lock_note(pkg, action, locked, installed=installed) or _ACTION_HINT.get(
            action, ""
        )
        score = _trivy_score(vuln)
        source.findings.append(
            Finding(
                id=cve,
                severity=normalise_severity(vuln.get("Severity"), score),
                score=score,
                title=str(vuln.get("Title") or ""),
                url=str(vuln.get("PrimaryURL") or ""),
                remediation=_remediation(fixed, hint),
                packages=[f"{pkg}@{installed}"],
                sources=[f"Trivy {tag}"],
                action=action,
                lock_still_flagged=classifier.lock_still_flagged(
                    pkg, action, locked, installed=installed
                ),
            )
        )
    return source


# --- Docker Scout --------------------------------------------------------------------


def _scout_fields(message: str) -> dict[str, str]:
    """Parse Scout's `Key : Value` result message into a dict with lower-case keys."""
    fields: dict[str, str] = {}
    for line in message.splitlines():
        match = _SCOUT_FIELD.match(line)
        if match:
            fields[match.group(1).strip().lower()] = match.group(2).strip()
    return fields


def _scout_action(purl: str, fixed: str) -> str:
    """The classifier's action for a Scout finding in an Alpine package, '' for any other.

    An Alpine package is classified as Trivy's are, so Scout agreeing with Trivy on one keeps
    Trivy's "a release rebuild picks it up". Any other package is left unclassified, which
    :func:`_work_rank` puts ahead of a rebuild.
    """
    match = _PURL.match(purl)
    if match is None or match.group("type") != "apk":
        return ""
    return classifier.classify({"pkg": match.group("name"), "fixed": fixed, "type": "alpine"})


def _purl_display(purl: str) -> str:
    match = _PURL.match(purl)
    if not match:
        return purl or "?"
    # `name` takes part in every match; typeshed types any named group as `str | Any`.
    name = cast("str", match.group("name"))
    version = match.group("version")
    return f"{name}@{version}" if version else name


def _scout_title(rule: dict[str, Any]) -> str:
    """First prose line of the rule's help text; Scout's shortDescription is just the id."""
    help_text = (rule.get("help") or {}).get("text") or ""
    for line in help_text.splitlines():
        text = line.strip().lstrip(">").strip()
        if text and not text.startswith(("#", "|", "```")):
            return _MARKDOWN_LINK.sub(r"\1", text).replace("`", "")
    return ""


def _unreadable(path: Path, reason: str) -> str:
    """Why a report is unusable, naming the file without its path, which only adds noise in Slack.

    read_json's reasons quote the path in backticks; the classifier's name it bare.
    """
    return reason.replace(f"`{path}`", path.name).replace(str(path), path.name)


def scout_source(tag: str, sarif: Path) -> Source:
    """Findings from Docker Scout's VEX-filtered gate SARIF on `permitio/pdp-v2:<tag>`."""
    source = Source(part="scout", name="Docker Scout", scope=f"pdp-v2:{tag}")
    data, error = scan_report.read_json(sarif)
    if data is None:
        source.complete, source.note = False, _unreadable(sarif, error)
        return source
    for run in data.get("runs") or []:
        if not isinstance(run, dict):
            continue
        driver = (run.get("tool") or {}).get("driver") or {}
        rules = {
            r["id"]: r for r in driver.get("rules") or [] if isinstance(r, dict) and r.get("id")
        }
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            advisory = str(result.get("ruleId") or "?")
            rule = rules.get(advisory, {})
            fields = _scout_fields((result.get("message") or {}).get("text") or "")
            score = _float(fields.get("cvss score")) or _float(
                (rule.get("properties") or {}).get("security-severity")
            )
            fixed = fields.get("fixed version", "")
            fixed = "" if fixed.lower() in ("", "not fixed") else fixed
            purl = fields.get("package", "")
            source.findings.append(
                Finding(
                    id=advisory,
                    severity=normalise_severity(fields.get("severity"), score),
                    score=score,
                    title=_scout_title(rule),
                    url=str(rule.get("helpUri") or ""),
                    remediation=_remediation(fixed),
                    packages=[_purl_display(purl)],
                    sources=[f"Docker Scout {tag}"],
                    action=_scout_action(purl, fixed),
                )
            )
    return source


# --- Dependabot ------------------------------------------------------------------------


def _alert_score(advisory: dict[str, Any]) -> float | None:
    severities = advisory.get("cvss_severities") or {}
    for key in ("cvss_v4", "cvss_v3"):
        score = _float((severities.get(key) or {}).get("score"))
        if score is not None:
            return score
    return _float((advisory.get("cvss") or {}).get("score"))


def dependabot_source(alerts: Path | None, waived: set[str]) -> tuple[Source, int]:
    """Unwaived open critical/high Dependabot alerts, and how many the waivers answered."""
    source = Source(part="dependabot-alerts", name="Dependabot alerts", scope="all ecosystems")
    if alerts is None:
        source.complete, source.note = False, "the alert feed was not fetched"
        return source, 0
    try:
        entries = dependabot.parse_feed(dependabot.read_feed(alerts), str(alerts))
        normalised = [(dependabot.normalize(entry), entry) for entry in entries]
    except dependabot.AlertFeedError as exc:
        source.complete, source.note = False, str(exc)
        return source, 0
    waived_count = 0
    for alert, entry in normalised:
        if alert.state != "open" or alert.severity not in dependabot.REPORTABLE_SEVERITIES:
            continue
        if alert.is_waived(waived):
            waived_count += 1
            continue
        advisory = entry.get("security_advisory") or {}
        package = (entry.get("dependency") or {}).get("package") or {}
        patched = (
            (entry.get("security_vulnerability") or {}).get("first_patched_version") or {}
        ).get("identifier")
        score = _alert_score(advisory)
        source.findings.append(
            Finding(
                id=alert.identifier,
                severity=normalise_severity(alert.severity, score),
                score=score,
                title=str(advisory.get("summary") or ""),
                url=str(entry.get("html_url") or ""),
                remediation=_remediation(str(patched or "")),
                packages=[f"{package.get('name') or '?'} ({package.get('ecosystem') or '?'})"],
                sources=["Dependabot"],
                aliases={i for i in (alert.cve_id, alert.ghsa_id) if i is not None},
            )
        )
    return source, waived_count


# --- cargo audit ---------------------------------------------------------------------


def cargo_source(report: Path | None) -> tuple[Source, int]:
    """Vulnerable crates from `cargo audit --json`, and its count of unmaintained or yanked ones."""
    source = Source(part="cargo-audit", name="cargo audit", scope="Cargo.lock")
    if report is None:
        source.complete, source.note = False, "no report"
        return source, 0
    data, error = scan_report.read_json(report)
    if data is None:
        source.complete, source.note = False, _unreadable(report, error)
        return source, 0
    problem = cargo_audit.report_problem(data)
    if problem:
        source.complete, source.note = False, _unreadable(report, problem)
        return source, 0
    for entry in data["vulnerabilities"]["list"]:
        if not isinstance(entry, dict):
            continue
        advisory = entry.get("advisory") or {}
        package = entry.get("package") or {}
        advisory_id = str(advisory.get("id") or "?")
        score = cargo_audit.cvss3_base_score(str(advisory.get("cvss") or ""))
        source.findings.append(
            Finding(
                id=advisory_id,
                severity=normalise_severity(None, score),
                score=score or None,
                title=str(advisory.get("title") or ""),
                url=cargo_audit.advisory_url(advisory),
                remediation=_remediation(
                    ", ".join((entry.get("versions") or {}).get("patched") or [])
                ),
                packages=[f"{package.get('name') or '?'}@{package.get('version') or '?'}"],
                sources=["cargo audit"],
                aliases={str(alias) for alias in advisory.get("aliases") or [] if alias},
            )
        )
    warnings = data.get("warnings") or {}
    return source, sum(len(items) for items in warnings.values() if isinstance(items, list))


# --- Python audit --------------------------------------------------------------------

PYTHON_SCOPE = "uv.lock and requirements files"


def _has_uv_dev_dependencies(data: dict[str, Any]) -> bool:
    """Whether Trivy listed uv.lock's dev group, so it read the whole lockfile."""
    for result in data.get("Results") or []:
        if not isinstance(result, dict) or result.get("Type") != "uv":
            continue
        packages = result.get("Packages") or []
        if any(isinstance(pkg, dict) and pkg.get("Dev") is True for pkg in packages):
            return True
    return False


def python_trivy_source(report: Path | None, pins: set[str]) -> Source:
    """Findings from Trivy's filesystem scan of uv.lock and the requirements files.

    The scan runs with `list-all-pkgs` and the dev dependencies included, as the python audit
    gate in tests.yml does, so a report without uv.lock's dev group read only part of the lock
    and is incomplete.
    """
    source = Source(part="python-audit", name="Trivy", scope=PYTHON_SCOPE)
    if report is None:
        source.complete, source.note = False, "no report"
        return source
    data, error = scan_report.read_json(report)
    if data is None:
        source.complete, source.note = False, _unreadable(report, error)
        return source
    try:
        rows = list(classifier.vulnerabilities(data, report))
        classifier.require_scanned(data, report, classifier.LANGUAGE_PACKAGES)
    except classifier.ReportUnreadableError as exc:
        source.complete, source.note = False, _unreadable(report, str(exc))
        return source
    if not _has_uv_dev_dependencies(data):
        source.complete = False
        source.note = (
            f"{report.name} lists no uv.lock dev dependencies, so Trivy did not read the whole "
            "lockfile."
        )
        return source
    for result, vuln in rows:
        pkg = str(vuln.get("PkgName") or "?")
        fixed = str(vuln.get("FixedVersion") or "")
        action = classifier.classify({"pkg": pkg, "fixed": fixed, "type": "python-pkg"}, pins)
        score = _trivy_score(vuln)
        source.findings.append(
            Finding(
                id=str(vuln.get("VulnerabilityID") or "?"),
                severity=normalise_severity(vuln.get("Severity"), score),
                score=score,
                title=str(vuln.get("Title") or ""),
                url=str(vuln.get("PrimaryURL") or ""),
                remediation=_remediation(fixed, _ACTION_HINT.get(action, "")),
                packages=[f"{pkg}@{vuln.get('InstalledVersion') or '?'}"],
                sources=[f"Trivy {result.get('Target') or 'filesystem'}"],
                action=action,
            )
        )
    return source


_SUMMARY_HEADING = re.compile(r"^#+\s*(?:summary\b)?\s*", re.IGNORECASE)


def _first_prose_line(text: str) -> str:
    """The first line of an advisory's Markdown description, without a `### Summary` heading.

    pip-audit sometimes flattens the description onto one line, so the heading is dropped from
    the start of a line rather than the whole line being skipped.
    """
    for line in text.splitlines():
        prose = _SUMMARY_HEADING.sub("", line.strip()).strip()
        if prose:
            return prose
    return ""


def pip_audit_source(scope: str, report: Path, waived: set[str]) -> Source:
    """Findings from one `pip-audit --format json` report, over the requirements of `scope`.

    pip-audit reads the PyPI advisory database and OSV, which Trivy does not, and gives no
    severity: a finding stays unscored unless another source reports the same advisory. An
    advisory waived in .trivyignore.yaml, under its own id or an alias, is left out, as Trivy
    leaves it out.
    """
    source = Source(part="python-audit", name="pip-audit", scope=scope)
    data, error = scan_report.read_json(report)
    if data is None:
        source.complete, source.note = False, _unreadable(report, error)
        return source
    dependencies = data.get("dependencies")
    if not isinstance(dependencies, list) or not dependencies:
        source.complete = False
        source.note = f"{report.name} has no audited dependencies, so pip-audit read nothing."
        return source
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            continue
        package = f"{dependency.get('name') or '?'}@{dependency.get('version') or '?'}"
        for vuln in dependency.get("vulns") or []:
            if not isinstance(vuln, dict):
                continue
            advisory_id = str(vuln.get("id") or "?")
            aliases = {str(alias) for alias in vuln.get("aliases") or [] if alias}
            if waived & (aliases | {advisory_id}):
                continue
            source.findings.append(
                Finding(
                    id=advisory_id,
                    severity="unscored",
                    score=None,
                    title=_first_prose_line(str(vuln.get("description") or "")),
                    url=f"https://osv.dev/vulnerability/{advisory_id}",
                    remediation=_remediation(", ".join(vuln.get("fix_versions") or [])),
                    packages=[package],
                    sources=["pip-audit"],
                    aliases=aliases,
                )
            )
    return source


# --- Merge and summarise --------------------------------------------------------------


def _work_rank(finding: Finding) -> tuple[int, int]:
    """How much work a finding's owner needs before the advisory goes away; lower is more.

    classify_image_cves.ACTION_ORDER, with three changes. A 'lock' or 'pinned' finding whose
    flagged version main's uv.lock still holds comes right after 'base-digest', ahead of every
    other 'pinned' or 'lock' one: a release certainly cannot clear it, while the others may
    already be fixed in main's lock. The classifier's verdict headline lists them in that order
    too. A 'permit-opa' finding comes right after that one, not ahead of 'base-digest': main's
    pin for the OPA build repo may already carry its fix, and its hint says so, so it must not
    speak for a package a release certainly leaves in place, such as the Go stdlib under a
    CVE Trivy also reports on golang.org/x/net. A finding no classifier owns - a Dependabot
    alert, a cargo audit advisory, a Scout finding outside an Alpine package - comes right
    before 'rebuild': nothing says a release clears it, so a rebuild hint must not speak
    for its package.
    """
    if finding.lock_still_flagged:
        return classifier.ACTION_ORDER["pinned"], 0
    if finding.action == "permit-opa":
        return classifier.ACTION_ORDER["pinned"], 1
    if not finding.action:
        return classifier.ACTION_ORDER["rebuild"], 0
    return classifier.ACTION_ORDER[finding.action], 2


def merge(sources: list[Source]) -> list[Finding]:
    """One finding per advisory across every source, keeping the worst severity seen.

    The remediation is that of the owner with the most work left (:func:`_work_rank`), the
    first one seen among equals. One advisory can hit packages with different owners - an
    Alpine package a release rebuild clears and a Python package it cannot, whether Trivy or
    Dependabot reports that one - and the line must not tell a reader that a release clears
    it. Likewise a Trivy tag whose image main's uv.lock still matches outranks another tag's
    "cutting a release clears each finding whose fix that version carries", which would leave
    the call open.
    """
    by_id: dict[str, Finding] = {}
    merged: list[Finding] = []
    for finding in (f for s in sources for f in s.findings):
        keys = {finding.id, *finding.aliases} - {"", "?"}
        existing = next((by_id[k] for k in keys if k in by_id), None)
        if existing is None:
            existing = replace(finding, packages=[], sources=[], aliases=set())
            merged.append(existing)
        elif SEVERITY_ORDER[finding.severity] < SEVERITY_ORDER[existing.severity]:
            existing.severity, existing.score = finding.severity, finding.score
        if _work_rank(finding) < _work_rank(existing):
            existing.remediation, existing.action = finding.remediation, finding.action
            existing.lock_still_flagged = finding.lock_still_flagged
        existing.title = existing.title or finding.title
        existing.aliases |= keys
        existing.packages += [p for p in finding.packages if p not in existing.packages]
        existing.sources += [s for s in finding.sources if s not in existing.sources]
        for key in keys:
            by_id[key] = existing
    return sorted(merged, key=lambda f: (SEVERITY_ORDER[f.severity], -(f.score or 0), f.id))


def _counts(findings: list[Finding]) -> dict[str, int]:
    """How many findings of each severity, under the summary's severity names."""
    return {
        label: sum(1 for f in findings if f.severity == severity)
        for severity, label in SEVERITY_LABEL.items()
    }


def source_entry(source: Source) -> dict[str, Any]:
    """One source in the summary: its part, what it scanned, and its findings or why none."""
    return {
        "part": source.part,
        "name": source.name,
        "scope": source.scope,
        "complete": source.complete,
        "note": source.note,
        "counts": _counts(source.findings),
    }


def finding_entry(finding: Finding) -> dict[str, Any]:
    """One merged finding in the summary, with the text the scanners gave."""
    return {
        "id": finding.id,
        "severity": SEVERITY_LABEL[finding.severity],
        "score": finding.score,
        "title": finding.title,
        "url": finding.url,
        "remediation": finding.remediation,
        "packages": finding.packages,
        "sources": finding.sources,
    }


# --- CLI -----------------------------------------------------------------------------


def _tag_path(value: str) -> tuple[str, Path]:
    tag, sep, path = value.partition("=")
    if not sep or not tag or not path:
        msg = f"expected TAG=PATH, got {value!r}"
        raise argparse.ArgumentTypeError(msg)
    return tag, Path(path)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse the command line; `argv` None reads sys.argv."""
    ap = argparse.ArgumentParser(
        description="Summarise the scheduled security scan for its Slack message, as JSON."
    )
    ap.add_argument(
        "--trivy",
        action="append",
        type=_tag_path,
        default=[],
        help=(
            "TAG=trivy.json, once per tag that was meant to be scanned; a missing file reads as "
            "incomplete."
        ),
    )
    ap.add_argument(
        "--scout", type=_tag_path, help="TAG=gate.sarif from the VEX-filtered Scout gate."
    )
    ap.add_argument(
        "--python-trivy",
        type=Path,
        help="Trivy filesystem JSON report over uv.lock and the requirements files.",
    )
    ap.add_argument(
        "--pip-audit",
        action="append",
        type=_tag_path,
        default=[],
        help="SCOPE=pip-audit.json, once per requirements set pip-audit read.",
    )
    ap.add_argument("--cargo", type=Path, help="`cargo audit --json` report for Cargo.lock.")
    ap.add_argument(
        "--dependabot", type=Path, help="Open Dependabot alerts JSON (gh api --paginate)."
    )
    ap.add_argument("--json", type=Path, required=True, help="Write the summary here.")
    return ap.parse_args(argv)


def build(args: argparse.Namespace) -> dict[str, Any]:
    """Read every source's report and return the summary security-slack.ts words."""
    pins = classifier.exact_pins()
    locked = classifier.locked_versions()
    sources = [trivy_source(tag, path, pins, locked) for tag, path in args.trivy]
    if not sources:
        sources.append(
            Source(
                part="trivy",
                name="Trivy",
                scope="published tags",
                complete=False,
                note="no tag was scanned",
            )
        )
    if args.scout:
        sources.append(scout_source(*args.scout))
    else:
        sources.append(
            Source(
                part="scout",
                name="Docker Scout",
                scope="pdp-v2:latest",
                complete=False,
                note="no report",
            )
        )
    waived_ids = dependabot.waived_cve_ids()
    sources.append(python_trivy_source(args.python_trivy, pins))
    if args.pip_audit:
        sources += [pip_audit_source(scope, path, waived_ids) for scope, path in args.pip_audit]
    else:
        sources.append(
            Source(
                part="python-audit",
                name="pip-audit",
                scope="uv.lock",
                complete=False,
                note="no report",
            )
        )
    cargo, warnings = cargo_source(args.cargo)
    alerts, waived = dependabot_source(args.dependabot, waived_ids)
    sources += [cargo, alerts]
    return {
        "sources": [source_entry(source) for source in sources],
        "findings": [finding_entry(finding) for finding in merge(sources)],
        "cargo_warnings": warnings,
        "dependabot_waived": waived,
    }


def main(argv: list[str] | None = None) -> int:
    """Write the summary.

    Args:
        argv: The command-line arguments; None reads sys.argv.

    Returns:
        Always 0 once the summary is written: findings are not failures.
    """
    args = parse_args(argv)
    summary = build(args)
    args.json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
