#!/usr/bin/env python3
"""Write what the scheduled security scan found for its Slack message, one file per report.

Its sources: Trivy over each published tag, Docker Scout over `latest`, and the
repository's open Dependabot alerts - each reporting CRITICAL/HIGH findings that the
waiver list (.trivyignore.yaml / the OpenVEX doc) does not already answer - plus Trivy and
pip-audit over uv.lock and the requirements files, and cargo audit over Cargo.lock, which
report every advisory they know.

Each source gets one file, named after its report, in the `findings` format of the Slack
action (https://github.com/permitio/actions/blob/main/slack-notify/docs/reports.md): what it
scanned, its findings, and why it did not complete. The action merges the same advisory seen
by several sources or tags into ONE finding that names every source, so agreeing scanners
never read as several problems. For that, every source gives an advisory the same fix and
advice (:func:`share_remediation`). The action escapes every scanner-supplied string: this
script writes them as the scanners gave them.

A source whose report is missing or unreadable is marked incomplete, never clean. Findings
are not failures: this script exits 0 once it has written the files, and the workflow
keeps the run green when the scans ran. Only a usage error exits non-zero.
"""

import argparse
import importlib.util
import json
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING, Any, cast

SCRIPTS = Path(__file__).resolve().parent

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unscored": 4}
# The severity names of the Slack action.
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
    """One advisory affecting one package, as one source reports it."""

    # The scanner's id first, then the aliases.
    ids: list[str]
    severity: str
    score: float | None
    title: str
    url: str
    package: str
    # Empty when the source does not say.
    installed: str = ""
    # Empty when no fix is released.
    fix: str = ""
    # Who has to act, and how.
    advice: str = ""
    # The lockfile or the ecosystem that has the package, when the source names one.
    where: str = ""
    # Who has to act (classify_image_cves.classify): set on a Trivy finding and on a Docker Scout
    # one in an Alpine package, '' on any other.
    action: str = ""
    # A Trivy finding whose image holds the version main's uv.lock still has: its advice
    # says a release cannot clear it (classify_image_cves.lock_still_flagged).
    lock_still_flagged: bool = False


@dataclass
class Source:
    """One scanner run: its findings, or why it has none to give."""

    # The name of its file, without the suffix.
    name: str
    # What it scanned.
    scope: str
    findings: list[Finding] = field(default_factory=list)
    # Why it did not complete; empty when it did.
    incomplete: str = ""
    # What it says that is not a finding.
    notes: list[str] = field(default_factory=list)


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


def _count(number: int, one: str, many: str) -> str:
    return f"{number} {one if number == 1 else many}"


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
    source = Source(name=report.stem, scope=f"pdp-v2:{tag}")
    data, error = scan_report.read_json(report)
    if data is None:
        source.incomplete = _unreadable(report, error)
        return source
    try:
        rows = list(classifier.vulnerabilities(data, report))
        classifier.require_scanned(data, report)
    except classifier.ReportUnreadableError as exc:
        source.incomplete = _unreadable(report, str(exc))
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
        advice = classifier.lock_note(pkg, action, locked, installed=installed) or _ACTION_HINT.get(
            action, ""
        )
        score = _trivy_score(vuln)
        source.findings.append(
            Finding(
                ids=[cve],
                severity=normalise_severity(vuln.get("Severity"), score),
                score=score,
                title=str(vuln.get("Title") or ""),
                url=str(vuln.get("PrimaryURL") or ""),
                package=pkg,
                installed=installed,
                fix=fixed,
                advice=advice,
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


def _purl_package(purl: str) -> tuple[str, str]:
    """The name and the version in a package URL; the version is '' when it has none."""
    match = _PURL.match(purl)
    if not match:
        return purl or "?", ""
    # typeshed types any named group as `str | Any`; `version` is None when the URL has none.
    name, version = cast("tuple[str, str | None]", match.group("name", "version"))
    return name, version or ""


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
    source = Source(name=sarif.stem, scope=f"pdp-v2:{tag}")
    data, error = scan_report.read_json(sarif)
    if data is None:
        source.incomplete = _unreadable(sarif, error)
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
            package, installed = _purl_package(purl)
            source.findings.append(
                Finding(
                    ids=[advisory],
                    severity=normalise_severity(fields.get("severity"), score),
                    score=score,
                    title=_scout_title(rule),
                    url=str(rule.get("helpUri") or ""),
                    package=package,
                    installed=installed,
                    fix=fixed,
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


def dependabot_source(alerts: Path, waived: set[str]) -> Source:
    """Unwaived open critical/high Dependabot alerts, noting how many the waivers answered."""
    source = Source(name=alerts.stem, scope="all ecosystems")
    try:
        entries = dependabot.parse_feed(dependabot.read_feed(alerts), str(alerts))
        normalised = [(dependabot.normalize(entry), entry) for entry in entries]
    except dependabot.AlertFeedError as exc:
        source.incomplete = str(exc)
        return source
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
                ids=list(
                    dict.fromkeys(
                        i for i in (alert.identifier, alert.cve_id, alert.ghsa_id) if i is not None
                    )
                ),
                severity=normalise_severity(alert.severity, score),
                score=score,
                title=str(advisory.get("summary") or ""),
                url=str(entry.get("html_url") or ""),
                package=str(package.get("name") or "?"),
                fix=str(patched or ""),
                where=str(package.get("ecosystem") or ""),
            )
        )
    if waived_count:
        source.notes.append(
            _count(waived_count, "waived Dependabot alert", "waived Dependabot alerts")
        )
    return source


# --- cargo audit ---------------------------------------------------------------------


def cargo_source(report: Path) -> Source:
    """Vulnerable crates from `cargo audit --json`, noting how many are unmaintained or yanked."""
    source = Source(name=report.stem, scope="Cargo.lock")
    data, error = scan_report.read_json(report)
    if data is None:
        source.incomplete = _unreadable(report, error)
        return source
    problem = cargo_audit.report_problem(data)
    if problem:
        source.incomplete = _unreadable(report, problem)
        return source
    for entry in data["vulnerabilities"]["list"]:
        if not isinstance(entry, dict):
            continue
        advisory = entry.get("advisory") or {}
        package = entry.get("package") or {}
        aliases = [str(alias) for alias in advisory.get("aliases") or [] if alias]
        score = cargo_audit.cvss3_base_score(str(advisory.get("cvss") or ""))
        source.findings.append(
            Finding(
                ids=[str(advisory.get("id") or "?"), *aliases],
                severity=normalise_severity(None, score),
                score=score or None,
                title=str(advisory.get("title") or ""),
                url=cargo_audit.advisory_url(advisory),
                package=str(package.get("name") or "?"),
                installed=str(package.get("version") or "?"),
                fix=", ".join((entry.get("versions") or {}).get("patched") or []),
            )
        )
    kinds = (data.get("warnings") or {}).values()
    warnings = sum(len(items) for items in kinds if isinstance(items, list))
    if warnings:
        count = _count(warnings, "cargo audit warning", "cargo audit warnings")
        source.notes.append(f"{count}: unmaintained or yanked crates")
    return source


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


def python_trivy_source(report: Path, pins: set[str]) -> Source:
    """Findings from Trivy's filesystem scan of uv.lock and the requirements files.

    The scan runs with `list-all-pkgs` and the dev dependencies included, as the python audit
    gate in tests.yml does, so a report without uv.lock's dev group read only part of the lock
    and is incomplete.
    """
    source = Source(name=report.stem, scope=PYTHON_SCOPE)
    data, error = scan_report.read_json(report)
    if data is None:
        source.incomplete = _unreadable(report, error)
        return source
    try:
        rows = list(classifier.vulnerabilities(data, report))
        classifier.require_scanned(data, report, classifier.LANGUAGE_PACKAGES)
    except classifier.ReportUnreadableError as exc:
        source.incomplete = _unreadable(report, str(exc))
        return source
    if not _has_uv_dev_dependencies(data):
        source.incomplete = (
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
                ids=[str(vuln.get("VulnerabilityID") or "?")],
                severity=normalise_severity(vuln.get("Severity"), score),
                score=score,
                title=str(vuln.get("Title") or ""),
                url=str(vuln.get("PrimaryURL") or ""),
                package=pkg,
                installed=str(vuln.get("InstalledVersion") or "?"),
                fix=fixed,
                advice=_ACTION_HINT.get(action, ""),
                where=str(result.get("Target") or ""),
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
    source = Source(name=report.stem, scope=scope)
    data, error = scan_report.read_json(report)
    if data is None:
        source.incomplete = _unreadable(report, error)
        return source
    dependencies = data.get("dependencies")
    if not isinstance(dependencies, list) or not dependencies:
        source.incomplete = f"{report.name} has no audited dependencies, so pip-audit read nothing."
        return source
    for dependency in dependencies:
        if not isinstance(dependency, dict):
            continue
        for vuln in dependency.get("vulns") or []:
            if not isinstance(vuln, dict):
                continue
            advisory_id = str(vuln.get("id") or "?")
            ids = [advisory_id, *(str(alias) for alias in vuln.get("aliases") or [] if alias)]
            if waived.intersection(ids):
                continue
            source.findings.append(
                Finding(
                    ids=ids,
                    severity="unscored",
                    score=None,
                    title=_first_prose_line(str(vuln.get("description") or "")),
                    url=f"https://osv.dev/vulnerability/{advisory_id}",
                    package=str(dependency.get("name") or "?"),
                    installed=str(dependency.get("version") or "?"),
                    fix=", ".join(vuln.get("fix_versions") or []),
                )
            )
    return source


# --- One remediation per advisory ----------------------------------------------------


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


def _by_advisory(findings: Iterable[Finding]) -> list[list[Finding]]:
    """The findings of each advisory: a chain of shared ids and aliases connects them."""
    groups: list[list[Finding]] = []
    for finding in findings:
        ids = set(finding.ids) - {"", "?"}
        same: list[list[Finding]] = []
        others: list[list[Finding]] = []
        for group in groups:
            shares = any(not ids.isdisjoint(known.ids) for known in group)
            (same if shares else others).append(group)
        groups = [*others, [*(known for group in same for known in group), finding]]
    return groups


def share_remediation(sources: Iterable[Source]) -> None:
    """Give every finding of an advisory, in every source, one fix and one advice.

    They are those of the owner with the most work left (:func:`_work_rank`), the first one
    seen among equals. One advisory can hit packages with different owners - an Alpine package
    a release rebuild clears and a Python package it cannot, whether Trivy or Dependabot
    reports that one - and the message must not tell a reader that a release clears it.
    Likewise a Trivy tag whose image main's uv.lock still matches outranks another tag's
    "cutting a release clears each finding whose fix that version carries", which would leave
    the call open. The action merges findings that share an id and the fix, so the packages of
    one advisory are one line of the message.
    """
    for group in _by_advisory(finding for source in sources for finding in source.findings):
        owner = min(group, key=_work_rank)
        for finding in group:
            finding.fix, finding.advice = owner.fix, owner.advice


def findings_report(source: Source) -> dict[str, Any]:
    """One source in the `findings` format of the Slack action, which ends a reason with a stop."""
    return {
        "scanned": source.scope,
        "incomplete": [source.incomplete.rstrip(".")] if source.incomplete else [],
        "notes": source.notes,
        "findings": [
            {
                "severity": SEVERITY_LABEL[finding.severity],
                "score": finding.score,
                "ids": finding.ids,
                "url": finding.url,
                "title": finding.title,
                "package": finding.package,
                "installed": [finding.installed] if finding.installed else [],
                "fix": finding.fix or None,
                "advice": finding.advice,
                "where": [finding.where] if finding.where else [],
            }
            for finding in source.findings
        ],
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
        description="Write what the scheduled security scan found for its Slack message."
    )
    ap.add_argument(
        "--trivy",
        action="append",
        type=_tag_path,
        default=[],
        help=(
            "TAG=trivy.json, once per tag that was meant to be scanned; a missing file, here and "
            "below, reads as incomplete."
        ),
    )
    ap.add_argument(
        "--scout",
        type=_tag_path,
        required=True,
        help="TAG=gate.sarif from the VEX-filtered Scout gate.",
    )
    ap.add_argument(
        "--python-trivy",
        type=Path,
        required=True,
        help="Trivy filesystem JSON report over uv.lock and the requirements files.",
    )
    ap.add_argument(
        "--pip-audit",
        action="append",
        type=_tag_path,
        required=True,
        help="SCOPE=pip-audit.json, once per requirements set pip-audit read.",
    )
    ap.add_argument(
        "--cargo", type=Path, required=True, help="`cargo audit --json` report for Cargo.lock."
    )
    ap.add_argument(
        "--dependabot",
        type=Path,
        required=True,
        help="Open Dependabot alerts JSON (gh api --paginate).",
    )
    ap.add_argument(
        "--findings-dir",
        type=Path,
        required=True,
        help="Write one file per report here, named after the report.",
    )
    return ap.parse_args(argv)


def read_sources(args: argparse.Namespace) -> list[Source]:
    """Read every report the command line names."""
    pins = classifier.exact_pins()
    locked = classifier.locked_versions()
    waived_ids = dependabot.waived_cve_ids()
    return [
        *(trivy_source(tag, path, pins, locked) for tag, path in args.trivy),
        scout_source(*args.scout),
        python_trivy_source(args.python_trivy, pins),
        *(pip_audit_source(scope, path, waived_ids) for scope, path in args.pip_audit),
        cargo_source(args.cargo),
        dependabot_source(args.dependabot, waived_ids),
    ]


def main(argv: list[str] | None = None) -> int:
    """Write the file of each report.

    Args:
        argv: The command-line arguments; None reads sys.argv.

    Returns:
        Always 0 once the files are written: findings are not failures.
    """
    args = parse_args(argv)
    sources = read_sources(args)
    share_remediation(sources)
    args.findings_dir.mkdir(parents=True, exist_ok=True)
    for source in sources:
        text = json.dumps(findings_report(source), indent=2) + "\n"
        (args.findings_dir / f"{source.name}.json").write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
