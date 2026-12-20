#!/usr/bin/env python3
"""Render the unified image-scan report that CI posts as a sticky PR comment.

Two scanners look at the same image and answer slightly different questions: Trivy
enumerates OS and language packages against its own advisory DB, Docker Scout matches
the image's SBOM against Docker's. A PR only gets one comment, so this script merges
both into one body, keyed by the marker below.

The body ALWAYS starts with ``MARKER`` and nothing else - the upsert step matches
existing comments with ``startsWith(marker)``, so a leading blank line silently breaks
dedup and every push adds another comment.

Fail-closed and always-exit-0 are both required here and they do not conflict: an
unparseable report writes ``parse_ok=false`` and renders a loud red body, then exits 0.
Exiting non-zero would skip the comment step and leave the PR silent, which is the one
outcome worse than a red comment. The blocking decision belongs to the workflow's
separate fail step, which fails on ``parse_ok != 'true'``. A Trivy report that parses but
is not laid out as Trivy's JSON format - ``{}``, a SARIF file, an entry that is not an
object - is unparseable in that sense too: classify_image_cves.py defines the layout, and
this gate refuses whatever the classifier refuses. So is a report that shows Trivy read none of
the packages the scan is for (``--require-class``): an image scan with no ``os-pkgs`` result,
``Results: null`` included, scanned nothing, and Trivy exits 0 on it.
"""

from __future__ import annotations

import argparse
import functools
import importlib.util
import json
import os
import re
import traceback
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from types import ModuleType

MARKER = "<!-- pdp-image-scan -->"
SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
BLOCKING_SEVERITIES = ("CRITICAL", "HIGH")
NVD_URL = "https://avd.aquasec.com/nvd/"
_WHITESPACE = re.compile(r"\s+")
# Only an id of exactly this shape is ever put inside a Markdown link target. Anything
# else is printed as plain text - see :func:`cve_link`.
_CVE_ID = re.compile(r"^CVE-\d{4}-\d+$")

# GitHub rejects an issue-comment body over 65536 characters with a 422, which would turn
# the comment step red on a report that is merely large. The body is rendered with
# progressively smaller per-table row caps until it fits; ``None`` means "no cap".
MAX_BODY_CHARS = 65000
ROW_CAPS: tuple[int | None, ...] = (None, 200, 50, 10, 0)


CLASSIFIER = Path(__file__).resolve().parent / "classify_image_cves.py"


@functools.cache
def load_classifier() -> ModuleType:
    """Load classify_image_cves.py by path on first use, since .github/scripts is not a package.

    Not at import: :func:`read_trivy` reads a classifier that cannot load as an unusable Trivy
    report, so the gate still writes ``parse_ok=false`` and its red comment rather than
    crashing before either.

    Raises:
        FileNotFoundError: The file is missing.
        Exception: Whatever running the file raises, such as a SyntaxError.
    """
    spec = importlib.util.spec_from_file_location("classify_image_cves", CLASSIFIER)
    if spec is None or spec.loader is None:
        msg = f"{CLASSIFIER} cannot be loaded as a module"
        raise ImportError(msg)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def escape_cell(text: object) -> str:
    r"""Make untrusted scanner text safe to drop into a Markdown table cell.

    CVE titles come from advisory feeds, not from this repo. A literal ``|`` ends the
    cell and shears the rest of the row off the table; a newline ends the row entirely;
    raw HTML renders as HTML in a GitHub comment; and ``[`` / ``]`` let advisory text
    build its own ``[Looks safe](https://evil.example)`` link inside a comment that
    carries this repo's bot identity. All four are neutralised here.

    This makes scanner text inert, but it does NOT make it safe to interpolate into a
    Markdown link TARGET - ``\|`` is not an escape inside ``(...)`` and a bare ``)``
    still closes the link. Targets go through :func:`cve_link` instead.

    Args:
        text: Any scanner-supplied value.

    Returns:
        A single-line, table-safe rendering, or ``-`` when the value is empty.
    """
    flat = _WHITESPACE.sub(" ", str(text)).strip()
    # `&` first: escaping it after `<` would turn `&lt;` into `&amp;lt;`.
    flat = flat.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    flat = flat.replace("[", "\\[").replace("]", "\\]")
    return flat.replace("|", "\\|") or "-"


def cve_link(cve: str) -> str:
    r"""Render an advisory id as a Markdown link, but only when it is safe to link.

    ``escape_cell`` protects the link TEXT and nothing else. A hostile advisory id such
    as ``CVE-9999-1|EXTRA) [x](http://evil`` would still shear the table cell and close
    the link early through the *target*, because a Markdown target is not escaped the
    same way a cell is: ``\|`` is not an escape inside ``(...)``, and the first ``)``
    ends the target whatever precedes it. Rather than invent an escaping scheme for a
    field that has exactly one legitimate shape, this allows the shape and prints
    everything else as inert text.

    Args:
        cve: Advisory id exactly as the scanner reported it.

    Returns:
        ``[CVE-x-y](https://avd.aquasec.com/nvd/cve-x-y)`` for a well-formed CVE id, and
        the escaped bare id - no link at all - for anything else.
    """
    text = escape_cell(cve)
    if not _CVE_ID.match(cve):
        return text
    return f"[{text}]({NVD_URL}{cve.lower()})"


def _cap_rows(findings: list[dict[str, Any]], cap: int | None) -> tuple[list[dict[str, Any]], int]:
    """Split findings into the ones to render and a count of the ones dropped."""
    if cap is None or len(findings) <= cap:
        return findings, 0
    return findings[:cap], len(findings) - cap


def _omitted_note(dropped: int) -> list[str]:
    """The line that replaces the rows a size cap removed.

    Deliberately NOT "see the job summary": the workflow appends this very same rendered
    body to ``$GITHUB_STEP_SUMMARY``, so pointing there would send a reader to an
    identically truncated table.
    """
    if not dropped:
        return []
    return [
        "",
        (
            f"_... and {dropped} more finding(s), omitted to fit GitHub's 65,536-character "
            f"comment limit. The full set is in this run's scan step logs and in the SARIF "
            f"report uploaded to code scanning._"
        ),
    ]


def read_json(path: Path | None) -> tuple[dict[str, Any] | None, str]:
    """Load a scanner report, reporting *why* it is unusable instead of guessing.

    Args:
        path: Report path, or None when the scanner was not asked to run.

    Returns:
        ``(data, "")`` on success, or ``(None, reason)`` where ``reason`` is a message
        naming the file and the problem.
    """
    if path is None:
        return None, "no report path was provided"
    if not path.is_file():
        return None, f"`{path}` does not exist - the scan step did not produce a report"
    raw = path.read_text(encoding="utf-8", errors="replace")
    if not raw.strip():
        return None, f"`{path}` is empty - the scan step wrote 0 usable bytes"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"`{path}` is not valid JSON: {exc}"
    if not isinstance(data, dict):
        return None, f"`{path}` is a JSON {type(data).__name__}, expected an object"
    return data, ""


def read_trivy(path: Path) -> tuple[dict[str, Any] | None, str]:
    """Load a Trivy JSON report, treating one not laid out as Trivy's as unusable.

    :func:`read_json`'s checks, then classify_image_cves.vulnerabilities()'s over the whole
    report: no ``SchemaVersion`` 2 (``{}``, a SARIF file), or a ``Results`` or
    ``Vulnerabilities`` level that is not a list of objects. A missing or null ``Results``
    or ``Vulnerabilities`` passes here; :func:`format_report` then decides whether the scan
    read anything. A classifier that cannot load leaves the layout unchecked, so the report is
    unusable then too; the traceback goes to stderr.

    Args:
        path: The Trivy report path.

    Returns:
        ``(data, "")`` on success, or ``(None, reason)`` where ``reason`` names the file and
        the problem.
    """
    data, error = read_json(path)
    if data is None:
        return None, error
    try:
        classifier = load_classifier()
    except Exception as exc:  # noqa: BLE001
        # Any load failure has to become parse_ok=false, never a crash.
        traceback.print_exception(exc)
        reason = (
            f"{CLASSIFIER.name}, which checks the report's layout, did not load: "
            f"{type(exc).__name__}: {exc}"
        )
        return None, reason
    try:
        list(classifier.vulnerabilities(data, path))
    except classifier.ReportUnreadableError as exc:
        return None, str(exc)
    return data, ""


def collect_trivy(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten ``Results[].Vulnerabilities[]``, de-duplicating on (package, CVE).

    The traversal is classify_image_cves.vulnerabilities(), shape-anchored on purpose. A
    recursive walk over the document double-counts, because Trivy nests a second
    ``Severity`` inside each advisory's per-source ``CVSS`` block. It never skips an entry
    that does not fit, which would turn a broken scan into "No CRITICAL or HIGH findings".

    Args:
        data: A parsed Trivy JSON report, as :func:`read_trivy` returns it.

    Returns:
        Findings sorted by severity, then package, then CVE id.

    Raises:
        classify_image_cves.ReportUnreadableError: ``data`` is not laid out as a Trivy JSON
            report. :func:`read_trivy` refuses such a report before it gets here.
    """
    findings: dict[tuple[str, str], dict[str, Any]] = {}
    for result, vuln in load_classifier().vulnerabilities(data, "the Trivy report"):
        pkg = str(vuln.get("PkgName") or "?")
        cve = str(vuln.get("VulnerabilityID") or "?")
        findings.setdefault(
            (pkg, cve),
            {
                "pkg": pkg,
                "cve": cve,
                "severity": str(vuln.get("Severity") or "UNKNOWN").upper(),
                "installed": str(vuln.get("InstalledVersion") or "?"),
                "fixed": str(vuln.get("FixedVersion") or ""),
                "title": str(vuln.get("Title") or "").strip(),
                "type": str(result.get("Type") or "?"),
            },
        )
    return sorted(
        findings.values(),
        key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["pkg"], f["cve"]),
    )


def _scout_rules(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    driver = (run.get("tool") or {}).get("driver") or {}
    return {r["id"]: r for r in driver.get("rules") or [] if isinstance(r, dict) and r.get("id")}


def _scout_severity(rule: dict[str, Any], result: dict[str, Any]) -> str:
    """Recover a severity name from a SARIF rule, falling back to the result level.

    ``security-severity`` is an OPTIONAL SARIF rule property, so absent is a normal case
    and not an error: Scout omits it on rules it has no CVSS score for. It is handled
    with an explicit ``is None`` test rather than by letting ``float(None)`` raise,
    because the two failure modes deserve the same fallback but only one of them is
    exceptional - and because ``float()`` is typed to reject ``None`` outright, so the
    old ``try`` was a static-analysis error that happened to work at runtime.

    Args:
        rule: The SARIF ``reportingDescriptor`` for this result, or ``{}`` when the run
            declared no matching rule.
        result: The SARIF result itself, used for its ``level`` fallback.

    Returns:
        One of CRITICAL, HIGH, MEDIUM, LOW or UNKNOWN.
    """
    raw = (rule.get("properties") or {}).get("security-severity")
    score: float | None = None
    if raw is not None:
        try:
            score = float(raw)
        except (TypeError, ValueError):
            score = None
    if score is not None:
        for floor, name in ((9.0, "CRITICAL"), (7.0, "HIGH"), (4.0, "MEDIUM"), (0.1, "LOW")):
            if score >= floor:
                return name
        return "UNKNOWN"
    levels = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}
    return levels.get(result.get("level") or "", "UNKNOWN")


def collect_scout(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a Docker Scout SARIF document into one row per rule id (CVE).

    Args:
        data: A parsed SARIF document.

    Returns:
        Findings sorted by severity, then CVE id.
    """
    findings: dict[str, dict[str, Any]] = {}
    for run in data.get("runs") or []:
        if not isinstance(run, dict):
            continue
        rules = _scout_rules(run)
        for result in run.get("results") or []:
            if not isinstance(result, dict):
                continue
            cve = result.get("ruleId") or "?"
            rule = rules.get(cve, {})
            detail = (result.get("message") or {}).get("text") or ""
            if not detail:
                detail = (rule.get("shortDescription") or {}).get("text") or ""
            findings.setdefault(
                cve,
                {"cve": cve, "severity": _scout_severity(rule, result), "detail": detail[:200]},
            )
    return sorted(findings.values(), key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["cve"]))


def tally(
    trivy_findings: list[dict[str, Any]], scout_findings: list[dict[str, Any]]
) -> dict[str, int]:
    """Count findings across both scanners, de-duplicated on CVE id.

    The same CVE reported by Trivy and Scout is one problem, not two, and the worse of
    the two severities wins.

    Args:
        trivy_findings: Rows from :func:`collect_trivy`.
        scout_findings: Rows from :func:`collect_scout`.

    Returns:
        ``{"critical": int, "high": int, "total": int}``.
    """
    worst: dict[str, str] = {}
    for finding in [*trivy_findings, *scout_findings]:
        current = worst.get(finding["cve"])
        rank = SEVERITY_RANK.get(finding["severity"], 9)
        if current is None or rank < SEVERITY_RANK.get(current, 9):
            worst[finding["cve"]] = finding["severity"]
    severities = list(worst.values())
    return {
        "critical": severities.count("CRITICAL"),
        "high": severities.count("HIGH"),
        "total": len(severities),
    }


def _trivy_rows(findings: list[dict[str, Any]], cap: int | None = None) -> list[str]:
    rows = [
        "| Severity | Package | Installed | CVE | Fixed in | Type |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    shown, dropped = _cap_rows(findings, cap)
    for f in shown:
        fixed = f"`{escape_cell(f['fixed'])}`" if f["fixed"] else "_none available_"
        rows.append(
            f"| {escape_cell(f['severity'])} | `{escape_cell(f['pkg'])}` "
            f"| `{escape_cell(f['installed'])}` | {cve_link(f['cve'])} "
            f"| {fixed} | {escape_cell(f['type'])} |"
        )
    return rows + _omitted_note(dropped)


def _scout_rows(findings: list[dict[str, Any]], cap: int | None = None) -> list[str]:
    rows = ["| Severity | CVE | Detail |", "| --- | --- | --- |"]
    shown, dropped = _cap_rows(findings, cap)
    rows += [
        f"| {escape_cell(f['severity'])} | {cve_link(f['cve'])} | {escape_cell(f['detail'])} |"
        for f in shown
    ]
    return rows + _omitted_note(dropped)


def _fold(title: str, rows: list[str]) -> list[str]:
    return ["<details>", f"<summary>{title}</summary>", "", *rows, "", "</details>"]


def _split(findings: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    top = [f for f in findings if f["severity"] in BLOCKING_SEVERITIES]
    return top, [f for f in findings if f["severity"] not in BLOCKING_SEVERITIES]


def _trivy_section(findings: list[dict[str, Any]], error: str, cap: int | None = None) -> list[str]:
    lines = ["### Trivy", ""]
    if error:
        return [*lines, f":x: **Trivy report unavailable.** {error}", ""]
    top, rest = _split(findings)
    lines += _trivy_rows(top, cap) if top else ["No CRITICAL or HIGH findings."]
    if rest:
        lines += ["", *_fold(f"{len(rest)} finding(s) below HIGH", _trivy_rows(rest, cap))]
    return [*lines, ""]


def _scout_section(
    findings: list[dict[str, Any]], error: str, *, requested: bool, cap: int | None = None
) -> list[str]:
    lines = ["### Docker Scout", ""]
    if not requested:
        return [*lines, "_Docker Scout did not run for this image._", ""]
    if error:
        return [*lines, f":x: **Docker Scout results unavailable.** {error}", ""]
    top, rest = _split(findings)
    lines += _scout_rows(top, cap) if top else ["No CRITICAL or HIGH findings."]
    if rest:
        lines += ["", *_fold(f"{len(rest)} finding(s) below HIGH", _scout_rows(rest, cap))]
    return [*lines, ""]


def _headline(counts: dict[str, int], trivy_error: str, scout_error: str) -> str:
    if trivy_error:
        return ":x: **Scan report could not be parsed - treat this as a FAILURE, not as clean.**"
    if scout_error:
        return (
            ":x: **Docker Scout results could not be parsed - treat this as a FAILURE, "
            "not as clean.**"
        )
    if counts["critical"] or counts["high"]:
        return (
            f":x: **{counts['critical']} CRITICAL / {counts['high']} HIGH** finding(s) "
            "after waivers."
        )
    return ":white_check_mark: **No CRITICAL or HIGH findings** after waivers."


def _footer(scanners: list[str]) -> list[str]:
    ran = ", ".join(scanners) if scanners else "no scanner"
    line = f"_Scanned by {ran}. Waivers: `.trivyignore.yaml` + `.docker/scout/pdp-v2.vex.json`._"
    server = os.environ.get("GITHUB_SERVER_URL", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    if server and repo and run_id:
        line += f" [View run]({server}/{repo}/actions/runs/{run_id})"
    return ["---", "", line]


def scanned_error(trivy: dict[str, Any], scan_class: str) -> str:
    """Why the report shows Trivy read none of the `scan_class` packages; empty when it did.

    Args:
        trivy: A parsed Trivy JSON report, as :func:`read_trivy` returns it.
        scan_class: The `Class` the scan must have produced, one of
            classify_image_cves.SCANNED_CLASSES.

    Returns:
        classify_image_cves.require_scanned()'s reason, or ``""``.
    """
    classifier = load_classifier()
    try:
        classifier.require_scanned(trivy, "the Trivy report", scan_class)
    except classifier.ReportUnreadableError as exc:
        return str(exc)
    return ""


def format_report(
    trivy: dict[str, Any] | None,
    scout: dict[str, Any] | None,
    image: str,
    *,
    trivy_error: str = "",
    scout_error: str = "",
    scan_class: str = "os-pkgs",
) -> tuple[str, dict[str, Any]]:
    """Render the sticky-comment body and the counts the workflow gates on.

    Args:
        trivy: Parsed Trivy JSON from :func:`read_trivy`, or None when it could not be read.
        scout: Parsed Docker Scout SARIF, or None when Scout did not run or failed.
        image: Image reference the scan targeted, e.g. ``permitio/pdp-v2:next``.
        trivy_error: Why the Trivy report is unusable; empty when it parsed.
        scout_error: Why the Scout SARIF is unusable; empty when it parsed or was
            never requested.
        scan_class: The Trivy result `Class` the scan must have produced: ``os-pkgs`` for an
            image, ``lang-pkgs`` for a lockfile. A report without one is unusable.

    Returns:
        ``(markdown, counts)``. ``counts`` carries ``critical``, ``high``, ``total``
        and ``parse_ok``. ``parse_ok`` is False whenever a requested report could not
        be parsed or shows Trivy read none of the `scan_class` packages, and the counts are
        then meaningless by design. The markdown is kept under :data:`MAX_BODY_CHARS` by
        capping table ROWS only; the counts it reports always cover every finding.
    """
    trivy_findings = collect_trivy(trivy) if trivy is not None else []
    if trivy is not None and not trivy_error:
        trivy_error = scanned_error(trivy, scan_class)
    scout_requested = scout is not None or bool(scout_error)
    scout_findings = collect_scout(scout) if scout is not None else []
    counts = tally(trivy_findings, scout_findings)
    counts["parse_ok"] = not trivy_error and not scout_error

    scanners = [] if trivy_error else ["Trivy"]
    if scout is not None:
        scanners.append("Docker Scout")

    head = [
        MARKER,
        "## PDP image vulnerability report",
        "",
        f"**Image:** `{escape_cell(image)}`",
        "",
        _headline(counts, trivy_error, scout_error),
        "",
    ]
    # Try the full table first and only shrink if it does not fit. The counts in the
    # headline and in `counts` are NEVER capped - only the per-row detail is - so a
    # truncated body still gates on, and still announces, every finding.
    body = ""
    for cap in ROW_CAPS:
        lines = [
            *head,
            *_trivy_section(trivy_findings, trivy_error, cap),
            *_scout_section(scout_findings, scout_error, requested=scout_requested, cap=cap),
            *_footer(scanners),
        ]
        body = "\n".join(lines) + "\n"
        if len(body) <= MAX_BODY_CHARS:
            break
    return body, counts


def parse_args() -> argparse.Namespace:
    """Parse the command line."""
    ap = argparse.ArgumentParser(description="Render the unified image-scan PR comment.")
    ap.add_argument("--trivy", required=True, type=Path, help="Trivy JSON report")
    ap.add_argument("--scout-sarif", type=Path, help="Docker Scout SARIF report (optional)")
    ap.add_argument("--image", required=True, help="Image reference that was scanned")
    # classify_image_cves.SCANNED_CLASSES' keys. Not read from there: the classifier loads on
    # first use, so that a classifier that does not load still yields a red comment.
    ap.add_argument(
        "--require-class",
        choices=("os-pkgs", "lang-pkgs"),
        default="os-pkgs",
        help=(
            "The Trivy result Class the scan must have produced: os-pkgs (default) for an image, "
            "lang-pkgs for a filesystem scan of lockfiles. A report without one sets "
            "parse_ok=false."
        ),
    )
    ap.add_argument("--out", type=Path, help="Write the Markdown body here as well as stdout")
    ap.add_argument("--github-output", type=Path, help="Append counts here ($GITHUB_OUTPUT)")
    return ap.parse_args()


def main() -> int:
    """Render the image-scan PR comment and write its counts for the workflow.

    Returns:
        Always 0; the workflow's fail step gates on the counts it reads from the output.
    """
    args = parse_args()
    trivy, trivy_error = read_trivy(args.trivy)
    scout, scout_error = (None, "")
    if args.scout_sarif is not None:
        scout, scout_error = read_json(args.scout_sarif)

    body, counts = format_report(
        trivy,
        scout,
        args.image,
        trivy_error=trivy_error,
        scout_error=scout_error,
        scan_class=args.require_class,
    )
    print(body)
    if args.out:
        args.out.write_text(body, encoding="utf-8")
    if args.github_output:
        with args.github_output.open("a", encoding="utf-8") as fh:
            fh.write(f"critical={counts['critical']}\n")
            fh.write(f"high={counts['high']}\n")
            fh.write(f"total={counts['total']}\n")
            fh.write(f"parse_ok={str(counts['parse_ok']).lower()}\n")
    # Always 0: a non-zero exit here would skip the comment step and leave the PR
    # silent. The workflow's fail step gates on parse_ok / critical / high.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
