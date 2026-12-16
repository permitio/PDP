#!/usr/bin/env python3
"""Fail the pytests job when its JUnit report shows tests that did not run.

pytest exits 0 when every collected test was skipped, and a skipped test is green in the job
log: a test that skips because a tool or a service is missing on the runner stops testing
anything without failing. The job runs pytest with `--junitxml`, and this reads that report.
It fails when no test ran, or when a test was skipped or marked xfail without an entry in
ALLOWED_SKIPS.

ALLOWED_SKIPS maps a test's id, `<classname>::<name>` as this script prints it, to the ticket
that tracks running it again and the reason, as "PER-1234: why it cannot run in CI". An entry
without a ticket, or whose test did not skip, is an error too, so the list holds live skips only.

Exit codes: 0 when the report passes, 1 when it shows a problem, 2 when there is no readable
report to check.
"""

import argparse
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

EXIT_PROBLEMS = 1
EXIT_UNREADABLE = 2

# Skipped tests the job accepts: test id -> "TICKET-123: reason". Empty: every test runs in CI.
ALLOWED_SKIPS: dict[str, str] = {}

_TICKET = re.compile(r"^[A-Z][A-Z0-9]*-\d+: \S")


class ReportUnreadableError(Exception):
    """The JUnit report is missing or is not a pytest JUnit report."""


@dataclass
class Tally:
    """What the report says ran: how many tests, and the skipped ones by id with pytest's reason."""

    ran: int = 0
    skipped: dict[str, str] = field(default_factory=dict)


def read_report(path: Path) -> Tally:
    """Count the test cases in a pytest JUnit report.

    Args:
        path: The file `pytest --junitxml` wrote.

    Returns:
        How many tests ran (passed, failed or errored), and those that were skipped or marked
        xfail, which JUnit reports as skipped.

    Raises:
        ReportUnreadableError: The file is missing, is not XML, or is not a JUnit report.
    """
    if not path.is_file():
        msg = f"{path} does not exist: pytest wrote no JUnit report. Check the pytest step."
        raise ReportUnreadableError(msg)
    try:
        # ElementTree's known XML attacks need a hostile document; this one is the JUnit report
        # the pytest run in the same job just wrote.
        root = ET.parse(path).getroot()  # noqa: S314
    except ET.ParseError as exc:
        msg = f"{path} is not valid XML ({exc}): the pytest run did not finish writing it."
        raise ReportUnreadableError(msg) from exc
    if root.tag not in {"testsuites", "testsuite"}:
        msg = f"{path} is not a JUnit report: its root element is <{root.tag}>."
        raise ReportUnreadableError(msg)
    tally = Tally()
    for case in root.iter("testcase"):
        test_id = f"{case.get('classname', '')}::{case.get('name', '')}"
        skipped = case.find("skipped")
        if skipped is None:
            tally.ran += 1
            continue
        kind = "xfail" if skipped.get("type") == "pytest.xfail" else "skipped"
        message = skipped.get("message") or ""
        tally.skipped[test_id] = f"{kind}: {message}" if message else kind
    return tally


def problems(tally: Tally, allowed: Mapping[str, str]) -> list[str]:
    """Everything wrong with the run the report describes.

    Args:
        tally: The report, from :func:`read_report`.
        allowed: The accepted skips, test id -> "TICKET-123: reason".

    Returns:
        One message per problem; empty when the run passes.
    """
    found: list[str] = []
    if tally.ran == 0:
        found.append(
            "No test ran: pytest collected nothing, or skipped everything it collected. "
            "A suite that ran nothing has checked nothing."
        )
    found += [
        f"{test_id} did not run ({why}). Make it run in CI, or add it to ALLOWED_SKIPS in "
        f'.github/scripts/check_junit.py as "{test_id}": "TICKET-123: why it cannot run here".'
        for test_id, why in sorted(tally.skipped.items())
        if test_id not in allowed
    ]
    found += [
        f'ALLOWED_SKIPS entry "{test_id}" does not start with a ticket, as '
        f'"TICKET-123: reason". Name the ticket that tracks running it again.'
        for test_id, reason in sorted(allowed.items())
        if not _TICKET.match(reason)
    ]
    found += [
        f'ALLOWED_SKIPS entry "{test_id}" names a test that did not skip. Delete the entry.'
        for test_id in sorted(allowed)
        if test_id not in tally.skipped
    ]
    return found


def _escape(message: str) -> str:
    """Escape a workflow-command message: test ids come from the code under test."""
    return message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main(argv: list[str] | None = None) -> int:
    """Check the pytest JUnit report and print the verdict.

    Args:
        argv: The command-line arguments; None reads sys.argv.

    Returns:
        0 when the run passes, :data:`EXIT_PROBLEMS` on a problem, :data:`EXIT_UNREADABLE`
        when there is no readable report.
    """
    ap = argparse.ArgumentParser(description="Fail when a pytest JUnit report shows untested code.")
    ap.add_argument("--report", type=Path, required=True, help="The `pytest --junitxml` file.")
    args = ap.parse_args(argv)
    try:
        tally = read_report(args.report)
    except ReportUnreadableError as exc:
        print(f"::error title=pytest report unreadable::{_escape(str(exc))}")
        return EXIT_UNREADABLE
    found = problems(tally, ALLOWED_SKIPS)
    for problem in found:
        print(f"::error title=pytest did not test everything::{_escape(problem)}")
    print(
        f"pytest: {tally.ran} test(s) ran, {len(tally.skipped)} skipped "
        f"({len(ALLOWED_SKIPS)} allowed)."
    )
    return EXIT_PROBLEMS if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
