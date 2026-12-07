#!/usr/bin/env python3
"""Decide the pdp-tester step from the tester's exit status and its log.

The end-to-end tester ends a run with its own count of the cases it executed: `All N tests
passed!` when every case passed, `Summary: P/N tests passed, F failed` otherwise. Which
cases run is decided by the pinned tester commit and EXCLUDE_TESTS, so a bump or a wider
exclusion can shrink the run without failing it. This fails the step when the tester exited
non-zero, when its log says cases failed or did not run, when the summary line is missing,
or when it executed fewer cases than `--min-cases`, the floor the workflow keeps.

Exit codes: 0 when the run passes, 1 when it does not, 2 when there is no log to read.
"""

import argparse
import re
from dataclasses import dataclass
from pathlib import Path

EXIT_PROBLEMS = 1
EXIT_UNREADABLE = 2

_ALL_PASSED = re.compile(r"All (?P<total>\d+) tests passed!")
_SUMMARY = re.compile(
    r"Summary: (?P<passed>\d+)/(?P<total>\d+) tests passed, (?P<failed>\d+) failed"
)
_FAILED = re.compile(r"\d+/\d+ test cases failed")
_NOT_RUN = re.compile(r"\d+/\d+ test cases did not run")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


@dataclass(frozen=True)
class Run:
    """What the tester's log says about the run."""

    executed: int | None
    failed: int
    cases_failed: bool
    cases_not_run: bool


def read_log(log: str) -> Run:
    """Read the tester's summary out of its log.

    Args:
        log: The tester's combined output, colour codes and all.

    Returns:
        The executed count from the last summary line (None when there is none), its failed
        count, and whether the tester logged failed or unrun cases.
    """
    text = _ANSI.sub("", log)
    executed: int | None = None
    failed = 0
    for line in text.splitlines():
        if match := _ALL_PASSED.search(line):
            executed, failed = int(match["total"]), 0
        elif match := _SUMMARY.search(line):
            executed, failed = int(match["total"]), int(match["failed"])
    return Run(
        executed=executed,
        failed=failed,
        cases_failed=_FAILED.search(text) is not None,
        cases_not_run=_NOT_RUN.search(text) is not None,
    )


def problems(run: Run, exit_status: int, min_cases: int) -> list[str]:
    """Everything wrong with the run.

    Args:
        run: The tester's log, from :func:`read_log`.
        exit_status: The tester's exit status.
        min_cases: The fewest cases the run may execute.

    Returns:
        One message per problem; empty when the run passes.
    """
    found = []
    if run.failed or run.cases_failed:
        found.append("Some test cases failed. The failure details are in the tester's log above.")
    if run.cases_not_run:
        found.append("Some test cases did not run; the tester was stopped. See its log above.")
    if exit_status != 0:
        found.append(f"The end-to-end tester exited with status {exit_status}.")
    if run.executed is None:
        found.append(
            "The tester's log has no summary line ('All N tests passed!' or 'Summary: P/N tests "
            "passed'), so nothing shows that any case ran."
        )
    elif run.executed < min_cases:
        found.append(
            f"The end-to-end tester executed {run.executed} case(s), below the floor of "
            f"{min_cases}. If a bump or EXCLUDE_TESTS removed cases on purpose, lower "
            f"MIN_PDP_TESTER_CASES in the same change; otherwise find out why they no "
            f"longer run."
        )
    return found


def main(argv: list[str] | None = None) -> int:
    """Check the tester's run and print the verdict.

    Args:
        argv: The command-line arguments; None reads sys.argv.

    Returns:
        0 when the run passes, :data:`EXIT_PROBLEMS` when it does not, :data:`EXIT_UNREADABLE`
        when the log does not exist.
    """
    ap = argparse.ArgumentParser(description="Fail the pdp-tester step unless enough cases ran.")
    ap.add_argument("--log", type=Path, required=True, help="The tester's captured output.")
    ap.add_argument("--exit-status", type=int, required=True, help="The tester's exit status.")
    ap.add_argument("--min-cases", type=int, required=True, help="Fewest cases the run may run.")
    args = ap.parse_args(argv)
    if not args.log.is_file():
        print(f"::error title=pdp-tester log missing::{args.log} does not exist.")
        return EXIT_UNREADABLE
    run = read_log(args.log.read_text(encoding="utf-8", errors="replace"))
    found = problems(run, args.exit_status, args.min_cases)
    for problem in found:
        print(f"::error title=pdp-tester::{problem}")
    executed = "no summary" if run.executed is None else f"{run.executed} case(s) executed"
    print(f"pdp-tester: {executed}, floor {args.min_cases}, exit status {args.exit_status}.")
    return EXIT_PROBLEMS if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
