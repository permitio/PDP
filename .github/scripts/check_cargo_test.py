#!/usr/bin/env python3
"""Fail rust-ci when `cargo test` ran fewer tests than the floor the workflow keeps.

cargo test prints a `test result:` line for each test binary and doc-test run. Tests can leave
the run without failing anything: a workspace member dropped from the build, a `mod tests` no
longer declared, a cfg that stopped matching, or ignored tests run without --include-ignored.
This reads the step's log, sums the `passed` counts, and fails when the log has no `test result:`
line, when a line reports a failure, or when the sum is below `--min-passed`.

Exit codes: 0 when the run passes, 1 when it does not, 2 when there is no log to read.
"""

import argparse
import re
from dataclasses import dataclass, field
from pathlib import Path

EXIT_PROBLEMS = 1
EXIT_UNREADABLE = 2

# A line of the step's own output, or of the job log GitHub serves, which stamps each line.
_RESULT = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}T\S+Z )?"
    r"test result: (?P<status>\S+)\. (?P<passed>\d+) passed; (?P<failed>\d+) failed;"
)
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


@dataclass
class Tally:
    """The `test result:` lines of one cargo test log, summed."""

    runs: int = 0
    passed: int = 0
    failed: int = 0
    statuses: set[str] = field(default_factory=set)


def tally(log: str) -> Tally:
    """Sum every `test result:` line in a cargo test log.

    Args:
        log: The log, colour codes and all.

    Returns:
        How many test runs reported, and their passed and failed counts summed.
    """
    total = Tally()
    for line in _ANSI.sub("", log).splitlines():
        match = _RESULT.match(line)
        if match is None:
            continue
        total.runs += 1
        total.passed += int(match["passed"])
        total.failed += int(match["failed"])
        total.statuses.add(match["status"])
    return total


def problems(result: Tally, min_passed: int) -> list[str]:
    """Everything wrong with the run.

    Args:
        result: The summed log, from :func:`tally`.
        min_passed: The fewest passed tests the run may report.

    Returns:
        One message per problem; empty when the run passes.
    """
    if result.runs == 0:
        return [
            "cargo test printed no `test result:` line, so no test binary ran. Read the step's log."
        ]
    found = []
    if result.failed or result.statuses - {"ok"}:
        found.append(f"cargo test reported {result.failed} failed test(s). Read the step's log.")
    if result.passed < min_passed:
        found.append(
            f"cargo test passed {result.passed} test(s) in {result.runs} test run(s), below the "
            f"floor of {min_passed}. If tests were removed on purpose, lower MIN_RUST_TESTS in "
            f"tests.yml's rust-ci job to the new count; otherwise find the tests that stopped "
            f"running."
        )
    return found


def main(argv: list[str] | None = None) -> int:
    """Check a cargo test log against the floor and print the verdict.

    Args:
        argv: The command-line arguments; None reads sys.argv.

    Returns:
        0 when the run passes, :data:`EXIT_PROBLEMS` when it does not, :data:`EXIT_UNREADABLE`
        when the log does not exist.
    """
    ap = argparse.ArgumentParser(description="Fail when cargo test ran fewer tests than a floor.")
    ap.add_argument("--log", type=Path, required=True, help="The captured `cargo test` output.")
    ap.add_argument("--min-passed", type=int, required=True, help="Fewest passed tests allowed.")
    args = ap.parse_args(argv)
    if not args.log.is_file():
        print(f"::error title=cargo test log missing::{args.log} does not exist.")
        return EXIT_UNREADABLE
    result = tally(args.log.read_text(encoding="utf-8", errors="replace"))
    found = problems(result, args.min_passed)
    for problem in found:
        print(f"::error title=cargo test::{problem}")
    print(
        f"cargo test: {result.passed} passed, {result.failed} failed in {result.runs} test "
        f"run(s); floor {args.min_passed}."
    )
    return EXIT_PROBLEMS if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
