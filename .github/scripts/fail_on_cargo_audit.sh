#!/usr/bin/env bash
# Fail the cargo-audit job on a vulnerable crate in Cargo.lock, and fail closed when the report
# cannot be read or scanned no dependencies.
#
# Inputs (environment): PARSE_OK, VULNERABLE.
set -euo pipefail

if [ "${PARSE_OK:-}" != "true" ]; then
  echo "::error::cargo audit produced no readable report, or one that scanned no dependencies, so Cargo.lock is UNVERIFIED. The job summary says why."
  exit 2
fi
if ! [[ "${VULNERABLE:-}" =~ ^[0-9]+$ ]]; then
  echo "::error::cargo audit's vulnerable-crate count is not a number (got '${VULNERABLE:-}'), so Cargo.lock is UNVERIFIED."
  exit 2
fi
if [ "${VULNERABLE}" -gt 0 ]; then
  echo "::error::cargo audit found ${VULNERABLE} vulnerable crate(s) in Cargo.lock. See the job summary. Upgrade the crate (cargo update -p NAME), or - only with a written reachability argument - ignore the advisory in .cargo/audit.toml, on its own line ending in '# <reason>; expires YYYY-MM-DD'."
  exit 1
fi
echo "cargo audit: no vulnerable crates in Cargo.lock."
