#!/usr/bin/env bash
# Fail the pytests-side python audit on a HIGH or CRITICAL advisory, and fail closed when the Trivy
# scan did not read the whole uv.lock. Writes python-audit.md to the job summary.
#
# Inputs (environment): REPORT_OUTCOME, PARSE_OK, CRITICAL, HIGH, GITHUB_RUN_ID,
# GITHUB_STEP_SUMMARY. Reads python-audit.md and trivy-fs.json in the current directory.
set -euo pipefail

if [ "${REPORT_OUTCOME}" != success ] || [ "${PARSE_OK:-}" != true ]; then
  echo "::error title=python audit did not complete::The Trivy report could not be" \
    "produced or parsed (outcome=${REPORT_OUTCOME}, parse_ok=${PARSE_OK:-unset})." \
    "A scan that did not run is not a clean scan."
  exit 2
fi
if ! jq -e 'any(.Results[]? | select(.Type == "uv") | .Packages[]?; .Dev == true)' \
  trivy-fs.json >/dev/null; then
  echo "::error title=python audit did not complete::The report has no uv.lock dev" \
    "dependencies, so Trivy did not read the whole lockfile."
  exit 2
fi
cat python-audit.md >>"$GITHUB_STEP_SUMMARY"
# Advisory text is third-party, so workflow commands are off while the report prints.
STOP_TOKEN="python-audit-${GITHUB_RUN_ID}-${RANDOM}"
echo "::group::python audit report"
echo "::stop-commands::${STOP_TOKEN}"
cat python-audit.md
echo "::${STOP_TOKEN}::"
echo "::endgroup::"
if [ "${CRITICAL:-0}" -eq 0 ] && [ "${HIGH:-0}" -eq 0 ]; then
  echo "python audit: no unwaived HIGH or CRITICAL advisories."
  exit 0
fi
echo "::error title=python audit::${CRITICAL} CRITICAL and ${HIGH} HIGH unwaived" \
  "advisories in the Python dependencies; the table is in the job summary." \
  "Upgrade the package (for uv.lock: uv lock --upgrade-package NAME), or, only" \
  "with a written reachability argument, waive the CVE in both .trivyignore.yaml" \
  "and .docker/scout/pdp-v2.vex.json, which the waiver-parity hook keeps in step."
exit 1
