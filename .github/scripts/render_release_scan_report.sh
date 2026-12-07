#!/usr/bin/env bash
# Render the release scan report (scan-report.md) from the Trivy and Docker Scout results and
# append it to the job summary. Fails only when no image was extracted to scan.
#
# Inputs (environment): DIGEST, ARCH, SCOUT_OUTCOME, SCOUT_SARIF, REPORT_JSON, IMAGE, RELEASE_TAG,
# GITHUB_OUTPUT, GITHUB_STEP_SUMMARY.
set -euo pipefail

if [ -z "${DIGEST:-}" ]; then
  echo "::error::No linux/${ARCH} image was extracted, so nothing was scanned. See the extract step above."
  exit 1
fi
# Scout writes no SARIF when it finds nothing. After a SUCCESSFUL scan that can
# only mean zero findings, so an empty SARIF is the honest stand-in; after any other
# outcome the file stays absent, the formatter renders "unavailable" and sets
# parse_ok=false, and the fail step blocks the release.
if [ ! -s "$SCOUT_SARIF" ] && [ "$SCOUT_OUTCOME" = "success" ]; then
  echo '{"version":"2.1.0","runs":[]}' >"$SCOUT_SARIF"
fi
# The formatter always exits 0 by design - never gate on its exit code. It
# writes critical/high/total/parse_ok to $GITHUB_OUTPUT, and the fail step
# below is what turns those into a red job.
python3 .github/scripts/format_scan_report.py \
  --trivy "$REPORT_JSON" \
  --scout-sarif "$SCOUT_SARIF" \
  --image "${IMAGE}:${RELEASE_TAG} linux/${ARCH} (${DIGEST})" \
  --out scan-report.md \
  --github-output "$GITHUB_OUTPUT" >/dev/null
cat scan-report.md >>"$GITHUB_STEP_SUMMARY"
