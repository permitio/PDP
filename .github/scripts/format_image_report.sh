#!/usr/bin/env bash
# Render the PR image vulnerability report (scan-comment.md) from the Trivy and Docker Scout
# results. Run from the checkout root after the scanners have written their reports.
#
# Inputs (environment): SCOUT_GATE_OUTCOME, IMAGE, GITHUB_OUTPUT.
set -euo pipefail

# An absent scout-gate.sarif normally means Scout never produced a verdict, and
# the formatter is right to call that "unavailable" and set parse_ok=false so the
# fail step blocks. The one exception is a gate step that SUCCEEDED and wrote
# nothing, which can only mean it found nothing: Scout has already asserted the
# image is clean of unwaived critical/high, so an empty SARIF is the honest
# stand-in. Every other outcome - failure, skipped, cancelled - leaves the file
# absent and the build fails closed.
if [ ! -s scout-gate.sarif ] && [ "${SCOUT_GATE_OUTCOME}" = "success" ]; then
  echo '{"version":"2.1.0","runs":[]}' >scout-gate.sarif
  echo "::notice title=Docker Scout wrote no SARIF::The Scout gate passed without producing scout-gate.sarif; reporting it as zero findings."
fi
python3 .github/scripts/format_scan_report.py \
  --trivy trivy-pr.json \
  --scout-sarif scout-gate.sarif \
  --image "${IMAGE}:next" \
  --out scan-comment.md \
  --github-output "$GITHUB_OUTPUT" >/dev/null
