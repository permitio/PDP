#!/usr/bin/env bash
# Fail the release scan when the release image has unwaived CRITICAL or HIGH findings, or when the
# scan report is missing or unparseable. Nothing is published after a failure here.
#
# Inputs (environment): ARCH, DIGEST, PARSE_OK, CRITICAL, HIGH.
set -euo pipefail

if [ -z "${PARSE_OK:-}" ]; then
  echo "::error::linux/${ARCH}: no scan report was produced, so this release image is UNVERIFIED and will not be published. An earlier step in this job failed - fix that rather than re-running past it."
  exit 1
fi
if [ "$PARSE_OK" != "true" ]; then
  echo "::error::linux/${ARCH}: the Trivy or Docker Scout report for ${DIGEST} is missing, could not be parsed, or shows Trivy read no OS packages. Treating such a report as clean is how a zero-byte file ships a vulnerable image; see the job summary."
  exit 1
fi
if [ "${CRITICAL:-0}" -ne 0 ] || [ "${HIGH:-0}" -ne 0 ]; then
  echo "::error::linux/${ARCH}: ${DIGEST} has ${CRITICAL} CRITICAL / ${HIGH} HIGH findings. NOTHING was published. Fix and cut a new release, or waive in .trivyignore.yaml AND .docker/scout/pdp-v2.vex.json."
  exit 1
fi
echo "linux/${ARCH}: ${DIGEST} has no unwaived CRITICAL/HIGH findings."
