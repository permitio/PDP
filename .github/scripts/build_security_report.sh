#!/usr/bin/env bash
# Write what the scheduled security scan's scanner reports under reports/ found, one file per
# report, with format_security_report.py, for the scan's Slack message. Fails only when the
# formatter does: a missing scanner report is an incomplete file, not an error here.
#
# Inputs (environment): MATRIX (the resolve-tags job's `{"include": [{"tag": ...}]}`, empty
# when that job failed), FINDINGS_DIR (where to write the files).
set -euo pipefail

args=()
# One --trivy per tag that was MEANT to be scanned, so a leg that uploaded nothing
# reads as incomplete instead of disappearing from the message.
while IFS= read -r tag; do
  args+=(--trivy "${tag}=reports/trivy-${tag}.json")
done < <(printf '%s' "${MATRIX:-}" | jq -r '.include[]?.tag')

uv run --no-project --with pyyaml==6.0.3 \
  python "$(dirname "$0")/format_security_report.py" \
  ${args[@]+"${args[@]}"} \
  --scout "latest=reports/scout-latest-gate.sarif" \
  --python-trivy reports/trivy-python.json \
  --pip-audit "uv.lock=reports/pip-audit-uv-lock.json" \
  --pip-audit "test_offline_mode/requirements.txt=reports/pip-audit-offline-mode.json" \
  --cargo reports/cargo-audit.json \
  --dependabot reports/dependabot-alerts.json \
  --findings-dir "${FINDINGS_DIR:?FINDINGS_DIR names the directory to write}"
