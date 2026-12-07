#!/usr/bin/env bash
# Build the scheduled security scan's one Slack report from every scanner's raw report under
# reports/, with format_security_report.py. Fails only when the formatter does: a missing scanner
# report is a "did not complete" line in the report, not an error here.
#
# Inputs (environment): MATRIX (the resolve-tags job's `{"tag": [...]}`, empty when that job
# failed), REPO, RUN_URL. Writes security-report.txt and security-report-headline.txt, appends
# the report to GITHUB_STEP_SUMMARY, and writes notify, status, severe, unscored, headline and
# message to GITHUB_OUTPUT.
set -euo pipefail

args=(--repo "$REPO" --run-url "$RUN_URL")
# One --trivy per tag that was MEANT to be scanned, so a leg that uploaded nothing
# reads as "did not complete" instead of disappearing from the message.
while IFS= read -r tag; do
  args+=(--trivy "${tag}=reports/trivy-${tag}.json")
done < <(printf '%s' "$MATRIX" | jq -r '.tag[]?')

uv run --no-project --with pyyaml==6.0.3 \
  python "$(dirname "$0")/format_security_report.py" \
  "${args[@]}" \
  --scout "latest=reports/scout-latest-gate.sarif" \
  --cargo reports/cargo-audit.json \
  --dependabot reports/dependabot-alerts.json \
  --out security-report.txt \
  --headline-out security-report-headline.txt \
  --github-output "$GITHUB_OUTPUT"

cat security-report.txt >>"$GITHUB_STEP_SUMMARY"
# Random heredoc delimiters: the message carries third-party text (CVE titles,
# package names), and a fixed delimiter appearing inside it could forge outputs.
delim="PDP_REPORT_$(openssl rand -hex 16)"
{
  printf 'headline=%s\n' "$(cat security-report-headline.txt)"
  printf 'message<<%s\n%s\n%s\n' "$delim" "$(cat security-report.txt)" "$delim"
} >>"$GITHUB_OUTPUT"
