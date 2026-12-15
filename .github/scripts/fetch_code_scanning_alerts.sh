#!/usr/bin/env bash
# Save the open code scanning alerts on the default branch, for the scheduled security
# scan's Slack message: `{"alerts": [{"tool", "severity", "rule", "url"}]}`, where
# `severity` is the rule's security severity when it has one, else its plain severity.
#
# Usage: fetch_code_scanning_alerts.sh <output file>
# Inputs (environment): REPO, GH_TOKEN (security-events: read).
# Prints nothing about the alerts: this repository's Actions logs are public.
#
# Exit codes: 0 saved; 1 the alerts API could not be read.
set -euo pipefail

out="${1:?usage: fetch_code_scanning_alerts.sh <output file>}"
pages="${out}.pages"

# --paginate writes one JSON array per page; jq -s joins them.
if ! gh api --paginate "repos/${REPO}/code-scanning/alerts?state=open&per_page=100" >"${pages}"; then
  echo "::error title=Code scanning alerts not read::Could not read the open code scanning" \
    "alerts of ${REPO}. A 403 means GITHUB_TOKEN lacks 'security-events: read'; check the" \
    "code-scanning job's permissions." >&2
  exit 1
fi
jq -s '{alerts: [.[][] | {
  tool: (.tool.name // "unknown"),
  severity: (.rule.security_severity_level // .rule.severity),
  rule: (.rule.id // ""),
  url: (.html_url // "")
}]}' "${pages}" >"${out}"
