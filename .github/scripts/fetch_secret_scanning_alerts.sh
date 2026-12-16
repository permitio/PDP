#!/usr/bin/env bash
# Save the open secret scanning alerts, without the secrets themselves (hide_secret=true),
# for the scheduled security scan's Slack message:
# `{"alerts": [{"type", "validity"}]}`. The message names types and links to the
# repository's alert list, never to one alert.
#
# GITHUB_TOKEN cannot read secret scanning alerts whatever the workflow grants, so GH_TOKEN
# is a GitHub App installation token with "Secret scanning alerts: read" on this repository.
#
# Usage: fetch_secret_scanning_alerts.sh <output file>
# Inputs (environment): REPO, GH_TOKEN.
# Prints nothing about the alerts: this repository's Actions logs are public.
#
# Exit codes: 0 saved; 1 the alerts API could not be read.
set -euo pipefail

out="${1:?usage: fetch_secret_scanning_alerts.sh <output file>}"
pages="${out}.pages"

if ! gh api --paginate \
  "repos/${REPO}/secret-scanning/alerts?state=open&hide_secret=true&per_page=100" >"${pages}"; then
  echo "::error title=Secret scanning alerts not read::Could not read the open secret" \
    "scanning alerts of ${REPO}. A 403 or 404 means the GitHub App behind" \
    "SECURITY_READER_APP_CLIENT_ID lacks 'Secret scanning alerts: read' on this repository." >&2
  exit 1
fi
jq -s '{alerts: [.[][] | {
  type: (.secret_type_display_name // .secret_type // "unknown"),
  validity: (.validity // "unknown")
}]}' "${pages}" >"${out}"
