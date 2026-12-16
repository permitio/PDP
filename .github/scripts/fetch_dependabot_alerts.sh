#!/usr/bin/env bash
# Save the repository's open Dependabot alerts as one JSON array, for the scheduled security
# scan. Fails, naming the likely cause, when the alerts API cannot be read.
#
# Usage: fetch_dependabot_alerts.sh <output file>
# Inputs (environment): REPO, GH_TOKEN.
set -euo pipefail

out="${1:?usage: fetch_dependabot_alerts.sh <output file>}"

# --paginate merges the pages into one JSON array, which is what the scripts
# expect. Without it a repo with more than 100 open alerts silently reports
# only the first page.
if ! gh api --paginate \
  "repos/${REPO}/dependabot/alerts?state=open&per_page=100" \
  >"$out"; then
  echo "::error::Could not read Dependabot alerts for ${REPO}. A 403 here means" \
    "GITHUB_TOKEN lacks 'vulnerability-alerts: read' - check that this" \
    "workflow's permissions block still grants it and that GitHub Advanced" \
    "Security/Dependabot alerts are enabled on the repo." >&2
  exit 1
fi
