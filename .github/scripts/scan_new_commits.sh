#!/usr/bin/env bash
# Scan the commits a run adds for secrets with gitleaks. Run from the checkout root, with the
# gitleaks binary in the current directory.
#
# A pull request scans base..head. A push scans before..sha; a push that creates the branch,
# and the workflow_call run release.yml makes, have no earlier commit, so they scan the head
# commit alone. A range end missing from the checkout fails the job: gitleaks would read
# nothing there and report no leaks. Findings print with the secret redacted.
#
# Inputs (environment): EVENT_NAME, PR_BASE, PR_HEAD, PUSH_BEFORE, SHA, RUNNER_TEMP, GITHUB_RUN_ID.
set -euo pipefail

if [ "$EVENT_NAME" = pull_request ]; then
  BASE=$PR_BASE
  HEAD=$PR_HEAD
else
  BASE=${PUSH_BEFORE:-}
  HEAD=$SHA
fi
if [ -z "$BASE" ] || [ "$BASE" = 0000000000000000000000000000000000000000 ]; then
  BASE=
fi
for commit in "$HEAD" ${BASE:+"$BASE"}; do
  if ! git cat-file -e "${commit}^{commit}" 2>/dev/null; then
    echo "::error title=Secret scan did not run::Commit ${commit} is not in the" \
      "checkout, so there is no range to scan."
    exit 2
  fi
done
if [ -n "$BASE" ]; then
  LOG_OPTS="${BASE}..${HEAD}"
  echo "Scanning $(git rev-list --count "$LOG_OPTS") commit(s): ${LOG_OPTS}"
else
  LOG_OPTS="-1 ${HEAD}"
  echo "No earlier commit to compare with; scanning ${HEAD} alone."
fi
# A pull request must not be able to exempt its own secret, so every exemption comes from
# the base commit. The rules in .gitleaks.toml are the base's; a run with no base, or a base
# that predates the file, reads the checked-out copy.
CONFIG=.gitleaks.toml
if [ -n "$BASE" ] && git cat-file -e "${BASE}:.gitleaks.toml" 2>/dev/null; then
  CONFIG="${RUNNER_TEMP}/gitleaks.toml"
  git show "${BASE}:.gitleaks.toml" >"$CONFIG"
fi
# gitleaks also skips every fingerprint listed in the checkout's .gitleaksignore, whatever
# --gitleaks-ignore-path says, so the base's copy replaces it (or it goes when the base has
# none); a run with no base keeps it. --ignore-gitleaks-allow keeps a `gitleaks:allow`
# comment from hiding its line.
if [ -n "$BASE" ]; then
  rm -rf .gitleaksignore
  if git cat-file -e "${BASE}:.gitleaksignore" 2>/dev/null; then
    git show "${BASE}:.gitleaksignore" >.gitleaksignore
  fi
fi
rm -f gitleaks-report.json
status=0
./gitleaks git --redact --no-banner --ignore-gitleaks-allow --log-opts="${LOG_OPTS}" \
  --exit-code 1 --config "$CONFIG" --report-format json --report-path gitleaks-report.json . ||
  status=$?
if ! findings=$(jq -e 'arrays | length' gitleaks-report.json 2>/dev/null); then
  echo "::error title=Secret scan did not complete::gitleaks exited ${status} without" \
    "a readable report. See the log above."
  exit 2
fi
if [ "$findings" -gt 0 ]; then
  # File names come from the pull request, so workflow commands are off while they print.
  STOP_TOKEN="gitleaks-${GITHUB_RUN_ID}-${RANDOM}"
  echo "::stop-commands::${STOP_TOKEN}"
  jq -r '.[] | "\(.RuleID)\t\(.File):\(.StartLine)"' gitleaks-report.json
  echo "::${STOP_TOKEN}::"
  echo "::error title=Secret in a new commit::gitleaks found ${findings} secret(s)," \
    "listed above with the value redacted. A pushed secret is public: revoke it" \
    "first, then remove it from every commit in the range (the scan reads each" \
    "commit, not the final diff). A false positive gets a narrow allowlist entry" \
    "in .gitleaks.toml, with a comment saying why. The scan reads that file from" \
    "the base branch, so merge the entry in its own pull request first, then" \
    "update this branch."
  exit 1
fi
if [ "$status" -ne 0 ]; then
  echo "::error title=Secret scan did not complete::gitleaks exited ${status} but" \
    "reported no findings."
  exit 2
fi
echo "gitleaks: no secrets in the new commits."
