#!/usr/bin/env bash
# Build the weekly security digest (security-digest.yml): one line each for the open Dependabot
# PRs, the waiver expiry check and the last scheduled security scan, under the worst status of
# the three. A lookup that fails degrades its own line, never the digest.
#
# Inputs (environment): GH_TOKEN, REPO, STALE_PR_DAYS, WARN_DAYS, RUNNER_TEMP. Writes `status`
# (ok, warn or fail) and `summary` to GITHUB_OUTPUT, and the digest to GITHUB_STEP_SUMMARY.
set -euo pipefail

status=ok
# fail outranks warn; warn outranks ok. Never downgrade.
escalate() {
  case "$1" in
  fail) status=fail ;;
  warn) [ "$status" = fail ] || status=warn ;;
  esac
}

lines=()

# --- Dependabot -------------------------------------------------------
# `--app` filters by GitHub App author; `-A dependabot` would not match,
# because the PRs are authored by the app's bot user.
# Guarded, not bare. Under `set -euo pipefail` a transient 502 or a rate limit
# on this one call would kill the whole step - and this block runs BEFORE the
# waiver-expiry block below, so a blip here would silently discard the only
# pre-cliff warning this repo has, on one of the four Mondays it exists.
# Degrade this line, never the digest.
dependabot_json=''
gh_exit=0
dependabot_json="$(gh pr list --repo "$REPO" --app dependabot \
  --state open --limit 100 \
  --json number,createdAt 2>&1)" || gh_exit=$?
if [ "$gh_exit" -ne 0 ]; then
  escalate warn
  lines+=("*Dependabot* - could not read the PR list (gh exited ${gh_exit}). Count unknown this week.")
  dependabot_count=-1
else
  dependabot_count="$(printf '%s' "$dependabot_json" | jq 'length')"
fi
if [ "$dependabot_count" -lt 0 ]; then
  : # already reported above
elif [ "$dependabot_count" -eq 0 ]; then
  lines+=("*Dependabot* - no open dependency PRs.")
else
  # jq does the date arithmetic, so the age needs no GNU `date -d`.
  oldest="$(printf '%s' "$dependabot_json" |
    jq -r 'sort_by(.createdAt) | .[0]
      | "\(.number) \((now - (.createdAt | fromdateiso8601)) / 86400 | floor)"')"
  oldest_number="${oldest%% *}"
  age_days="${oldest##* }"
  lines+=("*Dependabot* - ${dependabot_count} open PR(s); oldest is #${oldest_number}, ${age_days} day(s) old.")
  escalate warn
  if [ "$age_days" -ge "$STALE_PR_DAYS" ]; then
    lines+=("  Oldest has been open for at least ${STALE_PR_DAYS} days - review or close it.")
  fi
fi

# --- Waiver expiry ----------------------------------------------------
# This line is the whole waiver-hygiene mechanism. There is no bot that
# extends or deletes a waiver: `expired_at` exists to force a human re-check,
# and a bot pushing the date out would invert that. So the only automation is
# this heads-up, 30 days ahead of the PR gate going red for everyone.
waiver_exit=0
waiver_out="$(uv run --no-project --with pyyaml==6.0.3 python \
  "$(dirname "$0")/check_waiver_parity.py" \
  --warn-days "$WARN_DAYS" 2>&1)" || waiver_exit=$?
if [ "$waiver_exit" -ne 0 ]; then
  # Non-zero means parity is broken or a waiver has ALREADY expired, which
  # also means the `waiver-parity` pre-commit hook is failing every PR.
  escalate fail
  lines+=("*Waivers* - check_waiver_parity.py exited ${waiver_exit}; the blocking pre-commit check is red:")
  lines+=("$waiver_out")
else
  lines+=("*Waivers* - ${waiver_out}")
  if [ "${waiver_out%% *}" != "0" ]; then
    escalate warn
  fi
fi

# --- Published-image scan ---------------------------------------------
# Guarded for the same reason as the Dependabot call above.
scan_json=''
gh_exit=0
scan_json="$(gh run list --repo "$REPO" \
  --workflow scheduled-security-scan.yml \
  --status completed --limit 1 \
  --json conclusion,createdAt,url,databaseId --jq '.[0] // empty')" || gh_exit=$?
if [ "$gh_exit" -ne 0 ]; then
  escalate warn
  lines+=("*Published-image scan* - could not read the run list (gh exited ${gh_exit}).")
elif [ -z "$scan_json" ]; then
  escalate warn
  lines+=("*Published-image scan* - no completed run found. The scheduled scan may be disabled.")
else
  conclusion="$(printf '%s' "$scan_json" | jq -r '.conclusion')"
  scan_created="$(printf '%s' "$scan_json" | jq -r '.createdAt')"
  scan_url="$(printf '%s' "$scan_json" | jq -r '.url')"
  scan_id="$(printf '%s' "$scan_json" | jq -r '.databaseId')"
  # The run is green whenever its scans completed, findings or not, so the
  # findings come from the report it uploads, not from its conclusion.
  report_dir="$RUNNER_TEMP/last-scan"
  if [ "$conclusion" != "success" ]; then
    escalate fail
    lines+=("*Published-image scan* - last run ${scan_created} concluded ${conclusion}: a scan did not complete, or its report never reached Slack. ${scan_url}")
  elif gh run download "$scan_id" --repo "$REPO" --name security-report --dir "$report_dir"; then
    scan_status="$(head -n 1 "$report_dir/security-report-status.txt")"
    scan_headline="$(head -n 1 "$report_dir/security-report-headline.txt")"
    case "$scan_status" in
    ok) ;;
    warn) escalate warn ;;
    *) escalate fail ;;
    esac
    lines+=("*Published-image scan* - last run ${scan_created}: ${scan_headline}. ${scan_url}")
  else
    escalate warn
    lines+=("*Published-image scan* - last run ${scan_created} finished, but its report could not be downloaded. ${scan_url}")
  fi
fi

summary="$(printf '%s\n' "${lines[@]}")"

{
  printf '## Weekly security digest (%s)\n\n' "$status"
  printf '%s\n' "$summary"
} >>"$GITHUB_STEP_SUMMARY"

# A random heredoc delimiter: the body carries third-party text (CVE ids,
# scanner output) and a fixed marker could be forged out of it.
delimiter="DIGEST_$(openssl rand -hex 16)"
{
  printf 'status=%s\n' "$status"
  printf 'summary<<%s\n' "$delimiter"
  printf '%s\n' "$summary"
  printf '%s\n' "$delimiter"
} >>"$GITHUB_OUTPUT"
