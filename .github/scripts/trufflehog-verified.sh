#!/usr/bin/env bash
# Scans the git history of the repository in the working directory with TruffleHog
# and keeps only verified secrets: candidates TruffleHog confirmed still work by
# authenticating with them at their provider. Each candidate it finds is sent to
# its provider, which may log a failed sign-in.
#
# The log of a public repository's run is public, so it gets only how many secrets
# TruffleHog verified and which detectors found them. Where each one is goes to the
# file LOCATIONS_FILE names, which scheduled-security-scan.yml posts to Slack
# (.github/scripts/security-slack.ts escapes it): one line per secret, with its
# detector, TruffleHog's redacted form of it when the detector has one, its file,
# line and commit. Nothing prints the secret: TruffleHog's Raw, RawV2 and
# SecretParts fields are not read. The results are reported whatever TruffleHog's
# exit code, before it picks this script's.
#
# When GITHUB_OUTPUT is set, the step output `verified` gets how many secrets
# TruffleHog verified, once its results are read, so scheduled-security-scan.yml's Slack
# message can tell a working secret from a scan that did not complete.
#
# Exit codes: 0 no verified secret; 1 a verified secret; 2 the scan did not complete,
# LOCATIONS_FILE is not set, or TruffleHog's results are not JSON lines.
set -euo pipefail

did_not_complete() {
  echo "::error title=TruffleHog scan did not complete::$1"
  exit 2
}

if [[ -z ${LOCATIONS_FILE:-} ]]; then
  did_not_complete "LOCATIONS_FILE is not set. It names the file that gets where each verified secret is."
fi
: >"${LOCATIONS_FILE}"

results=$(mktemp)
log=$(mktemp)
status=0
trufflehog git "file://${PWD}" --results=verified --json --no-update \
  --fail --fail-on-scan-errors >"${results}" 2>"${log}" || status=$?

# The log is JSON lines. Its errors say why a scan did not complete.
jq -rR 'fromjson? | select(.level == "error") | "TruffleHog: \(.msg): \(.error // "")"' "${log}"
finished=$(jq -rR 'fromjson? | select(.msg == "finished scanning") | "\(.chunks) chunks, \(.bytes) bytes"' "${log}")

if ! verified=$(jq -s length "${results}" 2>/dev/null); then
  did_not_complete "TruffleHog exited ${status}, and its results are not JSON lines."
fi
if [[ -n ${GITHUB_OUTPUT:-} ]]; then
  echo "verified=${verified}" >>"${GITHUB_OUTPUT}"
fi

if ((verified > 0)); then
  jq -rs '
    def data: gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
    "::error title=TruffleHog verified secrets::"
      + ("TruffleHog verified \(length) secret(s) that still work, found by \([.[].DetectorName] | unique | join(", ")). "
        + "Where each one is goes to Slack, not to this public log. Revoke each one where it was "
        + "issued: removing it from the code does not, as it stays in the history." | data)
  ' "${results}"
  jq -r '
    def line: tostring | gsub("[\r\n]"; " ");
    (.SourceMetadata.Data.Git // {}) as $git
    | (.Redacted // "") as $redacted
    | "• \(.DetectorName | line)"
      + (if $redacted == "" then "" else " (\($redacted | line))" end)
      + ": \($git.file // "unknown file" | line), line \($git.line // 0 | line),"
      + " commit \(($git.commit // "unknown")[0:12] | line)"
  ' "${results}" >"${LOCATIONS_FILE}"
fi

case ${status} in
0)
  if ((verified > 0)); then
    exit 1
  fi
  if [[ -z ${finished} ]]; then
    did_not_complete "TruffleHog exited 0 without logging that it finished scanning."
  fi
  echo "TruffleHog found no verified secret in ${finished}."
  exit 0
  ;;
183)
  if ((verified == 0)); then
    did_not_complete "TruffleHog exited 183, as it does on a verified secret, but printed no result."
  fi
  exit 1
  ;;
*) did_not_complete "TruffleHog exited ${status}." ;;
esac
