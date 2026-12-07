#!/usr/bin/env bash
# Fail the PR image gate on unwaived CRITICAL or HIGH findings, and fail closed when the scan did
# not complete. Writes the report to the job summary and one annotation per finding.
#
# Inputs (environment): REPORT_OUTCOME, PARSE_OK, CRITICAL, HIGH, TOTAL, IMAGE, GITHUB_RUN_ID,
# GITHUB_STEP_SUMMARY. Reads scan-comment.md, trivy-pr.json and scout-gate.sarif in the current
# directory.
set -euo pipefail

# FAIL CLOSED. A scanner that crashed, or a report the formatter could not
# parse, must never read as clean - a zero-byte report silently classified as
# CLEAN is the exact bug this replaces.
if [ "${REPORT_OUTCOME}" != "success" ] || [ "${PARSE_OK:-}" != "true" ]; then
  {
    echo "## PDP image vulnerability report - the scan did not complete"
    echo ""
    echo "Report step outcome: \`${REPORT_OUTCOME}\`. parse_ok: \`${PARSE_OK:-unset}\`."
    echo ""
    echo "Failing closed. Check the Trivy scan and Docker Scout steps above:"
    echo "a missing or unparseable report is not a clean image."
  } >>"$GITHUB_STEP_SUMMARY"
  echo "::error title=Image scan did not complete::The vulnerability report could not be produced or parsed, or shows Trivy read no OS packages (outcome=${REPORT_OUTCOME}, parse_ok=${PARSE_OK:-unset}). Failing closed - a scan that did not run is not a clean scan."
  exit 1
fi

# Same markdown as the PR comment. The formatter already escapes every
# scanner-supplied cell, so this is safe to append verbatim.
cat scan-comment.md >>"$GITHUB_STEP_SUMMARY"

# The log copy is not: a CVE title containing `::error::` or `::endgroup::`
# would hijack the workflow-command stream and could forge a passing
# annotation next to the real failure. ::stop-commands:: with a per-run token
# disarms the whole block.
STOP_TOKEN="pdp-image-scan-${GITHUB_RUN_ID}-${RANDOM}"
echo "::group::PDP image vulnerability report"
echo "::stop-commands::${STOP_TOKEN}"
cat scan-comment.md
echo "::${STOP_TOKEN}::"
echo "::endgroup::"

if [ "${CRITICAL:-0}" -eq 0 ] && [ "${HIGH:-0}" -eq 0 ]; then
  echo "No unwaived CRITICAL or HIGH findings (${TOTAL:-0} finding(s) reported in total)."
  exit 0
fi

# One annotation per finding, from both scanners. GitHub caps the annotations
# panel near 10, which is why the full table went to the job summary above -
# but on a fork PR these annotations and that summary are the ONLY surface.
#
# `%`, CR and LF are the workflow-command escapes; `,` and `:` are structural
# inside a `title=` property, so they get encoded there too. Titles are cut at
# 200 characters to stay legible in the checks UI.
ESCAPES='
  def escmsg: tostring | gsub("%"; "%25") | gsub("\r"; "%0D") | gsub("\n"; "%0A");
  def escprop: escmsg | gsub(","; "%2C") | gsub(":"; "%3A");
'
if ! jq -r "${ESCAPES}"'
  .Results[]? | .Vulnerabilities[]?
  | select((.Severity // "") | ascii_upcase | . == "CRITICAL" or . == "HIGH")
  | "::error title=Trivy \((.Severity // "?") | escprop) - \((.PkgName // "?") | escprop)::\((.VulnerabilityID // "?") | escmsg) in \((.PkgName // "?") | escmsg) \((.InstalledVersion // "?") | escmsg) - fixed in \((.FixedVersion // "") | if . == "" then "no fix available" else . end | escmsg) - \((.Title // "") | .[0:200] | escmsg)"
' trivy-pr.json; then
  echo "::warning title=Trivy annotations unavailable::Could not render per-finding annotations from trivy-pr.json. The full table is in the job summary."
fi
if [ -s scout-gate.sarif ] && ! jq -r "${ESCAPES}"'
  .runs[]?.results[]?
  | "::error title=Docker Scout - \((.ruleId // "?") | escprop)::\((.message.text // "see the report in the job summary") | .[0:200] | escmsg)"
' scout-gate.sarif; then
  echo "::warning title=Docker Scout annotations unavailable::Could not render per-finding annotations from scout-gate.sarif. The full table is in the job summary."
fi

echo "::error title=Image vulnerability gate::${CRITICAL} CRITICAL and ${HIGH} HIGH unwaived finding(s) in ${IMAGE}:next. Fix by upgrading the package, or - only with a written reachability argument - waive the CVE in BOTH .trivyignore.yaml and .docker/scout/pdp-v2.vex.json. See docs/image-vulnerability-management.md."
exit 1
