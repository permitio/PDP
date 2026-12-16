#!/usr/bin/env bash
# Fail the CI aggregate when a needed job did not pass, or when CI needs a job it does not check.
# A job that is skipped passes only where the PR rules say it should not run.
#
# Inputs (environment): NEEDS (toJSON of the needs context), EVENT_NAME, CHARTS_CHANGED.
set -euo pipefail

gates=(changes pre-commit gitleaks pytests build-pdp-image pdp-tester pdp-tester-key-modes
  docker-scout dependency-review python-audit rust-ci cargo-audit cargo-deny slack-scripts-test
  helm_test)
unchecked=$(jq -r 'keys - $ARGS.positional | join(" ")' --args "${gates[@]}" <<<"$NEEDS")
if [ -n "$unchecked" ]; then
  echo "::error::CI needs '$unchecked' but does not check it. Add it to gates."
  exit 1
fi
changes_result=$(jq -r '.changes.result // "missing"' <<<"$NEEDS")
if [ "$changes_result" = success ] && [ "$CHARTS_CHANGED" != true ] &&
  [ "$CHARTS_CHANGED" != false ]; then
  echo "::error::changes succeeded with charts='$CHARTS_CHANGED', not true or false."
  exit 1
fi
dependency_review_expected=false
helm_test_expected=false
pdp_tester_expected=true
if [ "$EVENT_NAME" = pull_request ]; then
  dependency_review_expected=true
  pdp_tester_expected=false
  if [ "$CHARTS_CHANGED" = true ]; then
    helm_test_expected=true
  fi
fi
failed=0
for gate in "${gates[@]}"; do
  result=$(jq -r --arg gate "$gate" '.[$gate].result // "missing"' <<<"$NEEDS")
  expected=true
  case "$gate" in
  dependency-review) expected=$dependency_review_expected ;;
  helm_test) expected=$helm_test_expected ;;
  pdp-tester | pdp-tester-key-modes) expected=$pdp_tester_expected ;;
  esac
  if [ "$result" = success ]; then
    continue
  fi
  if [ "$result" = skipped ] && [ "$expected" = false ]; then
    continue
  fi
  echo "::error::$gate finished as '$result'; expected it to run: $expected."
  failed=1
done
if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "Every PR gate passed."
