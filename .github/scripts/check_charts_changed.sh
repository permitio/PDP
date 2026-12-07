#!/usr/bin/env bash
# Set the `charts` output to true when a pull request changes charts/pdp, so the helm_test job
# runs only for chart changes. Other events report false.
#
# Inputs (environment): EVENT_NAME, BASE_SHA, GITHUB_OUTPUT.
set -euo pipefail

charts=false
if [ "$EVENT_NAME" = pull_request ]; then
  git fetch --no-tags --depth=1 origin "$BASE_SHA"
  changed=$(git diff --name-only "$BASE_SHA" HEAD -- charts/pdp)
  if [ -n "$changed" ]; then
    charts=true
    printf 'Changed under charts/pdp:\n%s\n' "$changed"
  fi
fi
echo "charts=$charts"
echo "charts=$charts" >>"$GITHUB_OUTPUT"
