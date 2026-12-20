#!/usr/bin/env bash
# Resolve which published permitio/pdp-v2 tags the scheduled security scan covers, as the
# `{"tag": [...]}` matrix its scan job runs over. Fails when no tag resolves.
#
# Inputs (environment): INPUT_TAGS (space-separated tags from workflow_dispatch; empty on the
# schedule), REPO, GH_TOKEN. Writes `matrix` to GITHUB_OUTPUT.
set -euo pipefail

if [ -n "${INPUT_TAGS:-}" ]; then
  tags="$INPUT_TAGS"
else
  # `latest` is what an unpinned `docker pull` gets. The newest non-prerelease
  # release tag is what a customer who pinned a version is running, and once a
  # newer release ships it is no longer `latest`, so scanning only `latest`
  # would miss it.
  newest="$(gh release list --repo "$REPO" --limit 30 \
    --exclude-drafts --exclude-pre-releases \
    --json tagName --jq '.[0].tagName // empty')"
  tags="latest ${newest}"
fi
# `read -a` splits on IFS without glob-expanding, which leaving $tags unquoted
# would do. `sed '/^$/d'` drops the empty field present when the repo has no
# non-prerelease release yet (newest="").
read -r -a tag_list <<<"$tags"
matrix="$(printf '%s\n' "${tag_list[@]}" | sed '/^$/d' |
  sort -u | jq -R . | jq -cs '{tag: .}')"
if [ "$(printf '%s' "$matrix" | jq -r '.tag | length')" -eq 0 ]; then
  echo "::error::no tags resolved to scan"
  exit 1
fi
echo "Scanning: $tags"
echo "matrix=$matrix" >>"$GITHUB_OUTPUT"
