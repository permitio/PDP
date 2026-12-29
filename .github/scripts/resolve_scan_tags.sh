#!/usr/bin/env bash
# Resolve which published permitio/pdp-v2 tags the scheduled security scan covers, as the
# `{"include": [{"tag": ..., "category": ...}]}` matrix its scan job runs over. Fails when no
# tag resolves.
#
# Inputs (environment): INPUT_TAGS (space-separated tags from workflow_dispatch; empty on the
# schedule), REPO, GH_TOKEN. Writes `matrix`, and its tags alone as the JSON list `tags`, to
# GITHUB_OUTPUT.
set -euo pipefail

release=""
if [ -n "${INPUT_TAGS:-}" ]; then
  tags="$INPUT_TAGS"
else
  # `latest` is what an unpinned `docker pull` gets. The newest non-prerelease
  # release tag is what a customer who pinned a version is running, and once a
  # newer release ships it is no longer `latest`, so scanning only `latest`
  # would miss it. The repository also publishes chart releases (pdp-X.Y.Z) as
  # ordinary releases. Their tags are not PDP image tags, so only tags that start
  # with a digit or with v and a digit are taken. The limit counts the releases left
  # after prereleases are dropped, so only chart releases count toward it, and 100 leaves
  # room for a long run of them ahead of the newest PDP release.
  release="$(gh release list --repo "$REPO" --limit 100 \
    --exclude-drafts --exclude-pre-releases \
    --json tagName --jq '[.[].tagName | select(test("^v?[0-9]"))][0] // empty')"
  tags="latest ${release}"
fi
# `read -a` splits on IFS without glob-expanding, which leaving $tags unquoted
# would do. `sed '/^$/d'` drops the empty field present when the repo has no
# non-prerelease release yet (release="").
#
# Each tag's code scanning category names its role, not the tag (PER-21375). A
# category named after a release tag is never uploaded again once a newer
# release replaces it, so its alerts stayed open forever. With
# `published-image-release`, the next release's upload replaces the old one and
# alerts it no longer has close as fixed. Any other tag, from a dispatch, gets
# "" and uploads nothing, so it cannot overwrite either role.
read -r -a tag_list <<<"$tags"
matrix="$(printf '%s\n' "${tag_list[@]}" | sed '/^$/d' | sort -u |
  jq -R --arg release "$release" '{
    tag: .,
    category: (if . == "latest" then "published-image-latest"
      elif . == $release then "published-image-release"
      else "" end)
  }' | jq -cs '{include: .}')"
if [ "$(printf '%s' "$matrix" | jq -r '.include | length')" -eq 0 ]; then
  echo "::error::no tags resolved to scan"
  exit 1
fi
echo "Scanning: $tags"
{
  echo "matrix=$matrix"
  echo "tags=$(printf '%s' "$matrix" | jq -c '[.include[].tag]')"
} >>"$GITHUB_OUTPUT"
