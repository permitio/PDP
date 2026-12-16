#!/usr/bin/env bash
# Commit the API reference stage_api_reference.sh staged in a gh-pages checkout, and push it.
#
# Usage: push_api_reference.sh <gh-pages-dir> <tag>
# Inputs (environment): GH_TOKEN, the token the push authenticates with. It goes on the push
# command only, as a header scoped to https://github.com/, never into .git/config.
#
# helm_release.yml's chart-releaser also pushes to gh-pages, and only index.yaml. Both are plain
# fast-forward pushes, so neither can overwrite the other: when this push is rejected because
# gh-pages moved, this fetches the new tip, rebases its one commit onto it and pushes again.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <gh-pages-dir> <tag>" >&2
  exit 2
fi
: "${GH_TOKEN:?GH_TOKEN must hold the token to push to gh-pages with}"
cd "$1"
tag="$2"

if git diff --cached --quiet; then
  echo "Nothing to publish."
  exit 0
fi

# The runner has no git identity, and both the commit and a rebase need one.
git config user.name "github-actions[bot]"
git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
git commit --quiet -m "Publish the PDP API reference for ${tag}"

auth="$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 | tr -d '\n')"
echo "::add-mask::${auth}"
for attempt in 1 2 3; do
  if git -c "http.https://github.com/.extraheader=AUTHORIZATION: basic ${auth}" \
    push origin HEAD:refs/heads/gh-pages; then
    git log -1 --stat --format='Pushed %H'
    exit 0
  fi
  echo "::warning::Push attempt ${attempt} was rejected; rebasing on the current gh-pages."
  git fetch --quiet origin gh-pages
  # Only another API reference publish writes these paths, and the publish job's concurrency
  # group runs those one at a time, so this conflicts only after a hand-made gh-pages change.
  if ! git rebase --quiet FETCH_HEAD; then
    git rebase --abort
    echo "::error::gh-pages changed the API reference paths since the checkout; nothing was published. Re-run the workflow." >&2
    exit 1
  fi
done
echo "::error::Could not push to gh-pages after 3 attempts; nothing was published." >&2
exit 1
