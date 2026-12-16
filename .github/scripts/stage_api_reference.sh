#!/usr/bin/env bash
# Stage the PDP API reference in a gh-pages checkout, touching nothing else.
#
# Usage: stage_api_reference.sh <gh-pages-dir> <openapi.json> <redoc-index.html> <tag> <update-latest>
#
# Writes api/v<version>/openapi.json and api/v<version>/redoc/index.html, and, when
# <update-latest> is "true", also openapi.json and redoc/index.html at the root (the URLs the old
# pdp-api.permit.io served). Then `git add`s exactly those paths and fails if the index holds any
# other change: the branch also holds the Helm chart repo (index.yaml, README.md), written by
# helm_release.yml, and the CNAME file GitHub writes when Pages has a custom domain. This must
# never modify or delete those. push_api_reference.sh commits and pushes what this staged.
set -euo pipefail

if [ "$#" -ne 5 ]; then
  echo "usage: $0 <gh-pages-dir> <openapi.json> <redoc-index.html> <tag> <update-latest>" >&2
  exit 2
fi
pages_dir="$1"
spec="$2"
redoc="$3"
tag="$4"
update_latest="$5"

# Release tags here are 0.9.17, v0.9.15 or 0.10.0-rc1 / v0.9.15-rc.1. The tag becomes a path, so
# anything else (slashes, dots-only segments, shell metacharacters) is refused here.
if ! [[ "$tag" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z][0-9A-Za-z.]*)?$ ]]; then
  echo "::error::Tag '${tag}' is not a PDP release tag (expected e.g. 0.9.17, v0.9.17 or 0.10.0-rc1)." >&2
  exit 1
fi
case "$update_latest" in
true | false) ;;
*)
  echo "::error::update-latest must be 'true' or 'false', got '${update_latest}'." >&2
  exit 1
  ;;
esac
for f in "$spec" "$redoc"; do
  if [ ! -s "$f" ]; then
    echo "::error::${f} is missing or empty; nothing was staged." >&2
    exit 1
  fi
done
if [ -n "$(git -C "$pages_dir" status --porcelain)" ]; then
  echo "::error::${pages_dir} has uncommitted changes before staging; refusing to mix them in." >&2
  exit 1
fi

version_dir="api/v${tag#v}"
targets=("${version_dir}/openapi.json" "${version_dir}/redoc/index.html")
if [ "$update_latest" = "true" ]; then
  targets+=("openapi.json" "redoc/index.html")
fi

for target in "${targets[@]}"; do
  mkdir -p "${pages_dir}/$(dirname "$target")"
  case "$target" in
  *openapi.json) cp "$spec" "${pages_dir}/${target}" ;;
  *index.html) cp "$redoc" "${pages_dir}/${target}" ;;
  esac
done
git -C "$pages_dir" add -- "${targets[@]}"

unexpected="$(git -C "$pages_dir" diff --cached --name-only --no-renames | grep -vxF -f <(printf '%s\n' "${targets[@]}") || true)"
deleted="$(git -C "$pages_dir" diff --cached --name-only --diff-filter=D)"
unstaged="$(git -C "$pages_dir" status --porcelain --untracked-files=all | grep -v '^[AM] ' || true)"
if [ -n "$unexpected" ] || [ -n "$deleted" ] || [ -n "$unstaged" ]; then
  echo "::error::Staging touched paths other than the API reference; nothing will be committed." >&2
  printf 'unexpected:\n%s\ndeleted:\n%s\nunstaged:\n%s\n' "$unexpected" "$deleted" "$unstaged" >&2
  exit 1
fi

if git -C "$pages_dir" diff --cached --quiet; then
  echo "The API reference for ${tag} is already published; nothing to commit."
else
  echo "Staged:"
  git -C "$pages_dir" diff --cached --name-status
fi
