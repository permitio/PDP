#!/usr/bin/env bash
# Refuse to build or publish a release whose tag is not semver, is not a valid Docker tag, or
# points at a commit that is not on main.
#
# Inputs (environment): RELEASE_TAG, GITHUB_SHA. Needs origin/main fetched.
set -euo pipefail

if ! [[ "$RELEASE_TAG" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+(-(rc|beta)\.?[0-9]+)?$ ]]; then
  echo "::error::Release tag '${RELEASE_TAG}' is not semver (X.Y.Z, optionally -rcN or -betaN); nothing was built or published."
  exit 1
fi
# Docker's own tag grammar. The tag becomes part of a registry reference, so fail
# here, with a reason, rather than in skopeo with an opaque one.
if ! [[ "$RELEASE_TAG" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then
  echo "::error::Release tag '${RELEASE_TAG}' is not a valid Docker tag; nothing was built or published."
  exit 1
fi
# The environment's tag policy narrows which tags can publish, but it is a glob that
# matches any string of digits and dots. Only this check keeps the commit on main.
if ! git merge-base --is-ancestor "$GITHUB_SHA" origin/main; then
  echo "::error::Release tag '${RELEASE_TAG}' points at ${GITHUB_SHA}, which is not on main; nothing was built or published."
  exit 1
fi
