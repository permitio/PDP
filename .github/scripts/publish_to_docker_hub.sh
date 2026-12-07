#!/usr/bin/env bash
# Publish the scanned release index to Docker Hub under the release tag, prove the registry
# serves the same index that was scanned, and only then move `latest` for an official release.
#
# Inputs (environment): RELEASE_TAG, PRERELEASE, REGISTRY, IMAGE, RUNNER_TEMP, GITHUB_OUTPUT,
# GITHUB_STEP_SUMMARY.
set -euo pipefail

archive="$RUNNER_TEMP/pdp-image.oci.tar"
repo="${REGISTRY}/${IMAGE}"
# Fail before any copy if the login left nothing skopeo can read, instead of
# surfacing as an anonymous-push 401 halfway through.
skopeo login --get-login docker.io >/dev/null || {
  echo "::error::The Docker Hub login produced no credentials skopeo can read; nothing was published."
  exit 1
}
# The per-platform digests the SBOM attestations and the verify job name, read before
# any push so a malformed archive stops here with nothing published.
platform_digest() {
  skopeo inspect --raw "oci-archive:${archive}" | jq -r --arg arch "$1" '
    [ .manifests[]?
      | select(.platform.os == "linux" and .platform.architecture == $arch)
      | select((.annotations["vnd.docker.reference.type"] // "") != "attestation-manifest")
      | .digest ]
    | unique | .[]'
}
amd64_digest="$(platform_digest amd64)"
arm64_digest="$(platform_digest arm64)"
for digest in "$amd64_digest" "$arm64_digest"; do
  if ! [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "::error::Expected one sha256 digest per platform in the archive, got '${digest}'; nothing was published."
    exit 1
  fi
done
# --all: the whole multi-platform index, both platforms and their attestations.
# --preserve-digests: refuse rather than let any manifest be rewritten in transit,
# so the digests the scan job reported are the digests customers pull.
publish() {
  skopeo copy --all --preserve-digests --retry-times 3 \
    "oci-archive:${archive}" "docker://${repo}:$1"
}
publish "$RELEASE_TAG"
# Prove the registry now serves the index that was scanned, before `latest` can move to it.
want="$(skopeo inspect --raw "oci-archive:${archive}" | sha256sum | cut -d' ' -f1)"
got="$(skopeo inspect --raw "docker://${repo}:${RELEASE_TAG}" | sha256sum | cut -d' ' -f1)"
if [ "$want" != "$got" ]; then
  echo "::error::${repo}:${RELEASE_TAG} resolves to sha256:${got}, not the scanned index" \
    "sha256:${want}. latest was not moved."
  exit 1
fi
# Pre-releases get their own tag only; an official release also moves `latest`.
if [ "$PRERELEASE" != "true" ]; then
  publish latest
fi
{
  echo "index_digest=sha256:${want}"
  echo "amd64_digest=${amd64_digest}"
  echo "arm64_digest=${arm64_digest}"
} >>"$GITHUB_OUTPUT"
{
  echo "### Published \`${repo}:${RELEASE_TAG}\`"
  echo
  echo "Index digest \`sha256:${want}\` - identical to the archive scan-pdp-release scanned."
  if [ "$PRERELEASE" != "true" ]; then
    echo
    echo "\`latest\` moved to the same index."
  fi
} >>"$GITHUB_STEP_SUMMARY"
