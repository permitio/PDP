#!/usr/bin/env bash
# Select the single linux/$ARCH image from the release OCI archive and write it as a one-platform
# docker archive for Trivy. Fails unless the archive holds exactly one image for that platform.
#
# Inputs (environment): ARCH, IMAGE, RUNNER_TEMP, GITHUB_OUTPUT.
set -euo pipefail

archive="$RUNNER_TEMP/pdp-image.oci.tar"
raw="$(skopeo inspect --raw "oci-archive:${archive}")"
# The attestation filter is load-bearing. buildx attaches one attestation
# manifest per platform; they are not images and Trivy fails confusingly on them.
# They carry `.platform.architecture == "unknown"`, so the os/arch selector
# already excludes them - the annotation check is the second lock, for the day
# buildx stamps a real architecture on an attestation.
digests="$(printf '%s' "$raw" | jq -r --arg arch "$ARCH" '
  [ .manifests[]?
    | select(.platform.os == "linux" and .platform.architecture == $arch)
    | select((.annotations["vnd.docker.reference.type"] // "") != "attestation-manifest")
    | .digest ]
  | unique | .[]')"
count="$(printf '%s' "$digests" | grep -c . || true)"
if [ "$count" -ne 1 ]; then
  echo "::error::Expected exactly one linux/${ARCH} image in the release archive, found ${count}. The build did not produce the multi-platform index this job assumes; the raw index is in the step log. Refusing to report a release as scanned when it was not."
  printf 'raw index:\n%s\n' "$raw" >&2
  exit 1
fi
# Trivy-action has no `platform` input, so the platform is selected HERE, into a
# single-platform archive Trivy can read unambiguously.
out="${RUNNER_TEMP}/pdp-${ARCH}.docker.tar"
skopeo copy --quiet --override-os linux --override-arch "$ARCH" \
  "oci-archive:${archive}" "docker-archive:${out}:${IMAGE}:release-scan"
echo "input=${out}" >>"$GITHUB_OUTPUT"
echo "digest=${digests}" >>"$GITHUB_OUTPUT"
echo "linux/${ARCH} image in the release archive: ${digests}"
