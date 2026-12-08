#!/usr/bin/env bash
# Check, before anything is pushed, that skopeo is installed and that both per-platform SBOMs
# will pass the SBOM attest steps (present, at most 16 MiB, CycloneDX).
#
# Inputs (environment): RUNNER_TEMP.
set -euo pipefail

# skopeo ships on ubuntu-24.04 runner images. If an image update drops it, say so.
skopeo --version || {
  echo "::error::skopeo is not available on this runner, so the release cannot be published. It is preinstalled on GitHub's ubuntu-24.04 image - check runs-on."
  exit 1
}
# The SBOM attest steps run after the push. Check here what they would refuse (a
# missing file, more than 16 MiB, not CycloneDX), so that fails with nothing published.
for arch in amd64 arm64; do
  sbom="${RUNNER_TEMP}/sbom/pdp-sbom-${arch}.cdx.json"
  if ! [ -s "$sbom" ] || [ "$(wc -c <"$sbom")" -gt 16777216 ] ||
    ! jq -e '.bomFormat == "CycloneDX" and (.serialNumber | type == "string")
                and (.specVersion | type == "string")' "$sbom" >/dev/null; then
    echo "::error::The linux/${arch} SBOM is missing, larger than 16 MiB or not a CycloneDX document; nothing was published."
    exit 1
  fi
done
