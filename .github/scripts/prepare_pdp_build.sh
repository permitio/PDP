#!/usr/bin/env bash
# Check the OPA build repo pin, select the PDP build version, and archive that repo's Go
# sources into custom/custom_opa.tar.gz for the image build. Run from the checkout root, with
# the OPA build repo checked out at ./permit-opa.
#
# Inputs: none beyond the checked-out workflow files.
set -euo pipefail

# The OPA build repo pin must be the same full SHA in both workflows. Select the step
# by repository, not by line shape, so another SHA-pinned checkout can't match.
pin() { yq '.jobs[].steps[] | select(.with.repository == "permitio/permit-opa") | .with.ref' "$1"; }
t=$(pin .github/workflows/tests.yml)
r=$(pin .github/workflows/release.yml)
[[ $t =~ ^[0-9a-f]{40}$ && $t == "$r" ]] || {
  echo "::error::The OPA build repo must be pinned to the same full SHA in tests.yml ($t) and release.yml ($r)"
  exit 1
}
echo "next" >permit_pdp_version
rm -rf custom
mkdir custom
build_root="$PWD"
cd ./permit-opa
# shellcheck disable=SC2035 # find * is intentional: top-level entries have no '-' prefix
find * \( -name '*go*' -o -name 'LICENSE.md' \) -print0 | xargs -0 tar -czf "$build_root"/custom/custom_opa.tar.gz --exclude '.*'
