#!/usr/bin/env bash
# Installs one binary from a release archive (.tar.gz) after checking the archive
# against the SHA-256 the workflow pins, so a replaced release asset fails the job
# instead of running.
#
# Usage: install-release-binary.sh <url> <sha256> <binary> <bin-dir>
#
# Exit codes: 0 installed; 1 the download failed, the archive's SHA-256 is not the
# pinned one, or the archive holds no <binary>; 2 the arguments are wrong.
set -euo pipefail

if (($# != 4)); then
  echo "usage: install-release-binary.sh <url> <sha256> <binary> <bin-dir>" >&2
  exit 2
fi
url=$1
expected=$2
binary=$3
bin_dir=$4

if [[ ! ${expected} =~ ^[0-9a-f]{64}$ ]]; then
  echo "::error title=Install failed::'${expected}' is not a SHA-256 in lower-case hex."
  exit 2
fi
if [[ -z ${binary} || ${binary} == */* ]]; then
  echo "::error title=Install failed::'${binary}' is not a file name."
  exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "${work}"' EXIT
archive="${work}/archive.tar.gz"

if ! curl -fsSL --max-time 120 --retry 3 -o "${archive}" "${url}"; then
  echo "::error title=Install failed::Could not download ${url}."
  exit 1
fi

if command -v sha256sum >/dev/null; then
  actual=$(sha256sum "${archive}" | cut -d ' ' -f 1)
else
  actual=$(shasum -a 256 "${archive}" | cut -d ' ' -f 1)
fi
if [[ ${actual} != "${expected}" ]]; then
  echo "::error title=Checksum mismatch::${url} has SHA-256 ${actual}, not the pinned ${expected}."
  exit 1
fi

if ! tar -xzf "${archive}" -C "${work}" "${binary}"; then
  echo "::error title=Install failed::${url} holds no ${binary}."
  exit 1
fi
mkdir -p "${bin_dir}"
install -m 0755 "${work}/${binary}" "${bin_dir}/${binary}"
echo "Installed ${binary} from ${url} (SHA-256 ${actual})."
