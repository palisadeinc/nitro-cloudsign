#!/usr/bin/env bash
# Check the exact contents both before upload and after download.
set -euo pipefail

cd "$1"
shopt -s dotglob nullglob
files=(*)
if [[ ${#files[@]} -ne 6 ]]; then
  echo "Expected four binaries, a bundle and SHA256SUMS." >&2
  exit 1
fi
sha256sum "cloudsignctl-$2-"{darwin-amd64,darwin-arm64,files.tar,linux-amd64,linux-arm64} |
  cmp - SHA256SUMS
