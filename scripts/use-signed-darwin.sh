#!/bin/bash
# GoReleaser post-build hook, before archiving and checksum generation.
set -euo pipefail
[[ $1 == darwin && $4 != true ]] || exit 0
case "$2" in
  arm64) expected=${SIGNED_ARM64_SHA256:?missing signed arm64 digest} ;;
  amd64) expected=${SIGNED_AMD64_SHA256:?missing signed amd64 digest} ;;
  *) echo "Unsupported Darwin architecture: $2" >&2; exit 1 ;;
esac
[[ $expected =~ ^[a-f0-9]{64}$ ]] || exit 1
install -m 755 "${RUNNER_TEMP:?}/darwin/$(basename "$3")_darwin_$2" "$3"
printf '%s  %s\n' "$expected" "$3" | shasum -a 256 -c -
