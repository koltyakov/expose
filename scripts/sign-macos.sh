#!/bin/bash
# Run only on a trusted Mac. The signing keychain and submission never enter dist/.
set +x
set -euo pipefail
umask 077

fail() { echo "macOS signing: $*" >&2; exit 1; }
mode=${1:-}
project=${2:?expected executable name}
directory=${3:?expected Darwin build directory}
[[ $project =~ ^[a-z][a-z0-9-]*$ ]] || fail 'invalid executable name'
[[ $mode == check || $mode == submit ]] || fail 'expected check or submit'
if [[ $mode == submit ]]; then : "${GITHUB_OUTPUT:?missing submission output file}"; fi
[[ $(uname -s) == Darwin ]] || fail 'requires macOS'
for name in APPLE_CERTIFICATE_P12_BASE64 APPLE_CERTIFICATE_PASSWORD APPLE_API_KEY_P8_BASE64 \
  APPLE_SIGNING_IDENTITY APPLE_TEAM_ID APPLE_API_KEY_ID APPLE_API_ISSUER_ID; do
  [[ -n ${!name:-} ]] || fail "missing $name"
done
[[ $APPLE_TEAM_ID =~ ^[A-Z0-9]{10}$ ]] || fail 'invalid Team ID'
[[ $APPLE_SIGNING_IDENTITY == "Developer ID Application: "*" ($APPLE_TEAM_ID)" ]] ||
  fail 'expected a Developer ID Application identity for the configured team'
# Do not pass the three secrets through the environment of child processes.
export -n APPLE_CERTIFICATE_P12_BASE64 APPLE_CERTIFICATE_PASSWORD APPLE_API_KEY_P8_BASE64

work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/$project-sign.XXXXXXXX")
keychain="$work/signing.keychain-db"
search_list=(security list-keychains -d user -s)
restore_search_list=false
cleanup() {
  local status=$?
  if $restore_search_list && ! "${search_list[@]}"; then
    echo 'Could not restore keychain search list' >&2
    status=1
  fi
  if [[ -e $keychain ]]; then
    security delete-keychain "$keychain" || echo 'Could not remove temporary keychain from search list' >&2
  fi
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

assets=("${project}_darwin_arm64" "${project}_darwin_amd64")
mkdir "$work/payload"
for asset in "${assets[@]}"; do
  input="$directory/$asset"
  [[ -f $input && ! -L $input ]] || fail "missing regular file $input"
  arch=arm64
  if [[ $asset == *_amd64 ]]; then arch=x86_64; fi
  [[ $(lipo -archs "$input") == "$arch" ]] || fail "wrong architecture for $asset"
  install -m 755 "$input" "$work/payload/$asset"
done

printf %s "$APPLE_CERTIFICATE_P12_BASE64" | base64 -D > "$work/signing.p12"
printf %s "$APPLE_API_KEY_P8_BASE64" | base64 -D > "$work/AuthKey.p8"
unset APPLE_CERTIFICATE_P12_BASE64 APPLE_API_KEY_P8_BASE64
# --keychain restricts identity selection, but codesign still looks for the
# intermediate on the user search list. Preserve its order and paths with spaces.
security list-keychains -d user > "$work/keychains"
while read -r entry; do
  [[ $entry == \"*\" ]] || fail 'unexpected keychain search list entry'
  search_list+=("${entry:1:${#entry}-2}")
done < "$work/keychains"
password=$(openssl rand -hex 32)
security create-keychain -p "$password" "$keychain" || fail 'could not create temporary keychain'
restore_search_list=true
"${search_list[@]}" "$keychain" || fail 'could not add temporary keychain to search list'
security unlock-keychain -p "$password" "$keychain" || fail 'could not unlock temporary keychain'
security import "$work/signing.p12" -k "$keychain" -f pkcs12 -P "$APPLE_CERTIFICATE_PASSWORD" \
  -T /usr/bin/codesign -x || fail 'P12 import failed; check the certificate export and password'
unset APPLE_CERTIFICATE_PASSWORD
rm "$work/signing.p12"
identities=$(security find-identity -p basic "$keychain")
grep -Fq "\"$APPLE_SIGNING_IDENTITY\"" <<< "$identities" ||
  fail 'P12 lacks the configured identity; export the Developer ID Application certificate with its private key'
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$password" "$keychain" >/dev/null ||
  fail 'could not authorize codesign to use the imported private key'
unset password

# A leaf-only P12 needs Apple's G2 intermediate. Never override system trust.
g2=f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a
if ! security find-certificate -a -Z "$keychain" | grep -iF "$g2" >/dev/null; then
  curl -fsS --max-time 30 https://www.apple.com/certificateauthority/DeveloperIDG2CA.cer -o "$work/g2.cer"
  printf '%s  %s\n' "$g2" "$work/g2.cer" | shasum -a 256 -c -
  security import "$work/g2.cer" -k "$keychain" || fail 'could not import Apple G2 intermediate'
fi
identities=$(security find-identity -v -p codesigning "$keychain")
grep -Fq "\"$APPLE_SIGNING_IDENTITY\"" <<< "$identities" ||
  fail 'imported identity is not valid for code signing; check certificate validity and trust chain'
echo 'Verified the imported identity and code signing trust chain.'

hashes=()
for asset in "${assets[@]}"; do
  file="$work/payload/$asset"
  codesign --force --keychain "$keychain" --sign "$APPLE_SIGNING_IDENTITY" \
    --identifier "com.koltyakov.$project" --options runtime --timestamp "$file" ||
    fail "codesign failed for $asset"
  codesign --verify --strict --verbose=2 "$file"
  details=$(codesign -d --verbose=4 "$file" 2>&1)
  grep -Fxq "Identifier=com.koltyakov.$project" <<< "$details" || fail "unexpected identifier: $asset"
  grep -Fxq "Authority=$APPLE_SIGNING_IDENTITY" <<< "$details" || fail "unexpected signer: $asset"
  grep -Fxq "TeamIdentifier=$APPLE_TEAM_ID" <<< "$details" || fail "unexpected team: $asset"
  grep -Eq '^CodeDirectory .*flags=.*\(.*runtime.*\)' <<< "$details" || fail "missing hardened runtime: $asset"
  grep -q '^Timestamp=.' <<< "$details" || fail "missing secure timestamp: $asset"
  hash=$(sed -n 's/^CDHash=//p' <<< "$details")
  [[ $hash =~ ^[a-f0-9]{40}$ ]] || fail "invalid code hash for $asset"
  hashes+=("$hash")
  echo "Verified Developer ID signature, team, runtime and timestamp: $asset"
done

auth=(--key "$work/AuthKey.p8" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER_ID")
if [[ $mode == check ]]; then
  xcrun notarytool history "${auth[@]}" --output-format json >/dev/null
  echo 'Apple authentication succeeded. No software submitted; discarding signed copies.'
  exit 0
fi

# Standalone Mach-O tickets are available online, not stapled to the binaries.
(cd "$work/payload" && zip -q "$work/submission.zip" "${assets[@]}")
xcrun notarytool submit "$work/submission.zip" "${auth[@]}" --no-progress --output-format json > "$work/submission.json"
id=$(jq -er '.id | select(type == "string" and length > 0)' "$work/submission.json")
echo "Apple notarization submission: $id"
# Ubuntu waits for acceptance and checks the log against the submitted ZIP
# and both code hashes. The release also verifies the signed files on macOS.
[[ $id =~ ^[a-fA-F0-9-]{36}$ ]] || fail 'invalid submission ID'
{
  echo "submission_id=$id"
  echo "archive_sha256=$(shasum -a 256 "$work/submission.zip" | cut -d ' ' -f 1)"
  echo "code_hashes=${hashes[0]},${hashes[1]}"
} >> "$GITHUB_OUTPUT"
for asset in "${assets[@]}"; do
  mv "$work/payload/$asset" "$directory/$asset"
  digest=$(shasum -a 256 "$directory/$asset" | cut -d ' ' -f 1)
  echo "${asset##*_}=$digest" >> "$GITHUB_OUTPUT"
done
