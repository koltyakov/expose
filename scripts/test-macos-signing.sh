#!/bin/bash
# Offline exercise of the actual signer. No keychain, credentials or Apple calls.
set -euo pipefail
cd "$(dirname "$0")/.."
project=$(awk -F/ '/^module / {print $NF}' go.mod)
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
mkdir "$temp/bin" "$temp/darwin" "$temp/work"
cat > "$temp/bin/mock" <<'MOCK'
#!/bin/bash
set -eu
case "${0##*/}" in
  uname) echo Darwin ;;
  base64) cat ;;
  curl) exit 1 ;;
  lipo) if [[ $2 == *_amd64 ]]; then echo x86_64; else echo arm64; fi ;;
  security)
    case "$1" in
      list-keychains)
        if [[ $# == 3 ]]; then echo '  "/fixture keychain"'
        elif [[ $5 == "/fixture keychain" && $# == 5 ]]; then echo restored >> "$events"
        else [[ -f $6 ]]; fi ;;
      create-keychain) touch "$4" ;;
      import) [[ $fault != password ]] ;;
      find-identity) echo "1) ABCD \"$APPLE_SIGNING_IDENTITY\"" ;;
      find-certificate) echo f16cd3c54c7f83cea4bf1a3e6a0819c8aaa8e4a1528fd144715f350643d2df3a ;;
      delete-keychain) echo cleanup >> "$events" ;;
    esac ;;
  codesign)
    file=${!#}
    case "$1" in
      --force) printf signed >> "$file" ;;
      -d)
        echo "Identifier=com.koltyakov.${file##*/}" | sed 's/_darwin_.*//'
        echo "Authority=$APPLE_SIGNING_IDENTITY"
        echo "TeamIdentifier=$APPLE_TEAM_ID"
        echo 'CodeDirectory v=20500 flags=0x10000(runtime)'
        echo 'Timestamp=now'
        if [[ $file == *_arm64 ]]; then printf 'CDHash=%040d\n' 1
        else printf 'CDHash=%040d\n' 2; fi ;;
    esac ;;
  xcrun)
    [[ $1 == notarytool ]]
    echo "$2" >> "$events"
    case "$2" in
      history) [[ $fault != auth ]] ;;
      submit) [[ -s $3 && $fault != failed-submit ]]; echo '{"id":"11111111-1111-1111-1111-111111111111"}' ;;
      *) exit 1 ;;
    esac ;;
  *) exit 1 ;;
esac
MOCK
chmod +x "$temp/bin/mock"
for tool in uname base64 curl lipo security codesign xcrun; do ln -s mock "$temp/bin/$tool"; done
export PATH="$temp/bin:$PATH" RUNNER_TEMP="$temp/work" GITHUB_OUTPUT="$temp/output" events="$temp/events"
export APPLE_SIGNING_IDENTITY='Developer ID Application: Fixture (AAAAAAAAAA)' APPLE_TEAM_ID=AAAAAAAAAA
export APPLE_CERTIFICATE_P12_BASE64=fixture APPLE_CERTIFICATE_PASSWORD=fixture
export APPLE_API_KEY_P8_BASE64=fixture APPLE_API_KEY_ID=fixture APPLE_API_ISSUER_ID=fixture
for fault in password auth check failed-submit submitted; do
  export fault
  mode=submit
  if [[ $fault == check || $fault == auth ]]; then mode=check; fi
  for arch in arm64 amd64; do printf original > "$temp/darwin/${project}_darwin_$arch"; done
  : > "$events"
  : > "$GITHUB_OUTPUT"
  status=0
  bash scripts/sign-macos.sh "$mode" "$project" "$temp/darwin" > "$temp/log" 2>&1 || status=$?
  if [[ $fault == submitted || $fault == check ]]; then
    [[ $status == 0 ]] || { cat "$temp/log"; exit 1; }
  else
    [[ $status != 0 ]]
  fi
  [[ $(tail -2 "$events") == $'restored\ncleanup' && -z $(ls -A "$RUNNER_TEMP") ]]
  if [[ $mode == check ]]; then [[ $(cat "$events") == $'history\nrestored\ncleanup' ]]; fi
  if [[ $fault == submitted ]]; then
    [[ $(cat "$events") == $'submit\nrestored\ncleanup' ]]
    grep -Eq '^code_hashes=[0-9a-f]{40},[0-9a-f]{40}$' "$GITHUB_OUTPUT"
    grep -Eq '^archive_sha256=[0-9a-f]{64}$' "$GITHUB_OUTPUT"
    grep -Fxq 'submission_id=11111111-1111-1111-1111-111111111111' "$GITHUB_OUTPUT"
    for arch in arm64 amd64; do
      file="$temp/darwin/${project}_darwin_$arch"
      [[ $(cat "$file") == originalsigned ]]
      grep -Fxq "$arch=$(shasum -a 256 "$file" | cut -d ' ' -f 1)" "$GITHUB_OUTPUT"
    done
  else
    [[ ! -s $GITHUB_OUTPUT ]]
    for file in "$temp"/darwin/*; do [[ $(cat "$file") == original ]]; done
  fi
  echo "PASS: $fault"
done
