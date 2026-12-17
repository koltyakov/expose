# macOS signing and rehearsals

The [Release workflow](../.github/workflows/release.yml) signs Intel and Apple
Silicon executables with Developer ID Application, hardened runtime and a
secure timestamp. Only release tag pushes publish. Manual runs are rehearsals.

## Check the credentials

Once this workflow is on the default branch, create a tag such as
`v1.2.3-rehearsal` on a reviewed commit that contains it. The `-rehearsal`
suffix excludes the tag from automatic release pushes. A normal `v1.2.3` tag
starts a real release. Older tags use their own workflow definitions.

Run from the repository checkout, using the rehearsal tag as the actual ref:

```sh
gh workflow run release.yml --ref v1.2.3-rehearsal
```

The default `notarize=false` signs disposable copies, checks both architectures
and the certificate chain, then authenticates with `notarytool history`. Empty
history is fine. This contacts Apple for timestamps and authentication but
does not submit software. Check that the `macos` job ran and passed.

For a real **Apple submission**, append `-f notarize=true`. Check that both
`macos` and `notary` pass. Neither manual mode uploads Actions artifacts,
creates a GitHub release or deploys software.

## Environment and release checks

Restrict `macos-signing` to **tags** matching `v*` and limit tag creation to
trusted maintainers. Set these environment secrets:

- `APPLE_CERTIFICATE_P12_BASE64`: Base64 of the certificate and private key.
- `APPLE_CERTIFICATE_PASSWORD`: the original P12 export password.
- `APPLE_API_KEY_P8_BASE64`: Base64 of the App Store Connect team key.

Set `APPLE_SIGNING_IDENTITY` to the full Developer ID Application common name,
`APPLE_TEAM_ID` to the developer team ID, and `APPLE_API_KEY_ID` and
`APPLE_API_ISSUER_ID` to the key ID and issuer UUID for that P8.

The Mac submits one ZIP and exits. Ubuntu uses only the P8 and API identifiers
to check Apple's status every 30 seconds for up to one hour. It requires an
accepted submission, the exact archive SHA-256 and both code hashes in Apple's
ticket log. On timeout, re-run **failed jobs** to check the original submission
ID. Re-running the signing job changes the timestamps and submits again.

On release pushes a fresh Mac checks the submitted executables against the
signing job's digests and verifies both tickets online. Packaging checks the
digests again before producing release checksums. Standalone executables
cannot be stapled. `bash scripts/test-macos-signing.sh` tests the signing
and submission handoff offline with simulated Apple tools.
