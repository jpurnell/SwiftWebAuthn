# SwiftWebAuthn 1.1.0 — 2026-12-23

## What shipped
The PRF extension (W3C WebAuthn Level 3, section 10.1.4), additive against 1.0.0:
- `PublicKeyCredentialRequestOptions.evaluatingPRF(_:)` and `prf`
- `PublicKeyCredentialCreationOptions.requestingPRF()` and `requestsPRF`
- `PRFInput`, `PRFOutput` (description redacted), `PRFClientOutput` (strict: each output exactly
  32 bytes, a malformed `prf` member refused rather than read as absent)
- `webauthn-capture` PRF probe, reporting only presence, length and a SHA-256 prefix
- `scripts/check-api.sh`: the `@_exported` check no longer matches the Stability article's prose

## Evidence
- Hardware, before the library work: iCloud Keychain passkey, Safari, macOS 27. Registration
  `enabled = true`; same input → same 32 bytes (`73333a5b30ba53e9`), different input → different
  bytes (`808793b275c1bd72`).
- Tests: 230 on macOS, 215 on Linux x86_64 (Starscream, Swift 6.4.3). 14 new PRF tests, with
  expected base64url values from Python.
- `scripts/check-api.sh`: no breaking change against 1.0.0; 27 symbols added to `project/api/`.
- quality-gate: passed on each commit.

## Open
- Why input B's fingerprint was the same before and after the capture passkey was registered
  again. Check with two distinct credentials (VaultMCP slice 6).
- `evalByCredential`: not offered; add when something needs different inputs per credential.

## Next
SwiftPasskeyServer raises its floor to SwiftWebAuthn 1.1.0 and commits PRF on `approve`.
