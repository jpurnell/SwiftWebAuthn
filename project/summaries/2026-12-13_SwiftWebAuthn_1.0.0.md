# SwiftWebAuthn 1.0.0: completion note (2026-12-13)

Plan: `project/plans/upcoming/OneZeroOnePager.md` (approved by the owner 2026-12-13; defaults used for D1 to D4). Public repository (the docs that said private are fixed).

## Result

- Tag `1.0.0`, **lightweight**, matching 0.1.0 to 0.5.3 (`git cat-file -t 0.5.3` is `commit`). Created locally, **not pushed**.
- Commits since 0.5.3: one-pager moved to `upcoming/`; API baseline and `scripts/check-api.sh`; tests (manifest policy, stored JSON pins, public contract); docs; this note with the re-resolved `Package.resolved`.
- Behaviour changes: none. Source changes: **one documentation comment** (the `@unknown default` advice on `COSEPublicKey.Algorithm`, which step 5 of the plan asks for); no code.

## Evidence

- Tests, macOS arm64, Swift 6.4.3: SwiftWebAuthnTests 193, SwiftWebAuthnIdentityTests 8, CaptureHTTPTests 15 (216 total; 199 before), all pass.
  Added: manifest policy (5), ES384 and ML-DSA-87/65 stored-JSON pins (9 cases), public contract (6, no `@testable`).
- API: `scripts/check-api.sh 0.5.3` passed: no breaking change in either product; baseline 248 symbols (SwiftWebAuthn) and 24 (SwiftWebAuthnIdentity); no declaration refers to a Crypto, SwiftSigning or SwiftSigningCrypto type; no `@_exported`. SwiftWebAuthnIdentity exposes SwiftIdentity 1.x types by design (D3). All 19 named SwiftWebAuthn types and the four adapter types are in the baselines. Red checks: with the baselines missing, or one line removed, the script fails; with the forbidden list pointed at this package's own module, the leak check reports hits.
- Manifest policy: no branch, revision, path, exact, `upToNextMinor`, 0.x or pre-release dependency; `from: "1.0.0"` for SwiftSigning and swift-identity (D1: the manifest already had both from 0.5.3). The test's rules were shown to catch each named violation and the 0.5.1 lines. The plan expected it to fail first on the old lines; those were already repinned at 0.5.3, so the red state is the rule tests against the old text, not the real file.
- D2 proof: a consumer switch ending in `@unknown default` compiles with no warning under 6.4.3 against the module's public API and runs. (Not proven in a separate scratch package, only in the test target without `@testable`.)
- Resolution: a full `swift package update` (no overrides) moved SwiftSigning 1.0.0 to **1.1.0**; everything passed on it and the tracked `Package.resolved` keeps 1.1.0.
- Linux (Starscream x86_64, Swift 6.4.3, `--disable-dependency-cache`, detached; ran twice, the second on SwiftSigning 1.1.0): resolve, build and tests passed, exit 0: SwiftWebAuthnTests 193 and SwiftWebAuthnIdentityTests 8 (CaptureHTTP is macOS-only). **ML-DSA verification ran and passed on Linux**; two tests that need a process that cannot verify ML-DSA were skipped by design. Scratch directory on Starscream: `~/webauthn-linux-check` with logs `~/webauthn-linux-check.log` and `~/webauthn-linux-check2.log`; please remove them.
- Quality gate `quality-gate --no-cache`: 0 errors, 0 warnings, 53 of 53 checkers, 1 `// Justification:` acknowledgement (pre-existing, concurrency). I removed the stale `excludedCheckers: disk-clean` from `.quality-gate.yml` (that checker no longer exists; the gate reported it as an exclusion in force). Two intermediate gate failures on my new tests were fixed in code (`split(whereSeparator: \.isNewline)`, and a regex match in place of `!= nil`).

## Repinned manifests

None of its own: SwiftWebAuthn depends on no package it owns the repin of; the 0.5.3 manifest already carries SwiftSigning and swift-identity `from: "1.0.0"`. Consumers repin in their own sessions (SwiftPasskeyServer, SwiftAccessKitPasskey, then sweeper branches).

## Decisions where a default was used

D1 `from: "1.0.0"` for both; D2 a new `Algorithm` case is a minor with `@unknown default`; D3 both products frozen; D4 `.postQuantumFirst` frozen. The one-pager's `PublicAPIBaselineTests` was replaced by `scripts/check-api.sh` and `project/api/`, the model SwiftEnrollment and SwiftIdentity use.

## Blocked or for the owner

- Push: `git push origin main --follow-tags`, then `git ls-remote --tags origin` (G5). Not done by this session; the pre-push hook may build.
- G4 consumer proof (step 7 in the plan) and G6 diamond check: need the tag on origin first. Not done.
- The one-pager's text still says "0.5.1" and "SwiftSigning `.upToNextMinor(0.3.0)`"; it was written before 0.5.2 and 0.5.3.
- Starscream scratch directory above.

## Stack-map overlay diff (PREPARED, not applied; `StackMapKit/overlay/overlay.json`, node `SwiftWebAuthn`)

`status` is already `"shipped"`; only the note changes:

```diff
     "SwiftWebAuthn": {
       "name": "SwiftWebAuthn",
       "layer": "sec",
       "status": "shipped",
       "desc": "Server half of passkeys: verifying registration and sign-in ceremonies from the spec.",
-      "note": "2026-12-04: 0.3.0; the server half of passkeys under the deployed doors (SwiftPasskeyServer is shipped). Raised from maturing on that dependency, not on a deploy record of its own."
+      "note": "2026-12-13: 1.0.0, public repository. Both products frozen on purpose (committed API baselines and scripts/check-api.sh, stored JSON pinned, default offer .postQuantumFirst), built and tested on Linux with ML-DSA. ML-DSA and ES384 checked against OpenSSL vectors only. Consumers repin in their own sessions. Earlier: 2026-12-04: 0.3.0; the server half of passkeys under the deployed doors (SwiftPasskeyServer is shipped)."
     },
```

## Final gate output

Full log: `/private/tmp/claude-501/-Users-jpurnell-Dropbox-Computer-Development-Swift-Tools-SwiftIdentity/fd25682f-1d56-4d64-8c7b-3b2e85998d21/scratchpad/wa-gate-final.log`

```
==========================================
✅ Quality Gate: PASSED
   53 of 53 checkers
   Silenced findings: 1 acknowledged (reason validated) · 0 suppressed (not validated)
     acknowledged by form: // Justification: 1
     by checker: concurrency 1 acknowledged
==========================================
```
