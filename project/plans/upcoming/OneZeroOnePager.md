# SwiftWebAuthn 1.0.0: one-pager

**Status:** Approved by the owner 2026-12-13 (G1), defaults for D1 to D4; moved to upcoming/. Proposed 2026-12-11. **Parent:** `development-guidelines-project/plans/proposals/ShippedBarAndReleaseTrain.md` (row 1, tier P, wave 1A, target 12-16).
Paths are under `Tools/`. **UNVERIFIED** marks anything not confirmed in a file or command.

## Where it stands
- Version 0.5.1 (`git describe`: `0.5.1-1-ge512d7f`). Tags 0.1.0 to 0.5.1 are on origin (`git ls-remote --tags`).
- Tree clean, `main` equals `origin/main`. The one commit after the tag only moves a `Package.resolved` revision.
- Remote `git@github.com:jpurnell/SwiftWebAuthn.git`. `gh api` says `private: false`; HANDOFF.md and README still say private. Fix the docs.
- CI: `.github/workflows/linux.yml` (`swift build`, `swift test` in `swift:6.2-jammy`). Last three runs green, latest `e512d7f` on 12-09.
- Last recorded local run: 199 tests (HANDOFF.md, 0.5.0). Quality gate 0/0 is recorded only for 0.1.0, so re-run it. UNVERIFIED today.
- Two library products: `SwiftWebAuthn`, `SwiftWebAuthnIdentity` (adapter, ADR-002). macOS-only dev tool `webauthn-capture` and `CaptureHTTP` are not products.
- Dependencies: swift-crypto 5.2.0, **SwiftSigning `.upToNextMinor(0.3.0)`** (`Package.swift:40`), SwiftDeterminism 1.1.0 (tests), **swift-identity from 0.11.0** (`:51`).
- SwiftSigning use is small: `StandardFormatMLDSAVerifier` and `SignatureAlgorithm`, in `COSE/MLDSAAvailability.swift` and `Ceremony/RelyingParty.swift`. No JWS or JOSE type is used (SwiftSigning `RequiredType.md` 6.5 says the same). No SwiftSigning type appears in a public signature (UNVERIFIED: confirm with a symbol graph).
- Why 0.5.0 broke SwiftPasskeyServer 0.19.0 and earlier: it added `.mldsa87` and `.mldsa65` to `COSEPublicKey.Algorithm`, and the kit switched over that enum with no `default` (PasskeyServer `OneZeroContract.md` line 22; CHANGELOG 0.5.0 "What breaks"). 0.4.0 broke SwiftAccessKitPasskey 0.18.0 the same way (ES384). Lesson: adding an enum case is source-breaking for exhaustive switches. See D2.

## What 1.0 promises
- **Frozen by name and shape.** `SwiftWebAuthn`: `CBOR`, `Challenge`, `UserEntity`, `UserVerificationRequirement`, `AuthenticatorAttachment`, `CredentialDescriptor`, `PublicKeyCredentialCreationOptions`, `PublicKeyCredentialRequestOptions`, `RegistrationResponse`, `RegisteredCredential`, `AuthenticationResponse`, `SignatureCounterPolicy`, `VerifiedAuthentication`, `RelyingParty` (with `Failure`, `AlgorithmOffer`), `CollectedClientData`, `Base64URL`, `AttestationObject`, `COSEPublicKey` (with `Algorithm`, `Failure`), `AuthenticatorData` (with `Flags`, `AttestedCredential`). `SwiftWebAuthnIdentity`: `PasskeyRegistration`, `PasskeyDirectory`, `PasskeyAssertion`, `PasskeyCredentialStore`. List from a declaration grep; the baseline test (step 1) replaces it with an exact symbol list.
- **Extra care: the six types SwiftPasskeyServer re-exports** (its `OneZeroContract.md` fact 4): `RegisteredCredential`, `PublicKeyCredentialCreationOptions`, `PublicKeyCredentialRequestOptions`, `COSEPublicKey`, `COSEPublicKey.Algorithm`, `RelyingParty.AlgorithmOffer`. Its text says "seven" and "five"; the count is six here, and the seventh is SwiftEnrollment's `RandomSource`.
- **Frozen data.** The JSON that `RegisteredCredential` and `COSEPublicKey` encode, because hosts store it. `StoredCredentialTests` pins ES256 and EdDSA; step 3 adds ES384 and ML-DSA.
- **Frozen behaviour.** Fail closed on anything not understood. `RelyingParty` default offer `.postQuantumFirst`; `.classicalOnly` keeps the 0.4.0 offer.
- **Not frozen.** Error message text. Which ML-DSA sets a process can verify (decided by SwiftSigning and the OS). Test fixtures, `CaptureHTTP`, `webauthn-capture`. ML-DSA interoperability is not frozen, see below.
- **SemVer.** Removing or changing a frozen symbol, the stored encoding, or the default offer is a major. A new symbol is a minor. A new `Algorithm` case follows D2. A verification fix that only refuses what the spec forbids is a patch.
- **Standards it implements.** W3C Web Authentication Level 3, server side: both ceremonies, `none` and `packed` self attestation, signature counter and backup flags. Other attestation formats are refused by name. COSE algorithms: ES384 (-35), ES256 (-7), EdDSA (-8), ML-DSA-87 (-50), ML-DSA-65 (-49, RFC 9964, AKP keys). RS256 is refused, ML-DSA-44 (-48) is not verified. ML-DSA has no real-authenticator capture and no external-bar run (master_plan "Linux with ML-DSA", CHANGELOG 0.5.0 "Not verified"), so the README must say it passes OpenSSL vectors only. The spec publication date in `cryptography-inventory.json` is UNVERIFIED by me.

## Work in order (about 11.5 hours; steps 1 to 3 start now, only step 4 waits)
Strict TDD: red test, then code, then refactor, commit at each green. Gate 0/0 with no suppressions before any commit that ships.
1. **API baseline, 2 h.** First failing test: `PublicAPIBaselineTests` compares `swift package dump-symbol-graph` output (public symbols only) to `Tests/.../PublicAPI.baseline.txt`; it fails because the file is absent. Write the baseline from 0.5.1 plus nothing else.
2. **Manifest policy, 1 h.** First failing test: `ManifestPolicyTests` reads `Package.swift` and fails today on `upToNextMinor` at line 40 and the 0.11.0 floor at line 51. It asserts no `branch`, `revision`, `path`, `exact`, no pre-release (train T4).
3. **Stored encoding pins, 1.5 h.** First failing test: hand-written ES384, ML-DSA-87 and ML-DSA-65 `RegisteredCredential` JSON decodes to the expected key; pin it as 0.3.0 pinned ES256 and EdDSA.
4. **Repin, 1.5 h, after the SwiftSigning 1.0.0 tag (12-13) and SwiftIdentity 1.0.0 tag (12-14), checked with `git ls-remote --tags`.** SwiftSigning to `from: "1.0.0"` (line 40). SwiftIdentity per D1 (line 51). Resolve, build, run all tests (the step 2 test goes green). Expect no source change: no JWS type is used.
5. **Algorithm policy, 1 h.** First failing test per D2. Document it in the `Algorithm` DocC and README.
6. **Docs, 2 h (guideline housekeeping).** CHANGELOG 1.0.0 with a migration note for each break since 0.3.0 (the 0.4.0 and 0.5.0 "What breaks" lists), a `[1.0.0]` link line and a fixed `[Unreleased]` link; README status, requirements, Linux and ML-DSA claims, "public" repo; HANDOFF.md (still describes 0.1.0, says private); `project/master_plan.md` (status, roadmap, **Last Updated** note); `cryptography-inventory.json` if any reason changed; session summary `project/summaries/2026-12-NN_SwiftWebAuthn_1.0.0.md`.
7. **Linux and consumer proof, 2 h.** Below, plus a scratch package that resolves the SwiftWebAuthn tag by URL with SwiftPasskeyServer's current manifest.
8. **Gate, tag, 0.5 h.** `git push origin main --follow-tags`, then `git ls-remote --tags origin`. The pre-push hook may build; budget 30 to 60 minutes on the shared host.

## Gates G1 to G7 (train section 12)
G1 owner approves this page. G2 docs reconciled (step 6). G3 tag on origin, gate 0/0, tests green, T1 to T5. G4 real consumer resolves the tag by URL (step 7). G5 completion note at `project/summaries/`. G6 wave diamond check: scratch package depending on every tag so far runs `swift package resolve`. G7 stack-map diff prepared, not applied.
**Target 12-16 (train table row 1). Latest tag date: 12-16.** SwiftPasskeyServer 12-17 and 12-18, SwiftAccessKitPasskey 12-19, buffer to 12-21. A tag on 12-17 uses the whole 1-day slack the train reports; 12-18 makes the 12-21 date unsafe.

## Repin list, in order (owners per train section 6.2)
1. SwiftPasskeyServer `from: "0.5.0"` to `"1.0.0"` (own session). Its policy of `.upToNextMinor` on this package retires, because the train chose option A.
2. SwiftAccessKitPasskey `from: "0.4.0"` (tests only; own session).
3. Sweeper, after wave 3, on a branch each: SwiftAccessHost `0.3.0`, ijs-dashboard-server `0.5.1`, VaultMCP `0.5.1`, SwiftPushHub `0.5.1`, SwiftOAuthServer `0.5.1`, FleetWatch `.upToNextMinor(0.5.1)` (cannot see 1.0.0 at all). Re-checked by grep on 12-11; all match the train.
`SwiftWebAuthnClient` is a separate package and not a consumer.

## Linux (server-side library)
Evidence: CI green on `swift:6.2-jammy`. The `webauthn-capture` tool and `CaptureHTTP` are `#if os(macOS)`, so they are excluded. Not shown: whether ML-DSA is verifiable on Linux (the 0.5.0 notes say nothing ran there; UNVERIFIED), and the 6.4.3 compiler.
Starscream run (Tailscale 100.118.248.47; no SSH to GitHub): rsync a scratch copy with `--exclude .build --exclude .git`, and put it outside the repo. This manifest already uses HTTPS URLs, so no rewrite should be needed; if swift-identity or SwiftSigning pull an SSH URL transitively, rewrite it in the scratch copy only (UNVERIFIED). Then `swift --version`, `swift package resolve`, `swift test 2>&1 | tail`. Record whether ML-DSA tests ran or skipped. Do not run it while the host is busy; surface any hang over two minutes.

## Owner-only
Approve this page (G1). Decide D1 to D4. Say whether the repo stays public. Approve the stack-map diff (G7). Pushing wave tags is the session's job under the train; the sweeper's pushes are O6.

## Open decisions (recommended default)
- **D1. swift-identity range.** The train says `from: "1.0.0"` (section 6.4). SwiftIdentity's `OneZeroContract.md` defaults libraries to a dual range `"0.11.0"..<"2.0.0"` (its OPEN 7). They disagree. Default: `from: "1.0.0"`, since it is tested only against 1.0.0 and the tag order guarantees it exists.
- **D2. New `COSEPublicKey.Algorithm` cases after 1.0.** Default: a minor, documented, with consumers told to write `@unknown default`. The first test proves a scratch consumer compiles both ways under 6.4.3 (UNVERIFIED, SwiftSigning `RequiredType.md` line 574 asks the same). If it does not, adding a case is a major.
- **D3. Both products frozen at 1.0, including the adapter,** whose public types use SwiftIdentity 1.0 types. Default: yes.
- **D4. Default offer `.postQuantumFirst` frozen.** Default: yes, because changing it changes stored key sizes (up to 2,592 bytes).

## Risks
Top: a late SwiftSigning or SwiftIdentity tag; every day it slips is a day off the 7.5-day chain, so do steps 1 to 3 and 5 to 6 before then. Second: D2 may show that enum growth cannot be minor, which would force a major on the next algorithm and should be known before the freeze.
