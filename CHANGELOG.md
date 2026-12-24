# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.0] — 2026-12-23

A minor release: the PRF extension, for deriving a key from a passkey. Every change is additive
against 1.0.0. 230 tests on macOS (215 on Linux, where the macOS-only capture tool is excluded).

### Added

- **The PRF extension** (WebAuthn Level 3, section 10.1.4). Every change is additive; the 1.0
  API check reports no breaking change, and the inventory gains 27 symbols:
  - `PublicKeyCredentialRequestOptions.evaluatingPRF(_:)` encodes
    `extensions: {prf: {eval: {first, second?}}}`, each input base64url. `prf` reads it back.
  - `PublicKeyCredentialCreationOptions.requestingPRF()` encodes `extensions: {prf: {}}`.
    `requestsPRF` reads it back.
  - `PRFClientOutput(clientExtensionResults:)` reads `enabled` and `results.first`/`second`
    from the JSON form of the client extension results. It checks each output is exactly 32
    bytes and refuses a malformed `prf` member instead of reading it as absent.
  - `PRFOutput`, whose description is redacted.
  - The documentation says plainly that PRF output is not covered by the assertion's
    signature.
  - 14 tests. The expected base64url values come from Python, not from this package's encoder.
  - `evalByCredential` is not offered. Nothing needs it yet, and a single input to every allowed
    credential covers wrapping one key per credential.

- `webauthn-capture` asks for the PRF extension (WebAuthn Level 3, section 10.1.4) in both
  ceremonies and reports, for each one, whether a value came back, its length and the first 8
  bytes of its SHA-256, never the value. The page keeps every step, and each line is also
  printed on the tool's console. No library change.
- **Hardware result, 2026-12-23, iCloud Keychain passkey in Safari on macOS 27:** registration
  reported `prf.enabled = true`. Two assertions with the same input returned the same 32 bytes
  (fingerprint `73333a5b30ba53e9`), and a different input returned different bytes
  (`808793b275c1bd72`). This is the go-ahead for PRF support in the library, which VaultMCP's
  restricted-tier unlock needs.
- Not explained yet: input B returned the same fingerprint in an earlier run, before the
  "capture" passkey was registered again under the same user handle. Either the second
  registration kept the credential or its PRF secret, or it was never replaced. The credential
  ID from the first run was overwritten, so it cannot be compared. To be checked when the
  library tests use two distinct credentials.

### Fixed

- `scripts/check-api.sh` failed from 1.0.0 on: its `@_exported` check grepped every file under
  `Sources`, and matched the Stability article's sentence that describes the check. It now
  matches only an `@_exported import` declaration in a Swift file, and still catches one.

## [1.0.0] — 2026-12-13

The public API is frozen. **No source change since 0.5.3** apart from one documentation comment
(the `@unknown default` advice on `COSEPublicKey.Algorithm`); this release adds the evidence and
the promise, and the version number.

### What 1.0.0 promises
Both products, `SwiftWebAuthn` and `SwiftWebAuthnIdentity`, are frozen by name and shape: 248 and
24 public symbols, committed in `project/api/` and checked by `scripts/check-api.sh`. Also frozen:
the stored JSON of `RegisteredCredential` and `COSEPublicKey`; failing closed on anything not
understood; and the default `RelyingParty` offer, `.postQuantumFirst` (`.classicalOnly` keeps the
0.4.0 offer). A new `COSEPublicKey.Algorithm` case is a **minor** release, so end every `switch`
over it with `@unknown default`. The full policy is the Stability article in the DocC catalog.

### Added
- `scripts/check-api.sh` and `project/api/`: the public symbol lists, a breaking-change check
  against the last tag (`swift package diagnose-api-breaking-changes`), and a check that no
  swift-crypto or SwiftSigning type appears in a public signature. The adapter product exposes
  SwiftIdentity 1.x types by design.
- Tests (216 on macOS, 201 on Linux): the manifest policy (no branch, revision, path, exact,
  `upToNextMinor`, 0.x or pre-release dependency), the stored JSON of ES384, ML-DSA-87 and
  ML-DSA-65 credentials written out as text, and public-API contract tests with no `@testable`.
- DocC: the Stability article.

### Dependencies
swift-crypto from 5.2.0, SwiftSigning from 1.0.0 and swift-identity from 1.0.0 (unchanged from
0.5.3). Built and tested on Linux x86_64 with Swift 6.4.3.

### Migration, for everyone coming from before 0.5.3
Nothing breaks between 0.5.3 and 1.0.0. The breaks since 0.3.0 are in earlier entries, and 1.0.0
carries all of them:
- **0.4.0** added `COSEPublicKey.Algorithm.es384` and offers it first: a `switch` over `Algorithm`
  with no `default` stopped compiling; a consumer that rebuilds stored keys itself must accept
  `keyData` of 97 bytes for it.
- **0.5.0** added `.mldsa87` and `.mldsa65` (stored keys up to 2,592 bytes, signatures up to
  4,627), made `Algorithm.preferenceOrder` computed, and refuses a registered key whose algorithm
  was not offered. Read "What breaks" under 0.5.0, including the fleet rule that every node must
  give the same answer; `.classicalOnly` restores the 0.4.0 offer.
- **0.5.1 to 0.5.3** moved dependency requirements only.

### Not verified
ML-DSA and ES384 passkeys are checked against OpenSSL vectors only, with no capture from a real
authenticator and no external-bar run. The README says so.

## [0.5.3] — 2026-12-12

Dependency requirements only; no source change. The SwiftIdentity requirement moves from the dual
range `"0.11.0"..<"2.0.0"` to `from: "1.0.0"`, and SwiftSigning is required from 1.0.0 (it was
`upToNextMinor(from: "0.3.0")`), the release that fixes its API. This package uses
`StandardFormatMLDSAVerifier`, not the JWS types. Resolved and tested against SwiftIdentity 1.0.0 and
SwiftSigning 1.0.0 (199 tests pass).

## [0.5.2] — 2026-12-11

The SwiftIdentity requirement is widened from `from: "0.11.0"` (below 1.0.0) to
`"0.11.0"..<"2.0.0"`, so SwiftIdentity 1.0.0 resolves. SwiftIdentity 1.0.0 is a promotion of
0.16.0 with the same behaviour and API (only `Hex`, which nothing here uses, became internal).
No code change. Built and tested against 1.0.0 locally before release.

## [0.5.1] — 2026-12-08

Dependency compatibility only. This release requires the SwiftSigning 0.3 series
(`.upToNextMinor(from: "0.3.0")`) in place of the 0.2 series. There is no behaviour change and no
source change: nothing this package calls in SwiftSigning changed in 0.3.0. It exists because a
package graph cannot hold both SwiftSigning 0.2.x and 0.3.x, so an application that used these
passkeys together with swift-oauth, which requires the 0.3 series, could not resolve.

## [0.5.0] — 2026-12-08

ML-DSA passkeys are verified, and offered first wherever the running process can verify them.
**Breaking for consumers and for hosts; read "What breaks" before upgrading.** It is 0.5.0 and
not 0.4.1 because `COSEPublicKey.Algorithm` gains cases and the offer changes; before 1.0 a
breaking change belongs in the minor number.

### What breaks
- **`COSEPublicKey.Algorithm` has two more cases**, `.mldsa87` (-50) and `.mldsa65` (-49). A
  `switch` over it with no `default` no longer compiles. A consumer that stores the algorithm and
  the key bytes apart and rebuilds the key itself must handle both, with `keyData` of exactly
  2,592 and 1,952 bytes, before it accepts this version, or an ML-DSA passkey would register and
  then fail to load. `COSEPublicKey.Failure` has one more case, `.privateKeyPresent`.
- **Sizes.** A stored public key was at most 97 bytes and is now up to **2,592**. An assertion
  signature was about 104 bytes and is now up to **4,627** (6,170 characters in base64url), in
  every sign-in request; a registration carries the key. Anything with a limit sized for elliptic
  curves needs looking at before ML-DSA is offered: request-body limits on the ceremony
  endpoints, database columns and row sizes, line-oriented stores and line-length limits, and
  logs that record a request.
- **There is no way back for a stored ML-DSA credential.** An older build of this package cannot
  read one. Neither can a process that cannot verify ML-DSA: there the credential still loads,
  and every sign-in with it fails, with the same error as a bad signature and with no fallback
  to another algorithm. A host moved from an operating system that has ML-DSA to one that does
  not strands the people who registered ML-DSA passkeys until it can verify them again.
- **Every node of a fleet must give the same answer.** The offer is decided per process. If one
  node offers ML-DSA and another cannot verify it, a person registered on the first cannot sign
  in on the second. Either every node can verify ML-DSA, or every relying party is pinned to
  `.classicalOnly`.
- **`Algorithm.preferenceOrder` is now computed**, and is no longer always three elements: the
  ML-DSA algorithms this process can verify, strongest first, then ES384, ES256, EdDSA. The
  0.4.0 list is `Algorithm.classicalPreferenceOrder`. `Algorithm.allCases` now begins with
  `.mldsa87, .mldsa65`.
- **Registration refuses a key whose algorithm it did not offer**, with
  `COSEPublicKey.Failure.unsupportedAlgorithm`. Nothing 0.4.0 offered is affected. It matters for
  ML-DSA: a key registered where it could not be verified would be a credential nobody can use.
- **The dependency graph grows.** The main target now depends on SwiftSigning (0.2.x, by
  `.upToNextMinor(from: "0.2.0")`), which brings its own package dependencies into a consumer's
  lockfile, and **swift-crypto's minimum becomes 5.2.0** (was 5.1.2).

### Where ML-DSA is offered, and how to turn it on or off
- **Apple operating systems from version 26:** offered and verified with no action.
- **Apple operating systems before 26:** not offered, and the package behaves as 0.4.0 did,
  unless the **root package of the application** turns on SwiftSigning's `BackportedMLDSA`
  trait. That takes three things in the root package, and a library cannot do any of them for
  it: a SwiftPM mirror for swift-crypto, a direct dependency on SwiftSigning with
  `traits: ["BackportedMLDSA"]`, and swift-crypto resolved to a version that has the backported
  types. SwiftSigning's README, "ML-DSA on Apple operating systems before 26", has the steps and
  how to check that they took. This package does not enable the trait and must not.
- **Linux:** the design is that ML-DSA is available. Nothing here has been built or tested on
  Linux with ML-DSA.
- **To keep the 0.4.0 offer anywhere:**
  `RelyingParty(id:name:origins:algorithmOffer: .classicalOnly)`. That pins what registration
  offers and accepts. It does not stop a credential that is already stored from verifying.

### Added
- **ML-DSA-87 and ML-DSA-65: COSE algorithms -50 and -49.** A key is read only as an AKP key
  (key type 7, RFC 9964): `alg` one of the two, `pub` (label -1) a byte string of exactly the
  parameter set's length, and no `priv` (label -2). `keyData` is the FIPS 204 public key as it
  arrived. A signature is the raw FIPS 204 signature under the empty context string, verified by
  SwiftSigning's `StandardFormatMLDSAVerifier` with the COSE format, over the same bytes as every
  other algorithm: the authenticator data followed by the SHA-256 of the client data. A signature
  that cannot be read, one that does not verify, and one this process cannot check are the same
  error. No cryptography is implemented here.
- **`RelyingParty.AlgorithmOffer`** (`.postQuantumFirst`, the default, and `.classicalOnly`),
  `RelyingParty.algorithmOffer` and `RelyingParty.offeredAlgorithms`.
- **`COSEPublicKey.Algorithm.classicalPreferenceOrder`**: ES384, ES256, EdDSA.
- **Attestation.** `none` and `packed` self attestation work for ML-DSA as they do for the other
  algorithms. Self attestation needs no new rule: the `packed` format (Web Authentication Level
  3, §8.2) says the statement's `alg` is the credential key's algorithm and the signature is
  over the authenticator data and the client data hash, and RFC 9964 says what a signature under
  -50 or -49 is. Every other format is still refused by name.
- **Tests against keys and signatures made outside the package.** An ML-DSA-87 and an ML-DSA-65
  key from a published seed, and signatures by each, made with the OpenSSL 4.1.0 command line:
  `Tests/SwiftWebAuthnTests/MLDSAVectors/README.md` records the commands. Accepted: an assertion
  signed deterministically and one signed with the hedged default, a `none` registration, and a
  self attestation. Refused, each by a named test: a `pub` of the wrong length, each key under
  the other's identifier, key type 7 under an elliptic-curve algorithm, an EC2 or OKP key under
  -50 or -49, a key carrying `priv`, a signature OpenSSL made under a non-empty context string, a
  truncated, extended or altered signature, an ES384 signature presented for an ML-DSA key, and a
  valid ML-DSA assertion in a process that cannot verify ML-DSA. The offer is tested with ML-DSA
  available, unavailable and pinned classical, on any machine.

### Unchanged
- ES384, ES256 and EdDSA: parsing, the stored encoding, `keyData` and verification. The
  stored-credential tests of 0.4.0 pass untouched. RS256 is still refused by name.
- ML-DSA-44 (COSE -48) is not verified: the libraries this package verifies with do not have it.

### Not verified
- **No ceremony with a real ML-DSA authenticator.** Everything above was checked against
  OpenSSL, which shows the arithmetic and the encoding agree with a second implementation and
  says nothing about what an authenticator sends.
- **RFC 9964 is the only normative basis.** Web Authentication Level 3 does not mention ML-DSA;
  it takes algorithm identifiers from the IANA COSE registry, where RFC 9964 registers these.
  Neither CTAP 2.3 nor the FIDO registry of predefined values has an ML-DSA entry. If W3C or FIDO
  later specify something different for WebAuthn, that is a new credential kind here.
- Linux with ML-DSA, as above.

## [0.4.0] — 2026-12-08

ES384 is verified, and offered first. **Source-breaking for a consumer that switches over
`COSEPublicKey.Algorithm` without a `default`**, which is why this is 0.4.0 and not 0.3.1: see
Changed.

### Added
- **ES384: COSE algorithm -35, ECDSA over P-384 with SHA-384.** `COSEPublicKey.Algorithm.es384`.
  Web Authentication Level 3 specifies it in §5.8.5, and §5.4 names -35 beside -7 and -8 as the
  identifiers to prefer over -9, -19 and -51. A key is read only as an EC2 key on curve 2 with
  48-byte coordinates that `swift-crypto` accepts as a point on P-384; `keyData` is then the 97
  bytes `0x04 ‖ x ‖ y`. A signature is ASN.1 DER, verified with `P384.Signing`. A signature that
  cannot be parsed and one that does not verify are the same error, as they are for ES256. No
  cryptography is implemented here and no new dependency is needed: `swift-crypto` already
  provides P-384.
- **`COSEPublicKey.Algorithm.preferenceOrder`**: ES384, ES256, EdDSA. The order registration
  offers, written out and tested. It does not depend on the order the cases are declared in.
- **Tests against keys and signatures made outside the package.** A P-384, a P-256 and an
  Ed25519 key, and signatures by each, made with the OpenSSL 4.1.0 command line
  (`Tests/SwiftWebAuthnTests/OpenSSLVectors.swift` records the commands). The COSE keys are
  assembled by hand. Refused, each by a named test: a P-256 key relabelled -35, -35 on curve 1,
  32-byte coordinates under -35, a pair that is not a point on P-384, a valid ES256 signature
  presented for an ES384 key, a P-384 signature over SHA-256, and truncated DER.
- **A pin on the stored credential encoding.** `StoredCredentialTests` holds an ES256 and an
  EdDSA `RegisteredCredential` as JSON written by hand in the form 0.3.0 encodes, checks each
  is written back byte for byte, and verifies an OpenSSL signature against each. The tests
  passed against 0.3.0's sources before ES384 was added.
- **`cryptography-inventory.json`.** Records the classical-algorithm uses in the package as a named exception with an owner and a review date (2027-06-08): ES256 and EdDSA signature verification in `COSEPublicKey.swift` and `RelyingParty.swift`, where the authenticator chooses the algorithm from the list the relying party offers. Verification only; the package holds no private key. The `crypto-algorithm` checker reads the file and counts all five P-256 and Ed25519 sites as covered. The entry also records that ES384 is now offered first, and that no authenticator's support for it has been verified.

### Changed
- **`COSEPublicKey.Algorithm` has a third case.** A `switch` over it with no `default` no longer
  compiles until it handles `.es384`. A consumer that stores the algorithm and the key bytes
  apart and rebuilds the key itself must handle 97-byte P-384 keys before it accepts 0.4.0, or
  an ES384 passkey would register and then fail to load.
- **Registration now offers -35, then -7, then -8** in `pubKeyCredParams` (was -7, then -8). The
  order is the preference, so an authenticator that can create a P-384 credential is asked to.
  `registrationOptions` reads `Algorithm.preferenceOrder` and no longer `allCases`.
- **`Algorithm.allCases` now begins with `.es384`.** Code that offered `allCases` itself gets the
  same order as `preferenceOrder`; code that indexed into it does not get what it got before.

### Unchanged
- Stored ES256 and EdDSA credentials. Their encoding, their `keyData` and their verification
  are as in 0.3.0, and nothing migrates a credential: one registered under -7 or -8 keeps
  verifying until its owner replaces it.
- RS256 is still refused by name. ML-DSA is not offered.

## [0.3.0] — 2026-11-23

### Changed
- **swift-crypto minimum is now 5.1.2** (`from: "5.1.2"`; was `from: "3.0.0"`, which allowed only 3.x), and **swift-identity's minimum is now 0.11.0** (was 0.6.3), the first release that allows swift-crypto 5. A crypto release is usually a security fix, so the owner's rule is to stay current. **A package that depends on SwiftWebAuthn 0.3.0 must itself allow swift-crypto 5.1.2 or later.** No source or public API change; the tests pass on 5.1.2.

## [0.2.2] — 2026-11-11

No API changes. The package now builds and passes its tests on Linux (112 tests on `swift:6.2-jammy`),
which is what geo-audit's Fly build runs, and is in production there.

### Added
- A Linux CI job (`.github/workflows/linux.yml`) that builds and tests in the `swift:6.2-jammy`
  container, the image geo-audit's Fly build uses.

### Fixed
- `swift build` failed on Linux: the `CaptureHTTP` development tool imports Apple's `Network`
  framework. The tool, its tests and the `webauthn-capture` executable are now macOS-only in the
  manifest. No product depended on them, so consumers are unaffected.
- Six test fixtures joined byte arrays with a long `+` chain that the Linux compiler could not type-check in
  reasonable time; they now use `Fixtures.bytes(...)` or are built in steps.

## [0.2.1] — 2026-10-21

No API changes. The release that makes the package publishable.

### Changed

- **Licensed MIT.**
- **SwiftIdentity now comes from its public repository**, `jpurnell/swift-identity` (0.6.3 or
  later). The package identity follows the URL, so the adapter's product references name
  `swift-identity`. A consumer that also depends on SwiftIdentity directly must use the same URL,
  or two packages will vend one module.
- **Both portfolio dependencies resolve over HTTPS.** The `git@github.com:` URLs worked only for a
  machine holding a GitHub SSH key.
- **The README's status said "Nothing is implemented"** through two releases of implementation.
  It now says what exists.
- **A manifest comment claimed a deployment without passkeys "never resolves" SwiftIdentity.**
  It is never *linked*, but SwiftPM resolves every package-level dependency. Corrected.

## [0.2.0] — 2026-09-11

### Added

- **`VerifiedAuthentication` can now be constructed by a consumer.** `PasskeyDirectory` requires
  an implementor to *handle* one in `record(_:)`, and only this package could make one — so a
  consumer could not write a test for the half of their directory that persists the signature
  counter.

  That is precisely the half the protocol's own documentation calls out as silently breakable: a
  directory that ignores `record` leaves every assertion compared against the counter captured at
  registration, so the clone check stops detecting anything while continuing to look like it
  works. Leaving it untestable outside this package was the wrong trade, and `RegisteredCredential`
  had already made the opposite call for the same reason.

  Found by VaultMCP's web view, the first consumer to implement the protocol.

### Fixed

- **The capture tool's HTTP parsing had no tests at all.** The quality gate found three defects in
  it — a CRLF split that Swift's `Character` semantics make invisible, two unbounded loops, and a
  body read with no cap — by *reading* the code. Nothing had ever executed it, because the parsing
  lived in an executable target and an executable target cannot be imported by tests.

  It is now the `CaptureHTTP` target, with the byte-level decision extracted as a pure function
  over `Data`, and **15 tests written from the attacker's side**: a bare LF that must not
  terminate a header block, a lone CR that must not split one, a body longer than declared, a
  declared length past the cap, and a request line that is not valid UTF-8.

  Writing them found one more: **two `Content-Length` headers that disagree were resolved rather
  than refused.** Whichever value this parser chose, something in front of it might choose the
  other, and the difference between them is a second request nobody authorised. Refused now,
  under a refusal named for that fault rather than for size.

  No new dependency. The tool still uses `Network.framework`; what changed is that the part which
  can be wrong is now reachable by a test.

## [0.1.0] — 2026-09-10

First tagged version. The bar for tagging was set deliberately and is now met: **a real ceremony
has been verified end to end**, from an Apple platform authenticator, and the implementation has
been checked against three others in three languages.

**What is verified, and by whom:** 108 tests; both ceremonies against ceremonies captured from
real hardware; 25 of 32 corpus cases unanimous across four independent implementations, with
every remaining difference characterised in `project/external-bar/`.

**What is not claimed.** Attestation beyond `none` and self is refused rather than checked.
RS256 is refused. Only the zero signature-counter path has met real hardware. And all four
implementations read the same specification, so a differential test cannot see a step every one
of them skipped.

### Added

- **The registration ceremony, verified clause by clause against §7.1.** Every step is a named
  error and a named test: a foreign challenge, an untrusted origin, another relying party's
  hash, the wrong ceremony type, absent user presence, absent verification where it was
  required, no attested credential, an invalid attestation signature, and every attestation
  format this package will not pretend to check.

  Origins are matched **exactly**. A prefix or suffix comparison is the usual way this clause is
  written wrong, and `example.com.evil.test` is in the tests because of it.

- **A CBOR decoder for the subset an attestation object and a COSE key are made of**, refusing
  everything else — non-canonical integers, duplicate map keys, tags, floats, indefinite
  lengths, trailing bytes, and nesting past 31. Each refusal is a difference an attacker could
  choose and a verifier would not see. Every failure carries the byte offset it was found at.

- **COSE public key parsing** for ES256 and EdDSA. The key is **constructed, not measured**:
  two 32-byte blobs of the right length are a structurally perfect EC2 key and need not be a
  point on P-256, and only the curve arithmetic can tell the difference. **RS256 is refused by
  name**, so an unsupported algorithm never reads as a ceremony that succeeded.

- **`AuthenticatorData`** — the one structure in a ceremony that is not CBOR. Includes the
  backup-eligible and backed-up flags, because a synced passkey may never increment its
  signature counter and counter regression is therefore only meaningful when a credential is not
  backed up.

- **`CollectedClientData` and `Base64URL`.** The raw `clientDataJSON` is kept alongside the
  parsed fields, because a signature covers the bytes the browser produced and re-serialising
  would change them. The base64url alphabet is checked before translation, so `+` and `/` are
  refused rather than silently accepted as `-` and `_`.

- **`Challenge`**, generated from a generator the caller supplies. There is deliberately no
  overload that picks one: this package already declines to own where a challenge is stored, and
  silently choosing the randomness source would hide the same kind of decision.

- **The authentication ceremony (§7.2)**, with the same clauses tested again rather than assumed
  from registration, and the signature counter gated on the backup flags: regression is an error
  only for a credential that is **not** backed up, because a passkey synced through a keychain
  may never increment one and refusing that would lock out the common case rather than the
  attack.

- **Both option sets**, with the offered algorithms derived from what the verifier accepts rather
  than listed a second time. Offering an algorithm this package refuses produces a ceremony that
  fails after the person has already touched the sensor.

- **`SwiftWebAuthnIdentity`** — the adapter product (ADR-002). `PasskeyAssertion` is a
  `SwiftIdentity.Credential`, and `PasskeyCredentialStore` resolves one to a `Subject` by
  verifying the ceremony. `SwiftIdentity` gains no knowledge of WebAuthn and no dependency on
  it, so a service whose clients cannot run a ceremony links none of this.

  **It passes SwiftIdentity's conformance suite** — 7 requirements met, 0 failed, 0 inconclusive,
  4 honestly declined. Possession is checked before status, so `revoked` and `honeypot` are
  reported only for someone who actually holds the private key rather than for anyone who guesses
  an identifier.

- **Ceremonies captured from a real Apple platform authenticator**, and verified end to end.
  AAGUID `fbfc3007-154e-4ecc-8c0b-6e020557d7bd`, backup flags set, **signature counter 0 at
  registration and 0 again at authentication** — which settles §10.3 as a measurement rather
  than a reading of the specification, and confirms that refusing a static counter would have
  locked out the ordinary case on Apple hardware.

  These are the only tests here whose inputs this package did not produce.

- **`webauthn-capture`** — a development tool for capturing ceremonies from real authenticators,
  as an executable target with **no product**, so nothing can depend on it. It generates its
  options through `RelyingParty` and verifies each ceremony before writing it, so a fixture that
  does not verify is caught at capture time rather than committed as evidence.

- **`AuthenticatorAttachment`**, so a relying party can insist on the built-in sensor rather than
  being offered a phone. Unset by default, because a party that does not care must not
  accidentally exclude a security key. Found by using the options for real: the capture tool
  needed it and the library had no way to say it.

### Decided

- **Proposal approved 2026-09-08**, with all four open questions answered in §10.
- **ADR-001** — written from the specification, with `brokenhandsio/swift-webauthn` kept as an
  external bar, recorded together with the counterargument and with the condition under which
  this package should be abandoned in its favour.
- **ADR-002** — passkeys reach `SwiftIdentity` through an adapter product rather than a
  dependency, so a consumer whose clients cannot run a ceremony links none of this.

- **The external bar was run** (2026-09-09), discharging ADR-001's outstanding claim: 34
  ceremonies, the identical bytes handed to this implementation and to
  `brokenhandsio/swift-webauthn`. **28 agreements, 6 disagreements**, every one understood and
  written up in `project/external-bar/`. Two further oracles were then added —
  `@simplewebauthn/server` 14.0.1 and `py_webauthn` 3.0.0 — judging the identical corpus:
  **24 of 29 cases unanimous across four implementations in three languages**, including every
  security-critical case and all ten signature-counter cases.

  The five splits are all CBOR strictness. On **trailing bytes we are alone, 0 of 3** — the
  strictness stays, because it costs no interop and refuses bytes nothing examines, but the
  earlier claim that this was a defect in the other implementation is withdrawn. On non-canonical
  lengths and indefinite-length maps the field splits evenly, with SimpleWebAuthn strict too.

### Changed

- **`SignatureCounterPolicy`, and a default that reverses a guess.** This package used to accept
  a stalled signature counter whenever the credential reported itself backed up, citing the
  real-device capture as evidence. The external bar showed the capture does not reach that
  branch — an Apple passkey reports zero throughout, so the both-zero carve-out fires first and
  a second implementation with no backup rule accepts the same ceremonies.

  The rule had no evidence, and it weakened cloning detection precisely where the signal might
  still mean something: an authenticator reporting a non-zero counter is one that keeps a
  counter. §7.2 says a relying party SHOULD apply its own risk policy, so this package stopped
  deciding — `refuseWhenStalled` (the new default), `allowWhenBackedUp` (the old behaviour, for
  a deployment that has met such an authenticator), or `report`.

  `VerifiedAuthentication.counterStalled` carries the signal under every policy, so it is never
  lost.

- Removed the scaffold's `public enum SwiftWebAuthn {}`, which shadowed the module name and made
  `SwiftWebAuthn.RelyingParty` fail to resolve for any consumer that needed to disambiguate.
  Found by the external bar, which had to import both packages and could not name ours.

### Still not claimed

Two implementations can share a misreading, and a differential test cannot see a step both of
them skipped. Only the zero signature-counter path has met real hardware.

- Package scaffolded from development-guidelines v2.3.0 — the first project to use the release
  that stopped the scaffolder writing four defects into every new repository.
- `project/plans/proposals/RelyingPartyImplementation.md` — the design: two ceremonies, a CBOR
  subset that fails closed, attestation believed only as far as it can be verified, and an
  existing implementation kept as an external bar rather than a starting point.

The proposal came before the code, and the code came before this entry claimed anything.

[Unreleased]: https://github.com/jpurnell/SwiftWebAuthn/compare/1.1.0...HEAD
[1.1.0]: https://github.com/jpurnell/SwiftWebAuthn/compare/1.0.0...1.1.0
[1.0.0]: https://github.com/jpurnell/SwiftWebAuthn/compare/0.5.3...1.0.0
[0.5.3]: https://github.com/jpurnell/SwiftWebAuthn/compare/0.5.2...0.5.3
[0.5.2]: https://github.com/jpurnell/SwiftWebAuthn/compare/0.5.1...0.5.2
[0.5.1]: https://github.com/jpurnell/SwiftWebAuthn/compare/0.5.0...0.5.1
[0.5.0]: https://github.com/jpurnell/SwiftWebAuthn/compare/0.4.0...0.5.0
[0.4.0]: https://github.com/jpurnell/SwiftWebAuthn/compare/0.3.0...0.4.0
[0.3.0]: https://github.com/jpurnell/SwiftWebAuthn/compare/0.2.2...0.3.0
[0.2.2]: https://github.com/jpurnell/SwiftWebAuthn/releases/tag/0.2.2
[0.2.1]: https://github.com/jpurnell/SwiftWebAuthn/releases/tag/0.2.1
[0.2.0]: https://github.com/jpurnell/SwiftWebAuthn/releases/tag/0.2.0
[0.1.0]: https://github.com/jpurnell/SwiftWebAuthn/releases/tag/0.1.0
