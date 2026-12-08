# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/jpurnell/SwiftWebAuthn/compare/0.4.0...HEAD
[0.4.0]: https://github.com/jpurnell/SwiftWebAuthn/compare/0.3.0...0.4.0
[0.3.0]: https://github.com/jpurnell/SwiftWebAuthn/compare/0.2.2...0.3.0
[0.2.2]: https://github.com/jpurnell/SwiftWebAuthn/releases/tag/0.2.2
[0.2.1]: https://github.com/jpurnell/SwiftWebAuthn/releases/tag/0.2.1
[0.2.0]: https://github.com/jpurnell/SwiftWebAuthn/releases/tag/0.2.0
[0.1.0]: https://github.com/jpurnell/SwiftWebAuthn/releases/tag/0.1.0
