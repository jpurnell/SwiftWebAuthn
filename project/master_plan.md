# SwiftWebAuthn Master Plan

> **ACTION REQUIRED:** Replace all `[PLACEHOLDER]` sections below with your
> project's actual content. This file is the source of truth for project vision,
> architecture, and goals. Do not start implementation until it is filled in.

**Purpose:** Source of truth for project vision, architecture, and goals.

---

## Project Overview

### Mission

Verify WebAuthn's two ceremonies on the server, written from the W3C specification, so that
passkeys can be the default way a person proves who they are rather than an alternative to a
password.

### Target Users
- **`SwiftIdentity`**, as the credential kind that retires the passphrase — the only kind a
  person could plausibly guess.
- **Any Swift service authenticating people on Apple devices**, where a platform authenticator
  and iCloud Keychain make passkeys the path of least resistance rather than the ambitious one.

### Key Differentiators
- **Written from the specification**, with a maintained implementation kept as an external bar
  rather than a starting point. No code copied, no tests copied, no licence question.
- **No primitive is implemented here.** `swift-crypto` does the mathematics; this parses and
  checks the specification's steps in order.
- **A CBOR decoder for the subset an attestation object uses, which refuses everything else.**
  Failing closed on attacker-supplied bytes is the point.
- **A written bar for its own abandonment.** The proposal states the condition under which this
  package should be replaced by the maintained one.

---

## Architecture

### Technology Stack
- **Language:** Swift 6.2 tools version, targeting macOS 14
- **Build System:** Swift Package Manager
- **Testing:** Swift Testing framework
- **Concurrency:** Swift 6 strict concurrency throughout
- **`swift-crypto`** (5.2.0 or later) — P-384, P-256 and Ed25519 verification, SHA-256. Nothing
  cryptographic is implemented in this package.
- **SwiftSigning** (1.x, from 1.0.0) — ML-DSA-87 and ML-DSA-65 verification in the COSE format, and the
  run-time answer to whether this process can verify ML-DSA. Its backport trait for Apple
  operating systems before 26 is the root application's to enable, never this package's.
- **`swift-docc-plugin`** — the documentation catalogue the gate requires.

No CBOR dependency, deliberately: see Key Differentiators.

### Module Structure

```
Sources/SwiftWebAuthn/
├── CBOR/        the subset an attestation object uses, and its refusals
├── COSE/        public key parsing, and the algorithms verified
├── Model/       authenticator data — the one structure that is not CBOR
└── Ceremony/    registration, client data, challenges, base64url
```

Planned and not yet present: `Attestation/` as a directory of its own, once more than `none`
and self attestation are understood. ~~And a second library product, `SwiftWebAuthnIdentity`,
carrying the `SwiftIdentity` adapter (ADR-002).~~ That product shipped in 0.1.0 and lives in
`Sources/SwiftWebAuthnIdentity/`; this sentence went on calling it planned until 2026-12-08.

### Key Types

| Type | Purpose |
|------|---------|
| `CBOR` | The decoded subset, and `Failure` — mostly a list of what is refused |
| `COSEPublicKey` | A registered public key, stored in the form its verifier takes |
| `COSEPublicKey.Algorithm` | ML-DSA-87 (-50), ML-DSA-65 (-49), ES384 (-35), ES256 (-7), EdDSA (-8); `preferenceOrder`, computed from what this process can verify, and `classicalPreferenceOrder` |
| `RelyingParty.AlgorithmOffer` | `.postQuantumFirst` (the default) or `.classicalOnly`: what registration offers and accepts |
| `AuthenticatorData` | The fixed-layout structure an authenticator signs over |
| `AttestationObject` | `fmt`, `attStmt`, `authData`, plus the raw bytes a signature covers |
| `CollectedClientData` | What the browser says the ceremony was, and the bytes it said it in |
| `Challenge` | A nonce this package generates and compares but never stores |
| `RelyingParty` | The verifier: one party, and the ceremonies it will accept |
| `RegisteredCredential` | What a consumer persists — never a secret, only a public key |
| `Base64URL` | The encoding every WebAuthn field arrives in |

### Data Flow

```
Registration
  clientDataJSON ─┬─► CollectedClientData ─► type, challenge, origin checked
                  └─► SHA-256 ──────────────┐
  attestationObject ─► AttestationObject ─► AuthenticatorData ─► COSEPublicKey
                          │                      │                    │
                          └── attStmt ───────────┴── signature ───────┘
                                                          │
                                                    RegisteredCredential
```

The raw bytes travel alongside the parsed forms throughout, because signatures are computed over
bytes and re-encoding a parsed structure produces different ones.

---

## Core Architectural Decisions

1. **Written from the specification**, with `brokenhandsio/swift-webauthn` kept as an external
   bar rather than a starting point. Recorded with its counterargument intact as **ADR-001**,
   including the condition under which this package should be abandoned for that one.
2. **Passkeys reach `SwiftIdentity` through an adapter product**, `SwiftWebAuthnIdentity`, not
   through a dependency — so a consumer whose clients cannot run a ceremony links none of this.
   **ADR-002**, and the answer to the proposal's §10.1.
3. **A CBOR decoder for the subset, refusing everything else.** Non-canonical integers,
   duplicate keys, tags, floats, indefinite lengths and trailing bytes are all refused, each
   because it is a difference an attacker can choose and a verifier would not see.
4. **Attestation is believed only as far as it can be verified.** `none` and self attestation;
   every other format refused by name. An attestation trusted because it was not understood is
   worse than none.
5. **Challenge storage and the randomness source are both the consumer's.** This package
   generates and compares; it never remembers, and it does not silently choose a generator. A
   security decision hidden inside a library is invisible.
6. **RS256 is refused loudly** rather than omitted quietly, so an unsupported algorithm can
   never read as a ceremony that succeeded.
7. **ES384 is offered first, and the 256-bit algorithms stay** (0.4.0). The order in
   `pubKeyCredParams` is a preference the authenticator may not be able to honour, so removing
   ES256 and EdDSA would lock out every authenticator that cannot make a P-384 key, and no
   authenticator's support for ES384 has been verified. The order is a named, tested property
   (`Algorithm.preferenceOrder`), not the order the enum's cases are declared in. The reasons,
   with their sources, are in `cryptography-inventory.json`.
8. **ML-DSA is offered first wherever it can be verified, and is on by default** (0.5.0). The
   offer is asked of the process at run time, so that an algorithm is never offered that could
   not then be verified; where it cannot be, the package behaves as 0.4.0. A relying party can
   be pinned to the classical offer, which decides new credentials and never strands a stored
   one. ML-DSA-65 is offered second so that an authenticator with 65 and not 87 does not fall to
   an elliptic curve. ML-DSA-44 is not verified.
9. **RFC 9964 is taken as sufficient for ML-DSA** (0.5.0), without a W3C or FIDO text. Web
   Authentication defers to the COSE registry for algorithms, and RFC 9964 fixes the key, the
   signature and the empty context string. The Future list said "not before Web Authentication
   specifies it"; that bar was not met and this shipped anyway, on the owner's decision of
   2026-12-08, because a shipping authenticator creates these credentials for sites that offer
   them. If W3C or FIDO later specify something different, it is a new credential kind.
10. **A process that cannot verify ML-DSA fails closed and says nothing more.** A stored ML-DSA
    credential there loads, and a sign-in with it is the same error as a bad signature. Nothing
    falls back to another algorithm.

---

## Current Status

### What's Working
- [x] SwiftWebAuthn
- [x] **1.0.0 (2026-12-13)** — public API of both products frozen on purpose (`project/api/`: 248 and 24
      symbols, `scripts/check-api.sh`), stored JSON pinned for all five algorithms, manifest policy and
      public-contract tests, Stability article, Linux built and tested; approved plan
      `project/plans/upcoming/OneZeroOnePager.md`
- [x] **1.1.0 (2026-12-23)** — the PRF extension (WebAuthn Level 3, section 10.1.4), additive:
      `evaluatingPRF(_:)` on request options, `requestingPRF()` on creation options,
      `PRFClientOutput` and a redacted `PRFOutput`; 27 new symbols, no breaking change. Checked
      on hardware first: an iCloud Keychain passkey in Safari on macOS 27 returned the same 32
      bytes for the same input and different bytes for a different input. `evalByCredential`
      is left out because nothing needs it yet. Wanted by VaultMCP's restricted-tier unlock,
      through SwiftPasskeyServer's approval. Not explained yet: one input's output was the same
      before and after the test passkey was registered again (see the CHANGELOG)
- [x] Proposal approved 2026-09-08, all four open questions answered
- [x] ADR-001 and ADR-002 recorded
- [x] **CBOR subset decoder** — 22 tests, the refusals outnumbering the shapes
- [x] **COSE public key parsing** — ES384, ES256 and EdDSA, keys constructed rather than
      measured, RS256 refused by name
- [x] **ES384** (0.4.0) — COSE -35 over P-384 with SHA-384, in both ceremonies, tested against
      keys and signatures made by OpenSSL rather than by this package
- [x] **ML-DSA-87 and ML-DSA-65** (0.5.0) — COSE -50 and -49 as AKP keys, in both ceremonies
      and in `packed` self attestation, tested against keys and signatures made by OpenSSL;
      offered first where the process can verify them, with the offer, the unavailable branch
      and the classical pin each tested by injection
- [x] **The stored credential encoding is pinned** (0.4.0) — ES256 and EdDSA credentials as
      0.3.0 wrote them, read back and verified
- [x] **Authenticator data** — fixed layout, flags, big-endian counter, attested credential
      whose public key carries no length
- [x] **Base64URL and collected client data**, keeping the bytes a signature was made over
- [x] **`Challenge`**, generated from an injected generator
- [x] **The registration ceremony**, every clause of §7.1 a named error and a named test,
      including a self-attestation signature verified for real
- [x] **The authentication ceremony** (§7.2), and the signature counter gated on the backup flags
- [x] **Both option sets**, with the offered algorithms derived from what the verifier accepts,
      ES384 first
- [x] SwiftWebAuthnIdentity — the adapter product, which **passes SwiftIdentity's conformance
      suite**: 7 met, 0 failed, 0 inconclusive, 4 honestly declined
- [x] webauthn-capture — a development tool that captures **and verifies** a ceremony from real
      hardware. A target with no product, so nothing can depend on it

### What's Next
- [x] **Ceremonies captured from real devices**, which §6.2 calls the most valuable vectors
      available — and which are the only tests here not produced by this package's own code
- [ ] **The external bar** — `brokenhandsio/swift-webauthn`'s public suite, run against this
      implementation once the API is stable. Until it is run, this package has been checked by
      one party
- [ ] **An ES384 ceremony captured from a real authenticator.** The ES384 path has been checked
      against OpenSSL, which shows the arithmetic agrees with a second implementation and says
      nothing about what an authenticator sends. Which authenticators choose -35 when it is
      offered first is not known
- [ ] **An ML-DSA ceremony captured from a real authenticator.** As for ES384: checked against
      OpenSSL only. Which parameter set an authenticator chooses when -50 is offered first is
      not known
- [ ] **The external bar for ML-DSA**: the other implementations judged on the same ML-DSA bytes
- [x] ~~**Linux with ML-DSA**: not built or tested~~ Built and tested on Linux x86_64, Swift 6.4.3, 2026-12-13: 201 tests passed, ML-DSA verification included (1.0.0)
- [x] ~~**Consumers that rebuild stored keys** must handle the two new algorithms before they
      take 0.5.0; the CHANGELOG says what breaks~~ Carried into 1.0.0's migration note

---

## Quality Standards

### Code Quality
- All code follows `coding_rules.md`
- TDD: failing tests before implementation
- Documentation for all public APIs
- No warnings in build output
- Quality gate: 0 errors, 0 warnings before every commit

### Documentation Quality
- DocC comments for all public functions
- Usage examples in documentation
- Articles for complex topics

---

## Collaboration Principles

### AI as Sparring Partner, Not Oracle

AI proposes; the human interrogates. High AI confidence triggers harder questions, not faster acceptance.

- **Interrogate confident outputs.** When the AI states something with certainty, ask for the counterargument before accepting.
- **Demand counterarguments.** Before locking in an approach, require an explicit case for the strongest alternative.
- **Sit with discomfort.** Resist the pull to take the first plausible answer.

This principle is operationalized in the **Adversarial Review** step of `design_proposal.md`.

---

## Roadmap

### Phase 1: Registration — **complete**
- [x] CBOR subset, COSE keys, authenticator data, client data, challenges
- [x] `verifyRegistration`, with `none` and self attestation

### Phase 2: Authentication — **complete**
- [x] `verifyAuthentication` (§7.2)
- [x] Signature-counter regression, gated on the backup flags
- [x] Options types for both ceremonies

### Phase 3: Integration and evidence
- [x] `SwiftWebAuthnIdentity` adapter product, passing SwiftIdentity's conformance suite
- [x] **Real-device fixtures** — captured 2026-09-08 from Apple's platform authenticator, and
      they settle §10.3: BE and BS set, counter 0 across both ceremonies
- [ ] **The external bar run deliberately** — until it is, this package has been checked by one
      party

### Future
- Full `packed` / `tpm` / `apple-appattest` attestation, **only** if something needs to
  distinguish authenticator makes. Requires the FIDO Metadata Service and keeping it fresh.
- RS256, only if a device requires it.
- ~~ML-DSA (COSE -48, -49, -50), not before Web Authentication specifies it. Level 3 does not
  mention it; see `cryptography-inventory.json` for what was read and when.~~ -50 and -49
  shipped in 0.5.0 (2026-12-08) **although that bar was not met**: Level 3 still does not mention
  ML-DSA. The reasoning is decision 9. -48 (ML-DSA-44) remains unverified, and would need a
  library that has it.
- Removing ES256 and EdDSA from the offer, at the inventory's review date.

---

**Last Updated:** 2026-12-23 — 1.1.0 reconciled: Current Status gains the 1.1.0 (PRF) item, with the hardware result and the unexplained re-registration result; README, CHANGELOG (dated, link definitions) and HANDOFF match; no roadmap item had promised PRF, so none is struck; previously: 2026-12-13 — 1.0.0 reconciled: Current Status gains the 1.0.0 item, the Linux-with-ML-DSA and consumer-migration items are struck through with what happened, SwiftSigning is 1.x in the technology stack, and the repository is recorded as public; previously: 2026-12-12 — 0.5.3 repinned to SwiftIdentity `from: "1.0.0"` and SwiftSigning `from: "1.0.0"` (no code change); previously: 2026-12-11 — 0.5.2 widened the SwiftIdentity range to `0.11.0..<2.0.0` so 1.0.0 resolves (no code change); previously: 2026-12-08 — 0.5.1 moved the SwiftSigning requirement to the 0.3 series (no other change); previously, reconciled for 0.5.0: SwiftSigning added to the technology
stack with swift-crypto's new minimum; ML-DSA and `AlgorithmOffer` added to Key Types; decisions
8 to 10 recorded; ML-DSA added to Current Status and four items to What's Next; the Future item
that set a bar for ML-DSA struck through with a note that it shipped without the bar being met.
Not reconciled in this pass, as before: the scaffold banner at the top of this file, and the
external-bar items, which `HANDOFF.md` describes as done and this file still lists as open.

Previously, 2026-12-08 — reconciled for 0.4.0: ES384 added to the technology stack, Key
Types, Core Architectural Decisions (7) and Current Status; an ES384 capture from real hardware
added to What's Next; ML-DSA recorded under Future; and the Module Structure sentence that still
called `SwiftWebAuthnIdentity` planned struck through, since it shipped in 0.1.0. Not reconciled
in this pass: the scaffold banner at the top of this file, and the external-bar items, which
`HANDOFF.md` describes as done and this file still lists as open.

Previously, 2026-09-08 — real ceremonies captured from an Apple platform authenticator,
settling the §10.3 counter rule as a measurement rather than a reading; Phase 2 (authentication,
options) and the adapter product added;
proposal approved and §10 answered; ADR-001 and ADR-002 recorded;
Phase 1 (registration) implemented and reconciled here. Scaffold placeholders in Technology
Stack, Module Structure, Key Types, Data Flow, Core Architectural Decisions, Current Status and
Roadmap were replaced with what is actually true, having survived from the 2026-09-02 scaffold.
