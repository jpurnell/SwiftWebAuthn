# SwiftWebAuthn

**Verifying passkey ceremonies, from the specification rather than from a port.**

The server's half of WebAuthn: registration, where an authenticator produces a key pair and
attests to it, and authentication, where it signs a challenge with a key it already holds.

## Why this exists rather than a dependency

A maintained Swift implementation exists. This is written anyway, from the W3C specification,
with that implementation's public test suite kept as an **external bar to clear** — no code and
no tests copied.

What is being verified is a signature that decides who someone is. Reading the specification
closely enough to implement it is how anyone earns the right to say the verification is correct,
and a deployment adopting passkeys as its default is exactly where that matters.

No cryptographic primitive is written here. `swift-crypto` does the mathematics; this parses,
checks the specification's steps in order, and refuses everything it does not understand.

## Status

**Version 1.1.0. The public API has been frozen since 1.0.0** (see the Stability article in the DocC
catalog and `project/api/`); 1.1.0 adds to it and changes nothing. 1.1.0 adds the **PRF extension**
(WebAuthn Level 3, section 10.1.4): options that ask for it, and a strict reader for the value the
browser returns. That value is not covered by the assertion's signature. It was checked on an
iCloud Keychain passkey in Safari on macOS 27, where the same input gave the same 32 bytes. Registration and authentication ceremonies are
verified step by step from the W3C specification: CBOR and COSE parsing, ML-DSA-87, ML-DSA-65,
ES384, ES256 and Ed25519, origin and RP ID checks, and signature-counter clone detection that
reads the backup flags.

Registration offers ML-DSA-87 (COSE -50) and ML-DSA-65 (-49) first **where the running process
can verify ML-DSA**, then ES384 (-35), ES256 (-7) and EdDSA (-8); the authenticator chooses.
RS256 is refused by name, and ML-DSA-44 is not verified.

### ML-DSA passkeys

- **The basis is RFC 9964**, which registers ML-DSA for COSE: key type AKP, the raw FIPS 204
  public key, a raw signature, and an empty context string. It is the only normative basis. Web
  Authentication Level 3 does not mention ML-DSA; it takes algorithm identifiers from the COSE
  registry.
- **Not verified against an authenticator.** ML-DSA and ES384 are tested against keys and
  signatures made by OpenSSL. No ceremony from an authenticator that chose either has been
  captured.
- **Apple operating systems from 26:** offered and verified with no action.
- **Apple operating systems before 26:** not offered, and the package behaves as 0.4.0 did,
  unless the **root package of your application** turns on SwiftSigning's `BackportedMLDSA`
  trait: a SwiftPM mirror for swift-crypto, a direct dependency on SwiftSigning with
  `traits: ["BackportedMLDSA"]`, and swift-crypto resolved to a version that has the backported
  types. Only a root package can do this. The steps, and how to check that they took, are in
  SwiftSigning's README under "ML-DSA on Apple operating systems before 26".
- **Where ML-DSA cannot be verified,** a stored ML-DSA credential still loads and every sign-in
  with it fails, with the same error as a bad signature. Nothing falls back to another algorithm.
- **Before you offer it, check your sizes.** A stored public key is up to 2,592 bytes (97 was the
  most) and a signature up to 4,627 bytes, 6,170 characters in base64url, in every sign-in
  request: request-body limits, columns, line-oriented stores and logs.
- **Every node must agree.** The offer is decided per process. A person who registers an ML-DSA
  passkey on a node that can verify it cannot sign in on a node that cannot.
- **There is no way back** for a stored ML-DSA credential: 0.4.0 cannot read one.
- **To keep the 0.4.0 offer:**

  ```swift
  let party = RelyingParty(
      id: "example.com", name: "Example", origins: ["https://example.com"],
      algorithmOffer: .classicalOnly
  )
  ```

  That pins what registration offers and accepts. A credential that is already stored keeps
  verifying.

`CHANGELOG.md` lists what breaks in 0.5.0 for a consumer that switches over
`COSEPublicKey.Algorithm` or rebuilds stored keys itself.

`SwiftWebAuthnIdentity` makes a passkey one more SwiftIdentity credential, resolved by a store
that passes SwiftIdentity's conformance suite.

Verified against `swift-server/webauthn-swift` as an **external bar**: the same bytes are judged by
both implementations. Two disagreements were found and are recorded as policy, not correctness.
The proposal kept a written-down bar at which this package should be abandoned in favour of the
maintained one; it has not been reached. The external bar has not been run for ML-DSA.

## Requirements

Swift 6.2+, macOS 14+, and Linux (built and tested on x86_64 with Swift 6.4.3). Dependencies:
swift-crypto 5.2.0 or later, SwiftSigning version 1.0.0 or later, and swift-identity version
1.0.0 or later (the adapter product only). Add this package at version 1.0.0 or later, or 1.1.0 or later to use PRF.

## Versioning

Semantic Versioning from 1.0.0. Removing or changing a frozen symbol, the stored JSON of
`RegisteredCredential` and `COSEPublicKey`, or the default `.postQuantumFirst` offer is a major
version. A new `COSEPublicKey.Algorithm` case is a **minor** version: end every `switch` over it
with `@unknown default`. `scripts/check-api.sh` guards the surface. The repository is public.

## License

MIT — see [LICENSE](LICENSE).
