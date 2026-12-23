# ``SwiftWebAuthn``

Verifying passkey ceremonies, from the specification rather than from a port.

## Overview

WebAuthn has two ceremonies and this package implements the server's half of both: **registration**,
where an authenticator produces a new key pair and attests to it, and **authentication**, where it
signs a challenge with a key it already holds.

Everything else — generating keys, prompting for Touch ID, deciding whether a fingerprint matched —
happens on the authenticator, where this package has no reach and wants none.

## Why this exists rather than a dependency

A maintained Swift implementation exists. This is written anyway, from the W3C specification, with
that implementation's public test suite kept as an **external bar to clear** rather than as a
starting point. No code and no tests are copied, which also settles any licence question before it
is asked.

The reason is that the thing being verified is a signature that decides who someone is. Reading the
specification closely enough to implement it is how a reviewer earns the right to say the
verification is correct — and a deployment adopting passkeys as its default is exactly the case
where that matters.

## Algorithms

Five signature algorithms are verified. Registration offers them in this order, most preferred
first:

| Algorithm | COSE | Offered |
|---|---|---|
| **ML-DSA-87** (FIPS 204) | -50 | Where this process can verify ML-DSA |
| **ML-DSA-65** (FIPS 204) | -49 | Where this process can verify ML-DSA |
| **ES384** (ECDSA over P-384 with SHA-384) | -35 | Always |
| **ES256** (ECDSA over P-256 with SHA-256) | -7 | Always |
| **EdDSA** (Ed25519) | -8 | Always |

The order is ``COSEPublicKey/Algorithm/preferenceOrder``. The authenticator chooses from the
list, so a relying party cannot insist on ML-DSA; it can only ask for it first.

RS256 is refused by name, so that an unsupported algorithm is an error and never a ceremony
that appears to have succeeded. ML-DSA-44 (COSE -48) is not verified.

`swift-crypto` does the mathematics for the elliptic-curve algorithms, and a key is accepted
only after `swift-crypto` has constructed it, which is what tells a point on the curve from
bytes of the right length. ML-DSA is verified through SwiftSigning, which uses the operating
system's implementation where there is one.

### ML-DSA

An ML-DSA passkey is a COSE key of type AKP, `{1: 7, 3: -50 or -49, -1: pub}`, where `pub` is the
FIPS 204 public key as it is: 2,592 bytes for ML-DSA-87 and 1,952 for ML-DSA-65. Its signature
is the raw FIPS 204 signature, 4,627 or 3,309 bytes, made with an empty ML-DSA context string
over what every WebAuthn signature covers. All of that is RFC 9964, and **RFC 9964 is the only
normative basis for it**: Web Authentication Level 3 takes its algorithm identifiers from the
IANA COSE registry and does not mention ML-DSA, and FIDO's CTAP and registry documents do not
either. It has been tested against keys and signatures made by OpenSSL. **No ceremony with a
real ML-DSA authenticator has been captured.**

**Where it is offered.** On an Apple operating system from version 26, always. On an older one
only if the application's own root package has turned on SwiftSigning's `BackportedMLDSA` trait,
which needs a SwiftPM mirror that only a root package can set; SwiftSigning's README has the
steps. Otherwise ML-DSA is not offered and this package behaves as 0.4.0 did. The answer is
asked at run time, per process, so every node of a deployment has to give the same one: a
person who registers an ML-DSA passkey on a node that can verify it cannot sign in on one that
cannot.

**Where it cannot be verified** a stored ML-DSA credential still loads, and a sign-in with it
fails with ``RelyingParty/Failure/assertionSignatureInvalid``, the same error as a bad
signature. Nothing falls back to another algorithm.

**What it costs a host.** A stored key of up to 2,592 bytes where 97 was the most, and a
signature of up to 4,627 bytes (6,170 characters in base64url) in every sign-in request. Check
request-body limits, column and row sizes, and anything that stores or logs a credential on one
line.

**Turning it off.** A relying party built with ``RelyingParty/AlgorithmOffer/classicalOnly``
offers and accepts ES384, ES256 and EdDSA only, whatever the process can verify:

```swift
let party = RelyingParty(
    id: "example.com", name: "Example", origins: ["https://example.com"],
    algorithmOffer: .classicalOnly
)
```

That decides new credentials. One that is already stored keeps verifying.

## The PRF extension

A passkey can also produce key material: the PRF extension (WebAuthn Level 3, section
10.1.4) asks the authenticator for 32 bytes that depend on the credential and on an input the
relying party chooses. The same credential and input give the same bytes every time, so
they can unwrap a key that was wrapped under them earlier.

```swift
// In practice: an unpredictable input kept with the wrapped key, a random challenge,
// and the credential ID stored at registration.
let vaultInput = Array("vault restricted v1".utf8)
let unlockChallenge = Challenge([0x01, 0x02, 0x03, 0x04])
let credentialID: [UInt8] = [0x0A, 0x0B, 0x0C]

let prfOptions = party.authenticationOptions(challenge: unlockChallenge, allowing: [credentialID])
    .evaluatingPRF(PRFInput(first: vaultInput))

// The browser runs the ceremony and posts back its client extension results as JSON.
// Verify the assertion first; only then read the PRF output.
let extensionResultsJSON = Array(
    #"{"prf":{"results":{"first":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"}}}"#.utf8
)
let prfOutput = try PRFClientOutput(clientExtensionResults: extensionResultsJSON)
let keyMaterial = prfOutput.results?.first
```

The bytes are **not covered by the assertion's signature**: the browser returns them beside it.
Use them only as key material under an authenticated encryption that refuses a wrong key,
and only after the assertion has verified. Ask at registration with
``PublicKeyCredentialCreationOptions/requestingPRF()`` to learn whether a new credential
supports the extension at all.

## Topics

### Stability

- <doc:Stability>

### Ceremonies

- ``RelyingParty``
- ``RegisteredCredential``
- ``Challenge``

### Keys and algorithms

- ``COSEPublicKey``
- ``COSEPublicKey/Algorithm``
- ``RelyingParty/AlgorithmOffer``

### Extensions

- ``PRFInput``
- ``PRFOutput``
- ``PRFClientOutput``
