# Stability

What 1.0.0 promises, what it does not, and which changes cost a major version.

## Overview

From 1.0.0 the package follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html). The list of public symbols of both products is committed in
`project/api/`, and `scripts/check-api.sh` compares the code against it and against the last tag, so a change to the public surface is a visible edit and
never an accident. Run it before tagging.

### What is frozen

Any change to these is a major version. Name and shape: the declarations in `project/api/SwiftWebAuthn.api.txt` and `project/api/SwiftWebAuthnIdentity.api.txt`.

- In `SwiftWebAuthn`: ``CBOR``, ``Challenge``, ``UserEntity``, ``UserVerificationRequirement``, ``AuthenticatorAttachment``, ``CredentialDescriptor``,
  ``PublicKeyCredentialCreationOptions``, ``PublicKeyCredentialRequestOptions``, ``RegistrationResponse``, ``RegisteredCredential``,
  ``AuthenticationResponse``, ``SignatureCounterPolicy``, ``VerifiedAuthentication``, ``RelyingParty`` (with `Failure` and ``RelyingParty/AlgorithmOffer``),
  ``CollectedClientData``, ``Base64URL``, ``AttestationObject``, ``COSEPublicKey`` (with ``COSEPublicKey/Algorithm`` and `Failure`) and ``AuthenticatorData``
  (with `Flags` and `AttestedCredential`).
- In `SwiftWebAuthnIdentity`: `PasskeyRegistration`, `PasskeyDirectory`, `PasskeyAssertion` and `PasskeyCredentialStore`. Their signatures use SwiftIdentity
  1.x types (`Subject`, `Credential`, `FactorClass` and others); that package's own contract governs those.
- **The stored JSON** that ``RegisteredCredential`` and ``COSEPublicKey`` encode, because hosts keep it in a database: an object with `aaguid`,
  `attestationFormat`, `id`, `isBackedUp`, `isBackupEligible`, `publicKey` (`algorithm` as the COSE identifier, `keyData` as an array of byte values) and
  `signCount`. Tests pin ES256, EdDSA, ES384, ML-DSA-87 and ML-DSA-65 documents written out as text, not produced by the encoder.
- **The COSE identifiers** of ``COSEPublicKey/Algorithm``: -50, -49, -35, -7 and -8.
- **Failing closed.** Anything not understood is refused by name, never read as something else: RS256 and ML-DSA-44 are refused, an unsupported
  attestation format is refused, and where ML-DSA cannot be verified a stored ML-DSA credential loads and every sign-in with it fails.
- **The default offer**: a ``RelyingParty`` built with no `algorithmOffer` uses ``RelyingParty/AlgorithmOffer/postQuantumFirst``, and
  ``RelyingParty/AlgorithmOffer/classicalOnly`` keeps the 0.4.0 offer of ES384, ES256 and EdDSA. Changing the default changes the size of stored keys
  (up to 2,592 bytes), so it is a major version.

The six types SwiftPasskeyServer re-exports get the most care: ``RegisteredCredential``, ``PublicKeyCredentialCreationOptions``,
``PublicKeyCredentialRequestOptions``, ``COSEPublicKey``, ``COSEPublicKey/Algorithm`` and ``RelyingParty/AlgorithmOffer``.

### What is not frozen

The wording of error messages, which ML-DSA parameter sets a process can verify (SwiftSigning and the operating system decide that), test fixtures,
`CaptureHTTP` and `webauthn-capture` (neither is a product), and anything `internal`. ML-DSA interoperability with a real authenticator is not promised: it
has been checked against OpenSSL vectors only.

### The policy

| Change | Version |
|---|---|
| A fix with no public change, including one that only refuses what the specification forbids | patch |
| An addition: a type, a member, a default argument | minor |
| A new ``COSEPublicKey/Algorithm`` case | minor, and consumers must write `@unknown default` |
| A new attestation format that is verified | minor |
| A removed or changed public signature | major |
| A change to the stored JSON that an older release cannot read | major |
| A change to the default offer | major |
| Raising a dependency floor | minor, and stated in the CHANGELOG |

**Consumers that switch over ``COSEPublicKey/Algorithm``** must end the switch with `@unknown default`. 0.4.0 and 0.5.0 each broke a consumer that
switched with no `default`, by adding ES384 and then the ML-DSA cases. From 1.0.0 a new case is a minor release, so an exhaustive switch without the clause
stops compiling at that minor. A test in this package compiles the clause and runs it.

### Dependencies

swift-crypto, SwiftSigning 1.x and swift-identity 1.x, all required `from:` a released version (a test reads `Package.swift` and refuses a branch,
revision, path, exact, pre-release or 0.x requirement). No type from swift-crypto or SwiftSigning appears in a public signature, typealias or
`@_exported` import (`scripts/check-api.sh` checks it). The adapter product exposes SwiftIdentity types by design.

### Platforms

macOS 14 and Linux. CI builds and tests on Linux with Swift 6.2, and before 1.0.0 the package was built and its tests run on Linux x86_64 with Swift 6.4.3
(201 tests passed, ML-DSA verification included; the macOS-only capture tool and its tests are excluded). On an Apple operating system before 26 ML-DSA
is verified only if the application turns on SwiftSigning's `BackportedMLDSA` trait; see the README.
