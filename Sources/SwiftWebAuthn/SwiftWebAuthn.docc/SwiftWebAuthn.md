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

Three signature algorithms are verified, and registration offers them in this order, most
preferred first: **ES384** (COSE -35, ECDSA over P-384 with SHA-384), **ES256** (COSE -7, ECDSA
over P-256 with SHA-256) and **EdDSA** (COSE -8, Ed25519). The order is
``COSEPublicKey/Algorithm/preferenceOrder``. The authenticator chooses from the list, so a
relying party cannot insist on ES384; it can only ask for it first.

RS256 is refused by name, so that an unsupported algorithm is an error and never a ceremony
that appears to have succeeded.

`swift-crypto` does all of the mathematics. A key is accepted only after `swift-crypto` has
constructed it, which is what tells a point on the curve from bytes of the right length.

## Topics

### Ceremonies

- ``RelyingParty``
- ``RegisteredCredential``
- ``Challenge``

### Keys and algorithms

- ``COSEPublicKey``
- ``COSEPublicKey/Algorithm``
