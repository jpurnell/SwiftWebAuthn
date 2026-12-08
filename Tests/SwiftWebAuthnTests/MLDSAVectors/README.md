# ML-DSA vectors

Keys and signatures for ML-DSA-87 (COSE algorithm -50) and ML-DSA-65 (COSE algorithm -49), made
on 2026-12-08 with the **OpenSSL 4.1.0 command line**. Nothing in these files was produced by
this package or by the library it verifies with, so a test that accepts them shows agreement
with a second implementation, and a change that stops one verifying is a change in behaviour.

They are not from an authenticator. No ceremony with a real ML-DSA authenticator has been
captured; see `../CapturedCeremonies/README.md` for what a captured ceremony is.

## Nothing here is secret

The private key is derived from a published seed, the bytes `00 01 02 … 1f`, so anybody can
regenerate every deterministic value below. The files hold public keys and signatures only.

## How they were made

`NN` is `87` or `65`.

```
openssl genpkey -algorithm ML-DSA-NN \
    -pkeyopt hexseed:000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f -out key.pem
openssl pkey -in key.pem -pubout -outform DER | tail -c 2592     # 1952 for ML-DSA-65: the raw public key

openssl pkeyutl -sign -inkey key.pem -in assertion.msg -pkeyopt deterministic:1                    # signatureDeterministic
openssl pkeyutl -sign -inkey key.pem -in assertion.msg                                             # signatureHedged
openssl pkeyutl -sign -inkey key.pem -in assertion.msg -pkeyopt deterministic:1 \
    -pkeyopt context-string:webauthn                                                               # signatureUnderContext
openssl pkeyutl -sign -inkey key.pem -in registration.msg -pkeyopt deterministic:1                 # selfAttestationSignature
```

Each signature was checked with `openssl pkeyutl -verify` against the public key before it was
copied here. The two assertion signatures with no context string and the self-attestation
signature were also verified with OpenSSL 3.5.9. `signatureUnderContext` verifies in OpenSSL
only when the same `context-string` is given, and fails without it; that is the point of it.

## What was signed

A message is what WebAuthn signs: the authenticator data, then the SHA-256 digest of the client
data JSON. No ML-DSA context string, which is what RFC 9964 requires of a COSE signature ("The
ctx parameter MUST be the empty string").

`assertion.msg` (69 bytes), the same for both parameter sets:

- authenticator data, 37 bytes: SHA-256 of `example.com`, flags `0x05` (user present, user
  verified), signature counter 1;
- SHA-256 of the client data
  `{"type":"webauthn.get","challenge":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","origin":"https://example.com","crossOrigin":false}`,
  whose challenge is the bytes `00` through `1f`.

`registration.msg`, one per parameter set:

- authenticator data: SHA-256 of `example.com`, flags `0x45` (user present, user verified,
  attested credential data), counter 0, sixteen zero bytes of AAGUID, the length `0x0020`,
  thirty-two bytes of `0xC1` as the credential identifier, then the COSE_Key
  `A3 01 07 03 38 31 20 59 0A 20 pub` for ML-DSA-87 (`A3 01 07 03 38 30 20 59 07 A0 pub` for
  ML-DSA-65);
- SHA-256 of the client data
  `{"type":"webauthn.create","challenge":"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo","origin":"https://example.com","crossOrigin":false}`,
  whose challenge is thirty-two bytes of `0x5A`.

The COSE_Key bytes are not from OpenSSL, which has no COSE encoder. The registration's
authenticator data was assembled by a script around the public key; a test checks that it is
byte for byte what the test suite assembles by hand.

## The files

`mldsa-87.json` and `mldsa-65.json`, each with:

| Member | What it is |
|---|---|
| `publicKey` | The FIPS 204 public key in hex: 2,592 or 1,952 bytes |
| `assertion.clientDataJSON`, `assertion.authenticatorData` | The two halves of `assertion.msg` before hashing |
| `assertion.signatureDeterministic` | Must verify |
| `assertion.signatureHedged` | Must verify. Made with fresh randomness, so regenerating gives other bytes |
| `assertion.signatureUnderContext` | Must be refused: a valid ML-DSA signature that is not a COSE signature |
| `registration.clientDataJSON`, `registration.authenticatorData` | The two halves of `registration.msg` before hashing |
| `registration.selfAttestationSignature` | Must verify as a `packed` self attestation |

Signatures are 4,627 bytes for ML-DSA-87 and 3,309 for ML-DSA-65.
