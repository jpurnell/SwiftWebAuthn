import Foundation
import Testing
@testable import SwiftWebAuthn

/// ES384: COSE algorithm -35, ECDSA over P-384 with SHA-384.
///
/// Web Authentication Level 3 §5.8.5 specifies it, and the IANA COSE Algorithms registry lists
/// it as -35 (RFC 9053). A COSE EC2 key for it is `{1: 2, 3: -35, -1: 2, -2: x, -3: y}` with
/// 48-byte coordinates; the signature is ASN.1 DER, as for ES256.
///
/// **Every key and signature here was made by OpenSSL**, not by this package and not by
/// swift-crypto: see ``OpenSSLVectors`` for the commands. The COSE_Key bytes are assembled by
/// hand in ``ES384Material/coseKey(algorithm:curve:x:y:)``, since OpenSSL has no COSE encoder.
enum ES384Material {

    static let party = RelyingParty(
        id: "example.com", name: "Example", origins: ["https://example.com"]
    )

    /// The CBOR for -35: a negative integer with a one-byte argument, `-1 - 0x22`.
    static let es384Label: [UInt8] = [0x38, 0x22]
    /// The CBOR for -7.
    static let es256Label: [UInt8] = [0x26]
    /// COSE curve 1, P-256.
    static let p256Curve: [UInt8] = [0x01]
    /// COSE curve 2, P-384.
    static let p384Curve: [UInt8] = [0x02]

    /// An EC2 COSE_Key, byte by byte: `{1: 2, 3: alg, -1: crv, -2: x, -3: y}`.
    static func coseKey(
        algorithm: [UInt8], curve: [UInt8], x: [UInt8], y: [UInt8]
    ) -> [UInt8] {
        var key: [UInt8] = [0xA5]          // a map of five pairs
        key += [0x01, 0x02]                // 1 (kty): 2 (EC2)
        key += [0x03] + algorithm          // 3 (alg)
        key += [0x20] + curve              // -1 (crv)
        key += [0x21, 0x58, UInt8(x.count)] + x   // -2 (x): a byte string
        key += [0x22, 0x58, UInt8(y.count)] + y   // -3 (y): a byte string
        return key
    }

    static func p384() throws -> (x: [UInt8], y: [UInt8]) {
        (try OpenSSLVectors.hex(OpenSSLVectors.p384X), try OpenSSLVectors.hex(OpenSSLVectors.p384Y))
    }

    static func p256() throws -> (x: [UInt8], y: [UInt8]) {
        (try OpenSSLVectors.hex(OpenSSLVectors.p256X), try OpenSSLVectors.hex(OpenSSLVectors.p256Y))
    }

    /// The OpenSSL P-384 key as a well-formed ES384 COSE_Key.
    static func es384Key() throws -> [UInt8] {
        let point = try p384()
        return coseKey(algorithm: es384Label, curve: p384Curve, x: point.x, y: point.y)
    }

    /// The credential a consumer would have stored for the OpenSSL P-384 key.
    static func es384Credential() throws -> RegisteredCredential {
        RegisteredCredential(
            id: OpenSSLVectors.credentialID,
            publicKey: try COSEPublicKey(try es384Key()),
            signCount: 4,
            isBackupEligible: false,
            isBackedUp: false,
            aaguid: [UInt8](repeating: 0, count: 16),
            attestationFormat: "none"
        )
    }

    /// Presents a signature over the OpenSSL assertion against a stored credential.
    static func verify(
        signature: [UInt8], against credential: RegisteredCredential
    ) throws -> VerifiedAuthentication {
        try party.verifyAuthentication(
            AuthenticationResponse(
                credentialID: OpenSSLVectors.credentialID,
                clientDataJSON: OpenSSLVectors.assertionClientDataJSON,
                authenticatorData: try OpenSSLVectors.hex(OpenSSLVectors.assertionAuthenticatorData),
                signature: signature,
                userHandle: nil
            ),
            expecting: Challenge(OpenSSLVectors.assertionChallenge),
            against: credential
        )
    }

    /// The self-attested registration OpenSSL signed, with the statement's fields open to change.
    static func registration(
        statementAlgorithm: [UInt8], signature: [UInt8]
    ) throws -> RegistrationResponse {
        let authenticatorData = Fixtures.authenticatorData(
            flags: Fixtures.Flag.userPresent | Fixtures.Flag.userVerified
                | Fixtures.Flag.attestedCredentialData,
            signCount: 0,
            aaguid: [UInt8](repeating: 0, count: 16),
            credentialID: OpenSSLVectors.credentialID,
            publicKey: try es384Key()
        )
        let statement = Fixtures.map([
            (Fixtures.textString("alg"), statementAlgorithm),
            (Fixtures.textString("sig"), Fixtures.byteString(signature)),
        ])
        return RegistrationResponse(
            clientDataJSON: OpenSSLVectors.registrationClientDataJSON,
            attestationObject: Fixtures.attestationObject(
                format: "packed", statement: statement, authenticatorData: authenticatorData
            )
        )
    }
}

/// The ES384 key: what is offered, what is read, and what is refused.
@Suite("ES384 — the P-384 key, and the order it is offered in")
struct ES384KeyTests {

    // MARK: - The algorithm, and the order it is offered in

    @Test("ES384 is COSE algorithm -35")
    func es384IsMinus35() {
        #expect(COSEPublicKey.Algorithm.es384.rawValue == -35)
        #expect(COSEPublicKey.Algorithm(rawValue: -35) == .es384)
    }

    @Test("the classical preference order is ES384, then ES256, then EdDSA")
    func preferenceOrderIsExplicit() {
        // Since 0.5.0 the ML-DSA algorithms a process can verify come first (`MLDSATests`).
        // These three keep their order behind them, and are the whole order where there are none.
        #expect(COSEPublicKey.Algorithm.classicalPreferenceOrder == [.es384, .es256, .eddsa])
        #expect(COSEPublicKey.Algorithm.preferenceOrder(.none).map(\.rawValue) == [-35, -7, -8])
        #expect(Array(COSEPublicKey.Algorithm.preferenceOrder.suffix(3)) == [.es384, .es256, .eddsa])
    }

    @Test("the preference order names every algorithm once, and no other")
    func preferenceOrderCoversEveryCase() {
        let order = COSEPublicKey.Algorithm.preferenceOrder(MLDSAMaterial.available)
        #expect(Set(order) == Set(COSEPublicKey.Algorithm.allCases))
        #expect(order.count == COSEPublicKey.Algorithm.allCases.count)
    }

    @Test("registration without ML-DSA offers -35, then -7, then -8, in that order")
    func registrationOffersES384First() throws {
        let options = MLDSAMaterial.party(.none).registrationOptions(
            for: UserEntity(id: [1], name: "ada", displayName: "Ada"), challenge: Challenge([0xAA])
        )
        #expect(options.algorithms == [.es384, .es256, .eddsa])

        // And in the JSON the browser reads, where the order is the preference (§5.4).
        let json = try JSONSerialization.jsonObject(with: try JSONEncoder().encode(options))
        let object = try #require(json as? [String: Any])
        let parameters = try #require(object["pubKeyCredParams"] as? [[String: Any]])
        #expect(parameters.compactMap { $0["alg"] as? Int } == [-35, -7, -8])
        #expect(parameters.allSatisfy { $0["type"] as? String == "public-key" })
    }

    // MARK: - The key it must read

    @Test("an ES384 key, assembled by hand around a point OpenSSL generated")
    func es384KeyIsParsed() throws {
        let point = try ES384Material.p384()
        let key = try COSEPublicKey(try ES384Material.es384Key())

        #expect(key.algorithm == .es384)
        // Uncompressed X9.63, the form the verifier takes: 0x04 ‖ x ‖ y, 97 bytes.
        #expect(key.keyData == [0x04] + point.x + point.y)
        #expect(key.keyData.count == 97)
    }

    @Test("a parsed ES384 key is stored as algorithm -35 and its X9.63 bytes, and read back")
    func es384KeyIsCodable() throws {
        let key = try COSEPublicKey(try ES384Material.es384Key())
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let encoded = try encoder.encode(key)

        let expected = #"{"algorithm":-35,"keyData":["#
            + key.keyData.map(String.init).joined(separator: ",") + "]}"
        #expect(String(decoding: encoded, as: UTF8.self) == expected)
        #expect(try JSONDecoder().decode(COSEPublicKey.self, from: encoded) == key)
    }

    // MARK: - The keys it must refuse

    @Test("a P-256 key relabelled as ES384 — curve 1 does not belong to -35")
    func p256KeyUnderES384IsRefused() throws {
        let point = try ES384Material.p256()
        #expect(throws: COSEPublicKey.Failure.algorithmCurveMismatch(algorithm: -35, curve: 1)) {
            try COSEPublicKey(ES384Material.coseKey(
                algorithm: ES384Material.es384Label, curve: ES384Material.p256Curve, x: point.x, y: point.y
            ))
        }
    }

    @Test("a P-384 point declared on curve 1 under -35")
    func es384WithP256CurveIsRefused() throws {
        let point = try ES384Material.p384()
        #expect(throws: COSEPublicKey.Failure.algorithmCurveMismatch(algorithm: -35, curve: 1)) {
            try COSEPublicKey(ES384Material.coseKey(
                algorithm: ES384Material.es384Label, curve: ES384Material.p256Curve, x: point.x, y: point.y
            ))
        }
    }

    @Test("a P-384 key relabelled as ES256 — curve 2 does not belong to -7")
    func p384KeyUnderES256IsRefused() throws {
        let point = try ES384Material.p384()
        #expect(throws: COSEPublicKey.Failure.algorithmCurveMismatch(algorithm: -7, curve: 2)) {
            try COSEPublicKey(ES384Material.coseKey(
                algorithm: ES384Material.es256Label, curve: ES384Material.p384Curve, x: point.x, y: point.y
            ))
        }
    }

    @Test("32-byte coordinates under -35 and curve 2 — a P-256 point in P-384's clothes")
    func shortCoordinatesAreRefused() throws {
        let small = try ES384Material.p256()
        let large = try ES384Material.p384()

        #expect(throws: COSEPublicKey.Failure.malformedCoordinate(label: -2, expected: 48, actual: 32)) {
            try COSEPublicKey(ES384Material.coseKey(
                algorithm: ES384Material.es384Label, curve: ES384Material.p384Curve, x: small.x, y: small.y
            ))
        }
        // And the y coordinate is measured on its own account, not assumed from x.
        #expect(throws: COSEPublicKey.Failure.malformedCoordinate(label: -3, expected: 48, actual: 32)) {
            try COSEPublicKey(ES384Material.coseKey(
                algorithm: ES384Material.es384Label, curve: ES384Material.p384Curve, x: large.x, y: small.y
            ))
        }
    }

    @Test("48-byte coordinates that are not a point on P-384")
    func aPointOffTheCurveIsRefused() throws {
        // The real x, and the real y with its lowest bit flipped. For a given x only y and
        // p - y satisfy the curve equation, so this is correctly shaped and not a point;
        // `openssl pkey -pubin -pubcheck` refuses the same bytes.
        let point = try ES384Material.p384()
        var y = point.y
        y[y.count - 1] ^= 0x01
        #expect(throws: COSEPublicKey.Failure.invalidPublicKey) {
            try COSEPublicKey(ES384Material.coseKey(
                algorithm: ES384Material.es384Label, curve: ES384Material.p384Curve, x: point.x, y: y
            ))
        }
    }

    @Test("an OKP key claiming ES384")
    func okpKeyUnderES384IsRefused() throws {
        // {1: 1, 3: -35, -1: 6, -2: the Ed25519 key} — the wrong key type for an ECDSA algorithm.
        let raw = try OpenSSLVectors.hex(OpenSSLVectors.ed25519)
        let key: [UInt8] = [0xA4, 0x01, 0x01, 0x03] + ES384Material.es384Label + [0x20, 0x06, 0x21, 0x58, 0x20] + raw
        #expect(throws: COSEPublicKey.Failure.unsupportedKeyType(1)) {
            try COSEPublicKey(key)
        }
    }
}

/// ES384 signatures, in both ceremonies, all made by OpenSSL.
@Suite("ES384 — signatures made by OpenSSL")
struct ES384SignatureTests {

    // MARK: - The signature it must accept

    @Test("an assertion signed by OpenSSL with the P-384 key and SHA-384")
    func es384AssertionIsAccepted() throws {
        let verified = try ES384Material.verify(
            signature: try OpenSSLVectors.hex(OpenSSLVectors.es384Signature),
            against: try ES384Material.es384Credential()
        )
        #expect(verified.credentialID == OpenSSLVectors.credentialID)
        #expect(verified.newSignCount == 5)
        #expect(verified.userVerified)
    }

    // MARK: - The signatures it must refuse, all with the same answer

    @Test("a valid ES256 signature presented for an ES384 key")
    func es256SignatureForES384KeyIsRefused() throws {
        // A genuine signature over the very same bytes, by a P-256 key, which OpenSSL verifies
        // against that key. It proves nothing about the P-384 credential.
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try ES384Material.verify(
                signature: try OpenSSLVectors.hex(OpenSSLVectors.es256Signature),
                against: try ES384Material.es384Credential()
            )
        }
    }

    @Test("the right P-384 key with the wrong hash — ECDSA over SHA-256 is not ES384")
    func p384SignatureOverSHA256IsRefused() throws {
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try ES384Material.verify(
                signature: try OpenSSLVectors.hex(OpenSSLVectors.p384SHA256Signature),
                against: try ES384Material.es384Credential()
            )
        }
    }

    @Test("truncated DER", arguments: [1, 2, 51, 102])
    func truncatedDERIsRefused(dropping count: Int) throws {
        let signature = try OpenSSLVectors.hex(OpenSSLVectors.es384Signature)
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try ES384Material.verify(
                signature: Array(signature.dropLast(count)), against: try ES384Material.es384Credential()
            )
        }
    }

    @Test("an empty signature, and one with a byte past its end")
    func malformedDERIsRefused() throws {
        let signature = try OpenSSLVectors.hex(OpenSSLVectors.es384Signature)
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try ES384Material.verify(signature: [], against: try ES384Material.es384Credential())
        }
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try ES384Material.verify(signature: signature + [0x00], against: try ES384Material.es384Credential())
        }
    }

    @Test("a well-formed signature with one bit changed")
    func alteredSignatureIsRefused() throws {
        var signature = try OpenSSLVectors.hex(OpenSSLVectors.es384Signature)
        signature[signature.count - 1] ^= 0x01
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try ES384Material.verify(signature: signature, against: try ES384Material.es384Credential())
        }
    }

    @Test("a valid ES384 signature presented for an ES256 key")
    func es384SignatureForES256KeyIsRefused() throws {
        let point = try ES384Material.p256()
        let stored = RegisteredCredential(
            id: OpenSSLVectors.credentialID,
            publicKey: try COSEPublicKey(ES384Material.coseKey(
                algorithm: ES384Material.es256Label, curve: ES384Material.p256Curve, x: point.x, y: point.y
            )),
            signCount: 4,
            isBackupEligible: false,
            isBackedUp: false,
            aaguid: [UInt8](repeating: 0, count: 16),
            attestationFormat: "none"
        )
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try ES384Material.verify(
                signature: try OpenSSLVectors.hex(OpenSSLVectors.es384Signature), against: stored
            )
        }
    }

    // MARK: - Registration

    @Test("an ES384 credential registers, its self attestation signed by OpenSSL")
    func es384SelfAttestationIsVerified() throws {
        let point = try ES384Material.p384()
        let credential = try ES384Material.party.verifyRegistration(
            try ES384Material.registration(
                statementAlgorithm: ES384Material.es384Label,
                signature: try OpenSSLVectors.hex(OpenSSLVectors.es384AttestationSignature)
            ),
            expecting: Challenge(OpenSSLVectors.registrationChallenge)
        )

        #expect(credential.id == OpenSSLVectors.credentialID)
        #expect(credential.publicKey.algorithm == .es384)
        #expect(credential.publicKey.keyData == [0x04] + point.x + point.y)
        #expect(credential.attestationFormat == "packed")
    }

    @Test("an attestation statement naming -7 over an ES384 key")
    func attestationAlgorithmMustMatchTheKey() throws {
        #expect(throws: RelyingParty.Failure.malformedAttestation) {
            try ES384Material.party.verifyRegistration(
                try ES384Material.registration(
                    statementAlgorithm: ES384Material.es256Label,
                    signature: try OpenSSLVectors.hex(OpenSSLVectors.es384AttestationSignature)
                ),
                expecting: Challenge(OpenSSLVectors.registrationChallenge)
            )
        }
    }

    @Test("an ES384 self attestation signed over something else")
    func es384AttestationOverOtherBytesIsRefused() throws {
        // A genuine ES384 signature by the right key, over the assertion rather than over this
        // registration.
        #expect(throws: RelyingParty.Failure.attestationSignatureInvalid) {
            try ES384Material.party.verifyRegistration(
                try ES384Material.registration(
                    statementAlgorithm: ES384Material.es384Label,
                    signature: try OpenSSLVectors.hex(OpenSSLVectors.es384Signature)
                ),
                expecting: Challenge(OpenSSLVectors.registrationChallenge)
            )
        }
    }
}
