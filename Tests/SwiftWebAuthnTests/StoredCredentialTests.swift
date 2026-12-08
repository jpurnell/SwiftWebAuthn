import Foundation
import Testing
@testable import SwiftWebAuthn

/// Credentials that were stored before a release must still verify after it.
///
/// A consumer persists ``RegisteredCredential`` between registration and every authentication
/// that follows, so its encoding is a file format: the rows already in somebody's database were
/// written by an earlier version of this package and will be read by a later one. The JSON below
/// is written out by hand, exactly as the 0.3.0 encoder produced it with sorted keys, and is not
/// built by calling the encoder. If a change to this package alters the encoding, the literal
/// stops matching; if it stops a stored key verifying, the signature stops verifying.
///
/// The keys and signatures come from OpenSSL: see ``OpenSSLVectors``.
@Suite("Stored credentials — the encoding is a file format")
struct StoredCredentialTests {

    static let party = RelyingParty(
        id: "example.com", name: "Example", origins: ["https://example.com"]
    )

    /// The fields every stored credential here shares, before and after the public key.
    static let prefix = #"{"aaguid":[0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0],"attestationFormat":"none","#
        + #""id":[193,193,193,193,193,193,193,193,193,193,193,193,193,193,193,193,"#
        + #"193,193,193,193,193,193,193,193,193,193,193,193,193,193,193,193],"#
        + #""isBackedUp":false,"isBackupEligible":false,"publicKey":"#
    static let suffix = #","signCount":4}"#

    /// An ES256 credential as stored: algorithm -7, and `0x04 ‖ x ‖ y` as 65 integers.
    static let storedES256 = prefix
        + #"{"algorithm":-7,"keyData":[4,234,30,229,76,219,223,152,79,178,162,199,224,55,10,159,"#
        + #"139,136,241,55,73,159,123,121,0,63,36,124,69,172,120,214,60,168,40,139,189,158,146,"#
        + #"215,59,27,129,104,69,236,92,69,141,75,52,62,156,66,155,7,154,231,23,103,104,106,208,"#
        + #"164,22]}"#
        + suffix

    /// An EdDSA credential as stored: algorithm -8, and the 32 raw bytes of the key.
    static let storedEdDSA = prefix
        + #"{"algorithm":-8,"keyData":[122,15,14,56,53,141,227,189,198,143,157,182,25,64,134,245,"#
        + #"123,0,245,21,252,80,22,166,161,144,239,103,109,188,19,33]}"#
        + suffix

    static func decode(_ stored: String) throws -> RegisteredCredential {
        try JSONDecoder().decode(RegisteredCredential.self, from: Data(stored.utf8))
    }

    static func encode(_ credential: RegisteredCredential) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return String(decoding: try encoder.encode(credential), as: UTF8.self)
    }

    static func verify(
        _ credential: RegisteredCredential, signature: String
    ) throws -> VerifiedAuthentication {
        try party.verifyAuthentication(
            AuthenticationResponse(
                credentialID: OpenSSLVectors.credentialID,
                clientDataJSON: OpenSSLVectors.assertionClientDataJSON,
                authenticatorData: try OpenSSLVectors.hex(OpenSSLVectors.assertionAuthenticatorData),
                signature: try OpenSSLVectors.hex(signature),
                userHandle: nil
            ),
            expecting: Challenge(OpenSSLVectors.assertionChallenge),
            against: credential
        )
    }

    // MARK: - ES256

    @Test("a stored ES256 credential decodes to the key it was stored with")
    func storedES256Decodes() throws {
        let credential = try Self.decode(Self.storedES256)
        let x = try OpenSSLVectors.hex(OpenSSLVectors.p256X)
        let y = try OpenSSLVectors.hex(OpenSSLVectors.p256Y)

        #expect(credential.publicKey.algorithm == .es256)
        #expect(credential.publicKey.algorithm.rawValue == -7)
        #expect(credential.publicKey.keyData == [0x04] + x + y)
        #expect(credential.id == OpenSSLVectors.credentialID)
        #expect(credential.signCount == 4)
    }

    @Test("a stored ES256 credential is written back byte for byte")
    func storedES256EncodesUnchanged() throws {
        #expect(try Self.encode(try Self.decode(Self.storedES256)) == Self.storedES256)
    }

    @Test("a stored ES256 credential still verifies a signature OpenSSL made")
    func storedES256StillVerifies() throws {
        let verified = try Self.verify(
            try Self.decode(Self.storedES256), signature: OpenSSLVectors.es256Signature
        )
        #expect(verified.newSignCount == 5)
        #expect(verified.userVerified)
    }

    // MARK: - EdDSA

    @Test("a stored EdDSA credential decodes to the key it was stored with")
    func storedEdDSADecodes() throws {
        let credential = try Self.decode(Self.storedEdDSA)

        #expect(credential.publicKey.algorithm == .eddsa)
        #expect(credential.publicKey.algorithm.rawValue == -8)
        #expect(credential.publicKey.keyData == (try OpenSSLVectors.hex(OpenSSLVectors.ed25519)))
    }

    @Test("a stored EdDSA credential is written back byte for byte")
    func storedEdDSAEncodesUnchanged() throws {
        #expect(try Self.encode(try Self.decode(Self.storedEdDSA)) == Self.storedEdDSA)
    }

    @Test("a stored EdDSA credential still verifies a signature OpenSSL made")
    func storedEdDSAStillVerifies() throws {
        let verified = try Self.verify(
            try Self.decode(Self.storedEdDSA), signature: OpenSSLVectors.ed25519Signature
        )
        #expect(verified.newSignCount == 5)
    }

    // MARK: - And they are not interchangeable

    @Test("a stored credential refuses a signature made by the other stored key")
    func storedCredentialsRefuseEachOthersSignatures() throws {
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try Self.verify(try Self.decode(Self.storedES256), signature: OpenSSLVectors.ed25519Signature)
        }
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try Self.verify(try Self.decode(Self.storedEdDSA), signature: OpenSSLVectors.es256Signature)
        }
    }
}
