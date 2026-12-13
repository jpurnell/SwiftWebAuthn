import Foundation
import Testing
@testable import SwiftWebAuthn

/// The stored JSON of ES384 and ML-DSA credentials, pinned as 0.3.0 pinned ES256 and EdDSA
/// (``StoredCredentialTests``). 1.0.0 freezes this encoding: a host's database holds it.
///
/// The ES384 JSON is written out below by hand. The two ML-DSA documents are too long to read in
/// source (2,592 and 1,952 integers), so they are fixed text in `MLDSAVectors/stored-credentials.json`,
/// written once from the OpenSSL public keys and never produced by the encoder at test time.
@Suite("Stored credentials, ES384 and ML-DSA: the encoding is a file format")
struct StoredCredentialPostQuantumTests {

    /// An ES384 credential as stored: algorithm -35, and `0x04 ‖ x ‖ y` as 97 integers.
    static let storedES384 = StoredCredentialTests.prefix
        + #"{"algorithm":-35,"keyData":[4,44,101,18,21,95,84,216,174,10,38,247,176,233,128,151,30,231,78,108,16,"#
        + #"190,222,2,200,50,237,4,233,115,251,98,217,133,207,99,100,6,23,245,26,9,10,43,242,76,149,246,115,"#
        + #"154,187,120,88,164,212,95,98,103,86,3,205,153,167,33,208,78,240,63,111,140,129,101,21,128,35,197,"#
        + #"240,62,133,110,192,113,5,100,190,0,41,149,100,233,206,72,1,182,130,149,186]}"#
        + StoredCredentialTests.suffix

    static func storedMLDSA(_ name: String) throws -> String {
        guard let url = Bundle.module.url(
            forResource: "stored-credentials", withExtension: "json", subdirectory: "MLDSAVectors"
        ) else { throw MLDSAMaterial.MissingVector() }
        let documents = try JSONDecoder().decode([String: String].self, from: Data(contentsOf: url))
        guard let stored = documents[name] else { throw MLDSAMaterial.MissingVector() }
        return stored
    }

    // MARK: - ES384

    @Test("a stored ES384 credential decodes to the key it was stored with")
    func storedES384Decodes() throws {
        let credential = try StoredCredentialTests.decode(Self.storedES384)
        let key = try OpenSSLVectors.hex(OpenSSLVectors.p384X) + OpenSSLVectors.hex(OpenSSLVectors.p384Y)

        #expect(credential.publicKey.algorithm == .es384)
        #expect(credential.publicKey.algorithm.rawValue == -35)
        #expect(credential.publicKey.keyData == [0x04] + key)
        #expect(credential.signCount == 4)
    }

    @Test("a stored ES384 credential is written back byte for byte")
    func storedES384EncodesUnchanged() throws {
        #expect(try StoredCredentialTests.encode(try StoredCredentialTests.decode(Self.storedES384)) == Self.storedES384)
    }

    @Test("a stored ES384 credential still verifies a signature OpenSSL made")
    func storedES384StillVerifies() throws {
        let verified = try StoredCredentialTests.verify(
            try StoredCredentialTests.decode(Self.storedES384), signature: OpenSSLVectors.es384Signature
        )
        #expect(verified.newSignCount == 5)
    }

    // MARK: - ML-DSA

    @Test("a stored ML-DSA credential decodes to the public key OpenSSL made", arguments: MLDSAMaterial.both)
    func storedMLDSADecodes(set: MLDSAMaterial.ParameterSet) throws {
        let credential = try StoredCredentialTests.decode(try Self.storedMLDSA(set.file))

        #expect(credential.publicKey.algorithm == set.algorithm)
        #expect(credential.publicKey.algorithm.rawValue == (set.algorithm == .mldsa87 ? -50 : -49))
        #expect(credential.publicKey.keyData == (try set.publicKey()))
        #expect(credential.publicKey.keyData.count == set.publicKeyLength)
        #expect(credential.signCount == 0)
    }

    @Test("a stored ML-DSA credential is written back byte for byte", arguments: MLDSAMaterial.both)
    func storedMLDSAEncodesUnchanged(set: MLDSAMaterial.ParameterSet) throws {
        let stored = try Self.storedMLDSA(set.file)
        #expect(try StoredCredentialTests.encode(try StoredCredentialTests.decode(stored)) == stored)
    }
}

@Suite("Stored ML-DSA credentials verify where the process can", .enabled(if: MLDSAMaterial.processVerifies))
struct StoredMLDSAVerificationTests {

    @Test("a stored ML-DSA credential still verifies a signature OpenSSL made", arguments: MLDSAMaterial.both)
    func storedMLDSAStillVerifies(set: MLDSAMaterial.ParameterSet) throws {
        let credential = try StoredCredentialTests.decode(try StoredCredentialPostQuantumTests.storedMLDSA(set.file))
        let signature = try OpenSSLVectors.hex(try set.vector().assertion.signatureDeterministic)

        let verified = try MLDSAMaterial.verify(set, signature: signature, against: credential)

        #expect(verified.newSignCount == 1)
    }
}
