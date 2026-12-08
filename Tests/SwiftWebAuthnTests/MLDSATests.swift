import Foundation
import Testing
@testable import SwiftWebAuthn

/// ML-DSA passkeys: COSE algorithms -50 (ML-DSA-87) and -49 (ML-DSA-65).
///
/// RFC 9964 defines the COSE key, `{1: 7, 3: alg, -1: pub}`, where 7 is the key type AKP and
/// `pub` is the FIPS 204 public key as it is, and says the ML-DSA context string is empty. The
/// signature is the raw FIPS 204 signature over what every WebAuthn signature covers.
///
/// **Every key and signature here was made by the OpenSSL command line**, not by this package
/// and not by the library it verifies with: `MLDSAVectors/README.md` records the commands. The
/// COSE_Key bytes are assembled by hand in ``MLDSAMaterial/akpKey(algorithm:pub:priv:extra:)``.
enum MLDSAMaterial {

    /// One parameter set's vectors, as `MLDSAVectors/mldsa-NN.json` holds them.
    struct Vector: Decodable, Sendable {
        struct Assertion: Decodable, Sendable {
            let clientDataJSON: String
            let authenticatorData: String
            let signatureDeterministic: String
            let signatureHedged: String
            let signatureUnderContext: String
        }
        struct Registration: Decodable, Sendable {
            let clientDataJSON: String
            let authenticatorData: String
            let selfAttestationSignature: String
        }
        let algorithm: String
        let coseAlgorithm: Int
        let publicKey: String
        let assertion: Assertion
        let registration: Registration
    }

    struct MissingVector: Error {}

    /// A parameter set as the tests name it: the vector file, the algorithm, and its sizes.
    struct ParameterSet: Sendable, CustomTestStringConvertible {
        let file: String
        let algorithm: COSEPublicKey.Algorithm
        /// The CBOR for the algorithm identifier: a negative integer with a one-byte argument.
        let label: [UInt8]
        let publicKeyLength: Int
        let signatureLength: Int

        var testDescription: String { file }

        func vector() throws -> Vector {
            guard let url = Bundle.module.url(forResource: file, withExtension: "json", subdirectory: "MLDSAVectors") else {
                throw MissingVector()
            }
            return try JSONDecoder().decode(Vector.self, from: Data(contentsOf: url))
        }

        func publicKey() throws -> [UInt8] { try OpenSSLVectors.hex(try vector().publicKey) }
    }

    /// ML-DSA-87: -50 is `-1 - 0x31`.
    static let mldsa87 = ParameterSet(
        file: "mldsa-87", algorithm: .mldsa87, label: [0x38, 0x31], publicKeyLength: 2_592, signatureLength: 4_627
    )
    /// ML-DSA-65: -49 is `-1 - 0x30`.
    static let mldsa65 = ParameterSet(
        file: "mldsa-65", algorithm: .mldsa65, label: [0x38, 0x30], publicKeyLength: 1_952, signatureLength: 3_309
    )
    static let both = [mldsa87, mldsa65]

    /// The challenge the assertion vectors answer: bytes 0x00 through 0x1F.
    static let assertionChallenge = (0..<32).map { UInt8($0) }

    /// Both parameter sets verifiable, whatever this process can do. Deciding the offer needs no
    /// cryptography, so this is how the "available" branch is tested everywhere.
    static let available = MLDSAAvailability(verifiable: [.mldsa87, .mldsa65])

    /// Whether this process can really verify ML-DSA. The signature tests run only where it can.
    static let processVerifies = !MLDSAAvailability.current.verifiable.isEmpty

    static func party(
        _ availability: MLDSAAvailability = .current, offer: RelyingParty.AlgorithmOffer = .postQuantumFirst
    ) -> RelyingParty {
        RelyingParty(
            id: "example.com", name: "Example", origins: ["https://example.com"],
            algorithmOffer: offer, mldsa: availability
        )
    }

    /// An AKP COSE_Key, byte by byte: `{1: 7, 3: alg, -1: pub}`, with `-2: priv` if asked for.
    static func akpKey(
        algorithm: [UInt8], pub: [UInt8], priv: [UInt8]? = nil, extra: [([UInt8], [UInt8])] = []
    ) -> [UInt8] {
        var pairs: [([UInt8], [UInt8])] = [
            ([0x01], [0x07]),                          // 1 (kty): 7 (AKP)
            ([0x03], algorithm),                       // 3 (alg)
            ([0x20], Fixtures.byteString(pub)),        // -1 (pub): a byte string
        ]
        if let priv { pairs.append(([0x21], Fixtures.byteString(priv))) }   // -2 (priv)
        return Fixtures.map(pairs + extra)
    }

    static func key(_ set: ParameterSet) throws -> [UInt8] {
        akpKey(algorithm: set.label, pub: try set.publicKey())
    }

    /// The credential a consumer would have stored for the OpenSSL key.
    static func credential(_ set: ParameterSet) throws -> RegisteredCredential {
        RegisteredCredential(
            id: OpenSSLVectors.credentialID,
            publicKey: try COSEPublicKey(try key(set)),
            signCount: 0,
            isBackupEligible: false,
            isBackedUp: false,
            aaguid: [UInt8](repeating: 0, count: 16),
            attestationFormat: "none"
        )
    }

    /// Presents a signature over the OpenSSL assertion of `set` against a stored credential.
    static func verify(
        _ set: ParameterSet,
        signature: [UInt8],
        against credential: RegisteredCredential,
        party: RelyingParty = party()
    ) throws -> VerifiedAuthentication {
        let vector = try set.vector()
        return try party.verifyAuthentication(
            AuthenticationResponse(
                credentialID: OpenSSLVectors.credentialID,
                clientDataJSON: Array(vector.assertion.clientDataJSON.utf8),
                authenticatorData: try OpenSSLVectors.hex(vector.assertion.authenticatorData),
                signature: signature,
                userHandle: nil
            ),
            expecting: Challenge(assertionChallenge),
            against: credential
        )
    }

    /// The registration's authenticator data, assembled here around a COSE key.
    static func registrationAuthenticatorData(publicKey: [UInt8]) -> [UInt8] {
        Fixtures.authenticatorData(
            flags: Fixtures.Flag.userPresent | Fixtures.Flag.userVerified | Fixtures.Flag.attestedCredentialData,
            signCount: 0,
            aaguid: [UInt8](repeating: 0, count: 16),
            credentialID: OpenSSLVectors.credentialID,
            publicKey: publicKey
        )
    }

    /// A registration with `none` attestation: nothing is signed.
    static func registration(publicKey: [UInt8]) -> RegistrationResponse {
        RegistrationResponse(
            clientDataJSON: OpenSSLVectors.registrationClientDataJSON,
            attestationObject: Fixtures.attestationObject(
                format: "none", statement: Fixtures.map([]),
                authenticatorData: registrationAuthenticatorData(publicKey: publicKey)
            )
        )
    }

    /// The self-attested registration OpenSSL signed, with the statement's fields open to change.
    static func selfAttested(
        _ set: ParameterSet, statementAlgorithm: [UInt8], signature: [UInt8]
    ) throws -> RegistrationResponse {
        let statement = Fixtures.map([
            (Fixtures.textString("alg"), statementAlgorithm),
            (Fixtures.textString("sig"), Fixtures.byteString(signature)),
        ])
        return RegistrationResponse(
            clientDataJSON: OpenSSLVectors.registrationClientDataJSON,
            attestationObject: Fixtures.attestationObject(
                format: "packed", statement: statement,
                authenticatorData: registrationAuthenticatorData(publicKey: try key(set))
            )
        )
    }
}

/// The AKP key: what is read, and what is refused. Reading a key needs no cryptography, so
/// these run on every platform.
@Suite("ML-DSA — the AKP key")
struct MLDSAKeyTests {

    @Test("ML-DSA-87 is COSE algorithm -50 and ML-DSA-65 is -49")
    func identifiers() {
        #expect(COSEPublicKey.Algorithm.mldsa87.rawValue == -50)
        #expect(COSEPublicKey.Algorithm.mldsa65.rawValue == -49)
        #expect(COSEPublicKey.Algorithm(rawValue: -50) == .mldsa87)
        #expect(COSEPublicKey.Algorithm(rawValue: -49) == .mldsa65)
    }

    @Test("an AKP key, assembled by hand around a public key OpenSSL generated", arguments: MLDSAMaterial.both)
    func keyIsParsed(set: MLDSAMaterial.ParameterSet) throws {
        let pub = try set.publicKey()
        #expect(pub.count == set.publicKeyLength)
        let key = try COSEPublicKey(try MLDSAMaterial.key(set))
        #expect(key.algorithm == set.algorithm)
        // The FIPS 204 encoding as it arrived: the form the verifier takes.
        #expect(key.keyData == pub)
    }

    @Test("a parsed ML-DSA key is stored as its algorithm and the raw public key, and read back",
          arguments: MLDSAMaterial.both)
    func keyIsCodable(set: MLDSAMaterial.ParameterSet) throws {
        let key = try COSEPublicKey(try MLDSAMaterial.key(set))
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let encoded = try encoder.encode(key)

        let expected = #"{"algorithm":"# + String(set.algorithm.rawValue) + #","keyData":["#
            + (try set.publicKey()).map(String.init).joined(separator: ",") + "]}"
        #expect(String(decoding: encoded, as: UTF8.self) == expected)
        #expect(try JSONDecoder().decode(COSEPublicKey.self, from: encoded) == key)
    }

    @Test("a public key of the wrong length for -50", arguments: [0, 32, 1_312, 1_952, 2_591, 2_593])
    func wrongLengthUnder87(count: Int) {
        #expect(throws: COSEPublicKey.Failure.malformedCoordinate(label: -1, expected: 2_592, actual: count)) {
            try COSEPublicKey(MLDSAMaterial.akpKey(
                algorithm: MLDSAMaterial.mldsa87.label, pub: [UInt8](repeating: 0x5A, count: count)
            ))
        }
    }

    @Test("a public key of the wrong length for -49", arguments: [0, 32, 1_312, 1_951, 1_953, 2_592])
    func wrongLengthUnder65(count: Int) {
        #expect(throws: COSEPublicKey.Failure.malformedCoordinate(label: -1, expected: 1_952, actual: count)) {
            try COSEPublicKey(MLDSAMaterial.akpKey(
                algorithm: MLDSAMaterial.mldsa65.label, pub: [UInt8](repeating: 0x5A, count: count)
            ))
        }
    }

    @Test("the real ML-DSA-87 key under -49, and the real ML-DSA-65 key under -50")
    func keyUnderTheOtherAlgorithm() throws {
        let pub87 = try MLDSAMaterial.mldsa87.publicKey()
        let pub65 = try MLDSAMaterial.mldsa65.publicKey()
        #expect(throws: COSEPublicKey.Failure.malformedCoordinate(label: -1, expected: 1_952, actual: 2_592)) {
            try COSEPublicKey(MLDSAMaterial.akpKey(algorithm: MLDSAMaterial.mldsa65.label, pub: pub87))
        }
        #expect(throws: COSEPublicKey.Failure.malformedCoordinate(label: -1, expected: 2_592, actual: 1_952)) {
            try COSEPublicKey(MLDSAMaterial.akpKey(algorithm: MLDSAMaterial.mldsa87.label, pub: pub65))
        }
    }

    @Test("an AKP key claiming an elliptic-curve algorithm",
          arguments: [ES384Material.es384Label, ES384Material.es256Label, [0x27]])
    func akpKeyUnderClassicalAlgorithm(label: [UInt8]) throws {
        // {1: 7, 3: -35 / -7 / -8, -1: the ML-DSA key}: key type 7 belongs to none of them.
        #expect(throws: COSEPublicKey.Failure.unsupportedKeyType(7)) {
            try COSEPublicKey(MLDSAMaterial.akpKey(algorithm: label, pub: try MLDSAMaterial.mldsa87.publicKey()))
        }
    }

    @Test("an EC2 key and an OKP key claiming ML-DSA", arguments: MLDSAMaterial.both)
    func classicalKeyUnderMLDSA(set: MLDSAMaterial.ParameterSet) throws {
        let point = try ES384Material.p384()
        #expect(throws: COSEPublicKey.Failure.unsupportedKeyType(2)) {
            try COSEPublicKey(ES384Material.coseKey(
                algorithm: set.label, curve: ES384Material.p384Curve, x: point.x, y: point.y
            ))
        }
        let raw = try OpenSSLVectors.hex(OpenSSLVectors.ed25519)
        #expect(throws: COSEPublicKey.Failure.unsupportedKeyType(1)) {
            try COSEPublicKey(Fixtures.okpKey(algorithm: set.label, curve: [0x06], x: raw))
        }
    }

    @Test("a key that carries `priv`: a public key must not", arguments: MLDSAMaterial.both)
    func privateKeyPresent(set: MLDSAMaterial.ParameterSet) throws {
        // RFC 9964: the private key is a 32-byte seed under label -2, and MUST NOT be in a public key.
        #expect(throws: COSEPublicKey.Failure.privateKeyPresent) {
            try COSEPublicKey(MLDSAMaterial.akpKey(
                algorithm: set.label, pub: try set.publicKey(), priv: [UInt8](repeating: 0, count: 32)
            ))
        }
        // Whatever the label holds: its presence is the fault, not its shape.
        #expect(throws: COSEPublicKey.Failure.privateKeyPresent) {
            try COSEPublicKey(MLDSAMaterial.akpKey(algorithm: set.label, pub: try set.publicKey(), priv: []))
        }
    }

    @Test("a key with no `pub`, and one whose `pub` is not a byte string", arguments: MLDSAMaterial.both)
    func missingOrMistypedPublicKey(set: MLDSAMaterial.ParameterSet) {
        #expect(throws: COSEPublicKey.Failure.missingField(label: -1)) {
            try COSEPublicKey(Fixtures.map([([0x01], [0x07]), ([0x03], set.label)]))
        }
        // {1: 7, 3: alg, -1: 2}: what -1 holds in an EC2 key, a curve number.
        #expect(throws: COSEPublicKey.Failure.malformedField(label: -1)) {
            try COSEPublicKey(Fixtures.map([([0x01], [0x07]), ([0x03], set.label), ([0x20], [0x02])]))
        }
    }

    @Test("a key with no algorithm: RFC 9964 requires `alg` in every AKP key")
    func missingAlgorithm() throws {
        #expect(throws: COSEPublicKey.Failure.missingField(label: 3)) {
            try COSEPublicKey(Fixtures.map([
                ([0x01], [0x07]), ([0x20], Fixtures.byteString(try MLDSAMaterial.mldsa87.publicKey())),
            ]))
        }
    }

    @Test("a key that names `pub` twice is refused before it is read as a key", arguments: MLDSAMaterial.both)
    func duplicatedLabel(set: MLDSAMaterial.ParameterSet) throws {
        let pub = try set.publicKey()
        #expect(throws: CBOR.Failure.self) {
            try COSEPublicKey(MLDSAMaterial.akpKey(
                algorithm: set.label, pub: pub, extra: [([0x20], Fixtures.byteString(pub))]
            ))
        }
    }

    @Test("a label this package does not read is passed over, as it is in an EC2 key")
    func unreadLabel() throws {
        // 2 (kid): a four-byte key identifier. COSE permits it in any key.
        let kid: ([UInt8], [UInt8]) = ([0x02], [0x44, 0x01, 0x02, 0x03, 0x04])
        let pub = try MLDSAMaterial.mldsa87.publicKey()
        let akp = try COSEPublicKey(MLDSAMaterial.akpKey(algorithm: MLDSAMaterial.mldsa87.label, pub: pub, extra: [kid]))
        #expect(akp.keyData == pub)

        let point = try ES384Material.p384()
        let ec2 = try COSEPublicKey(Fixtures.map([
            ([0x01], [0x02]), ([0x03], ES384Material.es384Label), ([0x20], ES384Material.p384Curve),
            ([0x21], Fixtures.byteString(point.x)), ([0x22], Fixtures.byteString(point.y)), kid,
        ]))
        #expect(ec2.algorithm == .es384)
    }

    @Test("ML-DSA-44, COSE -48, is not an algorithm this package verifies")
    func mldsa44IsRefused() {
        #expect(COSEPublicKey.Algorithm(rawValue: -48) == nil)
        #expect(throws: COSEPublicKey.Failure.unsupportedAlgorithm(-48)) {
            try COSEPublicKey(MLDSAMaterial.akpKey(algorithm: [0x38, 0x2F], pub: [UInt8](repeating: 0x5A, count: 1_312)))
        }
    }
}

/// ML-DSA signatures, in both ceremonies, all made by OpenSSL. These need a process that can
/// verify ML-DSA; ``MLDSAOfferTests`` covers one that cannot.
@Suite("ML-DSA — signatures made by OpenSSL", .enabled(if: MLDSAMaterial.processVerifies))
struct MLDSASignatureTests {

    // MARK: - The signatures it must accept

    @Test("an assertion signed by OpenSSL with no context string: deterministic, then hedged",
          arguments: MLDSAMaterial.both)
    func assertionIsAccepted(set: MLDSAMaterial.ParameterSet) throws {
        let vector = try set.vector()
        for signature in [vector.assertion.signatureDeterministic, vector.assertion.signatureHedged] {
            let bytes = try OpenSSLVectors.hex(signature)
            #expect(bytes.count == set.signatureLength)
            let verified = try MLDSAMaterial.verify(set, signature: bytes, against: try MLDSAMaterial.credential(set))
            #expect(verified.credentialID == OpenSSLVectors.credentialID)
            #expect(verified.newSignCount == 1)
            #expect(verified.userVerified)
        }
    }

    @Test("a stored ML-DSA credential, decoded from what the encoder wrote, still verifies", arguments: MLDSAMaterial.both)
    func storedCredentialVerifies(set: MLDSAMaterial.ParameterSet) throws {
        let stored = try JSONEncoder().encode(try MLDSAMaterial.credential(set))
        let reloaded = try JSONDecoder().decode(RegisteredCredential.self, from: stored)
        #expect(reloaded == (try MLDSAMaterial.credential(set)))
        #expect(throws: Never.self) {
            try MLDSAMaterial.verify(
                set, signature: try OpenSSLVectors.hex(try set.vector().assertion.signatureDeterministic), against: reloaded
            )
        }
    }

    // MARK: - The signatures it must refuse, all with the same answer

    @Test("a signature OpenSSL made under the context string \"webauthn\": valid, and not a COSE signature",
          arguments: MLDSAMaterial.both)
    func signatureUnderAContextIsRefused(set: MLDSAMaterial.ParameterSet) throws {
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try MLDSAMaterial.verify(
                set, signature: try OpenSSLVectors.hex(try set.vector().assertion.signatureUnderContext),
                against: try MLDSAMaterial.credential(set)
            )
        }
    }

    @Test("a truncated signature, an empty one, and one with a byte past its end", arguments: MLDSAMaterial.both)
    func wrongLengthSignatureIsRefused(set: MLDSAMaterial.ParameterSet) throws {
        let signature = try OpenSSLVectors.hex(try set.vector().assertion.signatureDeterministic)
        let credential = try MLDSAMaterial.credential(set)
        for candidate in [Array(signature.dropLast()), Array(signature.prefix(signature.count / 2)), [], signature + [0x00]] {
            #expect(throws: RelyingParty.Failure.assertionSignatureInvalid, "\(candidate.count) bytes") {
                try MLDSAMaterial.verify(set, signature: candidate, against: credential)
            }
        }
    }

    @Test("a well-formed signature with one bit changed", arguments: MLDSAMaterial.both, [0, 100, 2_000])
    func alteredSignatureIsRefused(set: MLDSAMaterial.ParameterSet, at index: Int) throws {
        var signature = try OpenSSLVectors.hex(try set.vector().assertion.signatureDeterministic)
        signature[index] ^= 0x01
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try MLDSAMaterial.verify(set, signature: signature, against: try MLDSAMaterial.credential(set))
        }
    }

    @Test("a valid ES384 signature presented for an ML-DSA key", arguments: MLDSAMaterial.both)
    func es384SignatureIsRefused(set: MLDSAMaterial.ParameterSet) throws {
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try MLDSAMaterial.verify(
                set, signature: try OpenSSLVectors.hex(OpenSSLVectors.es384Signature),
                against: try MLDSAMaterial.credential(set)
            )
        }
    }

    @Test("a valid ML-DSA-87 signature presented for the ML-DSA-65 key, and the reverse")
    func signatureOfTheOtherParameterSetIsRefused() throws {
        let signature87 = try OpenSSLVectors.hex(try MLDSAMaterial.mldsa87.vector().assertion.signatureDeterministic)
        let signature65 = try OpenSSLVectors.hex(try MLDSAMaterial.mldsa65.vector().assertion.signatureDeterministic)
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try MLDSAMaterial.verify(MLDSAMaterial.mldsa65, signature: signature87,
                                     against: try MLDSAMaterial.credential(MLDSAMaterial.mldsa65))
        }
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try MLDSAMaterial.verify(MLDSAMaterial.mldsa87, signature: signature65,
                                     against: try MLDSAMaterial.credential(MLDSAMaterial.mldsa87))
        }
    }

    @Test("a stored key of the wrong length, which only a damaged store could hold", arguments: MLDSAMaterial.both)
    func damagedStoredKeyIsRefused(set: MLDSAMaterial.ParameterSet) throws {
        // Decoded, not parsed: the stored form is trusted for its shape, so the verifier must not be.
        let short = #"{"algorithm":"# + String(set.algorithm.rawValue) + #","keyData":[1,2,3]}"#
        let key = try JSONDecoder().decode(COSEPublicKey.self, from: Data(short.utf8))
        let damaged = RegisteredCredential(
            id: OpenSSLVectors.credentialID, publicKey: key, signCount: 0, isBackupEligible: false,
            isBackedUp: false, aaguid: [UInt8](repeating: 0, count: 16), attestationFormat: "none"
        )
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try MLDSAMaterial.verify(
                set, signature: try OpenSSLVectors.hex(try set.vector().assertion.signatureDeterministic), against: damaged
            )
        }
    }

    // MARK: - Registration

    @Test("an ML-DSA credential registers with `none` attestation", arguments: MLDSAMaterial.both)
    func registersWithNoAttestation(set: MLDSAMaterial.ParameterSet) throws {
        let credential = try MLDSAMaterial.party().verifyRegistration(
            MLDSAMaterial.registration(publicKey: try MLDSAMaterial.key(set)),
            expecting: Challenge(OpenSSLVectors.registrationChallenge)
        )
        #expect(credential.id == OpenSSLVectors.credentialID)
        #expect(credential.publicKey.algorithm == set.algorithm)
        #expect(credential.publicKey.keyData == (try set.publicKey()))
        #expect(credential.attestationFormat == "none")

        // And what was registered is what the assertion vector verifies against.
        #expect(throws: Never.self) {
            try MLDSAMaterial.verify(
                set, signature: try OpenSSLVectors.hex(try set.vector().assertion.signatureDeterministic), against: credential
            )
        }
    }

    @Test("the authenticator data OpenSSL signed is the one assembled here", arguments: MLDSAMaterial.both)
    func signedRegistrationIsTheOneAssembled(set: MLDSAMaterial.ParameterSet) throws {
        let vector = try set.vector()
        #expect(try OpenSSLVectors.hex(vector.registration.authenticatorData)
                == MLDSAMaterial.registrationAuthenticatorData(publicKey: try MLDSAMaterial.key(set)))
        #expect(Array(vector.registration.clientDataJSON.utf8) == OpenSSLVectors.registrationClientDataJSON)
    }

    @Test("an ML-DSA credential registers, its self attestation signed by OpenSSL", arguments: MLDSAMaterial.both)
    func selfAttestationIsVerified(set: MLDSAMaterial.ParameterSet) throws {
        let credential = try MLDSAMaterial.party().verifyRegistration(
            try MLDSAMaterial.selfAttested(
                set, statementAlgorithm: set.label,
                signature: try OpenSSLVectors.hex(try set.vector().registration.selfAttestationSignature)
            ),
            expecting: Challenge(OpenSSLVectors.registrationChallenge)
        )
        #expect(credential.publicKey.algorithm == set.algorithm)
        #expect(credential.attestationFormat == "packed")
    }

    @Test("an attestation statement naming another algorithm over an ML-DSA key", arguments: MLDSAMaterial.both)
    func attestationAlgorithmMustMatchTheKey(set: MLDSAMaterial.ParameterSet) throws {
        let other = set.algorithm == .mldsa87 ? MLDSAMaterial.mldsa65.label : MLDSAMaterial.mldsa87.label
        for label in [other, ES384Material.es384Label] {
            #expect(throws: RelyingParty.Failure.malformedAttestation) {
                try MLDSAMaterial.party().verifyRegistration(
                    try MLDSAMaterial.selfAttested(
                        set, statementAlgorithm: label,
                        signature: try OpenSSLVectors.hex(try set.vector().registration.selfAttestationSignature)
                    ),
                    expecting: Challenge(OpenSSLVectors.registrationChallenge)
                )
            }
        }
    }

    @Test("an ML-DSA self attestation signed over something else", arguments: MLDSAMaterial.both)
    func attestationOverOtherBytesIsRefused(set: MLDSAMaterial.ParameterSet) throws {
        // A genuine signature by the right key, over the assertion and not over this registration.
        #expect(throws: RelyingParty.Failure.attestationSignatureInvalid) {
            try MLDSAMaterial.party().verifyRegistration(
                try MLDSAMaterial.selfAttested(
                    set, statementAlgorithm: set.label,
                    signature: try OpenSSLVectors.hex(try set.vector().assertion.signatureDeterministic)
                ),
                expecting: Challenge(OpenSSLVectors.registrationChallenge)
            )
        }
    }

    @Test("pinning the classical offer does not strand a credential that is already stored", arguments: MLDSAMaterial.both)
    func pinnedPartyStillVerifiesStoredCredential(set: MLDSAMaterial.ParameterSet) throws {
        let pinned = MLDSAMaterial.party(offer: .classicalOnly)
        #expect(throws: Never.self) {
            try MLDSAMaterial.verify(
                set, signature: try OpenSSLVectors.hex(try set.vector().assertion.signatureDeterministic),
                against: try MLDSAMaterial.credential(set), party: pinned
            )
        }
    }
}

/// What is offered, and what happens where ML-DSA cannot be verified. The availability is
/// injected, so every branch runs on every platform.
@Suite("ML-DSA — the offer, and a process that cannot verify it")
struct MLDSAOfferTests {
    static let user = UserEntity(id: [1], name: "ada", displayName: "Ada")

    static func offeredIdentifiers(_ party: RelyingParty) throws -> [Int] {
        let options = party.registrationOptions(for: user, challenge: Challenge([0xAA]))
        #expect(options.algorithms == party.offeredAlgorithms)
        let json = try JSONSerialization.jsonObject(with: try JSONEncoder().encode(options))
        let object = try #require(json as? [String: Any])
        let parameters = try #require(object["pubKeyCredParams"] as? [[String: Any]])
        #expect(parameters.allSatisfy { $0["type"] as? String == "public-key" })
        return parameters.compactMap { $0["alg"] as? Int }
    }

    // MARK: - The order

    @Test("with ML-DSA verifiable the preference is -50, -49, then -35, -7, -8")
    func preferenceWithMLDSA() {
        let order = COSEPublicKey.Algorithm.preferenceOrder(MLDSAMaterial.available)
        #expect(order == [.mldsa87, .mldsa65, .es384, .es256, .eddsa])
        #expect(order.map(\.rawValue) == [-50, -49, -35, -7, -8])
        // Every algorithm once, and no other: the list is written out, not taken from `allCases`.
        #expect(Set(order) == Set(COSEPublicKey.Algorithm.allCases))
        #expect(order.count == COSEPublicKey.Algorithm.allCases.count)
    }

    @Test("without ML-DSA the preference is exactly what 0.4.0 offered")
    func preferenceWithoutMLDSA() {
        #expect(COSEPublicKey.Algorithm.preferenceOrder(.none) == [.es384, .es256, .eddsa])
        #expect(COSEPublicKey.Algorithm.classicalPreferenceOrder == [.es384, .es256, .eddsa])
        #expect(COSEPublicKey.Algorithm.classicalPreferenceOrder.map(\.rawValue) == [-35, -7, -8])
    }

    @Test("only one of two parameter sets verifiable: that one is offered, and not the other")
    func preferenceWithOneParameterSet() {
        #expect(COSEPublicKey.Algorithm.preferenceOrder(MLDSAAvailability(verifiable: [.mldsa65]))
                == [.mldsa65, .es384, .es256, .eddsa])
    }

    @Test("an availability that names a classical algorithm does not move it to the front")
    func availabilityHoldsOnlyMLDSA() {
        #expect(MLDSAAvailability(verifiable: [.es256, .mldsa87, .eddsa, .mldsa87]).verifiable == [.mldsa87])
    }

    @Test("the public preference is this process's: ML-DSA first exactly where it can be verified")
    func publicPreferenceIsTheProcesss() {
        let current = MLDSAAvailability.current
        #expect(current.verifiable == [.mldsa87, .mldsa65] || current.verifiable.isEmpty)
        #expect(COSEPublicKey.Algorithm.preferenceOrder == COSEPublicKey.Algorithm.preferenceOrder(current))
        if #available(macOS 26.0, iOS 26.0, tvOS 26.0, watchOS 26.0, visionOS 26.0, *) {
            #expect(current.verifiable == [.mldsa87, .mldsa65])
        }
    }

    // MARK: - What registration offers

    @Test("a relying party offers ML-DSA first by default")
    func defaultIsPostQuantumFirst() {
        let party = RelyingParty(id: "example.com", name: "Example", origins: ["https://example.com"])
        #expect(party.algorithmOffer == .postQuantumFirst)
        #expect(party.offeredAlgorithms == COSEPublicKey.Algorithm.preferenceOrder)
    }

    @Test("registration offers -50, -49, -35, -7, -8 where ML-DSA can be verified")
    func offerWithMLDSA() throws {
        #expect(try Self.offeredIdentifiers(MLDSAMaterial.party(MLDSAMaterial.available)) == [-50, -49, -35, -7, -8])
    }

    @Test("registration offers -35, -7, -8 where it cannot: exactly the 0.4.0 offer")
    func offerWithoutMLDSA() throws {
        #expect(try Self.offeredIdentifiers(MLDSAMaterial.party(.none)) == [-35, -7, -8])
    }

    @Test("a relying party pinned to the classical offer does not offer ML-DSA, even where it could")
    func offerPinnedClassical() throws {
        let pinned = MLDSAMaterial.party(MLDSAMaterial.available, offer: .classicalOnly)
        #expect(try Self.offeredIdentifiers(pinned) == [-35, -7, -8])
        #expect(pinned.offeredAlgorithms == COSEPublicKey.Algorithm.classicalPreferenceOrder)

        let publicParty = RelyingParty(
            id: "example.com", name: "Example", origins: ["https://example.com"], algorithmOffer: .classicalOnly
        )
        #expect(publicParty.offeredAlgorithms == [.es384, .es256, .eddsa])
    }

    // MARK: - An algorithm that was not offered

    @Test("an ML-DSA key registered where ML-DSA was not offered is refused by name",
          arguments: MLDSAMaterial.both,
          [MLDSAMaterial.party(.none), MLDSAMaterial.party(MLDSAMaterial.available, offer: .classicalOnly)])
    func unofferedAlgorithmIsRefusedAtRegistration(set: MLDSAMaterial.ParameterSet, party: RelyingParty) throws {
        #expect(throws: COSEPublicKey.Failure.unsupportedAlgorithm(Int64(set.algorithm.rawValue))) {
            try party.verifyRegistration(
                MLDSAMaterial.registration(publicKey: try MLDSAMaterial.key(set)),
                expecting: Challenge(OpenSSLVectors.registrationChallenge)
            )
        }
    }

    @Test("a classical key still registers where ML-DSA is not offered")
    func classicalRegistrationIsUnaffected() throws {
        let response = RegistrationResponse(
            clientDataJSON: OpenSSLVectors.registrationClientDataJSON,
            attestationObject: Fixtures.attestationObject(
                format: "none", statement: Fixtures.map([]),
                authenticatorData: MLDSAMaterial.registrationAuthenticatorData(publicKey: try ES384Material.es384Key())
            )
        )
        for party in [MLDSAMaterial.party(.none), MLDSAMaterial.party(MLDSAMaterial.available, offer: .classicalOnly)] {
            let credential = try party.verifyRegistration(response, expecting: Challenge(OpenSSLVectors.registrationChallenge))
            #expect(credential.publicKey.algorithm == .es384)
        }
    }

    // MARK: - Failing closed

    @Test("a valid ML-DSA assertion where ML-DSA cannot be verified fails as any bad signature does",
          arguments: MLDSAMaterial.both)
    func assertionFailsClosedWithoutMLDSA(set: MLDSAMaterial.ParameterSet) throws {
        // The signature is genuine. The answer is the same as for a forged one: no fallback, and
        // nothing that tells a caller which it was.
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try MLDSAMaterial.verify(
                set, signature: try OpenSSLVectors.hex(try set.vector().assertion.signatureDeterministic),
                against: try MLDSAMaterial.credential(set), party: MLDSAMaterial.party(.none)
            )
        }
    }

    @Test("a stored ML-DSA key is still read where ML-DSA cannot be verified: reading needs no cryptography",
          arguments: MLDSAMaterial.both)
    func keyIsReadWithoutMLDSA(set: MLDSAMaterial.ParameterSet) throws {
        // So a store on such a host reports the credential as intact, and the ceremony refuses it.
        #expect(try MLDSAMaterial.credential(set).publicKey.keyData.count == set.publicKeyLength)
    }

    @Test("claiming ML-DSA in a process that has none still fails closed", .enabled(if: !MLDSAMaterial.processVerifies),
          arguments: MLDSAMaterial.both)
    func claimedAvailabilityIsNotBelieved(set: MLDSAMaterial.ParameterSet) throws {
        #expect(throws: RelyingParty.Failure.assertionSignatureInvalid) {
            try MLDSAMaterial.verify(
                set, signature: try OpenSSLVectors.hex(try set.vector().assertion.signatureDeterministic),
                against: try MLDSAMaterial.credential(set), party: MLDSAMaterial.party(MLDSAMaterial.available)
            )
        }
    }

    @Test("a process that cannot verify ML-DSA offers what 0.4.0 offered", .enabled(if: !MLDSAMaterial.processVerifies))
    func realProcessWithoutMLDSA() throws {
        let party = RelyingParty(id: "example.com", name: "Example", origins: ["https://example.com"])
        #expect(try Self.offeredIdentifiers(party) == [-35, -7, -8])
        #expect(COSEPublicKey.Algorithm.preferenceOrder == [.es384, .es256, .eddsa])
    }
}
