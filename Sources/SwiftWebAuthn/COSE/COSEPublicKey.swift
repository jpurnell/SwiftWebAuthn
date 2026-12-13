import Crypto

/// The public key an authenticator registers, parsed from its COSE_Key structure.
///
/// Stored as the bytes a verifier needs rather than as a live key object, because a consumer has
/// to persist this between the registration ceremony and every authentication that follows. The
/// key is rebuilt for each verification, which costs a little and means nothing here holds
/// crypto state across a database round trip.
///
/// ## Algorithms, and the one that is refused by name
///
/// ML-DSA-87 and ML-DSA-65, then ES384, ES256 and EdDSA. **RS256 is refused loudly** — the decision recorded in §10.2 of the design
/// proposal — because an unsupported algorithm must be a named error rather than a silent
/// failure to verify. The failure mode being avoided is a ceremony that appears to succeed
/// because nothing checked it.
public struct COSEPublicKey: Sendable, Equatable, Codable {

    /// A signature algorithm this package can verify.
    ///
    /// The raw values are the COSE algorithm identifiers, so the wire format and this enum
    /// cannot drift apart.
    ///
    /// ## Adding a case is a source-breaking change
    ///
    /// The enum is public, so a consumer that switches over it without a `default` stops
    /// compiling when a case is added. ``es384`` was added in 0.4.0, and ``mldsa87`` and
    /// ``mldsa65`` in 0.5.0 — minor releases, which before 1.0 is where a breaking change
    /// belongs — and not in a patch.
    ///
    /// **From 1.0.0 a new case is a minor release.** End every `switch` over this enum with
    /// `@unknown default`, so that a later minor release compiles and the new algorithm is
    /// handled as one you do not know. The raw identifiers of the cases that exist are frozen.
    ///
    /// ## ML-DSA
    ///
    /// RFC 9964 registers ML-DSA for COSE and is the only normative basis for it here: Web
    /// Authentication Level 3 takes its algorithms from the COSE registry and does not mention
    /// ML-DSA. ML-DSA-44 (COSE -48) is not a case, because the libraries this package verifies
    /// with do not have it.
    public enum Algorithm: Int, Sendable, Equatable, Codable, CaseIterable {
        /// ML-DSA-87 (FIPS 204, security category 5). COSE algorithm -50.
        case mldsa87 = -50
        /// ML-DSA-65 (FIPS 204, security category 3). COSE algorithm -49.
        case mldsa65 = -49
        /// ECDSA over P-384 with SHA-384. COSE algorithm -35.
        case es384 = -35
        /// ECDSA over P-256 with SHA-256. COSE algorithm -7.
        case es256 = -7
        /// EdDSA over Ed25519. COSE algorithm -8.
        case eddsa = -8

        /// Every algorithm this process can verify, most preferred first.
        ///
        /// The ML-DSA algorithms **this process can verify**, strongest first, then ES384, ES256
        /// and EdDSA. Where ML-DSA can be verified that is -50, -49, -35, -7, -8. Where it
        /// cannot — an Apple operating system before 26 whose application has not turned on
        /// the backport — it is ``classicalPreferenceOrder``, and nothing else about the
        /// package changes.
        ///
        /// This is the order a ``RelyingParty`` offers by default, and in `pubKeyCredParams`
        /// the order **is** the preference: the client and authenticator make a best effort to
        /// create a credential of the most preferred type they can (Web Authentication Level 3,
        /// §5.4). Offering an algorithm that could not then be verified would produce a
        /// credential nobody can sign in with, which is why the answer is asked at run time.
        ///
        /// Computed, not a constant, because the answer belongs to the process and not to the
        /// build. Written out, not taken from `allCases`, whose order is whatever order the
        /// cases happen to be declared in.
        public static var preferenceOrder: [Algorithm] { preferenceOrder(MLDSAAvailability.current) }

        /// ES384, then ES256, then EdDSA: the whole offer of 0.4.0, and the end of every offer.
        ///
        /// What a relying party pinned to ``RelyingParty/AlgorithmOffer/classicalOnly`` offers.
        public static let classicalPreferenceOrder: [Algorithm] = [.es384, .es256, .eddsa]
    }

    /// Why a key was refused.
    public enum Failure: Error, Equatable {
        /// The payload was not a COSE_Key map.
        case notAMap
        /// A required label was absent, named by its COSE label.
        case missingField(label: Int64)
        /// A label held the wrong CBOR type.
        case malformedField(label: Int64)
        /// A key type this package does not verify.
        case unsupportedKeyType(Int64)
        /// An algorithm this package does not verify — RS256 arrives here.
        case unsupportedAlgorithm(Int64)
        /// A curve that does not belong to the declared algorithm.
        case algorithmCurveMismatch(algorithm: Int64, curve: Int64)
        /// A coordinate of the wrong length for its curve, or an ML-DSA public key (label -1)
        /// of the wrong length for its parameter set.
        case malformedCoordinate(label: Int64, expected: Int, actual: Int)
        /// A key that carries its private half. RFC 9964: `priv` (label -2) "MUST NOT be
        /// present in public keys".
        case privateKeyPresent
        /// Correctly shaped bytes that are not a valid public key — an EC point off the curve.
        case invalidPublicKey
    }

    /// The algorithm this key signs with.
    public let algorithm: Algorithm

    /// The key material, in the form its verifier takes.
    ///
    /// Uncompressed X9.63 (`0x04 ‖ x ‖ y`) for the two ECDSA algorithms, which is 97 bytes for
    /// ES384 and 65 for ES256; the raw 32 bytes for EdDSA; the FIPS 204 public key as it
    /// arrived for ML-DSA, which is 2,592 bytes for ML-DSA-87 and 1,952 for ML-DSA-65. Kept in
    /// the verifier's own form so nothing reassembles a key at verification time.
    public let keyData: [UInt8]

    /// Parses a COSE_Key.
    ///
    /// - Parameter bytes: The CBOR-encoded COSE_Key structure.
    /// - Throws: ``COSEPublicKey/Failure``, or ``CBOR/Failure`` if the CBOR itself is refused.
    public init(_ bytes: [UInt8]) throws {
        try self.init(CBOR.decode(bytes))
    }

    /// Parses an already-decoded COSE_Key.
    ///
    /// The entry point used when the key was found inside a larger structure, so authenticator
    /// data does not decode the same bytes twice to learn where they ended.
    ///
    /// - Parameter value: The decoded COSE_Key map.
    /// - Throws: ``COSEPublicKey/Failure``.
    public init(_ value: CBOR) throws {
        guard case .map(let fields) = value else { throw Failure.notAMap }

        // The algorithm is read before the key type, deliberately. An RSA key carries both an
        // unsupported type and an unsupported algorithm, and "RS256 is not verified here" is the
        // more useful of the two answers.
        let algorithmLabel = try Self.integer(fields, label: 3)
        guard let algorithm = Algorithm(rawValue: Int(algorithmLabel)) else {
            throw Failure.unsupportedAlgorithm(algorithmLabel)
        }

        let keyType = try Self.integer(fields, label: 1)

        // Label -1 means a different thing in each key type: the curve, an integer, in an EC2
        // or OKP key, and the public key itself, a byte string, in an AKP key. So it is read
        // inside each case, after the key type has been checked against the algorithm.
        switch algorithm {
        case .mldsa87, .mldsa65:
            // AKP (key type 7), and nothing else may claim ML-DSA: RFC 9964 section 3.
            guard keyType == 7 else { throw Failure.unsupportedKeyType(keyType) }
            guard fields[.int(-2)] == nil else { throw Failure.privateKeyPresent }
            guard let length = algorithm.mldsaPublicKeyLength else {
                throw Failure.unsupportedAlgorithm(algorithmLabel)
            }
            // Measured, and that is the whole check. The other algorithms construct the key
            // because only curve arithmetic can tell a point from a pair of blobs; an ML-DSA
            // public key has no such condition. FIPS 204 decodes it with SimpleBitUnpack, which
            // "always returns values in the correct range", so every byte string of the right
            // length is a public key. Not constructing it also keeps this parser the same on a
            // process that cannot verify ML-DSA: a stored key is read as intact there, and it
            // is the ceremony that refuses it.
            self.keyData = try Self.coordinate(fields, label: -1, expected: length)

        case .es384:
            let curve = try Self.curve(fields, keyType: keyType)
            // EC2 over P-384, and nothing else may claim ES384. A P-256 key relabelled as -35
            // stops at the curve; a P-256 point sent under P-384's identifier stops at the
            // coordinate length.
            guard keyType == 2 else { throw Failure.unsupportedKeyType(keyType) }
            guard curve == 2 else {
                throw Failure.algorithmCurveMismatch(algorithm: algorithmLabel, curve: curve)
            }
            let x963 = try Self.uncompressedPoint(fields, coordinateLength: 48)
            // Constructed rather than merely measured, exactly as for P-256 below: 96 bytes of
            // the right shape are a point on P-384 only if the curve arithmetic says so.
            do {
                _ = try P384.Signing.PublicKey(x963Representation: x963)
            } catch {
                throw Failure.invalidPublicKey
            }
            self.keyData = x963

        case .es256:
            let curve = try Self.curve(fields, keyType: keyType)
            // EC2 over P-256, and nothing else may claim ES256.
            guard keyType == 2 else { throw Failure.unsupportedKeyType(keyType) }
            guard curve == 1 else {
                throw Failure.algorithmCurveMismatch(algorithm: algorithmLabel, curve: curve)
            }
            let x963 = try Self.uncompressedPoint(fields, coordinateLength: 32)
            // Constructed rather than merely measured: only the curve arithmetic can tell a
            // correctly shaped pair of blobs from a point that actually lies on P-256.
            //
            // The caught error is translated rather than discarded: swift-crypto reports "the
            // data is not a valid key" and this package's caller needs the label it was found
            // under, which the surrounding frame knows and the crypto library does not.
            do {
                _ = try P256.Signing.PublicKey(x963Representation: x963)
            } catch {
                throw Failure.invalidPublicKey
            }
            self.keyData = x963

        case .eddsa:
            let curve = try Self.curve(fields, keyType: keyType)
            guard keyType == 1 else { throw Failure.unsupportedKeyType(keyType) }
            guard curve == 6 else {
                throw Failure.algorithmCurveMismatch(algorithm: algorithmLabel, curve: curve)
            }
            let x = try Self.coordinate(fields, label: -2, expected: 32)
            do {
                _ = try Curve25519.Signing.PublicKey(rawRepresentation: x)
            } catch {
                throw Failure.invalidPublicKey
            }
            self.keyData = x
        }

        self.algorithm = algorithm
    }

    /// Reads the curve of an EC2 or OKP key.
    ///
    /// Any other key type is refused first, and by name: an AKP key that claims an
    /// elliptic-curve algorithm has a byte string under label -1, and "unsupported key type 7"
    /// is the useful answer, not "label -1 is malformed".
    private static func curve(_ fields: [CBOR.Key: CBOR], keyType: Int64) throws -> Int64 {
        guard keyType == 1 || keyType == 2 else { throw Failure.unsupportedKeyType(keyType) }
        return try Self.integer(fields, label: -1)
    }

    /// Reads an EC2 key's coordinates as uncompressed X9.63, `0x04 ‖ x ‖ y`.
    ///
    /// Each coordinate must be exactly the curve's field width. Whether the pair is a point on
    /// the curve is not decided here, because only the caller knows which curve to construct.
    private static func uncompressedPoint(
        _ fields: [CBOR.Key: CBOR], coordinateLength: Int
    ) throws -> [UInt8] {
        let x = try Self.coordinate(fields, label: -2, expected: coordinateLength)
        let y = try Self.coordinate(fields, label: -3, expected: coordinateLength)
        return [0x04] + x + y
    }

    /// Reads an integer label, distinguishing "absent" from "present and the wrong type".
    private static func integer(_ fields: [CBOR.Key: CBOR], label: Int64) throws -> Int64 {
        guard let value = fields[.int(label)] else { throw Failure.missingField(label: label) }
        switch value {
        case .unsigned(let raw):
            guard raw <= UInt64(Int64.max) else { throw Failure.malformedField(label: label) }
            return Int64(raw)
        case .negative(let raw):
            return raw
        default:
            throw Failure.malformedField(label: label)
        }
    }

    /// Reads a coordinate, or an ML-DSA public key, checking its length rather than trusting it.
    private static func coordinate(
        _ fields: [CBOR.Key: CBOR], label: Int64, expected: Int
    ) throws -> [UInt8] {
        guard let value = fields[.int(label)] else { throw Failure.missingField(label: label) }
        guard case .bytes(let raw) = value else { throw Failure.malformedField(label: label) }
        guard raw.count == expected else {
            throw Failure.malformedCoordinate(label: label, expected: expected, actual: raw.count)
        }
        return raw
    }
}
