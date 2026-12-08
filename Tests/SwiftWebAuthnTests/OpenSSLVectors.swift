import Foundation

/// Keys and signatures made **outside this package**, by the OpenSSL 4.1.0 command line.
///
/// Every other fixture here is signed by swift-crypto and verified by swift-crypto, which shows
/// the package agrees with itself. These show it agrees with a second implementation. Nothing in
/// this file was produced by this package or by swift-crypto, and the private keys were deleted
/// once the signatures were written down, so none of these can be regenerated: a change that
/// stops one verifying is a change in behaviour.
///
/// ## How they were made
///
/// ```
/// openssl ecparam -name secp384r1 -genkey -noout -out p384.pem
/// openssl ecparam -name prime256v1 -genkey -noout -out p256.pem
/// openssl genpkey -algorithm ed25519 -out ed.pem
/// openssl ec -in p384.pem -pubout -outform DER | tail -c 96      # x ‖ y, 48 bytes each
/// openssl ec -in p256.pem -pubout -outform DER | tail -c 64      # x ‖ y, 32 bytes each
/// openssl pkey -in ed.pem -pubout -outform DER | tail -c 32      # the raw Ed25519 key
///
/// openssl dgst -sha384 -sign p384.pem msg     # ES384, ASN.1 DER
/// openssl dgst -sha256 -sign p384.pem msg     # the P-384 key with the wrong hash
/// openssl dgst -sha256 -sign p256.pem msg     # ES256, ASN.1 DER
/// openssl pkeyutl -sign -inkey ed.pem -rawin -in msg             # Ed25519, 64 raw bytes
/// ```
///
/// Each signature was then checked with `openssl dgst -verify` (or `pkeyutl -verify`) against
/// the matching public key before it was copied here.
///
/// `msg` is what WebAuthn signs: the authenticator data followed by the SHA-256 of the client
/// data JSON (`openssl dgst -sha256 -binary`). The COSE_Key bytes are **not** from OpenSSL,
/// which has no COSE encoder; the tests assemble them by hand around these coordinates.
enum OpenSSLVectors {

    /// A hex string that was not hex. A typing mistake in this file, never a property under test.
    struct NotHex: Error {}

    /// Decodes a hex string, refusing anything that is not an even number of hex digits.
    static func hex(_ text: String) throws -> [UInt8] {
        let digits = Array(text.utf8)
        guard digits.count.isMultiple(of: 2) else { throw NotHex() }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(digits.count / 2)
        for index in stride(from: 0, to: digits.count, by: 2) {
            let pair = String(decoding: digits[index..<index + 2], as: UTF8.self)
            guard let byte = UInt8(pair, radix: 16) else { throw NotHex() }
            bytes.append(byte)
        }
        return bytes
    }

    // MARK: - Keys

    /// The P-384 public key's x coordinate, 48 bytes.
    static let p384X = "2c6512155f54d8ae0a26f7b0e980971ee74e6c10bede02c832ed04e973fb62d9"
        + "85cf63640617f51a090a2bf24c95f673"
    /// The P-384 public key's y coordinate, 48 bytes.
    static let p384Y = "9abb7858a4d45f62675603cd99a721d04ef03f6f8c8165158023c5f03e856ec0"
        + "710564be00299564e9ce4801b68295ba"

    /// The P-256 public key's x coordinate, 32 bytes.
    static let p256X = "ea1ee54cdbdf984fb2a2c7e0370a9f8b88f137499f7b79003f247c45ac78d63c"
    /// The P-256 public key's y coordinate, 32 bytes.
    static let p256Y = "a8288bbd9e92d73b1b816845ec5c458d4b343e9c429b079ae71767686ad0a416"

    /// The raw Ed25519 public key, 32 bytes.
    static let ed25519 = "7a0f0e38358de3bdc68f9db6194086f57b00f515fc5016a6a190ef676dbc1321"

    // MARK: - The authentication that was signed

    /// The credential identifier every vector uses: 32 bytes of `0xC1`.
    static let credentialID = [UInt8](repeating: 0xC1, count: 32)

    /// The challenge the assertion answers: 32 bytes of `0x7B`.
    static let assertionChallenge = [UInt8](repeating: 0x7B, count: 32)

    /// The client data of the assertion, byte for byte as it was hashed.
    static let assertionClientDataJSON = Array(
        (#"{"type":"webauthn.get","challenge":"e3t7e3t7e3t7e3t7e3t7e3t7e3t7e3t7e3t7e3t7e3s","#
            + #""origin":"https://example.com","crossOrigin":false}"#).utf8
    )

    /// The assertion's authenticator data: SHA-256 of `example.com`, flags UP and UV, counter 5.
    static let assertionAuthenticatorData =
        "a379a6f6eeafb9a55e378c118034e2751e682fab9f2d30ab13d2125586ce19470500000005"

    // MARK: - Signatures over that authentication

    /// ES384: the P-384 key, SHA-384, DER. Verifies.
    static let es384Signature = "3065023100d822f8fb346c783c4aac80b5c0d1d5b501908a1f1132d269b8f6b5"
        + "7e3a7c38dfd220059cb30ef9c837288c914a7f57340230757c4e97b97ba246f2ff8f9e20bcedf95f6c94f0"
        + "09b58a22fcec7ff52e97944c7e4caaf8f68e52ac08012be974cc0295"

    /// The same P-384 key over the same bytes, hashed with SHA-256. Valid ECDSA; not ES384.
    static let p384SHA256Signature = "3065023100f045c124aa83e84260c44fe765f30a9970cff30d9364d337"
        + "f1030fabfddf348400c13474dfef6475455f4fa5320d2ec60230404fd55401cb3333a8785c7abd16a47d2d"
        + "586632bb3b4ab346c253f57d5f962ca24eea906695e7576bf89c61d6124ece"

    /// ES256: the P-256 key, SHA-256, DER. Verifies against the P-256 key.
    static let es256Signature = "304502206d1a6506dfe2c8748785e0f89d82a106fbd30f4b89e7ddb258fe9891"
        + "9ff302a6022100df35a9d2516c074c891c56e943096a1ecb652cac982f9bcf97cfe264dd07f2f1"

    /// Ed25519: 64 raw bytes. Verifies against the Ed25519 key.
    static let ed25519Signature = "c3a295458291fe60849cb16ba7a18a2a28d57befe0d1e495b0683ee3ab1e64"
        + "6459691f5603cb048138496741b5b230938f6511bb89c0d87d2ab129dcafdbdb08"

    // MARK: - The self-attested registration that was signed

    /// The challenge the registration answers: 32 bytes of `0x5A`.
    static let registrationChallenge = [UInt8](repeating: 0x5A, count: 32)

    /// The client data of the registration, byte for byte as it was hashed.
    static let registrationClientDataJSON = Array(
        (#"{"type":"webauthn.create","challenge":"WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo","#
            + #""origin":"https://example.com","crossOrigin":false}"#).utf8
    )

    /// ES384 over the registration's authenticator data and client data hash. Verifies.
    ///
    /// The authenticator data signed is SHA-256 of `example.com`, flags UP, UV and AT, counter 0,
    /// sixteen zero bytes of AAGUID, the length `0x0020`, ``credentialID``, and then the ES384
    /// COSE_Key `A5 01 02 03 38 22 20 02 21 58 30 x 22 58 30 y`.
    static let es384AttestationSignature = "3065023100de0dd08b5dcdc052aff119561937a4a496bcbf591f"
        + "bfff99f110c95a63dc03906bad492245df7d7f1a5c21e3d14074880230393feaffed0c146101312cb27760"
        + "e0130b0af3d8b9576309308c4b44c57e6e4a1192c968052e52aa240b7ad7d3b3e07e"
}
