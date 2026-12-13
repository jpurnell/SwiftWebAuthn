import Foundation
import Testing
import SwiftWebAuthn  // public API only, on purpose: no @testable

/// The 1.0.0 promises that are behaviour rather than shape, written the way an outside package
/// would write them: through the public interface only, so an `internal` symbol cannot be what
/// makes one pass. `project/api/` pins the shape; these pin the answers. See "Stability" in the
/// DocC catalog.
@Suite("Public contract: what 1.0.0 promises about behaviour")
struct PublicContractTests {

    static let party = RelyingParty(id: "example.com", name: "Example", origins: ["https://example.com"])
    static let user = UserEntity(id: [1], name: "ada", displayName: "Ada")

    /// A consumer's switch over the algorithms, written as the Stability article advises. It must
    /// compile with `@unknown default` (a minor release may add a case) and name every case today.
    static func describe(_ algorithm: COSEPublicKey.Algorithm) -> String {
        switch algorithm {
        case .mldsa87: "ML-DSA-87"
        case .mldsa65: "ML-DSA-65"
        case .es384: "ES384"
        case .es256: "ES256"
        case .eddsa: "EdDSA"
        @unknown default: "unknown"
        }
    }

    @Test("a switch with `@unknown default` over the algorithms compiles, and names each case")
    func consumerSwitchCompilesBothWays() {
        #expect(COSEPublicKey.Algorithm.allCases.map(Self.describe)
            == ["ML-DSA-87", "ML-DSA-65", "ES384", "ES256", "EdDSA"])
    }

    @Test("the COSE identifiers are frozen")
    func identifiersAreFrozen() {
        #expect(COSEPublicKey.Algorithm.allCases.map(\.rawValue) == [-50, -49, -35, -7, -8])
    }

    @Test("the default offer is `.postQuantumFirst`, and it offers what this process can verify, in order")
    func defaultOfferIsPostQuantumFirst() {
        #expect(Self.party.algorithmOffer == .postQuantumFirst)
        let options = Self.party.registrationOptions(for: Self.user, challenge: Challenge([1]))
        #expect(options.algorithms == COSEPublicKey.Algorithm.preferenceOrder)
        #expect(Array(options.algorithms.suffix(3)) == [.es384, .es256, .eddsa])
    }

    @Test("`.classicalOnly` keeps the 0.4.0 offer: -35, -7, -8, on every platform")
    func classicalOnlyIsTheOldOffer() {
        let party = RelyingParty(
            id: "example.com", name: "Example", origins: ["https://example.com"], algorithmOffer: .classicalOnly
        )
        let options = party.registrationOptions(for: Self.user, challenge: Challenge([1]))
        #expect(options.algorithms.map(\.rawValue) == [-35, -7, -8])
    }

    @Test("an algorithm this package does not verify is refused by name, not read as another",
          arguments: [
              (Int64(-257), [UInt8]([0x39, 0x01, 0x00])),
              (Int64(-48), [UInt8]([0x38, 0x2F])),
              (Int64(-65_536), [UInt8]([0x39, 0xFF, 0xFF])),
          ])
    func unsupportedAlgorithmIsRefused(identifier: Int64, encoded: [UInt8]) {
        #expect(COSEPublicKey.Algorithm(rawValue: Int(identifier)) == nil)
        // {1: 3 (RSA), 3: <alg>}: refused for its algorithm, whatever else is missing.
        let key: [UInt8] = [0xA2, 0x01, 0x03, 0x03] + encoded
        #expect(throws: COSEPublicKey.Failure.unsupportedAlgorithm(identifier)) {
            try COSEPublicKey(key)
        }
    }

    @Test("bytes that are not a COSE key are refused, and never become a key")
    func garbageIsRefused() {
        for bytes in [[UInt8](), [0x00], [0xFF], [0xA0], [0x80]] {
            #expect(throws: (any Error).self) { try COSEPublicKey(bytes) }
        }
    }
}
