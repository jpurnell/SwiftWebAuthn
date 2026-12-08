import SwiftSigning
import SwiftSigningCrypto

/// Which ML-DSA parameter sets a relying party may offer and verify, strongest first.
///
/// A value, and passed in, so that both answers can be tested on one machine: the running
/// process gives only one of them. ``current`` is the real answer and is what every public entry
/// point uses.
///
/// It can only ever narrow what is verified. A value that claims a parameter set the process
/// does not have changes what is offered and nothing else: the verification underneath still
/// reports the algorithm as unavailable, and the ceremony still fails.
struct MLDSAAvailability: Sendable, Equatable {
    /// The verifiable ML-DSA algorithms, strongest first. Never a classical algorithm.
    let verifiable: [COSEPublicKey.Algorithm]

    /// Keeps the ML-DSA algorithms of a list, in the order given, each once.
    init(verifiable: [COSEPublicKey.Algorithm]) {
        var kept: [COSEPublicKey.Algorithm] = []
        for algorithm in verifiable where algorithm.signatureAlgorithm != nil && !kept.contains(algorithm) {
            kept.append(algorithm)
        }
        self.verifiable = kept
    }

    /// A process that cannot verify ML-DSA.
    static let none = MLDSAAvailability(verifiable: [])

    /// What this process can verify, asked of the library that does the verifying.
    ///
    /// Both parameter sets on an Apple operating system from version 26; both on an older one
    /// only if the application that was built turned on that library's backport; none otherwise.
    static var current: MLDSAAvailability {
        let verifiable = StandardFormatMLDSAVerifier.verifiableAlgorithms
        return MLDSAAvailability(
            verifiable: COSEPublicKey.Algorithm.mldsaStrongestFirst.filter { algorithm in
                algorithm.signatureAlgorithm.map(verifiable.contains) ?? false
            }
        )
    }
}

extension COSEPublicKey.Algorithm {
    /// The ML-DSA algorithms this package knows, strongest first.
    static let mldsaStrongestFirst: [COSEPublicKey.Algorithm] = [.mldsa87, .mldsa65]

    /// The name the verifying library gives this algorithm, or nil for a classical one.
    var signatureAlgorithm: SignatureAlgorithm? {
        switch self {
        case .mldsa87: .mldsa87
        case .mldsa65: .mldsa65
        case .es384, .es256, .eddsa: nil
        }
    }

    /// The length of the FIPS 204 public key, or nil for a classical algorithm.
    var mldsaPublicKeyLength: Int? {
        switch self {
        case .mldsa87: 2_592
        case .mldsa65: 1_952
        case .es384, .es256, .eddsa: nil
        }
    }

    /// The order to offer, given which ML-DSA parameter sets can be verified.
    static func preferenceOrder(_ availability: MLDSAAvailability) -> [COSEPublicKey.Algorithm] {
        availability.verifiable + classicalPreferenceOrder
    }
}
