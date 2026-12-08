import Crypto
import Foundation
import SwiftSigning
import SwiftSigningCrypto

/// What a browser hands back at the end of a registration ceremony.
public struct RegistrationResponse: Sendable {
    /// The client data, exactly as the browser produced it.
    public let clientDataJSON: [UInt8]
    /// The attestation object.
    public let attestationObject: [UInt8]

    /// Wraps a ceremony's two byte strings.
    public init(clientDataJSON: [UInt8], attestationObject: [UInt8]) {
        self.clientDataJSON = clientDataJSON
        self.attestationObject = attestationObject
    }
}

/// A credential that passed registration, and everything a consumer must keep about it.
///
/// Never a secret — only a public key. Storing this is what makes later authentications
/// verifiable, and the counter and backup flags travel with it because their meaning is
/// entangled: see ``isBackedUp``.
public struct RegisteredCredential: Sendable, Equatable, Codable {
    /// The credential's identifier, echoed on every later assertion.
    public let id: [UInt8]
    /// The public key to verify those assertions against.
    public let publicKey: COSEPublicKey
    /// The signature counter at registration.
    public let signCount: UInt32
    /// Whether the credential may be synced to other devices.
    public let isBackupEligible: Bool
    /// Whether it currently is.
    ///
    /// **A backed-up credential may never increment its signature counter**, so counter
    /// regression is only evidence of cloning when this is `false`. Stored rather than derived
    /// because the consumer needs it at every later verification.
    public let isBackedUp: Bool
    /// Which model of authenticator made it. All zeroes for anonymous attestation.
    public let aaguid: [UInt8]
    /// The attestation format that was seen, recorded even when it was `none`.
    ///
    /// Kept so a deployment can find out later what its authenticators actually sent, which is
    /// the evidence any future decision about attestation would need.
    public let attestationFormat: String

    /// Rebuilds a stored credential.
    ///
    /// Public because a consumer persists this at registration and has to reconstruct it at
    /// every authentication afterwards — the type would be unusable if only this package could
    /// make one.
    public init(
        id: [UInt8],
        publicKey: COSEPublicKey,
        signCount: UInt32,
        isBackupEligible: Bool,
        isBackedUp: Bool,
        aaguid: [UInt8],
        attestationFormat: String
    ) {
        self.id = id
        self.publicKey = publicKey
        self.signCount = signCount
        self.isBackupEligible = isBackupEligible
        self.isBackedUp = isBackedUp
        self.aaguid = aaguid
        self.attestationFormat = attestationFormat
    }
}

/// What a browser hands back at the end of an authentication ceremony.
public struct AuthenticationResponse: Sendable {
    /// Which credential answered.
    public let credentialID: [UInt8]
    /// The client data, exactly as the browser produced it.
    public let clientDataJSON: [UInt8]
    /// The authenticator data that was signed.
    public let authenticatorData: [UInt8]
    /// The signature over that data and the client data hash.
    public let signature: [UInt8]
    /// The user handle, present when the credential is discoverable.
    public let userHandle: [UInt8]?

    /// Wraps a ceremony's parts.
    public init(
        credentialID: [UInt8],
        clientDataJSON: [UInt8],
        authenticatorData: [UInt8],
        signature: [UInt8],
        userHandle: [UInt8]?
    ) {
        self.credentialID = credentialID
        self.clientDataJSON = clientDataJSON
        self.authenticatorData = authenticatorData
        self.signature = signature
        self.userHandle = userHandle
    }
}

/// What to do about a signature counter that did not advance.
///
/// §7.2 calls a stalled counter "a signal that the authenticator may be cloned" and says the
/// relying party **SHOULD apply its own risk policy**. It does not say to refuse. So this package
/// does not decide on a deployment's behalf — it offers the three answers and defaults to the
/// careful one.
public enum SignatureCounterPolicy: Sendable, Equatable {
    /// Refuse a ceremony whose counter did not advance. **The default.**
    ///
    /// Chosen because the alternative is a bet. An authenticator reporting a non-zero counter is
    /// one that *keeps* a counter, and a regression there might still mean what the
    /// specification says it means.
    case refuseWhenStalled

    /// Refuse a stalled counter unless the credential reports itself backed up.
    ///
    /// The reading that a synced credential's counter is per-device and therefore meaningless.
    /// Plausible, and **unmeasured**: every platform authenticator seen so far reports zero from
    /// registration onward, which never reaches this branch. For a deployment that has met an
    /// authenticator which both syncs and counts, this is the setting that says so.
    case allowWhenBackedUp

    /// Never refuse; report it on ``VerifiedAuthentication/counterStalled`` instead.
    ///
    /// The most literal reading of "apply its own risk policy": the ceremony's cryptography is
    /// verified either way, and what a stalled counter is worth is the consumer's judgement.
    case report
}

/// The outcome of a verified authentication, and the state the consumer must write back.
public struct VerifiedAuthentication: Sendable, Equatable {
    /// The credential that answered.
    public let credentialID: [UInt8]
    /// The counter to store. **Persist this**, or the next verification compares against a stale
    /// value and the regression check stops meaning anything.
    public let newSignCount: UInt32
    /// Whether the person was identified rather than merely present.
    public let userVerified: Bool
    /// Whether the credential is now backed up.
    ///
    /// Returned because it **changes after registration** — a credential enrolled on one device
    /// becomes backed up the moment it syncs. Persist it.
    public let isBackedUp: Bool

    /// Whether the signature counter failed to advance.
    ///
    /// Reported on every verification, whatever ``SignatureCounterPolicy`` was in force, so a
    /// consumer can act on it even when this package was told not to refuse.
    ///
    /// False when **both** counters are zero: an authenticator that keeps no counter has not
    /// stalled, it has nothing to stall. That is the ordinary case on Apple hardware.
    public let counterStalled: Bool

    /// Builds an outcome.
    ///
    /// Public for the same reason ``RegisteredCredential/init(id:publicKey:signCount:isBackupEligible:isBackedUp:aaguid:attestationFormat:)``
    /// is: `PasskeyDirectory` requires a consumer to *handle* one of
    /// these, and a consumer that cannot construct one cannot write a test for the half of
    /// their directory that persists the counter. That half is the one the protocol's own
    /// documentation calls out as silently breakable — a directory that ignores `record` keeps
    /// looking like it works — so leaving it untestable outside this package was the wrong
    /// trade.
    ///
    /// - Parameters:
    ///   - credentialID: The credential that answered.
    ///   - newSignCount: The counter to store.
    ///   - userVerified: Whether the person was identified rather than merely present.
    ///   - isBackedUp: Whether the credential is now backed up.
    ///   - counterStalled: Whether the counter failed to advance.
    public init(
        credentialID: [UInt8],
        newSignCount: UInt32,
        userVerified: Bool,
        isBackedUp: Bool,
        counterStalled: Bool
    ) {
        self.credentialID = credentialID
        self.newSignCount = newSignCount
        self.userVerified = userVerified
        self.isBackedUp = isBackedUp
        self.counterStalled = counterStalled
    }
}

/// The server side of WebAuthn: one relying party, and the ceremonies it will verify.
///
/// ## What it does not do
///
/// It does not remember challenges (``Challenge``), does not mint sessions, and does not decide
/// what a verified user may then do. Those are the consumer's, and each one kept out of here is
/// a decision a deployment gets to make.
public struct RelyingParty: Sendable {

    /// Why a ceremony was refused.
    ///
    /// Every case is one clause of §7.1. A ceremony succeeds only when none of them applies.
    public enum Failure: Error, Equatable {
        /// The client data described a different ceremony.
        case wrongCeremonyType(expected: String, actual: String)
        /// The challenge was not the one issued.
        case challengeMismatch
        /// The ceremony ran at an origin this relying party does not accept.
        ///
        /// The clause that stops a look-alike domain registering keys against this account.
        case untrustedOrigin(String)
        /// The authenticator data was scoped to a different relying party.
        case relyingPartyMismatch
        /// Nobody was physically present.
        case userNotPresent
        /// Present, but not identified, where identification was required.
        case userNotVerified
        /// No credential, on the one ceremony whose purpose is to deliver one.
        case missingAttestedCredential
        /// An attestation statement that its format does not permit.
        case malformedAttestation
        /// The attestation signature did not verify, or could not be read.
        case attestationSignatureInvalid
        /// An attestation format this package cannot verify.
        ///
        /// Refused rather than accepted unchecked — the failure mode being an attestation that
        /// is trusted because it was not understood.
        case unsupportedAttestationFormat(String)
        /// The assertion answered with a credential other than the one being checked.
        case credentialMismatch
        /// The assertion signature did not verify, or could not be read.
        case assertionSignatureInvalid
        /// The signature counter did not advance on a credential that should increment it.
        ///
        /// Thrown when a stalled counter is refused, which depends on ``SignatureCounterPolicy``.
        ///
        /// The specification calls a stalled counter a signal that an authenticator may be
        /// cloned; it does not call it proof, and it leaves the response to the relying party.
        case signatureCounterRegressed(stored: UInt32, received: UInt32)
    }

    /// The relying party identifier — a domain the ceremony is scoped to.
    public let id: String
    /// A human-readable name, shown by the authenticator.
    public let name: String
    /// The origins a ceremony may run at.
    public let origins: Set<String>
    /// Which algorithms registration offers, and so which it accepts.
    public let algorithmOffer: AlgorithmOffer

    /// Which ML-DSA parameter sets this process can verify. The running process's answer,
    /// except in this package's own tests.
    let mldsa: MLDSAAvailability

    /// Which algorithms a relying party offers at registration.
    ///
    /// It decides new credentials only. A credential that is already stored is verified with
    /// its own algorithm whatever is offered, so changing this never locks anybody out.
    public enum AlgorithmOffer: Sendable, Equatable {
        /// ML-DSA-87 and ML-DSA-65 first, wherever this process can verify them, then ES384,
        /// ES256 and EdDSA. **The default.** Where the process cannot verify ML-DSA this is the
        /// same offer as ``classicalOnly``.
        case postQuantumFirst

        /// ES384, ES256 and EdDSA only: the offer of 0.4.0, whatever this process can verify.
        ///
        /// For a deployment that cannot yet take what an ML-DSA credential brings: a stored
        /// public key of up to 2,592 bytes, a signature of up to 4,627 bytes in every sign-in
        /// request, and a credential that only a process able to verify ML-DSA can check.
        case classicalOnly
    }

    /// Describes one relying party.
    ///
    /// - Parameters:
    ///   - id: The relying party identifier, a registrable domain.
    ///   - name: The name shown to the person.
    ///   - origins: Every origin permitted to run a ceremony. Compared exactly; a suffix match
    ///     would accept `example.com.evil.test`.
    ///   - algorithmOffer: Which algorithms registration offers. ML-DSA first by default; pass
    ///     ``AlgorithmOffer/classicalOnly`` to offer what 0.4.0 offered.
    public init(
        id: String, name: String, origins: Set<String>, algorithmOffer: AlgorithmOffer = .postQuantumFirst
    ) {
        self.init(id: id, name: name, origins: origins, algorithmOffer: algorithmOffer, mldsa: .current)
    }

    init(
        id: String, name: String, origins: Set<String>, algorithmOffer: AlgorithmOffer, mldsa: MLDSAAvailability
    ) {
        self.id = id
        self.name = name
        self.origins = origins
        self.algorithmOffer = algorithmOffer
        self.mldsa = mldsa
    }

    /// The algorithms registration offers, most preferred first, and the only ones it accepts.
    ///
    /// ``COSEPublicKey/Algorithm/preferenceOrder`` by default;
    /// ``COSEPublicKey/Algorithm/classicalPreferenceOrder`` for a relying party pinned to
    /// ``AlgorithmOffer/classicalOnly``, or where this process cannot verify ML-DSA.
    public var offeredAlgorithms: [COSEPublicKey.Algorithm] {
        switch algorithmOffer {
        case .postQuantumFirst: COSEPublicKey.Algorithm.preferenceOrder(mldsa)
        case .classicalOnly: COSEPublicKey.Algorithm.classicalPreferenceOrder
        }
    }

    /// How long a browser should wait for a ceremony, in milliseconds.
    ///
    /// Sixty seconds. Long enough to find a phone, short enough that an abandoned prompt does
    /// not keep a challenge alive indefinitely.
    public static let defaultTimeout = 60_000

    /// Builds the options for a registration ceremony.
    ///
    /// - Parameters:
    ///   - user: The person the credential is for.
    ///   - challenge: The challenge to be signed. **Remember it**; verification compares against
    ///     it and cannot know whether it has been used before.
    ///   - excluding: Credential identifiers this person already has, so an authenticator that
    ///     already holds one declines rather than silently enrolling a second.
    ///   - userVerification: How thoroughly the person must be identified. `required` by
    ///     default, matching ``verifyRegistration(_:expecting:requiringUserVerification:)``.
    ///   - attachment: Which kind of authenticator to accept. Unset by default, so a security
    ///     key or a phone is as welcome as the built-in sensor; pass ``AuthenticatorAttachment/platform``
    ///     to insist on the device in front of the person.
    /// - Returns: The options, encodable to the JSON form the browser expects.
    public func registrationOptions(
        for user: UserEntity,
        challenge: Challenge,
        excluding: [[UInt8]] = [],
        userVerification: UserVerificationRequirement = .required,
        attachment: AuthenticatorAttachment? = nil
    ) -> PublicKeyCredentialCreationOptions {
        PublicKeyCredentialCreationOptions(
            relyingParty: (id: id, name: name),
            user: user,
            challenge: challenge.bytes,
            // Derived from what the verifier accepts rather than listed again here. Offering an
            // algorithm this process cannot verify produces a credential nobody can sign in
            // with; offering fewer narrows what can enrol, silently.
            //
            // The order is the preference the authenticator is asked to honour, so it is the
            // stated one — strongest first — rather than the order the cases are declared in.
            algorithms: offeredAlgorithms,
            excludeCredentials: excluding.map(CredentialDescriptor.init),
            userVerification: userVerification,
            attachment: attachment,
            timeout: Self.defaultTimeout
        )
    }

    /// Builds the options for an authentication ceremony.
    ///
    /// - Parameters:
    ///   - challenge: The challenge to be signed.
    ///   - allowing: The credentials permitted to answer. Empty invites any discoverable
    ///     credential, which is what a login page with no username field wants.
    ///   - userVerification: How thoroughly the person must be identified.
    /// - Returns: The options, encodable to the JSON form the browser expects.
    public func authenticationOptions(
        challenge: Challenge,
        allowing: [[UInt8]],
        userVerification: UserVerificationRequirement = .required
    ) -> PublicKeyCredentialRequestOptions {
        PublicKeyCredentialRequestOptions(
            challenge: challenge.bytes,
            relyingPartyID: id,
            allowCredentials: allowing.map(CredentialDescriptor.init),
            userVerification: userVerification,
            timeout: Self.defaultTimeout
        )
    }

    /// Verifies a registration ceremony and returns the credential to store.
    ///
    /// - Parameters:
    ///   - response: What the browser returned.
    ///   - challenge: The challenge that was issued. **Single use is the caller's to enforce**;
    ///     this compares, and cannot know whether the value has been seen before.
    ///   - requiringUserVerification: Whether the person must have been identified rather than
    ///     merely present. Defaults to `true`, which is the safe default and what a platform
    ///     authenticator does anyway.
    /// - Returns: The credential, to be persisted.
    /// - Throws: ``RelyingParty/Failure``, or the parsing failure underneath it.
    public func verifyRegistration(
        _ response: RegistrationResponse,
        expecting challenge: Challenge,
        requiringUserVerification: Bool = true
    ) throws -> RegisteredCredential {
        let clientData = try CollectedClientData(response.clientDataJSON)

        guard clientData.type == "webauthn.create" else {
            throw Failure.wrongCeremonyType(expected: "webauthn.create", actual: clientData.type)
        }
        guard clientData.challenge == challenge.bytes else { throw Failure.challengeMismatch }
        // Exact membership, never a suffix test: `example.com.evil.test` ends with nothing
        // useful, and a prefix or suffix comparison here is the classic way this check is
        // written wrong.
        guard origins.contains(clientData.origin) else {
            throw Failure.untrustedOrigin(clientData.origin)
        }

        let attestation = try AttestationObject(response.attestationObject)
        let authenticatorData = attestation.authenticatorData

        guard authenticatorData.relyingPartyIDHash == Array(SHA256.hash(data: Data(id.utf8))) else {
            throw Failure.relyingPartyMismatch
        }
        guard authenticatorData.flags.userPresent else { throw Failure.userNotPresent }
        guard !requiringUserVerification || authenticatorData.flags.userVerified else {
            throw Failure.userNotVerified
        }
        guard let credential = authenticatorData.attestedCredential else {
            throw Failure.missingAttestedCredential
        }
        // Only what was offered. A client that returns an algorithm outside the offer has not
        // followed the ceremony, and for ML-DSA the difference matters: a key registered where
        // it cannot be verified, or where the deployment chose not to take it, is a credential
        // its owner can never use. The same error an unknown algorithm gets, because on this
        // relying party that is what it is.
        guard offeredAlgorithms.contains(credential.publicKey.algorithm) else {
            throw COSEPublicKey.Failure.unsupportedAlgorithm(Int64(credential.publicKey.algorithm.rawValue))
        }

        try verifyAttestation(
            attestation,
            credential: credential,
            clientDataHash: Array(SHA256.hash(data: Data(response.clientDataJSON)))
        )

        return RegisteredCredential(
            id: credential.credentialID,
            publicKey: credential.publicKey,
            signCount: authenticatorData.signCount,
            isBackupEligible: authenticatorData.flags.backupEligible,
            isBackedUp: authenticatorData.flags.isBackedUp,
            aaguid: credential.aaguid,
            attestationFormat: attestation.format
        )
    }

    /// Verifies an authentication ceremony.
    ///
    /// - Parameters:
    ///   - response: What the browser returned.
    ///   - challenge: The challenge that was issued. **Single use is the caller's to enforce.**
    ///   - credential: The stored credential this assertion claims to be from.
    ///   - requiringUserVerification: Whether the person must have been identified rather than
    ///     merely present. Defaults to `true`.
    ///   - counterPolicy: What a stalled signature counter means here. Defaults to
    ///     ``SignatureCounterPolicy/refuseWhenStalled``.
    /// - Returns: The outcome, carrying the counter and backup state to persist.
    /// - Throws: ``RelyingParty/Failure``, or the parsing failure underneath it.
    public func verifyAuthentication(
        _ response: AuthenticationResponse,
        expecting challenge: Challenge,
        against credential: RegisteredCredential,
        requiringUserVerification: Bool = true,
        counterPolicy: SignatureCounterPolicy = .refuseWhenStalled
    ) throws -> VerifiedAuthentication {
        // Checked first: everything below verifies against `credential`, and doing that work for
        // an assertion from a different credential would be answering a question nobody asked.
        guard response.credentialID == credential.id else { throw Failure.credentialMismatch }

        let clientData = try CollectedClientData(response.clientDataJSON)

        guard clientData.type == "webauthn.get" else {
            throw Failure.wrongCeremonyType(expected: "webauthn.get", actual: clientData.type)
        }
        guard clientData.challenge == challenge.bytes else { throw Failure.challengeMismatch }
        guard origins.contains(clientData.origin) else {
            throw Failure.untrustedOrigin(clientData.origin)
        }

        let authenticatorData = try AuthenticatorData(response.authenticatorData)

        guard authenticatorData.relyingPartyIDHash == Array(SHA256.hash(data: Data(id.utf8))) else {
            throw Failure.relyingPartyMismatch
        }
        guard authenticatorData.flags.userPresent else { throw Failure.userNotPresent }
        guard !requiringUserVerification || authenticatorData.flags.userVerified else {
            throw Failure.userNotVerified
        }

        // The signature covers the authenticator data as it arrived, concatenated with the hash
        // of the client data as it arrived. Both are the raw bytes for that reason.
        do {
            try verify(
                signature: response.signature,
                over: response.authenticatorData
                    + Array(SHA256.hash(data: Data(response.clientDataJSON))),
                with: credential.publicKey
            )
        } catch {
            // Re-labelled: the shared helper reports an attestation failure, and this is an
            // assertion. The distinction matters to whoever reads the log.
            throw Failure.assertionSignatureInvalid
        }

        let stalled = Self.counterStalled(
            received: authenticatorData.signCount, stored: credential.signCount
        )
        let backedUp = authenticatorData.flags.isBackedUp || credential.isBackedUp

        if stalled {
            switch counterPolicy {
            case .refuseWhenStalled:
                throw Failure.signatureCounterRegressed(
                    stored: credential.signCount, received: authenticatorData.signCount
                )
            case .allowWhenBackedUp where !backedUp:
                throw Failure.signatureCounterRegressed(
                    stored: credential.signCount, received: authenticatorData.signCount
                )
            case .allowWhenBackedUp, .report:
                break
            }
        }

        return VerifiedAuthentication(
            credentialID: credential.id,
            newSignCount: authenticatorData.signCount,
            userVerified: authenticatorData.flags.userVerified,
            isBackedUp: authenticatorData.flags.isBackedUp,
            counterStalled: stalled
        )
    }

    /// Whether a counter failed to advance, which is an observation rather than a verdict.
    ///
    /// Zero on both sides is an authenticator that keeps no counter. There is nothing to compare,
    /// so nothing has stalled — and calling it a stall would condemn every such device. This is
    /// the branch the Apple platform authenticator takes, at registration and ever afterwards.
    ///
    /// What to *do* about a stall is ``SignatureCounterPolicy``, and it is deliberately not
    /// decided here.
    private static func counterStalled(received: UInt32, stored: UInt32) -> Bool {
        if received == 0 && stored == 0 { return false }
        return received <= stored
    }

    /// Checks the attestation statement, as far as this package will believe one.
    ///
    /// `none` and self attestation only, for every algorithm. Self attestation with ML-DSA is
    /// defined by the same two texts as the rest: the `packed` format says the statement's
    /// `alg` is the credential key's algorithm and `sig` is over the authenticator data and the
    /// client data hash, and RFC 9964 says what a signature under -50 or -49 is. Anything else is refused by name rather than accepted
    /// unchecked, because an attestation trusted because it was not understood is worse than no
    /// attestation at all — §7 of the design proposal.
    private func verifyAttestation(
        _ attestation: AttestationObject,
        credential: AuthenticatorData.AttestedCredential,
        clientDataHash: [UInt8]
    ) throws {
        switch attestation.format {
        case "none":
            // The format asserts nothing, so a statement alongside it is a contradiction rather
            // than extra information.
            guard attestation.statement.isEmpty else { throw Failure.malformedAttestation }

        case "packed" where attestation.statement[.text("x5c")] == nil:
            // Self attestation: signed by the very key being registered, which proves the
            // authenticator holds the private half and nothing about what kind of device it is.
            guard case .negative(let algorithm)? = attestation.statement[.text("alg")],
                  case .bytes(let signature)? = attestation.statement[.text("sig")] else {
                throw Failure.malformedAttestation
            }
            guard Int(algorithm) == credential.publicKey.algorithm.rawValue else {
                throw Failure.malformedAttestation
            }
            try verify(
                signature: signature,
                over: attestation.rawAuthenticatorData + clientDataHash,
                with: credential.publicKey
            )

        default:
            // "packed" carrying an x5c arrives here too: a certificate chain this package does
            // not validate, and validating it partly would be worse than declining.
            throw Failure.unsupportedAttestationFormat(attestation.format)
        }
    }

    /// Verifies a signature against a registered key.
    ///
    /// A signature that cannot be *parsed* and one that does not verify are the same answer —
    /// this did not prove what it claimed — and distinguishing them in the error would tell an
    /// attacker which half of their guess was closer.
    ///
    /// For ML-DSA there is a third way to fail, and it is the same answer again: a process
    /// that cannot verify ML-DSA has not proved anything either. Nothing falls back to another
    /// algorithm.
    private func verify(signature: [UInt8], over data: [UInt8], with key: COSEPublicKey) throws {
        switch key.algorithm {
        case .mldsa87, .mldsa65:
            // The raw FIPS 204 signature under the empty context string, which is what RFC 9964
            // makes a COSE signature. The library is told the standard and not the context, so
            // there is no context string here to get wrong.
            guard mldsa.verifiable.contains(key.algorithm),
                  let algorithm = key.algorithm.signatureAlgorithm else {
                throw Failure.attestationSignatureInvalid
            }
            do {
                let publicKey = try StandardFormatMLDSAVerifier(algorithm: algorithm, publicKey: key.keyData)
                try publicKey.verify(signature, of: data, format: .cose)
            } catch {
                throw Failure.attestationSignatureInvalid
            }
        case .es384:
            // The signature is ASN.1 DER, as for ES256, and `isValidSignature(_:for:)` on a
            // P-384 key hashes the data with SHA-384: that pairing is what -35 means.
            do {
                let publicKey = try P384.Signing.PublicKey(x963Representation: key.keyData)
                let parsed = try P384.Signing.ECDSASignature(derRepresentation: Data(signature))
                guard publicKey.isValidSignature(parsed, for: Data(data)) else {
                    throw Failure.attestationSignatureInvalid
                }
            } catch {
                throw Failure.attestationSignatureInvalid
            }
        case .es256:
            do {
                let publicKey = try P256.Signing.PublicKey(x963Representation: key.keyData)
                let parsed = try P256.Signing.ECDSASignature(derRepresentation: Data(signature))
                guard publicKey.isValidSignature(parsed, for: Data(data)) else {
                    throw Failure.attestationSignatureInvalid
                }
            } catch {
                throw Failure.attestationSignatureInvalid
            }
        case .eddsa:
            do {
                let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: key.keyData)
                guard publicKey.isValidSignature(Data(signature), for: Data(data)) else {
                    throw Failure.attestationSignatureInvalid
                }
            } catch {
                throw Failure.attestationSignatureInvalid
            }
        }
    }
}
