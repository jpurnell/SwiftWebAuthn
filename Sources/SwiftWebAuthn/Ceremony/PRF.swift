import Foundation

/// The inputs a relying party asks the PRF extension to evaluate (WebAuthn Level 3,
/// section 10.1.4, `AuthenticationExtensionsPRFValues`).
///
/// The browser does not pass these bytes to the authenticator as they are: it hashes each one
/// as `SHA-256("WebAuthn PRF" || 0x00 || input)` first, so a relying party cannot choose the
/// authenticator's raw salt. Unpredictable inputs are what keep a PRF-derived key from being
/// computed by someone who can only satisfy user verification.
///
/// Attach one to request options with
/// ``PublicKeyCredentialRequestOptions/evaluatingPRF(_:)``.
public struct PRFInput: Sendable, Equatable {
    /// The input whose output arrives as `results.first`.
    public let first: [UInt8]
    /// An optional second input, evaluated in the same ceremony (used to rotate a key).
    public let second: [UInt8]?

    /// Creates PRF inputs.
    /// - Parameters:
    ///   - first: The input to evaluate.
    ///   - second: A second input to evaluate in the same ceremony, if any.
    public init(first: [UInt8], second: [UInt8]? = nil) {
        self.first = first
        self.second = second
    }
}

/// The values the PRF extension returned: 32 bytes per input.
///
/// > Important: **These bytes are not authenticated.** The browser returns them in the client
/// > extension results, beside the signed assertion and not inside it (the spec forbids
/// > authenticator outputs from carrying them in the clear). Never treat a PRF value as proof of
/// > anything. Use it only as key material, under an authenticated encryption that refuses a
/// > wrong key, and only after the assertion it arrived with has verified.
///
/// The description is redacted, so a PRF value cannot reach a log by being printed.
public struct PRFOutput: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {
    /// The length of every PRF output: "exactly 32 bytes long" (section 10.1.4).
    public static let length = 32

    /// The output for ``PRFInput/first``.
    public let first: [UInt8]
    /// The output for ``PRFInput/second``, when one was asked for.
    public let second: [UInt8]?

    /// Creates outputs from bytes already checked to be ``length`` long.
    init(first: [UInt8], second: [UInt8]?) {
        self.first = first
        self.second = second
    }

    /// `PRFOutput(redacted)`, with no byte of the value.
    public var description: String {
        "PRFOutput(redacted, \(second == nil ? "first" : "first and second"))"
    }

    /// The same as ``description``.
    public var debugDescription: String { description }
}

/// The PRF member of a credential's client extension results, as the browser reported it.
///
/// Read it from the JSON form of `getClientExtensionResults()` (or of `PublicKeyCredential`'s
/// `toJSON()`, member `clientExtensionResults`), where each output is base64url:
///
/// ```json
/// {"prf": {"enabled": true}}                          // registration
/// {"prf": {"results": {"first": "<base64url>"}}}      // authentication
/// ```
///
/// A missing `prf` member reads as nothing returned (``isEmpty``): the authenticator or the
/// browser does not support the extension. A `prf` member of the wrong shape is refused as
/// ``Failure/malformed`` rather than read as absent, so a broken client is not mistaken for an
/// unsupported one.
public struct PRFClientOutput: Sendable, Equatable {
    /// Why client extension results could not be read.
    ///
    /// No case carries the value, so a refusal can be logged.
    public enum Failure: Error, Equatable, Sendable {
        /// Not JSON, not an object, or a `prf` member of the wrong shape.
        case malformed
        /// An output decoded to this many bytes instead of ``PRFOutput/length``.
        case wrongLength(Int)
    }

    /// At registration: whether the PRF can be used with the new credential. Nil when not reported.
    public let enabled: Bool?
    /// At authentication: the evaluated outputs. Nil when none were returned.
    public let results: PRFOutput?

    /// Whether the browser returned no PRF information at all.
    public var isEmpty: Bool { enabled == nil && results == nil }

    /// Reads the PRF member of client extension results.
    /// - Parameter clientExtensionResults: The JSON object, as UTF-8.
    /// - Throws: ``Failure`` when the JSON or its `prf` member is not the spec's shape.
    public init(clientExtensionResults: [UInt8]) throws(Failure) {
        let root: Wire.Root
        do {
            root = try JSONDecoder().decode(Wire.Root.self, from: Data(clientExtensionResults))
        } catch {
            throw .malformed
        }
        self.enabled = root.prf?.enabled
        if let results = root.prf?.results {
            let first = try Self.output(results.first)
            let second = try results.second.map { (text: String) throws(Failure) -> [UInt8] in
                try Self.output(text)
            }
            self.results = PRFOutput(first: first, second: second)
        } else {
            self.results = nil
        }
    }

    /// The spec's JSON shape. Decoding is strict: a member of the wrong type is a refusal.
    private enum Wire {
        struct Root: Decodable { let prf: PRF? }
        struct PRF: Decodable {
            let enabled: Bool?
            let results: Results?
        }
        struct Results: Decodable {
            let first: String
            let second: String?
        }
    }

    /// Decodes one base64url output and checks its length.
    private static func output(_ text: String) throws(Failure) -> [UInt8] {
        let bytes: [UInt8]
        do {
            bytes = try Base64URL.decode(text)
        } catch {
            throw .malformed
        }
        guard bytes.count == PRFOutput.length else { throw .wrongLength(bytes.count) }
        return bytes
    }
}
