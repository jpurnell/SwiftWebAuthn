import Foundation
import Testing
@testable import SwiftWebAuthn

/// The PRF extension (WebAuthn Level 3, section 10.1.4): asking for it, and reading what came back.
///
/// **Oracles.** Member names (`prf`, `eval`, `first`, `second`, `enabled`, `results`) are the
/// spec's IDL. Base64url strings were computed by Python's `base64.urlsafe_b64encode` with the
/// padding stripped, never by this package's encoder. The 32-byte length is the spec's ("exactly
/// 32 bytes long"). The hardware result that justified this work (an iCloud Keychain passkey
/// returning stable 32-byte values) is recorded in CHANGELOG, 2026-12-23.
@Suite("PRF — the pseudo-random function extension")
struct PRFTests {

    static let party = RelyingParty(
        id: "example.com", name: "Example", origins: ["https://example.com"]
    )

    /// Bytes 0 through 31, and Python's base64url of them.
    static let bytes0to31 = Array(UInt8(0)...UInt8(31))
    static let bytes0to31Base64URL = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    /// Bytes 32 through 63, and Python's base64url of them.
    static let bytes32to63 = Array(UInt8(32)...UInt8(63))
    static let bytes32to63Base64URL = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"
    /// Bytes 0 through 30 (one short), and Python's base64url of them.
    static let bytes0to30Base64URL = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg"
    /// `"vault restricted v1"` in UTF-8, and Python's base64url of it.
    static let label = Array("vault restricted v1".utf8)
    static let labelBase64URL = "dmF1bHQgcmVzdHJpY3RlZCB2MQ"

    static func encoded(_ value: some Encodable) throws -> [String: Any] {
        let data = try JSONEncoder().encode(value)
        return try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    static func output(_ json: String) throws(PRFClientOutput.Failure) -> PRFClientOutput {
        try PRFClientOutput(clientExtensionResults: Array(json.utf8))
    }

    // MARK: - Asking: authentication

    @Test("request options without PRF carry no extensions member")
    func requestWithoutPRF() throws {
        let options = Self.party.authenticationOptions(challenge: Challenge([0xAA]), allowing: [[1]])
        #expect(options.prf == nil)
        #expect(try Self.encoded(options)["extensions"] == nil)
    }

    @Test("evaluatingPRF puts eval.first under extensions.prf, as base64url")
    func requestEvaluatesFirst() throws {
        let options = Self.party.authenticationOptions(challenge: Challenge([0xAA]), allowing: [[1]])
            .evaluatingPRF(PRFInput(first: Self.label))
        let json = try Self.encoded(options)
        let extensions = try #require(json["extensions"] as? [String: Any])
        let prf = try #require(extensions["prf"] as? [String: Any])
        let eval = try #require(prf["eval"] as? [String: Any])
        #expect(eval["first"] as? String == Self.labelBase64URL)
        #expect(eval["second"] == nil)
        #expect(prf.count == 1)
        #expect(extensions.count == 1)
    }

    @Test("a second input is carried when given")
    func requestEvaluatesSecond() throws {
        let options = Self.party.authenticationOptions(challenge: Challenge([0xAA]), allowing: [[1]])
            .evaluatingPRF(PRFInput(first: Self.label, second: Self.bytes0to31))
        let json = try Self.encoded(options)
        let eval = try #require(
            ((json["extensions"] as? [String: Any])?["prf"] as? [String: Any])?["eval"] as? [String: Any]
        )
        #expect(eval["first"] as? String == Self.labelBase64URL)
        #expect(eval["second"] as? String == Self.bytes0to31Base64URL)
    }

    @Test("evaluatingPRF changes nothing else about the options")
    func requestOtherwiseUnchanged() throws {
        let plain = Self.party.authenticationOptions(challenge: Challenge([0xAA]), allowing: [[1]])
        let withPRF = plain.evaluatingPRF(PRFInput(first: Self.label))
        #expect(withPRF.challenge == plain.challenge)
        #expect(withPRF.relyingPartyID == plain.relyingPartyID)
        #expect(withPRF.allowCredentials == plain.allowCredentials)
        #expect(withPRF.userVerification == plain.userVerification)
        #expect(withPRF.timeout == plain.timeout)
        #expect(withPRF.prf == PRFInput(first: Self.label))
        #expect(withPRF != plain)
    }

    // MARK: - Asking: registration

    @Test("creation options without PRF carry no extensions member")
    func creationWithoutPRF() throws {
        let options = Self.party.registrationOptions(
            for: UserEntity(id: [1], name: "ada", displayName: "Ada"), challenge: Challenge([0xAA])
        )
        #expect(options.requestsPRF == false)
        #expect(try Self.encoded(options)["extensions"] == nil)
    }

    @Test("requestingPRF asks with an empty prf member, as the spec's registration form")
    func creationRequestsPRF() throws {
        let plain = Self.party.registrationOptions(
            for: UserEntity(id: [1], name: "ada", displayName: "Ada"), challenge: Challenge([0xAA])
        )
        let options = plain.requestingPRF()
        let extensions = try #require(try Self.encoded(options)["extensions"] as? [String: Any])
        let prf = try #require(extensions["prf"] as? [String: Any])
        #expect(prf.isEmpty)
        #expect(options.requestsPRF)
        #expect(options != plain)
    }

    // MARK: - Reading what came back

    @Test("registration output: enabled, no results")
    func readsEnabled() throws {
        let output = try Self.output(#"{"prf":{"enabled":true}}"#)
        #expect(output.enabled == true)
        #expect(output.results == nil)
        #expect(try Self.output(#"{"prf":{"enabled":false}}"#).enabled == false)
    }

    @Test("authentication output: results.first decoded to 32 bytes")
    func readsFirst() throws {
        let output = try Self.output(#"{"prf":{"results":{"first":"\#(Self.bytes0to31Base64URL)"}}}"#)
        #expect(output.enabled == nil)
        #expect(output.results == PRFOutput(first: Self.bytes0to31, second: nil))
    }

    @Test("results.second is decoded when present")
    func readsSecond() throws {
        let output = try Self.output(
            #"{"prf":{"results":{"first":"\#(Self.bytes0to31Base64URL)","second":"\#(Self.bytes32to63Base64URL)"}}}"#
        )
        #expect(output.results?.first == Self.bytes0to31)
        #expect(output.results?.second == Self.bytes32to63)
    }

    @Test("no prf member, or an empty object, reads as nothing returned")
    func readsAbsent() throws {
        for json in [#"{}"#, #"{"credProps":{"rk":true}}"#] {
            let output = try Self.output(json)
            #expect(output.enabled == nil)
            #expect(output.results == nil)
            #expect(output.isEmpty)
        }
    }

    @Test("a value that is not 32 bytes is refused, and the refusal does not carry the value")
    func refusesWrongLength() {
        #expect(throws: PRFClientOutput.Failure.wrongLength(31)) {
            try Self.output(#"{"prf":{"results":{"first":"\#(Self.bytes0to30Base64URL)"}}}"#)
        }
        #expect(throws: PRFClientOutput.Failure.wrongLength(31)) {
            try Self.output(
                #"{"prf":{"results":{"first":"\#(Self.bytes0to31Base64URL)","second":"\#(Self.bytes0to30Base64URL)"}}}"#
            )
        }
    }

    @Test("malformed shapes are refused, not read as absent")
    func refusesMalformed() {
        let malformed = [
            #"not json"#,
            #"[]"#,
            #"{"prf":true}"#,
            #"{"prf":{"enabled":"yes"}}"#,
            #"{"prf":{"results":{}}}"#,
            #"{"prf":{"results":{"first":7}}}"#,
            #"{"prf":{"results":{"first":"not base64url!"}}}"#,
            #"{"prf":{"results":{"first":"\#(Self.bytes0to31Base64URL)","second":7}}}"#,
        ]
        for json in malformed {
            #expect(throws: PRFClientOutput.Failure.malformed, "\(json)") { try Self.output(json) }
        }
    }

    @Test("a PRF output never prints its bytes")
    func outputDescriptionHidesValue() {
        let output = PRFOutput(first: Self.bytes0to31, second: Self.bytes32to63)
        let text = String(describing: output) + String(reflecting: output)
        #expect(!text.contains("0, 1, 2"))
        #expect(!text.contains("32, 33, 34"))
        #expect(text.contains("redacted"))
    }

    @Test("PRF output length is the spec's 32 bytes")
    func lengthIsThirtyTwo() {
        #expect(PRFOutput.length == 32)
    }
}
