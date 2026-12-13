import Foundation
import Testing

/// The shipped bar (train policy 7.1, check T4): a tagged manifest resolves every dependency by a
/// released version. The rules are a function so that each can be shown to catch what it names,
/// and the real `Package.swift` is then held to them.
enum ManifestPolicy {

    /// One entry per rule broken, naming the rule and the offending line.
    static func violations(in manifest: String) -> [String] {
        var found: [String] = []
        for rawLine in manifest.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.hasPrefix("//") else { continue }
            let rules: [(name: String, hit: Bool)] = [
                ("branch dependency", line.contains("branch:")),
                ("revision dependency", line.contains("revision:")),
                ("local path dependency", line.contains(".package(path:")),
                ("exact version", line.contains("exact:")),
                ("upToNextMinor range", line.contains(".upToNextMinor")),
                ("0.x floor", line.contains(".package(url:") && line.range(of: #"from: "0\."#, options: .regularExpression) != nil),
                ("pre-release version", line.contains(".package(url:") && line.range(of: #""\d+\.\d+\.\d+-"#, options: .regularExpression) != nil),
                ("unsafe flags", line.contains("unsafeFlags")),
            ]
            for rule in rules where rule.hit { found.append("\(rule.name): \(line)") }
        }
        return found
    }

    /// Dependencies that are not `from:` a 1.x or later release, as the tagged manifest must have.
    static func urlDependencies(in manifest: String) -> [String] {
        manifest.split(whereSeparator: \.isNewline).map(String.init).filter {
            $0.contains(".package(url:") && !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//")
        }
    }

    static func packageManifest() throws -> String {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent("Package.swift"), encoding: .utf8)
    }
}

@Suite("Manifest policy: no branch, revision, path, exact, 0.x or pre-release dependency")
struct ManifestPolicyTests {

    @Test("each rule catches what it names", arguments: [
        (#".package(url: "https://example.com/a.git", branch: "main")"#, "branch dependency"),
        (#".package(url: "https://example.com/a.git", revision: "abc")"#, "revision dependency"),
        (#".package(path: "../A")"#, "local path dependency"),
        (#".package(url: "https://example.com/a.git", exact: "1.0.0")"#, "exact version"),
        (#".package(url: "https://example.com/a.git", .upToNextMinor(from: "0.3.0"))"#, "upToNextMinor range"),
        (#".package(url: "https://example.com/a.git", from: "0.11.0"),"#, "0.x floor"),
        (#".package(url: "https://example.com/a.git", from: "1.0.0-beta.4"),"#, "pre-release version"),
        (#"swiftSettings: [.unsafeFlags(["-Ounchecked"])]"#, "unsafe flags"),
    ])
    func ruleCatches(line: String, rule: String) {
        let found = ManifestPolicy.violations(in: line)
        #expect(found.contains { $0.hasPrefix(rule) }, "expected \(rule), got \(found)")
    }

    @Test("a comment that mentions a rule is not a violation")
    func commentsAreIgnored() {
        #expect(ManifestPolicy.violations(in: "// not branch: main, nor exact: 1.0.0") == [])
    }

    @Test("0.5.1's SwiftSigning and swift-identity lines would have failed")
    func theOldManifestFails() {
        let old = """
        .package(url: "https://github.com/jpurnell/SwiftSigning.git", .upToNextMinor(from: "0.3.0")),
        .package(url: "https://github.com/jpurnell/swift-identity.git", from: "0.11.0"),
        """
        #expect(ManifestPolicy.violations(in: old).count == 3)
    }

    @Test("this package's Package.swift breaks no rule")
    func thisManifestIsClean() throws {
        #expect(ManifestPolicy.violations(in: try ManifestPolicy.packageManifest()) == [])
    }

    @Test("every dependency is required from a release of 1.0.0 or later, and the two train packages by name")
    func dependenciesAreFromOnePointOh() throws {
        let manifest = try ManifestPolicy.packageManifest()
        let dependencies = ManifestPolicy.urlDependencies(in: manifest)
        #expect(dependencies.count == 5)
        for line in dependencies {
            #expect(line.contains(try Regex(#"from: "[1-9]\d*\.\d+\.\d+""#)), "\(line)")
        }
        #expect(dependencies.contains { $0.contains("SwiftSigning.git") && $0.contains(#"from: "1.0.0""#) })
        #expect(dependencies.contains { $0.contains("swift-identity.git") && $0.contains(#"from: "1.0.0""#) })
    }
}
