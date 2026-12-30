import CryptoKit
import Foundation
import Testing
@testable import MerlinMacOS

struct BackgroundUpdateTests {
    private let signer = Curve25519.Signing.PrivateKey()
    private let package = Data("local installer fixture".utf8)
    private let url = "https://github.com/dx-corp/endpoint/releases/download/merlin-v0.1.12/Merlin-0.1.12.pkg"

    private func feed(replacing: String = "", with replacement: String = "") throws -> Data {
        let signature = try signer.signature(for: package).base64EncodedString()
        let document = """
        <rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle"><channel><item>
        <sparkle:version>0.1.12</sparkle:version>
        <sparkle:shortVersionString>0.1.12</sparkle:shortVersionString>
        <sparkle:minimumSystemVersion>13.0</sparkle:minimumSystemVersion>
        <enclosure sparkle:edSignature="\(signature)" length="\(package.count)" url="\(url)" sparkle:installationType="package"/>
        </item></channel></rss>
        """
        let body = Data(document.replacingOccurrences(of: replacing, with: replacement).utf8)
        let signed = try signer.signature(for: body).base64EncodedString()
        return body + Data("<!-- sparkle-signatures:\nedSignature: \(signed)\nlength: \(body.count)\n-->\n".utf8)
    }

    @Test func newerSignedPackageWithoutLogin() throws {
        let xml = try feed()
        var requests: [String] = []
        var installed: [String] = []
        try BackgroundUpdate.check(key: signer.publicKey, installed: "0.1.9", system: "13.0.0",
                                   eligible: { true }, download: { request, limit in
            requests.append(request)
            if request == BackgroundUpdate.feedURL { return xml }
            #expect(limit == package.count)
            return package
        }, install: { update, data in
            #expect(data == package)
            installed.append(update.version)
        })
        #expect(requests == [BackgroundUpdate.feedURL, url])
        #expect(installed == ["0.1.12"])
    }

    @Test func skipsEqualOlderAndUnsupportedVersions() throws {
        let xml = try feed()
        for (installed, system) in [("0.1.12", "13.0"), ("0.1.13", "14.0"), ("0.1.9", "12.7.1")] {
            let update = try BackgroundUpdate.available(in: xml, key: signer.publicKey, installed: installed, system: system)
            #expect(update == nil)
        }
    }

    @Test func defersWhenAppOpenOrEligibilityChanges() throws {
        for openInitially in [true, false] {
            var eligible = !openInitially
            var requests = 0
            try BackgroundUpdate.check(key: signer.publicKey, installed: "0.1.10", system: "15.0",
                                       eligible: { eligible }, download: { request, _ in
                requests += 1
                if request == BackgroundUpdate.feedURL { return try feed() }
                eligible = false
                return package
            }, install: { _, _ in Issue.record("Unexpected install") })
            #expect(requests == (openInitially ? 0 : 2))
        }
    }

    @Test func rejectsBadFeedBeforePackageDownload() throws {
        let xml = try feed()
        var corrupt = xml
        corrupt[0] ^= 1
        for data in [corrupt, xml + Data("extra".utf8), try BackgroundUpdateTests().feed(),
                     try feed(replacing: url, with: "https://example.org/other.pkg"),
                     try feed(replacing: "0.1.12", with: "0.1.12-beta"),
                     try feed(replacing: "length=\"\(package.count)\"", with: "length=\"67108865\""),
                     try feed(replacing: "installationType=\"package\"", with: "installationType=\"application\"")] {
            #expect(throws: BackgroundUpdate.Failure.self) {
                try BackgroundUpdate.check(key: signer.publicKey, installed: "0.1.10", system: "14.0",
                                           eligible: { true }, download: { request, _ in
                    #expect(request == BackgroundUpdate.feedURL)
                    return data
                }, install: { _, _ in Issue.record("Unexpected install") })
            }
        }
    }

    @Test func failedTransferAndTamperedPackagesNeverReachInstaller() throws {
        let xml = try feed()
        for bytes in [nil, Data(package.dropLast()), Data(repeating: 0, count: package.count)] {
            #expect(throws: BackgroundUpdate.Failure.self) {
                try BackgroundUpdate.check(key: signer.publicKey, installed: "0.1.10", system: "14.0",
                                           eligible: { true }, download: { request, _ in
                    if request == BackgroundUpdate.feedURL { return xml }
                    guard let bytes else { throw BackgroundUpdate.Failure.transfer }
                    return bytes
                }, install: { _, _ in Issue.record("Unexpected install") })
            }
        }
    }

    @Test func requiresNotarizationAndOwnInstallerTeam() {
        let accepted = "Merlin.pkg: accepted\nsource=Notarized Developer ID\n"
        let chain = "   Certificate Chain:\n    1. Developer ID Installer: Example (TEAM123456)\n    2. Developer ID Certification Authority"
        #expect(BackgroundUpdate.trustedOrigin(assessment: accepted, certificateChain: chain, team: "TEAM123456"))
        #expect(!BackgroundUpdate.trustedOrigin(assessment: accepted, certificateChain: chain, team: "OTHER12345"))
        #expect(!BackgroundUpdate.trustedOrigin(assessment: accepted, certificateChain: "", team: "TEAM123456"))
        #expect(!BackgroundUpdate.trustedOrigin(assessment: "source=Developer ID", certificateChain: chain, team: "TEAM123456"))
    }
}
