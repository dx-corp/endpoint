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
                                   eligible: { _ in true }, download: { request, limit in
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
                                       eligible: { _ in eligible }, download: { request, _ in
                requests += 1
                if request == BackgroundUpdate.feedURL { return try feed() }
                eligible = false
                return package
            }, install: { _, _ in Issue.record("Unexpected install") })
            #expect(requests == (openInitially ? 0 : 2))
        }
    }

    @Test func fastReceiptHelperCompletionPreservesOutput() throws {
        for _ in 0..<10 {
            let result = try #require(shellOut("/bin/echo", ["example-version"]))
            #expect(result.status == 0)
            #expect(result.stdout == "example-version\n")
        }
    }

    @Test func receiptDiagnosticsDistinguishCommandAndDataFailures() throws {
        let parse = BackgroundUpdateCommand.parseReceipt
        let missing = shellOutResult("/nonexistent/merlin-pkgutil", [], timeout: 1)
        guard case .failure(.launchFailed) = parse(missing) else {
            Issue.record("Expected a launch error")
            return
        }
        #expect(parse(shellOutResult("/bin/sleep", ["3"], timeout: 0.1)) == .failure(.timedOut))
        #expect(parse(shellOutResult("/usr/bin/false", [], timeout: 5)) == .failure(.nonzeroExit(1)))
        let terminated = ShellOutcome.completed(status: 15, stdout: "", stderr: "", signaled: true)
        #expect(parse(terminated) == .failure(.signaled(15)))
        #expect(parse(.completed(status: 0, stdout: "<broken", stderr: "")) == .failure(.invalidPlist))
        for value in ["", "0.1.15"] {
            let data = try PropertyListSerialization.data(fromPropertyList: ["pkg-version": value], format: .xml, options: 0)
            let result = parse(.completed(status: 0, stdout: String(decoding: data, as: UTF8.self), stderr: ""))
            #expect(result == (value.isEmpty ? .failure(.missingVersion) : .success(value)))
        }
    }

    @Test func delayedStartupReadRecoversBeforeFetchingOnce() throws {
        var pauses: [TimeInterval] = []
        var reads = 0
        var requests: [String] = []
        var installs = 0
        try BackgroundUpdate.check(key: signer.publicKey, installed: "0.1.10", system: "15.0", eligible: { stage in
            try BackgroundUpdateCommand.eligible(at: stage, conditions: { .ready }, receipt: {
                reads += 1
                return reads <= 2 ? .failure(.timedOut) : .success(merlinAgentVersion)
            }, uptime: 660, pause: { seconds in
                #expect(requests.isEmpty)
                pauses.append(seconds)
            })
        }, download: { request, _ in
            requests.append(request)
            return request == BackgroundUpdate.feedURL ? try feed() : package
        }, install: { _, _ in installs += 1 })
        #expect(pauses == [1, 60])
        #expect(reads == 4)
        #expect(requests == [BackgroundUpdate.feedURL, url])
        #expect(installs == 1)
    }

    @Test func delayedRetryIsBoundedAndOnlyBeforeTheFirstHourlyCheck() {
        for stage in [BackgroundUpdate.Stage.beforeFeed, .afterDownload, .beforeInstall] {
            for uptime: TimeInterval in [660, 3600] {
                var pauses: [TimeInterval] = []
                var reads = 0
                #expect(throws: BackgroundUpdateCommand.ProbeFailure.receiptUnavailable) {
                    _ = try BackgroundUpdateCommand.eligible(at: stage, conditions: { .ready }, receipt: {
                        reads += 1
                        return .failure(.timedOut)
                    }, uptime: uptime, pause: { pauses.append($0) })
                }
                let delayed = stage == .beforeFeed && uptime < 3600
                #expect(pauses == (delayed ? [1, 60] : [1]))
                #expect(reads == (delayed ? 3 : 2))
            }
        }
    }

    @Test func mixedProbeFailuresDoNotTriggerStartupDelay() {
        var checks = 0
        var pauses: [TimeInterval] = []
        #expect(throws: BackgroundUpdateCommand.ProbeFailure.receiptUnavailable) {
            _ = try BackgroundUpdateCommand.eligible(at: .beforeFeed, conditions: {
                checks += 1
                if checks == 1 { throw BackgroundUpdateCommand.ProbeFailure.processesUnavailable }
                return .ready
            }, receipt: { .failure(.timedOut) }, uptime: 660, pause: { pauses.append($0) })
        }
        #expect(pauses == [1])
    }

    @Test func delayedRetryHonorsOptOutAppLaunchAndCompetingUpgrade() throws {
        for state in [BackgroundUpdateCommand.Eligibility.disabled, .appRunning, .ready] {
            var delayed = false
            var reads = 0
            let eligible = try BackgroundUpdateCommand.eligible(at: .beforeFeed, conditions: {
                delayed ? state : .ready
            }, receipt: {
                reads += 1
                return delayed ? .success("different") : .failure(.missingVersion)
            }, uptime: 660, pause: { delayed = $0 == 60 })
            #expect(delayed && !eligible)
            #expect(reads == (state == .ready ? 3 : 2))
        }
    }

    @Test func recoversMissingReceiptAfterDownloadWithoutRefetching() throws {
        var stages: [BackgroundUpdate.Stage] = []
        var requests: [String] = []
        var installs = 0
        try BackgroundUpdate.check(key: signer.publicKey, installed: "0.1.10", system: "15.0",
                                   eligible: { stage in
            try BackgroundUpdateCommand.eligible(at: stage, conditions: { .ready }, receipt: {
                stages.append(stage)
                return stages.count == 2 ? .failure(.missingVersion) : .success(merlinAgentVersion)
            }, pause: { _ in })
        }, download: { request, _ in
            requests.append(request)
            return request == BackgroundUpdate.feedURL ? try feed() : package
        }, install: { _, _ in installs += 1 })
        #expect(stages == [.beforeFeed, .afterDownload, .afterDownload])
        #expect(requests == [BackgroundUpdate.feedURL, url])
        #expect(installs == 1)
    }

    @Test func persistentReadFailureStopsTheRun() {
        for failure in [BackgroundUpdateCommand.ProbeFailure.policyUnavailable, .processesUnavailable] {
            var reads = 0
            #expect(throws: failure) {
                _ = try BackgroundUpdateCommand.eligible(at: .beforeInstall, conditions: {
                    reads += 1
                    throw failure
                }, pause: { _ in })
            }
            #expect(reads == 2)
        }
        var receipts = 0
        #expect(throws: BackgroundUpdateCommand.ProbeFailure.receiptUnavailable) {
            _ = try BackgroundUpdateCommand.eligible(at: .beforeInstall, conditions: { .ready }, receipt: {
                receipts += 1
                return .failure(.invalidPlist)
            }, pause: { _ in })
        }
        #expect(receipts == 2)
    }

    @Test func retryHonorsNewDeferralsAndNeverRetriesThem() throws {
        for state in [BackgroundUpdateCommand.Eligibility.ready, .disabled, .appRunning] {
            for transient in [true, false] {
                var reads = 0
                var retries = 0
                let eligible = try BackgroundUpdateCommand.eligible(at: .beforeInstall, conditions: {
                    if transient && retries == 0 { return .ready }
                    return state
                }, receipt: {
                    reads += 1
                    return transient && retries == 0 ? .failure(.timedOut) : .success("different")
                }, pause: { _ in retries += 1 })
                #expect(!eligible)
                #expect(retries == (transient ? 1 : 0))
                #expect(reads == retries + (state == .ready ? 1 : 0))
            }
        }
    }

    @Test func lateOptOutOrAppLaunchDuringReceiptReadStopsInstaller() throws {
        for state in [BackgroundUpdateCommand.Eligibility.disabled, .appRunning] {
            var current = BackgroundUpdateCommand.Eligibility.ready
            let eligible = try BackgroundUpdateCommand.eligible(at: .beforeInstall, conditions: { current }, receipt: {
                current = state
                return .success(merlinAgentVersion)
            }, pause: { _ in Issue.record("A deliberate deferral should not retry") })
            #expect(!eligible)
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
                                           eligible: { _ in true }, download: { request, _ in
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
                                           eligible: { _ in true }, download: { request, _ in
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
