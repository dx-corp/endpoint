#if !DEIXIC_DISCOVER
import ArgumentParser
import CryptoKit
import Darwin
import Foundation
import MerlinClientCore
import OSLog

/// Invoked once per launchd interval. No IPC, arguments, workspace credentials,
/// user defaults or network-supplied commands enter this install path.
struct BackgroundUpdateCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "background-update",
        abstract: "Check for and install a signed Deixic Endpoint release when the menu app is closed."
    )

    private typealias Failure = BackgroundUpdate.Failure
    private static let base = "/Library/Application Support/Merlin"
    private static let log = Logger(subsystem: "com.evalops.merlin.update", category: "eligibility")

    func run() throws {
        guard geteuid() == 0,
              Bundle.main.bundleIdentifier == LocalStatusPeerPolicy.collectorIdentifier,
              Bundle.main.executablePath == Self.base + "/MerlinCollector.app/Contents/MacOS/merlin-macos",
              let encoded = Bundle.main.infoDictionary?["MerlinUpdatePublicKey"] as? String,
              let rawKey = Data(base64Encoded: encoded) else { throw Failure.unconfigured }
        let key = try Curve25519.Signing.PublicKey(rawRepresentation: rawKey)
        let team = try LocalStatusPeerPolicy.ownTeamID()
        let os = ProcessInfo.processInfo.operatingSystemVersion
        try BackgroundUpdate.check(key: key, installed: merlinAgentVersion,
                                   system: "\(os.majorVersion).\(os.minorVersion).\(os.patchVersion)",
                                   eligible: { try Self.eligible(at: $0) }, download: Self.download) { update, bytes in
            try Self.withPackage(bytes) { path in
                guard let signature = shellOut("/usr/sbin/pkgutil", ["--check-signature", path], timeout: 90),
                      signature.status == 0,
                      let assessment = shellOut("/usr/sbin/spctl", ["--assess", "--type", "install", "--verbose=2", path],
                                                timeout: 90),
                      assessment.status == 0,
                      BackgroundUpdate.trustedOrigin(assessment: assessment.stderr,
                                                     certificateChain: signature.stdout, team: team)
                else { throw Failure.untrustedInstaller }
                // A manual upgrade, removal or GUI launch may have won the race.
                guard try Self.eligible(at: .beforeInstall) else { return }
                print("Installing Deixic Endpoint \(update.version)")
                guard shellOut("/usr/sbin/installer", ["-pkg", path, "-target", "/"], timeout: 900)?.status == 0,
                      Self.installedVersion(stage: "afterInstall", attempt: 1) == update.version
                else { throw Failure.install }
                print("Installed Deixic Endpoint \(update.version)")
            }
        }
    }

    enum Eligibility: String {
        case ready, disabled, appRunning, receiptChanged
    }

    enum ProbeFailure: String, Error {
        case policyUnavailable, processesUnavailable, receiptUnavailable
    }

    // Only retry an inconclusive read. Recheck the entire decision so an
    // opt-out, GUI launch or competing upgrade during the delay still wins.
    static func eligible(at stage: BackgroundUpdate.Stage,
                         conditions: () throws -> Eligibility = readConditions,
                         receipt: () -> Result<String, ReceiptFailure> = readReceipt,
                         uptime: TimeInterval = ProcessInfo.processInfo.systemUptime,
                         pause: (TimeInterval) -> Void = { Thread.sleep(forTimeInterval: $0) }) throws -> Bool {
        func read(_ number: Int) throws -> Eligibility {
            let initial = try conditions()
            guard initial == .ready else { return initial }
            let version = installedVersion(stage: stage.rawValue, attempt: number, receipt: receipt)
            // A slow query must not leave a stale app or policy decision in
            // force when we hand off to Installer.
            if stage == .beforeInstall {
                let current = try conditions()
                guard current == .ready else { return current }
            }
            guard let version, !version.isEmpty else { throw ProbeFailure.receiptUnavailable }
            return version == merlinAgentVersion ? .ready : .receiptChanged
        }

        func attempt(_ number: Int) throws -> Bool {
            do {
                let state = try read(number)
                log.notice("\(stage.rawValue, privacy: .public) \(state.rawValue, privacy: .public)")
                return state == .ready
            } catch let failure as ProbeFailure {
                log.notice("\(stage.rawValue, privacy: .public) \(failure.rawValue, privacy: .public) attempt \(number)")
                throw failure
            }
        }

        do { return try attempt(1) }
        catch let first as ProbeFailure {
            pause(1)
            do { return try attempt(2) }
            catch ProbeFailure.receiptUnavailable where first == .receiptUnavailable && stage == .beforeFeed && uptime < 3600 {
                // The first hourly interval can overlap a busy login. Give it
                // one chance to settle, before fetching or staging anything.
                log.notice("beforeFeed receiptUnavailable startup retry in 60s")
                pause(60)
                return try attempt(3)
            }
        }
    }

    private static func readConditions() throws -> Eligibility {
        var info = stat()
        if lstat(base + "/disable-background-updates", &info) == 0 { return .disabled }
        guard errno == ENOENT else { throw ProbeFailure.policyUnavailable }
        let pids = allPids()
        guard !pids.isEmpty else { throw ProbeFailure.processesUnavailable }
        if pids.contains(where: { pidPath($0) == "/Applications/Deixic Endpoint.app/Contents/MacOS/MerlinEndpointApp" }) {
            return .appRunning
        }
        return .ready
    }

    // Only fixed reason names and numeric codes are safe to log publicly.
    enum ReceiptFailure: Error, Equatable {
        case launchFailed(Int), timedOut, signaled(Int32), nonzeroExit(Int32), invalidPlist, missingVersion
    }

    private static func readReceipt() -> Result<String, ReceiptFailure> {
        parseReceipt(shellOutResult("/usr/sbin/pkgutil", ["--pkg-info-plist", "com.evalops.merlin.sensor"], timeout: 15))
    }

    static func parseReceipt(_ result: ShellOutcome) -> Result<String, ReceiptFailure> {
        switch result {
        case .launchFailed(let code): return .failure(.launchFailed(code))
        case .timedOut: return .failure(.timedOut)
        case .completed(let status, let stdout, _, let signaled):
            if signaled { return .failure(.signaled(status)) }
            guard status == 0 else { return .failure(.nonzeroExit(status)) }
            guard let plist = try? PropertyListSerialization.propertyList(from: Data(stdout.utf8), format: nil)
                as? [String: Any] else { return .failure(.invalidPlist) }
            guard let version = plist["pkg-version"] as? String, !version.isEmpty else { return .failure(.missingVersion) }
            return .success(version)
        }
    }

    private static func installedVersion(stage: String, attempt: Int,
                                         receipt: () -> Result<String, ReceiptFailure> = readReceipt) -> String? {
        let start = DispatchTime.now().uptimeNanoseconds
        let result = receipt()
        let elapsedMS = (DispatchTime.now().uptimeNanoseconds - start) / 1_000_000
        let outcome: String
        switch result {
        case .success: outcome = "ok"
        case .failure(let failure): outcome = String(describing: failure)
        }
        log.notice("\(stage, privacy: .public) receipt attempt=\(attempt, privacy: .public) outcome=\(outcome, privacy: .public) elapsedMs=\(elapsedMS, privacy: .public)")
        return try? result.get()
    }

    // Use only the OS client with no curlrc. Bound the pipe as well as the
    // transfer, including on older curl versions and responses without a length.
    private static func download(_ url: String, limit: Int) throws -> Data {
        let task = Process()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
        task.arguments = ["-q", "--fail", "--silent", "--location", "--max-redirs", "5",
                          "--proto", "=https", "--proto-redir", "=https", "--max-time", "120",
                          "--max-filesize", String(limit), url]
        // Keep administrator-configured HTTPS routing only. Do not inherit
        // curl configuration, TLS trust overrides or the collector environment.
        task.environment = ProcessInfo.processInfo.environment.filter {
            ["https_proxy", "no_proxy"].contains($0.key.lowercased())
        }
        let pipe = Pipe()
        task.standardOutput = pipe
        try task.run()
        let reader = pipe.fileHandleForReading
        defer { try? reader.close() }
        var data = Data()
        while let chunk = try reader.read(upToCount: min(65536, limit + 1 - data.count)), !chunk.isEmpty {
            data.append(chunk)
            guard data.count <= limit else { throw Failure.transfer }
        }
        task.waitUntilExit()
        guard task.terminationStatus == 0 else { throw Failure.transfer }
        return data
    }

    private static func withPackage(_ bytes: Data, install: (String) throws -> Void) throws {
        var template = Array("/private/var/tmp/merlin-update.XXXXXX".utf8CString)
        guard mkdtemp(&template) != nil else { throw Failure.staging }
        let directory = String(decoding: template.dropLast().map { UInt8(bitPattern: $0) }, as: UTF8.self)
        defer { _ = rmdir(directory) }
        let path = directory + "/Merlin.pkg"
        let fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw Failure.staging }
        defer { _ = unlink(path) }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try file.write(contentsOf: bytes)
        try file.close()
        try install(path)
    }
}
#endif
