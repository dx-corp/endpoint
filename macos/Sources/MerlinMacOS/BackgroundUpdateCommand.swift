#if !DEIXIC_DISCOVER
import ArgumentParser
import CryptoKit
import Darwin
import Foundation
import MerlinClientCore

/// Invoked once per launchd interval. No IPC, arguments, workspace credentials,
/// user defaults or network-supplied commands enter this install path.
struct BackgroundUpdateCommand: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "background-update",
        abstract: "Check for and install a signed Deixic Endpoint release when the menu app is closed."
    )

    private typealias Failure = BackgroundUpdate.Failure
    private static let base = "/Library/Application Support/Merlin"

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
                                   eligible: Self.eligible, download: Self.download) { update, bytes in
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
                guard Self.eligible() else { return }
                print("Installing Deixic Endpoint \(update.version)")
                guard shellOut("/usr/sbin/installer", ["-pkg", path, "-target", "/"], timeout: 900)?.status == 0,
                      Self.installedVersion() == update.version
                else { throw Failure.install }
                print("Installed Deixic Endpoint \(update.version)")
            }
        }
    }

    private static func eligible() -> Bool {
        var info = stat()
        guard lstat(base + "/disable-background-updates", &info) == -1, errno == ENOENT else { return false }
        let pids = allPids()
        return !pids.isEmpty
            && !pids.contains(where: { pidPath($0) == "/Applications/Deixic Endpoint.app/Contents/MacOS/MerlinEndpointApp" })
            && installedVersion() == merlinAgentVersion
    }

    private static func installedVersion() -> String? {
        guard let receipt = shellOut("/usr/sbin/pkgutil", ["--pkg-info-plist", "com.evalops.merlin.sensor"]),
              receipt.status == 0,
              let plist = try? PropertyListSerialization.propertyList(from: Data(receipt.stdout.utf8), format: nil)
                as? [String: Any] else { return nil }
        return plist["pkg-version"] as? String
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
