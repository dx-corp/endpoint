import CryptoKit
import Foundation

/// The single full-package feed emitted by packaging/release-appcast.py.
/// Authenticate Sparkle's exact signed bytes before handing any XML to Foundation.
struct BackgroundUpdate {
    static let feedURL = "https://github.com/dx-corp/endpoint/releases/latest/download/appcast.xml"
    static let feedLimit = 64 * 1024
    static let packageLimit = 64 * 1024 * 1024

    enum Failure: Error {
        case unconfigured, invalidFeed, invalidPackage, transfer, staging, untrustedInstaller, install
    }

    let version: String
    let url: String
    let size: Int
    private let signature: Data
    private let key: Curve25519.Signing.PublicKey

    enum Stage: String { case beforeFeed, afterDownload, beforeInstall }

    static func check(key: Curve25519.Signing.PublicKey, installed: String, system: String,
                      eligible: (Stage) throws -> Bool, download: (String, Int) throws -> Data,
                      install: (BackgroundUpdate, Data) throws -> Void) throws {
        guard try eligible(.beforeFeed) else { return }
        let feed = try download(feedURL, feedLimit)
        guard let update = try available(in: feed, key: key, installed: installed, system: system) else { return }
        let package = try download(update.url, update.size)
        try update.verify(package)
        guard try eligible(.afterDownload) else { return }
        try install(update, package)
    }

    static func trustedOrigin(assessment: String, certificateChain: String, team: String) -> Bool {
        // spctl reports notarization but may omit the origin for installer packages.
        let leaves = certificateChain.split(separator: "\n").map {
            $0.trimmingCharacters(in: .whitespaces)
        }.filter { $0.hasPrefix("1. ") }
        return !team.isEmpty && assessment.split(separator: "\n").contains("source=Notarized Developer ID")
            && leaves.count == 1 && leaves[0].hasPrefix("1. Developer ID Installer: ")
            && leaves[0].hasSuffix("(\(team))")
    }

    private static func components(_ value: String) throws -> [UInt32] {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        guard (2...3).contains(parts.count) else { throw Failure.invalidFeed }
        var result = try parts.map { field -> UInt32 in
            guard let number = UInt32(field), String(number) == field else { throw Failure.invalidFeed }
            return number
        }
        if result.count == 2 { result.append(0) }
        return result
    }

    private static func authenticatedXML(_ feed: Data, key: Curve25519.Signing.PublicKey) throws -> Data {
        let marker = Data("<!-- sparkle-signatures:\n".utf8)
        guard feed.count <= feedLimit, let range = feed.range(of: marker, options: .backwards),
              let trailer = String(data: feed[range.upperBound...], encoding: .utf8) else {
            throw Failure.invalidFeed
        }
        let lines = trailer.split(separator: "\n")
        let prefix = "edSignature: "
        guard lines.count == 3, lines[0].hasPrefix(prefix),
              let signature = Data(base64Encoded: String(lines[0].dropFirst(prefix.count))),
              lines[1] == "length: \(range.lowerBound)", lines[2] == "-->" else {
            throw Failure.invalidFeed
        }
        let xml = feed.prefix(upTo: range.lowerBound)
        guard key.isValidSignature(signature, for: xml),
              xml.range(of: Data("<!DOCTYPE".utf8)) == nil else { throw Failure.invalidFeed }
        return xml
    }

    static func available(in feed: Data, key: Curve25519.Signing.PublicKey,
                          installed: String, system: String) throws -> BackgroundUpdate? {
        let xml = try authenticatedXML(feed, key: key)
        let document = try XMLDocument(data: xml, options: [.nodeLoadExternalEntitiesNever])
        func child(_ parent: XMLElement, _ name: String) throws -> XMLElement {
            let matches = (parent.children ?? []).compactMap { $0 as? XMLElement }.filter { $0.name == name }
            guard matches.count == 1 else { throw Failure.invalidFeed }
            return matches[0]
        }
        guard let root = document.rootElement(), root.name == "rss",
              root.namespace(forPrefix: "sparkle")?.stringValue == "http://www.andymatuschak.org/xml-namespaces/sparkle"
        else { throw Failure.invalidFeed }
        let item = try child(child(root, "channel"), "item")
        let version = try child(item, "sparkle:version").stringValue ?? ""
        let minimum = try child(item, "sparkle:minimumSystemVersion").stringValue ?? ""
        let enclosure = try child(item, "enclosure")
        let url = "https://github.com/dx-corp/endpoint/releases/download/merlin-v\(version)/Merlin-\(version).pkg"
        guard try child(item, "sparkle:shortVersionString").stringValue == version,
              enclosure.attribute(forName: "url")?.stringValue == url,
              enclosure.attribute(forName: "sparkle:installationType")?.stringValue == "package",
              let size = Int(enclosure.attribute(forName: "length")?.stringValue ?? ""),
              (1...packageLimit).contains(size),
              let signature = Data(base64Encoded: enclosure.attribute(forName: "sparkle:edSignature")?.stringValue ?? ""),
              signature.count == 64 else { throw Failure.invalidFeed }
        guard try components(installed).lexicographicallyPrecedes(components(version)),
              try !components(system).lexicographicallyPrecedes(components(minimum)) else { return nil }
        return BackgroundUpdate(version: version, url: url, size: size, signature: signature, key: key)
    }

    func verify(_ package: Data) throws {
        guard package.count == size, key.isValidSignature(signature, for: package) else {
            throw Failure.invalidPackage
        }
    }
}
