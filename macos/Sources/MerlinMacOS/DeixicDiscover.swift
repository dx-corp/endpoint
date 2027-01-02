#if DEIXIC_DISCOVER
import ArgumentParser
import Foundation

/// Link the same inventory readers as Endpoint, with only this command reachable.
@main
struct DeixicDiscover: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "deixic-discover",
        abstract: "List local AI tools or check Mac security settings. No enrollment or upload."
    )

    @Flag(help: "Print the Endpoint discovery report as JSON.")
    var json = false

    @Flag(help: "Check five Mac settings instead of reading AI configuration. macOS may contact Apple for updates.")
    var security = false

    @Flag(help: "Rank local AI configuration evidence, including bounded content checks.")
    var aiReview = false

    @Flag(help: "Print a shareable SVG with --ai-review.")
    var svg = false

    @Flag(help: "Read a Google Policy Troubleshooter v3 response array from stdin for local comparison.")
    var iamSnapshot = false

    func validate() throws {
        if iamSnapshot && !aiReview { throw ValidationError("--iam-snapshot requires --ai-review.") }
        if (aiReview && security) || (svg && (!aiReview || json)) {
            throw ValidationError("Choose --security or --ai-review. SVG requires --ai-review without --json.")
        }
    }

    private func checkMac() throws {
        struct Check: Encodable {
            let name: String
            let observed: String
            let result: String
            let next: String
        }
        var checks: [Check] = []
        func add(_ name: String, _ value: String, _ good: String, _ action: String) {
            let unknown = ["unknown", "unavailable", ""].contains(value)
            checks.append(Check(name: name, observed: value,
                                result: unknown ? "Unknown" : value == good ? "OK" : "Review",
                                next: unknown ? "Could not confirm. " + action : value == good ? "" : action))
        }
        func read(_ path: String, _ arguments: [String], _ parser: (String) -> String) -> String {
            guard let r = shellOut(path, arguments), r.status == 0 else { return "unavailable" }
            return parser(r.stdout + "\n" + r.stderr)
        }
        add("FileVault", read("/usr/bin/fdesetup", ["status"], parseFdesetup), "on",
            "Check Privacy & Security → FileVault.")
        add("Firewall", read("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"], parseFirewall), "enabled",
            "Check Network → Firewall.")
        add("Gatekeeper", read("/usr/sbin/spctl", ["--status"], parseSpctl), "enabled",
            "Review app security settings with your administrator.")
        add("System Integrity Protection", read("/usr/bin/csrutil", ["status"], parseCsrutil), "enabled",
            "Ask your administrator to review system integrity.")
        let updates = softwareUpdateSummary(cached: systemPendingUpdates()) {
            shellOut("/usr/sbin/softwareupdate", ["--list"], timeout: 15)
        }
        add("Software Update", updates, "none available", "Check General → Software Update.")
        if json {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            print(String(decoding: try encoder.encode(checks), as: UTF8.self))
        } else {
            print("Deixic  •  Mac security check")
            for c in checks { print("[\(c.result)] \(c.name) — \(c.observed)  \(c.next)") }
            print("Local snapshot only. Unknown checks need confirmation.")
        }
    }

    func run() throws {
        if security { return try checkMac() }
        guard let home = ProcessInfo.processInfo.environment["HOME"], home.hasPrefix("/"), home != "/" else {
            throw ValidationError("Set HOME to the absolute path of your home directory.")
        }
        let found = collectMacAgentDiscovery(
            homes: [home], systemBins: ["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin"]
        )
        if aiReview {
            let clients = found.clis.map(\.name) + found.apps.map(\.name)
            let snapshot = iamSnapshot ? try IAMReview.read() : []
            let report = AIReviewReport(home: home, snapshot: snapshot, clients: clients, servers: found.servers,
                                     assets: found.assets, partial: !found.coverage.isEmpty)
            if json {
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
                print(String(decoding: try encoder.encode(report), as: UTF8.self))
            } else {
                print(svg ? report.graphic : report.summary)
            }
            return
        }
        if json {
            let report = DiscoverCommand.Report(
                agentCLIs: found.clis, agentApps: found.apps, mcpServers: found.servers,
                agentAssets: found.assets, aiLocationCoverage: found.coverage
            )
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            print(String(decoding: try encoder.encode(report), as: UTF8.self))
            return
        }

        // Quote untrusted local labels before writing them to a terminal.
        func label(_ value: String) -> String { String(reflecting: value) }
        print("Deixic  •  AI tools on this Mac")
        print("Current user · local configuration · no upload")
        let tools = Set(found.clis.map(\.name) + found.apps.map(\.name)).sorted()
        if !tools.isEmpty { print("Apps and CLIs: " + tools.joined(separator: ", ")) }
        print("\nMCP server configurations: \(found.servers.count)")
        for server in found.servers {
            let target = server.host.isEmpty ? server.package : server.host
            let detail = target.isEmpty ? "" : "  " + label(target)
            print("  \(server.client)  \(label(server.name))  \(server.transport)\(detail)  [\(server.source)]")
        }
        let groups = Dictionary(grouping: found.assets, by: \.kind)
        for kind in groups.keys.sorted() {
            let rows = groups[kind] ?? []
            print("\n\(kind) entries: \(rows.count)")
            let clients = Dictionary(grouping: rows, by: \.client)
            for client in clients.keys.sorted() {
                print("  \(client): \(clients[client]?.count ?? 0)")
            }
        }
        if !found.coverage.isEmpty {
            print("\nPartial results. Counts may be low.")
            for row in found.coverage { print("  \(row.source) \(row.state) \(row.reason)") }
        }
        print("\nUse --json for individual names and sources. Configuration does not prove use.")
    }
}
#endif
