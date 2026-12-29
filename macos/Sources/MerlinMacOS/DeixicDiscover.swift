#if DEIXIC_DISCOVER
import ArgumentParser
import Foundation

/// Link the same inventory readers as Endpoint, with only this command reachable.
@main
struct DeixicDiscover: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "deixic-discover",
        abstract: "List locally configured AI tools for this user. No enrollment or upload."
    )

    @Flag(help: "Print the Endpoint discovery report as JSON.")
    var json = false

    func run() throws {
        guard let home = ProcessInfo.processInfo.environment["HOME"], home.hasPrefix("/"), home != "/" else {
            throw ValidationError("Set HOME to the absolute path of your home directory.")
        }
        let found = collectMacAgentDiscovery(
            homes: [home], systemBins: ["/usr/local/bin", "/opt/homebrew/bin", "/usr/bin"]
        )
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
