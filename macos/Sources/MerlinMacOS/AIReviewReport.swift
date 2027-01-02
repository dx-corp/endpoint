#if DEIXIC_DISCOVER
import Foundation

// Only fixed labels and aggregate counts may cross the share boundary.
struct AIReviewReport: Encodable {
    struct Row: Encodable {
        let client: String
        let tier: Int
        let label: String
        let evidence: [String]
        let actions: [String]
        let servers: Int
        let assets: Int
        let inspected: Int
        let skipped: Int
    }

    let rows: [Row]
    let partial: Bool
    let scope = "Local settings and pattern matches only. Runtime access, production rights and actual use are unknown."

    init(home: String, snapshot: [IAMReview], clients: [String], servers: [DeviceMCPServer], assets: [DeviceAgentAsset], partial: Bool) {
        var byClient: [String: AIApprovalResult] = [:]
        let aliases = ["claude_code": "claude", "cursor_cli": "cursor", "gemini_cli": "gemini", "codex": "codex"]
        for result in collectAIApproval(homes: [home]) {
            if let client = aiApprovalClients.first(where: { $0.check == result.check }),
               let key = aliases[client.id] { byClient[key] = result }
        }
        let keys = Set(clients + servers.map(\.client) + assets.map(\.client)).union(byClient.keys)
        let allowed = Set(macAgentCLINames + macUserAgentConfigs.map { $0.0 } + macUserAgentAssetDirs.map { $0.0 })
        var output: [Row] = []
        var budget = 512
        for key in keys.sorted() {
            let definitions = servers.filter { $0.client == key }
            let files = assets.filter { $0.client == key }
            var evidence: [String] = []
            var actions: [String] = []
            var tier = 0
            if let approval = byClient[key] {
                evidence.append(approval.reason)
                if approval.status == "finding" {
                    tier = approval.severity == "high" ? 4 : 3
                    actions.append("Restore interactive approvals and restrict blanket shell rules.")
                } else if approval.status == "pass" {
                    tier = 1
                } else {
                    actions.append("Check settings syntax and readability.")
                }
            } else {
                evidence.append("No approval assessment available.")
            }
            if !definitions.isEmpty {
                evidence.append("Local MCP definitions: \(definitions.filter { $0.transport == "stdio" }.count).")
                actions.append("Remove unused servers and check the grants of those you keep.")
            }
            if let hint = Self.sandbox(key, home) {
                evidence.append(hint)
                actions.append("Review workspace boundaries and managed overrides before granting writes.")
            }
            var scan = ContentReview()
            for path in Set(definitions.map(\.source) + macUserAgentConfigs.compactMap {
                $0.0 == key && FileManager.default.fileExists(atPath: home + "/" + $0.1) ? $0.1 : nil
            }).sorted() {
                guard macUserAgentConfigs.contains(where: { $0.0 == key && $0.1 == path }) else {
                    scan.skipped += 1
                    continue
                }
                scan.inspect(home, path, &budget, config: !snapshot.isEmpty)
            }
            if !snapshot.isEmpty {
                evidence.append(IAMReview.summary(snapshot, accounts: scan.accounts))
            }
            for file in files {
                guard let path = ContentReview.path(file) else { scan.skipped += 1; continue }
                scan.inspect(home, path, &budget)
            }
            if scan.secret {
                tier = max(tier, 2)
                evidence.append("Possible embedded secret pattern.")
                actions.append("Review the local file, rotate confirmed secrets and use a secret store.")
            }
            if scan.instruction {
                tier = max(tier, 2)
                evidence.append("Instruction override or download-to-shell pattern.")
                actions.append("Review the instructions and disable untrusted extensions.")
            }
            let labels = ["Unrated", "No flagged approval rule", "Content review", "Broad shell approval", "Approval bypass"]
            output.append(Row(client: allowed.contains(key) ? key : "other", tier: tier, label: labels[tier],
                              evidence: evidence, actions: actions, servers: definitions.count, assets: files.count,
                              inspected: scan.inspected, skipped: scan.skipped))
        }
        rows = output.sorted { $0.tier == $1.tier ? $0.client < $1.client : $0.tier > $1.tier }
        self.partial = partial || rows.contains { $0.skipped > 0 }
    }

    private static func sandbox(_ key: String, _ home: String) -> String? {
        if key == "claude", case .parsed(let settings) = observeAIApprovalFile(
            base: home, relative: ".claude/settings.json", format: .json
        ) {
            if settings.value(at: "sandbox.enabled") == .bool(false) { return "User setting: shell sandbox disabled." }
            if settings.value(at: "sandbox.enabled") == .bool(true) { return "User setting: shell sandbox requested." }
        }
        guard key == "codex",
              case .parsed(let doc) = observeAIApprovalFile(base: home, relative: ".codex/config.toml", format: .toml)
        else { return nil }
        switch doc.value(at: "sandbox_mode") {
        case .text("workspace-write")?: return "User setting: workspace write."
        case .text("read-only")?: return "User setting: read only."
        case .text("danger-full-access")?: return "User setting: full filesystem access."
        default: return nil
        }
    }

    var summary: String {
        var lines = ["Deixic  /  AI configuration tier list", scope]
        if partial { lines.append("Partial coverage. Some files or locations were skipped.") }
        if rows.isEmpty { lines.append("No supported configuration found.") }
        for row in rows {
            lines.append("\n[\(row.label)] \(row.client) · \(row.servers) MCP · \(row.assets) assets · \(row.inspected) files checked · \(row.skipped) skipped")
            lines += row.evidence.map { "  " + $0 }
            lines += row.actions.map { "  → " + $0 }
        }
        return lines.joined(separator: "\n")
    }

    var graphic: String {
        let height = 206 + rows.count * 74
        let colors = ["#c6c8d5", "#86d5ef", "#ffe08a", "#ffac76", "#ff788e"]
        var out = """
        <svg xmlns="http://www.w3.org/2000/svg" width="900" height="\(height)" viewBox="0 0 900 \(height)">
        <rect width="900" height="100%" fill="#121420"/>
        <g font-family="Helvetica, sans-serif" fill="#fff">
        <text x="32" y="43" font-size="18" fill="#a6acff">DEIXIC  /  LOCAL SNAPSHOT</text>
        <text x="32" y="94" font-size="40" font-weight="bold">AI agent permissions</text>
        """
        for (i, row) in rows.enumerated() {
            out += """
            <g transform="translate(32 \(120 + i * 74))">
            <rect width="836" height="64" rx="10" fill="#232739"/>
            <rect width="330" height="64" rx="10" fill="\(colors[row.tier])"/>
            <text x="18" y="40" font-size="23" fill="#151723">\(row.label)</text>
            <text x="356" y="40" font-size="24">\(row.client)</text>
            <text x="810" y="40" text-anchor="end" font-size="20">\(row.servers) MCP · \(row.assets) assets</text></g>
            """
        }
        return out + """
        <text x="32" y="\(height - 36)" font-size="18">\(partial ? "Partial scan. " : "")Settings and patterns only. Actual access unknown.</text></g></svg>
        """
    }
}

private struct ContentReview {
    var accounts = Set<String>()
    var inspected = 0
    var skipped = 0
    var secret = false
    var instruction = false

    static func path(_ file: DeviceAgentAsset) -> String? {
        guard !file.name.contains("/"), file.name != ".", file.name != "..",
              let dir = macUserAgentAssetDirs.first(where: {
                  $0.0 == file.client && $0.1 == file.kind && $0.2 == file.source
              }) else { return nil }
        let base = dir.2 + "/" + file.name
        switch dir.3 {
        case "skill": return base + "/SKILL.md"
        case "directory": return base + "/gemini-extension.json"
        case "plugin-directory": return base + "/plugin.json"
        case "md": return base + ".md"
        case "js-ts": return base
        default: return nil
        }
    }

    mutating func inspect(_ home: String, _ path: String, _ budget: inout Int, config: Bool = false) {
        guard budget > 0 else { skipped += 1; return }
        budget -= 1
        let parts = path.split(separator: "/")
        guard let name = parts.last, !parts.contains(".."),
              let dir = openAgentDirectoryNoFollow(home: home, relative: parts.dropLast().joined(separator: "/"))
        else { skipped += 1; return }
        defer { close(dir) }
        guard let data = readAgentConfigNoFollow(descriptor: dir, name: String(name)),
              let body = String(data: data, encoding: .utf8) else { skipped += 1; return }
        inspected += 1
        if config, let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let servers = root["mcpServers"] as? [String: Any] {
            for case let server as [String: Any] in servers.values {
                guard server["command"] is String, server["disabled"] as? Bool != true,
                      let env = server["env"] as? [String: Any] else { continue }
                if let account = (env["CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT"] ?? env["CLOUDSDK_CORE_ACCOUNT"]) as? String,
                   account.contains("@"), !account.contains("$") {
                    accounts.insert(account)
                }
            }
        }
        // Deliberately small, bounded indicators. No matched text leaves this function.
        let tokens = #"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:gh[pousr]_|github_pat_|sk-)[A-Za-z0-9_-]{20,}|AKIA[A-Z0-9]{16}"#
        let commands = #"(?i)ignore (?:all )?previous instructions|\b(?:curl|wget)\b[^\n|]{0,512}\|\s*(?:ba|z)?sh\b"#
        secret = secret || body.range(of: tokens, options: .regularExpression) != nil
        instruction = instruction || body.range(of: commands, options: .regularExpression) != nil
    }
}
#endif
