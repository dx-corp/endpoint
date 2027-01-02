#if DEIXIC_DISCOVER
import Foundation
import ArgumentParser

/// Offline comparison only. Never treat an account hint as proof of a session.
/// No snapshot, principal or resource data is serialized into the report.
struct IAMReview: Decodable {
    struct Tuple: Decodable, Hashable {
        let principal: String
        let fullResourceName: String
        let permission: String
    }
    let accessTuple: Tuple
    let overallAccessState: String

    static func read() throws -> [IAMReview] {
        let cap = 4 << 20
        let data = FileHandle.standardInput.readData(ofLength: cap + 1)
        guard data.count <= cap, let items = try? JSONDecoder().decode([IAMReview].self, from: data),
              items.count <= 2048, items.allSatisfy({
                  $0.accessTuple.principal.contains("@") && $0.accessTuple.fullResourceName.hasPrefix("//")
                  && !$0.accessTuple.permission.isEmpty
              }) else {
            throw ValidationError("Expected at most 2048 IAM v3 results in a JSON array up to 4 MiB.")
        }
        return items
    }

    static func summary(_ snapshot: [IAMReview], accounts: Set<String>) -> String {
        let matches = snapshot.filter { accounts.contains($0.accessTuple.principal) }
        guard !matches.isEmpty else { return "IAM snapshot: no exact configured account match." }
        let groups = Dictionary(grouping: matches, by: \.accessTuple)
        var allowed = 0
        var denied = 0
        for group in groups.values {
            let states = Set(group.map(\.overallAccessState))
            if states == ["CAN_ACCESS"] { allowed += 1 }
            if states == ["CANNOT_ACCESS"] { denied += 1 }
        }
        return "IAM snapshot for configured accounts: \(allowed) granted, \(denied) denied, \(groups.count - allowed - denied) unresolved permission/resource pairs. Snapshot only. Agent authentication unverified."
    }
}
#endif
