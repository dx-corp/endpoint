import Foundation
import Security

@objc public protocol MerlinLocalStatusProtocol {
    func readStatus(withReply reply: @escaping (Data?) -> Void)
}

@objc public protocol MerlinLocalEnrollmentProtocol {
    func installConfiguration(_ data: Data, withReply reply: @escaping (Bool) -> Void)
    func removeEndpoint(withReply reply: @escaping (Bool) -> Void)
}

public enum LocalStatusError: Error, Sendable {
    case unavailable, untrustedSignature, invalidResponse, timedOut
}

public enum LocalEnrollmentError: Error, Sendable {
    case unavailable, timedOut, invalidConfiguration, operationRejected
}

public enum LocalEnrollmentConfiguration {
    public static let syncURL = "https://merlin-sync.dx-corp.net"
    public static let maxEncodedBytes = 16 * 1024

    public static func isValid(_ data: Data) -> Bool {
        guard (1...maxEncodedBytes).contains(data.count),
              let object = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let values = object as? [String: Any],
              Set(values.keys) == ["SyncURL", "DeviceID", "DeviceToken", "PolicyPublicKeys"],
              let syncURL = values["SyncURL"] as? String, syncURL == Self.syncURL,
              let deviceID = values["DeviceID"] as? String, matches(deviceID, #"^dev_[0-9a-f]{24}$"#),
              let deviceToken = values["DeviceToken"] as? String, matches(deviceToken, #"^[0-9A-Fa-f]{64}$"#),
              let policyKeys = values["PolicyPublicKeys"] as? String,
              !policyKeys.isEmpty,
              policyKeys.split(separator: ",", omittingEmptySubsequences: false)
                .allSatisfy({ matches(String($0), #"^[0-9A-Fa-f]{64}$"#) }) else {
            return false
        }
        return true
    }

    private static func matches(_ value: String, _ pattern: String) -> Bool {
        value.range(of: pattern, options: .regularExpression) != nil
    }
}

/// Both sides pin the peer to their own actual signing team and its fixed identifier.
/// NSXPC enforces this requirement on the live peer/message; no PID lookup or
/// user-supplied assertion participates. Ad-hoc signatures have no trusted team.
public enum LocalStatusPeerPolicy {
    public static let serviceName = "com.evalops.merlin.status"
    public static let enrollmentServiceName = "com.evalops.merlin.enrollment"
    public static let appIdentifier = "com.merlin.agent"
    public static let collectorIdentifier = "com.evalops.merlin.collector"

    public static func requirement(teamID: String, identifier: String) throws -> String {
        guard teamID.count == 10, teamID.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }),
              [appIdentifier, collectorIdentifier].contains(identifier) else {
            throw LocalStatusError.untrustedSignature
        }
        return "anchor apple generic and certificate leaf[subject.OU] = \"\(teamID)\" and identifier \"\(identifier)\""
    }

    public static func ownTeamID() throws -> String {
        var code: SecCode?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code else { throw LocalStatusError.untrustedSignature }
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode else {
            throw LocalStatusError.untrustedSignature
        }
        var information: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let values = information as? [String: Any],
              let team = values[kSecCodeInfoTeamIdentifier as String] as? String else {
            throw LocalStatusError.untrustedSignature
        }
        return team
    }
}

/// One bounded request/connection. Timeout and invalidation cannot resume twice.
private final class LocalStatusRequest<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Value, any Error>?
    private var connection: NSXPCConnection?

    init(_ continuation: CheckedContinuation<Value, any Error>, connection: NSXPCConnection) {
        self.continuation = continuation
        self.connection = connection
    }

    func finish(_ result: Result<Value, any Error>) {
        let pending = lock.withLock { () -> (CheckedContinuation<Value, any Error>?, NSXPCConnection?) in
            let pending = (continuation, connection)
            continuation = nil
            connection = nil
            return pending
        }
        pending.1?.invalidate()
        pending.0?.resume(with: result)
    }
}

public struct LocalStatusClient: Sendable {
    public init() {}

    public func readStatus() async throws -> LocalDeviceStatus {
        let connection = try makeConnection()
        return try await withCheckedThrowingContinuation { continuation in
            let request = LocalStatusRequest(continuation, connection: connection)
            connection.interruptionHandler = { request.finish(.failure(LocalStatusError.unavailable)) }
            connection.invalidationHandler = { request.finish(.failure(LocalStatusError.unavailable)) }
            connection.resume()
            DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
                request.finish(.failure(LocalStatusError.timedOut))
            }
            guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in
                request.finish(.failure(LocalStatusError.unavailable))
            }) as? MerlinLocalStatusProtocol else {
                request.finish(.failure(LocalStatusError.unavailable))
                return
            }
            proxy.readStatus { data in
                guard let data else { request.finish(.failure(LocalStatusError.unavailable)); return }
                do { request.finish(.success(try LocalDeviceStatus.decode(data))) }
                catch { request.finish(.failure(LocalStatusError.invalidResponse)) }
            }
        }
    }

    private func makeConnection() throws -> NSXPCConnection {
        let requirement = try LocalStatusPeerPolicy.requirement(
            teamID: LocalStatusPeerPolicy.ownTeamID(), identifier: LocalStatusPeerPolicy.collectorIdentifier)
        let connection = NSXPCConnection(machServiceName: LocalStatusPeerPolicy.serviceName, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: MerlinLocalStatusProtocol.self)
        // Available since macOS 13.0; never fall back to unauthenticated IPC.
        connection.setCodeSigningRequirement(requirement)
        return connection
    }
}

public struct LocalEnrollmentClient: Sendable {
    public init() {}

    public func installConfiguration(_ data: Data) async throws {
        guard LocalEnrollmentConfiguration.isValid(data) else { throw LocalEnrollmentError.invalidConfiguration }
        let connection = try makeConnection()
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            let request = LocalStatusRequest(continuation, connection: connection)
            connection.interruptionHandler = { request.finish(.failure(LocalEnrollmentError.unavailable)) }
            connection.invalidationHandler = { request.finish(.failure(LocalEnrollmentError.unavailable)) }
            connection.resume()
            DispatchQueue.global().asyncAfter(deadline: .now() + 30) {
                request.finish(.failure(LocalEnrollmentError.timedOut))
            }
            guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in
                request.finish(.failure(LocalEnrollmentError.unavailable))
            }) as? MerlinLocalEnrollmentProtocol else {
                request.finish(.failure(LocalEnrollmentError.unavailable))
                return
            }
            proxy.installConfiguration(data) { installed in
                request.finish(installed ? .success(()) : .failure(LocalEnrollmentError.operationRejected))
            }
        }
    }

    public func removeEndpoint() async throws {
        let connection = try makeConnection()
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            let request = LocalStatusRequest(continuation, connection: connection)
            connection.interruptionHandler = { request.finish(.failure(LocalEnrollmentError.unavailable)) }
            connection.invalidationHandler = { request.finish(.failure(LocalEnrollmentError.unavailable)) }
            connection.resume()
            DispatchQueue.global().asyncAfter(deadline: .now() + 10) {
                request.finish(.failure(LocalEnrollmentError.timedOut))
            }
            guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in
                request.finish(.failure(LocalEnrollmentError.unavailable))
            }) as? MerlinLocalEnrollmentProtocol else {
                request.finish(.failure(LocalEnrollmentError.unavailable))
                return
            }
            proxy.removeEndpoint { started in
                request.finish(started ? .success(()) : .failure(LocalEnrollmentError.operationRejected))
            }
        }
    }

    private func makeConnection() throws -> NSXPCConnection {
        let requirement = try LocalStatusPeerPolicy.requirement(
            teamID: LocalStatusPeerPolicy.ownTeamID(), identifier: LocalStatusPeerPolicy.collectorIdentifier)
        let connection = NSXPCConnection(machServiceName: LocalStatusPeerPolicy.enrollmentServiceName, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: MerlinLocalEnrollmentProtocol.self)
        connection.setCodeSigningRequirement(requirement)
        return connection
    }
}
