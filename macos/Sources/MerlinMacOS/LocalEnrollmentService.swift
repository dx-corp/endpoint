import Darwin
import Foundation
import MerlinClientCore

private final class LocalEnrollmentReply: @unchecked Sendable {
    private let lock = NSLock()
    private var reply: ((Bool) -> Void)?

    init(_ reply: @escaping (Bool) -> Void) { self.reply = reply }

    func finish(_ success: Bool) {
        let callback = lock.withLock { () -> ((Bool) -> Void)? in
            let callback = reply
            reply = nil
            return callback
        }
        callback?(success)
    }
}

private final class LocalEnrollmentProcess: @unchecked Sendable {
    private let lock = NSLock()
    private let process: Process

    init(_ process: Process) { self.process = process }

    func terminateIfRunning() {
        lock.withLock {
            if process.isRunning { process.terminate() }
        }
    }
}

/// Root-owned enrollment IPC. The status service remains a separate read-only boundary.
final class LocalEnrollmentService: NSObject, NSXPCListenerDelegate, MerlinLocalEnrollmentProtocol {
    private let requirement: String
    private let listener: NSXPCListener
    private let uninstallLock = NSLock()
    private var uninstallRequestActive = false

    static func make() throws -> LocalEnrollmentService {
        guard geteuid() == 0 else { throw LocalEnrollmentError.unavailable }
        let requirement = try LocalStatusPeerPolicy.requirement(
            teamID: LocalStatusPeerPolicy.ownTeamID(), identifier: LocalStatusPeerPolicy.appIdentifier)
        let listener = NSXPCListener(machServiceName: LocalStatusPeerPolicy.enrollmentServiceName)
        return LocalEnrollmentService(requirement: requirement, listener: listener)
    }

    private init(requirement: String, listener: NSXPCListener) {
        self.requirement = requirement
        self.listener = listener
        super.init()
        listener.delegate = self
    }

    func start() { listener.resume() }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface = NSXPCInterface(with: MerlinLocalEnrollmentProtocol.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func installConfiguration(_ data: Data, withReply reply: @escaping (Bool) -> Void) {
        guard LocalEnrollmentConfiguration.isValid(data), trustedHelper("/usr/local/sbin/merlin-configure") else {
            reply(false)
            return
        }
        runHelper(path: "/usr/local/sbin/merlin-configure", arguments: ["install-stdin"], input: data,
                  timeout: 30, reply: reply)
    }

    func removeEndpoint(withReply reply: @escaping (Bool) -> Void) {
        let launchctl = "/bin/launchctl"
        let uninstaller = "/usr/local/sbin/merlin-uninstall"
        guard FileManager.default.isExecutableFile(atPath: launchctl), trustedHelper(uninstaller) else {
            reply(false)
            return
        }
        let accepted = uninstallLock.withLock { () -> Bool in
            guard !uninstallRequestActive else { return false }
            uninstallRequestActive = true
            return true
        }
        guard accepted else { reply(false); return }
        runHelper(path: launchctl,
                  arguments: ["submit", "-l", "com.evalops.merlin.uninstall.\(UUID().uuidString.lowercased())",
                              "--", uninstaller, "--deferred"],
                  input: Data(), timeout: 10) { [weak self] started in
            if !started, let self {
                self.uninstallLock.withLock { self.uninstallRequestActive = false }
            }
            reply(started)
        }
    }

    private func trustedHelper(_ path: String) -> Bool {
        var information = stat()
        guard lstat(path, &information) == 0,
              information.st_uid == 0,
              information.st_mode & mode_t(S_IFMT) == mode_t(S_IFREG),
              information.st_mode & mode_t(S_IWGRP | S_IWOTH) == 0,
              information.st_mode & mode_t(S_IXUSR) != 0 else {
            return false
        }
        return true
    }

    private func runHelper(path: String, arguments: [String], input: Data, timeout: TimeInterval,
                           reply: @escaping (Bool) -> Void) {
        let response = LocalEnrollmentReply(reply)
        DispatchQueue.global(qos: .utility).async {
            let process = Process()
            let inputPipe = Pipe()
            process.executableURL = URL(fileURLWithPath: path)
            process.arguments = arguments
            process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
            process.standardInput = inputPipe
            process.standardOutput = FileHandle.nullDevice
            process.standardError = FileHandle.nullDevice
            do {
                try process.run()
                try inputPipe.fileHandleForWriting.write(contentsOf: input)
                try inputPipe.fileHandleForWriting.close()
            } catch {
                if process.isRunning { process.terminate() }
                response.finish(false)
                return
            }

            let helper = LocalEnrollmentProcess(process)
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) {
                helper.terminateIfRunning()
                response.finish(false)
            }
            process.waitUntilExit()
            response.finish(process.terminationStatus == 0)
        }
    }
}
