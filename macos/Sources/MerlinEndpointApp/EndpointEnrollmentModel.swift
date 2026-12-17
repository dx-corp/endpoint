import AppKit
import Combine
import Foundation
import MerlinClientCore

enum EndpointEnrollmentState: Equatable {
    case waitingForLink, ready, enrolling, installing, configurationRetry, configured, uncertain, removing
}

enum EndpointEnrollmentError: Error {
    case invalidLink, invalidDeviceName, expiredOrRevoked, rejected, unavailable, invalidResponse
}

struct EndpointEnrollmentResponse: Decodable, Sendable {
    let deviceID: String
    let deviceToken: String
    let syncURL: String
    let policyPublicKeys: [String]

    private enum CodingKeys: String, CodingKey {
        case deviceID = "device_id"
        case deviceToken = "device_token"
        case syncURL = "sync_url"
        case policyPublicKeys = "policy_public_keys"
    }

    static func decode(_ data: Data) throws -> Self {
        try JSONDecoder().decode(Self.self, from: data)
    }

    func configurationData() throws -> Data {
        guard deviceID.range(of: #"^dev_[0-9a-f]{24}$"#, options: .regularExpression) != nil,
              deviceToken.range(of: #"^[0-9A-Fa-f]{64}$"#, options: .regularExpression) != nil,
              syncURL == LocalEnrollmentConfiguration.syncURL,
              !policyPublicKeys.isEmpty,
              policyPublicKeys.allSatisfy({ $0.range(of: #"^[0-9A-Fa-f]{64}$"#, options: .regularExpression) != nil }) else {
            throw EndpointEnrollmentError.invalidResponse
        }
        let values: [String: String] = [
            "SyncURL": syncURL,
            "DeviceID": deviceID,
            "DeviceToken": deviceToken,
            "PolicyPublicKeys": policyPublicKeys.joined(separator: ","),
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: values, format: .binary, options: 0)
        guard LocalEnrollmentConfiguration.isValid(data) else { throw EndpointEnrollmentError.invalidResponse }
        return data
    }
}

private struct EndpointEnrollmentRequest: Encodable, Sendable {
    let enrollmentToken: String
    let name: String
    let host: String
    let platform: String
}

private final class EndpointEnrollmentRedirectPolicy: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

private struct EndpointEnrollmentAPIClient: Sendable {
    private let session: URLSession
    private let redirectPolicy: EndpointEnrollmentRedirectPolicy

    init() {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 15
        configuration.timeoutIntervalForResource = 30
        configuration.httpCookieStorage = nil
        configuration.urlCache = nil
        configuration.httpShouldSetCookies = false
        let redirectPolicy = EndpointEnrollmentRedirectPolicy()
        self.redirectPolicy = redirectPolicy
        session = URLSession(configuration: configuration, delegate: redirectPolicy, delegateQueue: nil)
    }

    func enroll(token: String, deviceName: String) async throws -> EndpointEnrollmentResponse {
        var request = URLRequest(url: URL(string: "https://merlin-sync.dx-corp.net/v1/enroll")!)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        let encoder = JSONEncoder()
        encoder.keyEncodingStrategy = .convertToSnakeCase
        request.httpBody = try encoder.encode(EndpointEnrollmentRequest(
            enrollmentToken: token, name: deviceName, host: deviceName,
            platform: "macos"))
        do {
            let (data, response) = try await session.data(for: request)
            guard let response = response as? HTTPURLResponse,
                  response.url?.host == "merlin-sync.dx-corp.net" else {
                throw EndpointEnrollmentError.invalidResponse
            }
            switch response.statusCode {
            case 201:
                do {
                    guard data.count <= 64 * 1024 else { throw EndpointEnrollmentError.invalidResponse }
                    let result = try EndpointEnrollmentResponse.decode(data)
                    _ = try result.configurationData()
                    return result
                } catch {
                    throw EndpointEnrollmentError.invalidResponse
                }
            case 400:
                throw EndpointEnrollmentError.rejected
            case 401:
                throw EndpointEnrollmentError.expiredOrRevoked
            default:
                throw EndpointEnrollmentError.unavailable
            }
        } catch let error as EndpointEnrollmentError {
            throw error
        } catch {
            throw EndpointEnrollmentError.unavailable
        }
    }
}

@MainActor
final class EndpointEnrollmentModel: ObservableObject {
    @Published var deviceName = Host.current().localizedName ?? ProcessInfo.processInfo.hostName
    @Published private(set) var state: EndpointEnrollmentState = .waitingForLink
    @Published private(set) var message: String?
    @Published private(set) var errorMessage: String?

    private var enrollmentToken: String?
    private var pendingConfiguration: Data?
    private let enroll: @Sendable (String, String) async throws -> EndpointEnrollmentResponse
    private let installConfiguration: @Sendable (Data) async throws -> Void
    private let removeEndpoint: @Sendable () async throws -> Void
    private let terminateApp: @MainActor () -> Void

    init(
        enroll: @escaping @Sendable (String, String) async throws -> EndpointEnrollmentResponse = { token, name in
            try await EndpointEnrollmentAPIClient().enroll(token: token, deviceName: name)
        },
        installConfiguration: @escaping @Sendable (Data) async throws -> Void = { data in
            try await LocalEnrollmentClient().installConfiguration(data)
        },
        removeEndpoint: @escaping @Sendable () async throws -> Void = {
            try await LocalEnrollmentClient().removeEndpoint()
        },
        terminateApp: @escaping @MainActor () -> Void = { NSApp.terminate(nil) }
    ) {
        self.enroll = enroll
        self.installConfiguration = installConfiguration
        self.removeEndpoint = removeEndpoint
        self.terminateApp = terminateApp
    }

    var canEnroll: Bool {
        state == .ready && isValidDeviceName(deviceName)
    }

    func receive(_ url: URL) {
        guard let token = enrollmentToken(from: url) else {
            errorMessage = "Open the enrollment link from your workspace Devices page."
            message = nil
            state = .waitingForLink
            return
        }
        enrollmentToken = token
        state = .ready
        message = "This link already includes a short-lived code. You do not need to copy it."
        errorMessage = nil
    }

    func beginEnrollment() async {
        guard state == .ready, let token = enrollmentToken else { return }
        guard isValidDeviceName(deviceName) else {
            errorMessage = "Enter a name for this Mac."
            return
        }
        state = .enrolling
        errorMessage = nil
        message = "Connecting this Mac to the workspace…"
        do {
            let response = try await enroll(token, deviceName.trimmingCharacters(in: .whitespacesAndNewlines))
            let configuration: Data
            do {
                configuration = try response.configurationData()
            } catch {
                enrollmentToken = nil
                state = .uncertain
                message = nil
                errorMessage = "The workspace may have added this Mac, but its configuration could not be safely applied. Check Devices before starting again."
                return
            }
            enrollmentToken = nil
            pendingConfiguration = configuration
            state = .installing
            message = "Securing this Mac’s device configuration…"
            do {
                try await installConfiguration(configuration)
                pendingConfiguration = nil
                state = .configured
                message = "Deixic Endpoint is configured. The Devices page will show the first check-in and posture report."
                errorMessage = nil
            } catch {
                state = .configurationRetry
                message = nil
                errorMessage = "The workspace added this Mac, but local setup did not finish. Retry configuration while this window stays open."
            }
        } catch let error as EndpointEnrollmentError {
            switch error {
            case .expiredOrRevoked:
                enrollmentToken = nil
                state = .waitingForLink
                errorMessage = "This enrollment link expired or was revoked. Create a new link from Devices."
            case .rejected:
                state = .ready
                errorMessage = "The workspace rejected this enrollment request. Check the email and Mac name."
            case .invalidResponse:
                enrollmentToken = nil
                state = .uncertain
                errorMessage = "The workspace may have added this Mac, but its response could not be safely applied. Check Devices before starting again."
            case .invalidLink, .invalidDeviceName, .unavailable:
                enrollmentToken = nil
                state = .uncertain
                errorMessage = "The result could not be confirmed. Check Devices before starting this enrollment again."
            }
            message = nil
        } catch {
            enrollmentToken = nil
            state = .uncertain
            message = nil
            errorMessage = "The result could not be confirmed. Check Devices before starting this enrollment again."
        }
    }

    func retryConfiguration() async {
        guard state == .configurationRetry, let configuration = pendingConfiguration else { return }
        state = .installing
        errorMessage = nil
        message = "Securing this Mac’s device configuration…"
        do {
            try await installConfiguration(configuration)
            pendingConfiguration = nil
            state = .configured
            message = "Deixic Endpoint is configured. The Devices page will show the first check-in and posture report."
        } catch {
            state = .configurationRetry
            message = nil
            errorMessage = "Local setup did not finish. Retry configuration while this window stays open."
        }
    }

    func remove() async {
        guard state != .removing else { return }
        errorMessage = nil
        do {
            try await removeEndpoint()
            state = .removing
            message = "Removal started. This app will close; the workspace device record and local event data are kept."
            Task { @MainActor [terminateApp] in
                try? await Task.sleep(for: .seconds(2))
                terminateApp()
            }
        } catch {
            errorMessage = "Deixic Endpoint could not be removed. Try again from the menu bar app."
            message = nil
        }
    }

    private func enrollmentToken(from url: URL) -> String? {
        guard url.scheme == "deixic-endpoint", url.host == "enroll", url.path.isEmpty || url.path == "/",
              url.user == nil, url.password == nil, url.fragment == nil,
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
              let items = components.queryItems, items.count == 1,
              items[0].name == "token", let value = items[0].value,
              value.range(of: #"^dxe_[0-9a-f]{64}$"#, options: .regularExpression) != nil else {
            return nil
        }
        return value
    }

    private func isValidDeviceName(_ value: String) -> Bool {
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        return (1...128).contains(trimmed.utf8.count) &&
            !trimmed.unicodeScalars.contains(where: { CharacterSet.controlCharacters.contains($0) })
    }
}
