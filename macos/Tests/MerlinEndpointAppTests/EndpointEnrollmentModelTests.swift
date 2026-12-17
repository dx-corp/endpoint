import Foundation
import MerlinClientCore
import Testing
@testable import MerlinEndpointApp

@MainActor
@Suite struct EndpointEnrollmentModelTests {
    @Test func enrollmentLinkIsValidatedAndNeverShownInCopy() {
        let token = "dxe_" + String(repeating: "a", count: 64)
        let model = EndpointEnrollmentModel(terminateApp: {})
        model.receive(URL(string: "deixic-endpoint://enroll?token=\(token)")!)
        #expect(model.state == .ready)
        #expect(model.message != nil)
        #expect(model.message?.contains(token) == false)
        #expect(model.errorMessage == nil)

        for link in [
            "deixic-endpoint://enroll?token=\(token)&owner=person@example.com",
            "deixic-endpoint://other?token=\(token)",
            "deixic-endpoint://enroll?token=dxe_\(String(repeating: "A", count: 64))",
            "deixic-endpoint://enroll?token=\(token)#fragment",
        ] {
            let invalid = EndpointEnrollmentModel(terminateApp: {})
            invalid.receive(URL(string: link)!)
            #expect(invalid.state == .waitingForLink)
            #expect(invalid.message == nil)
            #expect(invalid.errorMessage?.contains(token) == false)
        }
    }

    @Test func decodesServerEnrollmentResponseIntoValidConfiguration() throws {
        let expected = enrollmentResponse()
        let body = Data("""
        {
          "device_id": "\(expected.deviceID)",
          "device_token": "\(expected.deviceToken)",
          "sync_url": "\(expected.syncURL)",
          "policy_public_keys": ["\(expected.policyPublicKeys[0])"],
          "check_in_seconds": 60
        }
        """.utf8)

        let response = try EndpointEnrollmentResponse.decode(body)
        #expect(response.deviceID == expected.deviceID)
        #expect(response.deviceToken == expected.deviceToken)
        #expect(response.syncURL == expected.syncURL)
        #expect(response.policyPublicKeys == expected.policyPublicKeys)
        let configuration = try response.configurationData()
        #expect(LocalEnrollmentConfiguration.isValid(configuration))
    }

    @Test func successfulEnrollmentInstallsOnlyValidatedConfiguration() async {
        let probe = EnrollmentProbe()
        let response = enrollmentResponse()
        let model = EndpointEnrollmentModel(
            enroll: { token, name in
                await probe.recordEnrollment(token: token, name: name)
                return response
            },
            installConfiguration: { data in await probe.recordInstall(data) },
            removeEndpoint: {},
            terminateApp: {}
        )
        model.deviceName = "Founder Mac"
        model.receive(enrollmentURL())
        #expect(model.canEnroll)

        await model.beginEnrollment()

        #expect(model.state == .configured)
        #expect(model.message?.contains("first check-in and posture report") == true)
        #expect(model.errorMessage == nil)
        #expect(await probe.enrollmentCount == 1)
        #expect(await probe.lastToken == "dxe_" + String(repeating: "a", count: 64))
        #expect(await probe.lastName == "Founder Mac")
        let installed = await probe.installs.first
        #expect(await probe.installs.count == 1)
        #expect(installed.map { LocalEnrollmentConfiguration.isValid($0) } ?? false)
        #expect(model.message?.contains("dxe_") == false)
    }

    @Test func installationRetryDoesNotRedeemTokenAgain() async {
        let probe = EnrollmentProbe()
        let response = enrollmentResponse()
        let model = EndpointEnrollmentModel(
            enroll: { _, name in await probe.recordEnrollment(token: "", name: name); return response },
            installConfiguration: { data in
                let attempt = await probe.recordInstall(data)
                if attempt == 1 { throw EnrollmentTestError.installFailed }
            },
            removeEndpoint: {},
            terminateApp: {}
        )
        model.deviceName = "Founder Mac"
        model.receive(enrollmentURL())

        await model.beginEnrollment()
        #expect(model.state == .configurationRetry)
        #expect(await probe.enrollmentCount == 1)
        #expect(await probe.installs.count == 1)

        await model.retryConfiguration()
        #expect(model.state == .configured)
        #expect(await probe.enrollmentCount == 1)
        #expect(await probe.installs.count == 2)
    }

    @Test func expiredLinkAndUnsafeResponseDoNotBecomeConfigured() async {
        let expired = EndpointEnrollmentModel(
            enroll: { _, _ in throw EndpointEnrollmentError.expiredOrRevoked },
            installConfiguration: { _ in }, removeEndpoint: {}, terminateApp: {})
        expired.deviceName = "Founder Mac"
        expired.receive(enrollmentURL())
        await expired.beginEnrollment()
        #expect(expired.state == .waitingForLink)
        #expect(expired.errorMessage?.contains("expired or was revoked") == true)

        let unsafe = EndpointEnrollmentModel(
            enroll: { _, _ in
                EndpointEnrollmentResponse(deviceID: "dev_invalid", deviceToken: String(repeating: "a", count: 64),
                                           syncURL: LocalEnrollmentConfiguration.syncURL,
                                           policyPublicKeys: [String(repeating: "b", count: 64)])
            },
            installConfiguration: { _ in throw EnrollmentTestError.installFailed },
            removeEndpoint: {}, terminateApp: {})
        unsafe.deviceName = "Founder Mac"
        unsafe.receive(enrollmentURL())
        await unsafe.beginEnrollment()
        #expect(unsafe.state == .uncertain)
        #expect(unsafe.errorMessage?.contains("Check Devices") == true)
    }

    private func enrollmentURL() -> URL {
        URL(string: "deixic-endpoint://enroll?token=dxe_\(String(repeating: "a", count: 64))")!
    }

    private func enrollmentResponse() -> EndpointEnrollmentResponse {
        EndpointEnrollmentResponse(deviceID: "dev_\(String(repeating: "c", count: 24))",
                                   deviceToken: String(repeating: "a", count: 64),
                                   syncURL: LocalEnrollmentConfiguration.syncURL,
                                   policyPublicKeys: [String(repeating: "b", count: 64)])
    }
}

private enum EnrollmentTestError: Error {
    case installFailed
}

private actor EnrollmentProbe {
    private(set) var enrollmentCount = 0
    private(set) var lastToken = ""
    private(set) var lastName = ""
    private(set) var installs: [Data] = []

    func recordEnrollment(token: String, name: String) {
        enrollmentCount += 1
        lastToken = token
        lastName = name
    }

    func recordInstall(_ data: Data) -> Int {
        installs.append(data)
        return installs.count
    }
}
