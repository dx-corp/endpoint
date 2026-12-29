import Foundation
import Testing
@testable import MerlinEndpointApp

@MainActor
struct EndpointUpdaterTests {
    @Test func launchChecksAfterStartingSparkle() throws {
        let updater = UpdateProbe()
        try EndpointUpdaterModel.startChecking(updater)
        #expect(updater.calls == ["start", "check"])
    }

    @Test func launchRespectsDisabledAutomaticChecks() throws {
        let updater = UpdateProbe()
        updater.automaticallyChecksForUpdates = false
        try EndpointUpdaterModel.startChecking(updater)
        #expect(updater.calls == ["start"])
    }

    @Test func failedStartupDoesNotStartBackgroundCheck() {
        let updater = UpdateProbe()
        updater.failStartup = true
        #expect(throws: UpdateProbe.StartError.self) {
            try EndpointUpdaterModel.startChecking(updater)
        }
        #expect(updater.calls == ["start"])
    }

    @Test func unconfiguredBundleNeverActivatesUpdater() {
        let model = EndpointUpdaterModel()
        model.start(bundle: Bundle(for: UpdateProbe.self))
        #expect(!model.isAvailable)
        #expect(!model.updatePending)
    }
}

@MainActor
private final class UpdateProbe: NSObject, EndpointUpdateChecking {
    enum StartError: Error { case unavailable }
    var automaticallyChecksForUpdates = true
    var failStartup = false
    var calls: [String] = []

    func start() throws {
        calls.append("start")
        if failStartup { throw StartError.unavailable }
    }

    func checkForUpdatesInBackground() {
        calls.append("check")
    }
}
