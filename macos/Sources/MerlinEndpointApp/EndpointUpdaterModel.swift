import Combine
import Foundation
import Sparkle

@MainActor
protocol EndpointUpdateChecking {
    var automaticallyChecksForUpdates: Bool { get }
    func start() throws
    func checkForUpdatesInBackground()
}

extension SPUUpdater: EndpointUpdateChecking {}

@MainActor
final class EndpointUpdaterModel: NSObject, ObservableObject, @preconcurrency SPUStandardUserDriverDelegate {
    @Published private(set) var isAvailable = false
    @Published private(set) var updatePending = false
    @Published private(set) var status = "Automatic updates are not configured in this build."
    private var controller: SPUStandardUpdaterController?

    var buttonTitle: String { updatePending ? "Review update…" : "Check for updates…" }

    func start(bundle: Bundle = .main) {
        guard controller == nil,
              let feed = bundle.object(forInfoDictionaryKey: "SUFeedURL") as? String,
              let url = URL(string: feed), url.scheme == "https", url.host != nil,
              url.user == nil, url.password == nil,
              let key = bundle.object(forInfoDictionaryKey: "SUPublicEDKey") as? String,
              Data(base64Encoded: key)?.count == 32 else { return }

        let controller = SPUStandardUpdaterController(startingUpdater: false, updaterDelegate: nil, userDriverDelegate: self)
        self.controller = controller
        do {
            try Self.startChecking(controller.updater)
        } catch {
            status = "The updater could not start. Reopen Deixic Endpoint to try again."
            return
        }
        controller.updater.publisher(for: \.canCheckForUpdates).assign(to: &$isAvailable)
        controller.updater.publisher(for: \.automaticallyChecksForUpdates)
            .map { enabled in
                enabled
                    ? "Deixic Endpoint checks for updates while open. Installing may require administrator approval."
                    : "Automatic checks are off. You can still check for updates manually."
            }
            .assign(to: &$status)
    }

    // Sparkle accepts an early check immediately after start(), before its first
    // scheduling cycle. It owns subsequent checks, skipped versions and retries.
    static func startChecking(_ updater: EndpointUpdateChecking) throws {
        try updater.start()
        if updater.automaticallyChecksForUpdates {
            updater.checkForUpdatesInBackground()
        }
    }

    func checkForUpdates() { controller?.checkForUpdates(nil) }

    // Sparkle can put a scheduled installer prompt behind other windows for an
    // LSUIElement app. Keep its standard prompt and surface it from the menu bar.
    var supportsGentleScheduledUpdateReminders: Bool { true }

    func standardUserDriverWillHandleShowingUpdate(_ handleShowingUpdate: Bool, forUpdate update: SUAppcastItem,
                                                  state: SPUUserUpdateState) {
        updatePending = !state.userInitiated
    }

    func standardUserDriverWillFinishUpdateSession() {
        updatePending = false
    }
}
