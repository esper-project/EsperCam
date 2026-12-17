import SwiftUI
import EsperCore
import EsperCapture
import EsperSecurity
import EsperStorage

@main
struct EsperCamApp: App {
    @Environment(\.scenePhase) private var scenePhase
    private let securityManager = EsperSecurityManager()
    private let storageManager = EsperStorageManager()

    var body: some Scene {
        WindowGroup {
            ContentView()
                .task {
                    await refreshTimeTokens()
                }
                .onChange(of: scenePhase) { _, newPhase in
                    if newPhase == .active {
                        Task {
                            await refreshTimeTokens()
                        }
                    } else if newPhase == .background {
                        EsperAlbumService.cleanupTemporaryImports()
                    }
                }
        }
    }

    /// Pre-fetches a production RFC 3161 `T_min` token (`isTestMode: false`, never caching offline
    /// test tokens) and drains any queued `T_max` receipts via shared Keychain / `EsperStorageManager` state.
    private func refreshTimeTokens() async {
        await securityManager.prefetchTMinIfNeeded(isTestMode: false)
        let upgraded = await storageManager.processPendingTMaxQueue(securityManager: securityManager)
        if upgraded > 0 {
            NotificationCenter.default.post(name: .esperTMaxQueueUpgraded, object: nil)
        }
    }
}

extension Notification.Name {
    static let esperTMaxQueueUpgraded = Notification.Name("EsperTMaxQueueUpgraded")
}
