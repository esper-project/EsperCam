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
                    }
                }
        }
    }

    private func refreshTimeTokens() async {
        await securityManager.prefetchTMinIfNeeded()
        await storageManager.processPendingTMaxQueue(securityManager: securityManager)
    }
}
