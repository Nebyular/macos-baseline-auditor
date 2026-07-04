import SwiftUI

@main
struct MacHardenAuditApp: App {
    var body: some Scene {
        WindowGroup(AppDefaults.displayName) {
            AuditDashboard()
                .frame(minWidth: 1120, minHeight: 720)
        }
        .windowStyle(.titleBar)
        .commands {
            CommandGroup(replacing: .newItem) { }
            CommandMenu("Audit") {
                Button("Reset App to Defaults...") {
                    AppDefaults.reset()
                    NotificationCenter.default.post(name: .macHardenAuditResetRequested, object: nil)
                }
                .keyboardShortcut("r", modifiers: [.command, .shift])
            }
        }
    }
}
