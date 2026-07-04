import AppKit
import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        sender.activate(ignoringOtherApps: true)
        if !flag {
            sender.windows.first?.makeKeyAndOrderFront(nil)
        }
        return true
    }
}

@main
struct MacOSBaselineAuditorApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        WindowGroup(AppDefaults.displayName) {
            AuditDashboard()
                .frame(minWidth: 1120, minHeight: 720)
        }
        .defaultSize(width: 1120, height: 720)
        .windowStyle(.titleBar)
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("About \(AppDefaults.displayName)") {
                    showAboutPanel()
                }
            }
            CommandGroup(replacing: .newItem) { }
            CommandMenu("Audit") {
                Button("Reset App to Defaults...") {
                    AppDefaults.reset()
                    NotificationCenter.default.post(name: .macOSBaselineAuditorResetRequested, object: nil)
                }
                .keyboardShortcut("r", modifiers: [.command, .shift])
            }
        }
    }

    private func showAboutPanel() {
        let credits = NSAttributedString(
            string: "\(AppDefaults.developerCredit)\n\(AppDefaults.copyrightCredit)\n\(AppDefaults.licenseCredit)",
            attributes: [
                .font: NSFont.systemFont(ofSize: NSFont.smallSystemFontSize),
                .foregroundColor: NSColor.secondaryLabelColor
            ]
        )

        NSApp.orderFrontStandardAboutPanel(options: [
            .applicationName: AppDefaults.displayName,
            .applicationVersion: AppDefaults.version,
            .version: "Version \(AppDefaults.version)",
            .credits: credits
        ])
    }
}
