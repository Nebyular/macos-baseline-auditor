import Foundation

@MainActor
final class AuditRunner: ObservableObject {
    @Published var results: [CheckResult] = []
    @Published var isRunning = false
    @Published var lastRun: Date?
    @Published var selectedStandard: Standard?
    @Published var selectedCategory: CheckCategory?
    @Published var selectedSeverity: Severity?
    @Published var policyMode: PolicyMode = .enterprise
    @Published var query = ""
    @Published var adminAuditState: AdminAuditState = .notRequested
    @Published var bannerMessage: String?
    @Published var revertRecords: [String: RevertRecord] = [:]
    @Published var progressCompleted = 0
    @Published var progressTotal = 0
    @Published var progressTitle = ""
    @Published var progressMessage = ""
    @Published var acknowledgedResultIDs: Set<String> = []

    private let shell = Shell()

    init() {
        if let storedMode = PolicyMode.fromStoredValue(UserDefaults.standard.string(forKey: AppDefaults.policyModeKey)) {
            policyMode = storedMode
        }
        acknowledgedResultIDs = Set(UserDefaults.standard.stringArray(forKey: AppDefaults.acknowledgedIDsKey) ?? [])
    }

    var filteredResults: [CheckResult] {
        policyAdjustedResults.filter { result in
            let standardOK = selectedStandard.map { selected in
                result.mappings.contains { $0.standard == selected }
            } ?? true

            let categoryOK = selectedCategory.map { $0 == result.category } ?? true

            let severityOK = selectedSeverity.map { $0 == result.severity } ?? true

            let queryOK: Bool
            if query.trimmed.isEmpty {
                queryOK = true
            } else {
                let artifacts = result.remediationArtifacts.flatMap { [$0.kind.rawValue, $0.title, $0.body] }
                let haystack = ([result.title, result.summary, result.evidence, result.remediation, result.severity.rawValue] + artifacts + result.mappings.flatMap { [$0.standard.rawValue, $0.control, $0.expectation] }).joined(separator: " ")
                queryOK = haystack.containsInsensitive(query)
            }

            return standardOK && categoryOK && severityOK && queryOK
        }
    }

    var policyAdjustedResults: [CheckResult] {
        results.map { result in
            let adjusted = adjust(result, for: policyMode)
            return acknowledgedResultIDs.contains(adjusted.id) ? acknowledgedCopy(adjusted) : adjusted
        }
    }

    var counts: [ComplianceState: Int] {
        Dictionary(grouping: policyAdjustedResults, by: \.state).mapValues(\.count)
    }

    var severityCounts: [Severity: Int] {
        Dictionary(grouping: policyAdjustedResults.filter { $0.state != .compliant && $0.state != .notApplicable }, by: \.severity).mapValues(\.count)
    }

    var compliancePercent: Int {
        guard !policyAdjustedResults.isEmpty else { return 0 }
        let compliant = counts[.compliant] ?? 0
        return Int((Double(compliant) / Double(policyAdjustedResults.count) * 100).rounded())
    }

    var progressValue: Double {
        Double(progressCompleted)
    }

    var progressTotalValue: Double {
        Double(max(progressTotal, 1))
    }

    var progressSummary: String {
        if progressTitle == "Requesting administrator visibility" {
            return "Waiting for response"
        }
        guard progressTotal > 0 else { return "Preparing audit..." }
        return "\(progressCompleted) of \(progressTotal) checks complete"
    }

    var showsDeterminateProgress: Bool {
        progressTitle == "Running local checks" && progressTotal > 0
    }

    var priorityFindings: [CheckResult] {
        policyAdjustedResults
            .filter { $0.state == .nonCompliant || $0.state == .needsReview }
            .sorted { left, right in
                severityRank(left.severity) == severityRank(right.severity) ? left.title < right.title : severityRank(left.severity) < severityRank(right.severity)
            }
    }

    var hasSelectedEnvironment: Bool {
        UserDefaults.standard.object(forKey: AppDefaults.policyModeKey) != nil
    }

    func setPolicyMode(_ mode: PolicyMode) {
        policyMode = mode
        UserDefaults.standard.set(mode.rawValue, forKey: AppDefaults.policyModeKey)
    }

    func canManuallyResolve(_ result: CheckResult) -> Bool {
        result.state != .compliant
            && result.state != .notApplicable
            && result.fixActions.isEmpty
    }

    func isManuallyResolved(_ resultID: CheckResult.ID) -> Bool {
        acknowledgedResultIDs.contains(resultID)
    }

    func acknowledgeResolved(_ resultID: CheckResult.ID) {
        acknowledgedResultIDs.insert(resultID)
        saveAcknowledgements()
    }

    func clearAcknowledgement(_ resultID: CheckResult.ID) {
        acknowledgedResultIDs.remove(resultID)
        saveAcknowledgements()
    }

    func resetToDefaults() {
        AppDefaults.reset()
        results = []
        lastRun = nil
        policyMode = .enterprise
        adminAuditState = .notRequested
        acknowledgedResultIDs = []
        revertRecords = [:]
        selectedStandard = nil
        selectedCategory = nil
        selectedSeverity = nil
        query = ""
        bannerMessage = "App reset to defaults. Choose an environment to continue."
    }

    private func severityRank(_ severity: Severity) -> Int {
        switch severity {
        case .critical: 0
        case .high: 1
        case .medium: 2
        case .low: 3
        case .info: 4
        }
    }

    private func adjust(_ result: CheckResult, for mode: PolicyMode) -> CheckResult {
        let personalAdvisory = Set([
            "audit-event-coverage",
            "audit-log-integrity",
            "audit-retention-failure",
            "smartcard-certificate-trust",
            "sudo-hardening",
            "ssh-hardening",
            "system-log-permissions",
            "directory-services-integration",
            "setup-assistant-restrictions",
            "outbound-network-filtering"
        ])
        let smallBusinessAdvisory = Set([
            "smartcard-certificate-trust",
            "directory-services-integration",
            "setup-assistant-restrictions"
        ])
        let highAssuranceReview = Set([
            "audit-event-coverage",
            "audit-log-integrity",
            "audit-retention-failure",
            "password-policy",
            "smartcard-certificate-trust",
            "authentication-hardening",
            "login-window-hardening",
            "sudo-hardening",
            "ssh-hardening",
            "time-synchronization",
            "built-in-service-minimization",
            "sharing-service-hardening",
            "device-media-restrictions",
            "privacy-telemetry-restrictions",
            "apple-intelligence-restrictions",
            "continuity-sharing-restrictions",
            "safari-hardening",
            "filesystem-permissions",
            "home-folder-permissions",
            "system-log-permissions",
            "sleep-power-hardening",
            "application-update-scope",
            "credential-storage-hardening",
            "terminal-secure-keyboard",
            "certificate-authority-trust",
            "directory-services-integration",
            "removable-media-encryption",
            "app-installation-restrictions",
            "setup-assistant-restrictions",
            "location-services-review",
            "bluetooth-wifi-controls",
            "hardware-security-support",
            "outbound-network-filtering"
        ])

        switch mode {
        case .personal:
            if personalAdvisory.contains(result.id), result.state == .needsReview {
                return copy(result, state: .notApplicable, summary: "\(result.summary) Personal mode treats this as advisory unless the Mac stores sensitive organisational data.")
            }
            if ["mdm", "vpn", "icloud", "airdrop", "edr-presence", "time-machine"].contains(result.id), result.state == .needsReview {
                return copy(result, state: .notApplicable, summary: "\(result.summary) Personal mode treats this as advisory unless the Mac stores organisational data.")
            }
        case .smallBusiness:
            if smallBusinessAdvisory.contains(result.id), result.state == .needsReview {
                return copy(result, state: .notApplicable, summary: "\(result.summary) Small-business mode treats this as advisory unless central management or regulated data is in scope.")
            }
            if ["mdm", "vpn"].contains(result.id), result.state == .needsReview {
                return copy(result, state: .notApplicable, summary: "\(result.summary) Small-business mode treats this as advisory unless central management or remote access is in scope.")
            }
        case .enterprise:
            return result
        case .government:
            if highAssuranceReview.contains(result.id), result.state == .needsReview {
                return copy(result, state: .nonCompliant, summary: "\(result.summary) Government/high-assurance mode requires documented enforcement, reviewed evidence or an approved exception.")
            }
            if ["stealth", "remote-login", "vpn", "icloud", "airdrop", "time-machine", "edr-presence", "mdm"].contains(result.id), result.state == .needsReview {
                return copy(result, state: .nonCompliant, summary: "\(result.summary) Government/high-assurance mode requires documented enforcement or exception evidence.")
            }
        }
        return result
    }

    private func copy(_ result: CheckResult, state: ComplianceState, summary: String) -> CheckResult {
        CheckResult(
            id: result.id,
            title: result.title,
            category: result.category,
            state: state,
            summary: summary,
            severity: result.severity,
            requiresAdmin: result.requiresAdmin,
            evidence: result.evidence,
            remediation: result.remediation,
            remediationArtifacts: result.remediationArtifacts,
            fixActions: result.fixActions,
            mappings: result.mappings,
            commands: result.commands
        )
    }

    private func acknowledgedCopy(_ result: CheckResult) -> CheckResult {
        CheckResult(
            id: result.id,
            title: result.title,
            category: result.category,
            state: .compliant,
            summary: "Manually acknowledged/resolved for this environment. \(result.summary)",
            severity: result.severity,
            requiresAdmin: result.requiresAdmin,
            evidence: "\(result.evidence)\n\nManual acknowledgement: marked acknowledged/resolved by the user in \(AppDefaults.displayName).",
            remediation: result.remediation,
            remediationArtifacts: result.remediationArtifacts,
            fixActions: result.fixActions,
            mappings: result.mappings,
            commands: result.commands
        )
    }

    private func saveAcknowledgements() {
        UserDefaults.standard.set(Array(acknowledgedResultIDs).sorted(), forKey: AppDefaults.acknowledgedIDsKey)
    }

    func runAll() {
        guard !isRunning else { return }
        isRunning = true
        bannerMessage = nil
        progressCompleted = 0
        progressTotal = 0
        progressTitle = "Requesting administrator visibility"
        progressMessage = "Approve the macOS administrator prompt, or cancel it to continue in standard mode."

        Task { @MainActor in
            await prepareAdminAudit()

            self.progressCompleted = 0
            self.progressTotal = CheckCatalog.definitions.count
            self.progressTitle = "Running local checks"

            var next: [CheckResult] = []
            for (index, definition) in CheckCatalog.definitions.enumerated() {
                self.progressMessage = definition.title
                let result = await definition.run(shell)
                next.append(result)
                self.progressCompleted = index + 1
            }

            self.results = next.sorted { $0.title < $1.title }
            self.lastRun = Date()
            self.progressTitle = "Audit complete"
            self.progressMessage = "Audit complete"
            self.isRunning = false
        }
    }

    func dismissBanner() {
        bannerMessage = nil
    }

    private func prepareAdminAudit() async {
        adminAuditState = .notRequested
        let authorization = await shell.collectAdminAuditEvidence(CheckCatalog.adminAuditCommands)
        let authorized = await shell.hasAdminAuditEvidence()

        if authorized {
            adminAuditState = .authorized
            return
        }

        await shell.setAdminAuditEnabled(false)
        let userCancelled = authorization.status == -128
            || authorization.combined.contains("-128")
            || authorization.combined.containsInsensitive("user canceled")
            || authorization.combined.containsInsensitive("user cancelled")
        let timedOut = authorization.combined.contains("-1712")
            || authorization.combined.containsInsensitive("timed out")

        adminAuditState = userCancelled ? .standardCancelled : .standardUnavailable
        let reason = if userCancelled {
            "administrator authorization was cancelled"
        } else if timedOut {
            "administrator authorization timed out"
        } else {
            "administrator authorization was unavailable"
        }
        bannerMessage = "Standard mode: \(reason). Some MDM, launchd service, system preference, and security-tool checks may be incomplete. Findings marked Admin/deep visibility are best-effort until the audit is rerun with administrator authorization."
    }

    func runFix(_ action: FixAction, for resultID: CheckResult.ID) async -> ShellOutput {
        let output: ShellOutput
        if action.requiresAdmin {
            output = await shell.runElevated(action.command)
        } else {
            output = await shell.runShell(action.command)
        }

        if output.status == 0, action.canRevert {
            revertRecords[resultID] = RevertRecord(resultID: resultID, action: action, fixedAt: Date())
        }

        if action.rerunAfter {
            await MainActor.run {
                self.runAll()
            }
        }

        return output
    }

    func runRevert(_ record: RevertRecord) async -> ShellOutput {
        guard let command = record.action.revertCommand else {
            return ShellOutput(command: "Revert unavailable", status: 1, stdout: "", stderr: "No revert command is available for this fix.")
        }

        let output: ShellOutput
        if record.action.requiresAdmin {
            output = await shell.runElevated(command, displayCommand: record.action.displayRevertTitle)
        } else {
            output = await shell.runShell(command)
        }

        if output.status == 0 {
            revertRecords.removeValue(forKey: record.resultID)
        }

        if record.action.rerunAfter {
            await MainActor.run {
                self.runAll()
            }
        }

        return output
    }

    func exportMarkdown() -> String {
        let generated = ISO8601DateFormatter().string(from: lastRun ?? Date())
        let exportedResults = policyAdjustedResults
        var lines: [String] = [
            "# \(AppDefaults.displayName) report",
            "",
            "Generated: \(generated)",
            "Policy mode: \(policyMode.rawValue)",
            "Audit mode: \(adminAuditState.rawValue)",
            "Compliance: \(compliancePercent)%",
            "",
            "## Priority findings",
            ""
        ]

        if priorityFindings.isEmpty {
            lines.append("No non-compliant or review findings.")
        } else {
            for result in priorityFindings.prefix(10) {
                lines.append("- \(result.severity.rawValue): \(result.title) - \(result.state.rawValue)")
            }
        }

        lines.append(contentsOf: [
            "",
            "## Source families",
            ""
        ])

        lines.append(contentsOf: CheckCatalog.sources.map { "- \($0)" })
        lines.append("")
        lines.append("## Results")
        lines.append("")

        for result in exportedResults.sorted(by: { $0.category.rawValue == $1.category.rawValue ? $0.title < $1.title : $0.category.rawValue < $1.category.rawValue }) {
            lines.append("### \(result.title)")
            lines.append("")
            lines.append("- State: \(result.state.rawValue)")
            lines.append("- Severity: \(result.severity.rawValue)")
            lines.append("- Category: \(result.category.rawValue)")
            lines.append("- Requires admin/deep visibility: \(result.requiresAdmin ? "Yes" : "No")")
            let explanation = CheckExplanations.explanation(for: result.id)
            lines.append("- What this is: \(explanation.what)")
            lines.append("- Why it matters: \(explanation.why)")
            lines.append("- Summary: \(result.summary)")
            lines.append("- Remediation: \(result.remediation)")
            if !result.remediationArtifacts.isEmpty {
                lines.append("- Remediation artifacts:")
                for artifact in result.remediationArtifacts {
                    lines.append("  - \(artifact.kind.rawValue): \(artifact.title)")
                }
            }
            let availableFixActions = (result.state == .compliant || result.state == .notApplicable) ? [] : result.fixActions
            if !availableFixActions.isEmpty {
                lines.append("- Fix actions:")
                for action in availableFixActions {
                    let revertText = action.canRevert ? "; revert available after use" : ""
                    lines.append("  - \(action.title) \(action.requiresAdmin ? "(admin)" : "(current user)")\(revertText)")
                }
            }
            lines.append("- Standards:")
            for mapping in result.mappings {
                lines.append("  - \(mapping.standard.rawValue) / \(mapping.control): \(mapping.expectation)")
            }
            lines.append("- Evidence:")
            lines.append("```")
            lines.append(result.evidence)
            lines.append("```")
            lines.append("")
        }

        return lines.joined(separator: "\n")
    }

    func exportHTML() -> String {
        let generated = ISO8601DateFormatter().string(from: lastRun ?? Date())
        let rows = policyAdjustedResults.sorted { $0.category.rawValue == $1.category.rawValue ? $0.title < $1.title : $0.category.rawValue < $1.category.rawValue }
        let findingRows = rows.map { result in
            """
            <section class="finding \(css(result.state))">
              <h2>\(escape(result.title))</h2>
              <p><strong>\(escape(result.state.rawValue))</strong> · \(escape(result.severity.rawValue)) · \(escape(result.category.rawValue))\(result.requiresAdmin ? " · Admin/deep visibility" : "")</p>
              <h3>What this is</h3>
              <p>\(escape(CheckExplanations.explanation(for: result.id).what))</p>
              <h3>Why it matters</h3>
              <p>\(escape(CheckExplanations.explanation(for: result.id).why))</p>
              <p>\(escape(result.summary))</p>
              <h3>Standards</h3>
              <ul>\(result.mappings.map { "<li><strong>\(escape($0.standard.rawValue))</strong> / \(escape($0.control)): \(escape($0.expectation))</li>" }.joined())</ul>
              <h3>Remediation</h3>
              <p>\(escape(result.remediation))</p>
              \(artifactHTML(result.remediationArtifacts))
              \(fixActionHTML((result.state == .compliant || result.state == .notApplicable) ? [] : result.fixActions))
              <h3>Evidence</h3>
              <pre>\(escape(result.evidence))</pre>
            </section>
            """
        }.joined(separator: "\n")

        return """
        <!doctype html>
        <html>
        <head>
          <meta charset="utf-8">
          <title>\(escape(AppDefaults.displayName)) Report</title>
          <style>
            body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 32px; color: #1f2933; }
            h1 { margin-bottom: 4px; }
            .summary { display: grid; grid-template-columns: repeat(4, minmax(120px, 1fr)); gap: 12px; margin: 24px 0; }
            .metric, .finding { border: 1px solid #d8dee4; border-radius: 8px; padding: 14px; }
            .finding { margin: 16px 0; }
            .non-compliant { border-left: 6px solid #b42318; }
            .needs-review { border-left: 6px solid #b7791f; }
            .compliant { border-left: 6px solid #16803c; }
            .not-applicable { border-left: 6px solid #6b7280; }
            pre { background: #111827; color: #e5e7eb; padding: 12px; overflow: auto; border-radius: 6px; }
            code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
          </style>
        </head>
        <body>
          <h1>\(escape(AppDefaults.displayName)) Report</h1>
          <p>Generated \(escape(generated)) · Policy mode: \(escape(policyMode.rawValue)) · Audit mode: \(escape(adminAuditState.rawValue))</p>
          <div class="summary">
            <div class="metric"><strong>\(compliancePercent)%</strong><br>Compliant</div>
            <div class="metric"><strong>\(counts[.nonCompliant] ?? 0)</strong><br>Non-compliant</div>
            <div class="metric"><strong>\(counts[.needsReview] ?? 0)</strong><br>Needs review</div>
            <div class="metric"><strong>\(policyAdjustedResults.filter(\.requiresAdmin).count)</strong><br>Admin/deep checks</div>
          </div>
          \(findingRows)
        </body>
        </html>
        """
    }

    func exportAdminScript() -> String {
        let generated = ISO8601DateFormatter().string(from: lastRun ?? Date())
        var lines: [String] = [
            "#!/bin/zsh",
            "set -u",
            "",
            "# \(AppDefaults.displayName) admin/deep visibility script",
            "# Generated: \(generated)",
            "# Review before running. This script collects evidence only.",
            "",
            "echo '\(AppDefaults.displayName) admin/deep visibility evidence'",
            "echo 'Generated: \(generated)'",
            "echo"
        ]

        for result in policyAdjustedResults.filter(\.requiresAdmin) {
            lines.append("echo '=== \(result.title.replacingOccurrences(of: "'", with: "'\\''")) ==='")
            for command in result.commands {
                lines.append("echo '+ \(command.replacingOccurrences(of: "'", with: "'\\''"))'")
                lines.append("\(command) || true")
            }
            lines.append("echo")
        }

        lines.append("# Suggested manual review areas:")
        lines.append("# - EDR/AV health and telemetry in the management console")
        lines.append("# - MDM profile payloads and scope")
        lines.append("# - Backup recency, encryption and restore testing")
        lines.append("# - Authorised local admin account list")
        return lines.joined(separator: "\n")
    }

    private func artifactHTML(_ artifacts: [RemediationArtifact]) -> String {
        guard !artifacts.isEmpty else { return "" }
        return "<h3>Remediation Artifacts</h3>" + artifacts.map { "<h4>\(escape($0.kind.rawValue)): \(escape($0.title))</h4><pre>\(escape($0.body))</pre>" }.joined()
    }

    private func fixActionHTML(_ actions: [FixAction]) -> String {
        guard !actions.isEmpty else { return "" }
        return "<h3>Fix Actions</h3>" + actions.map { action in
            let revert = action.canRevert ? "<p>Revert available after successful in-app use: \(escape(action.displayRevertTitle))</p>" : ""
            return "<h4>\(escape(action.title)) \(action.requiresAdmin ? "(admin)" : "(current user)")</h4><pre>\(escape(action.command))</pre>\(revert)"
        }.joined()
    }

    private func css(_ state: ComplianceState) -> String {
        state.rawValue.lowercased().replacingOccurrences(of: " ", with: "-")
    }

    private func escape(_ text: String) -> String {
        text
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
    }
}
