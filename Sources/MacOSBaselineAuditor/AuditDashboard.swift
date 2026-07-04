import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct AuditDashboard: View {
    @StateObject private var runner = AuditRunner()
    @State private var selectedResultID: CheckResult.ID?
    @State private var detailPageResultID: CheckResult.ID?
    @State private var isShowingEnvironmentPrompt = false

    var selectedResult: CheckResult? {
        runner.filteredResults.first { $0.id == selectedResultID } ?? runner.filteredResults.first
    }

    var detailPageResult: CheckResult? {
        guard let detailPageResultID else { return nil }
        return runner.policyAdjustedResults.first { $0.id == detailPageResultID }
    }

    var body: some View {
        VStack(spacing: 0) {
            if let bannerMessage = runner.bannerMessage {
                AuditBanner(message: bannerMessage) {
                    runner.dismissBanner()
                }
            }

            Group {
                if let detailPageResult {
                    FindingPage(result: detailPageResult, runner: runner) {
                        detailPageResultID = nil
                    }
                } else {
                    HSplitView {
                        Sidebar(
                            runner: runner,
                            selectedResultID: $selectedResultID,
                            openResult: openResult
                        )
                        .frame(minWidth: 260, idealWidth: 300, maxWidth: 340)
                        .background(Color(nsColor: .controlBackgroundColor))

                        ResultsList(
                            runner: runner,
                            selectedResultID: $selectedResultID,
                            openResult: openResult
                        )
                        .frame(minWidth: 360, idealWidth: 460)

                        Group {
                            if let selectedResult {
                                ResultDetail(result: selectedResult, openResult: openResult)
                            } else {
                                EmptyState(runner: runner)
                            }
                        }
                        .frame(minWidth: 440, maxWidth: .infinity, maxHeight: .infinity)
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .frame(minWidth: 1120, minHeight: 720)
        .toolbar {
            ToolbarItemGroup {
                Button {
                    runner.runAll()
                } label: {
                    if runner.isRunning {
                        Label {
                            Text("Running")
                        } icon: {
                            ProgressView()
                                .controlSize(.small)
                        }
                    } else {
                        Label("Run Checks", systemImage: "play.fill")
                    }
                }
                .disabled(runner.isRunning)
                .help("Run all local macOS hardening checks. Deeper system checks use one macOS authorization prompt per audit run.")

                Button {
                    writeMarkdownReport()
                } label: {
                    Label("Markdown", systemImage: "doc.text")
                }
                .disabled(runner.results.isEmpty)
                .help("Export a Markdown report with findings, evidence, standards, and recommendations.")

                Button {
                    writeHTMLReport()
                } label: {
                    Label("HTML", systemImage: "safari")
                }
                .disabled(runner.results.isEmpty)
                .help("Export a browser-friendly HTML report for sharing or archiving.")

                Button {
                    writeAdminScript()
                } label: {
                    Label("Deep Script", systemImage: "terminal")
                }
                .disabled(runner.results.isEmpty)
                .help("Export a read-only shell script for deeper admin evidence gathering.")
            }
        }
        .onChange(of: runner.results.map(\.id)) { _, ids in
            if selectedResultID == nil || !ids.contains(selectedResultID ?? "") {
                selectedResultID = ids.first
            }
        }
        .onChange(of: runner.policyMode) { _, _ in
            if let detailPageResultID, runner.policyAdjustedResults.contains(where: { $0.id == detailPageResultID }) == false {
                self.detailPageResultID = nil
            }
        }
        .onAppear {
            isShowingEnvironmentPrompt = !runner.hasSelectedEnvironment
        }
        .onReceive(NotificationCenter.default.publisher(for: .macOSBaselineAuditorResetRequested)) { _ in
            detailPageResultID = nil
            selectedResultID = nil
            runner.resetToDefaults()
            isShowingEnvironmentPrompt = true
        }
        .sheet(isPresented: $isShowingEnvironmentPrompt) {
            EnvironmentSelectionSheet(runner: runner) { mode in
                runner.setPolicyMode(mode)
                isShowingEnvironmentPrompt = false
            }
            .interactiveDismissDisabled(true)
        }
    }

    private func openResult(_ result: CheckResult) {
        selectedResultID = result.id
        detailPageResultID = result.id
    }

    private func writeMarkdownReport() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "macOS-Baseline-Auditor-report.md"
        panel.allowedContentTypes = [.plainText]
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            try runner.exportMarkdown().write(to: url, atomically: true, encoding: .utf8)
        } catch {
            NSAlert(error: error).runModal()
        }
    }

    private func writeHTMLReport() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "macOS-Baseline-Auditor-report.html"
        panel.allowedContentTypes = [.html]
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            try runner.exportHTML().write(to: url, atomically: true, encoding: .utf8)
        } catch {
            NSAlert(error: error).runModal()
        }
    }

    private func writeAdminScript() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "macOS-Baseline-Auditor-admin-evidence.zsh"
        panel.allowedContentTypes = [.shellScript]
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            try runner.exportAdminScript().write(to: url, atomically: true, encoding: .utf8)
        } catch {
            NSAlert(error: error).runModal()
        }
    }
}

struct AuditBanner: View {
    let message: String
    let dismiss: () -> Void

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(Color(red: 0.74, green: 0.48, blue: 0.08))
                .symbolRenderingMode(.hierarchical)
            Text(message)
                .font(.callout)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 12)
            Button {
                dismiss()
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .imageScale(.medium)
            }
            .buttonStyle(.plain)
            .help("Dismiss alert")
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.regularMaterial)
        .overlay(alignment: .leading) {
            Rectangle()
                .fill(Color(red: 0.74, green: 0.48, blue: 0.08))
                .frame(width: 3)
        }
        .overlay(alignment: .bottom) {
            Divider()
        }
    }
}

struct EnvironmentSelectionSheet: View {
    @ObservedObject var runner: AuditRunner
    let select: (PolicyMode) -> Void
    @State private var selection: PolicyMode

    init(runner: AuditRunner, select: @escaping (PolicyMode) -> Void) {
        self.runner = runner
        self.select = select
        _selection = State(initialValue: runner.policyMode)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            VStack(alignment: .leading, spacing: 6) {
                Text("Choose Your Environment")
                    .font(.title2.weight(.semibold))
                Text("This sets the default audit posture. You can change it later from the Policy picker or reset the app from the Audit menu.")
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            VStack(spacing: 8) {
                ForEach(PolicyMode.allCases) { mode in
                    EnvironmentOptionButton(
                        mode: mode,
                        isSelected: selection == mode
                    ) {
                        selection = mode
                    }
                }
            }

            HStack {
                Spacer()
                Button {
                    select(selection)
                } label: {
                    Label("Continue", systemImage: "checkmark.circle.fill")
                }
                .buttonStyle(.borderedProminent)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .frame(width: 540)
    }
}

struct EnvironmentOptionButton: View {
    let mode: PolicyMode
    let isSelected: Bool
    let select: () -> Void

    var body: some View {
        Button(action: select) {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: mode.systemImage)
                    .font(.title3)
                    .foregroundStyle(isSelected ? Color.accentColor : .secondary)
                    .frame(width: 28)

                VStack(alignment: .leading, spacing: 3) {
                    Text(mode.rawValue)
                        .font(.headline)
                    Text(mode.onboardingDetail)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer()

                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(isSelected ? Color.accentColor : Color.secondary.opacity(0.45))
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
            .overlay {
                RoundedRectangle(cornerRadius: 8)
                    .stroke(isSelected ? Color.accentColor.opacity(0.65) : Color.clear, lineWidth: 1)
            }
        }
        .buttonStyle(.plain)
    }
}

struct Sidebar: View {
    @ObservedObject var runner: AuditRunner
    @Binding var selectedResultID: CheckResult.ID?
    let openResult: (CheckResult) -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
            VStack(alignment: .leading, spacing: 8) {
                Text(AppDefaults.displayName)
                    .font(.title2.weight(.semibold))
                Text("macOS controls mapped to Five Eyes hardening guidance.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            HStack(alignment: .lastTextBaseline) {
                Text("\(runner.compliancePercent)%")
                    .font(.system(size: 44, weight: .bold, design: .rounded))
                Text("compliant")
                    .font(.headline)
                    .foregroundStyle(.secondary)
            }

            if runner.isRunning {
                AuditProgressView(runner: runner, compact: true)
            }

            CountGrid(counts: runner.counts)

            SeverityGrid(counts: runner.severityCounts)

            Divider()

            TextField("Search checks", text: $runner.query)
                .textFieldStyle(.roundedBorder)

            Picker("Policy", selection: Binding(get: {
                runner.policyMode
            }, set: { mode in
                runner.setPolicyMode(mode)
            })) {
                ForEach(PolicyMode.allCases) { mode in
                    Text(mode.rawValue).tag(mode)
                }
            }

            Picker("Standard", selection: $runner.selectedStandard) {
                Text("All standards").tag(Standard?.none)
                ForEach(Standard.allCases) { standard in
                    Text(standard.rawValue).tag(Standard?.some(standard))
                }
            }

            Picker("Category", selection: $runner.selectedCategory) {
                Text("All categories").tag(CheckCategory?.none)
                ForEach(CheckCategory.allCases) { category in
                    Text(category.rawValue).tag(CheckCategory?.some(category))
                }
            }

            Picker("Severity", selection: $runner.selectedSeverity) {
                Text("All severities").tag(Severity?.none)
                ForEach(Severity.allCases) { severity in
                    Text(severity.rawValue).tag(Severity?.some(severity))
                }
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                Text("Priority Findings")
                    .font(.headline)
                if runner.priorityFindings.isEmpty {
                    Text("No open findings.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(runner.priorityFindings.prefix(4)) { finding in
                        Button {
                            selectedResultID = finding.id
                            openResult(finding)
                        } label: {
                            HStack(alignment: .top, spacing: 6) {
                                Circle()
                                    .fill(finding.severity.tint)
                                    .frame(width: 7, height: 7)
                                    .padding(.top, 5)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(finding.title)
                                        .font(.caption.weight(.semibold))
                                        .lineLimit(1)
                                    Text("\(finding.severity.rawValue) · \(finding.state.rawValue)")
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer(minLength: 4)
                                Image(systemName: "chevron.right")
                                    .font(.caption2.weight(.bold))
                                    .foregroundStyle(.tertiary)
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("Source Families")
                    .font(.headline)
                ForEach(CheckCatalog.sources, id: \.self) { source in
                    Text(source)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            Spacer()

            if runner.adminAuditState != .notRequested {
                Label(
                    runner.adminAuditState.rawValue,
                    systemImage: runner.adminAuditState.usesAdministratorReads ? "lock.open.fill" : "lock.slash"
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }

            if let lastRun = runner.lastRun {
                Text("Last run \(lastRun.formatted(date: .abbreviated, time: .standard))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            }
            .padding(18)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct SeverityGrid: View {
    let counts: [Severity: Int]

    var body: some View {
        Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 6) {
            ForEach([Severity.critical, .high, .medium], id: \.self) { severity in
                GridRow {
                    Circle()
                        .fill(severity.tint)
                        .frame(width: 8, height: 8)
                    Text(severity.rawValue)
                    Text("\(counts[severity] ?? 0)")
                        .fontWeight(.semibold)
                        .foregroundStyle(severity.tint)
                }
            }
        }
        .font(.caption)
    }
}

struct CountGrid: View {
    let counts: [ComplianceState: Int]

    var body: some View {
        Grid(alignment: .leading, horizontalSpacing: 14, verticalSpacing: 8) {
            ForEach([ComplianceState.compliant, .nonCompliant, .needsReview, .notApplicable], id: \.self) { state in
                GridRow {
                    Image(systemName: state.systemImage)
                        .foregroundStyle(state.tint)
                    Text(state.rawValue)
                    Text("\(counts[state] ?? 0)")
                        .fontWeight(.semibold)
                        .foregroundStyle(state.tint)
                }
            }
        }
        .font(.callout)
    }
}

struct AuditProgressView: View {
    @ObservedObject var runner: AuditRunner
    let compact: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: compact ? 6 : 10) {
            HStack(spacing: 8) {
                ProgressView()
                    .controlSize(.small)
                Text(runner.progressTitle.isEmpty ? "Running local checks" : runner.progressTitle)
                    .font(compact ? .caption.weight(.semibold) : .headline)
                Spacer()
                Text(runner.progressSummary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if runner.showsDeterminateProgress {
                ProgressView(value: runner.progressValue, total: runner.progressTotalValue)
                    .progressViewStyle(.linear)
            }

            Text(progressDetail)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(compact ? 2 : 3)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(compact ? 10 : 14)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
    }

    private var progressDetail: String {
        let message = runner.progressMessage.isEmpty ? "Preparing audit..." : runner.progressMessage
        let label = runner.showsDeterminateProgress ? "Current test" : "Status"
        return "\(label): \(message)"
    }
}

struct ResultsList: View {
    @ObservedObject var runner: AuditRunner
    @Binding var selectedResultID: CheckResult.ID?
    let openResult: (CheckResult) -> Void

    var body: some View {
        List(selection: $selectedResultID) {
            ForEach(CheckCategory.allCases) { category in
                let rows = runner.filteredResults.filter { $0.category == category }
                if !rows.isEmpty {
                    Section(category.rawValue) {
                        ForEach(rows) { result in
                            ResultRow(
                                result: result,
                                openResult: openResult
                            )
                                .tag(result.id)
                                .onTapGesture {
                                    selectedResultID = result.id
                                }
                        }
                    }
                }
            }
        }
        .overlay {
            if runner.isRunning && runner.results.isEmpty {
                AuditProgressView(runner: runner, compact: false)
                    .padding(28)
                    .frame(maxWidth: 380)
            } else if runner.results.isEmpty {
                ContentUnavailableView {
                    Label("No audit results", systemImage: "checklist")
                } description: {
                    Text("Click Run Checks to start the audit. Deeper system checks use one macOS authorization prompt.")
                }
            } else if runner.filteredResults.isEmpty {
                ContentUnavailableView("No matching checks", systemImage: "line.3.horizontal.decrease.circle")
            }
        }
    }
}

struct ResultRow: View {
    let result: CheckResult
    let openResult: (CheckResult) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center) {
                Image(systemName: result.state.systemImage)
                    .foregroundStyle(result.state.tint)
                Text(result.title)
                    .font(.headline)
                    .lineLimit(1)
                Spacer()
                Text(result.state.rawValue)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(result.state.tint)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)

                Button {
                    openResult(result)
                } label: {
                    Image(systemName: "chevron.right.circle")
                }
                .buttonStyle(.borderless)
                .help("Open remediation page")
            }

            Text(result.summary)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2)

            StandardBadges(mappings: result.mappings)
        }
        .padding(.vertical, 6)
    }
}

struct ResultDetail: View {
    let result: CheckResult
    let openResult: (CheckResult) -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                HStack(alignment: .firstTextBaseline) {
                    Image(systemName: result.state.systemImage)
                        .font(.title)
                        .foregroundStyle(result.state.tint)
                    VStack(alignment: .leading, spacing: 4) {
                        Text(result.title)
                            .font(.largeTitle.weight(.semibold))
                        Text(result.state.rawValue)
                            .font(.title3.weight(.medium))
                            .foregroundStyle(result.state.tint)
                    }

                    Spacer()

                    Button {
                        openResult(result)
                    } label: {
                        Label("Review & Fix", systemImage: "arrow.right.circle")
                    }
                    .buttonStyle(.borderedProminent)
                }

                LabeledSection("Why") {
                Text(result.summary)
                }

                HStack(spacing: 10) {
                    Text(result.severity.rawValue)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(result.severity.tint)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .background(result.severity.tint.opacity(0.12), in: Capsule())

                    if result.requiresAdmin {
                        Label("Admin/deep visibility", systemImage: "lock.shield")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                }

                LabeledSection("Standards") {
                    VStack(alignment: .leading, spacing: 10) {
                        ForEach(result.mappings) { mapping in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(mapping.standard.rawValue)
                                        .font(.headline)
                                    Text(mapping.control)
                                        .font(.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                }
                                Text(mapping.expectation)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(10)
                            .background(mapping.standard.accent.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                        }
                    }
                }

                LabeledSection("Evidence") {
                    Text(result.evidence)
                        .font(.system(.body, design: .monospaced))
                        .textSelection(.enabled)
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                }

                LabeledSection("Remediation") {
                    Text(result.remediation)
                }

                if ManualResolutionGuides.hasGuide(for: result.id) {
                    ManualResolutionGuidanceSection(guide: ManualResolutionGuides.guide(for: result.id))
                }

                if !result.remediationArtifacts.isEmpty {
                    LabeledSection("Remediation Artifacts") {
                        VStack(alignment: .leading, spacing: 10) {
                            ForEach(result.remediationArtifacts) { artifact in
                                VStack(alignment: .leading, spacing: 6) {
                                    Text("\(artifact.kind.rawValue): \(artifact.title)")
                                        .font(.subheadline.weight(.semibold))
                                    Text(artifact.body)
                                        .font(.system(.caption, design: .monospaced))
                                        .textSelection(.enabled)
                                        .padding(10)
                                        .frame(maxWidth: .infinity, alignment: .leading)
                                        .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                                }
                            }
                        }
                    }
                }

                LabeledSection("Commands") {
                    VStack(alignment: .leading, spacing: 6) {
                        ForEach(result.commands, id: \.self) { command in
                            Text(command)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                        }
                    }
                }
            }
            .padding(24)
            .frame(maxWidth: 900, alignment: .leading)
        }
    }
}

struct FindingPage: View {
    let result: CheckResult
    @ObservedObject var runner: AuditRunner
    let back: () -> Void

    @State private var isFixing = false
    @State private var isReverting = false
    @State private var fixMessage: String?

    var availableFixActions: [FixAction] {
        (result.state == .compliant || result.state == .notApplicable) ? [] : result.fixActions
    }

    var explanation: CheckExplanation {
        CheckExplanations.explanation(for: result.id)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Button {
                    back()
                } label: {
                    Label("Back", systemImage: "chevron.left")
                }
                .buttonStyle(.bordered)

                VStack(alignment: .leading, spacing: 2) {
                    Text(result.title)
                        .font(.title2.weight(.semibold))
                    Text("\(result.state.rawValue) · \(result.severity.rawValue) · \(result.category.rawValue)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Spacer()

                if isFixing {
                    ProgressView()
                        .controlSize(.small)
                }
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 12)
            .background(.bar)

            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 22) {
                    HStack(spacing: 10) {
                        Image(systemName: result.state.systemImage)
                            .foregroundStyle(result.state.tint)
                        Text(result.state.rawValue)
                            .font(.headline)
                            .foregroundStyle(result.state.tint)
                        Text(result.severity.rawValue)
                            .font(.caption.weight(.bold))
                            .foregroundStyle(result.severity.tint)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(result.severity.tint.opacity(0.12), in: Capsule())
                        if result.requiresAdmin {
                            Label("Admin/deep visibility", systemImage: "lock.shield")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                        }
                    }

                    LabeledSection("What This Is") {
                        Text(explanation.what)
                    }

                    LabeledSection("Why It Matters") {
                        Text(explanation.why)
                    }

                    LabeledSection("Assessment") {
                        Text(result.summary)
                    }

                    LabeledSection("Recommendation") {
                        Text(result.remediation)
                    }

                    if ManualResolutionGuides.hasGuide(for: result.id) {
                        ManualResolutionGuidanceSection(guide: ManualResolutionGuides.guide(for: result.id))
                    }

                    FixActionsSection(
                        state: result.state,
                        actions: availableFixActions,
                        isFixing: isFixing || isReverting,
                        run: runFix
                    )

                    if runner.canManuallyResolve(result) || runner.isManuallyResolved(result.id) {
                        ManualResolutionSection(
                            result: result,
                            isResolved: runner.isManuallyResolved(result.id),
                            acknowledge: {
                                runner.acknowledgeResolved(result.id)
                            },
                            clear: {
                                runner.clearAcknowledgement(result.id)
                            }
                        )
                    }

                    if let revertRecord = runner.revertRecords[result.id] {
                        RevertFixSection(
                            record: revertRecord,
                            isReverting: isReverting || isFixing,
                            run: runRevert
                        )
                    }

                    if let fixMessage {
                        LabeledSection("Fix Output") {
                            Text(fixMessage)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                                .padding(12)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                        }
                    }

                    LabeledSection("Standards") {
                        VStack(alignment: .leading, spacing: 10) {
                            ForEach(result.mappings) { mapping in
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack {
                                        Text(mapping.standard.rawValue)
                                            .font(.headline)
                                        Text(mapping.control)
                                            .font(.caption.weight(.semibold))
                                            .foregroundStyle(.secondary)
                                    }
                                    Text(mapping.expectation)
                                        .foregroundStyle(.secondary)
                                }
                                .padding(10)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(mapping.standard.accent.opacity(0.10), in: RoundedRectangle(cornerRadius: 8))
                            }
                        }
                    }

                    LabeledSection("Evidence") {
                        Text(result.evidence)
                            .font(.system(.body, design: .monospaced))
                            .textSelection(.enabled)
                            .padding(12)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                    }

                    if !result.remediationArtifacts.isEmpty {
                        LabeledSection("Remediation Artifacts") {
                            VStack(alignment: .leading, spacing: 10) {
                                ForEach(result.remediationArtifacts) { artifact in
                                    VStack(alignment: .leading, spacing: 6) {
                                        Text("\(artifact.kind.rawValue): \(artifact.title)")
                                            .font(.subheadline.weight(.semibold))
                                        Text(artifact.body)
                                            .font(.system(.caption, design: .monospaced))
                                            .textSelection(.enabled)
                                            .padding(10)
                                            .frame(maxWidth: .infinity, alignment: .leading)
                                            .background(Color(nsColor: .textBackgroundColor), in: RoundedRectangle(cornerRadius: 8))
                                    }
                                }
                            }
                        }
                    }

                    LabeledSection("Commands") {
                        VStack(alignment: .leading, spacing: 6) {
                            ForEach(result.commands, id: \.self) { command in
                                Text(command)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                            }
                        }
                    }
                }
                .padding(24)
                .frame(maxWidth: 940, alignment: .leading)
                .frame(maxWidth: .infinity, alignment: .center)
            }
        }
    }

    private func runFix(_ action: FixAction) {
        guard !isFixing && !isReverting else { return }
        isFixing = true
        fixMessage = action.requiresAdmin ? "Waiting for administrator authorisation..." : "Running fix..."

        Task {
            let output = await runner.runFix(action, for: result.id)
            await MainActor.run {
                isFixing = false
                let combined = output.combined.isEmpty ? "(no output)" : output.combined
                let verification = action.rerunAfter ? "" : "\n\nRun Checks when you are ready to verify the updated posture."
                fixMessage = """
                Command: \(output.command)
                Exit status: \(output.status)

                \(combined)\(verification)
                """
            }
        }
    }

    private func runRevert(_ record: RevertRecord) {
        guard !isFixing && !isReverting else { return }
        isReverting = true
        fixMessage = record.action.requiresAdmin ? "Waiting for administrator authorisation to revert..." : "Running revert..."

        Task {
            let output = await runner.runRevert(record)
            await MainActor.run {
                isReverting = false
                let combined = output.combined.isEmpty ? "(no output)" : output.combined
                let verification = record.action.rerunAfter ? "" : "\n\nRun Checks when you are ready to verify the reverted posture."
                fixMessage = """
                Command: \(output.command)
                Exit status: \(output.status)

                \(combined)\(verification)
                """
            }
        }
    }
}

struct ManualResolutionGuidanceSection: View {
    let guide: ManualResolutionGuide

    var body: some View {
        LabeledSection("Manual Resolution Guide") {
            VStack(alignment: .leading, spacing: 12) {
                GuidanceBlock(title: "Good State", systemImage: "checkmark.shield", items: guide.goodState)
                GuidanceBlock(title: "How To Resolve", systemImage: "wrench.and.screwdriver", items: guide.howToResolve)
                GuidanceBlock(title: "Evidence To Keep", systemImage: "doc.text.magnifyingglass", items: guide.evidenceToKeep)

                VStack(alignment: .leading, spacing: 6) {
                    Label("When To Acknowledge", systemImage: "checkmark.seal")
                        .font(.subheadline.weight(.semibold))
                    Text(guide.acknowledgeWhen)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
            }
        }
    }
}

struct GuidanceBlock: View {
    let title: String
    let systemImage: String
    let items: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Label(title, systemImage: systemImage)
                .font(.subheadline.weight(.semibold))

            VStack(alignment: .leading, spacing: 5) {
                ForEach(items, id: \.self) { item in
                    HStack(alignment: .firstTextBaseline, spacing: 8) {
                        Text("-")
                            .foregroundStyle(.secondary)
                        Text(item)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
    }
}

struct ManualResolutionSection: View {
    let result: CheckResult
    let isResolved: Bool
    let acknowledge: () -> Void
    let clear: () -> Void

    var body: some View {
        LabeledSection(isResolved ? "Acknowledgement" : "Manual Resolution") {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: isResolved ? "checkmark.seal.fill" : "person.crop.circle.badge.checkmark")
                    .font(.title2)
                    .foregroundStyle(isResolved ? ComplianceState.compliant.tint : .secondary)
                    .symbolRenderingMode(.hierarchical)

                VStack(alignment: .leading, spacing: 4) {
                    Text(isResolved ? "Marked acknowledged/resolved" : "Mark this item acknowledged/resolved")
                        .font(.headline)
                    Text(isResolved ? "This item is treated as compliant until app defaults are reset or the acknowledgement is cleared." : "Use this after you have reviewed the evidence and handled the control outside the app.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer()

                if isResolved {
                    Button(role: .destructive) {
                        clear()
                    } label: {
                        Label("Clear", systemImage: "xmark.circle")
                    }
                    .buttonStyle(.bordered)
                } else {
                    Button {
                        acknowledge()
                    } label: {
                        Label("Acknowledge / Resolve", systemImage: "checkmark.seal")
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(12)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
        }
    }
}

struct FixActionsSection: View {
    let state: ComplianceState
    let actions: [FixAction]
    let isFixing: Bool
    let run: (FixAction) -> Void

    var body: some View {
        LabeledSection("Fix") {
            if state == .compliant || state == .notApplicable {
                Text("No automatic fix is needed for this finding in the current policy mode.")
                    .foregroundStyle(.secondary)
            } else if actions.isEmpty {
                Text("No safe automatic fix is available for this finding. Use the recommendation and evidence above, then rerun the audit.")
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 10) {
                    ForEach(actions) { action in
                        HStack(alignment: .top, spacing: 12) {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(action.title)
                                    .font(.headline)
                                Text(action.requiresAdmin ? "This fix will request administrator privileges using the macOS password prompt." : "This fix runs as the current user.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(action.command)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Button {
                                run(action)
                            } label: {
                                Label("Fix", systemImage: action.requiresAdmin ? "lock.open" : "wrench.and.screwdriver")
                            }
                            .buttonStyle(.borderedProminent)
                            .disabled(isFixing)
                        }
                        .padding(12)
                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
                    }
                }
            }
        }
    }
}

struct RevertFixSection: View {
    let record: RevertRecord
    let isReverting: Bool
    let run: (RevertRecord) -> Void

    var body: some View {
        LabeledSection("Revert") {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: "arrow.uturn.backward.circle")
                    .font(.title2)
                    .foregroundStyle(.secondary)
                    .symbolRenderingMode(.hierarchical)

                VStack(alignment: .leading, spacing: 4) {
                    Text(record.action.displayRevertTitle)
                        .font(.headline)
                    Text("Available because this fix succeeded during the current app session.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if let revertCommand = record.action.revertCommand {
                        Text(revertCommand)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .foregroundStyle(.secondary)
                    }
                }

                Spacer()

                Button(role: .destructive) {
                    run(record)
                } label: {
                    Label("Revert Fix", systemImage: record.action.requiresAdmin ? "lock.rotation" : "arrow.uturn.backward")
                }
                .buttonStyle(.bordered)
                .disabled(isReverting)
                .help("Restore the setting captured immediately before this fix ran.")
            }
            .padding(12)
            .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8))
        }
    }
}

struct LabeledSection<Content: View>: View {
    let title: String
    @ViewBuilder let content: Content

    init(_ title: String, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title)
                .font(.headline)
            content
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct StandardBadges: View {
    let mappings: [StandardMapping]

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 6) {
                ForEach(Array(Set(mappings.map(\.standard))).sorted(by: { $0.rawValue < $1.rawValue })) { standard in
                    Text(standard.shortName)
                        .font(.caption2.weight(.bold))
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .foregroundStyle(standard.accent)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 3)
                        .background(standard.accent.opacity(0.12), in: Capsule())
                }
            }
        }
        .frame(height: 20)
    }
}

struct EmptyState: View {
    @ObservedObject var runner: AuditRunner

    var body: some View {
        if runner.isRunning {
            VStack {
                AuditProgressView(runner: runner, compact: false)
                    .frame(maxWidth: 420)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .padding(28)
        } else {
            ContentUnavailableView {
                Label("No audit results", systemImage: "checklist")
            } description: {
                Text("Run checks when you are ready. Deeper system visibility uses one administrator authorization prompt per audit run.")
            } actions: {
                Button("Run Checks") {
                    runner.runAll()
                }
            }
        }
    }
}
