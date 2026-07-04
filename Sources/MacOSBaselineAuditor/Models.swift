import Foundation
import SwiftUI

enum Standard: String, CaseIterable, Identifiable, Codable, Sendable {
    case asdEssentialEight = "ASD Essential Eight"
    case asdISM = "ASD ISM"
    case cis = "CIS macOS Benchmark"
    case usNIST = "US NIST SP 800-53"
    case usMSCP = "US NIST mSCP"
    case usDISASTIG = "US DISA STIG"
    case ukNCSC = "UK NCSC macOS"
    case canadaCCCS = "Canada CCCS Baseline"
    case nzISM = "NZISM"

    var id: String { rawValue }

    var shortName: String {
        switch self {
        case .asdEssentialEight: "ASD E8"
        case .asdISM: "ASD ISM"
        case .cis: "CIS"
        case .usNIST: "NIST"
        case .usMSCP: "mSCP"
        case .usDISASTIG: "DISA STIG"
        case .ukNCSC: "UK NCSC"
        case .canadaCCCS: "CCCS"
        case .nzISM: "NZISM"
        }
    }

    var accent: Color {
        switch self {
        case .asdEssentialEight: Color(red: 0.07, green: 0.35, blue: 0.62)
        case .asdISM: Color(red: 0.13, green: 0.48, blue: 0.36)
        case .cis: Color(red: 0.10, green: 0.42, blue: 0.78)
        case .usNIST: Color(red: 0.16, green: 0.30, blue: 0.76)
        case .usMSCP: Color(red: 0.09, green: 0.42, blue: 0.68)
        case .usDISASTIG: Color(red: 0.23, green: 0.38, blue: 0.58)
        case .ukNCSC: Color(red: 0.46, green: 0.23, blue: 0.67)
        case .canadaCCCS: Color(red: 0.72, green: 0.12, blue: 0.18)
        case .nzISM: Color(red: 0.63, green: 0.23, blue: 0.18)
        }
    }
}

enum ComplianceState: String, Codable, Sendable {
    case compliant = "Compliant"
    case nonCompliant = "Non-compliant"
    case needsReview = "Needs review"
    case notApplicable = "Not applicable"

    var systemImage: String {
        switch self {
        case .compliant: "checkmark.circle.fill"
        case .nonCompliant: "xmark.octagon.fill"
        case .needsReview: "exclamationmark.triangle.fill"
        case .notApplicable: "minus.circle.fill"
        }
    }

    var tint: Color {
        switch self {
        case .compliant: Color(red: 0.08, green: 0.50, blue: 0.27)
        case .nonCompliant: Color(red: 0.72, green: 0.16, blue: 0.13)
        case .needsReview: Color(red: 0.74, green: 0.48, blue: 0.08)
        case .notApplicable: Color.secondary
        }
    }
}

enum CheckCategory: String, CaseIterable, Identifiable, Codable, Sendable {
    case updates = "Updates and patching"
    case identity = "Identity and access"
    case platform = "Platform protections"
    case malware = "Malware protection"
    case network = "Network exposure"
    case management = "Enterprise management"
    case data = "Data protection"

    var id: String { rawValue }
}

enum Severity: String, CaseIterable, Identifiable, Codable, Sendable {
    case critical = "Critical"
    case high = "High"
    case medium = "Medium"
    case low = "Low"
    case info = "Info"

    var id: String { rawValue }

    var tint: Color {
        switch self {
        case .critical: Color(red: 0.70, green: 0.05, blue: 0.08)
        case .high: Color(red: 0.86, green: 0.28, blue: 0.12)
        case .medium: Color(red: 0.74, green: 0.48, blue: 0.08)
        case .low: Color(red: 0.12, green: 0.42, blue: 0.72)
        case .info: Color.secondary
        }
    }
}

enum PolicyMode: String, CaseIterable, Identifiable, Codable, Sendable {
    case personal = "Home / personal use"
    case smallBusiness = "Small business"
    case enterprise = "Enterprise managed"
    case government = "Government / high assurance"

    var id: String { rawValue }

    var systemImage: String {
        switch self {
        case .personal: "house.fill"
        case .smallBusiness: "storefront.fill"
        case .enterprise: "building.2.fill"
        case .government: "building.columns.fill"
        }
    }

    var onboardingDetail: String {
        switch self {
        case .personal:
            "Use practical home-device expectations and treat enterprise-only controls as advisory."
        case .smallBusiness:
            "Use stronger defaults without assuming full MDM, EDR, or formal governance coverage."
        case .enterprise:
            "Expect managed controls, central visibility, and documented policy ownership."
        case .government:
            "Use stricter high-assurance expectations for sensitive or regulated environments."
        }
    }

    static func fromStoredValue(_ value: String?) -> PolicyMode? {
        guard let value else { return nil }
        if let mode = PolicyMode(rawValue: value) {
            return mode
        }

        switch value {
        case "Personal Mac":
            return .personal
        default:
            return nil
        }
    }
}

enum AppDefaults {
    static let displayName = "macOS Baseline Auditor"
    static let version = "0.1.0"
    static let developerCredit = "Developed by Jack Ford"
    static let copyrightCredit = "Copyright 2026 Jack Ford"
    static let licenseCredit = "Licensed under the Apache License 2.0"
    static let policyModeKey = "MacOSBaselineAuditor.policyMode"
    static let acknowledgedIDsKey = "MacOSBaselineAuditor.acknowledgedIDs"

    static func reset() {
        UserDefaults.standard.removeObject(forKey: policyModeKey)
        UserDefaults.standard.removeObject(forKey: acknowledgedIDsKey)
    }
}

extension Notification.Name {
    static let macOSBaselineAuditorResetRequested = Notification.Name("MacOSBaselineAuditorResetRequested")
}

enum AdminAuditState: String, Codable, Sendable {
    case notRequested = "Not requested"
    case authorized = "Administrator audit mode"
    case standardCancelled = "Standard mode - authorization cancelled"
    case standardUnavailable = "Standard mode - authorization unavailable"

    var usesAdministratorReads: Bool {
        self == .authorized
    }
}

enum RemediationKind: String, Codable, Sendable {
    case shell = "Shell"
    case mobileconfig = "MDM profile"
    case manual = "Manual"
}

struct RemediationArtifact: Identifiable, Codable, Hashable, Sendable {
    var id: String { "\(kind.rawValue)-\(title)" }
    let kind: RemediationKind
    let title: String
    let body: String
}

struct FixAction: Identifiable, Codable, Hashable, Sendable {
    var id: String { title }
    let title: String
    let command: String
    let requiresAdmin: Bool
    let rerunAfter: Bool
    let revertTitle: String?
    let revertCommand: String?

    var canRevert: Bool {
        revertCommand?.trimmed.isEmpty == false
    }

    var displayRevertTitle: String {
        revertTitle ?? "Revert \(title)"
    }
}

struct RevertRecord: Identifiable, Hashable, Sendable {
    var id: String { resultID }
    let resultID: String
    let action: FixAction
    let fixedAt: Date
}

struct AdminAuditCommand: Hashable, Sendable {
    let launchPath: String
    let arguments: [String]

    init(_ launchPath: String, _ arguments: [String] = []) {
        self.launchPath = launchPath
        self.arguments = arguments
    }
}

struct StandardMapping: Identifiable, Codable, Hashable, Sendable {
    var id: String { "\(standard.rawValue)-\(control)" }
    let standard: Standard
    let control: String
    let expectation: String
}

struct CheckResult: Identifiable, Codable, Sendable {
    let id: String
    let title: String
    let category: CheckCategory
    let state: ComplianceState
    let summary: String
    let severity: Severity
    let requiresAdmin: Bool
    let evidence: String
    let remediation: String
    let remediationArtifacts: [RemediationArtifact]
    let fixActions: [FixAction]
    let mappings: [StandardMapping]
    let commands: [String]
}

struct ShellOutput: Sendable {
    let command: String
    let status: Int32
    let stdout: String
    let stderr: String

    var combined: String {
        [stdout, stderr]
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
            .joined(separator: "\n")
    }
}
