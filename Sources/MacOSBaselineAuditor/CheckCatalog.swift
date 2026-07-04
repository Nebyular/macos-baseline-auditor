import Foundation

enum CheckCatalog {
    static let sources = [
        "ASD Essential Eight: macOS-applicable mitigation mapping to patching, application control, privilege restriction, MFA-adjacent identity controls and backups.",
        "ASD ISM: macOS-applicable host hardening, patching, authentication, logging, privileged access and data-at-rest control families.",
        "CIS macOS Benchmarks and CIS Controls: prescriptive macOS secure configuration recommendations and prioritised safeguards for reducing common endpoint risk.",
        "US NIST SP 800-53 Rev. 5: federal security and privacy control families for access control, configuration management, system integrity, media protection and communications protection.",
        "US NIST macOS Security Compliance Project (mSCP): macOS implementation guidance, configuration profiles and compliance scripts derived from NIST control baselines.",
        "US DISA STIG: defence and high-assurance macOS hardening content supported through mSCP where a STIG-aligned profile is required.",
        "UK NCSC macOS Device Security Guidance v2.1: macOS deployment, essential controls, malware protection, network access and iCloud restrictions.",
        "Canada CCCS Baseline Cyber Security Controls: macOS-applicable patching, security software, secure configuration, strong authentication, backup/encryption, mobility, perimeter defences and access control.",
        "NZISM: macOS-applicable New Zealand government controls for operating system hardening, access control, patching, malicious code protection and cryptographic protection."
    ]

    static func mapping(_ standard: Standard, _ control: String, _ expectation: String) -> StandardMapping {
        StandardMapping(standard: standard, control: control, expectation: expectation)
    }

    static func expandedMappings(_ mappings: [StandardMapping]) -> [StandardMapping] {
        var expanded: [StandardMapping] = []
        var seen = Set<String>()

        func append(_ mapping: StandardMapping) {
            let key = "\(mapping.standard.rawValue)|\(mapping.control)"
            if seen.insert(key).inserted {
                expanded.append(mapping)
            }
        }

        for mapping in mappings {
            append(mapping)

            guard mapping.standard == .usNIST else { continue }

            append(StandardMapping(
                standard: .usMSCP,
                control: "mSCP / \(mapping.control)",
                expectation: "Use the macOS Security Compliance Project implementation guidance for this NIST control family. \(mapping.expectation)"
            ))
            append(StandardMapping(
                standard: .usDISASTIG,
                control: "DISA STIG / \(mapping.control)",
                expectation: "Apply the macOS STIG-aligned baseline where defence or high-assurance policy requires it. \(mapping.expectation)"
            ))
        }

        return expanded
    }

    static func shellArtifact(_ title: String, _ body: String) -> RemediationArtifact {
        RemediationArtifact(kind: .shell, title: title, body: body)
    }

    static func manualArtifact(_ title: String, _ body: String) -> RemediationArtifact {
        RemediationArtifact(kind: .manual, title: title, body: body)
    }

    static let systemRevertDir = "/Library/Application Support/macOS Baseline Auditor/Reverts"
    static let userRevertDir = "$HOME/Library/Application Support/macOS Baseline Auditor/Reverts"

    static func fix(
        _ title: String,
        _ command: String,
        requiresAdmin: Bool = true,
        rerunAfter: Bool = false,
        revertTitle: String? = nil,
        revertCommand: String? = nil
    ) -> FixAction {
        FixAction(
            title: title,
            command: command,
            requiresAdmin: requiresAdmin,
            rerunAfter: rerunAfter,
            revertTitle: revertTitle,
            revertCommand: revertCommand
        )
    }

    static func backupSystemPlist(_ source: String, as backupName: String) -> String {
        let backup = "\(systemRevertDir)/\(backupName)"
        let missing = "\(systemRevertDir)/\(backupName).missing"
        return "/bin/mkdir -p \(q(systemRevertDir)); /bin/rm -f \(q(backup)) \(q(missing)); if [ -f \(q(source)) ]; then /bin/cp \(q(source)) \(q(backup)); else /usr/bin/touch \(q(missing)); fi"
    }

    static func restoreSystemPlist(_ source: String, from backupName: String) -> String {
        let backup = "\(systemRevertDir)/\(backupName)"
        let missing = "\(systemRevertDir)/\(backupName).missing"
        return "if [ -f \(q(backup)) ]; then /bin/cp \(q(backup)) \(q(source)); elif [ -f \(q(missing)) ]; then /bin/rm -f \(q(source)); fi; /usr/bin/killall cfprefsd 2>/dev/null || true"
    }

    static func backupSystemDefault(_ domain: String, _ key: String, as backupName: String) -> String {
        let value = "\(systemRevertDir)/\(backupName).value"
        let missing = "\(systemRevertDir)/\(backupName).missing"
        return "/bin/mkdir -p \(q(systemRevertDir)); /bin/rm -f \(q(value)) \(q(missing)); /usr/bin/defaults read \(q(domain)) \(key) > \(q(value)) 2>/dev/null || /usr/bin/touch \(q(missing))"
    }

    static func restoreSystemStringDefault(_ domain: String, _ key: String, from backupName: String) -> String {
        let value = "\(systemRevertDir)/\(backupName).value"
        let missing = "\(systemRevertDir)/\(backupName).missing"
        return "if [ -f \(q(value)) ]; then saved=$(/bin/cat \(q(value))); /usr/bin/defaults write \(q(domain)) \(key) \"$saved\"; elif [ -f \(q(missing)) ]; then /usr/bin/defaults delete \(q(domain)) \(key) 2>/dev/null || true; fi; /usr/bin/killall cfprefsd 2>/dev/null || true"
    }

    static func restoreSystemIntDefault(_ domain: String, _ key: String, from backupName: String) -> String {
        let value = "\(systemRevertDir)/\(backupName).value"
        let missing = "\(systemRevertDir)/\(backupName).missing"
        return "if [ -f \(q(value)) ]; then saved=$(/bin/cat \(q(value))); /usr/bin/defaults write \(q(domain)) \(key) -int \"$saved\"; elif [ -f \(q(missing)) ]; then /usr/bin/defaults delete \(q(domain)) \(key) 2>/dev/null || true; fi; /usr/bin/killall cfprefsd 2>/dev/null || true"
    }

    static func restoreSystemBoolDefault(_ domain: String, _ key: String, from backupName: String) -> String {
        let value = "\(systemRevertDir)/\(backupName).value"
        let missing = "\(systemRevertDir)/\(backupName).missing"
        return "if [ -f \(q(value)) ]; then saved=$(/bin/cat \(q(value))); if [ \"$saved\" = \"1\" ] || [ \"$saved\" = \"true\" ] || [ \"$saved\" = \"YES\" ]; then /usr/bin/defaults write \(q(domain)) \(key) -bool true; else /usr/bin/defaults write \(q(domain)) \(key) -bool false; fi; elif [ -f \(q(missing)) ]; then /usr/bin/defaults delete \(q(domain)) \(key) 2>/dev/null || true; fi; /usr/bin/killall cfprefsd 2>/dev/null || true"
    }

    static func backupUserDefault(_ domain: String, _ key: String, as backupName: String, currentHost: Bool = false) -> String {
        let prefix = currentHost ? "/usr/bin/defaults -currentHost" : "/usr/bin/defaults"
        return "/bin/mkdir -p \"\(userRevertDir)\"; /bin/rm -f \"\(userRevertDir)/\(backupName).value\" \"\(userRevertDir)/\(backupName).missing\"; \(prefix) read \(domain) \(key) > \"\(userRevertDir)/\(backupName).value\" 2>/dev/null || /usr/bin/touch \"\(userRevertDir)/\(backupName).missing\""
    }

    static func restoreUserIntDefault(_ domain: String, _ key: String, from backupName: String, currentHost: Bool = false) -> String {
        let prefix = currentHost ? "/usr/bin/defaults -currentHost" : "/usr/bin/defaults"
        return "if [ -f \"\(userRevertDir)/\(backupName).value\" ]; then saved=$(/bin/cat \"\(userRevertDir)/\(backupName).value\"); \(prefix) write \(domain) \(key) -int \"$saved\"; elif [ -f \"\(userRevertDir)/\(backupName).missing\" ]; then \(prefix) delete \(domain) \(key) 2>/dev/null || true; fi; /usr/bin/killall cfprefsd 2>/dev/null || true"
    }

    static func restoreUserBoolDefault(_ domain: String, _ key: String, from backupName: String, currentHost: Bool = false) -> String {
        let prefix = currentHost ? "/usr/bin/defaults -currentHost" : "/usr/bin/defaults"
        return "if [ -f \"\(userRevertDir)/\(backupName).value\" ]; then saved=$(/bin/cat \"\(userRevertDir)/\(backupName).value\"); if [ \"$saved\" = \"1\" ] || [ \"$saved\" = \"true\" ] || [ \"$saved\" = \"YES\" ]; then \(prefix) write \(domain) \(key) -bool true; else \(prefix) write \(domain) \(key) -bool false; fi; elif [ -f \"\(userRevertDir)/\(backupName).missing\" ]; then \(prefix) delete \(domain) \(key) 2>/dev/null || true; fi; /usr/bin/killall cfprefsd 2>/dev/null || true"
    }

    static func backupCommandOutput(_ command: String, as backupName: String) -> String {
        let value = "\(systemRevertDir)/\(backupName).value"
        return "/bin/mkdir -p \(q(systemRevertDir)); /bin/rm -f \(q(value)); \(command) > \(q(value)) 2>/dev/null || true"
    }

    static func q(_ value: String) -> String {
        "'\(value.replacingOccurrences(of: "'", with: "'\\''"))'"
    }

    static func launchctlDisabled(_ text: String, _ label: String) -> Bool {
        text.contains("\"\(label)\" => true") || text.contains("\"\(label)\" => disabled")
    }

    static func launchctlEnabled(_ text: String, _ label: String) -> Bool {
        text.contains("\"\(label)\" => false") || text.contains("\"\(label)\" => enabled")
    }

    static func defaultEnabled(_ text: String) -> Bool {
        let value = text.trimmed.lowercased()
        return value == "1" || value == "true" || value == "yes" || value == "on"
    }

    static func defaultDisabled(_ text: String) -> Bool {
        let value = text.trimmed.lowercased()
        return value == "0" || value == "false" || value == "no" || value == "off"
    }

    static let adminAuditCommands: [AdminAuditCommand] = [
        AdminAuditCommand("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticCheckEnabled"]),
        AdminAuditCommand("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticDownload"]),
        AdminAuditCommand("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.SoftwareUpdate", "CriticalUpdateInstall"]),
        AdminAuditCommand("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.SoftwareUpdate", "ConfigDataInstall"]),
        AdminAuditCommand("/usr/sbin/systemsetup", ["-getremotelogin"]),
        AdminAuditCommand("/usr/sbin/systemsetup", ["-getremoteappleevents"]),
        AdminAuditCommand("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"]),
        AdminAuditCommand("/usr/bin/profiles", ["status", "-type", "enrollment"]),
        AdminAuditCommand("/bin/launchctl", ["print-disabled", "system"]),
        AdminAuditCommand("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"]),
        AdminAuditCommand("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.loginwindow", "RetriesUntilHint"]),
        AdminAuditCommand("/bin/launchctl", ["print", "system/com.apple.auditd"]),
        AdminAuditCommand("/usr/sbin/systemsetup", ["-getusingnetworktime"]),
        AdminAuditCommand("/usr/sbin/systemsetup", ["-getnetworktimeserver"])
    ]

    static let definitions: [AuditDefinition] = [
        AuditDefinition(
            id: "filevault",
            title: "FileVault full disk encryption",
            category: .data,
            commands: ["/usr/bin/fdesetup status"],
            mappings: [
                mapping(.ukNCSC, "Configure essential security controls", "Enable encryption and escrow recovery keys to enterprise management where applicable."),
                mapping(.asdISM, "Data-at-rest protection", "Protect stored data with approved cryptographic controls."),
                mapping(.cis, "FileVault", "Enable full disk encryption for local storage."),
                mapping(.usNIST, "MP-04 / SC-28", "Protect media and information at rest with appropriate access and cryptographic safeguards."),
                mapping(.canadaCCCS, "3.7 Backup and Encrypt Data", "Encrypt sensitive data at rest to reduce harm from device loss or theft."),
                mapping(.nzISM, "Cryptographic and media protection", "Use encryption to reduce exposure from lost or stolen devices.")
            ],
            run: { shell in
                let output = await shell.run("/usr/bin/fdesetup", ["status"])
                let compliant = output.combined.containsInsensitive("FileVault is On")
                return result(
                    id: "filevault",
                    title: "FileVault full disk encryption",
                    category: .data,
                    state: compliant ? .compliant : .nonCompliant,
                    summary: compliant ? "FileVault is enabled." : "FileVault is not reported as enabled.",
                    evidence: output.combined,
                    remediation: "Enable FileVault in System Settings or deploy an MDM FileVault profile with recovery key escrow.",
                    fixActions: [
                        fix("Open FileVault settings", "open x-apple.systempreferences:com.apple.FileVault-Settings.extension", requiresAdmin: false, rerunAfter: false)
                    ],
                    mappings: definitionsByID["filevault"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "gatekeeper",
            title: "Gatekeeper enforcement",
            category: .platform,
            commands: ["/usr/sbin/spctl --status"],
            mappings: [
                mapping(.ukNCSC, "Gatekeeper", "Enforce Gatekeeper so only trusted apps can be opened."),
                mapping(.asdEssentialEight, "Application control", "Restrict untrusted applications and scripts from executing."),
                mapping(.asdISM, "Application control", "Prevent execution of unauthorised software."),
                mapping(.cis, "Gatekeeper", "Keep Gatekeeper enabled to restrict untrusted application execution."),
                mapping(.usNIST, "CM-07 / SI-07", "Limit functionality to authorised software and maintain system integrity controls."),
                mapping(.canadaCCCS, "3.4 Securely Configure Devices", "Configure devices to reduce execution of unauthorised or malicious software."),
                mapping(.nzISM, "Software execution control", "Limit execution to trusted software.")
            ],
            run: { shell in
                let output = await shell.run("/usr/sbin/spctl", ["--status"])
                let compliant = output.combined.containsInsensitive("assessments enabled")
                return result(
                    id: "gatekeeper",
                    title: "Gatekeeper enforcement",
                    category: .platform,
                    state: compliant ? .compliant : .nonCompliant,
                    summary: compliant ? "Gatekeeper assessments are enabled." : "Gatekeeper assessments are disabled or unreadable.",
                    evidence: output.combined,
                    remediation: "Enable Gatekeeper with `spctl --master-enable`; use MDM restrictions for hard enforcement where required.",
                    fixActions: [
                        fix(
                            "Enable Gatekeeper",
                            "\(backupCommandOutput("/usr/sbin/spctl --status", as: "gatekeeper.status")); /usr/sbin/spctl --master-enable",
                            revertTitle: "Restore previous Gatekeeper state",
                            revertCommand: "if /usr/bin/grep -qi disabled \(q("\(systemRevertDir)/gatekeeper.status.value")); then /usr/sbin/spctl --master-disable; else /usr/sbin/spctl --master-enable; fi"
                        )
                    ],
                    mappings: definitionsByID["gatekeeper"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "sip",
            title: "System Integrity Protection",
            category: .platform,
            commands: ["/usr/bin/csrutil status"],
            mappings: [
                mapping(.ukNCSC, "Startup security policies", "Preserve platform integrity controls appropriate to the device type."),
                mapping(.asdISM, "Operating system hardening", "Keep vendor security mechanisms enabled unless formally exempted."),
                mapping(.cis, "System Integrity Protection", "Ensure SIP remains enabled."),
                mapping(.usNIST, "CM-06 / SI-07", "Maintain secure configuration settings and protect operating system integrity."),
                mapping(.canadaCCCS, "3.4 Securely Configure Devices", "Keep built-in security features enabled as part of device hardening."),
                mapping(.nzISM, "Operating system integrity", "Protect system files and privileged runtime behaviour.")
            ],
            run: { shell in
                let output = await shell.run("/usr/bin/csrutil", ["status"])
                let compliant = output.combined.containsInsensitive("enabled")
                return result(
                    id: "sip",
                    title: "System Integrity Protection",
                    category: .platform,
                    state: compliant ? .compliant : .nonCompliant,
                    summary: compliant ? "SIP is enabled." : "SIP is disabled or not confirmed.",
                    evidence: output.combined,
                    remediation: "Re-enable SIP from macOS Recovery with `csrutil enable`, then reboot.",
                    mappings: definitionsByID["sip"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "firewall",
            title: "Application firewall",
            category: .network,
            commands: ["/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"],
            mappings: [
                mapping(.asdISM, "Network services hardening", "Minimise exposed network services on endpoints."),
                mapping(.ukNCSC, "Protect network access", "Apply endpoint controls that reduce unauthorised network access."),
                mapping(.cis, "Firewall", "Enable the macOS application firewall."),
                mapping(.usNIST, "SC-07", "Monitor and control communications at external boundaries and key internal boundaries."),
                mapping(.canadaCCCS, "3.9 Establish Basic Perimeter Defences", "Use endpoint and network defences to restrict unsolicited inbound access."),
                mapping(.nzISM, "Network access control", "Restrict unsolicited inbound connections.")
            ],
            run: { shell in
                let output = await shell.run("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getglobalstate"])
                let compliant = output.combined.containsInsensitive("enabled")
                return result(
                    id: "firewall",
                    title: "Application firewall",
                    category: .network,
                    state: compliant ? .compliant : .nonCompliant,
                    summary: compliant ? "The macOS application firewall is enabled." : "The macOS application firewall is disabled.",
                    evidence: output.combined,
                    remediation: "Enable the firewall in System Settings or with MDM Firewall payloads.",
                    fixActions: [
                        fix(
                            "Enable firewall",
                            "\(backupCommandOutput("/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate", as: "firewall.globalstate")); /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on",
                            revertTitle: "Restore previous firewall state",
                            revertCommand: "if /usr/bin/grep -qi disabled \(q("\(systemRevertDir)/firewall.globalstate.value")); then /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off; else /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on; fi"
                        )
                    ],
                    mappings: definitionsByID["firewall"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "stealth",
            title: "Firewall stealth mode",
            category: .network,
            commands: ["/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode"],
            mappings: [
                mapping(.asdISM, "Endpoint hardening", "Reduce endpoint discoverability and unauthorised network probing."),
                mapping(.nzISM, "Network hardening", "Limit network information disclosure."),
                mapping(.cis, "Firewall stealth mode", "Enable stealth mode where operationally suitable."),
                mapping(.usNIST, "SC-07", "Reduce unauthorised network discovery and boundary exposure where operationally appropriate."),
                mapping(.canadaCCCS, "3.9 Establish Basic Perimeter Defences", "Limit unnecessary network exposure and probing responses."),
                mapping(.ukNCSC, "Protect network access", "Apply network controls consistent with organisational risk.")
            ],
            run: { shell in
                let output = await shell.run("/usr/libexec/ApplicationFirewall/socketfilterfw", ["--getstealthmode"])
                let text = output.combined.lowercased()
                let compliant = text.contains("enabled") || text.contains("stealth mode is on")
                return result(
                    id: "stealth",
                    title: "Firewall stealth mode",
                    category: .network,
                    state: compliant ? .compliant : .needsReview,
                    summary: compliant ? "Stealth mode is enabled." : "Stealth mode is not enabled.",
                    evidence: output.combined,
                    remediation: "Enable stealth mode where compatible with operational monitoring and support requirements.",
                    fixActions: [
                        fix(
                            "Enable stealth mode",
                            "\(backupCommandOutput("/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode", as: "firewall.stealthmode")); /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on",
                            revertTitle: "Restore previous stealth mode state",
                            revertCommand: "if /usr/bin/grep -qiE 'disabled|off' \(q("\(systemRevertDir)/firewall.stealthmode.value")); then /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode off; else /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on; fi"
                        )
                    ],
                    mappings: definitionsByID["stealth"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "software-update",
            title: "Automatic macOS security updates",
            category: .updates,
            commands: [
                "/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled",
                "/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload",
                "/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall",
                "/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate ConfigDataInstall"
            ],
            mappings: [
                mapping(.asdEssentialEight, "Patch operating systems", "Apply operating system security updates promptly."),
                mapping(.ukNCSC, "Automatic software updates", "Enable automatic software updates for the operating system and applications."),
                mapping(.asdISM, "Patch management", "Identify and apply security patches in a timely manner."),
                mapping(.cis, "Software updates", "Enable automatic update checks, downloads and critical security updates."),
                mapping(.usNIST, "SI-02", "Identify, report and correct system flaws in a timely manner."),
                mapping(.canadaCCCS, "3.2 Automatically Patch Operating Systems and Applications", "Automatically patch operating systems and applications wherever possible."),
                mapping(.nzISM, "Patch management", "Keep operating systems and security data current.")
            ],
            run: { shell in
                let keys = ["AutomaticCheckEnabled", "AutomaticDownload", "CriticalUpdateInstall", "ConfigDataInstall"]
                var outputs: [ShellOutput] = []
                for key in keys {
                    outputs.append(await shell.runAudited("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.SoftwareUpdate", key], preferAdmin: true))
                }
                let failed = outputs.filter { !defaultEnabled($0.combined) }
                let state: ComplianceState = failed.isEmpty ? .compliant : .nonCompliant
                let evidence = outputs.map { "\($0.command)\n\($0.combined.isEmpty ? "(no value)" : $0.combined)" }.joined(separator: "\n\n")
                return result(
                    id: "software-update",
                    title: "Automatic macOS security updates",
                    category: .updates,
                    state: state,
                    summary: failed.isEmpty ? "Core automatic update settings are enabled." : "One or more automatic update settings are not enabled.",
                    evidence: evidence,
                    remediation: "Enable automatic update checking, downloads, critical updates and configuration data through System Settings or MDM.",
                    fixActions: [
                        fix(
                            "Enable automatic security updates",
                            "\(backupSystemPlist("/Library/Preferences/com.apple.SoftwareUpdate.plist", as: "com.apple.SoftwareUpdate.securityUpdates.plist")); /usr/bin/defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true; /usr/bin/defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload -bool true; /usr/bin/defaults write /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall -bool true; /usr/bin/defaults write /Library/Preferences/com.apple.SoftwareUpdate ConfigDataInstall -bool true; /usr/bin/killall cfprefsd 2>/dev/null || true",
                            revertTitle: "Restore previous software update settings",
                            revertCommand: restoreSystemPlist("/Library/Preferences/com.apple.SoftwareUpdate.plist", from: "com.apple.SoftwareUpdate.securityUpdates.plist")
                        )
                    ],
                    mappings: definitionsByID["software-update"]!.mappings,
                    commands: outputs.map(\.command)
                )
            }
        ),
        AuditDefinition(
            id: "screen-lock",
            title: "Screen lock after inactivity",
            category: .identity,
            commands: [
                "/usr/bin/defaults read com.apple.screensaver askForPassword",
                "/usr/bin/defaults read com.apple.screensaver askForPasswordDelay",
                "/usr/bin/defaults -currentHost read com.apple.screensaver idleTime"
            ],
            mappings: [
                mapping(.ukNCSC, "Screen lock", "Set the screen to lock after 10 minutes of inactivity."),
                mapping(.asdISM, "Session locking", "Lock unattended sessions after an inactivity period."),
                mapping(.cis, "Screen saver and lock", "Require password promptly after sleep or screen saver and enforce inactivity lock."),
                mapping(.usNIST, "AC-11", "Terminate or lock sessions after a defined period of inactivity."),
                mapping(.canadaCCCS, "3.5 Use Strong User Authentication", "Require re-authentication to protect unattended user sessions."),
                mapping(.nzISM, "Session lock", "Protect unattended devices from unauthorised use.")
            ],
            run: { shell in
                async let ask = shell.run("/usr/bin/defaults", ["read", "com.apple.screensaver", "askForPassword"])
                async let delay = shell.run("/usr/bin/defaults", ["read", "com.apple.screensaver", "askForPasswordDelay"])
                async let idle = shell.run("/usr/bin/defaults", ["-currentHost", "read", "com.apple.screensaver", "idleTime"])
                let outputs = await [ask, delay, idle]
                let askOK = defaultEnabled(outputs[0].combined)
                let delayValue = Int(outputs[1].combined.trimmed) ?? Int.max
                let idleValue = Int(outputs[2].combined.trimmed) ?? Int.max
                let compliant = askOK && delayValue <= 5 && idleValue <= 600
                return result(
                    id: "screen-lock",
                    title: "Screen lock after inactivity",
                    category: .identity,
                    state: compliant ? .compliant : .nonCompliant,
                    summary: compliant ? "Password-on-wake is enabled and idle lock is within 10 minutes." : "Password-on-wake or the 10 minute inactivity target is not met.",
                    evidence: outputs.map { "\($0.command)\n\($0.combined.isEmpty ? "(no value)" : $0.combined)" }.joined(separator: "\n\n"),
                    remediation: "Require password immediately after sleep or screen saver begins and set idle lock to 600 seconds or less.",
                    fixActions: [
                        fix(
                            "Apply 10 minute lock policy",
                            "\(backupUserDefault("com.apple.screensaver", "askForPassword", as: "screensaver.askForPassword")); \(backupUserDefault("com.apple.screensaver", "askForPasswordDelay", as: "screensaver.askForPasswordDelay")); \(backupUserDefault("com.apple.screensaver", "idleTime", as: "screensaver.idleTime", currentHost: true)); /usr/bin/defaults write com.apple.screensaver askForPassword -int 1; /usr/bin/defaults write com.apple.screensaver askForPasswordDelay -int 0; /usr/bin/defaults -currentHost write com.apple.screensaver idleTime -int 600; /usr/bin/killall cfprefsd 2>/dev/null || true",
                            requiresAdmin: false,
                            revertTitle: "Restore previous screen lock settings",
                            revertCommand: "\(restoreUserIntDefault("com.apple.screensaver", "askForPassword", from: "screensaver.askForPassword")); \(restoreUserIntDefault("com.apple.screensaver", "askForPasswordDelay", from: "screensaver.askForPasswordDelay")); \(restoreUserIntDefault("com.apple.screensaver", "idleTime", from: "screensaver.idleTime", currentHost: true))"
                        )
                    ],
                    mappings: definitionsByID["screen-lock"]!.mappings,
                    commands: outputs.map(\.command)
                )
            }
        ),
        AuditDefinition(
            id: "remote-login",
            title: "Remote Login SSH exposure",
            category: .network,
            commands: ["/usr/sbin/systemsetup -getremotelogin"],
            mappings: [
                mapping(.asdEssentialEight, "Restrict administrative privileges", "Reduce unnecessary administrative access paths."),
                mapping(.asdISM, "Remote access", "Disable or tightly control remote administration services."),
                mapping(.cis, "Remote Login", "Disable SSH Remote Login unless formally required."),
                mapping(.usNIST, "AC-17 / AC-06", "Authorise, restrict and monitor remote access and privileged functions."),
                mapping(.canadaCCCS, "3.12 Implement Access Control and Authorization", "Restrict administrative access paths to authorised users and business needs."),
                mapping(.nzISM, "Remote access", "Restrict remote access to authorised users and services.")
            ],
            run: { shell in
                let output = await shell.runAudited("/usr/sbin/systemsetup", ["-getremotelogin"], preferAdmin: true)
                let off = output.combined.containsInsensitive("Off")
                return result(
                    id: "remote-login",
                    title: "Remote Login SSH exposure",
                    category: .network,
                    state: off ? .compliant : .needsReview,
                    summary: off ? "Remote Login is off." : "Remote Login appears enabled or could not be confirmed.",
                    evidence: output.combined,
                    remediation: "Disable Remote Login unless there is a documented operational need; if required, restrict users and monitor access. On recent macOS versions this may need System Settings, MDM, or Full Disk Access for the management tool.",
                    fixActions: [
                        fix("Open Sharing settings", "open x-apple.systempreferences:com.apple.Sharing-Settings.extension", requiresAdmin: false, rerunAfter: false)
                    ],
                    mappings: definitionsByID["remote-login"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "remote-apple-events",
            title: "Remote Apple Events",
            category: .network,
            commands: ["/usr/sbin/systemsetup -getremoteappleevents"],
            mappings: [
                mapping(.asdISM, "Service minimisation", "Disable unnecessary services."),
                mapping(.cis, "Remote Apple Events", "Disable Remote Apple Events unless required."),
                mapping(.usNIST, "CM-07", "Configure systems to provide only essential capabilities."),
                mapping(.canadaCCCS, "3.4 Securely Configure Devices", "Disable unnecessary services and remote management features."),
                mapping(.nzISM, "Endpoint hardening", "Minimise remotely accessible management features.")
            ],
            run: { shell in
                let output = await shell.runAudited("/usr/sbin/systemsetup", ["-getremoteappleevents"], preferAdmin: true)
                let off = output.combined.containsInsensitive("Off")
                return result(
                    id: "remote-apple-events",
                    title: "Remote Apple Events",
                    category: .network,
                    state: off ? .compliant : .nonCompliant,
                    summary: off ? "Remote Apple Events is off." : "Remote Apple Events is enabled or unreadable.",
                    evidence: output.combined,
                    remediation: "Disable Remote Apple Events unless specifically required and approved. On recent macOS versions this may need System Settings, MDM, or Full Disk Access for the management tool.",
                    fixActions: [
                        fix("Open Sharing settings", "open x-apple.systempreferences:com.apple.Sharing-Settings.extension", requiresAdmin: false, rerunAfter: false)
                    ],
                    mappings: definitionsByID["remote-apple-events"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "guest-user",
            title: "Guest account",
            category: .identity,
            commands: ["/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled"],
            mappings: [
                mapping(.asdISM, "Account management", "Disable unnecessary accounts."),
                mapping(.nzISM, "User identification", "Ensure users are individually accountable."),
                mapping(.cis, "Guest account", "Disable guest login."),
                mapping(.usNIST, "AC-02 / IA-02", "Manage accounts and uniquely identify and authenticate users."),
                mapping(.canadaCCCS, "3.12 Implement Access Control and Authorization", "Use named accounts and disable unnecessary shared or guest access."),
                mapping(.ukNCSC, "Essential restrictions", "Apply restrictions required by organisational policy.")
            ],
            run: { shell in
                let output = await shell.runAudited("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"], preferAdmin: true)
                let disabled = output.combined.isEmpty || output.combined.trimmed == "0" || output.status != 0
                return result(
                    id: "guest-user",
                    title: "Guest account",
                    category: .identity,
                    state: disabled ? .compliant : .nonCompliant,
                    summary: disabled ? "Guest login is not enabled." : "Guest login appears enabled.",
                    evidence: output.combined.isEmpty ? "No GuestEnabled value was present; macOS defaults to disabled." : output.combined,
                    remediation: "Disable Guest User in System Settings or enforce with MDM restrictions.",
                    fixActions: [
                        fix(
                            "Disable Guest User",
                            "\(backupSystemDefault("/Library/Preferences/com.apple.loginwindow", "GuestEnabled", as: "loginwindow.GuestEnabled")); /usr/bin/defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false; /usr/bin/killall cfprefsd 2>/dev/null || true",
                            revertTitle: "Restore previous Guest User setting",
                            revertCommand: restoreSystemBoolDefault("/Library/Preferences/com.apple.loginwindow", "GuestEnabled", from: "loginwindow.GuestEnabled")
                        )
                    ],
                    mappings: definitionsByID["guest-user"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "mdm",
            title: "MDM enrolment",
            category: .management,
            commands: ["/usr/bin/profiles status -type enrollment"],
            mappings: [
                mapping(.ukNCSC, "Prepare your deployment", "Use Apple Business Manager and MDM to apply controls before access to enterprise resources."),
                mapping(.asdISM, "Configuration management", "Centrally manage security configuration where applicable."),
                mapping(.cis, "Managed configuration", "Use managed configuration profiles for repeatable endpoint hardening."),
                mapping(.usNIST, "CM-02 / CM-06", "Establish, maintain and enforce secure configuration baselines."),
                mapping(.canadaCCCS, "3.4 Securely Configure Devices", "Apply secure configuration baselines consistently across managed devices."),
                mapping(.nzISM, "System management", "Maintain managed configuration baselines.")
            ],
            run: { shell in
                let output = await shell.runAudited("/usr/bin/profiles", ["status", "-type", "enrollment"], preferAdmin: true)
                let enrolled = output.combined.containsInsensitive("MDM enrollment: Yes") || output.combined.containsInsensitive("Enrolled via DEP: Yes")
                return result(
                    id: "mdm",
                    title: "MDM enrolment",
                    category: .management,
                    state: enrolled ? .compliant : .needsReview,
                    summary: enrolled ? "The Mac reports MDM enrolment." : "No MDM enrolment was detected.",
                    evidence: output.combined,
                    remediation: "Enrol corporate Macs in MDM/ADE and enforce the relevant security profiles; unmanaged personal devices may need a documented exception.",
                    mappings: definitionsByID["mdm"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "xprotect",
            title: "XProtect and security data",
            category: .malware,
            commands: [
                "/usr/sbin/pkgutil --pkgs | /usr/bin/grep -i '^com\\.apple\\.pkg\\.XProtectPayloads'",
                "/usr/bin/defaults read /Library/Preferences/com.apple.SoftwareUpdate ConfigDataInstall"
            ],
            mappings: [
                mapping(.ukNCSC, "Protect devices from malware", "Use macOS XProtect visibility and add enterprise anti-malware/EDR where required."),
                mapping(.asdEssentialEight, "Patch applications", "Keep security tooling and applications current."),
                mapping(.asdISM, "Malicious code protection", "Deploy and update malware protections."),
                mapping(.cis, "Malware protection", "Keep XProtect and security data updates current."),
                mapping(.usNIST, "SI-03 / SI-02", "Deploy malicious code protection and keep protection mechanisms updated."),
                mapping(.canadaCCCS, "3.3 Enable Security Software", "Enable and maintain anti-malware or endpoint security software."),
                mapping(.nzISM, "Malicious code protection", "Maintain malicious code detection and prevention capabilities.")
            ],
            run: { shell in
                async let pkg = shell.runShell("/usr/sbin/pkgutil --pkgs | /usr/bin/grep -i '^com\\.apple\\.pkg\\.XProtectPayloads' || true")
                async let cfg = shell.runAudited("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.SoftwareUpdate", "ConfigDataInstall"], preferAdmin: true)
                let outputs = await [pkg, cfg]
                let hasXProtect = !outputs[0].combined.trimmed.isEmpty
                let autoData = defaultEnabled(outputs[1].combined)
                let state: ComplianceState = hasXProtect && autoData ? .compliant : .needsReview
                return result(
                    id: "xprotect",
                    title: "XProtect and security data",
                    category: .malware,
                    state: state,
                    summary: hasXProtect && autoData ? "XProtect payloads are installed and config data updates are enabled." : "XProtect or security data update status needs review.",
                    evidence: outputs.map { "\($0.command)\n\($0.combined.isEmpty ? "(no value)" : $0.combined)" }.joined(separator: "\n\n"),
                    remediation: "Ensure security data updates are enabled and validate enterprise EDR/AV coverage separately.",
                    fixActions: [
                        fix(
                            "Enable security data updates",
                            "\(backupSystemPlist("/Library/Preferences/com.apple.SoftwareUpdate.plist", as: "com.apple.SoftwareUpdate.configDataInstall.plist")); /usr/bin/defaults write /Library/Preferences/com.apple.SoftwareUpdate ConfigDataInstall -bool true; /usr/sbin/softwareupdate --background-critical; /usr/bin/killall cfprefsd 2>/dev/null || true",
                            revertTitle: "Restore previous security data update setting",
                            revertCommand: restoreSystemPlist("/Library/Preferences/com.apple.SoftwareUpdate.plist", from: "com.apple.SoftwareUpdate.configDataInstall.plist")
                        )
                    ],
                    mappings: definitionsByID["xprotect"]!.mappings,
                    commands: outputs.map(\.command)
                )
            }
        ),
        AuditDefinition(
            id: "icloud",
            title: "Personal iCloud usage",
            category: .data,
            commands: ["/usr/bin/defaults read MobileMeAccounts Accounts"],
            mappings: [
                mapping(.ukNCSC, "Protect platform syncing accounts", "Do not allow personal iCloud accounts in enterprise environments unless explicitly accepted."),
                mapping(.asdISM, "Cloud service control", "Control synchronisation of sensitive organisational data."),
                mapping(.cis, "iCloud services", "Restrict iCloud services where organisational data control requires it."),
                mapping(.usNIST, "AC-20 / SC-07", "Control use of external systems and external information-sharing paths."),
                mapping(.canadaCCCS, "3.10 Secure Cloud and Outsourced IT Services", "Assess and control outsourced or cloud services that can store organisational data."),
                mapping(.nzISM, "Information release and cloud services", "Control data synchronisation to external services.")
            ],
            run: { shell in
                let output = await shell.run("/usr/bin/defaults", ["read", "MobileMeAccounts", "Accounts"])
                let hasAccount = output.status == 0 && !output.combined.trimmed.isEmpty && !output.combined.contains("does not exist")
                return result(
                    id: "icloud",
                    title: "Personal iCloud usage",
                    category: .data,
                    state: hasAccount ? .needsReview : .compliant,
                    summary: hasAccount ? "An iCloud account is visible for the current user; enterprise policy review is required." : "No current-user iCloud account was found by this local check.",
                    evidence: output.combined.isEmpty ? "No MobileMeAccounts data returned." : output.combined,
                    remediation: "For enterprise devices, restrict personal iCloud sign-in or sync classes with MDM; document exceptions for BYOD or non-sensitive use.",
                    mappings: definitionsByID["icloud"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "vpn",
            title: "VPN configuration",
            category: .network,
            commands: ["/usr/sbin/scutil --nc list"],
            mappings: [
                mapping(.ukNCSC, "Protect network access", "Use VPN controls where required; macOS does not provide always-on VPN out of the box."),
                mapping(.asdISM, "Remote access", "Protect remote network access with approved secure channels."),
                mapping(.cis, "Remote access", "Protect remote access paths with managed secure connectivity."),
                mapping(.usNIST, "AC-17 / SC-13", "Protect remote access sessions and use approved cryptographic protections."),
                mapping(.canadaCCCS, "3.8 Secure Mobility", "Secure remote and mobile access to organisational services."),
                mapping(.nzISM, "Remote access", "Secure remote access paths using managed controls.")
            ],
            run: { shell in
                let output = await shell.run("/usr/sbin/scutil", ["--nc", "list"])
                let hasVPN = output.combined.contains("(") && !output.combined.contains("No services")
                return result(
                    id: "vpn",
                    title: "VPN configuration",
                    category: .network,
                    state: hasVPN ? .needsReview : .needsReview,
                    summary: hasVPN ? "VPN services are configured; always-on enforcement must be verified in MDM or the VPN client." : "No VPN services were found; this may be acceptable only if remote access does not require VPN.",
                    evidence: output.combined,
                    remediation: "Verify whether organisational policy requires VPN, always-on VPN, per-app VPN or zero-trust access controls.",
                    mappings: definitionsByID["vpn"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "os-version",
            title: "macOS version currency",
            category: .updates,
            commands: ["/usr/bin/sw_vers"],
            mappings: [
                mapping(.asdEssentialEight, "Patch operating systems", "Run supported operating system versions and apply security updates promptly."),
                mapping(.cis, "Software updates", "Maintain supported and patched macOS versions."),
                mapping(.usNIST, "SI-02", "Identify and correct system flaws in a timely manner."),
                mapping(.canadaCCCS, "3.2 Automatically Patch Operating Systems and Applications", "Keep operating systems current."),
                mapping(.ukNCSC, "Keeping devices and software up to date", "Use supported devices that continue receiving updates."),
                mapping(.nzISM, "Patch management", "Keep operating systems supported and current.")
            ],
            run: { shell in
                let output = await shell.run("/usr/bin/sw_vers")
                let versionLine = output.combined.split(separator: "\n").first { $0.contains("ProductVersion") }.map(String.init) ?? output.combined
                let version = versionLine.split(separator: "\t").last.map(String.init) ?? ""
                let major = Int(version.split(separator: ".").first ?? "") ?? 0
                let state: ComplianceState = major >= 14 ? .compliant : .needsReview
                return result(
                    id: "os-version",
                    title: "macOS version currency",
                    category: .updates,
                    state: state,
                    summary: major >= 14 ? "The detected macOS major version is within the app's supported audit range." : "The detected macOS major version may be outside current support expectations.",
                    severity: .high,
                    evidence: output.combined,
                    remediation: "Confirm the Mac is on an Apple-supported macOS release and install pending security updates.",
                    remediationArtifacts: [
                        shellArtifact("Open software update", "open x-apple.systempreferences:com.apple.Software-Update-Settings.extension")
                    ],
                    fixActions: [
                        fix("Open Software Update", "open x-apple.systempreferences:com.apple.Software-Update-Settings.extension", requiresAdmin: false, rerunAfter: false)
                    ],
                    mappings: definitionsByID["os-version"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "file-sharing",
            title: "File Sharing service",
            category: .network,
            commands: ["/bin/launchctl print-disabled system"],
            mappings: [
                mapping(.asdISM, "Service minimisation", "Disable unnecessary network services."),
                mapping(.cis, "File Sharing", "Disable file sharing unless required."),
                mapping(.usNIST, "CM-07 / SC-07", "Provide only essential capabilities and restrict network exposure."),
                mapping(.canadaCCCS, "3.9 Establish Basic Perimeter Defences", "Restrict unsolicited inbound access."),
                mapping(.nzISM, "Network services", "Disable unnecessary services.")
            ],
            run: { shell in
                let output = await shell.runAudited("/bin/launchctl", ["print-disabled", "system"], preferAdmin: true)
                let text = output.combined
                let disabled = launchctlDisabled(text, "com.apple.smbd") || launchctlDisabled(text, "com.apple.AppleFileServer")
                let enabled = launchctlEnabled(text, "com.apple.smbd") || launchctlEnabled(text, "com.apple.AppleFileServer")
                return result(
                    id: "file-sharing",
                    title: "File Sharing service",
                    category: .network,
                    state: disabled ? .compliant : (enabled ? .needsReview : .needsReview),
                    summary: disabled ? "File sharing launch services appear disabled." : "File sharing service state needs review; it may be enabled or not explicitly managed.",
                    severity: .medium,
                    requiresAdmin: true,
                    evidence: text,
                    remediation: "Disable File Sharing unless required; if required, restrict shares and users.",
                    remediationArtifacts: [
                        shellArtifact("Disable SMB file sharing", "sudo launchctl disable system/com.apple.smbd")
                    ],
                    fixActions: [
                        fix(
                            "Disable File Sharing services",
                            "\(backupCommandOutput("/bin/launchctl print-disabled system", as: "file-sharing.launchctl")); /bin/launchctl disable system/com.apple.smbd; /bin/launchctl disable system/com.apple.AppleFileServer",
                            revertTitle: "Restore previous File Sharing service state",
                            revertCommand: "if /usr/bin/grep -Eq '\"com.apple.smbd\" => (true|disabled)' \(q("\(systemRevertDir)/file-sharing.launchctl.value")); then /bin/launchctl disable system/com.apple.smbd; else /bin/launchctl enable system/com.apple.smbd; fi; if /usr/bin/grep -Eq '\"com.apple.AppleFileServer\" => (true|disabled)' \(q("\(systemRevertDir)/file-sharing.launchctl.value")); then /bin/launchctl disable system/com.apple.AppleFileServer; else /bin/launchctl enable system/com.apple.AppleFileServer; fi"
                        )
                    ],
                    mappings: definitionsByID["file-sharing"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "screen-sharing",
            title: "Screen Sharing service",
            category: .network,
            commands: ["/bin/launchctl print-disabled system"],
            mappings: [
                mapping(.asdISM, "Remote access", "Disable or tightly control remote administration services."),
                mapping(.cis, "Screen Sharing", "Disable screen sharing unless required."),
                mapping(.usNIST, "AC-17 / CM-07", "Restrict remote access and unnecessary capabilities."),
                mapping(.canadaCCCS, "3.12 Implement Access Control and Authorization", "Restrict remote access to authorised users."),
                mapping(.nzISM, "Remote access", "Restrict remote administration services.")
            ],
            run: { shell in
                let output = await shell.runAudited("/bin/launchctl", ["print-disabled", "system"], preferAdmin: true)
                let text = output.combined
                let disabled = launchctlDisabled(text, "com.apple.screensharing")
                let enabled = launchctlEnabled(text, "com.apple.screensharing")
                return result(
                    id: "screen-sharing",
                    title: "Screen Sharing service",
                    category: .network,
                    state: disabled ? .compliant : (enabled ? .needsReview : .needsReview),
                    summary: disabled ? "Screen Sharing appears disabled." : "Screen Sharing service state needs review.",
                    severity: .high,
                    requiresAdmin: true,
                    evidence: text,
                    remediation: "Disable Screen Sharing unless required; if required, restrict allowed users and monitor access.",
                    remediationArtifacts: [
                        shellArtifact("Disable Screen Sharing", "sudo launchctl disable system/com.apple.screensharing")
                    ],
                    fixActions: [
                        fix(
                            "Disable Screen Sharing",
                            "\(backupCommandOutput("/bin/launchctl print-disabled system", as: "screen-sharing.launchctl")); /bin/launchctl disable system/com.apple.screensharing",
                            revertTitle: "Restore previous Screen Sharing service state",
                            revertCommand: "if /usr/bin/grep -Eq '\"com.apple.screensharing\" => (true|disabled)' \(q("\(systemRevertDir)/screen-sharing.launchctl.value")); then /bin/launchctl disable system/com.apple.screensharing; else /bin/launchctl enable system/com.apple.screensharing; fi"
                        )
                    ],
                    mappings: definitionsByID["screen-sharing"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "automatic-login",
            title: "Automatic login",
            category: .identity,
            commands: ["/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow autoLoginUser"],
            mappings: [
                mapping(.asdISM, "Authentication", "Require users to authenticate before accessing systems."),
                mapping(.cis, "Automatic login", "Disable automatic login."),
                mapping(.usNIST, "IA-02", "Identify and authenticate users."),
                mapping(.canadaCCCS, "3.5 Use Strong User Authentication", "Require strong authentication for device access."),
                mapping(.nzISM, "User authentication", "Authenticate users before granting access.")
            ],
            run: { shell in
                let output = await shell.runAudited("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"], preferAdmin: true)
                let enabled = output.status == 0 && !output.combined.trimmed.isEmpty && !output.combined.contains("does not exist")
                return result(
                    id: "automatic-login",
                    title: "Automatic login",
                    category: .identity,
                    state: enabled ? .nonCompliant : .compliant,
                    summary: enabled ? "Automatic login appears enabled for a local user." : "Automatic login is not configured.",
                    severity: .critical,
                    evidence: enabled ? output.combined : "No autoLoginUser value was present.",
                    remediation: "Disable automatic login and require authentication at startup.",
                    remediationArtifacts: [
                        shellArtifact("Remove automatic login user", "sudo defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser")
                    ],
                    fixActions: [
                        fix(
                            "Disable automatic login",
                            "\(backupSystemDefault("/Library/Preferences/com.apple.loginwindow", "autoLoginUser", as: "loginwindow.autoLoginUser")); /usr/bin/defaults delete /Library/Preferences/com.apple.loginwindow autoLoginUser 2>/dev/null || true; /usr/bin/killall cfprefsd 2>/dev/null || true",
                            revertTitle: "Restore previous automatic login setting",
                            revertCommand: restoreSystemStringDefault("/Library/Preferences/com.apple.loginwindow", "autoLoginUser", from: "loginwindow.autoLoginUser")
                        )
                    ],
                    mappings: definitionsByID["automatic-login"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "password-hints",
            title: "Password hints",
            category: .identity,
            commands: ["/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow RetriesUntilHint"],
            mappings: [
                mapping(.asdISM, "Authentication", "Avoid exposing authentication hints that aid guessing."),
                mapping(.cis, "Password hints", "Disable password hints."),
                mapping(.usNIST, "IA-05", "Manage authenticator information securely."),
                mapping(.canadaCCCS, "3.5 Use Strong User Authentication", "Avoid weak authentication aids."),
                mapping(.nzISM, "Authentication", "Protect authentication information.")
            ],
            run: { shell in
                let output = await shell.runAudited("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.loginwindow", "RetriesUntilHint"], preferAdmin: true)
                let value = Int(output.combined.trimmed) ?? 0
                let compliant = output.status != 0 || value == 0
                return result(
                    id: "password-hints",
                    title: "Password hints",
                    category: .identity,
                    state: compliant ? .compliant : .nonCompliant,
                    summary: compliant ? "Password hints are disabled or not configured." : "Password hints may be shown after failed login attempts.",
                    severity: .medium,
                    evidence: output.combined.isEmpty ? "No RetriesUntilHint value was present." : output.combined,
                    remediation: "Disable password hints by setting RetriesUntilHint to 0.",
                    remediationArtifacts: [
                        shellArtifact("Disable password hints", "sudo defaults write /Library/Preferences/com.apple.loginwindow RetriesUntilHint -int 0")
                    ],
                    fixActions: [
                        fix(
                            "Disable password hints",
                            "\(backupSystemDefault("/Library/Preferences/com.apple.loginwindow", "RetriesUntilHint", as: "loginwindow.RetriesUntilHint")); /usr/bin/defaults write /Library/Preferences/com.apple.loginwindow RetriesUntilHint -int 0; /usr/bin/killall cfprefsd 2>/dev/null || true",
                            revertTitle: "Restore previous password hint setting",
                            revertCommand: restoreSystemIntDefault("/Library/Preferences/com.apple.loginwindow", "RetriesUntilHint", from: "loginwindow.RetriesUntilHint")
                        )
                    ],
                    mappings: definitionsByID["password-hints"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "auditd",
            title: "Audit daemon",
            category: .management,
            commands: [
                "/bin/launchctl print-disabled system",
                "/bin/launchctl print system/com.apple.auditd"
            ],
            mappings: [
                mapping(.asdISM, "Event logging", "Collect security-relevant event logs."),
                mapping(.cis, "Audit and accountability", "Ensure auditd is enabled."),
                mapping(.usNIST, "AU-02 / AU-12", "Generate and retain audit records for defined events."),
                mapping(.canadaCCCS, "3.1 Develop an Incident Response Plan", "Maintain evidence sources needed to investigate incidents."),
                mapping(.nzISM, "Event logging", "Generate logs for security-relevant events.")
            ],
            run: { shell in
                async let disabledOutput = shell.runAudited("/bin/launchctl", ["print-disabled", "system"], preferAdmin: true)
                async let serviceOutput = shell.runAudited("/bin/launchctl", ["print", "system/com.apple.auditd"], preferAdmin: true)
                let outputs = await [disabledOutput, serviceOutput]
                let disabled = launchctlDisabled(outputs[0].combined, "com.apple.auditd")
                let running = outputs[1].status == 0 && outputs[1].combined.containsInsensitive("state = running")
                let evidence = outputs.map { "\($0.command)\n\($0.combined.isEmpty ? "(no output)" : $0.combined)" }.joined(separator: "\n\n")
                return result(
                    id: "auditd",
                    title: "Audit daemon",
                    category: .management,
                    state: running ? .compliant : .needsReview,
                    summary: running ? "auditd is loaded and running." : (disabled ? "auditd is disabled or not loaded." : "auditd is enabled but not confirmed as running."),
                    severity: .high,
                    requiresAdmin: true,
                    evidence: evidence,
                    remediation: "Ensure auditd is enabled and audit retention settings meet policy.",
                    fixActions: [
                        fix(
                            "Enable and start auditd",
                            "\(backupCommandOutput("/bin/launchctl print-disabled system", as: "auditd.launchctl")); /bin/launchctl enable system/com.apple.auditd; /bin/launchctl print system/com.apple.auditd >/dev/null 2>&1 || /bin/launchctl bootstrap system /System/Library/LaunchDaemons/com.apple.auditd.plist; /bin/launchctl kickstart -k system/com.apple.auditd",
                            revertTitle: "Restore previous auditd launch state",
                            revertCommand: "if /usr/bin/grep -Eq '\"com.apple.auditd\" => (true|disabled)' \(q("\(systemRevertDir)/auditd.launchctl.value")); then /bin/launchctl disable system/com.apple.auditd; else /bin/launchctl enable system/com.apple.auditd; fi"
                        )
                    ],
                    mappings: definitionsByID["auditd"]!.mappings,
                    commands: outputs.map(\.command)
                )
            }
        ),
        AuditDefinition(
            id: "time-machine",
            title: "Backup destination",
            category: .data,
            commands: ["/usr/bin/tmutil destinationinfo"],
            mappings: [
                mapping(.asdEssentialEight, "Regular backups", "Maintain backups that support recovery."),
                mapping(.asdISM, "Backups", "Back up important data and test restoration."),
                mapping(.cis, "Time Machine", "Configure backups where required."),
                mapping(.usNIST, "CP-09 / CP-10", "Back up system-level and user-level information and support recovery after disruption."),
                mapping(.canadaCCCS, "3.7 Backup and Encrypt Data", "Back up and encrypt important data."),
                mapping(.nzISM, "Backups", "Maintain recoverable backups.")
            ],
            run: { shell in
                let output = await shell.run("/usr/bin/tmutil", ["destinationinfo"])
                let configured = output.status == 0 && output.combined.containsInsensitive("Name")
                return result(
                    id: "time-machine",
                    title: "Backup destination",
                    category: .data,
                    state: configured ? .needsReview : .needsReview,
                    summary: configured ? "A Time Machine destination is configured; encryption and restore testing need review." : "No Time Machine destination was confirmed.",
                    severity: .high,
                    evidence: output.combined,
                    remediation: "Confirm backups are encrypted, recent, monitored and restore-tested. Managed environments may use a non-Time-Machine backup product.",
                    mappings: definitionsByID["time-machine"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "ssh-root-login",
            title: "SSH root login setting",
            category: .identity,
            commands: ["/usr/bin/grep -Ei '^\\s*PermitRootLogin\\s+' /etc/ssh/sshd_config"],
            mappings: [
                mapping(.asdISM, "Privileged access", "Restrict direct privileged authentication."),
                mapping(.cis, "SSH hardening", "Disable direct root SSH login."),
                mapping(.usNIST, "AC-06 / IA-02", "Restrict privileged functions and authenticate individual users."),
                mapping(.canadaCCCS, "3.12 Implement Access Control and Authorization", "Restrict privileged access to authorised users."),
                mapping(.nzISM, "Privileged access", "Restrict privileged logons.")
            ],
            run: { shell in
                let output = await shell.run("/usr/bin/grep", ["-Ei", "^\\s*PermitRootLogin\\s+", "/etc/ssh/sshd_config"])
                let line = output.combined.trimmed
                let explicitlyEnabled = line.containsInsensitive("yes") || line.containsInsensitive("without-password") || line.containsInsensitive("prohibit-password")
                let compliant = !explicitlyEnabled
                return result(
                    id: "ssh-root-login",
                    title: "SSH root login setting",
                    category: .identity,
                    state: compliant ? .compliant : .nonCompliant,
                    summary: compliant ? "Direct root SSH login is not explicitly enabled." : "sshd_config appears to allow direct root SSH login.",
                    severity: .critical,
                    evidence: line.isEmpty ? "No active PermitRootLogin line found in /etc/ssh/sshd_config." : line,
                    remediation: "Set `PermitRootLogin no` and restart Remote Login if SSH is required.",
                    remediationArtifacts: [
                        manualArtifact("sshd_config setting", "Set PermitRootLogin no in /etc/ssh/sshd_config, then restart the SSH service during a maintenance window.")
                    ],
                    fixActions: [
                        fix(
                            "Set PermitRootLogin no",
                            "/bin/cp /etc/ssh/sshd_config /etc/ssh/sshd_config.machardenaudit.bak; if /usr/bin/grep -qiE '^\\s*PermitRootLogin\\s+' /etc/ssh/sshd_config; then /usr/bin/perl -0pi -e 's/^\\s*PermitRootLogin\\s+\\S+/PermitRootLogin no/im' /etc/ssh/sshd_config; else /bin/echo 'PermitRootLogin no' >> /etc/ssh/sshd_config; fi",
                            revertTitle: "Restore previous sshd_config",
                            revertCommand: "if [ -f /etc/ssh/sshd_config.machardenaudit.bak ]; then /bin/cp /etc/ssh/sshd_config.machardenaudit.bak /etc/ssh/sshd_config; fi"
                        )
                    ],
                    mappings: definitionsByID["ssh-root-login"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "admin-users",
            title: "Local admin users",
            category: .identity,
            commands: ["/usr/sbin/dseditgroup -o read admin"],
            mappings: [
                mapping(.asdEssentialEight, "Restrict administrative privileges", "Limit admin rights to users with a business need."),
                mapping(.asdISM, "Privileged access", "Manage and review privileged accounts."),
                mapping(.cis, "Administrative accounts", "Review membership of the admin group."),
                mapping(.usNIST, "AC-02 / AC-06", "Manage accounts and apply least privilege."),
                mapping(.canadaCCCS, "3.12 Implement Access Control and Authorization", "Limit privileged access."),
                mapping(.nzISM, "Privileged access", "Restrict privileged access.")
            ],
            run: { shell in
                let output = await shell.run("/usr/sbin/dseditgroup", ["-o", "read", "admin"])
                let members = output.combined.split(separator: "\n").filter { $0.contains("GroupMembership") || $0.contains("NestedGroups") }
                return result(
                    id: "admin-users",
                    title: "Local admin users",
                    category: .identity,
                    state: .needsReview,
                    summary: "Local administrator membership requires human review against authorised admin records.",
                    severity: .high,
                    evidence: members.isEmpty ? output.combined : members.joined(separator: "\n"),
                    remediation: "Remove unnecessary local admin users and use separate named admin accounts where required.",
                    mappings: definitionsByID["admin-users"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "airdrop",
            title: "AirDrop restriction",
            category: .data,
            commands: ["/usr/bin/defaults read com.apple.NetworkBrowser DisableAirDrop"],
            mappings: [
                mapping(.asdISM, "Data transfer", "Control ad hoc data transfer paths."),
                mapping(.cis, "AirDrop", "Disable AirDrop where organisational policy requires it."),
                mapping(.usNIST, "AC-20 / SC-07", "Control external systems and information transfer paths."),
                mapping(.canadaCCCS, "3.8 Secure Mobility", "Control mobile and nearby sharing exposure."),
                mapping(.ukNCSC, "Using peripherals securely", "Apply restrictions required by organisational policy."),
                mapping(.nzISM, "Information transfer", "Control external data transfer mechanisms.")
            ],
            run: { shell in
                let output = await shell.run("/usr/bin/defaults", ["read", "com.apple.NetworkBrowser", "DisableAirDrop"])
                let disabled = output.combined.trimmed == "1"
                return result(
                    id: "airdrop",
                    title: "AirDrop restriction",
                    category: .data,
                    state: disabled ? .compliant : .needsReview,
                    summary: disabled ? "AirDrop is disabled for the current user." : "AirDrop is not disabled for the current user; enterprise policy review is required.",
                    severity: .medium,
                    evidence: output.combined.isEmpty ? "No current-user DisableAirDrop value was present." : output.combined,
                    remediation: "Disable AirDrop through MDM or local policy where uncontrolled nearby file transfer is not allowed.",
                    remediationArtifacts: [
                        shellArtifact("Disable AirDrop for current user", "defaults write com.apple.NetworkBrowser DisableAirDrop -bool true")
                    ],
                    fixActions: [
                        fix(
                            "Disable AirDrop for current user",
                            "\(backupUserDefault("com.apple.NetworkBrowser", "DisableAirDrop", as: "airdrop.DisableAirDrop")); /usr/bin/defaults write com.apple.NetworkBrowser DisableAirDrop -bool true; /usr/bin/killall cfprefsd 2>/dev/null || true",
                            requiresAdmin: false,
                            revertTitle: "Restore previous AirDrop setting",
                            revertCommand: restoreUserBoolDefault("com.apple.NetworkBrowser", "DisableAirDrop", from: "airdrop.DisableAirDrop")
                        )
                    ],
                    mappings: definitionsByID["airdrop"]!.mappings,
                    commands: [output.command]
                )
            }
        ),
        AuditDefinition(
            id: "edr-presence",
            title: "Endpoint security product presence",
            category: .malware,
            commands: ["/bin/ls -1 /Library/LaunchDaemons /Library/LaunchAgents /Applications; /bin/ps -axo comm,args"],
            mappings: [
                mapping(.ukNCSC, "Protect devices from malware", "Use XProtect plus enterprise EDR or MDM security monitoring where required."),
                mapping(.asdISM, "Malicious code protection", "Deploy malicious code detection and response capabilities."),
                mapping(.cis, "Malware defenses", "Use managed malware protection appropriate to the environment."),
                mapping(.usNIST, "SI-03", "Deploy malicious code protection mechanisms."),
                mapping(.canadaCCCS, "3.3 Enable Security Software", "Enable security software."),
                mapping(.nzISM, "Malicious code protection", "Maintain malicious code detection and response.")
            ],
            run: { shell in
                let output = await shell.runShell("/bin/ls -1 /Library/LaunchDaemons /Library/LaunchAgents /Applications 2>/dev/null; /bin/ps -axo comm,args 2>/dev/null", timeout: 8)
                let known = ["crowdstrike", "falcon", "sentinelone", "defender", "mdatp", "carbonblack", "cbcloud", "jamf", "malwarebytes", "sophos", "tanium", "osquery"]
                let found = known.filter { output.combined.containsInsensitive($0) }
                return result(
                    id: "edr-presence",
                    title: "Endpoint security product presence",
                    category: .malware,
                    state: found.isEmpty ? .needsReview : .needsReview,
                    summary: found.isEmpty ? "No common EDR or endpoint security service names were detected locally." : "Possible endpoint security components detected: \(found.joined(separator: ", ")).",
                    severity: .high,
                    requiresAdmin: false,
                    evidence: found.isEmpty ? "No common product markers found in installed apps, launch agents, launch daemons, or running processes." : found.joined(separator: "\n"),
                    remediation: "Validate enterprise EDR/AV deployment, health, policy sync and telemetry in the management console.",
                    mappings: definitionsByID["edr-presence"]!.mappings,
                    commands: [output.command]
                )
            }
        )
    ] + normalizedHardeningDefinitions

    static func hardeningMappings(_ control: String, _ expectation: String, essentialEight: Bool = false) -> [StandardMapping] {
        var mappings = [
            mapping(.asdISM, control, expectation),
            mapping(.usNIST, control, expectation),
            mapping(.ukNCSC, control, expectation),
            mapping(.canadaCCCS, control, expectation),
            mapping(.nzISM, control, expectation)
        ]

        if essentialEight {
            mappings.insert(mapping(.asdEssentialEight, control, expectation), at: 0)
        }

        return mappings
    }

    static func reviewDefinition(
        id: String,
        title: String,
        category: CheckCategory,
        commands: [String],
        summary: String,
        remediation: String,
        severity: Severity = .medium,
        requiresAdmin: Bool = false,
        fixActions: [FixAction] = [],
        mappings: [StandardMapping]
    ) -> AuditDefinition {
        let displayMappings = expandedMappings(mappings)
        return AuditDefinition(
            id: id,
            title: title,
            category: category,
            commands: commands,
            mappings: mappings
        ) { shell in
            var outputs: [ShellOutput] = []
            for command in commands {
                outputs.append(await shell.runShell(command, timeout: 12))
            }

            let evidence = outputs.map { output in
                let body = output.combined.trimmed
                let rendered = body.isEmpty ? "(no output; exit \(output.status))" : body
                return "\(output.command)\n\(rendered)"
            }.joined(separator: "\n\n")

            return result(
                id: id,
                title: title,
                category: category,
                state: .needsReview,
                summary: summary,
                severity: severity,
                requiresAdmin: requiresAdmin,
                evidence: evidence,
                remediation: remediation,
                fixActions: fixActions,
                mappings: displayMappings,
                commands: outputs.map(\.command)
            )
        }
    }

    static func timeSynchronizationFix() -> FixAction {
        let usingNetworkTime = "\(systemRevertDir)/time-synchronization.using-network-time"
        let timeServer = "\(systemRevertDir)/time-synchronization.time-server"
        return fix(
            "Enable network time",
            "/bin/mkdir -p \(q(systemRevertDir)); /usr/sbin/systemsetup -getusingnetworktime > \(q(usingNetworkTime)) 2>/dev/null || true; /usr/sbin/systemsetup -getnetworktimeserver > \(q(timeServer)) 2>/dev/null || true; /usr/sbin/systemsetup -setusingnetworktime on; /usr/sbin/systemsetup -setnetworktimeserver time.apple.com",
            requiresAdmin: true,
            revertTitle: "Restore previous network time settings",
            revertCommand: "server=$(/usr/bin/sed 's/^Network Time Server: //' \(q(timeServer)) 2>/dev/null); if [ -n \"$server\" ]; then /usr/sbin/systemsetup -setnetworktimeserver \"$server\"; fi; if /usr/bin/grep -qi 'Off' \(q(usingNetworkTime)); then /usr/sbin/systemsetup -setusingnetworktime off; elif /usr/bin/grep -qi 'On' \(q(usingNetworkTime)); then /usr/sbin/systemsetup -setusingnetworktime on; fi"
        )
    }

    static func loginWindowHardeningFix() -> FixAction {
        fix(
            "Require username and password at login",
            "\(backupSystemDefault("/Library/Preferences/com.apple.loginwindow", "SHOWFULLNAME", as: "loginwindow.SHOWFULLNAME")); /usr/bin/defaults write /Library/Preferences/com.apple.loginwindow SHOWFULLNAME -bool true; /usr/bin/killall cfprefsd 2>/dev/null || true",
            requiresAdmin: true,
            revertTitle: "Restore previous login window prompt",
            revertCommand: restoreSystemBoolDefault("/Library/Preferences/com.apple.loginwindow", "SHOWFULLNAME", from: "loginwindow.SHOWFULLNAME")
        )
    }

    static func privacyTelemetryFix() -> FixAction {
        fix(
            "Disable diagnostics and personalized ads",
            "\(backupSystemDefault("/Library/Preferences/com.apple.SubmitDiagInfo", "AutoSubmit", as: "privacy.AutoSubmit")); \(backupSystemDefault("/Library/Preferences/com.apple.AdLib", "allowApplePersonalizedAdvertising", as: "privacy.allowApplePersonalizedAdvertising")); /usr/bin/defaults write /Library/Preferences/com.apple.SubmitDiagInfo AutoSubmit -bool false; /usr/bin/defaults write /Library/Preferences/com.apple.AdLib allowApplePersonalizedAdvertising -bool false; /usr/bin/killall cfprefsd 2>/dev/null || true",
            requiresAdmin: true,
            revertTitle: "Restore previous privacy telemetry settings",
            revertCommand: "\(restoreSystemBoolDefault("/Library/Preferences/com.apple.SubmitDiagInfo", "AutoSubmit", from: "privacy.AutoSubmit")); \(restoreSystemBoolDefault("/Library/Preferences/com.apple.AdLib", "allowApplePersonalizedAdvertising", from: "privacy.allowApplePersonalizedAdvertising"))"
        )
    }

    static func continuitySharingFix() -> FixAction {
        fix(
            "Disable Handoff for current user",
            "\(backupUserDefault("com.apple.coreservices.useractivityd", "ActivityAdvertisingAllowed", as: "continuity.ActivityAdvertisingAllowed", currentHost: true)); \(backupUserDefault("com.apple.coreservices.useractivityd", "ActivityReceivingAllowed", as: "continuity.ActivityReceivingAllowed", currentHost: true)); /usr/bin/defaults -currentHost write com.apple.coreservices.useractivityd ActivityAdvertisingAllowed -bool false; /usr/bin/defaults -currentHost write com.apple.coreservices.useractivityd ActivityReceivingAllowed -bool false; /usr/bin/killall useractivityd 2>/dev/null || true; /usr/bin/killall cfprefsd 2>/dev/null || true",
            requiresAdmin: false,
            revertTitle: "Restore previous Handoff settings",
            revertCommand: "\(restoreUserBoolDefault("com.apple.coreservices.useractivityd", "ActivityAdvertisingAllowed", from: "continuity.ActivityAdvertisingAllowed", currentHost: true)); \(restoreUserBoolDefault("com.apple.coreservices.useractivityd", "ActivityReceivingAllowed", from: "continuity.ActivityReceivingAllowed", currentHost: true)); /usr/bin/killall useractivityd 2>/dev/null || true"
        )
    }

    static func safariHardeningFix() -> FixAction {
        fix(
            "Apply safer Safari defaults",
            "\(backupUserDefault("com.apple.Safari", "AutoOpenSafeDownloads", as: "safari.AutoOpenSafeDownloads")); \(backupUserDefault("com.apple.Safari", "WarnAboutFraudulentWebsites", as: "safari.WarnAboutFraudulentWebsites")); \(backupUserDefault("com.apple.Safari", "ShowFullURLInSmartSearchField", as: "safari.ShowFullURLInSmartSearchField")); \(backupUserDefault("com.apple.Safari", "ShowStatusBar", as: "safari.ShowStatusBar")); /usr/bin/defaults write com.apple.Safari AutoOpenSafeDownloads -bool false; /usr/bin/defaults write com.apple.Safari WarnAboutFraudulentWebsites -bool true; /usr/bin/defaults write com.apple.Safari ShowFullURLInSmartSearchField -bool true; /usr/bin/defaults write com.apple.Safari ShowStatusBar -bool true; /usr/bin/killall cfprefsd 2>/dev/null || true",
            requiresAdmin: false,
            revertTitle: "Restore previous Safari defaults",
            revertCommand: "\(restoreUserBoolDefault("com.apple.Safari", "AutoOpenSafeDownloads", from: "safari.AutoOpenSafeDownloads")); \(restoreUserBoolDefault("com.apple.Safari", "WarnAboutFraudulentWebsites", from: "safari.WarnAboutFraudulentWebsites")); \(restoreUserBoolDefault("com.apple.Safari", "ShowFullURLInSmartSearchField", from: "safari.ShowFullURLInSmartSearchField")); \(restoreUserBoolDefault("com.apple.Safari", "ShowStatusBar", from: "safari.ShowStatusBar"))"
        )
    }

    static func applicationUpdateScopeFix() -> FixAction {
        fix(
            "Enable App Store app auto-updates",
            "\(backupSystemDefault("/Library/Preferences/com.apple.commerce", "AutoUpdate", as: "commerce.AutoUpdate")); /usr/bin/defaults write /Library/Preferences/com.apple.commerce AutoUpdate -bool true; /usr/bin/killall cfprefsd 2>/dev/null || true",
            requiresAdmin: true,
            revertTitle: "Restore previous App Store auto-update setting",
            revertCommand: restoreSystemBoolDefault("/Library/Preferences/com.apple.commerce", "AutoUpdate", from: "commerce.AutoUpdate")
        )
    }

    static func terminalSecureKeyboardFix() -> FixAction {
        fix(
            "Enable Terminal Secure Keyboard Entry",
            "\(backupUserDefault("com.apple.Terminal", "SecureKeyboardEntry", as: "terminal.SecureKeyboardEntry")); /usr/bin/defaults write com.apple.Terminal SecureKeyboardEntry -bool true; /usr/bin/killall cfprefsd 2>/dev/null || true",
            requiresAdmin: false,
            revertTitle: "Restore previous Terminal keyboard setting",
            revertCommand: restoreUserBoolDefault("com.apple.Terminal", "SecureKeyboardEntry", from: "terminal.SecureKeyboardEntry")
        )
    }

    static func loginWindowHardeningDefinition() -> AuditDefinition {
        let mappings = hardeningMappings("Login window", "Reduce information exposed before login and show required access-use notices.")
        let displayMappings = expandedMappings(mappings)
        return AuditDefinition(
            id: "login-window-hardening",
            title: "Login window username prompt",
            category: .identity,
            commands: ["/usr/bin/defaults read /Library/Preferences/com.apple.loginwindow SHOWFULLNAME"],
            mappings: mappings
        ) { shell in
            let output = await shell.runAudited("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.loginwindow", "SHOWFULLNAME"], preferAdmin: true)
            let enabled = defaultEnabled(output.combined)
            return result(
                id: "login-window-hardening",
                title: "Login window username prompt",
                category: .identity,
                state: enabled ? .compliant : .nonCompliant,
                summary: enabled ? "The login window requires username and password entry." : "The login window may show a user list instead of requiring username and password entry.",
                severity: .medium,
                requiresAdmin: true,
                evidence: output.combined.isEmpty ? "No SHOWFULLNAME value was present." : output.combined,
                remediation: "Require username and password at the login window. Separate login banner text, if required, should still be managed by MDM or policy.",
                fixActions: [loginWindowHardeningFix()],
                mappings: displayMappings,
                commands: [output.command]
            )
        }
    }

    static func timeSynchronizationDefinition() -> AuditDefinition {
        let mappings = hardeningMappings("Time synchronization", "Keep device time accurate so logs, certificates and authentication work reliably.")
        let displayMappings = expandedMappings(mappings)
        return AuditDefinition(
            id: "time-synchronization",
            title: "Time synchronization",
            category: .platform,
            commands: [
                "/usr/sbin/systemsetup -getusingnetworktime",
                "/usr/sbin/systemsetup -getnetworktimeserver"
            ],
            mappings: mappings
        ) { shell in
            async let using = shell.runAudited("/usr/sbin/systemsetup", ["-getusingnetworktime"], preferAdmin: true)
            async let server = shell.runAudited("/usr/sbin/systemsetup", ["-getnetworktimeserver"], preferAdmin: true)
            let outputs = await [using, server]
            let usingNetworkTime = outputs[0].combined.containsInsensitive("On")
            let serverText = outputs[1].combined.trimmed
            let hasServer = serverText.contains(":") && !serverText.hasSuffix(":")
            let compliant = usingNetworkTime && hasServer
            return result(
                id: "time-synchronization",
                title: "Time synchronization",
                category: .platform,
                state: compliant ? .compliant : .nonCompliant,
                summary: compliant ? "Network time is enabled and an NTP server is configured." : "Network time is disabled or no NTP server was confirmed.",
                severity: .medium,
                requiresAdmin: true,
                evidence: outputs.map { "\($0.command)\n\($0.combined.isEmpty ? "(no output)" : $0.combined)" }.joined(separator: "\n\n"),
                remediation: "Enable network time and set the authorised NTP service through System Settings or MDM.",
                fixActions: [timeSynchronizationFix()],
                mappings: displayMappings,
                commands: outputs.map(\.command)
            )
        }
    }

    static func privacyTelemetryDefinition() -> AuditDefinition {
        let mappings = hardeningMappings("Privacy controls", "Limit unnecessary device telemetry and cloud-assisted features.")
        let displayMappings = expandedMappings(mappings)
        return AuditDefinition(
            id: "privacy-telemetry-restrictions",
            title: "Diagnostics and personalized ads",
            category: .platform,
            commands: [
                "/usr/bin/defaults read /Library/Preferences/com.apple.SubmitDiagInfo AutoSubmit",
                "/usr/bin/defaults read /Library/Preferences/com.apple.AdLib allowApplePersonalizedAdvertising"
            ],
            mappings: mappings
        ) { shell in
            async let diagnostics = shell.runAudited("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.SubmitDiagInfo", "AutoSubmit"], preferAdmin: true)
            async let ads = shell.runAudited("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.AdLib", "allowApplePersonalizedAdvertising"], preferAdmin: true)
            let outputs = await [diagnostics, ads]
            let diagnosticsEnabled = defaultEnabled(outputs[0].combined)
            let adsEnabled = defaultEnabled(outputs[1].combined)
            let compliant = !diagnosticsEnabled && !adsEnabled
            return result(
                id: "privacy-telemetry-restrictions",
                title: "Diagnostics and personalized ads",
                category: .platform,
                state: compliant ? .compliant : .nonCompliant,
                summary: compliant ? "Diagnostics auto-submit and personalized advertising are disabled." : "Diagnostics auto-submit or personalized advertising is enabled.",
                severity: .medium,
                requiresAdmin: true,
                evidence: outputs.map { "\($0.command)\n\($0.combined.isEmpty ? "(no value)" : $0.combined)" }.joined(separator: "\n\n"),
                remediation: "Disable unnecessary diagnostics and personalisation data sharing through System Settings or MDM.",
                fixActions: [privacyTelemetryFix()],
                mappings: displayMappings,
                commands: outputs.map(\.command)
            )
        }
    }

    static func continuitySharingDefinition() -> AuditDefinition {
        let mappings = hardeningMappings("Continuity controls", "Limit nearby sharing and cross-device features where they could move work data outside managed paths.")
        let displayMappings = expandedMappings(mappings)
        return AuditDefinition(
            id: "continuity-sharing-restrictions",
            title: "Handoff restriction",
            category: .data,
            commands: [
                "/usr/bin/defaults -currentHost read com.apple.coreservices.useractivityd ActivityAdvertisingAllowed",
                "/usr/bin/defaults -currentHost read com.apple.coreservices.useractivityd ActivityReceivingAllowed"
            ],
            mappings: mappings
        ) { shell in
            async let advertising = shell.run("/usr/bin/defaults", ["-currentHost", "read", "com.apple.coreservices.useractivityd", "ActivityAdvertisingAllowed"])
            async let receiving = shell.run("/usr/bin/defaults", ["-currentHost", "read", "com.apple.coreservices.useractivityd", "ActivityReceivingAllowed"])
            let outputs = await [advertising, receiving]
            let disabled = defaultDisabled(outputs[0].combined) && defaultDisabled(outputs[1].combined)
            return result(
                id: "continuity-sharing-restrictions",
                title: "Handoff restriction",
                category: .data,
                state: disabled ? .compliant : .nonCompliant,
                summary: disabled ? "Handoff advertising and receiving are disabled for the current user." : "Handoff advertising or receiving is not disabled for the current user.",
                severity: .medium,
                evidence: outputs.map { "\($0.command)\n\($0.combined.isEmpty ? "(no value)" : $0.combined)" }.joined(separator: "\n\n"),
                remediation: "Disable Handoff where cross-device activity sharing is not approved. Other Continuity features may still require MDM review.",
                fixActions: [continuitySharingFix()],
                mappings: displayMappings,
                commands: outputs.map(\.command)
            )
        }
    }

    static func applicationUpdateScopeDefinition() -> AuditDefinition {
        let mappings = hardeningMappings("Application patching", "Keep user applications patched, not only macOS itself.", essentialEight: true)
        let displayMappings = expandedMappings(mappings)
        return AuditDefinition(
            id: "application-update-scope",
            title: "App Store automatic app updates",
            category: .updates,
            commands: ["/usr/bin/defaults read /Library/Preferences/com.apple.commerce AutoUpdate"],
            mappings: mappings
        ) { shell in
            let output = await shell.runAudited("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.commerce", "AutoUpdate"], preferAdmin: true)
            let enabled = defaultEnabled(output.combined)
            return result(
                id: "application-update-scope",
                title: "App Store automatic app updates",
                category: .updates,
                state: enabled ? .compliant : .nonCompliant,
                summary: enabled ? "App Store automatic application updates are enabled." : "App Store automatic application updates are not enabled.",
                severity: .high,
                requiresAdmin: true,
                evidence: output.combined.isEmpty ? "No AutoUpdate value was present." : output.combined,
                remediation: "Enable App Store auto-updates, and use MDM or patch management for apps installed outside the App Store.",
                fixActions: [applicationUpdateScopeFix()],
                mappings: displayMappings,
                commands: [output.command]
            )
        }
    }

    static func terminalSecureKeyboardDefinition() -> AuditDefinition {
        let mappings = hardeningMappings("Terminal hardening", "Reduce the chance of other local apps observing terminal keystrokes.")
        let displayMappings = expandedMappings(mappings)
        return AuditDefinition(
            id: "terminal-secure-keyboard",
            title: "Terminal Secure Keyboard Entry",
            category: .platform,
            commands: ["/usr/bin/defaults read com.apple.Terminal SecureKeyboardEntry"],
            mappings: mappings
        ) { shell in
            let output = await shell.run("/usr/bin/defaults", ["read", "com.apple.Terminal", "SecureKeyboardEntry"])
            let enabled = defaultEnabled(output.combined)
            return result(
                id: "terminal-secure-keyboard",
                title: "Terminal Secure Keyboard Entry",
                category: .platform,
                state: enabled ? .compliant : .nonCompliant,
                summary: enabled ? "Terminal Secure Keyboard Entry is enabled." : "Terminal Secure Keyboard Entry is not enabled.",
                severity: .low,
                evidence: output.combined.isEmpty ? "No SecureKeyboardEntry value was present." : output.combined,
                remediation: "Enable Secure Keyboard Entry in Terminal for users who enter passwords, tokens or administrative commands there.",
                fixActions: [terminalSecureKeyboardFix()],
                mappings: displayMappings,
                commands: [output.command]
            )
        }
    }

    static let normalizedHardeningDefinitions: [AuditDefinition] = [
        reviewDefinition(
            id: "audit-event-coverage",
            title: "Audit event coverage",
            category: .management,
            commands: [
                #"/usr/bin/grep -E '^(flags|naflags|policy):' /etc/security/audit_control 2>/dev/null || true"#,
                #"/bin/launchctl print system/com.apple.auditd 2>/dev/null | /usr/bin/head -80"#
            ],
            summary: "Audit logging is running, but the exact event classes must be reviewed against the selected baseline.",
            remediation: "Use the applicable mSCP, STIG or organisational profile to set required audit flags, then restart auditd during a maintenance window.",
            severity: .high,
            requiresAdmin: true,
            mappings: hardeningMappings("Audit logging", "Collect security-relevant events needed for investigation and accountability.")
        ),
        reviewDefinition(
            id: "audit-log-integrity",
            title: "Audit log ownership and permissions",
            category: .management,
            commands: [
                #"/bin/ls -leO /etc/security/audit_control /var/audit 2>/dev/null || true"#,
                #"/usr/bin/find -x /var/audit -type f -print 2>/dev/null | /usr/bin/head -20 | while IFS= read -r path; do /bin/ls -leO "$path"; done || true"#
            ],
            summary: "Audit log file and folder permissions need review against the high-assurance baseline.",
            remediation: "Ensure audit configuration is owned by root, grouped appropriately, and not writable by normal users. Apply profile or filesystem permission remediation from the chosen baseline.",
            severity: .high,
            requiresAdmin: true,
            mappings: hardeningMappings("Audit log protection", "Protect audit records from deletion or tampering by normal users.")
        ),
        reviewDefinition(
            id: "audit-retention-failure",
            title: "Audit capacity and failure handling",
            category: .management,
            commands: [
                #"/usr/bin/grep -E '^(filesz|minfree|expire-after|policy):' /etc/security/audit_control 2>/dev/null || true"#
            ],
            summary: "Audit retention, free-space warning and failure behaviour need review.",
            remediation: "Set audit log size, minimum free-space and failure notification or halt behaviour according to the risk level of the environment.",
            severity: .high,
            requiresAdmin: true,
            mappings: hardeningMappings("Audit retention", "Keep enough audit evidence and define what happens when audit storage is full.")
        ),
        reviewDefinition(
            id: "password-policy",
            title: "Password policy",
            category: .identity,
            commands: [
                #"/usr/bin/pwpolicy -getaccountpolicies 2>/dev/null || true"#,
                #"/usr/bin/pwpolicy -getglobalpolicy 2>/dev/null || true"#
            ],
            summary: "Local password length, reuse and lockout policy needs review.",
            remediation: "Use MDM or pwpolicy to enforce the required minimum length, lockout and password history settings for local accounts.",
            severity: .high,
            mappings: hardeningMappings("Password strength", "Require strong local authentication and reduce password guessing or reuse risk.")
        ),
        reviewDefinition(
            id: "smartcard-certificate-trust",
            title: "Smartcard certificate trust",
            category: .identity,
            commands: [
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'smartcard|SmartCard|com.apple.security.smartcard|certificate|trust' || true"#
            ],
            summary: "Smartcard and certificate trust enforcement needs MDM or security-team review.",
            remediation: "Deploy smartcard trust settings and approved certificate chains through MDM where smartcards are required.",
            severity: .high,
            requiresAdmin: true,
            mappings: hardeningMappings("Smartcard authentication", "Trust only approved smartcard certificates for high-assurance authentication.")
        ),
        reviewDefinition(
            id: "authentication-hardening",
            title: "Authentication hardening",
            category: .identity,
            commands: [
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'authentication|password|login|smartcard|Touch ID|biometric|MFA|multi-factor' || true"#,
                #"/usr/bin/bioutil -r 2>/dev/null || true"#
            ],
            summary: "Authentication controls such as biometrics, smartcards, account lockout and MFA-adjacent requirements need review.",
            remediation: "Confirm the Mac uses the required login method, lockout policy and managed authentication settings for its environment.",
            severity: .high,
            mappings: hardeningMappings("Authentication hardening", "Verify users before access is granted and use stronger authentication for higher-risk environments.", essentialEight: true)
        ),
        loginWindowHardeningDefinition(),
        reviewDefinition(
            id: "sudo-hardening",
            title: "sudo logging and timeout",
            category: .identity,
            commands: [
                #"/usr/bin/sudo -V 2>/dev/null | /usr/bin/head -90 || true"#,
                #"/usr/bin/grep -RnsE 'timestamp_timeout|timestamp_type|log_output|logfile' /etc/sudoers /etc/sudoers.d 2>/dev/null || true"#
            ],
            summary: "sudo timeout, timestamp and command logging settings need review.",
            remediation: "Configure sudoers to log privileged activity and use the timeout and timestamp behaviour required by the selected baseline.",
            severity: .high,
            requiresAdmin: true,
            mappings: hardeningMappings("Privileged command use", "Record and limit privileged command sessions.")
        ),
        reviewDefinition(
            id: "ssh-hardening",
            title: "SSH cryptographic hardening",
            category: .network,
            commands: [
                #"/usr/sbin/sshd -T 2>/dev/null | /usr/bin/grep -Ei 'ciphers|macs|kexalgorithms|clientalivecountmax|clientaliveinterval|permitrootlogin|banner' || true"#,
                #"/usr/bin/grep -RnsE 'Ciphers|MACs|KexAlgorithms|ClientAlive|PermitRootLogin|Banner' /etc/ssh 2>/dev/null || true"#
            ],
            summary: "If SSH is enabled, its cryptography, timeout and banner settings need review.",
            remediation: "Disable SSH where it is not needed. If required, set approved ciphers, MACs, key exchanges, timeouts and banners in sshd_config.",
            severity: .high,
            requiresAdmin: true,
            mappings: hardeningMappings("SSH hardening", "Restrict remote shell access to approved settings and cryptography.")
        ),
        timeSynchronizationDefinition(),
        reviewDefinition(
            id: "built-in-service-minimization",
            title: "Built-in service minimization",
            category: .network,
            commands: [
                #"/bin/launchctl print-disabled system 2>/dev/null | /usr/bin/grep -Ei 'httpd|nfsd|tftpd|uucp|mDNSResponder|ftp|telnet' || true"#,
                #"/usr/bin/pgrep -lf 'httpd|nfsd|tftpd|uucico|uuxqt|ftpd|telnetd' || true"#
            ],
            summary: "Unneeded built-in services such as web, NFS, TFTP, UUCP and multicast discovery need review.",
            remediation: "Disable services that are not required for the Mac's role, preferably through MDM or launchd configuration managed by administrators.",
            severity: .high,
            requiresAdmin: true,
            mappings: hardeningMappings("Service minimization", "Remove or disable services that do not need to run on the Mac.")
        ),
        reviewDefinition(
            id: "sharing-service-hardening",
            title: "Sharing service hardening",
            category: .network,
            commands: [
                #"/bin/launchctl print-disabled system 2>/dev/null | /usr/bin/grep -Ei 'screensharing|remotemanagement|smbd|AirPlay|ContentCaching|InternetSharing|MediaSharing|printer' || true"#,
                #"/usr/bin/defaults read /Library/Preferences/com.apple.RemoteManagement 2>/dev/null || true"#
            ],
            summary: "AirPlay Receiver, content caching, Internet Sharing, printer sharing, media sharing and remote management need review.",
            remediation: "Disable sharing services that are not approved for the environment and manage exceptions centrally.",
            severity: .high,
            requiresAdmin: true,
            mappings: hardeningMappings("Sharing services", "Restrict local sharing features that can expose the Mac or its data.")
        ),
        reviewDefinition(
            id: "device-media-restrictions",
            title: "Device and media restrictions",
            category: .data,
            commands: [
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'camera|Bluetooth|USB|removable|disk image|burn|DVD|CD|media|infrared' || true"#,
                #"/usr/sbin/system_profiler SPCameraDataType SPBluetoothDataType SPUSBDataType -detailLevel mini 2>/dev/null | /usr/bin/head -160 || true"#
            ],
            summary: "Camera, Bluetooth, USB, removable media and burn support restrictions need review.",
            remediation: "Use MDM restrictions for media and device classes that are not approved, and document exceptions for business-required peripherals.",
            severity: .medium,
            requiresAdmin: true,
            mappings: hardeningMappings("Device access control", "Control ports, peripherals and removable media that can move data or introduce risk.")
        ),
        privacyTelemetryDefinition(),
        reviewDefinition(
            id: "apple-intelligence-restrictions",
            title: "Apple Intelligence restrictions",
            category: .data,
            commands: [
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'Apple Intelligence|Genmoji|Image Playground|Writing Tools|External Intelligence|Smart Reply|Summary|Transcription|Enhanced Visual Search' || true"#
            ],
            summary: "Apple Intelligence, external intelligence integrations and related content features need review.",
            remediation: "Use MDM restrictions to disable or limit Apple Intelligence features where data-handling policy requires it.",
            severity: .medium,
            mappings: hardeningMappings("Apple Intelligence", "Control AI-assisted features that may process or transform sensitive content.")
        ),
        continuitySharingDefinition(),
        reviewDefinition(
            id: "safari-hardening",
            title: "Safari hardening",
            category: .data,
            commands: [
                #"/usr/bin/defaults read com.apple.Safari 2>/dev/null | /usr/bin/grep -Ei 'JavaScript|Fraudulent|CrossSite|AutoOpen|Private|StatusBar|ShowFullURL|History|Reader' || true"#,
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'Safari|JavaScript|Fraudulent|Cross-site|Private Browsing|Safe Downloads' || true"#
            ],
            summary: "Safari privacy, download, JavaScript and enterprise restriction settings need review.",
            remediation: "Use Safari settings or MDM to enforce the browser baseline required for the environment.",
            severity: .medium,
            mappings: hardeningMappings("Browser hardening", "Reduce browser-driven exposure such as unsafe downloads, tracking or unapproved scripting.")
        ),
        reviewDefinition(
            id: "filesystem-permissions",
            title: "System filesystem permissions",
            category: .platform,
            commands: [
                #"/bin/ls -ldeO /Applications /Library /System /Users 2>/dev/null || true"#,
                #"/usr/bin/find -x /Library /System -type d -perm -0002 -print 2>/dev/null | /usr/bin/head -50 || true"#
            ],
            summary: "System-wide application, Library and System folder permissions need review.",
            remediation: "Remove world-writable permissions from system locations and restore Apple default ownership and permissions where they drift.",
            severity: .high,
            requiresAdmin: true,
            mappings: hardeningMappings("Filesystem permissions", "Prevent normal users from modifying shared system locations.")
        ),
        reviewDefinition(
            id: "home-folder-permissions",
            title: "Home folder permissions",
            category: .data,
            commands: [
                #"/bin/ls -ldeO /Users/* 2>/dev/null | /usr/bin/head -120 || true"#
            ],
            summary: "User home folder permissions need review.",
            remediation: "Restore Apple default home folder permissions and remove broad access granted to other users where it is not required.",
            severity: .medium,
            mappings: hardeningMappings("Home folder protection", "Keep user data separated between accounts on the same Mac.")
        ),
        reviewDefinition(
            id: "system-log-permissions",
            title: "System log permissions",
            category: .management,
            commands: [
                #"/bin/ls -leO /var/log /var/log/* /var/audit 2>/dev/null | /usr/bin/head -140 || true"#
            ],
            summary: "System log ownership and permissions need review.",
            remediation: "Ensure log files are owned by system accounts and are not writable by normal users.",
            severity: .medium,
            requiresAdmin: true,
            mappings: hardeningMappings("Log file protection", "Protect system logs so local users cannot alter evidence.")
        ),
        reviewDefinition(
            id: "sleep-power-hardening",
            title: "Sleep and power hardening",
            category: .platform,
            commands: [
                #"/usr/bin/pmset -g custom 2>/dev/null || true"#
            ],
            summary: "Sleep, display sleep, hibernate, Power Nap and wake-for-network settings need review.",
            remediation: "Set sleep and wake behaviour to the chosen baseline, including stronger hibernation settings where FileVault key protection is required.",
            severity: .medium,
            mappings: hardeningMappings("Sleep and power", "Reduce unattended access and limit network wake or key exposure while the Mac is asleep.")
        ),
        applicationUpdateScopeDefinition(),
        reviewDefinition(
            id: "credential-storage-hardening",
            title: "Credential storage hardening",
            category: .identity,
            commands: [
                #"/usr/bin/security list-keychains 2>/dev/null || true"#,
                #"/usr/bin/security default-keychain 2>/dev/null || true"#,
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'password manager|keychain|credential|autofill|cached credentials' || true"#
            ],
            summary: "Credential storage, autofill and keychain policy need review.",
            remediation: "Use an approved password manager or managed keychain policy, and restrict credential autofill or cached credentials where required.",
            severity: .high,
            mappings: hardeningMappings("Credential protection", "Protect stored passwords, keys and tokens from unnecessary exposure.")
        ),
        terminalSecureKeyboardDefinition(),
        reviewDefinition(
            id: "certificate-authority-trust",
            title: "Certificate authority trust",
            category: .platform,
            commands: [
                #"/usr/bin/security dump-trust-settings -d 2>/dev/null | /usr/bin/head -140 || true"#,
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'certificate|payloadcertificate|trust|CA' || true"#
            ],
            summary: "Approved certificate authorities and custom trust settings need review.",
            remediation: "Remove unapproved trusted roots and deploy approved certificate trust through MDM or a documented certificate-management process.",
            severity: .high,
            requiresAdmin: true,
            mappings: hardeningMappings("Certificate trust", "Trust only approved certificate authorities for secure communications.")
        ),
        reviewDefinition(
            id: "directory-services-integration",
            title: "Directory services integration",
            category: .identity,
            commands: [
                #"/usr/sbin/dsconfigad -show 2>/dev/null || true"#,
                #"/usr/bin/dscl localhost -list /LDAPv3 2>/dev/null || true"#
            ],
            summary: "Directory binding or identity-provider integration needs review where central identity is required.",
            remediation: "Bind or integrate the Mac with the approved identity service only where required, and prefer modern MDM/IdP patterns over unmanaged local-only identity for business fleets.",
            severity: .medium,
            mappings: hardeningMappings("Directory services", "Use managed identity where central account control is required.")
        ),
        reviewDefinition(
            id: "removable-media-encryption",
            title: "Removable media encryption",
            category: .data,
            commands: [
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'removable|external disk|media|encrypt|disk image|USB' || true"#,
                #"/usr/sbin/diskutil list external 2>/dev/null || true"#
            ],
            summary: "External and removable media encryption policy needs review.",
            remediation: "Require approved encryption for removable storage that carries sensitive data, and restrict unapproved media where needed.",
            severity: .high,
            mappings: hardeningMappings("Portable media", "Protect data copied to external drives or removable media.")
        ),
        reviewDefinition(
            id: "app-installation-restrictions",
            title: "Application installation restrictions",
            category: .malware,
            commands: [
                #"/usr/sbin/spctl --status 2>/dev/null || true"#,
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'Application|Software|App Store|install|managed app|allowAppInstallation' || true"#
            ],
            summary: "Application installation controls need review beyond Gatekeeper's basic status.",
            remediation: "Use MDM, managed app deployment or application control to limit who can install software and what sources are approved.",
            severity: .high,
            mappings: hardeningMappings("Application control", "Prevent unapproved software from being installed or run.", essentialEight: true)
        ),
        reviewDefinition(
            id: "setup-assistant-restrictions",
            title: "Setup Assistant restrictions",
            category: .management,
            commands: [
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'Setup Assistant|Siri|Screen Time|Touch ID|Apple Intelligence|Privacy|Erase Content|skip' || true"#
            ],
            summary: "Setup Assistant prompts and Erase Content and Settings restrictions need review.",
            remediation: "Use MDM to skip or restrict setup steps that should not be configured by end users and to control Erase Content and Settings where required.",
            severity: .medium,
            mappings: hardeningMappings("Setup Assistant", "Keep first-run choices aligned with the managed baseline instead of leaving them to users.")
        ),
        reviewDefinition(
            id: "location-services-review",
            title: "Location services review",
            category: .platform,
            commands: [
                #"/usr/bin/defaults read /var/db/locationd/Library/Preferences/ByHost/com.apple.locationd 2>/dev/null || true"#,
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'Location Services|locationd|menu bar' || true"#
            ],
            summary: "Location Services state and menu-bar visibility need review.",
            remediation: "Set Location Services according to privacy and operational needs, and show location usage in the menu bar where the baseline requires visibility.",
            severity: .low,
            requiresAdmin: true,
            mappings: hardeningMappings("Location services", "Limit or make visible features that use the Mac's location.")
        ),
        reviewDefinition(
            id: "bluetooth-wifi-controls",
            title: "Bluetooth and Wi-Fi controls",
            category: .network,
            commands: [
                #"/usr/sbin/networksetup -listallhardwareports 2>/dev/null | /usr/bin/grep -A2 -Ei 'Wi-Fi|AirPort|Bluetooth' || true"#,
                #"/usr/bin/defaults read /Library/Preferences/com.apple.Bluetooth 2>/dev/null | /usr/bin/head -120 || true"#,
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'Bluetooth|Wi-Fi|WiFi|wireless|menu' || true"#
            ],
            summary: "Bluetooth and Wi-Fi interface, menu and sharing controls need review.",
            remediation: "Disable unused wireless interfaces or restrict settings panes and sharing features where the environment requires tighter control.",
            severity: .medium,
            requiresAdmin: true,
            mappings: hardeningMappings("Wireless controls", "Reduce unnecessary wireless exposure and make managed wireless settings visible.")
        ),
        reviewDefinition(
            id: "hardware-security-support",
            title: "Hardware security support",
            category: .platform,
            commands: [
                #"/usr/sbin/system_profiler SPHardwareDataType SPiBridgeDataType -detailLevel mini 2>/dev/null || true"#,
                #"/usr/bin/uname -m 2>/dev/null || true"#
            ],
            summary: "Mac hardware generation and security-chip support need review.",
            remediation: "Prefer supported Apple Silicon or T2-equipped Macs for managed fleets, and replace hardware that no longer receives the required security support.",
            severity: .medium,
            mappings: hardeningMappings("Supported Mac hardware", "Use Mac hardware that supports current platform security and update requirements.")
        ),
        reviewDefinition(
            id: "outbound-network-filtering",
            title: "Outbound network filtering",
            category: .network,
            commands: [
                #"/usr/bin/systemextensionsctl list 2>/dev/null | /usr/bin/grep -Ei 'network|filter|content|endpoint|firewall|lulu|defender|crowdstrike|sentinelone' || true"#,
                #"/usr/bin/profiles show -type configuration 2>/dev/null | /usr/bin/grep -Ei 'ContentFilter|NetworkExtension|Firewall|WebContentFilter|FilterDataProvider|FilterPacketProvider' || true"#
            ],
            summary: "Outbound app and network filtering needs review where the baseline requires approved outbound connections.",
            remediation: "Use an approved endpoint firewall, content filter or network extension policy to control outbound traffic where required.",
            severity: .high,
            mappings: hardeningMappings("Outbound network control", "Restrict outbound connections to approved applications and services where required.")
        )
    ]

    static let definitionsByID: [String: AuditDefinition] = Dictionary(uniqueKeysWithValues: definitions.map { ($0.id, $0) })

    static func result(
        id: String,
        title: String,
        category: CheckCategory,
        state: ComplianceState,
        summary: String,
        severity: Severity = .medium,
        requiresAdmin: Bool = false,
        evidence: String,
        remediation: String,
        remediationArtifacts: [RemediationArtifact] = [],
        fixActions: [FixAction] = [],
        mappings: [StandardMapping],
        commands: [String]
    ) -> CheckResult {
        CheckResult(
            id: id,
            title: title,
            category: category,
            state: state,
            summary: summary,
            severity: severity,
            requiresAdmin: requiresAdmin,
            evidence: evidence.isEmpty ? "(no output)" : evidence,
            remediation: remediation,
            remediationArtifacts: remediationArtifacts,
            fixActions: fixActions,
            mappings: mappings,
            commands: commands
        )
    }
}

struct AuditDefinition: Identifiable, Sendable {
    let id: String
    let title: String
    let category: CheckCategory
    let commands: [String]
    let mappings: [StandardMapping]
    let run: @Sendable (Shell) async -> CheckResult

    init(
        id: String,
        title: String,
        category: CheckCategory,
        commands: [String],
        mappings: [StandardMapping],
        run: @escaping @Sendable (Shell) async -> CheckResult
    ) {
        self.id = id
        self.title = title
        self.category = category
        self.commands = commands
        self.mappings = CheckCatalog.expandedMappings(mappings)
        self.run = run
    }
}
