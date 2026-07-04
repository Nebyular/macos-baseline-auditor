import Foundation

struct ManualResolutionGuide: Sendable {
    let goodState: [String]
    let howToResolve: [String]
    let evidenceToKeep: [String]
    let acknowledgeWhen: String
}

enum ManualResolutionGuides {
    static func hasGuide(for id: String) -> Bool {
        guides[id] != nil
    }

    static func guide(for id: String) -> ManualResolutionGuide {
        guides[id] ?? ManualResolutionGuide(
            goodState: [
                "The evidence matches the selected environment and the organisation has accepted the remaining risk."
            ],
            howToResolve: [
                "Review the evidence, compare it with the mapped standard expectations, then apply the setting through System Settings, MDM, a management console, or a documented exception."
            ],
            evidenceToKeep: [
                "Keep a note of who reviewed it, what evidence was checked, and why it is acceptable for this Mac."
            ],
            acknowledgeWhen: "Acknowledge only after the evidence has been reviewed and the control is either implemented, not applicable, or covered by an approved exception."
        )
    }

    private static func item(
        good: [String],
        resolve: [String],
        evidence: [String],
        acknowledge: String
    ) -> ManualResolutionGuide {
        ManualResolutionGuide(goodState: good, howToResolve: resolve, evidenceToKeep: evidence, acknowledgeWhen: acknowledge)
    }

    private static let guides: [String: ManualResolutionGuide] = [
        "sip": item(
            good: [
                "System Integrity Protection is enabled.",
                "Any exception is temporary, documented, and tied to a specific support activity."
            ],
            resolve: [
                "Boot to macOS Recovery, run csrutil enable, then restart.",
                "Remove software or workflows that require SIP to stay disabled."
            ],
            evidence: [
                "csrutil status output showing SIP enabled.",
                "Change or exception record if SIP had to be disabled temporarily."
            ],
            acknowledge: "Acknowledge only when SIP is enabled or a time-bound, approved exception exists."
        ),
        "mdm": item(
            good: [
                "Business, enterprise, and government Macs are enrolled in the approved MDM.",
                "Personal Macs can be marked advisory if no organisation manages the device."
            ],
            resolve: [
                "Enroll the Mac through Automated Device Enrollment, Apple Business Manager, or the organisation's approved enrollment flow.",
                "Confirm security profiles are actually installed after enrollment, not just that the device appears in inventory."
            ],
            evidence: [
                "profiles status -type enrollment output.",
                "MDM console record showing the Mac is enrolled, supervised where required, and policy-compliant."
            ],
            acknowledge: "Acknowledge only when MDM is confirmed, or when the selected environment does not require central management."
        ),
        "icloud": item(
            good: [
                "Personal iCloud is disabled or restricted on managed Macs that handle work data.",
                "Approved Managed Apple IDs or explicit sync-class restrictions are used where iCloud is allowed."
            ],
            resolve: [
                "Sign out of personal iCloud where policy forbids it.",
                "Use MDM restrictions for iCloud Drive, Keychain, Photos, private relay, and other sync classes as needed."
            ],
            evidence: [
                "MDM restriction profile or console evidence.",
                "User account/iCloud status showing the approved state."
            ],
            acknowledge: "Acknowledge only when iCloud use matches the data-handling policy for this Mac."
        ),
        "vpn": item(
            good: [
                "The Mac has the approved VPN or zero-trust access method when it needs private network access.",
                "No VPN is required if the Mac never accesses private services and policy accepts that."
            ],
            resolve: [
                "Deploy the approved VPN or network access profile through MDM or the vendor installer.",
                "Confirm authentication, certificate, and always-on requirements for the environment."
            ],
            evidence: [
                "Network service or configuration profile evidence.",
                "VPN or zero-trust console status showing the Mac/user is enrolled and healthy."
            ],
            acknowledge: "Acknowledge only when remote-access requirements are met or clearly out of scope."
        ),
        "time-machine": item(
            good: [
                "Backups are configured, encrypted where needed, recent, and restorable.",
                "Enterprise backup tooling is acceptable if it provides equivalent coverage."
            ],
            resolve: [
                "Configure Time Machine or the approved backup tool.",
                "Turn on encryption for backup destinations that can leave trusted storage.",
                "Perform at least a small restore test before treating the control as resolved."
            ],
            evidence: [
                "Backup destination and latest successful backup time.",
                "Encryption status and restore-test note."
            ],
            acknowledge: "Acknowledge only when backup coverage and restore confidence have been verified."
        ),
        "admin-users": item(
            good: [
                "Only approved named users or approved admin groups have local administrator rights.",
                "Daily-use accounts are not administrators unless policy explicitly allows it."
            ],
            resolve: [
                "Remove unnecessary users from the admin group.",
                "Create separate named admin accounts where privileged access is required.",
                "Record the business reason for each remaining admin."
            ],
            evidence: [
                "Current admin group membership.",
                "Approval or ticket for each retained administrator."
            ],
            acknowledge: "Acknowledge only after each admin account has been reviewed and justified."
        ),
        "edr-presence": item(
            good: [
                "Required endpoint security or EDR is installed, running, healthy, and reporting to the console.",
                "Personal Macs can rely on built-in Apple protections if the selected environment accepts that."
            ],
            resolve: [
                "Install or re-enroll the approved endpoint security product.",
                "Confirm the agent has full disk access, system extension approval, and current policy where the product requires it."
            ],
            evidence: [
                "Agent health from the security console.",
                "Local process, system extension, or app evidence showing the product is present."
            ],
            acknowledge: "Acknowledge only when endpoint security is healthy or the environment has formally accepted not using it."
        ),
        "audit-event-coverage": item(
            good: [
                "auditd is running and audit_control records the event classes required by the selected baseline.",
                "High-assurance devices use the mSCP/STIG audit flag set or an approved equivalent."
            ],
            resolve: [
                "Apply the audit flags from the selected mSCP, STIG, or organisation profile.",
                "Restart auditd or reboot during a maintenance window after changing audit settings."
            ],
            evidence: [
                "/etc/security/audit_control flags and naflags.",
                "Baseline name or profile that defines the accepted audit flag set."
            ],
            acknowledge: "Acknowledge only after the recorded audit flags have been compared with the required baseline."
        ),
        "audit-log-integrity": item(
            good: [
                "Audit configuration and logs are owned by root or the expected system group.",
                "Normal users cannot write to audit folders or files."
            ],
            resolve: [
                "Restore the ownership and permissions required by the selected baseline.",
                "Prefer profile or configuration management enforcement for fleets."
            ],
            evidence: [
                "ls output for /etc/security/audit_control and /var/audit.",
                "MDM or configuration-management record if permissions are enforced centrally."
            ],
            acknowledge: "Acknowledge only when audit files and folders are protected from normal users."
        ),
        "audit-retention-failure": item(
            good: [
                "Audit log size, free-space warning, retention, and failure behaviour match the environment's risk level.",
                "High-assurance devices define what happens when audit logging cannot continue."
            ],
            resolve: [
                "Set filesz, minfree, expire-after, and policy values according to the selected baseline.",
                "Confirm alerting or halt behaviour is operationally acceptable before enforcing it."
            ],
            evidence: [
                "Relevant /etc/security/audit_control values.",
                "Decision record for any high-impact failure behaviour such as halting."
            ],
            acknowledge: "Acknowledge only after retention and failure behaviour have been reviewed and accepted."
        ),
        "password-policy": item(
            good: [
                "Local password length, lockout, and reuse controls meet the selected environment.",
                "Managed environments enforce policy through MDM or identity tooling."
            ],
            resolve: [
                "Deploy password policy through MDM where possible.",
                "Use pwpolicy only when local policy is appropriate and tested.",
                "Avoid legacy complexity rules where the selected guidance prefers length and blocklists."
            ],
            evidence: [
                "pwpolicy output or MDM password payload.",
                "Identity-provider policy if local accounts defer to central authentication."
            ],
            acknowledge: "Acknowledge only after password policy is enforced or the control is covered by central identity policy."
        ),
        "smartcard-certificate-trust": item(
            good: [
                "Smartcard authentication is enforced where required.",
                "Only approved certificate chains are trusted for smartcard login."
            ],
            resolve: [
                "Deploy smartcard and certificate trust settings through MDM.",
                "Remove unapproved certificate authorities from trust settings."
            ],
            evidence: [
                "MDM smartcard payload and certificate payload.",
                "Security-team approval of trusted certificate chains."
            ],
            acknowledge: "Acknowledge only when smartcard trust is enforced or smartcards are not required for this environment."
        ),
        "authentication-hardening": item(
            good: [
                "The Mac requires approved authentication before access.",
                "Biometrics, smartcards, MFA-adjacent controls, and lockout settings match the selected environment."
            ],
            resolve: [
                "Enforce the required login, biometric, smartcard, and lockout settings through MDM or identity tooling.",
                "Disable fallback authentication methods that policy does not allow."
            ],
            evidence: [
                "Authentication-related MDM payloads.",
                "Identity-provider or login policy evidence."
            ],
            acknowledge: "Acknowledge only when authentication settings have been checked against the selected environment."
        ),
        "login-window-hardening": item(
            good: [
                "The login window does not expose unnecessary host or user information.",
                "Required banners and username/password prompts are configured where the baseline expects them."
            ],
            resolve: [
                "Deploy login window settings through MDM or managed preferences.",
                "Install the approved policy banner text where required."
            ],
            evidence: [
                "loginwindow preference/profile evidence.",
                "Screenshot or profile record for the banner and prompt behaviour."
            ],
            acknowledge: "Acknowledge only after the login window behaviour has been checked locally or through MDM."
        ),
        "sudo-hardening": item(
            good: [
                "sudo logs privileged activity and uses the timeout and timestamp behaviour required by policy.",
                "sudoers changes are controlled and reviewed."
            ],
            resolve: [
                "Set sudoers options such as logging, timestamp_timeout, and timestamp_type according to the baseline.",
                "Validate sudoers with visudo before deploying changes."
            ],
            evidence: [
                "sudo -V output and sudoers snippets.",
                "Change record for sudoers configuration."
            ],
            acknowledge: "Acknowledge only when sudo settings are reviewed and known-good."
        ),
        "ssh-hardening": item(
            good: [
                "SSH is disabled unless needed.",
                "If enabled, SSH uses approved ciphers, MACs, key exchanges, idle handling, and banner settings."
            ],
            resolve: [
                "Disable Remote Login if not required.",
                "If SSH is required, configure sshd_config to the approved baseline and test access before closing the maintenance window."
            ],
            evidence: [
                "sshd -T relevant settings.",
                "Approved remote administration exception if SSH remains enabled."
            ],
            acknowledge: "Acknowledge only when SSH is disabled or its configuration is approved."
        ),
        "time-synchronization": item(
            good: [
                "Network time is enabled and points to an approved time source.",
                "The clock offset is within the limit required by the environment."
            ],
            resolve: [
                "Enable network time and set the authorised NTP server through System Settings, systemsetup, or MDM.",
                "Investigate persistent drift before acknowledging."
            ],
            evidence: [
                "systemsetup network time output.",
                "Configured time server and any offset check used."
            ],
            acknowledge: "Acknowledge only when the Mac uses the approved time source or time sync is intentionally managed elsewhere."
        ),
        "built-in-service-minimization": item(
            good: [
                "Unneeded built-in services such as web server, NFS, TFTP, and UUCP are disabled.",
                "Any enabled service has a documented business need."
            ],
            resolve: [
                "Disable unneeded launch daemons through MDM, launchd configuration, or the supported system control.",
                "Confirm the service is not required by management tooling before disabling it."
            ],
            evidence: [
                "launchctl disabled/running state.",
                "Exception record for any retained service."
            ],
            acknowledge: "Acknowledge only after each detected service is disabled or justified."
        ),
        "sharing-service-hardening": item(
            good: [
                "AirPlay Receiver, content caching, Internet Sharing, media sharing, printer sharing, and remote management are disabled unless approved.",
                "Approved sharing services are limited to required users and networks."
            ],
            resolve: [
                "Disable unnecessary sharing services in System Settings or MDM.",
                "Use profiles to prevent users re-enabling restricted sharing features."
            ],
            evidence: [
                "Sharing service state from local commands or MDM.",
                "Business approval for any sharing service left enabled."
            ],
            acknowledge: "Acknowledge only when sharing services match the approved role for the Mac."
        ),
        "device-media-restrictions": item(
            good: [
                "Camera, Bluetooth, USB, removable media, and burn support match the selected environment.",
                "Sensitive environments restrict unapproved peripherals and media paths."
            ],
            resolve: [
                "Deploy MDM restrictions for disallowed device classes.",
                "Document approved peripherals that must remain available."
            ],
            evidence: [
                "MDM restriction profile.",
                "Approved peripheral or media exception list."
            ],
            acknowledge: "Acknowledge only after device and media access is restricted or explicitly accepted."
        ),
        "privacy-telemetry-restrictions": item(
            good: [
                "Unneeded analytics, diagnostics, personalised advertising, Siri, and Dictation data sharing are disabled where policy requires it.",
                "User-facing privacy choices are consistent across managed Macs."
            ],
            resolve: [
                "Disable restricted telemetry and personalisation settings in System Settings or MDM.",
                "Apply setup and restriction profiles so users cannot re-enable forbidden options."
            ],
            evidence: [
                "Defaults/profile output for diagnostics and advertising settings.",
                "MDM restrictions for Siri, Dictation, analytics, or similar controls."
            ],
            acknowledge: "Acknowledge only when telemetry settings match the privacy requirements for this Mac."
        ),
        "apple-intelligence-restrictions": item(
            good: [
                "Apple Intelligence and external AI integrations are allowed, limited, or disabled according to data-handling policy.",
                "Sensitive environments block features that can process protected content unless approved."
            ],
            resolve: [
                "Deploy Apple Intelligence and external integration restrictions through MDM.",
                "Document any business need for AI-assisted features on sensitive Macs."
            ],
            evidence: [
                "MDM restriction profile for Apple Intelligence features.",
                "Data-handling approval for any enabled AI feature."
            ],
            acknowledge: "Acknowledge only when AI feature use is aligned with the data policy."
        ),
        "continuity-sharing-restrictions": item(
            good: [
                "Handoff, iPhone Mirroring, proximity password sharing, and autofill features match policy.",
                "Managed data does not move through unapproved nearby-device paths."
            ],
            resolve: [
                "Disable restricted Continuity and sharing features through MDM.",
                "Use managed Apple IDs or app restrictions where continuity is allowed only for managed data."
            ],
            evidence: [
                "MDM restrictions or local preference evidence.",
                "Policy decision for any enabled cross-device feature."
            ],
            acknowledge: "Acknowledge only after cross-device sharing paths are approved or disabled."
        ),
        "safari-hardening": item(
            good: [
                "Safari privacy, download, warning, history, and scripting settings meet the selected baseline.",
                "Business exceptions for JavaScript or private browsing are documented."
            ],
            resolve: [
                "Apply Safari settings locally or through MDM.",
                "Use browser management profiles for fleets."
            ],
            evidence: [
                "Safari defaults or MDM browser profile.",
                "Exception record for settings that cannot be restricted."
            ],
            acknowledge: "Acknowledge only when Safari settings have been checked against the baseline."
        ),
        "filesystem-permissions": item(
            good: [
                "System-wide locations are not writable by normal users.",
                "Applications, Library, and System permissions match Apple defaults or the chosen baseline."
            ],
            resolve: [
                "Remove world-writable permissions from shared system folders.",
                "Reinstall or repair software that created unsafe permissions."
            ],
            evidence: [
                "find/ls output showing no unexpected world-writable system locations.",
                "Change record for any permission repair."
            ],
            acknowledge: "Acknowledge only when unsafe write permissions are absent or justified."
        ),
        "home-folder-permissions": item(
            good: [
                "User home folders are not broadly readable or writable by other local users.",
                "Shared folders are deliberate and limited."
            ],
            resolve: [
                "Restore Apple default home folder permissions.",
                "Move intentional collaboration data to an approved shared location."
            ],
            evidence: [
                "ls output for /Users home folders.",
                "Exception note for any intentionally shared local folder."
            ],
            acknowledge: "Acknowledge only when user data is protected from other local accounts."
        ),
        "system-log-permissions": item(
            good: [
                "System logs are owned by system accounts and are not writable by normal users.",
                "Log folder permissions match the selected baseline."
            ],
            resolve: [
                "Restore expected ownership and permissions on log folders.",
                "Investigate any app or script that keeps changing log permissions."
            ],
            evidence: [
                "ls output for /var/log and /var/audit.",
                "Permission repair record if changes were made."
            ],
            acknowledge: "Acknowledge only when logs are protected from local tampering."
        ),
        "sleep-power-hardening": item(
            good: [
                "Sleep, display sleep, hibernation, Power Nap, and wake-for-network settings fit the risk of the Mac.",
                "Portable high-assurance Macs use stronger sleep and FileVault key protection settings where required."
            ],
            resolve: [
                "Set power policy with MDM or pmset according to the selected baseline.",
                "Test user impact before enforcing aggressive sleep settings."
            ],
            evidence: [
                "pmset -g custom output.",
                "Baseline or exception for power settings."
            ],
            acknowledge: "Acknowledge only when power settings have been compared with the baseline."
        ),
        "application-update-scope": item(
            good: [
                "macOS and important apps such as browsers, office tools, PDF readers, extensions, and security products are patched.",
                "A patch process exists for apps outside the App Store."
            ],
            resolve: [
                "Enable App Store updates where appropriate.",
                "Use MDM, vendor tooling, or patch management for third-party apps.",
                "Remove unsupported or abandoned apps."
            ],
            evidence: [
                "Patch-management or MDM compliance view.",
                "App inventory showing supported, current versions."
            ],
            acknowledge: "Acknowledge only when application patch coverage is verified, not just macOS update status."
        ),
        "credential-storage-hardening": item(
            good: [
                "Passwords, keys, tokens, and autofill data are stored in approved tools.",
                "Credential sharing and caching are restricted where policy requires it."
            ],
            resolve: [
                "Deploy the approved password manager or managed keychain policy.",
                "Restrict browser or system autofill where it creates unacceptable risk."
            ],
            evidence: [
                "Password-manager deployment evidence.",
                "MDM restrictions for autofill, keychain, or credential settings."
            ],
            acknowledge: "Acknowledge only when credential storage is deliberate and approved."
        ),
        "terminal-secure-keyboard": item(
            good: [
                "Terminal Secure Keyboard Entry is enabled for users who type secrets or admin commands in Terminal.",
                "Alternative terminal apps have an equivalent control or an accepted risk decision."
            ],
            resolve: [
                "Enable Secure Keyboard Entry in Terminal.",
                "For fleets, deploy the preference or document why it is user-managed."
            ],
            evidence: [
                "Terminal SecureKeyboardEntry preference.",
                "Note covering any non-Apple terminal app in use."
            ],
            acknowledge: "Acknowledge only when terminal keystroke protection has been enabled or consciously accepted."
        ),
        "certificate-authority-trust": item(
            good: [
                "Only approved root and intermediate certificate authorities are trusted.",
                "Custom trust settings are documented and deployed through a controlled process."
            ],
            resolve: [
                "Remove unapproved trusted roots.",
                "Deploy required organisation certificates through MDM."
            ],
            evidence: [
                "security trust settings output or MDM certificate payload.",
                "Approval for each custom trusted CA."
            ],
            acknowledge: "Acknowledge only when certificate trust has been reviewed by the responsible admin or security team."
        ),
        "directory-services-integration": item(
            good: [
                "Business fleet Macs use the approved identity integration where required.",
                "Personal or standalone Macs have a clear reason not to use directory services."
            ],
            resolve: [
                "Integrate with the approved identity provider, MDM account management, or directory service.",
                "Avoid legacy binding unless it is still the approved pattern."
            ],
            evidence: [
                "Directory or IdP enrollment status.",
                "MDM/account management profile evidence."
            ],
            acknowledge: "Acknowledge only when identity integration is confirmed or not required."
        ),
        "removable-media-encryption": item(
            good: [
                "External storage that carries sensitive data is encrypted with approved cryptography.",
                "Unapproved removable media is blocked or operationally controlled."
            ],
            resolve: [
                "Require encryption for external drives and removable media.",
                "Use MDM restrictions where removable media must be blocked."
            ],
            evidence: [
                "Encrypted external disk status or media policy.",
                "MDM restriction evidence for blocked media."
            ],
            acknowledge: "Acknowledge only when removable media risk is controlled for this Mac."
        ),
        "app-installation-restrictions": item(
            good: [
                "Users can install only approved software sources or managed apps where the environment requires it.",
                "Application control supplements Gatekeeper for stricter environments."
            ],
            resolve: [
                "Use MDM managed app deployment, App Store restrictions, or application control.",
                "Remove unapproved installed apps and define an exception process."
            ],
            evidence: [
                "MDM app restriction or application-control policy.",
                "Inventory of exceptions or approved apps."
            ],
            acknowledge: "Acknowledge only when app installation and execution paths are controlled enough for the selected environment."
        ),
        "setup-assistant-restrictions": item(
            good: [
                "Setup Assistant prompts do not let users enable restricted services during first run.",
                "Erase Content and Settings is controlled where the environment requires it."
            ],
            resolve: [
                "Deploy Setup Assistant skip keys and restrictions through MDM.",
                "Control Erase Content and Settings according to the organisation's device recovery process."
            ],
            evidence: [
                "MDM Setup Assistant and restriction payloads.",
                "Enrollment workflow showing the Mac receives those settings before user setup."
            ],
            acknowledge: "Acknowledge only when first-run controls are managed or not applicable to this Mac."
        ),
        "location-services-review": item(
            good: [
                "Location Services is enabled, disabled, or made visible according to privacy and operational requirements.",
                "Users can see location use where the baseline requires menu-bar visibility."
            ],
            resolve: [
                "Set location policy through MDM or System Settings.",
                "Document apps that require location access."
            ],
            evidence: [
                "Location Services preference/profile evidence.",
                "Approved location-use list if location remains enabled."
            ],
            acknowledge: "Acknowledge only when location use matches privacy requirements."
        ),
        "bluetooth-wifi-controls": item(
            good: [
                "Bluetooth and Wi-Fi settings match the role of the Mac.",
                "Unused wireless features and sharing paths are disabled in stricter environments."
            ],
            resolve: [
                "Disable unused wireless interfaces or restrict their settings panes through MDM.",
                "Document approved wireless peripherals or networks."
            ],
            evidence: [
                "Network hardware/service status.",
                "MDM wireless restriction profile or approved exception."
            ],
            acknowledge: "Acknowledge only when wireless exposure is intentionally configured."
        ),
        "hardware-security-support": item(
            good: [
                "The Mac is supported by Apple and has the hardware security capability required by the environment.",
                "Managed fleets prefer Apple Silicon or supported T2-equipped Intel Macs where required."
            ],
            resolve: [
                "Replace unsupported or unsuitable hardware.",
                "Move sensitive workloads to hardware that meets the required platform-security level."
            ],
            evidence: [
                "Hardware model, chip/security-chip details, and supported macOS status.",
                "Refresh or exception plan for older hardware."
            ],
            acknowledge: "Acknowledge only when hardware support is confirmed or an accepted replacement plan exists."
        ),
        "outbound-network-filtering": item(
            good: [
                "Outbound network control is provided where the selected baseline requires approved outbound connections.",
                "The built-in inbound firewall is not mistaken for outbound filtering."
            ],
            resolve: [
                "Deploy an approved endpoint firewall, content filter, network extension, VPN policy, or EDR network-control feature.",
                "Confirm policy is active and reporting."
            ],
            evidence: [
                "System extension/profile evidence for the network filter.",
                "Management-console status showing policy applied to the Mac."
            ],
            acknowledge: "Acknowledge only when outbound filtering is active or not required for the selected environment."
        )
    ]
}
