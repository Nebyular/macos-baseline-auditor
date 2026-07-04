import Foundation

struct CheckExplanation: Sendable {
    let what: String
    let why: String
}

enum CheckExplanations {
    static func explanation(for id: String) -> CheckExplanation {
        explanations[id] ?? CheckExplanation(
            what: "This check looks at a macOS security setting or service that can affect how exposed the Mac is.",
            why: "If this setting is wrong for the way the Mac is used, it can make the device easier to misuse, harder to recover, or harder to manage consistently."
        )
    }

    private static let explanations: [String: CheckExplanation] = [
        "filevault": CheckExplanation(
            what: "FileVault is Apple's full disk encryption. It scrambles the data on the Mac's internal drive so the files are not readable just by removing the drive or booting another system.",
            why: "If the Mac is lost, stolen, or repaired by someone untrusted, FileVault helps keep documents, browser data, keys, and cached work files private."
        ),
        "gatekeeper": CheckExplanation(
            what: "Gatekeeper is the macOS feature that checks downloaded apps before they open. It prefers apps from trusted developers and blocks many unknown or tampered apps.",
            why: "Most users meet malware by opening something they downloaded. Gatekeeper is one of the first speed bumps that stops obviously risky apps from running."
        ),
        "sip": CheckExplanation(
            what: "System Integrity Protection, or SIP, is a macOS guardrail that stops even administrator users from changing protected parts of the operating system.",
            why: "If malware or a bad script gets admin rights, SIP limits how deeply it can alter macOS itself. Turning it off removes an important last line of defence."
        ),
        "firewall": CheckExplanation(
            what: "The application firewall controls incoming network connections to apps and services on the Mac.",
            why: "A firewall reduces the chance that another device on the network can connect to services you did not mean to expose."
        ),
        "stealth": CheckExplanation(
            what: "Firewall stealth mode makes the Mac quieter when other devices probe it on the network.",
            why: "Being less chatty can reduce casual discovery and scanning. It is not magic invisibility, but it helps avoid unnecessary attention."
        ),
        "software-update": CheckExplanation(
            what: "This checks whether macOS is set to look for, download, and install important Apple security updates and data files.",
            why: "Security updates fix known weaknesses. Once attackers know about a weakness, unpatched machines become easier targets."
        ),
        "screen-lock": CheckExplanation(
            what: "Screen lock controls whether the Mac asks for a password after sleep, screen saver, or a period of inactivity.",
            why: "If someone walks up to an unlocked Mac, they can act as the signed-in user. A short lock timeout protects unattended devices."
        ),
        "remote-login": CheckExplanation(
            what: "Remote Login is Apple's SSH service. It lets someone connect to the Mac from another computer using the command line.",
            why: "SSH is useful for administration, but it is also a powerful remote doorway. If it is not required, leaving it off reduces risk."
        ),
        "remote-apple-events": CheckExplanation(
            what: "Remote Apple Events lets other Macs send automation commands to this Mac.",
            why: "Automation can be powerful, but remote automation is rarely needed on normal workstations. If enabled unnecessarily, it adds another remote-control path."
        ),
        "guest-user": CheckExplanation(
            what: "The Guest account lets someone use the Mac without a named personal account.",
            why: "Named accounts create accountability. Guest access can make it harder to know who did what and may expose local services or browser sessions depending on configuration."
        ),
        "mdm": CheckExplanation(
            what: "MDM means Mobile Device Management. It is the system organisations use to enforce settings, deploy profiles, lock devices, and prove configuration.",
            why: "For business or government Macs, MDM turns security from a manual checklist into a managed baseline that can be monitored and changed centrally."
        ),
        "xprotect": CheckExplanation(
            what: "XProtect is Apple's built-in malware protection for macOS. Apple updates it in the background with rules that detect and block known malicious software.",
            why: "It is not a full enterprise security program by itself, but it is a useful built-in safety net. If XProtect data is missing or stale, the Mac may miss known threats Apple already protects against."
        ),
        "icloud": CheckExplanation(
            what: "This checks whether the current user appears to have an iCloud account connected.",
            why: "iCloud can sync files, passwords, photos, messages, and app data. That is convenient personally, but organisations often need to control where work data is copied."
        ),
        "vpn": CheckExplanation(
            what: "A VPN creates an encrypted network path to company or private services. This check looks for configured macOS VPN services.",
            why: "VPN or zero-trust access controls help protect remote connections. The right answer depends on how the organisation expects users to reach internal systems."
        ),
        "os-version": CheckExplanation(
            what: "This checks the macOS version running on the device.",
            why: "Older macOS versions eventually stop receiving full security support. Running a supported release keeps the Mac eligible for current fixes."
        ),
        "file-sharing": CheckExplanation(
            what: "File Sharing allows other devices to connect to folders on this Mac over the network.",
            why: "If it is not needed, it is safer off. If it is needed, shared folders and allowed users should be tightly controlled."
        ),
        "screen-sharing": CheckExplanation(
            what: "Screen Sharing allows someone to view or control this Mac's desktop from another computer.",
            why: "Remote screen control is very powerful. It should be disabled unless there is a clear support or administration need."
        ),
        "automatic-login": CheckExplanation(
            what: "Automatic login signs a user in without requiring a password at startup.",
            why: "If automatic login is enabled, anyone with physical access can start the Mac and enter the account without knowing the user's password."
        ),
        "password-hints": CheckExplanation(
            what: "Password hints show clues after failed login attempts.",
            why: "Hints can help the real user, but they can also help someone guess a password. Strong recovery processes are safer than visible hints."
        ),
        "auditd": CheckExplanation(
            what: "auditd is the macOS audit logging service. It records security-relevant system events for later investigation.",
            why: "When something suspicious happens, logs are often the evidence trail. If audit logging is off or broken, it is harder to understand what happened."
        ),
        "time-machine": CheckExplanation(
            what: "Time Machine is Apple's built-in backup system. This check looks for a configured backup destination.",
            why: "Backups help recover from accidental deletion, device failure, ransomware, and bad updates. The important part is not just having a backup, but knowing it is encrypted, recent, and restorable."
        ),
        "ssh-root-login": CheckExplanation(
            what: "This checks whether SSH is configured to allow direct login as the root user.",
            why: "Root is the most powerful account on Unix-like systems. It is safer to log in as a named user and elevate only when needed, so activity stays accountable."
        ),
        "admin-users": CheckExplanation(
            what: "This lists local users who are members of the Mac's administrator group.",
            why: "Admin users can install software, change security settings, and approve sensitive actions. Too many admin accounts increases the chance of mistakes or abuse."
        ),
        "airdrop": CheckExplanation(
            what: "AirDrop is Apple's nearby file-sharing feature for sending files between Apple devices.",
            why: "AirDrop is convenient, but it is also an uncontrolled path for moving files in and out. Work environments often restrict it to reduce accidental data sharing."
        ),
        "edr-presence": CheckExplanation(
            what: "EDR means Endpoint Detection and Response. It is security software that watches devices for suspicious behaviour and reports back to a management console.",
            why: "Built-in protections help, but organisations usually need central visibility. EDR helps security teams detect attacks, investigate activity, and respond quickly."
        ),
        "audit-event-coverage": CheckExplanation(
            what: "This checks what kinds of security events macOS is configured to record, such as logins, file changes, privilege use, and failed actions.",
            why: "If the Mac records too little, an incident investigation may have gaps. The right amount depends on whether this is a personal Mac, business Mac, or high-assurance device."
        ),
        "audit-log-integrity": CheckExplanation(
            what: "This looks at who owns the audit configuration and audit log files, and whether normal users can change them.",
            why: "Logs only help if they can be trusted. If a normal user or attacker can edit or delete them, they stop being useful evidence."
        ),
        "audit-retention-failure": CheckExplanation(
            what: "This checks the audit settings that control log size, free-space warnings, and what happens if audit logging cannot continue.",
            why: "A Mac can generate a lot of logs. Good retention settings stop important evidence from disappearing too quickly or silently failing."
        ),
        "password-policy": CheckExplanation(
            what: "This reviews local password rules such as lockout, password history, and minimum password expectations.",
            why: "Weak or reusable passwords are easier to guess. Lockout and history rules make repeated guessing and password recycling less useful."
        ),
        "smartcard-certificate-trust": CheckExplanation(
            what: "Smartcards use a physical card or token plus certificates to prove who a user is.",
            why: "High-assurance environments often require smartcards. The Mac needs to trust only the approved certificates, otherwise the control is weaker than it looks."
        ),
        "authentication-hardening": CheckExplanation(
            what: "This groups stronger sign-in controls such as managed login rules, biometrics restrictions, smartcards, and MFA-related evidence.",
            why: "A Mac should make sure the person signing in is the right person. Stricter environments usually need stronger proof than a simple local password."
        ),
        "login-window-hardening": CheckExplanation(
            what: "The login window is the screen shown before a user signs in. It can show banners, usernames, host details, and other clues.",
            why: "Showing too much information before login can help an attacker. A managed login window also lets organisations show required access notices."
        ),
        "sudo-hardening": CheckExplanation(
            what: "sudo is the command-line tool administrators use to run a command with elevated privileges.",
            why: "sudo should keep useful records and should not leave an admin session open longer than necessary. That keeps privileged changes more accountable."
        ),
        "ssh-hardening": CheckExplanation(
            what: "SSH is the remote command-line service. This check reviews its encryption choices, timeouts, banners, and related settings.",
            why: "If SSH is enabled, it becomes a powerful remote doorway. Strong settings reduce the chance of weak encryption or unattended sessions being abused."
        ),
        "time-synchronization": CheckExplanation(
            what: "Time synchronization keeps the Mac's clock aligned with an approved time source.",
            why: "Accurate time matters for log evidence, certificates, authentication, and troubleshooting. A wrong clock can make security records hard to trust."
        ),
        "built-in-service-minimization": CheckExplanation(
            what: "macOS includes older or specialised services such as web serving, NFS, TFTP, UUCP, and network discovery features.",
            why: "Every running service is another possible connection point. If a service is not needed, disabling it reduces the Mac's exposed surface."
        ),
        "sharing-service-hardening": CheckExplanation(
            what: "This checks sharing features such as AirPlay Receiver, content caching, Internet Sharing, media sharing, printer sharing, and remote management.",
            why: "Sharing features can be convenient, but they also let other devices interact with the Mac. Work environments usually allow only the ones they can manage."
        ),
        "device-media-restrictions": CheckExplanation(
            what: "This reviews controls for cameras, Bluetooth, USB devices, removable media, disc burning, and similar device features.",
            why: "Peripherals can copy data out, bring data in, or expose the Mac to hardware attacks. The right setting depends on the device's role."
        ),
        "privacy-telemetry-restrictions": CheckExplanation(
            what: "This checks settings around diagnostics, analytics, personalised advertising, Siri, Dictation, and similar data-sharing features.",
            why: "These features may send usage information or content-related data outside the Mac. Organisations often restrict them for privacy and data-handling reasons."
        ),
        "apple-intelligence-restrictions": CheckExplanation(
            what: "Apple Intelligence features can summarise, rewrite, generate, search, or otherwise process user content.",
            why: "These tools may be useful, but sensitive environments need to decide where content can be processed and which AI integrations are allowed."
        ),
        "continuity-sharing-restrictions": CheckExplanation(
            what: "Continuity features connect nearby Apple devices for handoff, iPhone Mirroring, password sharing, and related workflows.",
            why: "Cross-device convenience can also move work data or credentials outside the managed path. Some environments need those paths restricted."
        ),
        "safari-hardening": CheckExplanation(
            what: "This reviews Safari settings such as safe downloads, fraudulent website warnings, tracking protection, JavaScript, and private browsing controls.",
            why: "The browser is where many attacks and data leaks begin. Hardening Safari reduces risky behaviour and improves visibility."
        ),
        "filesystem-permissions": CheckExplanation(
            what: "This checks whether shared system locations such as Applications, Library, and System have safe ownership and permissions.",
            why: "If normal users can write to shared system areas, they may be able to tamper with apps, settings, or files used by other users."
        ),
        "home-folder-permissions": CheckExplanation(
            what: "This reviews permissions on user home folders under /Users.",
            why: "Home folders hold personal and work data. One local user should not be able to casually read or modify another user's files."
        ),
        "system-log-permissions": CheckExplanation(
            what: "This checks ownership and permissions on system log folders and files.",
            why: "System logs can show what happened on the Mac. They should not be easy for normal users to change or erase."
        ),
        "sleep-power-hardening": CheckExplanation(
            what: "This reviews sleep, display sleep, hibernation, Power Nap, and wake-for-network settings.",
            why: "Good sleep settings reduce unattended access and help protect encryption keys while the Mac is asleep or being carried."
        ),
        "application-update-scope": CheckExplanation(
            what: "This looks beyond macOS updates and asks whether installed apps are also being kept current.",
            why: "Browsers, office tools, PDF readers, and extensions are common attack targets. A fully patched operating system is not enough if important apps are old."
        ),
        "credential-storage-hardening": CheckExplanation(
            what: "This reviews how passwords, keys, tokens, autofill data, and keychains are managed.",
            why: "Stored credentials can unlock many other systems. They need stronger protection than ordinary documents."
        ),
        "terminal-secure-keyboard": CheckExplanation(
            what: "Secure Keyboard Entry is a Terminal feature that reduces the ability of other local apps to observe keystrokes typed into Terminal.",
            why: "People often type passwords, tokens, and admin commands into Terminal. This setting adds a small but useful local protection."
        ),
        "certificate-authority-trust": CheckExplanation(
            what: "Certificate authorities are the trusted organisations or internal systems the Mac relies on to verify secure websites and services.",
            why: "If the Mac trusts the wrong certificate authority, secure connections can be impersonated. Custom trust should be deliberate and approved."
        ),
        "directory-services-integration": CheckExplanation(
            what: "Directory services connect the Mac to a central identity system such as an organisation's user directory.",
            why: "Central identity makes it easier to add, remove, and manage access. For a personal Mac it may not apply, but for fleets it matters."
        ),
        "removable-media-encryption": CheckExplanation(
            what: "This reviews whether external drives and removable media are controlled and encrypted when they store sensitive data.",
            why: "USB drives are easy to lose. Encryption keeps the data protected even if the device goes missing."
        ),
        "app-installation-restrictions": CheckExplanation(
            what: "This reviews whether users can install any software they want, or whether installation is limited to approved sources and managed apps.",
            why: "Unapproved apps can introduce malware, privacy problems, or unsupported tools. Application control keeps the software base predictable."
        ),
        "setup-assistant-restrictions": CheckExplanation(
            what: "Setup Assistant is the first-run experience where users can enable services such as Siri, Screen Time, Touch ID, and other features.",
            why: "Managed Macs should start with the right baseline from first boot. Leaving important choices to each user can create inconsistent security."
        ),
        "location-services-review": CheckExplanation(
            what: "Location Services allows apps and system features to use the Mac's location.",
            why: "Location can be sensitive. The setting should match privacy needs, and users should be able to see when location is being used."
        ),
        "bluetooth-wifi-controls": CheckExplanation(
            what: "This reviews wireless interfaces and related controls for Bluetooth and Wi-Fi.",
            why: "Wireless features are useful, but they also expand how the Mac can connect to nearby networks and devices. Some environments require tighter control."
        ),
        "hardware-security-support": CheckExplanation(
            what: "This reviews whether the Mac hardware is modern enough to support current Apple security features, such as Apple Silicon or the T2 security chip on supported Intel Macs.",
            why: "Older hardware can miss newer protections and eventually stops receiving the same security support. Managed fleets should plan replacement before that becomes a risk."
        ),
        "outbound-network-filtering": CheckExplanation(
            what: "Outbound filtering controls which apps and services are allowed to make network connections from the Mac.",
            why: "The built-in macOS firewall mainly focuses on incoming connections. Some business or government baselines also expect control over what can call out."
        )
    ]
}
