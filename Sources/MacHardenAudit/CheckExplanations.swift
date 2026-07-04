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
        )
    ]
}
