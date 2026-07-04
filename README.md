# Mac Harden Audit

Mac Harden Audit is a local SwiftUI macOS compliance checker for practical workstation hardening evidence. It maps machine-readable checks to Five Eyes-aligned guidance:

- ASD Essential Eight
- ASD Information Security Manual control families
- US NIST SP 800-53 control families
- US NIST macOS Security Compliance Project (mSCP)
- US DISA STIG macOS-aligned hardening via mSCP
- UK NCSC macOS Device Security Guidance
- Canadian Centre for Cyber Security baseline controls
- New Zealand NZISM control families

The app runs local read-only commands such as `fdesetup`, `spctl`, `csrutil`, `socketfilterfw`, `defaults`, `profiles`, `pkgutil`, `systemsetup` and `scutil`. Each result shows:

- Compliance state
- Severity
- Policy-mode adjusted status
- The standards and control family it maps to
- Why the device passed, failed or needs manual review
- Raw command evidence
- Suggested remediation
- Optional shell/manual remediation artifacts

On first launch the app asks which environment is being assessed: Home / personal use, Small business, Enterprise managed, or Government / high assurance. When the user clicks **Run Checks**, it requests administrator authorization once with the native macOS password prompt so it can collect deeper system evidence for MDM, launchd services, and protected preference domains in a single privileged batch. If the user cancels or authorization is unavailable, the audit continues in standard mode and shows a warning banner that admin/deep visibility findings are best-effort.

## Build

```sh
DEVELOPER_DIR=/Applications/Xcode-beta.app/Contents/Developer swift build
```

Run from source:

```sh
DEVELOPER_DIR=/Applications/Xcode-beta.app/Contents/Developer swift run MacHardenAudit
```

You can also open the folder in Xcode-beta as a Swift Package.

Package a local `.app` bundle with the included icon and ad-hoc signing:

```sh
Scripts/package_app.zsh
```

The packaged app is written to `outputs/Mac Harden Audit.app`. The `outputs/`, `work/`, and `.build/` directories are intentionally ignored by Git.

## Scope

This app is scoped to macOS endpoint controls only. It does not attempt to represent every organisational, network, cloud, policy, personnel or procedural control from the wider Five Eyes frameworks.

This app performs the macOS checks that can be safely inspected from a local macOS process. Some macOS guideline requirements are intentionally marked `Needs review` because they depend on enterprise context that cannot be proven locally, such as MDM policy intent, EDR telemetry, backup recoverability, privileged-access approvals, iCloud exception handling, VPN architecture, or formal risk acceptance.

Policy modes adjust ambiguous findings for the target environment:

- Home / personal use
- Small business
- Enterprise managed
- Government / high assurance

The app also exports an admin/deep visibility evidence script. The script is read-only and intended for reviewed, separate execution when elevated macOS visibility is needed or when the in-app administrator prompt was skipped.

Priority findings and check rows can be opened in a full Review & Fix page. The page keeps evidence, mappings, recommendations and remediation artifacts in a dedicated scrollable view. Where a safe local remediation exists, the app shows a Fix button. Admin fixes use the macOS administrator authorisation prompt; the app does not collect or store the user's password. If a successful fix has a known undo path, the page shows a Revert Fix button for the current app session and restores the setting captured before the fix ran. Fix and revert actions do not automatically start a new privileged audit; click **Run Checks** when ready to verify several changes with one audit authorization prompt.

Checks that cannot be automatically validated or fixed can be marked **Acknowledged / Resolved** from the Review page after manual review. These acknowledgements persist and treat the item as compliant until cleared or until **Audit > Reset App to Defaults...** is used from the menu bar. Reset also returns the app to the first-launch environment prompt.

Review & Fix pages also include plain-English "What this is" and "Why it matters" sections for each check, so items like XProtect, FileVault, Gatekeeper and auditd can be understood without specialist macOS security knowledge. Toolbar buttons include hover help for their actions.

The interface uses native SwiftUI macOS controls, sidebars, toolbars, system symbols and material-backed action rows so it follows current macOS Human Interface Guidelines and remains compatible with the newer Liquid Glass direction without relying on custom imitation chrome.

## Source Guidance

- ASD Essential Eight: https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/essential-eight
- ASD Information Security Manual: https://www.cyber.gov.au/business-government/asds-cyber-security-frameworks/ism
- CIS Benchmarks: https://www.cisecurity.org/cis-benchmarks
- US NIST SP 800-53 Rev. 5: https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
- US NIST macOS Security Compliance Project: https://github.com/usnistgov/macos_security
- US DISA STIG support through mSCP: https://github.com/usnistgov/macos_security
- UK NCSC macOS Device Security Guidance: https://www.ncsc.gov.uk/collection/device-security-guidance/platform-guides/macos
- UK NCSC Device Security Guidance Configuration Packs: https://github.com/ukncsc/Device-Security-Guidance-Configuration-Packs
- Canadian Centre for Cyber Security Baseline Cyber Security Controls: https://www.cyber.gc.ca/en/guidance/baseline-cyber-security-controls-small-and-medium-organizations
- NZ NCSC and NZISM entry point: https://www.ncsc.govt.nz/

## macOS Coverage Scope

Version 0.1 is not a complete implementation of every public macOS benchmark rule. It is a focused first pass of 25 automated/local checks plus manual-review findings.

The intended complete scope is macOS-hardening only. Rows that are policy/process-only, Windows-only, server-application-only, cloud-only, network-infrastructure-only, or source-marked inherent/not-applicable are excluded from the user-facing matrix.

- ASD Essential Eight ML3 OSCAL resolved profile: 43 source controls triaged for Mac hardening applicability
- ASD ISM endpoint candidate groups: 119 source controls from hardening-relevant ISM OSCAL groups
- US NIST mSCP `all_rules_macos_26.0`: 259 macOS source rules
- US DISA STIG `disa_stig_macos_26.0` through mSCP: 159 macOS source rules
- UK NCSC macOS Device Security Guidance: 15 curated macOS guidance rows
- Canada CCCS baseline controls: 9 Mac hardening baseline rows
- NZISM: 3 public topic rows that map to Mac hardening themes

Controls outside macOS hardening posture are out of scope unless they produce a Mac-local setting, local evidence point, MDM payload, or Mac-admin console evidence item.

The working matrix is in `docs/five-eyes-macos-coverage-matrix.csv`, with a readable summary in `docs/five-eyes-macos-coverage-matrix.md`. The CSV includes environment columns for Home / personal use, Small business, Enterprise managed, and Government / high assurance. `Planned check` means the row is Mac-hardening relevant, but the app does not yet have an automated check, manual-review workflow, or admin-console evidence path mapped for it.

## Current Checks

- FileVault full disk encryption
- Gatekeeper enforcement
- System Integrity Protection
- Application firewall
- Firewall stealth mode
- Automatic macOS security update settings
- macOS version currency
- Screen lock after inactivity
- Remote Login SSH exposure
- Remote Apple Events
- Guest account status
- Automatic login
- Password hints
- File Sharing service
- Screen Sharing service
- AirDrop restriction
- SSH root login setting
- Local admin user review
- MDM enrolment
- auditd status
- XProtect and security data updates
- Endpoint security product presence
- Backup destination review
- Personal iCloud usage
- VPN configuration review

## Exports

- Markdown report
- HTML report
- Admin/deep visibility evidence script
