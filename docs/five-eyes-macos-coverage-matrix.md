# Five Eyes macOS Coverage Matrix

Generated: 2026-07-04T07:27:10Z

This matrix is a research and implementation planning aid for Mac Harden Audit. It is intentionally scoped to macOS endpoint controls: local Mac settings, local evidence, MDM payloads or Mac-admin review items. It does not treat organisational, physical, personnel, application-development, cloud-only, Windows-only, server-application-only or network-infrastructure-only controls as Mac endpoint checks unless they produce Mac-local evidence.

The generator excluded 167 source rows because they were marked inherent/not-applicable by the source profile or triaged as outside macOS endpoint posture.

## Current App Surface

Current implemented checks: 25

- `filevault`: FileVault full disk encryption
- `gatekeeper`: Gatekeeper enforcement
- `sip`: System Integrity Protection
- `firewall`: Application firewall
- `stealth`: Firewall stealth mode
- `software-update`: Automatic macOS security updates
- `screen-lock`: Screen lock after inactivity
- `remote-login`: Remote Login SSH exposure
- `remote-apple-events`: Remote Apple Events
- `guest-user`: Guest account
- `mdm`: MDM enrolment
- `xprotect`: XProtect and security data
- `icloud`: Personal iCloud usage
- `vpn`: VPN configuration
- `os-version`: macOS version currency
- `file-sharing`: File Sharing service
- `screen-sharing`: Screen Sharing service
- `automatic-login`: Automatic login
- `password-hints`: Password hints
- `auditd`: Audit daemon
- `time-machine`: Backup destination
- `ssh-root-login`: SSH root login setting
- `admin-users`: Local admin users
- `airdrop`: AirDrop restriction
- `edr-presence`: Endpoint security product presence

## Coverage Summary

| Source | Rows | Automated | Manual review | Requires MDM/admin console | Planned check |
|---|---:|---:|---:|---:|---:|
| ASD Essential Eight ML3 OSCAL resolved profile | 109 | 11 | 43 | 0 | 55 |
| ASD ISM endpoint-applicable candidate controls | 534 | 40 | 131 | 2 | 361 |
| CCCS Baseline Cyber Security Controls | 11 | 3 | 7 | 0 | 1 |
| DISA STIG macOS 26.0 via mSCP | 159 | 41 | 44 | 50 | 24 |
| NIST macOS Security Compliance Project all_rules_macos_26.0 | 260 | 66 | 54 | 98 | 42 |
| NZISM macOS-applicable topic mapping | 8 | 2 | 3 | 0 | 3 |
| UK NCSC macOS Device Security Guidance v2.1 | 15 | 6 | 5 | 3 | 1 |

## Policy Level Summary

Rows can map to more than one policy level because stricter environments inherit many practical endpoint expectations from simpler environments.

| Policy level | Rows | Intended use |
|---|---:|---|
| Home / personal use | 128 | Core local checks that make sense for a personally managed Mac. |
| Small business | 297 | Personal checks plus practical small-business administration, backup, access and security-tool review. |
| Enterprise managed | 937 | Managed Mac controls that can need MDM, central visibility, policy ownership or admin review. |
| Government / high assurance | 1096 | All retained Mac endpoint rows, including high-assurance and STIG-style requirements. |

## Source Notes

- Australia ASD/ACSC: ASD publishes ISM in OSCAL and Essential Eight resolved profiles. The generated matrix includes the Essential Eight ML3 resolved profile and a broader ISM endpoint-candidate subset from endpoint-relevant ISM guideline groups. These are not official macOS-only profiles, so every AU row still needs Mac-specific validation before it becomes a product requirement.
- United Kingdom NCSC: UK NCSC publishes a macOS Device Security Guidance page and links configuration packs. The public macOS configuration-pack repository currently states that updated macOS packs are under review, so this matrix uses curated guidance rows from the live macOS guide.
- United States NIST/DISA: mSCP provides the strongest machine-readable macOS rule source. The matrix includes `all_rules_macos_26.0` and `disa_stig_macos_26.0` from the local mSCP clone.
- Canada CCCS: the CCCS baseline is not a Mac-only benchmark. Rows are the Mac endpoint-applicable baseline controls.
- New Zealand NZISM: NZISM is not currently available here as a Mac-only benchmark. Rows use the public NZISM topic pages where they can produce Mac endpoint review items.

## Files

- Matrix CSV: `docs/five-eyes-macos-coverage-matrix.csv`
- Generator: `Scripts/generate_five_eyes_matrix.rb`

## Status Meanings

- `Automated`: the current app has a local check that can collect evidence for the row.
- `Manual review`: the app can surface the item, but a person must confirm policy, business need, recoverability, approval or console state.
- `Requires MDM/admin console`: the row usually needs MDM, identity, EDR, VPN or admin-console evidence rather than local-only proof.
- `Planned check`: the row appears Mac endpoint-relevant, but the app does not yet have an automated check, manual-review workflow or admin-console evidence path mapped for it.
