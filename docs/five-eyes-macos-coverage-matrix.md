# Five Eyes macOS Coverage Matrix

Generated: 2026-07-04T07:13:14Z

This matrix is a research and implementation planning aid for Mac Harden Audit. It is intentionally scoped to macOS endpoint controls: local Mac settings, local evidence, MDM payloads or Mac-admin review items. It does not treat organisational, physical, personnel, application-development, cloud-only or network-infrastructure-only controls as Mac endpoint checks unless they produce Mac-local evidence.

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

| Source | Rows | Automated | Manual review | Requires MDM/admin console | Unsupported yet | Not applicable |
|---|---:|---:|---:|---:|---:|---:|
| ASD Essential Eight ML3 OSCAL resolved profile | 123 | 16 | 43 | 0 | 52 | 12 |
| ASD ISM endpoint-applicable candidate controls | 612 | 64 | 130 | 2 | 343 | 73 |
| CCCS Baseline Cyber Security Controls | 11 | 3 | 7 | 0 | 1 | 0 |
| DISA STIG macOS 26.0 via mSCP | 160 | 45 | 43 | 48 | 23 | 1 |
| NIST macOS Security Compliance Project all_rules_macos_26.0 | 333 | 77 | 52 | 93 | 38 | 73 |
| NZISM macOS-applicable topic mapping | 9 | 2 | 3 | 0 | 4 | 0 |
| UK NCSC macOS Device Security Guidance v2.1 | 15 | 6 | 5 | 3 | 1 | 0 |

## Source Notes

- Australia ASD/ACSC: ASD publishes ISM in OSCAL and Essential Eight resolved profiles. The generated matrix includes the Essential Eight ML3 resolved profile and a broader ISM endpoint-candidate subset from endpoint-relevant ISM guideline groups. These are not official macOS-only profiles, so every AU row still needs Mac-specific validation before it becomes a product requirement.
- United Kingdom NCSC: UK NCSC publishes a macOS Device Security Guidance page and links configuration packs. The public macOS configuration-pack repository currently states that updated macOS packs are under review, so this matrix uses curated guidance rows from the live macOS guide.
- United States NIST/DISA: mSCP provides the strongest machine-readable macOS rule source. The matrix includes `all_rules_macos_26.0` and `disa_stig_macos_26.0` from the local mSCP clone.
- Canada CCCS: the CCCS baseline is not a Mac-only benchmark. Rows are the Mac endpoint-applicable baseline controls.
- New Zealand NZISM: NZISM is not currently available here as a Mac-only benchmark. Rows use the public NZISM topic/template pages and mark cloud-only template coverage separately.

## Files

- Matrix CSV: `docs/five-eyes-macos-coverage-matrix.csv`
- Generator: `Scripts/generate_five_eyes_matrix.rb`

## Status Meanings

- `Automated`: the current app has a local check that can collect evidence for the row.
- `Manual review`: the app can surface the item, but a person must confirm policy, business need, recoverability, approval or console state.
- `Requires MDM/admin console`: the row usually needs MDM, identity, EDR, VPN or admin-console evidence rather than local-only proof.
- `Unsupported yet`: the row appears Mac endpoint-relevant but no current app check is mapped.
- `Not applicable`: the row is marked inherent/permanent/not applicable in the source profile, or is not a Mac endpoint control.
