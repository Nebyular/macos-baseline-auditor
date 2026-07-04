# Five Eyes macOS Coverage Matrix

Generated: 2026-07-04T07:43:20Z

This matrix is a research and implementation planning aid for Mac Harden Audit. It is intentionally scoped to macOS hardening controls: local Mac settings, local evidence, MDM payloads or Mac-admin console checks. It does not treat organisational, physical, personnel, application-development, cloud-only, Windows-only, server-application-only, network-infrastructure-only or policy/process-only controls as Mac hardening checks unless they produce a concrete Mac-local hardening state.

The generator excluded 648 source rows because they were marked inherent/not-applicable by the source profile or triaged as outside macOS hardening posture.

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
| ASD Essential Eight ML3 OSCAL resolved profile | 43 | 8 | 15 | 0 | 20 |
| ASD ISM endpoint-applicable candidate controls | 119 | 14 | 33 | 0 | 72 |
| CCCS Baseline Cyber Security Controls | 9 | 3 | 5 | 0 | 1 |
| DISA STIG macOS 26.0 via mSCP | 159 | 41 | 34 | 50 | 34 |
| NIST macOS Security Compliance Project all_rules_macos_26.0 | 259 | 66 | 43 | 98 | 52 |
| NZISM macOS-applicable topic mapping | 3 | 2 | 0 | 0 | 1 |
| UK NCSC macOS Device Security Guidance v2.1 | 15 | 6 | 5 | 3 | 1 |

## Environment Level Summary

Rows can map to more than one app environment level because stricter environments inherit many practical endpoint-hardening expectations from simpler environments.

| Environment level | Rows | Intended use |
|---|---:|---|
| Home / personal use | 119 | Core local checks that make sense for a personally managed Mac. |
| Small business | 220 | Personal checks plus practical small-business administration, backup, access and security-tool review. |
| Enterprise managed | 448 | Managed Mac controls that can need MDM, central visibility, management ownership or admin review. |
| Government / high assurance | 607 | All retained Mac endpoint rows, including high-assurance and STIG-style requirements. |

## Source Notes

- Australia ASD/ACSC: ASD publishes ISM in OSCAL and Essential Eight resolved profiles. The generated matrix includes hardening-relevant rows from the Essential Eight ML3 resolved profile and a broader ISM endpoint-candidate subset. Organisational policy, incident handling, disposal, documentation and process-only rows are excluded.
- United Kingdom NCSC: UK NCSC publishes a macOS Device Security Guidance page and links configuration packs. The public macOS configuration-pack repository currently states that updated macOS packs are under review, so this matrix uses curated guidance rows from the live macOS guide.
- United States NIST/DISA: mSCP provides the strongest machine-readable macOS rule source. The matrix includes `all_rules_macos_26.0` and `disa_stig_macos_26.0` from the local mSCP clone.
- Canada CCCS: the CCCS baseline is not a Mac-only benchmark. Rows are the Mac endpoint-applicable baseline controls.
- New Zealand NZISM: NZISM is not currently available here as a Mac-only benchmark. Rows use only public NZISM topic pages that map to Mac hardening themes such as authentication, logging and vulnerability management.

## Files

- Matrix CSV: `docs/five-eyes-macos-coverage-matrix.csv`
- Generator: `Scripts/generate_five_eyes_matrix.rb`

## Status Meanings

- `Automated`: the current app has a local check that can collect evidence for the row.
- `Manual review`: the row is a technical Mac-hardening item, but a person must confirm local state, recoverability, exception need, or admin-console evidence.
- `Requires MDM/admin console`: the row usually needs MDM, identity, EDR, VPN or admin-console evidence rather than local-only proof.
- `Planned check`: the row appears Mac endpoint-relevant, but the app does not yet have an automated check, manual-review workflow or admin-console evidence path mapped for it.
