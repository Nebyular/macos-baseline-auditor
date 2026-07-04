# macOS Baseline Auditor

macOS Baseline Auditor is a local SwiftUI app for checking practical macOS hardening posture against Five Eyes-aligned guidance. It focuses on Mac-local settings and evidence: platform protections, update posture, account controls, network exposure, data protection, logging, and enterprise-management indicators.

> Version 0.1 ships with source code and a macOS app build attached to the GitHub release.

![macOS Baseline Auditor dashboard](docs/screenshots/macos-baseline-auditor-dashboard.png)

## Screenshots

| Findings dashboard | Review and fix page |
| --- | --- |
| ![macOS Baseline Auditor findings view](docs/screenshots/macos-baseline-auditor-findings.png) | ![macOS Baseline Auditor review and fix page](docs/screenshots/macos-baseline-auditor-review-fix-updates.png) |

## What It Does

- Runs local macOS hardening checks and reports compliance state, severity, evidence, and remediation.
- Maps checks to guidance from Australia, Canada, New Zealand, the United Kingdom, and the United States.
- Supports Home / personal use, Small business, Enterprise managed, and Government / high assurance modes.
- Uses one native macOS administrator authorization prompt per audit run for deeper read-only visibility.
- Continues in standard mode if authorization is cancelled, with an in-app warning banner.
- Opens detailed review pages with plain-English explanations, standards mappings, raw evidence, and remediation guidance.
- Provides Fix and Revert Fix actions where a safe local remediation exists.
- Allows manual Acknowledged / Resolved status for items that require human, MDM, or admin-console evidence.
- Exports Markdown, HTML, and admin/deep-visibility evidence scripts.

## Standards Mapping

The app maps macOS-hardening checks to:

- ASD Essential Eight
- ASD Information Security Manual control families
- CIS macOS Benchmark and CIS Controls concepts
- US NIST SP 800-53 control families
- US NIST macOS Security Compliance Project (mSCP)
- US DISA STIG macOS-aligned hardening via mSCP
- UK NCSC macOS Device Security Guidance
- Canadian Centre for Cyber Security baseline controls
- New Zealand NZISM control families

This is not a replacement for a formal compliance assessment. It is a local endpoint baseline tool intended to help collect, explain, and remediate Mac hardening evidence.

## Scope

The app is intentionally scoped to macOS endpoint hardening. It excludes organisational, personnel, physical, cloud-only, Windows-only, server-application-only, and network-infrastructure-only controls unless they produce a concrete Mac-local setting, local evidence point, MDM payload, or Mac-admin console evidence item.

Some requirements are marked `Needs review` because they depend on context that cannot be proven locally, such as MDM intent, EDR health, backup recoverability, privileged-access approvals, iCloud exception handling, VPN architecture, or formal risk acceptance.

## Build From Source

Install Xcode or Apple's Command Line Tools, then build with Swift Package Manager:

```sh
swift build
```

Run from source:

```sh
swift run MacOSBaselineAuditor
```

You can also open `Package.swift` in Xcode and run the `MacOSBaselineAuditor` executable target.

`clang` is provided by Xcode and the Command Line Tools, but this is a SwiftUI app, so it is built through Swift Package Manager/Xcode rather than by invoking `clang` directly.

## Local Packaging

For local development, a helper script can build an ad-hoc signed `.app` bundle:

```sh
Scripts/package_app.zsh
```

For a release-configuration convenience build:

```sh
CONFIGURATION=release Scripts/package_app.zsh
```

The local bundle is written to `outputs/macOS Baseline Auditor.app`. Ad-hoc signing is useful for testing and optional GitHub release assets, but it is not the same as Developer ID signing and Apple notarization.

## GitHub Release Build

The GitHub release includes:

- `macos-baseline-auditor-v0.1.0-source-only.zip`
- `macos-baseline-auditor-v0.1.0-macos-ad-hoc.zip`

The macOS app build is ad-hoc signed and not notarized. On first launch, macOS may block it because it has not been checked by Apple. If you trust this build, try to open the app once, then go to **System Settings > Privacy & Security**, scroll to **Security**, and choose **Open Anyway** for macOS Baseline Auditor. Apple notes that this button is available for about an hour after the first blocked launch attempt. See Apple's guide: https://support.apple.com/en-au/guide/mac-help/mh40616/mac

## Using The App

1. Launch the app from source or from the GitHub release build.
2. Choose the environment being assessed.
3. Click **Run Checks**.
4. Approve the native macOS administrator prompt for deeper local evidence, or cancel to continue in standard mode.
5. Open priority findings or check rows to review details.
6. Use **Fix** only after reviewing the command and impact.
7. Use **Revert Fix** where available if the change needs to be undone.
8. Re-run checks to verify the updated posture.

The app does not collect or store the user's password. Administrator prompts are handled by macOS.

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

## License

Copyright 2026 Jack Ford.

macOS Baseline Auditor is licensed under the Apache License, Version 2.0. See `LICENSE` and `NOTICE`.
