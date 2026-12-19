# Security Policy

## Supported Versions

Security fixes and threat-corpus updates are provided for the latest minor release:

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security bypasses (such as shell parser evasion, archive zip-bomb or zip-cloaking escapes, prompt-injection leakage, or credential leaks).

Instead, report vulnerabilities privately via GitHub Private Vulnerability Reporting:

- **Direct Advisory Form:** https://github.com/apebrahimi/pkgvouch/security/advisories/new

Please include:
- `pkgvouch --version` and OS/architecture
- Minimal command, manifest, or archive fixture reproducing the bypass
- Expected fail-closed behavior vs observed exit code and output

## Disclosure and Response Timeline

We follow **Coordinated Vulnerability Disclosure (CVD)**:

- **Acknowledgement:** Within 72 hours of report submission.
- **Triage & Fix Target:** Critical and high-severity bypasses are targeted for remediation within 7 days, accompanied by a regression test in `tests/adversarial_integration.rs` and a signed release.
- **Public Disclosure:** Coordinated with the reporter upon release of a patched version, or within 90 days of the initial report.
