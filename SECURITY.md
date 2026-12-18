# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Please do **not** open public GitHub issues for security bypasses (such as shell parser evasion, archive zip-bomb escapes, prompt-injection leakage, or credential leaks).

Instead, report privately through GitHub's **Report a vulnerability** button under the repository's **Security -> Advisories** tab.

Please include:
- `pkgvouch --version` and OS/architecture
- Minimal command, manifest, or archive fixture reproducing the bypass
- Expected fail-closed behavior vs observed exit code and output

We aim to acknowledge reports within 72 hours and ship a regression test alongside every fix.
