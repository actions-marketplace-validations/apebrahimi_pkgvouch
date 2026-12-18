# Security Model

## Threat Scope

`pkgvouch` mitigates pre-install supply-chain threats common in AI-assisted and automated engineering workflows:

1. **Slopsquatting**: attacker-registered packages matching names frequently hallucinated by LLMs.
2. **Typosquatting**: single-edit and adjacent-transposition clones of high-impact packages.
3. **Known Malware**: active OpenSSF `malicious-packages` (`MAL-*`) advisories across npm, PyPI, Cargo, and Go.
4. **Install-Time Code Execution**: malicious `preinstall`/`postinstall`, `setup.py`, `build.rs`, and `.pth` hooks.
5. **Evasion and Obfuscation**: ephemeral runners (`npx`, `uvx`, `bunx`), `curl | sh`, `$VAR` expansion, `eval`, and manifest-edit plus bare-install sequences.
6. **Dependency Confusion**: private scoped packages colliding with public upstream registry names.
7. **Indirect Prompt Injection**: hostile instructions embedded inside untrusted package descriptions or READMEs.

## Core Security Invariants

- **Fail-Closed Hook Exit Code (`exit 2`)**: When `--hook-mode` is set, both policy violations (`Status::Fail`) and operational faults (`Status::Error`: network outage, DNS failure, HTTP 5xx, timeout, corrupt JSON, unparsable shell, malformed hook stdin) exit with code `2`. Exit code `1` is avoided in hook mode because coding-agent harnesses treat `1` as non-blocking.
- **Zero Shell Evaluation**: User or agent shell commands are never passed to `/bin/sh -c`, `eval`, or subshell expansion.
- **Prompt-Injection Boundary**: Registry clients omit `description`, `summary`, `readme`, and author text fields at deserialization. Package names and versions pass through `sanitize_identifier` before entering findings, JSON envelopes, or hook stderr.
- **Credential Hygiene**: `.npmrc` `_authToken` / password entries are skipped during parsing, and URL userinfo (`https://user:pass@host`) is redacted to `https://***@host` before logging, reporting, or constructing SQLite cache keys.
- **Memory-Only Archive Inspection**: Archives are inspected in memory with strict byte and entry ceilings (`8 MiB` compressed, `16 MiB` decompressed, `2048` entries) and path-traversal rejection.
- **Corpus Integrity**: `corpus.bin` carries an embedded SHA-256 digest over its compressed payload verified prior to decompression; `pkgvouch cache sync` rejects tampered downloads before touching `~/.cache/pkgvouch/corpus.bin`.
