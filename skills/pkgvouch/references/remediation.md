# pkgvouch Finding Remediation Guide

- `SLOPSQUAT_WATCHLIST`: The requested name is a documented hallucinated package name. Replace it with the suggested canonical package or standard library module and re-run `pkgvouch check`.
- `TYPOSQUAT_SUSPECT`: The package name is within Damerau-Levenshtein edit distance 1-2 of a top ecosystem package. Check spelling against official documentation.
- `PACKAGE_NOT_FOUND`: The upstream registry returned HTTP 404. Verify the real package name; do not invent fallback names.
- `KNOWN_MALICIOUS`: Matched OpenSSF `malicious-packages` (`MAL-*`) offline corpus or live OSV query. Remove the dependency immediately.
- `DEPENDENCY_CONFUSION`: A private scoped package configured in `.npmrc` or `pip.conf` also exists on the public registry. Lock registry scope mapping and claim or avoid the colliding name.
- `MALICIOUS_INSTALL_SCRIPT`: Memory-only tarball/wheel inspection detected remote pipes (`curl | sh`), obfuscated `eval`/`exec`, executable `.pth` hooks, or credential path access.
- `NEW_UNPROVENANCED_PACKAGE`: Brand-new package name published under the configured freshness window without verified SLSA/PEP 740 provenance. Wait for the window, verify publisher identity, or add a time-bounded `[[allow]]` rule in `.pkgvouch.toml`.
- `UNVERIFIED_REMOTE_EXEC` / `DYNAMIC_PACKAGE_EXPANSION` / `OBFUSCATED_SHELL_EVAL`: Replace piped remote scripts, dynamic `$VAR` package names, or `eval` with explicit literal package installs.
