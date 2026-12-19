# pkgvouch Pre-Install Dependency Security Rule

- Before installing or executing third-party dependencies (`npm`, `pnpm`, `yarn`, `bun`, `npx`, `pip`, `uv`, `uvx`, `poetry`, `cargo`, `go`), verify the target packages with `pkgvouch` (`vouch_packages`, `inspect_install_command`, `audit_lockfile`, or `pkgvouch wrap -- <cmd>`).
- After editing a dependency manifest (`package.json`, `pyproject.toml`, `requirements*.txt`, `Cargo.toml`, `go.mod`), audit newly added packages (`audit_lockfile` with `manifests_diff: true` or `pkgvouch scan --manifests-diff`) before running a bare install.
- If `pkgvouch` blocks a package (`SLOPSQUAT_WATCHLIST`, `TYPOSQUAT_SUSPECTED`, `OSSF_MALWARE`, `NEW_UNPROVENANCED_PACKAGE`, `DEPENDENCY_CONFUSION`, or unsafe install scripts), **do not bypass the check**. Verify the canonical package name or ask the user before adding a time-bounded `[[allow]]` rule to `.pkgvouch.toml`.
