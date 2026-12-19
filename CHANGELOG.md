# Changelog

All notable changes to `pkgvouch` are documented in this file.

## [0.1.3] - 2026-12-19

### Fixed
- Removed deprecated PEP 639 license classifier from `packaging/pypi/pyproject.toml` so `setuptools >= 77` builds wheel/sdist cleanly in OIDC Trusted Publishing releases.

## [0.1.2] - 2026-12-19

### Added
- Official MCP Registry ownership markers (`mcpName` in npm `package.json` and `mcp-name` in PyPI `README.md`).
- Minimal multi-stage `Dockerfile` for containerized MCP execution and Glama inspection.
- Glama MCP directory badges and OIDC Trusted Publishing release automation.

## [0.1.1] - 2026-12-19

### Fixed
- Shortened `action.yml` description under GitHub Marketplace's 125-character limit and updated default release version.
- Added Homebrew tap installation instructions (`brew install apebrahimi/tap/pkgvouch`).

## [0.1.0] - 2026-12-18

### Added
- Zero-eval POSIX and PowerShell shell lexer covering `npm`, `pnpm`, `yarn`, `bun`, `npx`, `pnpx`, `bunx`, `pip`, `uv`, `uvx`, `poetry`, `pipx`, `cargo`, `go`, nested `bash -c`, `-r requirements.txt`, and bare-install manifest diffs.
- Monorepo workspace graph resolver (`pnpm-workspace.yaml`, `package.json`, `Cargo.toml`, `pyproject.toml`, `go.work`) and credential-redacted private registry router with Dependency Confusion detection.
- Embedded SHA-256 verified binary corpus (`data/corpus.bin`, 250 KB, 29,751 records: top packages across 4 ecosystems, OpenSSF `MAL-*` advisories, and LLM slopsquatting watchlist) with lazy Damerau-Levenshtein BK-trees and SQLite WAL tiered cache.
- Async registry and provenance clients for npm (SLSA DSSE), PyPI (PEP 740), crates.io sparse index, Go proxy + `sum.golang.org`, and OSV `querybatch`.
- Bounded memory-only `.tgz`/`.tar.gz`/`.whl`/`.zip` archive inspector enforcing zip-bomb and path-traversal limits.
- Graduated policy engine (`strict`, `balanced`, `audit`), lockfile scanner, `pkgvouch wrap`, fail-closed `--hook-mode` (exit `2`), SARIF 2.1.0 writer, native `stdio` MCP server, `SKILL.md` bundle, and root composite GitHub Action.
