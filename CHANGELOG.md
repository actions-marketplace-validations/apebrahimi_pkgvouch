# Changelog

All notable changes to `pkgvouch` are documented in this file.

## [0.1.4] - 2026-12-19

### Added
- Native Google Antigravity and Agent Plugins 1.1.0 `PreToolUse` hook support (`--format antigravity`): parses `toolCall.args.CommandLine` and `tool_input.CommandLine`, propagates workspace `cwd` from hook stdin, and emits exit-`0` `{"decision": "deny" | "allow"}` JSON so safety gates stay fail-closed.
- Multi-platform plugin & extension bundles: Antigravity (`.antigravity-plugin/plugin.json`, `mcp_config.json`, `hooks.json`, `rules/AGENTS.md`, `assets/logo.svg`), Claude Code plugin & self-hosted marketplace (`.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`), Cursor plugin (`.cursor-plugin/plugin.json`), and Gemini CLI extension (`gemini-extension.json`), backed by cross-platform `scripts/run-hook.mjs`.
- `glama.json` ownership manifest, `.dockerignore`, and `.github/dependabot.yml`.

### Changed
- Upgraded `pkgvouch mcp` server to negotiate MCP `2025-06-18` / `2025-03-26` / `2024-11-05`, added `instructions`, tool `annotations` (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), `outputSchema`, `additionalProperties: false`, complete parameter/prompt descriptions, and strict input validation for Glama TDQS and Server Coherence.
- Optimized `Dockerfile` with thin LTO for constrained container builders and pre-created writable cache/workspace directories.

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
