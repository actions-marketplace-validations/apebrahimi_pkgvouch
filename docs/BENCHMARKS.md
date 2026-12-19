# pkgvouch Empirical Benchmarks

All measurements are produced by [benchmarks/run_benchmarks.py](../benchmarks/run_benchmarks.py) against the LTO-stripped native release binary (`cargo build --release`) and stored in [benchmarks/latest-results.json](../benchmarks/latest-results.json).

## Reproducing Locally

```bash
cargo build --release
python3 benchmarks/run_benchmarks.py
python3 benchmarks/render_assets.py
```

The harness starts an isolated local HTTP mock server representing npm, PyPI, crates.io, Go proxy/sumdb, and OSV endpoints, initializes a temporary git monorepo with `pnpm-workspace.yaml` and `.npmrc`, and runs the real compiled `pkgvouch` binary as separate OS child processes.

## Footprint (`darwin/arm64`)

| Artifact / Metric | Measured Value |
| --- | --- |
| Release binary (`target/release/pkgvouch`) | `5.54 MB` (LTO, stripped, bundled SQLite + rustls) |
| Embedded offline corpus (`data/corpus.bin`) | `250.0 KB` (gzip + `PKGV0001` header + SHA-256) |
| Indexed top packages | `13,621` (`6,000` PyPI, `6,000` npm, `1,500` Cargo, `121` Go) |
| Indexed OpenSSF `MAL-*` records | `16,020` (`7,991` PyPI, `7,979` npm, `25` Cargo, `25` Go) |
| Indexed slopsquatting watchlist mappings | `110` |
| Peak RSS memory (offline check) | `13.33 MB` |

## 45-Case Detection and Control Matrix

| Category | Cases | Passed | Expected Outcome |
| --- | --- | --- | --- |
| Documented LLM Slopsquatting Watchlist | 10 | 10 (`100%`) | Block (exit `2`) |
| BK-Tree Damerau-Levenshtein Typosquats | 7 | 7 (`100%`) | Block (exit `2`) |
| OpenSSF `MAL-*`, Live OSV, and Malicious Archives | 6 | 6 (`100%`) | Block (exit `2`) |
| Shell Obfuscation, Bare-Install Diff, Dep Confusion | 7 | 7 (`100%`) | Block (exit `2`) |
| Brand-New Unprovenanced, 404, Unpinned Git URL | 3 | 3 (`100%`) | Block (exit `2`) |
| Benign Controls (Top, SLSA/PEP 740, Monorepo, Private, Non-Install) | 12 | 12 (`100%`) | Allow (exit `0`) |

Aggregate scores:
- Precision: `1.0000` (`33 TP / 0 FP`)
- Recall: `1.0000` (`33 TP / 0 FN`)
- F1: `1.0000`
- False Positive Rate: `0.0000` (`0 / 12`)

## Fail-Closed Fault Injection (`--hook-mode`)

| Fault Class | Exit Code | Fail-Closed |
| --- | --- | --- |
| Upstream HTTP 500 | `2` | Yes |
| Malformed registry JSON | `2` | Yes |
| Exceeded `--timeout-ms 250` budget | `2` | Yes |
| TCP connection refused | `2` | Yes |
| Malformed hook stdin JSON | `2` | Yes |

## Cold OS Process Spawn Latency (`N = 60` spawns per path)

| Execution Path | P50 (ms) | P95 (ms) | Mean (ms) | Interactive Budget |
| --- | --- | --- | --- | --- |
| Non-install passthrough (`git status`) | `4.88` | `5.87` | `4.93` | `250.0 ms` |
| Offline corpus slopsquat block (`huggingface-cli`) | `15.19` | `17.68` | `15.56` | `250.0 ms` |
| Warm SQLite WAL cache allow (`mature-clean-lib`) | `33.51` | `35.34` | `33.68` | `250.0 ms` |
| Live local mock SLSA DSSE verify (cold cache) | `34.87` | `36.26` | `34.97` | `250.0 ms` |

### Engineering Trade-off Note

Non-install commands short-circuit immediately after zero-eval shell lexing without decompressing the 250 KB corpus or initializing TLS roots (`4.5 ms` P50). For non-top packages on a warm SQLite cache hit (`35.4 ms` P50), `pkgvouch` intentionally runs the offline OpenSSF `MAL-*` and BK-tree typosquat checks before consulting SQLite so newly synced threat intelligence immediately overrides cached metadata; OSV network requests are skipped on fresh cache hits.
