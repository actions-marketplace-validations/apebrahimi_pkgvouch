# Contributing to pkgvouch

Contributions are welcome, especially new shell lexer edge cases, false-positive reports, provenance adapters, and archive inspection test fixtures.

## Local Development

Requirements: Rust `1.80+`, Git, and Python `3.10+` (for corpus rebuilds and benchmark harnesses).

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## Corpus Updates

To rebuild `data/corpus.bin` locally from live feeds:

```bash
python3 scripts/build_corpus.py --out data/corpus.bin
cargo test --lib corpus::
```

## Benchmarks

To re-run the 45-case adversarial precision/recall matrix, fault-injection suite, and latency benchmarks:

```bash
cargo build --release
python3 benchmarks/run_benchmarks.py
```

## Commit Style

Use Conventional Commits (`feat(parser): ...`, `fix(policy): ...`, `test: ...`, `docs: ...`). Every commit must compile cleanly and pass `cargo test --all-targets`.
