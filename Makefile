.PHONY: all build release test clippy fmt fmt-check corpus clean

all: build

build:
	cargo build

release:
	cargo build --release

test:
	cargo test --all-targets

clippy:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt

fmt-check:
	cargo fmt --check

corpus:
	python3 scripts/build_corpus.py --out data/corpus.bin

clean:
	cargo clean
	rm -rf dist bin
