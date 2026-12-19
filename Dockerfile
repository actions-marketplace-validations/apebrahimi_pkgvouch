FROM rust:1-slim-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY data ./data
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 pkgvouch

COPY --from=builder /src/target/release/pkgvouch /usr/local/bin/pkgvouch
USER pkgvouch
WORKDIR /workspace

ENTRYPOINT ["pkgvouch"]
CMD ["mcp"]
