FROM rust:1-slim-bookworm AS builder

WORKDIR /src
# Use thin LTO during container builds to keep peak memory and build times safe
# inside constrained CI and Glama microVM builders.
ENV CARGO_PROFILE_RELEASE_LTO=thin

COPY Cargo.toml Cargo.lock README.md ./
COPY data ./data
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 pkgvouch \
    && mkdir -p /workspace /home/pkgvouch/.cache/pkgvouch \
    && chown -R pkgvouch:pkgvouch /workspace /home/pkgvouch/.cache

COPY --from=builder /src/target/release/pkgvouch /usr/local/bin/pkgvouch
USER pkgvouch
WORKDIR /workspace

ENTRYPOINT ["pkgvouch"]
CMD ["mcp"]
