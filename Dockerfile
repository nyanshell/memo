FROM rustlang/rust:nightly-trixie-slim AS builder

WORKDIR /build

# Cache crate dependency compilation before copying application sources.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && \
    printf '//! dependency cache stub\n' > src/lib.rs && \
    printf 'fn main() {}\n' > src/main.rs && \
    cargo build --release --locked && \
    rm -rf src

COPY README.md LICENSE ./
COPY src ./src
RUN find src -type f -exec touch {} + && \
    cargo build --release --locked

FROM debian:trixie-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

ENV DOCS_DIR=/workspace/docs \
    OAUTH_DB_PATH=/workspace/data/oauth.db \
    API_LISTEN_ADDR=0.0.0.0:8001 \
    DOCS_LISTEN_ADDR=0.0.0.0:8000 \
    RUST_LOG=info,tower_http=info

WORKDIR /workspace
COPY --from=builder /build/target/release/sphinx-notes /usr/local/bin/sphinx-notes

EXPOSE 8000 8001
ENTRYPOINT ["/usr/local/bin/sphinx-notes"]
CMD ["serve-api"]
