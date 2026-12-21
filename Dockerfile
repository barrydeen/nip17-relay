# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder

WORKDIR /usr/src/nip17-relay

# Build dependencies first for better layer caching
COPY Cargo.toml Cargo.lock* ./
RUN mkdir -p src \
    && echo "fn main() {}" > src/main.rs \
    && touch src/lib.rs \
    && cargo build --release \
    && rm -rf src target/release/nip17-relay target/release/deps/nip17_relay* target/release/deps/libnip17_relay*

# Build the release binary
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home-dir /data --shell /usr/sbin/nologin nip17 \
    && mkdir -p /data \
    && chown nip17:nip17 /data

COPY --from=builder /usr/src/nip17-relay/target/release/nip17-relay /usr/local/bin/nip17-relay

USER nip17
WORKDIR /data

ENV NIP17_LISTEN_ADDR=0.0.0.0:8080
ENV NIP17_DATABASE_PATH=/data/nip17-relay.db
ENV RUST_LOG=nip17_relay=info

VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/nip17-relay"]
