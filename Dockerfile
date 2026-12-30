FROM rust:1-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

ARG MELDKIN_BUILD_COMMIT=unknown
ENV MELDKIN_BUILD_COMMIT=${MELDKIN_BUILD_COMMIT}

RUN cargo build --release --locked -p meldkin-relay

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/target/release/meldkin-relay /usr/local/bin/meldkin-relay

RUN mkdir -p /data
ENV MELDKIN_RELAY_BIND=0.0.0.0:8080
ENV MELDKIN_DB_PATH=/data/meldkin-relay.db

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/meldkin-relay"]
