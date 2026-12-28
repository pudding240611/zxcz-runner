# syntax=docker/dockerfile:1

FROM rust:bookworm AS builder

WORKDIR /src

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        cmake \
        perl \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY . .

# The server image also contains the zxcz CLI so server-side pairing and
# administration can be run with `docker compose exec webcodex zxcz ...`.
# zxcz-runner is intentionally not built into this image. Git metadata is
# supplied as build args because .git is intentionally outside the build context.
ARG ZXCZ_GIT_COMMIT
ARG ZXCZ_GIT_DIRTY
ARG ZXCZ_BUILT_AT
RUN ZXCZ_GIT_COMMIT="$ZXCZ_GIT_COMMIT" \
    ZXCZ_GIT_DIRTY="$ZXCZ_GIT_DIRTY" \
    ZXCZ_BUILT_AT="$ZXCZ_BUILT_AT" \
    cargo build --locked --release --bins -p zxcz-server -p zxcz-cli

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        libgcc-s1 \
        libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 zxcz \
    && useradd --system --uid 10001 --gid zxcz \
        --home-dir /var/lib/zxcz zxcz \
    && install -d -o zxcz -g zxcz -m 0700 /var/lib/zxcz

COPY --from=builder /src/target/release/zxcz-server /usr/local/bin/zxcz-server
COPY --from=builder /src/target/release/zxcz /usr/local/bin/zxcz

ENV ZXCZ_ADDR=0.0.0.0:8080 \
    ZXCZ_DATA=/var/lib/zxcz \
    RUST_LOG=info

USER zxcz:zxcz
WORKDIR /var/lib/zxcz

EXPOSE 8080
VOLUME ["/var/lib/zxcz"]

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=5 \
    CMD curl -fsS http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/zxcz-server"]
