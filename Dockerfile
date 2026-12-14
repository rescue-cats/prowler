# syntax=docker/dockerfile:1.7

FROM lukemathwalker/cargo-chef:latest-rust-1.92-alpine AS chef
WORKDIR /app
ENV CARGO_INCREMENTAL=0 \
    CARGO_TERM_COLOR=always
RUN --mount=type=cache,target=/var/cache/apk \
    apk add musl-dev gcc lld && \
    rustup component add rustfmt clippy

FROM chef AS planner
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo chef prepare --recipe-path recipe.json

# Pre-compile debug + test + clippy dependencies as a cacheable Docker layer
FROM chef AS cacher-dev
ENV RUSTFLAGS="-C link-arg=-fuse-ld=lld"
COPY --from=planner /app/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo chef cook --all-targets --locked --recipe-path recipe.json && \
    cargo chef cook --clippy --all-targets --locked --recipe-path recipe.json

# Pre-compile static musl release dependencies as a cacheable Docker layer
FROM chef AS cacher
ENV RUSTFLAGS="-C target-feature=+crt-static -C link-arg=-fuse-ld=lld"
COPY --from=planner /app/recipe.json recipe.json
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo chef cook --release --locked --target x86_64-unknown-linux-musl --recipe-path recipe.json

FROM cacher-dev AS lint
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo fmt --all -- --check && \
    cargo clippy --locked --workspace --all-targets -- -D warnings

FROM cacher-dev AS test
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo test --locked --workspace

FROM cacher AS builder
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    cargo build --release --locked --target x86_64-unknown-linux-musl --bin prowler && \
    strip /app/target/x86_64-unknown-linux-musl/release/prowler && \
    printf 'nonroot:x:65532:65532:nonroot:/:/sbin/nologin\n' > /tmp/passwd

FROM scratch AS runtime
COPY --from=builder /tmp/passwd /etc/passwd
COPY --from=builder /app/target/x86_64-unknown-linux-musl/release/prowler /prowler
USER 65532:65532
ENTRYPOINT ["/prowler"]

FROM scratch AS export
COPY --from=builder /app/target/x86_64-unknown-linux-musl/release/prowler /prowler
COPY prowler.toml /prowler.example.toml
