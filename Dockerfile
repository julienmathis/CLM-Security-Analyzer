# syntax=docker/dockerfile:1.7
#
# Multi-stage build: compile in the official Rust image, run in distroless (no shell,
# no package manager, non-root). Pin both images by digest in CI (e.g. with Renovate).

ARG RUST_VERSION=1.97.1

FROM rust:${RUST_VERSION}-bookworm AS builder
WORKDIR /src

# Build dependencies first so that this layer is cached across source changes.
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked \
    && install -D -m 0755 target/release/clm-sa /out/usr/local/bin/clm-sa \
    && install -d -o 65532 -g 65532 -m 0750 /out/var/lib/clm-sa

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="clm-security-analyzer" \
      org.opencontainers.image.description="Periodic security analysis of Centreon Log Management logs" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY --from=builder /out/ /
COPY --chown=0:0 rules/ /etc/clm-sa/rules/
COPY --chown=0:0 config/config.example.toml /etc/clm-sa/config.toml

USER 65532:65532
VOLUME ["/var/lib/clm-sa"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/usr/local/bin/clm-sa", "healthcheck"]

ENTRYPOINT ["/usr/local/bin/clm-sa"]
CMD ["run"]
