ARG CLI_SOURCE=binary

# Build the CLI on the builder's CPU, even when exporting multiple platforms.
FROM --platform=$BUILDPLATFORM rust:1-slim-bookworm AS cli-build
ARG TARGETARCH
RUN case "$TARGETARCH" in \
      amd64) target=x86_64-unknown-linux-musl ;; \
      arm64) target=aarch64-unknown-linux-musl ;; \
      *) echo "Unsupported Linux architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac && rustup target add "$target" && echo "$target" > /rust-target
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY bindings/node/native/ bindings/node/native/
COPY bindings/deno/wasm/ bindings/deno/wasm/
RUN target=$(cat /rust-target) && \
    RUSTFLAGS="-C linker=rust-lld -C strip=symbols" \
    cargo build --release --locked --target "$target" -p southpaw-cli && \
    cp "target/$target/release/southpaw" /southpaw

FROM scratch AS binary
COPY --from=cli-build /southpaw /southpaw

# The OCI export uses the same executable bytes as the release tarballs.
FROM scratch AS packaged
ARG TARGETARCH
COPY ${TARGETARCH}/southpaw /southpaw

FROM ${CLI_SOURCE} AS selected

# The N-API addon is a shared library and needs the target's glibc toolchain.
FROM rust:1-slim-bookworm AS addon-build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY bindings/node/native/ bindings/node/native/
COPY bindings/deno/wasm/ bindings/deno/wasm/
RUN cargo build --locked --release -p southpaw-node-native

FROM scratch AS addon
COPY --from=addon-build /src/target/release/libsouthpaw_node_native.so /index.node

# A runnable application for examples/kubernetes, not the release image.
FROM busybox:1.37 AS demo
COPY --from=binary /southpaw /usr/local/bin/southpaw
COPY examples/kubernetes/southpaw.yaml /etc/southpaw/southpaw.yaml
COPY LICENSE /LICENSE
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/southpaw", "check", "--json", "--policy", "/etc/southpaw/southpaw.yaml"]
CMD ["--exec", "/bin/echo", "APPLICATION_STARTED"]

FROM scratch AS runtime
LABEL org.opencontainers.image.source="https://github.com/dafinley/southpaw" \
      org.opencontainers.image.licenses="MIT"
COPY --from=selected /southpaw /usr/local/bin/southpaw
COPY LICENSE /LICENSE
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/southpaw"]
CMD ["--help"]
