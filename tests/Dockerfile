FROM rust:1-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY bindings/node/native/ bindings/node/native/
COPY bindings/deno/wasm/ bindings/deno/wasm/
COPY examples/southpaw.yaml examples/
COPY examples/policies/ examples/policies/
RUN cargo test --locked && cargo build --locked -p southpaw-cli

FROM debian:bookworm-slim
COPY --from=builder /src/target/debug/southpaw /usr/local/bin/southpaw
USER 10001:10001
ENTRYPOINT ["southpaw", "check", "--policy", "/dev/stdin", "--json"]
