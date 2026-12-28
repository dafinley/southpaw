# Example Rust app runtime image with southpaw startup enforcement.

ARG SOUTHPAW_IMAGE=southpaw:local
FROM ${SOUTHPAW_IMAGE} AS gate
FROM debian:bookworm-slim

WORKDIR /app

# COPY --from=builder /app/target/release/my-service /app/my-service
COPY --from=gate /usr/local/bin/southpaw /usr/local/bin/southpaw

COPY examples/policies/rust-runtime.yaml /etc/southpaw/southpaw.yaml
USER 10001:10001

ENTRYPOINT ["/usr/local/bin/southpaw", "check", "--policy", "/etc/southpaw/southpaw.yaml", "--exec", "/app/my-service"]

