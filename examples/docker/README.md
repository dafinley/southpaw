# Docker Examples

Build the CLI image locally from the repository root:

```sh
docker build -t southpaw:local .
docker run --rm southpaw:local --version
```

With the default Docker builder, add the following to your own Dockerfile
after its final `FROM` line. Make sure the CLI and application images target
the same Linux architecture.

```dockerfile
COPY --from=southpaw:local /usr/local/bin/southpaw /usr/local/bin/southpaw
COPY southpaw.yaml /etc/southpaw/southpaw.yaml
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/southpaw", "check", "--policy", "/etc/southpaw/southpaw.yaml", "--exec"]
CMD ["/app/server"]
```

Use a trusted image pinned by digest for remote builders. Alternatively,
extract the matching [CLI tarball](../../DISTRIBUTION.md) into your build
context and use `COPY --chmod=755 southpaw /usr/local/bin/southpaw`.
For a complete runnable example, use the [demo target](../kubernetes/README.md).

These Dockerfiles demonstrate the startup-gate pattern:

1. Copy the `southpaw` CLI binary into the runtime image
2. Copy a runtime policy
3. Use `ENTRYPOINT ["southpaw", "check", ..., "--exec", "<app>"]`

Notes:

- The Dockerfiles accept `--build-arg SOUTHPAW_IMAGE=...` to override `southpaw:local`.
- These are deployment patterns. Replace the sample application paths, ensure UID 10001 can read the files, and configure a read-only root at runtime.
- Test the policy in warn mode before enabling the gate. Review the actual writable mount list, LSM evidence and metadata probe result. Runtime-provided mounts may require explicit exceptions.
- On Unix, `southpaw --exec ...` uses `exec`, so your app becomes PID 1 after the check.
- Use the `examples/policies/*-build.yaml` files only during build-stage validation; runtime should use the stricter `*-runtime.yaml` presets.
- For complete tiny apps with local and Docker commands, see `examples/languages/`.
