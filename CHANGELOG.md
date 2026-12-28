# Changelog

## 0.4.0 (unreleased)

- Entrypoint checks with `--json --exec` now emit one JSON line so merged
  container logs do not split the report around launch diagnostics. Standalone
  JSON output and the report schema are unchanged.
- Added static Linux amd64 and arm64 CLI archives, a non-root scratch image,
  a multi-platform OCI export and a Kubernetes startup example.
- Added offline consumer tests, SHA-256 checksums, a CLI dependency SBOM
  and GitHub release rehearsals with live Kubernetes checks. Attested drafts
  are restricted to manual runs on stable tags.
- Added a Linux glibc npm candidate with both native prebuilds. Python still
  requires a matching CLI. Nothing is published by the local packaging commands.
- The Rust wrapper and Python distribution now use `southpaw-runtime` to
  avoid registry collisions. Rust path dependencies must specify
  `package = "southpaw-runtime"`. Imports stay `southpaw`; the CLI and
  policy version `"1.0"` are unchanged.

## 0.3.0

### Migration

- Policy version remains `"1.0"`. Nonempty `network.allowed_egress_hosts`
  lists now produce a configuration error in all modes, before probes or
  `--exec`. Omit the field or use `[]`. The old
  `network.egress_validation_todo` finding is no longer emitted.
- TCP timeouts must be 1 through 30,000 ms. The CLI requires Rust 1.83+
  to build and the full workspace requires Rust 1.88+.
- Rebuild native and WASM bindings with this version of the Rust core.

### Added

- Optional `network.blocked_egress_probe` for one configured TCP destination,
  with a per-check decision and an observation in the JSON report. This
  does not enforce a firewall or validate a general allowlist.
- Deno 2 Linux collection using the Rust evaluator via WASM. Unavailable
  evidence stays unknown. Use the native entrypoint for restricted processes.
- Linux isolation tests, restricted Deno subprocess tests and packaged CLI
  verification in CI.

### Fixed

- Both probes accept an OS-reported missing network route. A TCP refusal
  still leaves general egress inconclusive. Missing permission to perform
  a Deno probe is not evidence of a blocked route.
- The Deno command exits 2 on configuration or binding errors. Its library
  API continues to reject the promise on errors.
- The CLI now bundles all five `init` templates inside its crate.

## 0.2.0

- Added strict YAML and JSON policy validation, explicit per-check outcomes
  and fail-closed handling of unknown evidence for required controls.
- Hardened Linux checks, argument forwarding and wrapper report validation.
- Added Linux container startup tests and Node/Bun binding smoke tests.
