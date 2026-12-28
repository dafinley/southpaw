# Changelog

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
