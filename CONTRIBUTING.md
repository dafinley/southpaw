# Contributing to Southpaw

The Rust core owns policy semantics, Linux checks and report generation.
Keep wrappers thin and test their handling of malformed reports.

## Setup and tests

Use Rust stable (1.83+ for the CLI, 1.88+ for the whole workspace) with rustfmt and Clippy,
Go 1.22+, Python 3.9+ and Make. From the repository root:

```sh
make fmt
make check test
```

Cargo uses the checked-in lockfile. Once dependencies are cached, set
`CARGO_NET_OFFLINE=true` to work offline.

| Command | Coverage |
| --- | --- |
| `make check` | Rust formatting and Clippy, Go vet/formatting, Python import |
| `make test` | Rust, Go, Python, real CLI smoke tests |
| `make test-rust` | Workspace tests including Linux fixtures and CLI integration |
| `make test-go`, `make test-python` | CLI adapter tests with fake executables |
| `make smoke-cli` | Real CLI, Python decoder, Go demo and bundled policy parity |
| `make test-node` | Build local addon and exercise Node.js and Bun |
| `make test-deno` | Build WASM, run Deno 2 tests and verify restricted CLI subprocesses using Python |
| `make test-docker` | Build the CLI in Docker and verify real Linux startup decisions |
| `make check-dist` | Check release versions, tag rules and packaging fixtures with Python 3.11+ |
| `make test-dist` | Build release candidates and smoke-test installed packages for both Linux architectures |

Node, Deno, Docker and distribution checks are separate from `make test`.
CI runs the lightweight packaging checks. See [distribution](DISTRIBUTION.md)
for the full release rehearsal and prerequisites. See
[Deno setup](bindings/deno/README.md) for the WASM target and matching
wasm-bindgen CLI. Keep that CLI version in sync with Cargo.lock and CI. Docker tests
need a Linux engine with seccomp and the usual Docker defaults. The tests
vary the read-only root and no-new-privileges settings, run as a non-root
user, drop capabilities and disable container networking. A daemon that
forces no-new-privileges cannot exercise the negative case.

The CLI embeds the policy files under `crates/southpaw-cli/templates`.
Update the corresponding examples at the same time. To verify that Cargo
can build the three public crates without the repository examples, run
`cargo package --locked -p southpaw-core -p southpaw-cli -p southpaw-runtime` on a clean checkout.
This checks packaging locally and does not publish anything.

## Fixtures

- Add deterministic collector cases in
  [linux/tests.rs](crates/southpaw-core/src/checks/linux/tests.rs). Supply
  process, mount, LSM and network evidence directly. Test positive, negative
  and unavailable evidence without depending on your host or live endpoints.
- Start policy documents with `version: "1.0"`. Use tiny fixtures with one
  relevant control. Include a high failure threshold to prove a required
  control blocks independently of score. Check `on_unknown` separately.
- Nonempty `network.allowed_egress_hosts` lists are configuration errors,
  including in warn mode. Use a valid policy to test a failing report.
- Use [the shared fake CLI](bindings/testdata/fake-southpaw.sh) in a temporary
  directory for Python and Go tests. Check arguments, status and exit codes:
  0 pass, 1 warn/degraded, 2 fail. An invalid policy can exit 2 without a
  report and must be handled as a command error.
- Use the Docker suite for behavior that needs real Linux controls. Each case
  supplies its own policy on stdin. Keep the tests independent of host paths,
  external services and cloud metadata.

Treat CLI flags, environment variables, finding and check IDs, JSON fields,
exit codes and wrapper entry points as public interfaces. Add tests for any
contract changes and document migration steps in the README.
