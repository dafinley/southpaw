# Southpaw

Southpaw checks a Linux process and its container at startup. It can report what
it observes or refuse to start the application. The Rust core powers the CLI,
Rust library, Node/Bun addon and Deno/WASM evaluator. Python and Go call the CLI.

[Release notes](CHANGELOG.md) | [Distribution](DISTRIBUTION.md) | [Security policy](SECURITY.md) | [MIT license](LICENSE)

## Try it

From the repository root with Docker, no host Rust installation needed:

```sh
docker build --target demo -t southpaw-demo:local .
docker run --rm --read-only --network=none --cap-drop=ALL \
  --security-opt=no-new-privileges southpaw-demo:local
```

Expect a JSON report and `APPLICATION_STARTED`. Remove `--read-only` to
see a failure (exit 2) without the marker. This [demo policy](examples/kubernetes/southpaw.yaml)
allows writable mounts other than root and makes no network probes.
See the [Kubernetes Job](examples/kubernetes/README.md) for the same test on a cluster.

Or build locally with stable Rust:

```sh
cargo build --locked -p southpaw-cli
export PATH="$PWD/target/debug:$PATH"
southpaw --version
southpaw check --policy examples/languages/python/southpaw.yaml --json
```

The local language demo requires a non-root user, allows writable mounts and makes no network
probe. On macOS or another unsupported platform it reports `warn` and exits 1.
For a reproducible Linux run, use `make test-docker` or a
[language demo](examples/languages/README.md).

### Choose an integration

| Need | Start here |
| --- | --- |
| Any container, including Go and Deno | [Copy the static CLI into the app image](examples/docker/README.md) |
| Linux CLI tarballs without installing Rust | [Verify a GitHub release](DISTRIBUTION.md#verify-a-signed-release) or run `make dist-cli` with Docker and Python 3.11+ |
| In-process checks | [Rust](examples/languages/rust/README.md), [Node/Bun](bindings/node/README.md), [Deno](bindings/deno/README.md) |
| CLI adapters | [Python](bindings/python/README.md), [Go](bindings/go/README.md) |

For v0.4.0, use [GitHub Releases](https://github.com/dafinley/southpaw/releases)
or [build from source](DISTRIBUTION.md). Registry publishing is deferred.
The bare `southpaw` packages on PyPI and crates.io are not this project.

## Gate an application

```sh
southpaw init --template python-runtime
southpaw check --policy southpaw.yaml --mode warn --json
# Review the findings and edit southpaw.yaml for your deployment.
southpaw check --policy southpaw.yaml --mode fail --exec python -m my_service
```

`init` creates `southpaw.yaml` without overwriting a file. Choose `default`,
`minimal`, `python-runtime`, `go-runtime` or `rust-runtime`. Review the
[example policy](examples/southpaw.yaml) and [presets](examples/policies/README.md)
before deployment. In particular, the default example restricts UIDs and the
runtime templates enable a TCP metadata probe.

CLI options take precedence over `SOUTHPAW_POLICY`, `SOUTHPAW_FORMAT` and
`SOUTHPAW_MODE`. Treat these variables, the binary and the policy as trusted
deployment inputs. The default policy file is `southpaw.yaml`.

| Status | Check exit | With `--exec` |
| --- | --- | --- |
| `pass` | 0 | Start |
| `warn`, `degraded` | 1 | Start |
| `fail` | 2 | Block |
| Configuration or command error | 2 | No successful launch |

The CLI prints its report before launching. Pass the executable and arguments as
separate tokens after `--exec`. Southpaw forwards all of them, including
`--help` and `--version`, without shell parsing. On Unix the application
replaces Southpaw and its exit status applies. With `--json --exec`, the
report is a single line on stdout, even when startup is blocked. Application
output can follow; diagnostics go to stderr. Omit `--exec` to get just the
pretty-printed JSON report.

## Policy and reports

```yaml
version: "1.0"
identity:
  require_non_root: true
filesystem:
  deny_writable_root: true
  allowed_writable_paths: ["/tmp"]
sandbox:
  require_seccomp: true
  require_no_new_privs: true
enforcement:
  mode: fail
  on_unknown: fail
```

- `checks` maps each evaluated check ID to `pass`, `fail` or `unknown`.
  Disabled checks are omitted. Use these outcomes to distinguish missing
  evidence from false or empty observations in the section data.
- `findings` describes violations and missing evidence. Required controls block
  even when `risk_total` is below `fail_threshold`. Effective capabilities and
  UID/GID mismatches are advisory and can accumulate enough risk to block.
  A warning finding triggers at least a warning even below `warn_threshold`.
- `on_unknown` defaults to `fail` for required checks. Unknowns add zero
  points. Set it to `warn` to permit missing evidence without relaxing confirmed
  violations. Advisory unknowns always warn.
- `mode` defaults to `fail`. Mode `warn` downgrades failures to warnings.
  Mode `degraded` converts any non-pass decision to `degraded`. The application
  must implement any feature restrictions. Modes leave individual outcomes
  intact. Invalid policies always stop execution.

The JSON report includes `status`, `checks`, `findings`, `risk_total`,
`warn_threshold`, `fail_threshold`, `identity`, `filesystem`, `sandbox` and
`network`. A finding's `score` contributes to `risk_total`.

## Upgrading to 0.4.0

Keep policy version `"1.0"`. Rust path dependencies now need
`package = "southpaw-runtime"`; Python's distribution has the same new
name. Both still import as `southpaw`. Use the matching CLI with the
Python and Go wrappers. When parsing `--json --exec` logs, read the startup
report as one JSON line before application output.

## Upgrading to 0.3.0

Keep policy version `"1.0"`. Upgrade the checker before using the new probe
and rebuild any local Node/Bun or Deno bindings. Both TCP timeouts must be
between 1 and 30,000 ms.

**Configuration change:** Remove nonempty `network.allowed_egress_hosts`
lists or replace them with `[]`. Southpaw cannot enforce general egress
allowlists. It now rejects this configuration before collection or launch
in every mode. The CLI writes an error to stderr, produces no JSON report and
exits 2. Enforce destination allowlists in your network layer.

### Checking one blocked destination

To check one destination that should be blocked, add this section to a
policy. Replace the documentation address with a dedicated, authorized
test endpoint under your control.

```yaml
network:
  blocked_egress_probe:
    ip: "192.0.2.1"
    port: 443
    timeout_ms: 500
```

The check is off unless configured. It makes a single TCP connection attempt
to a literal IPv4 or IPv6 address with no DNS lookups, retries or payload.
It runs independently of the metadata probe, including in warn mode.

| Observation | `checks["network.blocked_egress"]` |
| --- | --- |
| Connection succeeded | `fail` |
| OS denied the connection or reported no network route | `pass` |
| Connection refused, timeout, other error or no evidence | `unknown` |

See `network.blocked_egress_probe` for the target and observation. A missing
observation is `null`. A pass is limited to this destination at check time.
It cannot establish the cause of a denial or verify an entire allowlist.
See [connect(2)](https://man7.org/linux/man-pages/man2/connect.2.html)
for Linux connection errors.

## Upgrading to 0.2.0

1. Use a quoted policy `version: "1.0"` in YAML or `"version": "1.0"` in JSON.
   Remove unknown keys, null sections and conflicting settings. Omit optional
   sections for defaults. Thresholds must satisfy `0 < warn_threshold <= fail_threshold`.
2. Run in `--mode warn` in a representative container first. Review writable
   mounts, effective UID and unknown checks. Unsupported platforms now block
   by default. The demo policies explicitly relax this for local testing.
3. Upgrade the CLI and wrappers together. Go and Python reject missing report
   fields and status/exit mismatches. Go callers must use an absolute directory
   in `PATH` or specify the trusted executable in `Options.Binary`.

## Scope

- Checks describe the process at collection time. Southpaw cannot change
  privileges, enforce a firewall, prove isolation or patch application flaws.
  A child process can change posture after the check.
- Filesystem checks inspect [Linux mount information](https://man7.org/linux/man-pages/man5/proc_pid_mountinfo.5.html).
  The allowlist covers writable mount points and their descendants, excluding
  selected kernel pseudo-filesystems. Use absolute paths without `..` or `.`.
  Root is controlled separately. Listing `/` allows all other writable mounts.
  Read-only control socket mounts are still flagged. A mount flag says
  nothing about individual file permissions or sockets inside a directory.
- Seccomp checks the process mode, not filter contents. `require_lsm` looks
  for a named enforcing AppArmor profile or a recognizable SELinux process
  context with global enforcement. It excludes known unconfined labels.
  These are signals, not verification of profile quality or per-domain
  enforcement. See [Linux LSM interfaces](https://www.kernel.org/doc/html/latest/userspace-api/lsm.html)
  and [Docker AppArmor](https://docs.docker.com/engine/security/apparmor/).
- `block_metadata` attempts a TCP connection to `169.254.169.254` on the
  configured port. Success fails the check. An OS denial, no network route,
  or a closed metadata port passes it. A refused connection is sufficient
  for this service-specific check but does not prove outbound traffic is
  blocked. Timeouts and missing evidence stay unknown. No HTTP request is sent.

## Integrations

Use [Docker entrypoints](examples/docker/README.md) for a language-independent
gate. Rust applications can call [require_startup_posture](crates/southpaw/src/lib.rs)
directly. See [Python](bindings/python/README.md), [Go](bindings/go/README.md),
[Node/Bun](bindings/node/README.md) and [Deno](bindings/deno/README.md) for
local development. The Deno wrapper can supply Linux evidence to WASM when
permissions allow. Prefer the CLI entrypoint for restricted Deno processes.

Run `make check test` before submitting changes. See [CONTRIBUTING.md](CONTRIBUTING.md)
for binding and container tests.
