# Deno on Linux

Southpaw reads available Linux evidence from Deno and evaluates it using the
same Rust policy and parsers as the CLI. On other platforms the wrapper returns
an unsupported-platform report. For a restricted runtime, use the
[CLI entrypoint demo](../../examples/languages/deno/README.md) instead.

## Build and test

From the repository root with Rust stable and Deno 2:

```sh
rustup target add wasm32-unknown-unknown
cargo install --locked --version 0.2.113 wasm-bindgen-cli
make test-deno
```

`make build-deno` generates the JS and WASM files in `bindings/deno/pkg`.
The wasm-bindgen CLI must match the version in Cargo.lock. The tests run the
generated module, exercise Linux fixtures and use a loopback-only listener.
The Python 3 test harness also launches Deno in temporary directories without
network grants and checks the effect of scoped Linux read permissions.

## Standalone check

From a checkout with `southpaw.yaml` in the current directory:

```sh
deno run --no-prompt --allow-read=./southpaw.yaml,./bindings/deno/pkg bindings/deno/mod.ts
```

This restricted example deliberately grants no kernel or network access.
Expect unknown evidence and a blocked startup with the default policy.
The command prints JSON for valid checks and exits 0 for pass, 1 for warn or
degraded, and 2 for fail. Missing policies, invalid configuration and binding
load failures produce a diagnostic on stderr and exit 2 without a report.

## In-process use

```ts
import { checkPosture } from "./bindings/deno/mod.ts";

const report = await checkPosture({ policyFile: "./southpaw.yaml" });
if (report.status === "fail") {
  console.error(report.findings);
  Deno.exit(2);
}
```

Use `policyText` instead of `policyFile` to supply YAML or JSON directly.
The wrapper validates the policy before running any probe. Policy errors reject
the promise. Include the generated assets and the shared JS report decoder
in deployments.

## Permissions

Allow reading the generated assets and policy file. Run with `--no-prompt`
for unattended startup. The collector queries existing permissions for the
following inputs and never requests additional grants:

- `/proc/self/status`, `/proc/self/mountinfo`, `/proc/self/attr/current`
  and `/proc/self/attr/apparmor/current`
- `/sys/module/apparmor/parameters/enabled` and `/sys/fs/selinux/enforce`
- A specific host and port only for each explicitly enabled TCP probe.

In Deno, [special-file restrictions](https://github.com/denoland/deno/blob/main/runtime/permissions/lib.rs)
can still deny kernel files despite scoped read grants. Missing read or net
permissions for evidence result in unknown checks. Missing access to the
policy or WASM module is a configuration error. Do not give an application full
permissions just to collect these signals. Run the native CLI before starting
Deno instead. See [Deno permissions](https://docs.deno.com/api/deno/permissions/)
and [network APIs](https://docs.deno.com/api/deno/network/).

