# Language Demo Examples

These examples are intentionally tiny. Each folder includes:

- a small app
- a demo posture policy
- one README with local and Docker commands
- a Dockerfile where that is the simplest reproducible demo path

## Build the CLI Once

Most demos use the `southpaw` CLI as the universal startup gate:

```bash
cargo build -p southpaw-cli
export PATH="$PWD/target/debug:$PATH"
```

## Targets

- `node-bun`: Node.js and Bun via `southpaw check --exec`
- `deno`: Deno via `southpaw check --exec`
- `python`: Python wrapper package calling the CLI
- `go`: Go wrapper module calling the CLI
- `rust`: Rust crate linked directly into the app

To try the in-process Node/Bun addon, see [the native binding](../../bindings/node/README.md).
For in-process Deno checks, see [the Deno binding](../../bindings/deno/README.md).
The CLI demo keeps Linux inspection separate from application permissions.

Demo policies require a non-root user, allow all writable mounts, disable
metadata probing and set `on_unknown: warn`. Unsupported platforms report
`warn`. On Linux, running as root should block startup. These policies are
for demonstrations only. Start from a [runtime preset](../policies/README.md)
for deployment.
