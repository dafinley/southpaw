# Node.js and Bun

The N-API addon uses the Rust collector in the current process. The staged
`@southpaw/southpaw` tarball includes Linux x64 and arm64 prebuilds for
glibc (tested on Debian Bookworm), with no install scripts. It is not a CLI.
For Alpine or other musl environments, use the static CLI entrypoint.

From a local distribution build:

```sh
npm install --offline --ignore-scripts --no-audit --no-fund ./dist/packages/southpaw-southpaw-*.tgz
```

Import `{ checkPosture }` from `"@southpaw/southpaw"` when installed.

## Build from source

From the repository root with Rust stable and Node.js installed:

```sh
node bindings/node/build.mjs
node bindings/node/test.mjs
bun bindings/node/test.mjs
```

`make test-node` runs all three steps. The build copies the local debug
library to `bindings/node/native/index.node`. Rebuild it after changing Rust.

```js
import { checkPosture } from "./bindings/node/index.js";

const result = await checkPosture({ policyFile: "./southpaw.yaml" });
if (result.status === "fail") {
  console.error(result.findings);
  process.exit(2);
}
```

A policy error rejects the promise. The native check is synchronous, including
any configured metadata probe. Call it once before accepting traffic.
For a subprocess-independent startup gate see the
[CLI and Docker demos](https://github.com/dafinley/southpaw/tree/main/examples/languages/node-bun).
