# Node.js and Bun

The local N-API addon uses the Rust collector in the current process.
It is built from source. Prebuilt packages are not included.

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
[CLI and Docker demos](../../examples/languages/node-bun/README.md).
