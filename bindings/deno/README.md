# Deno

Use the [CLI entrypoint demo](../../examples/languages/deno/README.md) for
runtime checks. The WASM target has no Linux collector. Even on a Linux host,
it reports `runtime.platform_unsupported: unknown` and blocks by default.
Deno read or network permissions alone do not supply the missing evidence.

For development, use Deno 2 and stable Rust. From the repository root:

```sh
rustup target add wasm32-unknown-unknown
make test-deno
```

This checks the Rust WASM target and type-checks the TypeScript wrapper. It
does not generate the JS glue or test a Deno runtime collector. The experimental
`checkPosture` API accepts `policyText` or `policyFile`. Calling it requires
generated wasm-bindgen assets at `bindings/deno/pkg/southpaw_deno_wasm.js`
and its companion WASM file.

