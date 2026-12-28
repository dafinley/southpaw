# Deno Demo

This demo uses the universal CLI startup gate:

```bash
cargo build -p southpaw-cli
PATH="$PWD/target/debug:$PATH" southpaw check --policy examples/languages/deno/southpaw.yaml --exec deno run examples/languages/deno/main.ts
```

Build a demo image from the repo root:

```bash
docker build -f examples/languages/deno/Dockerfile -t southpaw-deno-demo .
docker run --rm southpaw-deno-demo
```

For the in-process [Deno/WASM binding](../../../bindings/deno/README.md),
run `make test-deno` from the repo root after installing its build tools.
Prefer this CLI demo when the application cannot read Linux kernel files.

