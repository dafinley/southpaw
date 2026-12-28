# southpaw-core

Policy parsing, Linux collection and report evaluation for
[Southpaw](https://github.com/dafinley/southpaw). For application startup
helpers use the higher-level `southpaw-runtime` package.

```rust
let report = southpaw_core::check_posture_from_path("southpaw.yaml")?;
println!("{:?}", report.status);
# Ok::<(), southpaw_core::Error>(())
```

A successful evaluation can return a failing posture report. Inspect its
status before starting the application. Missing evidence is not a pass.
