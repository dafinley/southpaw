# southpaw-runtime

Rust library for [Southpaw](https://github.com/dafinley/southpaw) startup
checks. The Cargo package is `southpaw-runtime`, the library is `southpaw`.
No CLI subprocess is needed.

```rust
fn main() -> Result<(), southpaw::StartupError> {
    let report = southpaw::require_startup_posture("/etc/southpaw/southpaw.yaml")?;
    println!("{:?}", report.status);
    // Start the application here.
    Ok(())
}
```

Use a trusted policy. Only a failed decision or evaluation error blocks
startup. Review warnings and implement any degraded behavior in the application.
See the [Rust demo](https://github.com/dafinley/southpaw/tree/main/examples/languages/rust).
