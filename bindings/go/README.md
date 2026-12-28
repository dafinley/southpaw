# Go Binding (CLI Wrapper)

This module provides a Go API that executes the `southpaw` CLI and parses its JSON report.

Use the CLI built from the same checkout. From the repository root run
`cargo build --locked -p southpaw-cli` and `export PATH="$PWD/target/debug:$PATH"`. Go rejects
implicit relative PATH entries. Alternatively, set `Options.Binary` to the
absolute path of a trusted executable. See the [Go demo](../../examples/languages/go/README.md).

Import `github.com/dafinley/southpaw/bindings/go/southpaw`. Both `Check`
and `Require` return a `*CommandError` on invalid reports, status/exit
mismatches or command failures. `Require` also returns an error with the
report on a policy failure. Check `report.Checks` for individual outcomes.

## Example

```go
ctx := context.Background()
report, err := southpaw.Check(ctx, southpaw.Options{
    PolicyFile: "southpaw.yaml",
    Mode:       southpaw.ModeFail,
})
if err != nil {
    log.Fatal(err)
}
if report.Status == southpaw.StatusFail {
    log.Fatal("southpaw check failed")
}
```
