# Python Binding (CLI Wrapper)

This package provides a Python-first API that shells out to the `southpaw` CLI and parses JSON output.

It is the fastest path to Python support because it avoids native extension packaging while preserving the Rust core as the source of truth.

## Install (local repo dev)

```bash
pip install -e ./bindings/python
```

Use the matching v0.2 CLI on `PATH` or pass an absolute path as `southpaw_bin`.
See the [Python demo](../../examples/languages/python/README.md). Both functions
raise `PostureCommandError` for malformed reports, status/exit mismatches and
command failures. Only `require_posture` raises `PostureFailure` for a valid
failure report. Inspect `report["checks"]` for individual outcomes.

## Usage

```python
from southpaw import check_posture, require_posture

report = check_posture(policy_file="southpaw.yaml")
print(report["status"])

require_posture(policy_file="southpaw.yaml")  # raises if status == "fail"
```

## FastAPI startup example

```python
from fastapi import FastAPI
from southpaw import require_posture

app = FastAPI()

@app.on_event("startup")
def startup() -> None:
    require_posture(policy_file="southpaw.yaml")
```

