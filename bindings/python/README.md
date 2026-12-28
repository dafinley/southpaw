# Python Binding (CLI Wrapper)

This package provides a Python-first API that shells out to the `southpaw` CLI and parses JSON output.

The distribution is named `southpaw-runtime`; the import remains `southpaw`.
Use a fresh virtual environment. The similarly named `southpaw` on PyPI is
unrelated and can conflict with this import. The wheel does not install the
CLI. Install the matching CLI separately.

From a local distribution build, install the standalone wheel offline:

```sh
python -m pip install --no-index --no-deps dist/packages/southpaw_runtime-*.whl
```

## Install (local repo dev)

```bash
pip install -e ./bindings/python
```

Use the matching CLI on `PATH` or pass an absolute path as `southpaw_bin`.
See the [Python demo](https://github.com/dafinley/southpaw/tree/main/examples/languages/python). Both functions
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

