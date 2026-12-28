"""Exercise the real CLI and the Python decoder without requiring a specific host."""

import subprocess
import sys

from southpaw import require_posture


binary = sys.argv[1]
version = subprocess.check_output([binary, "--version"], text=True).strip()
report = require_posture(
    southpaw_bin=binary,
    policy_file="examples/languages/python/southpaw.yaml",
    mode="warn",
)
if report["status"] not in ("pass", "warn") or "identity.non_root" not in report["checks"]:
    raise SystemExit(f"Unexpected smoke report: {report}")
print(f"{version} status={report['status']}")
