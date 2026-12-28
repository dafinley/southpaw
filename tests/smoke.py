"""Exercise the real CLI and the Python decoder without requiring a specific host."""

import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from southpaw import PostureCommandError, require_posture


binary = str(Path(sys.argv[1]).resolve())
version = subprocess.check_output([binary, "--version"], text=True).strip()
report = require_posture(
    southpaw_bin=binary,
    policy_file="examples/languages/python/southpaw.yaml",
    mode="warn",
)
if report["status"] not in ("pass", "warn") or "identity.non_root" not in report["checks"]:
    raise SystemExit(f"Unexpected smoke report: {report}")
print(f"{version} status={report['status']}")

with TemporaryDirectory() as directory:
    invalid = Path(directory) / "unsupported.yaml"
    invalid.write_text("version: '1.0'\nnetwork: {allowed_egress_hosts: [example.org]}\n")
    try:
        require_posture(southpaw_bin=binary, policy_file=str(invalid), mode="warn")
    except PostureCommandError as error:
        if "network.allowed_egress_hosts" not in str(error):
            raise
    else:
        raise SystemExit("Unsupported egress allowlist did not block startup")

# The CLI must ship its own templates without depending on the repo examples.
for name in ("default", "minimal", "python-runtime", "go-runtime", "rust-runtime"):
    with TemporaryDirectory() as directory:
        subprocess.run([binary, "init", "--template", name], cwd=directory, check=True)
        policy = (Path(directory) / "southpaw.yaml").read_text()
        if name == "minimal":
            continue
        example = Path("examples/southpaw.yaml") if name == "default" else Path(
            f"examples/policies/{name}.yaml"
        )
        if policy.strip() != example.read_text().strip():
            raise SystemExit(f"Bundled {name} policy differs from {example}")
