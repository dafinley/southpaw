"""Exercise the assembled distributions, not a source install. Requires Linux Docker."""

import hashlib
import json
import subprocess
import sys
import tomllib
from pathlib import Path

out = Path(sys.argv[1]).resolve()
version = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
expected = {
    f"southpaw-{version}-linux-{arch}.tar.gz" for arch in ("amd64", "arm64")
} | {f"southpaw-{name}-{version}.crate" for name in ("cli", "core", "runtime")}
py_version = version.replace("-dev.", ".dev")
expected.update({
    "southpaw-cli.spdx.json",
    f"southpaw-southpaw-{version}.tgz",
    f"southpaw_runtime-{py_version}.tar.gz",
    f"southpaw_runtime-{py_version}-py3-none-any.whl",
})
manifest = "".join(
    f"{hashlib.sha256((out / name).read_bytes()).hexdigest()}  {name}\n"
    for name in sorted(expected)
)
if {path.name for path in out.iterdir()} != expected | {"SHA256SUMS"} or (out / "SHA256SUMS").read_text() != manifest:
    raise SystemExit("Release file list or checksums do not match")

policy = {
    "version": "1.0",
    "identity": {"require_non_root": True, "allowed_uids": [10001]},
    "filesystem": {"allowed_writable_paths": ["/"], "deny_writable_root": True},
}
bad_policy = {**policy, "identity": {"allowed_uids": [10002]}}


def run(arch, image, *args, data=None, code=0, consumer=False):
    cmd = [
        "docker", "run", "--rm", "-i", "--platform", f"linux/{arch}",
        "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
    ]
    if consumer:
        cmd.extend([
            "--user=10001:10001", "--tmpfs=/tmp:exec", "--workdir=/tmp", "--env=HOME=/tmp",
            "--volume", f"{out}:/dist:ro",
            "--env", f"ARCH={arch}", "--env", f"VERSION={version}",
            "--env", f"POLICY={json.dumps(policy)}", "--env", f"BAD={json.dumps(bad_policy)}",
        ])
    result = subprocess.run([*cmd, image, *args], input=data, text=True, stdout=subprocess.PIPE, timeout=300)
    if result.returncode != code:
        raise SystemExit(f"{image} on {arch}: unexpected exit {result.returncode}: {result.stdout}")
    return result.stdout.strip()


for arch in ("amd64", "arm64"):
    image = subprocess.check_output([
        "docker", "build", "--quiet", "--load", "--platform", f"linux/{arch}", ".",
    ], text=True).strip()
    if run(arch, image, "--version") != f"southpaw {version}":
        raise SystemExit(f"{arch}: unexpected image version")
    for config, status, code in [(policy, "pass", 0), (bad_policy, "fail", 2)]:
        report = run(arch, image, "check", "--policy", "/dev/stdin", "--json",
                     data=json.dumps(config), code=code)
        if json.loads(report)["status"] != status:
            raise SystemExit(report)

    run(arch, "python:3.12-slim-bookworm", "sh", "-ec", """
        tar -xzf /dist/southpaw-$VERSION-linux-$ARCH.tar.gz
        test "$(./southpaw --version)" = "southpaw $VERSION"
        ./southpaw init --template minimal
        cmp templates/minimal.yaml southpaw.yaml
        pip install --disable-pip-version-check --no-index --no-deps --target /tmp/wheel /dist/*.whl
        printf '%s' "$POLICY" > pass.json
        printf '%s' "$BAD" > fail.json
        PYTHONPATH=/tmp/wheel python -c '
from southpaw import check_posture
for status in ("pass", "fail"):
    report = check_posture(southpaw_bin="/tmp/southpaw", policy_file=status + ".json")
    assert report["status"] == status, report
'
    """, consumer=True)
    run(arch, "node:22-bookworm-slim", "sh", "-ec", """
        npm install --offline --ignore-scripts --no-audit --no-fund /dist/*.tgz
        printf '%s' "$POLICY" > pass.json
        printf '%s' "$BAD" > fail.json
        node --input-type=module -e '
import assert from "node:assert/strict";
import { checkPosture } from "@southpaw/southpaw";
for (const status of ["pass", "fail"]) {
  const report = await checkPosture({policyFile: status + ".json"});
  assert.equal(report.status, status);
}
'
    """, consumer=True)
    print(f"Linux {arch}: CLI, scratch image, wheel and npm prebuild passed", flush=True)
