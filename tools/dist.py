"""Assemble local release candidates. No registry writes or credentials required."""

import argparse
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import tarfile
import tomllib
from pathlib import Path
from tempfile import TemporaryDirectory


CRATES = ("southpaw-core", "southpaw-cli", "southpaw-runtime")
# Docker platform -> Node architecture and ELF e_machine.
ARCHES = {"amd64": ("x64", 62), "arm64": ("arm64", 183)}


def toml(path):
    return tomllib.loads(Path(path).read_text())


def versions(tag=None):
    workspace = toml("Cargo.toml")["workspace"]
    version = workspace["package"]["version"]
    if not re.fullmatch(r"\d+\.\d+\.\d+(-dev\.\d+)?", version):
        raise ValueError(f"Unsupported release version: {version}")
    if tag is not None and (tag != f"v{version}" or "-" in version):
        raise ValueError(f"Expected a matching stable tag, got {tag} for {version}")
    python_version = version.replace("-dev.", ".dev")
    checks = {
        "southpaw-core dependency": (workspace["dependencies"]["southpaw-core"]["version"], "=" + version),
        "Rust demo": (toml("examples/languages/rust/Cargo.toml")["package"]["version"], version),
        "npm": (json.loads(Path("bindings/node/package.json").read_text())["version"], version),
        "Python": (toml("bindings/python/pyproject.toml")["project"]["version"], python_version),
    }
    for source, (actual, expected) in checks.items():
        if actual != expected:
            raise ValueError(f"{source}: expected {expected}, got {actual}")
    return version, python_version


def check_elf(path, arch):
    with path.open("rb") as stream:
        header = stream.read(20)
    if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != ARCHES[arch][1]:
        raise ValueError(f"{path} is not a Linux {arch} ELF binary")


def docker_export(target, arch, dest):
    subprocess.run([
        "docker", "buildx", "build", "--platform", f"linux/{arch}",
        "--target", target, "--output", f"type=local,dest={dest}", ".",
    ], check=True)


def archive_cli(binary, dest):
    # Normalize tar metadata instead of shipping local uid, paths and timestamps.
    files = {"southpaw": binary, "LICENSE": Path("LICENSE"), "README.md": Path("README.md")}
    for template in sorted(Path("crates/southpaw-cli/templates").glob("*.yaml")):
        files[f"templates/{template.name}"] = template
    with dest.open("wb") as output, gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=0) as gz:
        with tarfile.open(mode="w", fileobj=gz) as tar:
            for name, source in files.items():
                entry = tarfile.TarInfo(name)
                entry.size = source.stat().st_size
                entry.mode = 0o755 if name == "southpaw" else 0o644
                with source.open("rb") as data:
                    tar.addfile(entry, data)


def build_node(work, out):
    stage = work / "node"
    (stage / "prebuilds").mkdir(parents=True)
    for name in ("README.md", "index.js", "index.d.ts", "report.js"):
        shutil.copyfile(Path("bindings/node") / name, stage / name)
    shutil.copyfile("LICENSE", stage / "LICENSE")
    package = json.loads(Path("bindings/node/package.json").read_text())
    del package["scripts"]  # Local development scripts need the source workspace.
    del package["private"]  # Only the staged package includes both prebuilds.
    package.update(os=["linux"], cpu=["x64", "arm64"], libc=["glibc"])
    (stage / "package.json").write_text(json.dumps(package, indent=2) + "\n")
    for arch, (cpu, _) in ARCHES.items():
        dest = work / f"addon-{arch}"
        docker_export("addon", arch, dest)
        check_elf(dest / "index.node", arch)
        shutil.copyfile(dest / "index.node", stage / f"prebuilds/linux-{cpu}.node")
    subprocess.run(["npm", "pack", "--ignore-scripts", "--pack-destination", out], cwd=stage, check=True)


def build_python(work, out, version):
    stage = work / "python"
    stage.mkdir()
    for name in ("README.md", "pyproject.toml"):
        shutil.copyfile(Path("bindings/python") / name, stage / name)
    shutil.copyfile("LICENSE", stage / "LICENSE")
    (stage / "southpaw").mkdir()
    for name in ("__init__.py", "client.py"):
        shutil.copyfile(Path("bindings/python/southpaw") / name, stage / "southpaw" / name)
    subprocess.run(["uv", "build", "--out-dir", work / "wheel", stage], check=True)
    for suffix in (".tar.gz", "-py3-none-any.whl"):
        shutil.copy(work / "wheel" / f"southpaw_runtime-{version}{suffix}", out)


def cargo_package_command():
    command = ["cargo", "package", "--locked"]
    if os.getenv("DIST_ALLOW_DIRTY") == "1":
        if os.getenv("CI"):
            raise ValueError("DIST_ALLOW_DIRTY is for local previews only")
        command.append("--allow-dirty")
    for name in CRATES:
        command.extend(["-p", name])
    return command


def build_crates(out, version):
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version=1", "--locked"]
    ))
    subprocess.run(cargo_package_command(), check=True)
    packages = Path(metadata["target_directory"]) / "package"
    for name in CRATES:
        shutil.copy(packages / f"{name}-{version}.crate", out)
    return packages / f"southpaw-cli-{version}"


def cli_sbom(cli, out):
    # Scan only the dependency graph Cargo packaged for the CLI, not the bindings.
    data = subprocess.check_output([
        "docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--tmpfs=/tmp", "-e", "HOME=/tmp",
        "-e", "SYFT_CHECK_FOR_APP_UPDATE=false", "-v", f"{cli}:/cli:ro",
        "anchore/syft:v1.58.0@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03",
        "dir:/cli", "-o", "spdx-json",
    ])
    packages = {(p["name"], p.get("versionInfo")) for p in json.loads(data)["packages"]}
    expected = {(p["name"], p["version"]) for p in toml(cli / "Cargo.lock")["package"]}
    if not expected or not expected <= packages:
        raise ValueError("CLI dependency SBOM is incomplete")
    (out / "southpaw-cli.spdx.json").write_bytes(data)


def manifest(out):
    lines = []
    for path in sorted(out.iterdir()):
        if path.name != "SHA256SUMS":
            lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")
    return "".join(lines)


def export(out, dest):
    (out / "SHA256SUMS").write_text(manifest(out))
    dest.mkdir(parents=True, exist_ok=True)
    for path in dest.iterdir():
        if path.is_symlink() or not path.is_file() or not (out / path.name).exists():
            raise ValueError(f"Unexpected file in distribution directory: {path}")
    shutil.copytree(out, dest, dirs_exist_ok=True)


def build(dest, version, python_version, cli_only):
    with TemporaryDirectory() as tmp:
        work = Path(tmp)
        out = work / "out"
        out.mkdir()
        for arch in ARCHES:
            binary = work / arch / "southpaw"
            docker_export("binary", arch, binary.parent)
            check_elf(binary, arch)
            archive_cli(binary, out / f"southpaw-{version}-linux-{arch}.tar.gz")
        if not cli_only:
            cli_sbom(build_crates(out, version), out)
            build_python(work, out, python_version)
            build_node(work, out)
        export(out, dest)
        print(f"Built {dest}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tag", help="require a stable version matching vX.Y.Z")
    parser.add_argument("--out", type=Path, help="build artifacts in this directory")
    parser.add_argument("--cli-only", action="store_true")
    args = parser.parse_args()
    release, py_release = versions(args.tag)
    if args.out:
        build(args.out, release, py_release, args.cli_only)
    else:
        print(release)
