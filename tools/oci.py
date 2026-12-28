"""Build the release image from the exact Linux CLI archives tested by make test-dist."""

import io
import json
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path
from tempfile import TemporaryDirectory

from dist import ARCHES, check_elf, export, manifest, versions


def verify_image(path, binaries):
    with tarfile.open(path) as image:
        def blob(item):
            return image.extractfile("blobs/" + item["digest"].replace(":", "/")).read()

        manifests = json.load(image.extractfile("index.json"))["manifests"]
        if len(manifests) == 1:  # BuildKit can wrap the multi-platform index.
            manifests = json.loads(blob(manifests[0]))["manifests"]
        found = {}
        for item in manifests:
            platform = item["platform"]
            if platform["os"] != "linux":
                raise ValueError(f"Unexpected platform: {platform}")
            arch = platform["architecture"]
            image_manifest = json.loads(blob(item))
            config = json.loads(blob(image_manifest["config"]))["config"]
            if config["User"] != "10001:10001" or config["Entrypoint"] != ["/usr/local/bin/southpaw"]:
                raise ValueError(f"Wrong image settings for {arch}")
            for layer in image_manifest["layers"]:
                with tarfile.open(fileobj=io.BytesIO(blob(layer))) as files:
                    if "usr/local/bin/southpaw" in files.getnames():
                        found[arch] = files.extractfile("usr/local/bin/southpaw").read()
        if found != binaries or len(manifests) != len(binaries):
            raise ValueError("OCI platforms or CLI bytes differ from the tested tarballs")


def main(root):
    version, _ = versions()
    source = root / "packages"
    if manifest(source) != (source / "SHA256SUMS").read_text():
        raise ValueError("Packages changed after the build")
    with TemporaryDirectory() as tmp:
        context = Path(tmp) / "context"
        context.mkdir()
        shutil.copy("LICENSE", context)
        binaries = {}
        for arch in ARCHES:
            with tarfile.open(source / f"southpaw-{version}-linux-{arch}.tar.gz") as archive:
                binaries[arch] = archive.extractfile("southpaw").read()
            path = context / arch / "southpaw"
            path.parent.mkdir()
            path.write_bytes(binaries[arch])
            path.chmod(0o755)
            check_elf(path, arch)
        out = Path(tmp) / "out"
        shutil.copytree(source, out)
        image = out / f"southpaw-{version}.oci.tar"
        subprocess.run([
            "docker", "buildx", "build", "--platform", "linux/amd64,linux/arm64",
            "--build-arg", "CLI_SOURCE=packaged", "--tag", f"southpaw:{version}",
            "--provenance=false", "--output", f"type=oci,dest={image}",
            "--file", "Dockerfile", context,
        ], check=True)
        verify_image(image, binaries)
        export(out, root / "release")
        print(f"Built {root / 'release'}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
