import hashlib
import json
import os
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dist


class DistributionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    def test_version_and_tag_gate(self):
        version, py_version = dist.versions()
        self.assertEqual(py_version, version.replace("-dev.", ".dev"))
        with self.assertRaisesRegex(ValueError, "matching stable tag"):
            dist.versions("v1.2.3-not-the-release")
        if "-" in version:
            with self.assertRaisesRegex(ValueError, "matching stable tag"):
                dist.versions(f"v{version}")
        else:
            self.assertEqual(dist.versions(f"v{version}")[0], version)

    def test_rejects_package_drift(self):
        with patch.object(json, "loads", return_value={"version": "incorrect"}):
            with self.assertRaisesRegex(ValueError, "npm: expected"):
                dist.versions()

    def test_dirty_preview_is_opt_in_and_local_only(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertNotIn("--allow-dirty", dist.cargo_package_command())
            os.environ["DIST_ALLOW_DIRTY"] = "1"
            self.assertIn("--allow-dirty", dist.cargo_package_command())
            os.environ["CI"] = "true"
            with self.assertRaisesRegex(ValueError, "local previews only"):
                dist.cargo_package_command()

    def test_rejects_wrong_cpu_and_invalid_binary(self):
        binary = self.work / "southpaw"
        binary.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + b"\x3e\x00")
        dist.check_elf(binary, "amd64")
        with self.assertRaises(ValueError):
            dist.check_elf(binary, "arm64")
        binary.write_bytes(b"not an executable")
        with self.assertRaises(ValueError):
            dist.check_elf(binary, "amd64")

    def test_repeatable_archive_contents_and_checksums(self):
        binary = self.work / "southpaw"
        binary.write_bytes(b"executable")
        out = self.work / "out"
        out.mkdir()
        archive = out / "test.tar.gz"
        dist.archive_cli(binary, archive)
        first = archive.read_bytes()
        dist.archive_cli(binary, archive)
        self.assertEqual(first, archive.read_bytes())
        with tarfile.open(archive) as tar:
            self.assertEqual(tar.getmember("southpaw").mode, 0o755)
            self.assertEqual(tar.extractfile("southpaw").read(), binary.read_bytes())
            self.assertEqual(tar.extractfile("LICENSE").read(), Path("LICENSE").read_bytes())
            templates = list(Path("crates/southpaw-cli/templates").glob("*.yaml"))
            self.assertEqual(len(templates), 5)
            for template in templates:
                self.assertEqual(tar.extractfile(f"templates/{template.name}").read(), template.read_bytes())
        dest = self.work / "release"
        dist.export(out, dest)
        dist.export(out, dest)
        self.assertEqual((dest / "SHA256SUMS").read_text(), f"{hashlib.sha256(first).hexdigest()}  test.tar.gz\n")
        (dest / "stale").touch()
        with self.assertRaisesRegex(ValueError, "Unexpected file"):
            dist.export(out, dest)
