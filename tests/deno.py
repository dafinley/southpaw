"""Run the Deno entrypoint with tightly scoped reads and no network grants."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


BINDING = Path(__file__).resolve().parents[1] / "bindings" / "deno"


class DenoEntrypointTests(unittest.TestCase):
    def run_check(self, policy=None, *, read_policy=True, read_wasm=True, kernel_reads=()):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "southpaw.yaml"
            if policy is not None:
                path.write_text(policy, encoding="utf-8")
            reads = list(kernel_reads)
            if read_policy:
                reads.append(str(path))
            if read_wasm:
                reads.append(str(BINDING / "pkg"))
            return subprocess.run(
                [
                    "deno", "run", "--no-prompt", "--allow-read=" + ",".join(reads),
                    str(BINDING / "mod.ts"),
                ],
                cwd=directory, capture_output=True, text=True, timeout=20,
            )

    def test_configuration_errors_never_look_like_warnings(self):
        valid = 'version: "1.0"\nenforcement: {mode: warn}'
        for name, policy, permissions in [
            ("missing", None, {}),
            ("malformed", "version: [", {}),
            ("unsupported", valid + "\nnetwork: {allowed_egress_hosts: [example.org]}", {}),
            ("unreadable policy", valid, {"read_policy": False}),
            ("unreadable wasm", valid, {"read_wasm": False}),
        ]:
            with self.subTest(name=name):
                result = self.run_check(policy, **permissions)
                self.assertEqual(result.returncode, 2, result)
                self.assertEqual(result.stdout, "")
                self.assertIn("error:", result.stderr)
                self.assertNotIn("Uncaught", result.stderr)
                if name == "unsupported":
                    self.assertIn("network.allowed_egress_hosts", result.stderr)

    @unittest.skipUnless(sys.platform == "linux", "Linux kernel permissions")
    def test_scoped_reads_do_not_imply_kernel_access(self):
        result = self.run_check(
            'version: "1.0"\nsandbox: {require_seccomp: true, require_lsm: true}',
            kernel_reads=(
                "/proc/self/status", "/proc/self/mountinfo", "/proc/self/attr/current",
                "/proc/self/attr/apparmor/current", "/sys/module/apparmor/parameters/enabled",
                "/sys/fs/selinux/enforce",
            ),
        )
        self.assertEqual(result.returncode, 2, result)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "fail")
        self.assertNotIn("runtime.platform_unsupported", report["checks"])
        for check in (
            "identity.non_root", "filesystem.root_writable",
            "sandbox.seccomp_required", "sandbox.lsm_required",
        ):
            self.assertEqual(report["checks"][check], "unknown", report)

    def test_restricted_evidence_respects_policy(self):
        for mode, unknown, status, code in [
            ("fail", "fail", "fail", 2),
            ("fail", "warn", "warn", 1),
            ("warn", "fail", "warn", 1),
            ("degraded", "fail", "degraded", 1),
        ]:
            with self.subTest(mode=mode, on_unknown=unknown):
                result = self.run_check(
                    f'version: "1.0"\nenforcement: {{mode: {mode}, on_unknown: {unknown}}}'
                )
                self.assertEqual(result.returncode, code, result)
                report = json.loads(result.stdout)
                self.assertEqual(report["status"], status)
                self.assertEqual(report["checks"]["identity.non_root"], "unknown")
                self.assertEqual(report["checks"]["filesystem.root_writable"], "unknown")


if __name__ == "__main__":
    unittest.main(verbosity=2)
