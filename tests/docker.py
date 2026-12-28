"""Startup tests against the real Linux collector. Run from the repository root."""

import json
import subprocess
import unittest


class StartupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = subprocess.check_output(
            ["docker", "build", "--quiet", "-f", "tests/Dockerfile", "."], text=True
        ).strip()

    def setUp(self):
        self.policy = {
            "version": "1.0",
            "identity": {"require_non_root": True, "allowed_uids": [10001]},
            # Isolate the target check from mounts supplied by the container runtime.
            "filesystem": {"allowed_writable_paths": ["/"], "deny_writable_root": True},
            "sandbox": {"require_no_new_privs": True, "require_seccomp": True},
            "enforcement": {"mode": "fail"},
        }

    def run_check(self, *, no_new_privs=True, read_only=True, flags=(), args=()):
        cmd = ["docker", "run", "--rm", "-i", "--network=none", "--cap-drop=ALL"]
        if read_only:
            cmd.append("--read-only")
        if no_new_privs:
            cmd.append("--security-opt=no-new-privileges")
        cmd.extend([*flags, self.image, *args])
        return subprocess.run(
            cmd, input=json.dumps(self.policy), capture_output=True, text=True, timeout=30
        )

    def decision(self, expected, **options):
        result = self.run_check(**options)
        code = {"pass": 0, "warn": 1, "degraded": 1, "fail": 2}[expected]
        self.assertEqual(result.returncode, code, result)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], expected, report)
        return report

    def test_pass_and_forward_arguments(self):
        report = self.decision("pass")
        self.assertIs(report["sandbox"]["no_new_privs"], True)
        self.assertEqual(set(report["checks"].values()), {"pass"})
        child = self.run_check(args=["--exec", "/bin/echo", "STARTED", "--version", "--help"])
        self.assertEqual(child.returncode, 0, child)
        self.assertTrue(child.stdout.endswith("STARTED --version --help\n"), child)

    def test_kubernetes_demo_entrypoint(self):
        demo = subprocess.check_output(
            ["docker", "build", "--quiet", "--target", "demo", "."], text=True
        ).strip()
        args = ["docker", "run", "--rm", "--network=none", "--cap-drop=ALL",
                "--security-opt=no-new-privileges"]
        for flags, code in [(["--read-only"], 0), ([], 2)]:
            with self.subTest(flags=flags):
                result = subprocess.run([*args, *flags, demo], capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, code, result)
                report, end = json.JSONDecoder().raw_decode(result.stdout)
                self.assertEqual(result.stdout[end:].strip(), "APPLICATION_STARTED" if code == 0 else "")
                self.assertEqual(report["checks"]["filesystem.root_writable"], "pass" if code == 0 else "fail")

    def test_required_flag_blocks_even_below_score_threshold(self):
        report = self.decision("fail", no_new_privs=False)
        self.assertIs(report["sandbox"]["no_new_privs"], False)
        self.assertLess(report["risk_total"], report["fail_threshold"])
        self.assertEqual(report["checks"]["sandbox.no_new_privs_required"], "fail")
        child = self.run_check(no_new_privs=False, args=["--exec", "/bin/echo", "STARTED", "-v"])
        self.assertEqual(child.returncode, 2, child)
        self.assertNotIn("STARTED", child.stdout)
        for mode in ("warn", "degraded"):
            report = self.decision(mode, no_new_privs=False, args=["--mode", mode])
            self.assertEqual(report["checks"]["sandbox.no_new_privs_required"], "fail")

    def test_disallowed_uid(self):
        self.policy["identity"]["allowed_uids"] = [10002]
        self.assertEqual(self.decision("fail")["checks"]["identity.allowed_uids"], "fail")

    def test_egress_canary_in_network_isolated_container(self):
        self.policy["network"] = {
            "blocked_egress_probe": {"ip": "192.0.2.1", "port": 443, "timeout_ms": 200}
        }
        report = self.decision("pass")
        self.assertEqual(report["checks"]["network.blocked_egress"], "pass")
        self.assertIn(
            report["network"]["blocked_egress_probe"]["observation"],
            ("network_unreachable", "denied"),
        )
        self.assertFalse(report["network"]["metadata_probe_attempted"])

    def test_writable_root(self):
        report = self.decision("fail", read_only=False)
        self.assertEqual(report["checks"]["filesystem.root_writable"], "fail")

    def test_isolated_network_allows_startup_with_both_probes(self):
        self.policy["network"] = {
            "block_metadata": True,
            "blocked_egress_probe": {"ip": "192.0.2.1", "port": 443, "timeout_ms": 200},
        }
        report = self.decision("pass")
        self.assertEqual(report["checks"]["network.metadata_reachable"], "pass")
        self.assertEqual(report["checks"]["network.blocked_egress"], "pass")
        self.assertTrue(report["network"]["metadata_probe_attempted"])
        self.assertIs(report["network"]["metadata_reachable"], False)
        self.assertEqual(report["risk_total"], 0)

    def test_invalid_policy_never_launches(self):
        for invalid in [
            {"version": "72.0"},
            {"version": "1.0", "sandbox": {"require_no_new_priv": True}},
            {"version": "1.0", "network": {"allowed_egress_hosts": ["example.org"]}},
        ]:
            with self.subTest(invalid=invalid):
                self.policy = invalid
                result = self.run_check(args=["--mode", "warn", "--exec", "/bin/echo", "STARTED"])
                self.assertEqual(result.returncode, 2, result)
                self.assertEqual(result.stdout, "")
                self.assertIn("error:", result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
