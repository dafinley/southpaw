"""Check the real demo Job on the disposable kind cluster in Distribution CI."""

import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from uuid import uuid4


def kubectl(*args):
    # Never fall back to a developer's current context.
    return subprocess.check_output(
        ["kubectl", "--context=kind-southpaw", *args], text=True, timeout=160
    )


class KubernetesDemo(unittest.TestCase):
    def test_policy_gates_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            demo = shutil.copytree("examples/kubernetes", Path(tmp) / "demo")
            policy = demo / "southpaw.yaml"
            for expected, condition, code in [("pass", "Complete", 0), ("fail", "Failed", 2)]:
                with self.subTest(expected=expected):
                    if expected == "fail":
                        policy.write_text(policy.read_text().replace("allowed_uids: [10001]", "allowed_uids: [10002]"))
                    namespace = f"southpaw-{expected}-{uuid4().hex[:10]}"
                    kubectl("create", "namespace", namespace)
                    self.addCleanup(kubectl, "delete", "namespace", namespace, "--wait=false")
                    scope = ["--namespace", namespace]
                    kubectl(*scope, "create", "-k", demo)
                    try:
                        kubectl(*scope, "wait", f"--for=condition={condition}", "job/southpaw-demo", "--timeout=140s")
                        pods = json.loads(kubectl(*scope, "get", "pods", "-l", "job-name=southpaw-demo", "-o", "json"))
                        self.assertEqual(len(pods["items"]), 1)
                        container = pods["items"][0]["status"]["containerStatuses"][0]
                        self.assertEqual(container["state"]["terminated"]["exitCode"], code)
                        logs = kubectl(*scope, "logs", "job/southpaw-demo")
                        # kubectl combines the JSON report, CLI diagnostics and application output.
                        records = [line for line in logs.splitlines() if line.startswith("{")]
                        self.assertEqual(len(records), 1, logs)
                        report = json.loads(records[0])
                        self.assertEqual(report["status"], expected, logs)
                        self.assertEqual(report["checks"]["identity.allowed_uids"], expected, logs)
                        self.assertEqual("APPLICATION_STARTED" in logs.splitlines(), expected == "pass", logs)
                        print(f"UID policy: {expected}, exit {code}")
                    except Exception:
                        print(kubectl(*scope, "describe", "pods", "-l", "job-name=southpaw-demo"))
                        raise


if __name__ == "__main__":
    unittest.main(verbosity=2)
