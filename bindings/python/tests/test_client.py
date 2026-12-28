from __future__ import annotations

import os
import pathlib
import stat
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from southpaw import (  # noqa: E402
    PostureCommandError,
    PostureFailure,
    check_posture,
    require_posture,
)


def write_fake_southpaw(directory: pathlib.Path) -> pathlib.Path:
    path = directory / "southpaw"
    fixture = pathlib.Path(__file__).resolve().parents[2] / "testdata" / "fake-southpaw.sh"
    path.write_bytes(fixture.read_bytes())
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class CheckPostureTests(unittest.TestCase):
    def test_fake_southpaw_pass_warn_and_fail_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            southpaw_bin = write_fake_southpaw(pathlib.Path(tmp))

            for status in ["pass", "warn", "degraded", "fail"]:
                report = check_posture(
                    policy_file="southpaw.yaml",
                    mode="warn",
                    southpaw_bin=str(southpaw_bin),
                    env={"FAKE_SOUTHPAW_STATUS": status},
                )
                self.assertEqual(report["status"], status)

    def test_passes_expected_cli_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            southpaw_bin = write_fake_southpaw(tmp_path)
            args_file = tmp_path / "args.txt"

            check_posture(
                policy_file="southpaw.yaml",
                mode="degraded",
                southpaw_bin=str(southpaw_bin),
                env={"ARGS_FILE": str(args_file)},
            )

            self.assertEqual(
                args_file.read_text(encoding="utf-8").strip(),
                "check --format json --policy southpaw.yaml --mode degraded",
            )

    def test_require_rejects_inconsistent_reports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = write_fake_southpaw(pathlib.Path(tmp))
            for name in (
                "empty", "null", "unknown", "mismatch", "bad-check",
                "bad-findings", "incomplete", "bad-risk", "missing-score",
            ):
                with self.subTest(name=name), self.assertRaises(PostureCommandError):
                    require_posture(southpaw_bin=str(binary), env={"FAKE_SOUTHPAW_STATUS": name})

    def test_command_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(PostureCommandError):
                check_posture(southpaw_bin=str(pathlib.Path(tmp) / "missing"))
            with self.assertRaises(PostureCommandError):
                check_posture(southpaw_bin=str(write_fake_southpaw(pathlib.Path(tmp))),
                              extra_args=["--exec", "echo"])
            with self.assertRaises(PostureCommandError):
                check_posture(southpaw_bin=str(pathlib.Path(tmp) / "southpaw"), policy_file="--exec")

    def test_invalid_json_raises_command_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            southpaw_bin = write_fake_southpaw(pathlib.Path(tmp))

            with self.assertRaises(PostureCommandError):
                check_posture(
                    southpaw_bin=str(southpaw_bin),
                    env={"FAKE_SOUTHPAW_STATUS": "invalid-json"},
                )

    def test_non_southpaw_exit_code_raises_command_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            southpaw_bin = write_fake_southpaw(pathlib.Path(tmp))

            with self.assertRaises(PostureCommandError):
                check_posture(
                    southpaw_bin=str(southpaw_bin),
                    env={"FAKE_SOUTHPAW_STATUS": "command-error"},
                )

    def test_require_posture_only_raises_on_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            southpaw_bin = write_fake_southpaw(pathlib.Path(tmp))

            require_posture(
                southpaw_bin=str(southpaw_bin),
                env={"FAKE_SOUTHPAW_STATUS": "warn"},
            )

            with self.assertRaises(PostureFailure):
                require_posture(
                    southpaw_bin=str(southpaw_bin),
                    env={"FAKE_SOUTHPAW_STATUS": "fail"},
                )


if __name__ == "__main__":
    os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
    unittest.main()
