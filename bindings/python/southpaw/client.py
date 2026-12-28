from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Mapping, MutableMapping, Sequence


PostureReport = dict[str, Any]


class PostureCommandError(RuntimeError):
    pass


class PostureFailure(RuntimeError):
    def __init__(self, report: PostureReport):
        self.report = report
        super().__init__(f"southpaw failed startup checks (status={report.get('status')})")


def _decode_report(stdout: str, exit_code: int) -> PostureReport:
    try:
        report = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise PostureCommandError("southpaw command did not produce valid JSON") from exc

    if not isinstance(report, dict):
        raise PostureCommandError("expected a southpaw report object")
    status = report.get("status")
    expected = {"pass": 0, "warn": 1, "degraded": 1, "fail": 2}
    if not isinstance(status, str) or expected.get(status) != exit_code:
        raise PostureCommandError(f"invalid status {status!r} for exit {exit_code}")
    for key in ("identity", "filesystem", "sandbox", "network", "checks"):
        if not isinstance(report.get(key), dict):
            raise PostureCommandError(f"invalid report field {key}")
    for key in ("risk_total", "warn_threshold", "fail_threshold"):
        score = report.get(key)
        if type(score) is not int or not 0 <= score <= 0xFFFFFFFF:
            raise PostureCommandError(f"invalid report field {key}")
    if not 0 < report["warn_threshold"] <= report["fail_threshold"] or (
        status == "pass" and report["risk_total"] >= report["warn_threshold"]
    ):
        raise PostureCommandError("invalid report thresholds")
    if not report["checks"] or any(
        not key or value not in ("pass", "fail", "unknown")
        or (status == "pass" and value != "pass")
        for key, value in report["checks"].items()
    ):
        raise PostureCommandError("invalid check outcome")
    if not isinstance(report.get("findings"), list):
        raise PostureCommandError("invalid report findings")
    for finding in report["findings"]:
        if (
            not isinstance(finding, dict)
            or any(not isinstance(finding.get(k), str) or not finding[k]
                   for k in ("id", "section", "message"))
            or finding.get("severity") not in ("info", "warn", "fail")
            or (status == "pass" and finding["severity"] != "info")
            or type(finding.get("score")) is not int
            or not 0 <= finding["score"] <= 0xFFFFFFFF
            or not isinstance(finding.get("details", {}), dict)
            or any(not isinstance(v, str) for v in finding.get("details", {}).values())
        ):
            raise PostureCommandError("invalid report finding")
    return report


def check_posture(
    *,
    policy_file: str | None = None,
    mode: str | None = None,
    southpaw_bin: str = "southpaw",
    extra_args: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> PostureReport:
    cmd = [southpaw_bin, "check", "--format", "json"]
    if policy_file:
        cmd.extend(["--policy", policy_file])
    if mode:
        cmd.extend(["--mode", mode])
    if extra_args:
        cmd.extend(extra_args)
    if "--exec" in cmd[1:]:
        raise PostureCommandError("check_posture does not accept --exec")

    proc_env: MutableMapping[str, str] = dict(os.environ)
    if env:
        proc_env.update(env)

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", check=False, env=proc_env
        )
    except (OSError, UnicodeError) as exc:
        raise PostureCommandError(f"could not run southpaw: {exc}") from exc

    # `southpaw` uses 0/1/2 for pass/warn/fail. These are expected and still return JSON.
    if result.returncode not in (0, 1, 2):
        raise PostureCommandError(
            "southpaw command failed "
            f"(exit={result.returncode}): {result.stderr.strip() or result.stdout.strip()}"
        )

    if not result.stdout.strip() and result.stderr.strip():
        raise PostureCommandError(result.stderr.strip())
    return _decode_report(result.stdout, result.returncode)


def require_posture(**kwargs: Any) -> PostureReport:
    report = check_posture(**kwargs)
    if report.get("status") == "fail":
        raise PostureFailure(report)
    return report
