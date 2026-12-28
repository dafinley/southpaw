use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::Value;

fn southpaw_bin() -> &'static str {
    env!("CARGO_BIN_EXE_southpaw")
}

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("southpaw-{name}-{nanos}"));
    fs::create_dir_all(&dir).expect("temp dir created");
    dir
}

fn run(args: &[&str], cwd: &Path) -> Output {
    Command::new(southpaw_bin())
        .args(args)
        .current_dir(cwd)
        .env_remove("SOUTHPAW_POLICY")
        .env_remove("SOUTHPAW_FORMAT")
        .env_remove("SOUTHPAW_MODE")
        .output()
        .expect("southpaw command runs")
}

fn write_deterministic_fail_policy(dir: &Path) -> PathBuf {
    let path = dir.join("fail.yaml");
    // The UID sentinel cannot match a Linux user. Missing UID evidence also blocks.
    fs::write(
        &path,
        "version: '1.0'\nidentity: {allowed_uids: [4294967295]}\n",
    )
    .expect("policy written");
    path
}

fn stdout_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("stdout is valid JSON")
}

#[test]
fn invalid_policies_are_errors_even_in_warn_mode() {
    let dir = temp_dir("bad-policy");
    for (file, input, expected) in [
        (
            "bad.json",
            r#"{"version":"1.0","sandbox":{"require_secomp":true}}"#,
            "require_secomp",
        ),
        (
            "bad.yaml",
            "version: '1.0'\nsandbox:\n  require_no_new_priv: true",
            "require_no_new_priv",
        ),
        ("bad.yaml", "version: '72.0'", "unsupported policy version"),
        ("bad.yaml", "version: '1.0'\nsandbox:", "sandbox"),
        ("bad.yaml", "identity: {}", "version"),
        (
            "unsupported.yaml",
            "version: '1.0'\nnetwork: {allowed_egress_hosts: [example.org]}",
            "network.allowed_egress_hosts",
        ),
    ] {
        fs::write(dir.join(file), input).unwrap();
        let output = run(
            &[
                "check",
                "--policy",
                file,
                "--mode",
                "warn",
                "--exec",
                "never-launch",
                "--help",
            ],
            &dir,
        );
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr).contains(expected));
    }
}

#[test]
fn flags_override_all_environment_defaults() {
    let dir = temp_dir("flags");
    write_deterministic_fail_policy(&dir);
    let output = Command::new(southpaw_bin())
        .current_dir(&dir)
        .env("SOUTHPAW_POLICY", "missing.yaml")
        .env("SOUTHPAW_FORMAT", "text")
        .env("SOUTHPAW_MODE", "warn")
        .args([
            "check",
            "--policy",
            "fail.yaml",
            "--format",
            "json",
            "--mode",
            "fail",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let json = stdout_json(&output);
    assert_eq!(json["status"], "fail");
    assert!(matches!(
        json["checks"]["identity.allowed_uids"].as_str(),
        Some("fail" | "unknown")
    ));
}

#[test]
fn exec_requires_a_command() {
    let dir = temp_dir("exec-empty");
    let output = run(&["check", "--exec"], &dir);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing command"));
}

#[cfg(unix)]
#[test]
fn exec_json_is_one_record_before_child_output_or_block() {
    let dir = temp_dir("exec-json");
    write_deterministic_fail_policy(&dir);
    for (mode, code, child) in [("warn", 0, "started\n"), ("fail", 2, "")] {
        let output = run(
            &[
                "check",
                "--policy",
                "fail.yaml",
                "--mode",
                mode,
                "--json",
                "--exec",
                "/bin/echo",
                "started",
            ],
            &dir,
        );
        assert_eq!(output.status.code(), Some(code));
        let stdout = String::from_utf8(output.stdout).unwrap();
        let (line, rest) = stdout.split_once('\n').unwrap();
        let report: Value = serde_json::from_str(line).expect("one complete JSON record");
        assert_eq!(report["status"], mode);
        assert_eq!(rest, child);
    }
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn exec_preserves_child_flags_and_exit_code_without_logging_arguments() {
    let dir = temp_dir("exec-args");
    fs::rename(
        write_deterministic_fail_policy(&dir),
        dir.join("southpaw.yaml"),
    )
    .unwrap();
    for mode in ["warn", "degraded"] {
        let output = run(
            &[
                "--mode",
                mode,
                "--exec",
                "/bin/sh",
                "-c",
                r#"printf '<%s>' "$@"; exit 37"#,
                "app",
                "--help",
                "-h",
                "--version",
                "-v",
                "--exec",
                "--mode",
                "private value",
            ],
            &dir,
        );
        assert_eq!(output.status.code(), Some(37));
        assert!(output
            .stdout
            .ends_with(b"<--help><-h><--version><-v><--exec><--mode><private value>"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private value"));
    }
    let blocked = run(&["--exec", "/bin/echo", "child-started", "--version"], &dir);
    assert_eq!(blocked.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&blocked.stdout).contains("child-started"));
}

#[cfg(not(target_os = "linux"))]
#[test]
fn unsupported_platform_is_unknown_and_blocks_by_default() {
    let dir = temp_dir("platform");
    fs::write(dir.join("southpaw.yaml"), "version: '1.0'").unwrap();
    let output = run(&["check", "--json"], &dir);
    assert_eq!(output.status.code(), Some(2));
    let json = stdout_json(&output);
    assert_eq!(json["checks"]["identity.non_root"], "unknown");
    assert_eq!(json["checks"]["runtime.platform_unsupported"], "unknown");
    let text = run(&["check"], &dir);
    assert!(!String::from_utf8_lossy(&text.stdout).contains("  ok"));
}

#[test]
fn help_and_version_succeed() {
    let dir = temp_dir("help-version");

    let help = run(&["--help"], &dir);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stderr).contains("southpaw CLI"));

    let version = run(&["--version"], &dir);
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        concat!("southpaw ", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn missing_policy_and_invalid_options_fail() {
    let dir = temp_dir("invalid-options");

    let missing = run(&["check", "--policy", "missing.yaml"], &dir);
    assert_eq!(missing.status.code(), Some(2));

    let bad_format = run(&["check", "--format", "xml"], &dir);
    assert_eq!(bad_format.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_format.stderr).contains("unsupported format"));

    let bad_mode = run(&["check", "--mode", "observe"], &dir);
    assert_eq!(bad_mode.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_mode.stderr).contains("unsupported mode"));
}

#[test]
fn json_output_and_exit_codes_cover_fail_and_warn() {
    let dir = temp_dir("json-exit");
    let policy = write_deterministic_fail_policy(&dir);

    let fail = run(
        &[
            "check",
            "--policy",
            policy.to_str().expect("utf8 path"),
            "--format",
            "json",
        ],
        &dir,
    );
    assert_eq!(fail.status.code(), Some(2));
    let fail_json = stdout_json(&fail);
    assert_eq!(fail_json["status"], "fail");
    let finding_ids: Vec<&str> = fail_json["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .filter_map(|finding| finding["id"].as_str())
        .collect();
    assert!(
        finding_ids.contains(&"identity.allowed_uids")
            || finding_ids.contains(&"identity.allowed_uids_unknown")
    );

    let warn = run(
        &[
            "check",
            "--policy",
            policy.to_str().expect("utf8 path"),
            "--mode",
            "warn",
            "--format",
            "json",
        ],
        &dir,
    );
    assert_eq!(warn.status.code(), Some(1));
    let warn_json = stdout_json(&warn);
    assert_eq!(warn_json["status"], "warn");
}

#[test]
fn env_defaults_are_used_when_flags_are_absent() {
    let dir = temp_dir("env-defaults");
    let policy = write_deterministic_fail_policy(&dir);

    let output = Command::new(southpaw_bin())
        .arg("check")
        .current_dir(&dir)
        .env("SOUTHPAW_POLICY", &policy)
        .env("SOUTHPAW_FORMAT", "json")
        .env("SOUTHPAW_MODE", "warn")
        .output()
        .expect("southpaw command runs");

    assert_eq!(output.status.code(), Some(1));
    let json = stdout_json(&output);
    assert_eq!(json["status"], "warn");
}

#[test]
fn init_supports_templates_and_refuses_overwrite() {
    let dir = temp_dir("init-template");

    let created = run(&["init", "--template", "minimal"], &dir);
    assert!(created.status.success());
    let policy = fs::read_to_string(dir.join("southpaw.yaml")).expect("policy exists");
    assert!(policy.contains("require_non_root: true"));
    assert!(policy.contains("require_lsm: false"));

    let overwrite = run(&["init", "--template", "go-runtime"], &dir);
    assert_eq!(overwrite.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&overwrite.stderr).contains("already exists"));
}
