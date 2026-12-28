use std::{path::Path, process};

pub use southpaw_core::{
    check_posture, check_posture_from_path, check_posture_from_policy_str, policy, report,
    CheckOutcome, EgressReport, Error, Finding, FindingSection, FindingSeverity, FsReport,
    IdentityReport, NetworkReport, Policy, PostureReport, PostureStatus, Result, SandboxReport,
    TcpObservation,
};

// Keep the original public variant carrying an owned report.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum StartupError {
    Core(Error),
    Failed(PostureReport),
}

impl std::fmt::Display for StartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(err) => write!(f, "{err}"),
            Self::Failed(report) => {
                write!(
                    f,
                    "southpaw failed startup checks (status={})",
                    report_status(report)
                )
            }
        }
    }
}

impl std::error::Error for StartupError {}

impl From<Error> for StartupError {
    fn from(value: Error) -> Self {
        Self::Core(value)
    }
}

pub fn check_with_policy_path(path: impl AsRef<Path>) -> Result<PostureReport> {
    check_posture_from_path(path)
}

// Keep the public error variant source-compatible with callers matching on the report.
#[allow(clippy::result_large_err)]
pub fn require_startup_posture(
    path: impl AsRef<Path>,
) -> std::result::Result<PostureReport, StartupError> {
    let report = check_posture_from_path(path)?;
    match report.status {
        PostureStatus::Fail => Err(StartupError::Failed(report)),
        _ => Ok(report),
    }
}

pub fn check_or_exit(path: impl AsRef<Path>) -> PostureReport {
    match require_startup_posture(path) {
        Ok(report) => report,
        Err(StartupError::Failed(_)) => {
            eprintln!("southpaw: startup blocked (status=fail)");
            process::exit(2);
        }
        Err(StartupError::Core(err)) => {
            eprintln!("southpaw: posture check error: {err}");
            process::exit(2);
        }
    }
}

fn report_status(report: &PostureReport) -> &'static str {
    match report.status {
        PostureStatus::Pass => "pass",
        PostureStatus::Warn => "warn",
        PostureStatus::Fail => "fail",
        PostureStatus::Degraded => "degraded",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn require_distinguishes_errors_failures_and_warnings() {
        let dir = std::env::temp_dir().join(format!("southpaw-rust-{}", process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("policy.yaml");
        assert!(matches!(
            require_startup_posture(&path),
            Err(StartupError::Core(_))
        ));
        fs::write(
            &path,
            "version: '1.0'\nnetwork: {allowed_egress_hosts: [example.org]}",
        )
        .unwrap();
        assert!(matches!(
            require_startup_posture(&path),
            Err(StartupError::Core(Error::InvalidPolicy(_)))
        ));
        let policy = "version: '1.0'\nidentity: {allowed_uids: [4294967295]}";
        fs::write(&path, policy).unwrap();
        let Err(StartupError::Failed(report)) = require_startup_posture(&path) else {
            panic!("expected a rejected report");
        };
        assert_eq!(report.status, PostureStatus::Fail);
        fs::write(&path, format!("{policy}\nenforcement: {{mode: warn}}")).unwrap();
        assert_eq!(
            require_startup_posture(path).unwrap().status,
            PostureStatus::Warn
        );
        fs::remove_dir_all(dir).unwrap();
    }
}
