use crate::{policy::Policy, report::PostureReport, Result};

mod linux;

pub fn collect(policy: &Policy) -> Result<PostureReport> {
    #[cfg(target_os = "linux")]
    let report = linux::collect(policy);
    #[cfg(not(target_os = "linux"))]
    let report = linux::evaluate(policy, None);
    Ok(report)
}
