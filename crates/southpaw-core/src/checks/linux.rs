#[cfg(target_os = "linux")]
use std::{
    fs, io,
    net::{SocketAddr, TcpStream},
    time::Duration,
};

use crate::{
    policy::Policy,
    report::{
        EgressReport, Finding,
        FindingSection::{Filesystem, Identity, Network, Runtime, Sandbox},
        FindingSeverity::{Fail, Warn},
        PostureReport, SandboxReport, TcpObservation,
    },
};

#[derive(Debug, Default)]
struct ProcStatusSnapshot {
    uid: Option<u32>,
    euid: Option<u32>,
    gid: Option<u32>,
    egid: Option<u32>,
    seccomp: Option<u8>,
    no_new_privs: Option<bool>,
    cap_eff: Option<u64>,
}

#[derive(Debug, Clone)]
struct MountInfo {
    mount_point: String,
    root: String,
    writable: bool,
    fs_type: String,
    source: String,
}

#[derive(Default)]
struct MountTable {
    entries: Vec<MountInfo>,
    complete: bool,
}

impl MountTable {
    // An incomplete table can still prove a violation, never a pass.
    fn allows(&self, violation: bool) -> Option<bool> {
        (violation || self.complete).then_some(!violation)
    }
}

#[derive(Default)]
pub(super) struct Evidence {
    status: Option<ProcStatusSnapshot>,
    mounts: MountTable,
    lsm: LsmEvidence,
    metadata_probe: Option<TcpObservation>,
    egress_probe: Option<TcpObservation>,
}

/// Raw input from a trusted in-process Linux collector, including Deno.
/// Missing observations stay unknown. This is not an attestation format.
#[derive(Default, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LinuxSnapshot {
    pub proc_status: Option<String>,
    #[serde(skip)]
    pub mountinfo: Vec<u8>,
    pub apparmor_enabled: Option<String>,
    pub apparmor_profile: Option<String>,
    pub selinux_enforce: Option<String>,
    pub attr_current: Option<String>,
    pub metadata_probe: Option<TcpObservation>,
    pub egress_probe: Option<TcpObservation>,
}

impl From<LinuxSnapshot> for Evidence {
    fn from(raw: LinuxSnapshot) -> Self {
        Self {
            status: raw.proc_status.as_deref().map(parse_proc_status),
            mounts: parse_mountinfo(raw.mountinfo),
            lsm: LsmEvidence {
                apparmor_enabled: raw
                    .apparmor_enabled
                    .as_deref()
                    .and_then(|v| match v.trim() {
                        "Y" | "y" | "1" => Some(true),
                        "N" | "n" | "0" => Some(false),
                        _ => None,
                    }),
                apparmor_profile: raw.apparmor_profile.map(trim_label),
                selinux_enforcing: raw.selinux_enforce.as_deref().and_then(|v| match v.trim() {
                    "1" => Some(true),
                    "0" => Some(false),
                    _ => None,
                }),
                current: raw.attr_current.map(trim_label),
            },
            metadata_probe: raw.metadata_probe,
            egress_probe: raw.egress_probe,
        }
    }
}

fn trim_label(value: String) -> String {
    value.trim_end_matches(['\0', '\n']).trim().to_owned()
}

pub fn evaluate_linux_snapshot(
    policy: &Policy,
    snapshot: LinuxSnapshot,
) -> crate::Result<PostureReport> {
    policy.validate()?;
    Ok(evaluate(policy, Some(snapshot.into())))
}

#[cfg(target_os = "linux")]
fn probe_tcp(target: crate::policy::TcpProbe) -> TcpObservation {
    let addr = SocketAddr::new(target.ip, target.port);
    let timeout = Duration::from_millis(target.timeout_ms);
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_) => TcpObservation::Connected,
        Err(err) => match err.kind() {
            io::ErrorKind::ConnectionRefused => TcpObservation::Refused,
            io::ErrorKind::PermissionDenied => TcpObservation::Denied,
            io::ErrorKind::NetworkUnreachable => TcpObservation::NetworkUnreachable,
            io::ErrorKind::TimedOut => TcpObservation::Timeout,
            _ => TcpObservation::Error,
        },
    }
}

#[cfg(target_os = "linux")]
pub(super) fn collect(policy: &Policy) -> PostureReport {
    let probes = policy.network.probes();
    let snapshot = LinuxSnapshot {
        proc_status: fs::read_to_string("/proc/self/status").ok(),
        mountinfo: fs::read("/proc/self/mountinfo").unwrap_or_default(),
        apparmor_enabled: fs::read_to_string("/sys/module/apparmor/parameters/enabled").ok(),
        apparmor_profile: fs::read_to_string("/proc/self/attr/apparmor/current").ok(),
        selinux_enforce: fs::read_to_string("/sys/fs/selinux/enforce").ok(),
        attr_current: fs::read_to_string("/proc/self/attr/current").ok(),
        metadata_probe: probes.metadata.map(probe_tcp),
        egress_probe: probes.blocked_egress.map(probe_tcp),
    };
    evaluate(policy, Some(snapshot.into()))
}

pub(super) fn evaluate(policy: &Policy, evidence: Option<Evidence>) -> PostureReport {
    let mut report = PostureReport::empty();
    let supported = evidence.is_some();
    if !supported {
        report.record(
            policy,
            None,
            Finding::new(
                "runtime.platform_unsupported",
                Runtime,
                "The runtime collector requires Linux",
                Fail,
                0,
            ),
        );
    }
    let evidence = evidence.unwrap_or_default();
    if supported && evidence.status.is_none() {
        report.record(
            policy,
            None,
            Finding::new(
                "runtime.proc_status_unavailable",
                Runtime,
                "Unable to read /proc/self/status",
                Warn,
                0,
            ),
        );
    }
    let status = evidence.status.unwrap_or_default();
    apply_identity(policy, &status, &mut report);
    apply_filesystem(policy, &evidence.mounts, &mut report);
    apply_sandbox(policy, &status, evidence.lsm, &mut report);
    apply_network(
        policy,
        evidence.metadata_probe,
        evidence.egress_probe,
        &mut report,
    );
    report.evaluate_against(policy);
    report
}

fn apply_identity(policy: &Policy, status: &ProcStatusSnapshot, report: &mut PostureReport) {
    report.identity.uid = status.uid;
    report.identity.effective_uid = status.euid;
    report.identity.gid = status.gid;
    report.identity.effective_gid = status.egid;
    report.identity.is_root = status.euid == Some(0);

    if policy.identity.require_non_root {
        report.record(
            policy,
            status.euid.map(|uid| uid != 0),
            Finding::new(
                "identity.non_root",
                Identity,
                "Process is running as root (effective UID 0)",
                Fail,
                10,
            ),
        );
    }
    let allowed = &policy.identity.allowed_uids;
    if !allowed.is_empty() {
        let mut finding = Finding::new(
            "identity.allowed_uids",
            Identity,
            "Effective UID is not in policy allowlist",
            Fail,
            9,
        );
        if let Some(uid) = status.euid {
            finding
                .details
                .insert("effective_uid".into(), uid.to_string());
            finding.details.insert(
                "allowed_uids".into(),
                allowed
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        }
        report.record(
            policy,
            status.euid.map(|uid| allowed.contains(&uid)),
            finding,
        );
    }

    let uid_match = status
        .uid
        .zip(status.euid)
        .map(|(real, effective)| real == effective);
    let gid_match = status
        .gid
        .zip(status.egid)
        .map(|(real, effective)| real == effective);
    report.identity.setuid_mismatch = uid_match == Some(false);
    report.identity.setgid_mismatch = gid_match == Some(false);
    report.record(
        policy,
        uid_match,
        Finding::new(
            "identity.setuid_mismatch",
            Identity,
            "Real UID and effective UID differ (setuid or privilege transition)",
            Warn,
            4,
        ),
    );
    report.record(
        policy,
        gid_match,
        Finding::new(
            "identity.setgid_mismatch",
            Identity,
            "Real GID and effective GID differ (setgid or privilege transition)",
            Warn,
            4,
        ),
    );

    let mut caps = Finding::new(
        "identity.capabilities_present",
        Identity,
        "Process has effective Linux capabilities",
        Warn,
        5,
    );
    if let Some(mask) = status.cap_eff {
        report.identity.effective_caps = decode_capabilities(mask);
        caps.details.insert(
            "capabilities".into(),
            report.identity.effective_caps.join(","),
        );
    }
    report.record(policy, status.cap_eff.map(|mask| mask == 0), caps);
}

fn apply_filesystem(policy: &Policy, mounts: &MountTable, report: &mut PostureReport) {
    let mut disallowed = Vec::new();
    let mut root_writable = None;
    let markers = ["docker.sock", "containerd.sock", "podman.sock", "crio.sock"];
    if !mounts.complete {
        report.record(
            policy,
            None,
            Finding::new(
                "filesystem.mountinfo_unavailable",
                Filesystem,
                "Unable to read or parse /proc/self/mountinfo",
                Fail,
                0,
            ),
        );
    }
    for mount in &mounts.entries {
        if markers.iter().any(|name| {
            [&mount.mount_point, &mount.root, &mount.source]
                .iter()
                .any(|path| path.rsplit('/').next() == Some(*name))
        }) {
            report
                .filesystem
                .suspicious_mounts
                .push(format!("{} ({})", mount.mount_point, mount.source));
        }

        if mount.mount_point == "/" {
            root_writable = Some(root_writable.unwrap_or(false) || mount.writable);
        }
        if !mount.writable {
            continue;
        }
        report
            .filesystem
            .writable_paths
            .push(mount.mount_point.clone());
        // The root mount has a separate requirement. Skip kernel pseudo-filesystems.
        if mount.mount_point == "/"
            || matches!(
                mount.fs_type.as_str(),
                "proc"
                    | "sysfs"
                    | "cgroup"
                    | "cgroup2"
                    | "mqueue"
                    | "devpts"
                    | "securityfs"
                    | "tracefs"
                    | "configfs"
                    | "pstore"
                    | "autofs"
            )
        {
            continue;
        }
        if !path_allowed_by_policy(
            &mount.mount_point,
            &policy.filesystem.allowed_writable_paths,
        ) {
            disallowed.push(format!("{} [{}]", mount.mount_point, mount.fs_type));
        }
    }

    report.filesystem.root_is_writable = root_writable == Some(true);
    if policy.filesystem.deny_writable_root {
        report.record(
            policy,
            root_writable.and_then(|rw| mounts.allows(rw)),
            Finding::new(
                "filesystem.root_writable",
                Filesystem,
                "Root filesystem mount (/) is writable",
                Fail,
                10,
            ),
        );
    }
    let mut writable = Finding::new(
        "filesystem.disallowed_writable_mounts",
        Filesystem,
        "Writable mounts exist outside the policy allowlist",
        Fail,
        5,
    );
    if !disallowed.is_empty() {
        writable
            .details
            .insert("paths".into(), disallowed.join(", "));
    }
    report.record(policy, mounts.allows(!disallowed.is_empty()), writable);
    let mut sockets = Finding::new(
        "filesystem.suspicious_host_mount",
        Filesystem,
        "Potential host-control socket mount detected",
        Fail,
        9,
    );
    if !report.filesystem.suspicious_mounts.is_empty() {
        sockets.details.insert(
            "mounts".into(),
            report.filesystem.suspicious_mounts.join(", "),
        );
    }
    report.record(
        policy,
        mounts.allows(!report.filesystem.suspicious_mounts.is_empty()),
        sockets,
    );
}

#[derive(Default)]
struct LsmEvidence {
    apparmor_enabled: Option<bool>,
    apparmor_profile: Option<String>,
    selinux_enforcing: Option<bool>,
    current: Option<String>,
}

fn apparmor_enforcing(profile: &str) -> Option<bool> {
    if profile == "unconfined" {
        return Some(false);
    }
    let (name, mode) = profile.strip_suffix(')')?.rsplit_once(" (")?;
    if name.trim().is_empty() || name == "unconfined" {
        return Some(false);
    }
    match mode {
        "enforce" => Some(true),
        "complain" | "unconfined" | "prompt" => Some(false),
        _ => None,
    }
}

fn selinux_domain(context: &str) -> Option<&str> {
    let mut parts = context.splitn(4, ':');
    let mut domain = "";
    for _ in 0..3 {
        domain = parts.next()?;
        if domain.is_empty()
            || !domain
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return None;
        }
    }
    Some(domain)
}

fn assess_lsm(evidence: LsmEvidence, sandbox: &mut SandboxReport) -> Option<bool> {
    sandbox.apparmor_enabled = evidence.apparmor_enabled;
    sandbox.selinux_enforcing = evidence.selinux_enforcing;
    // attr/current is shared by several LSMs. Only use recognizable legacy labels.
    sandbox.apparmor_profile = evidence.apparmor_profile.or_else(|| {
        evidence
            .current
            .clone()
            .filter(|v| apparmor_enforcing(v).is_some())
    });
    sandbox.selinux_context = evidence
        .current
        .filter(|v| apparmor_enforcing(v).is_none() && selinux_domain(v).is_some());

    let aa = sandbox
        .apparmor_profile
        .as_deref()
        .and_then(apparmor_enforcing);
    let domain = sandbox.selinux_context.as_deref().and_then(selinux_domain);
    let se = match (sandbox.selinux_enforcing, domain) {
        (Some(false), _) | (_, Some("unconfined_t" | "unconfined_service_t")) => Some(false),
        (Some(true), Some(_)) => Some(true),
        _ => None,
    };
    match (aa, se) {
        (Some(true), _) if sandbox.apparmor_enabled != Some(false) => Some(true),
        (_, Some(true)) => Some(true),
        (Some(false), _) | (_, Some(false)) => Some(false),
        _ => None,
    }
}

fn apply_sandbox(
    policy: &Policy,
    status: &ProcStatusSnapshot,
    lsm: LsmEvidence,
    report: &mut PostureReport,
) {
    report.sandbox.seccomp_mode = status.seccomp;
    report.sandbox.no_new_privs = status.no_new_privs;
    if policy.sandbox.require_seccomp {
        let enabled = match status.seccomp {
            Some(0) => Some(false),
            Some(1 | 2) => Some(true),
            _ => None,
        };
        report.record(
            policy,
            enabled,
            Finding::new(
                "sandbox.seccomp_required",
                Sandbox,
                "Seccomp is disabled for this process",
                Fail,
                10,
            ),
        );
    }
    if policy.sandbox.require_no_new_privs {
        report.record(
            policy,
            status.no_new_privs,
            Finding::new(
                "sandbox.no_new_privs_required",
                Sandbox,
                "no_new_privs is not set for this process",
                Fail,
                4,
            ),
        );
    }
    let enforced = assess_lsm(lsm, &mut report.sandbox);
    if policy.sandbox.require_lsm {
        report.record(
            policy,
            enforced,
            Finding::new(
                "sandbox.lsm_required",
                Sandbox,
                "No enforcing AppArmor profile or SELinux domain detected",
                Fail,
                8,
            ),
        );
    }
}

fn apply_network(
    policy: &Policy,
    probe: Option<TcpObservation>,
    egress: Option<TcpObservation>,
    report: &mut PostureReport,
) {
    use TcpObservation::*;
    if let Some(target) = policy.network.blocked_egress_probe {
        report.network.blocked_egress_probe = Some(EgressReport {
            target,
            observation: egress,
        });
        let blocked = match egress {
            Some(Connected) => Some(false),
            Some(Denied | NetworkUnreachable) => Some(true),
            // Refusal could mean the destination is reachable but the service is down.
            Some(Refused | Timeout | Error) | None => None,
        };
        let mut finding = Finding::new(
            "network.blocked_egress",
            Network,
            "TCP connection to the blocked egress target succeeded",
            Fail,
            9,
        );
        finding.details.insert("ip".into(), target.ip.to_string());
        finding
            .details
            .insert("port".into(), target.port.to_string());
        report.record(policy, blocked, finding);
    }
    if !policy.network.block_metadata {
        return;
    }

    report.network.metadata_probe_attempted = probe.is_some();
    let mut finding = Finding::new(
        "network.metadata_reachable",
        Network,
        "Cloud metadata endpoint appears reachable from this process",
        Fail,
        9,
    );
    let reachable = match probe {
        Some(Connected) => Some(true),
        // A closed metadata port is sufficient here, unlike the egress canary.
        Some(Refused | Denied | NetworkUnreachable) => Some(false),
        Some(reason @ (Timeout | Error)) => {
            finding
                .details
                .insert("error".into(), format!("{reason:?}"));
            None
        }
        None => None,
    };
    report.network.metadata_reachable = reachable;
    report.record(policy, reachable.map(|v| !v), finding);
}

fn parse_proc_status(content: &str) -> ProcStatusSnapshot {
    let mut out = ProcStatusSnapshot::default();

    for line in content.lines() {
        if let Some(value) = line.strip_prefix("Uid:") {
            (out.uid, out.euid) = parse_ids(value);
        } else if let Some(value) = line.strip_prefix("Gid:") {
            (out.gid, out.egid) = parse_ids(value);
        } else if let Some(value) = line.strip_prefix("Seccomp:") {
            out.seccomp = value.trim().parse::<u8>().ok();
        } else if let Some(value) = line.strip_prefix("NoNewPrivs:") {
            out.no_new_privs = match value.trim() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            };
        } else if let Some(value) = line.strip_prefix("CapEff:") {
            out.cap_eff = u64::from_str_radix(value.trim(), 16).ok();
        }
    }

    out
}

fn parse_ids(value: &str) -> (Option<u32>, Option<u32>) {
    let mut ids = value.split_whitespace().map(|n| n.parse().ok());
    (ids.next().flatten(), ids.next().flatten())
}

fn parse_mountinfo(input: impl AsRef<[u8]>) -> MountTable {
    let mut table = MountTable {
        entries: Vec::new(),
        complete: true,
    };
    for line in input.as_ref().split(|&byte| byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        match std::str::from_utf8(line).ok().and_then(parse_mount) {
            Some(mount) => table.entries.push(mount),
            None => table.complete = false,
        }
    }
    table.complete &= !table.entries.is_empty();
    table
}

fn parse_mount(line: &str) -> Option<MountInfo> {
    let (left, right) = line.split_once(" - ")?;
    let mut left = left.split_ascii_whitespace().skip(3);
    let root = decode_mount_field(left.next()?);
    let mount_point = decode_mount_field(left.next()?);
    let rw = is_writable_mount(left.next()?)?;
    let mut right = right.split_ascii_whitespace();
    let fs_type = right.next()?.to_string();
    let source = decode_mount_field(right.next()?);
    let super_rw = is_writable_mount(right.next()?)?;
    if !root.starts_with('/') || !mount_point.starts_with('/') {
        return None;
    }
    Some(MountInfo {
        root,
        mount_point,
        writable: rw && super_rw,
        fs_type,
        source,
    })
}

fn decode_mount_field(input: &str) -> String {
    input
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn is_writable_mount(options: &str) -> Option<bool> {
    let ro = options.split(',').any(|opt| opt == "ro");
    let rw = options.split(',').any(|opt| opt == "rw");
    (ro != rw).then_some(rw)
}

fn path_allowed_by_policy(path: &str, allowed_paths: &[String]) -> bool {
    allowed_paths
        .iter()
        .any(|base| std::path::Path::new(path).starts_with(base))
}

fn decode_capabilities(mask: u64) -> Vec<String> {
    const CAP_NAMES: [&str; 41] = [
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_DAC_READ_SEARCH",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_KILL",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_SETPCAP",
        "CAP_LINUX_IMMUTABLE",
        "CAP_NET_BIND_SERVICE",
        "CAP_NET_BROADCAST",
        "CAP_NET_ADMIN",
        "CAP_NET_RAW",
        "CAP_IPC_LOCK",
        "CAP_IPC_OWNER",
        "CAP_SYS_MODULE",
        "CAP_SYS_RAWIO",
        "CAP_SYS_CHROOT",
        "CAP_SYS_PTRACE",
        "CAP_SYS_PACCT",
        "CAP_SYS_ADMIN",
        "CAP_SYS_BOOT",
        "CAP_SYS_NICE",
        "CAP_SYS_RESOURCE",
        "CAP_SYS_TIME",
        "CAP_SYS_TTY_CONFIG",
        "CAP_MKNOD",
        "CAP_LEASE",
        "CAP_AUDIT_WRITE",
        "CAP_AUDIT_CONTROL",
        "CAP_SETFCAP",
        "CAP_MAC_OVERRIDE",
        "CAP_MAC_ADMIN",
        "CAP_SYSLOG",
        "CAP_WAKE_ALARM",
        "CAP_BLOCK_SUSPEND",
        "CAP_AUDIT_READ",
        "CAP_PERFMON",
        "CAP_BPF",
        "CAP_CHECKPOINT_RESTORE",
    ];

    (0..64)
        .filter(|i| mask & (1u64 << i) != 0)
        .map(|i| {
            CAP_NAMES
                .get(i)
                .map_or_else(|| format!("CAP_{i}"), |name| (*name).to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests;
