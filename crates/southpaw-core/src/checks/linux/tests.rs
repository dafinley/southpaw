use super::*;
use crate::{CheckOutcome, PostureStatus};

fn policy_from_yaml(input: &str) -> Policy {
    Policy::from_str(&format!("version: '1.0'\n{input}"), Some("yaml")).expect("policy parses")
}

fn finding_ids(report: &PostureReport) -> Vec<&str> {
    report.findings.iter().map(|f| f.id.as_str()).collect()
}

fn clean() -> Evidence {
    Evidence {
        status: Some(parse_proc_status("Uid: 1000 1000 1000 1000\nGid: 1000 1000 1000 1000\nCapEff: 0\nNoNewPrivs: 1\nSeccomp: 2")),
        mounts: parse_mountinfo("1 0 8:1 / / ro - overlay overlay rw"),
        ..Default::default()
    }
}

#[test]
fn required_controls_block_independently_of_score() {
    let policy = policy_from_yaml(
        "sandbox: {require_seccomp: true, require_no_new_privs: true}\nseverity: {fail_threshold: 100}\nenforcement: {on_unknown: warn}"
    );
    let pass = evaluate(&policy, Some(clean()));
    assert_eq!(pass.status, PostureStatus::Pass);
    assert!(pass.checks.values().all(|v| *v == CheckOutcome::Pass));
    assert!(!pass.checks.contains_key("sandbox.lsm_required"));
    assert!(!pass.checks.contains_key("network.metadata_reachable"));
    for id in [
        "identity.non_root",
        "sandbox.seccomp_required",
        "sandbox.no_new_privs_required",
        "filesystem.root_writable",
        "filesystem.disallowed_writable_mounts",
        "filesystem.suspicious_host_mount",
    ] {
        let mut evidence = clean();
        let status = evidence.status.as_mut().unwrap();
        match id {
            "identity.non_root" => status.euid = Some(0),
            "sandbox.seccomp_required" => status.seccomp = Some(0),
            "sandbox.no_new_privs_required" => status.no_new_privs = Some(false),
            "filesystem.root_writable" => evidence.mounts.entries[0].writable = true,
            "filesystem.disallowed_writable_mounts" => evidence.mounts = parse_mountinfo(
                "1 0 8:1 / / ro - overlay overlay rw\n2 1 0:1 / /tmpx rw - tmpfs tmpfs rw"),
            _ => evidence.mounts = parse_mountinfo(
                "1 0 8:1 / / ro - overlay overlay rw\n2 1 0:1 /docker.sock /tmp/control rw - tmpfs tmpfs rw"),
        }
        let report = evaluate(&policy, Some(evidence));
        assert_eq!(report.checks[id], CheckOutcome::Fail);
        assert_eq!(report.status, PostureStatus::Fail, "{id}");
    }
}

#[test]
fn unavailable_and_malformed_sources_cannot_pass() {
    let policy = policy_from_yaml(
        "identity: {allowed_uids: [1000]}\nsandbox: {require_seccomp: true, require_no_new_privs: true, require_lsm: true}"
    );
    for evidence in [
        None,
        Some(Evidence::default()),
        Some(Evidence {
            status: Some(parse_proc_status(
                "Uid: 1000 x 1000 1000\nNoNewPrivs: ?\nSeccomp: 9",
            )),
            mounts: parse_mountinfo("1 0 8:1 / / ro - overlay overlay rw\ninvalid"),
            ..Default::default()
        }),
    ] {
        let report = evaluate(&policy, evidence);
        assert_eq!(report.status, PostureStatus::Fail);
        for id in [
            "identity.non_root",
            "identity.allowed_uids",
            "sandbox.seccomp_required",
            "sandbox.no_new_privs_required",
            "sandbox.lsm_required",
            "filesystem.root_writable",
            "filesystem.suspicious_host_mount",
            "filesystem.disallowed_writable_mounts",
        ] {
            assert_eq!(report.checks[id], CheckOutcome::Unknown, "{id}");
        }
        assert!(finding_ids(&report).contains(&"identity.allowed_uids_unknown"));
    }
    let mut policy = Policy::default();
    for missing in ["uid", "root"] {
        let mut evidence = clean();
        if missing == "uid" {
            evidence.status.as_mut().unwrap().euid = None;
        } else {
            evidence.mounts = parse_mountinfo("1 0 8:1 / /tmp rw - tmpfs tmpfs rw");
        }
        assert_eq!(
            evaluate(&policy, Some(evidence)).status,
            PostureStatus::Fail
        );
    }
    policy.enforcement.on_unknown = crate::policy::UnknownAction::Warn;
    assert_eq!(evaluate(&policy, None).status, PostureStatus::Warn);
    assert_eq!(
        evaluate(&policy, Some(Evidence::default())).status,
        PostureStatus::Warn
    );
}

#[test]
fn lsm_checks_process_profiles_and_enforcement_separately() {
    use CheckOutcome::{Fail as Failed, Pass, Unknown};
    let policy = policy_from_yaml("sandbox: {require_lsm: true}");
    for (attr, se, expected) in [
        ("docker-default (enforce)", None, Pass),
        ("docker-default (complain)", None, Failed),
        ("unconfined", None, Failed),
        ("unconfined (enforce)", None, Failed),
        ("some-profile", None, Unknown),
        ("system_u:system_r:container_t:s0:c1,c2", Some(true), Pass),
        ("system_u:system_r:container_t:s0", Some(false), Failed),
        ("system_u:system_r:container_t:s0", None, Unknown),
        ("user_u:user_r:unconfined_t:s0", Some(true), Failed),
        (
            "system_u:system_r:unconfined_service_t:s0",
            Some(true),
            Failed,
        ),
        ("", Some(true), Unknown),
        ("garbage", Some(true), Unknown),
    ] {
        let mut evidence = clean();
        evidence.lsm.current = Some(attr.into());
        evidence.lsm.selinux_enforcing = se;
        let report = evaluate(&policy, Some(evidence));
        assert_eq!(report.checks["sandbox.lsm_required"], expected, "{attr}");
        assert_eq!(report.status == PostureStatus::Pass, expected == Pass);
    }
    let mut evidence = clean();
    evidence.lsm.apparmor_profile = Some("service (complain)".into());
    evidence.lsm.current = Some("system_u:system_r:container_t:s0".into());
    evidence.lsm.selinux_enforcing = Some(true);
    assert_eq!(
        evaluate(&policy, Some(evidence)).status,
        PostureStatus::Pass
    );
}

#[test]
fn metadata_observations_do_not_turn_inconclusive_errors_into_a_pass() {
    let policy = policy_from_yaml("network: {block_metadata: true}");
    for (result, expected, reachable) in [
        (TcpObservation::Connected, CheckOutcome::Fail, Some(true)),
        (TcpObservation::Refused, CheckOutcome::Pass, Some(false)),
        (TcpObservation::Denied, CheckOutcome::Pass, Some(false)),
        (
            TcpObservation::NetworkUnreachable,
            CheckOutcome::Pass,
            Some(false),
        ),
        (TcpObservation::Timeout, CheckOutcome::Unknown, None),
        (TcpObservation::Error, CheckOutcome::Unknown, None),
    ] {
        let mut evidence = clean();
        evidence.metadata_probe = Some(result);
        let report = evaluate(&policy, Some(evidence));
        assert!(report.network.metadata_probe_attempted);
        assert_eq!(report.network.metadata_reachable, reachable);
        assert_eq!(report.checks["network.metadata_reachable"], expected);
        assert_eq!(
            report.status == PostureStatus::Pass,
            expected == CheckOutcome::Pass
        );
    }
    let missing = evaluate(&policy, Some(clean()));
    assert_eq!(missing.status, PostureStatus::Fail);
    assert_eq!(
        missing.checks["network.metadata_reachable"],
        CheckOutcome::Unknown
    );
    assert!(!missing.network.metadata_probe_attempted);
    assert_eq!(missing.network.metadata_reachable, None);
}

#[test]
fn blocked_egress_is_independent_of_metadata_and_scores() {
    use TcpObservation::*;
    let mut policy = policy_from_yaml(
        "network: {blocked_egress_probe: {ip: '2001:db8::1', port: 443, timeout_ms: 300}}\nseverity: {fail_threshold: 100}"
    );
    for metadata in [false, true] {
        policy.network.block_metadata = metadata;
        let plan = policy.network.probes();
        assert_eq!(plan.metadata.is_some(), metadata);
        assert_eq!(plan.blocked_egress.unwrap().port, 443);
        for (observation, outcome) in [
            (Some(Connected), CheckOutcome::Fail),
            (Some(Denied), CheckOutcome::Pass),
            (Some(NetworkUnreachable), CheckOutcome::Pass),
            (Some(Refused), CheckOutcome::Unknown),
            (Some(Timeout), CheckOutcome::Unknown),
            (Some(Error), CheckOutcome::Unknown),
            (None, CheckOutcome::Unknown),
        ] {
            let mut evidence = clean();
            evidence.metadata_probe = metadata.then_some(Refused);
            evidence.egress_probe = observation;
            let report = evaluate(&policy, Some(evidence));
            assert_eq!(report.network.metadata_probe_attempted, metadata);
            assert_eq!(report.checks["network.blocked_egress"], outcome);
            assert_eq!(
                report.network.blocked_egress_probe.unwrap().observation,
                observation
            );
            assert_eq!(
                report.status == PostureStatus::Fail,
                outcome != CheckOutcome::Pass
            );
        }
    }
}

#[test]
fn snapshot_parser_preserves_raw_evidence_and_absent_permissions() {
    let policy = policy_from_yaml("sandbox: {require_lsm: true}\nenforcement: {on_unknown: warn}");
    let missing = evaluate_linux_snapshot(&policy, LinuxSnapshot::default()).unwrap();
    assert_eq!(missing.status, PostureStatus::Warn);
    assert_eq!(missing.checks["identity.non_root"], CheckOutcome::Unknown);
    assert!(!missing.checks.contains_key("runtime.platform_unsupported"));
    let snapshot = LinuxSnapshot {
        proc_status: Some("Uid: 42 42\nGid: 42 42\nCapEff: 0".into()),
        mountinfo: b"1 0 8:1 / / ro - overlay overlay rw".to_vec(),
        apparmor_enabled: Some("Y\n".into()),
        apparmor_profile: Some("service (enforce)\n".into()),
        ..Default::default()
    };
    let report = evaluate_linux_snapshot(&policy, snapshot).unwrap();
    assert_eq!(report.status, PostureStatus::Pass);
    assert_eq!(report.identity.effective_uid, Some(42));
    assert_eq!(report.sandbox.apparmor_enabled, Some(true));
    assert!(report.network.blocked_egress_probe.is_none());
    assert!(!report.checks.contains_key("network.blocked_egress"));
}

#[cfg(target_os = "linux")]
#[test]
fn native_probe_detects_a_local_listener() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let target = crate::policy::TcpProbe {
        ip: addr.ip(),
        port: addr.port(),
        timeout_ms: 500,
    };
    assert_eq!(probe_tcp(target), TcpObservation::Connected);
}

#[test]
fn parses_proc_status_identity_sandbox_and_caps() {
    let snapshot = parse_proc_status(
        r#"
Name: southpaw
Uid:	1000	1001	1000	1000
Gid:	2000	2001	2000	2000
CapEff:	0000000000000400
NoNewPrivs:	1
Seccomp:	2
"#,
    );

    assert_eq!(snapshot.uid, Some(1000));
    assert_eq!(snapshot.euid, Some(1001));
    assert_eq!(snapshot.gid, Some(2000));
    assert_eq!(snapshot.egid, Some(2001));
    assert_eq!(snapshot.cap_eff, Some(0x400));
    assert_eq!(snapshot.no_new_privs, Some(true));
    assert_eq!(snapshot.seccomp, Some(2));
    assert_eq!(
        decode_capabilities(snapshot.cap_eff.unwrap()),
        vec!["CAP_NET_BIND_SERVICE".to_string()]
    );
}

#[test]
fn mountinfo_decodes_escaped_paths_and_writable_state() {
    let mounts =
        parse_mountinfo("36 25 0:32 / /tmp/my\\040cache rw,relatime - tmpfs tmpfs rw,size=1024k\n");
    assert!(mounts.complete);

    assert_eq!(mounts.entries.len(), 1);
    assert_eq!(mounts.entries[0].mount_point, "/tmp/my cache");
    assert_eq!(mounts.entries[0].fs_type, "tmpfs");
    assert!(mounts.entries[0].writable);
}

#[test]
fn path_allowlist_respects_boundaries() {
    let allowed = vec!["/tmp".to_string()];

    assert!(path_allowed_by_policy("/tmp", &allowed));
    assert!(path_allowed_by_policy("/tmp/cache", &allowed));
    assert!(!path_allowed_by_policy("/tmpx", &allowed));
}

#[test]
fn partial_mountinfo_preserves_confirmed_violations() {
    let policy = policy_from_yaml("enforcement: {on_unknown: warn}");
    let mut evidence = clean();
    evidence.mounts = parse_mountinfo(
        b"1 0 8:1 / / rw - ext4 /dev/root rw\n\xff\n\
          3 1 0:22 /docker.sock /tmp/control ro - tmpfs tmpfs rw\n",
    );
    let report = evaluate(&policy, Some(evidence));
    assert_eq!(report.status, PostureStatus::Fail);
    assert_eq!(
        report.checks["filesystem.root_writable"],
        CheckOutcome::Fail
    );
    assert_eq!(
        report.checks["filesystem.suspicious_host_mount"],
        CheckOutcome::Fail
    );
    assert_eq!(
        report.checks["filesystem.disallowed_writable_mounts"],
        CheckOutcome::Unknown
    );
}

#[test]
fn filesystem_flags_writable_root_and_disallowed_mounts() {
    let policy = policy_from_yaml(
        r#"
filesystem:
  allowed_writable_paths:
    - /tmp
  deny_writable_root: true
"#,
    );
    let mounts = parse_mountinfo(
        "1 0 8:1 / / rw,relatime - ext4 /dev/root rw\n\
         2 1 0:32 / /tmp rw,relatime - tmpfs tmpfs rw\n\
         3 1 0:33 / /var/lib/app rw,relatime - tmpfs tmpfs rw\n",
    );
    assert!(mounts.complete);
    let mut report = PostureReport::empty();

    apply_filesystem(&policy, &mounts, &mut report);

    assert!(report.filesystem.root_is_writable);
    assert!(finding_ids(&report).contains(&"filesystem.root_writable"));
    assert!(finding_ids(&report).contains(&"filesystem.disallowed_writable_mounts"));
}

#[test]
fn filesystem_detects_readonly_host_socket_mounts() {
    let policy = policy_from_yaml(
        r#"
filesystem:
  allowed_writable_paths:
    - /tmp
  deny_writable_root: true
"#,
    );
    let mounts = parse_mountinfo(
        "4 1 0:44 /docker.sock /var/run/docker.sock ro,relatime - bind /var/run/docker.sock ro\n",
    );
    assert!(mounts.complete);
    let mut report = PostureReport::empty();

    apply_filesystem(&policy, &mounts, &mut report);

    assert!(report
        .filesystem
        .suspicious_mounts
        .iter()
        .any(|mount| mount.contains("docker.sock")));
    assert!(finding_ids(&report).contains(&"filesystem.suspicious_host_mount"));
}
