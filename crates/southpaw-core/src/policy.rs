use std::{fs, net::IpAddr, path::Path};

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: String,
    #[serde(default)]
    pub identity: IdentityPolicy,
    #[serde(default)]
    pub filesystem: FilesystemPolicy,
    #[serde(default)]
    pub sandbox: SandboxPolicy,
    #[serde(default)]
    pub network: NetworkPolicy,
    #[serde(default)]
    pub severity: SeverityPolicy,
    #[serde(default)]
    pub enforcement: EnforcementPolicy,
}

impl Policy {
    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let content = fs::read_to_string(path)?;
        let ext_hint = path.extension().and_then(|s| s.to_str());
        Self::from_str(&content, ext_hint)
    }

    pub fn from_str(input: &str, format_hint: Option<&str>) -> Result<Self> {
        let hint = format_hint.map(|s| s.to_ascii_lowercase());
        let policy: Self = match hint.as_deref() {
            Some("json") => Self::from_json(input),
            Some("yaml") | Some("yml") => Self::from_yaml(input),
            Some(other) => Err(Error::InvalidPolicyFormat(other.to_string())),
            None => {
                let trimmed = input.trim_start();
                if trimmed.starts_with('{') {
                    Self::from_json(input)
                } else {
                    Self::from_yaml(input)
                }
            }
        }?;
        policy.validate()?;
        Ok(policy)
    }

    fn from_yaml(input: &str) -> Result<Self> {
        // Direct YAML struct deserialization coerces bare keys into empty
        // sections and numbers into strings. Preserve scalar types first.
        let document: serde_yaml::Value = serde_yaml::from_str(input).map_err(Error::Yaml)?;
        let sections = document
            .as_mapping()
            .ok_or_else(|| Error::InvalidPolicy("expected a mapping".into()))?;
        for (key, section) in sections {
            if let Some(name) = key.as_str() {
                if name != "version" {
                    let fields = section
                        .as_mapping()
                        .ok_or_else(|| Error::InvalidPolicy(format!("{name} must be a mapping")))?;
                    if fields.values().any(serde_yaml::Value::is_null) {
                        return Err(Error::InvalidPolicy(format!(
                            "{name} contains a null setting"
                        )));
                    }
                }
            }
        }
        serde_yaml::from_value(document).map_err(Error::Yaml)
    }

    fn from_json(input: &str) -> Result<Self> {
        // Serde structs also accept positional JSON arrays. Check object shape
        // without losing duplicate-key errors during typed deserialization.
        let policy = serde_json::from_str(input).map_err(Error::Json)?;
        let document: serde_json::Value = serde_json::from_str(input).map_err(Error::Json)?;
        let sections = document
            .as_object()
            .ok_or_else(|| Error::InvalidPolicy("expected an object".into()))?;
        if let Some(probe) = document.pointer("/network/blocked_egress_probe") {
            if !probe.is_object() {
                return Err(Error::InvalidPolicy(
                    "network.blocked_egress_probe must be an object".into(),
                ));
            }
        }
        for (name, value) in sections {
            if name != "version" && !value.is_object() {
                return Err(Error::InvalidPolicy(format!("{name} must be an object")));
            }
        }
        Ok(policy)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != "1.0" {
            return Err(Error::InvalidPolicy(format!(
                "unsupported policy version {:?} (expected 1.0)",
                self.version
            )));
        }
        if self.severity.warn_threshold == 0
            || self.severity.warn_threshold > self.severity.fail_threshold
        {
            return Err(Error::InvalidPolicy(
                "severity requires 0 < warn_threshold <= fail_threshold".into(),
            ));
        }
        if self.identity.require_non_root && self.identity.allowed_uids.contains(&0) {
            return Err(Error::InvalidPolicy(
                "identity.allowed_uids includes root while require_non_root is true".into(),
            ));
        }
        for path in &self.filesystem.allowed_writable_paths {
            if !path.starts_with('/')
                || path.contains('\0')
                || path.contains("//")
                || path.split('/').any(|part| matches!(part, "." | ".."))
            {
                return Err(Error::InvalidPolicy(format!(
                    "filesystem.allowed_writable_paths requires absolute, normalized Linux paths, got {path:?}"
                )));
            }
        }
        if !self.network.allowed_egress_hosts.is_empty() {
            return Err(Error::InvalidPolicy(
                "network.allowed_egress_hosts is unsupported; omit it or use an empty list".into(),
            ));
        }
        if self.network.metadata_probe_port == 0
            || !(1..=30_000).contains(&self.network.metadata_probe_timeout_ms)
        {
            return Err(Error::InvalidPolicy(
                "network.metadata_probe_port must be positive and metadata_probe_timeout_ms must be 1..=30000".into(),
            ));
        }
        if let Some(probe) = self.network.blocked_egress_probe {
            if probe.port == 0 || !(1..=30_000).contains(&probe.timeout_ms) {
                return Err(Error::InvalidPolicy(
                    "network.blocked_egress_probe requires a positive port and timeout_ms of 1..=30000".into(),
                ));
            }
            let ip = probe.ip.to_canonical();
            if ip.is_unspecified() || ip.is_multicast() || ip == std::net::Ipv4Addr::BROADCAST {
                return Err(Error::InvalidPolicy(
                    "network.blocked_egress_probe.ip must be a unicast address".into(),
                ));
            }
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: "1.0".to_string(),
            identity: IdentityPolicy::default(),
            filesystem: FilesystemPolicy::default(),
            sandbox: SandboxPolicy::default(),
            network: NetworkPolicy::default(),
            severity: SeverityPolicy::default(),
            enforcement: EnforcementPolicy::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdentityPolicy {
    pub require_non_root: bool,
    pub allowed_uids: Vec<u32>,
}

impl Default for IdentityPolicy {
    fn default() -> Self {
        Self {
            require_non_root: true,
            allowed_uids: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FilesystemPolicy {
    pub allowed_writable_paths: Vec<String>,
    pub deny_writable_root: bool,
}

impl Default for FilesystemPolicy {
    fn default() -> Self {
        Self {
            allowed_writable_paths: vec!["/tmp".to_string()],
            deny_writable_root: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxPolicy {
    pub require_seccomp: bool,
    pub require_lsm: bool,
    pub require_no_new_privs: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkPolicy {
    pub block_metadata: bool,
    pub metadata_probe_port: u16,
    pub metadata_probe_timeout_ms: u64,
    pub allowed_egress_hosts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocked_egress_probe: Option<TcpProbe>,
}

/// One TCP canary. No DNS resolution, retries or application payload.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TcpProbe {
    pub ip: IpAddr,
    pub port: u16,
    pub timeout_ms: u64,
}

#[derive(Debug, Serialize)]
pub struct ProbePlan {
    pub metadata: Option<TcpProbe>,
    pub blocked_egress: Option<TcpProbe>,
}

impl NetworkPolicy {
    pub fn probes(&self) -> ProbePlan {
        ProbePlan {
            metadata: self.block_metadata.then_some(TcpProbe {
                ip: IpAddr::from([169, 254, 169, 254]),
                port: self.metadata_probe_port,
                timeout_ms: self.metadata_probe_timeout_ms,
            }),
            blocked_egress: self.blocked_egress_probe,
        }
    }
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            block_metadata: false,
            metadata_probe_port: 80,
            metadata_probe_timeout_ms: 200,
            allowed_egress_hosts: Vec::new(),
            blocked_egress_probe: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SeverityPolicy {
    pub warn_threshold: u32,
    pub fail_threshold: u32,
}

impl Default for SeverityPolicy {
    fn default() -> Self {
        Self {
            warn_threshold: 5,
            fail_threshold: 10,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EnforcementPolicy {
    pub mode: RunMode,
    pub on_unknown: UnknownAction,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UnknownAction {
    #[default]
    Fail,
    Warn,
}

#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RunMode {
    Warn,
    #[default]
    Fail,
    Degraded,
}

#[cfg(test)]
mod tests {
    use super::Policy;

    #[test]
    fn rejects_unknown_keys_at_every_level() {
        for section in [
            "identity",
            "filesystem",
            "sandbox",
            "network",
            "severity",
            "enforcement",
        ] {
            let yaml = format!("version: \"1.0\"\n{section}:\n  typo: true");
            let json = format!(r#"{{"version":"1.0","{section}":{{"typo":true}}}}"#);
            for input in [yaml, json] {
                assert!(Policy::from_str(&input, None)
                    .unwrap_err()
                    .to_string()
                    .contains("typo"));
            }
        }
        assert!(Policy::from_str("version: '1.0'\nsandbx: {}", None).is_err());
    }

    #[test]
    fn unsupported_allowlists_are_policy_errors_before_collection() {
        for metadata in [true, false] {
            for mode in ["fail", "warn", "degraded"] {
                let yaml = format!(
                    "version: '1.0'\nnetwork: {{block_metadata: {metadata}, allowed_egress_hosts: [example.org]}}\nenforcement: {{mode: {mode}, on_unknown: warn}}"
                );
                let json = format!(
                    r#"{{"version":"1.0","network":{{"block_metadata":{metadata},"allowed_egress_hosts":["example.org"]}},"enforcement":{{"mode":"{mode}","on_unknown":"warn"}}}}"#
                );
                for input in [yaml, json] {
                    let err = Policy::from_str(&input, None).unwrap_err();
                    assert!(matches!(err, crate::Error::InvalidPolicy(_)));
                    assert!(err.to_string().contains("network.allowed_egress_hosts"));
                }
            }
        }

        let mut policy =
            Policy::from_str("version: '1.0'\nnetwork: {allowed_egress_hosts: []}", None).unwrap();
        policy
            .network
            .allowed_egress_hosts
            .push("example.org".into());
        assert!(matches!(
            crate::check_posture(&policy),
            Err(crate::Error::InvalidPolicy(_))
        ));
        assert!(matches!(
            crate::evaluate_linux_snapshot(&policy, crate::LinuxSnapshot::default()),
            Err(crate::Error::InvalidPolicy(_))
        ));
    }

    #[test]
    fn rejects_invalid_documents_and_inconsistent_settings() {
        for json in [
            r#"["1.0"]"#,
            r#"{"version":"1.0","sandbox":[false,false,false]}"#,
            r#"{"version":"1.0","network":{"blocked_egress_probe":["192.0.2.1",443,100]}}"#,
            r#"{"version":"1.0","network":{"blocked_egress_probe":null}}"#,
            r#"{"version":"1.0","sandbox":{"require_lsm":true,"require_lsm":false}}"#,
        ] {
            assert!(Policy::from_str(json, Some("json")).is_err(), "{json}");
        }
        for input in [
            "",
            "{}",
            "version: 1.0",
            "version: '72.0'",
            r#"{"version":"2.0"}"#,
            "version: '1.0'\nversion: '1.0'",
        ] {
            assert!(Policy::from_str(input, None).is_err(), "{input}");
        }
        for section in [
            "identity: {allowed_uids: [0]}",
            "identity: {allowed_uids: null}",
            "sandbox:",
            "network: {allowed_egress_hosts: [42]}",
            "sandbox: [true, true, false]",
            "severity: {warn_threshold: 0}",
            "severity: {fail_threshold: 3}",
            "network: {metadata_probe_port: 0}",
            "network: {metadata_probe_timeout_ms: 0}",
            "network: {metadata_probe_timeout_ms: 30001}",
            "network: {blocked_egress_probe: {ip: example.org, port: 80, timeout_ms: 100}}",
            "network: {blocked_egress_probe: {ip: 192.0.2.1, port: 0, timeout_ms: 100}}",
            "network: {blocked_egress_probe: {ip: 192.0.2.1, port: 80, timeout_ms: 0}}",
            "network: {blocked_egress_probe: {ip: 192.0.2.1, port: 80, timeout_ms: 30001}}",
            "network: {blocked_egress_probe: {ip: 192.0.2.1, port: 80, timeout_ms: 10, typo: true}}",
            "network: {blocked_egress_probe: {ip: 0.0.0.0, port: 80, timeout_ms: 100}}",
            "filesystem: {allowed_writable_paths: ['']}",
            "filesystem: {allowed_writable_paths: ['//']}",
            "filesystem: {allowed_writable_paths: ['tmp']}",
            "filesystem: {allowed_writable_paths: ['/tmp/../etc']}",
            "enforcement: {on_unknown: ignore}",
        ] {
            let yaml = format!("version: '1.0'\n{section}");
            assert!(Policy::from_str(&yaml, None).is_err(), "{yaml}");
        }
        let mut invalid = Policy::default();
        invalid.version.clear();
        assert!(crate::check_posture(&invalid).is_err());
    }

    #[test]
    fn parses_yaml_policy() {
        let input = r#"
version: "1.0"
identity:
  require_non_root: true
"#;
        let policy = Policy::from_str(input, Some("yaml")).expect("policy parses");
        assert!(policy.identity.require_non_root);
        assert_eq!(policy.version, "1.0");
    }

    #[test]
    fn parses_json_policy_and_applies_defaults() {
        let input = r#"{"version":"1.0","network":{"block_metadata":true}}"#;
        let policy = Policy::from_str(input, Some("json")).expect("policy parses");

        assert_eq!(policy.version, "1.0");
        assert!(policy.network.block_metadata);
        assert!(policy.identity.require_non_root);
        assert_eq!(policy.filesystem.allowed_writable_paths, vec!["/tmp"]);
        assert_eq!(policy.severity.warn_threshold, 5);
        assert_eq!(policy.severity.fail_threshold, 10);
    }
}
