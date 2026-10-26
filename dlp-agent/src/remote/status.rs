//! Metadata-only operational status. Stale telemetry is never readiness.
use super::{
    platform::Observation, ActivationTrigger, AdmissionMode, RemoteMode, RemotePolicy, RemoteScope,
    UnknownAction,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const STATUS_FILE: &str = "remote-status.json";
pub const MANAGED_FILE: &str = "remote-managed.json";
pub const NETWORK_SCOPE: &str = "remote-guard-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub schema: u32,
    pub updated_at_ms: u64,
    pub service_pid: u32,
    pub mode: RemoteMode,
    #[serde(default)]
    pub admission: AdmissionMode,
    #[serde(default)]
    pub trigger: ActivationTrigger,
    #[serde(default)]
    pub session_detection_complete: bool,
    #[serde(default)]
    pub session_sources: Vec<super::sessions::SourceStatus>,
    #[serde(default)]
    pub session_source_count: usize,
    #[serde(default)]
    pub session_sources_truncated: bool,
    #[serde(default)]
    pub native_rdp_active_sessions: Vec<u32>,
    #[serde(default)]
    pub scope: RemoteScope,
    #[serde(default)]
    pub unknown_action: UnknownAction,
    #[serde(default)]
    pub driver_protocol: Option<u32>,
    #[serde(default)]
    pub enumerated_local_volumes: usize,
    #[serde(default)]
    pub supported_local_volumes: usize,
    #[serde(default)]
    pub volume_inventory_errors: Vec<String>,
    #[serde(default)]
    pub network_share_coverage_verified: bool,
    /// The exact policy evaluated for this report, without exposing its paths.
    /// Missing on older reports; those cannot establish current readiness.
    pub policy_sha256: Option<String>,
    pub generation: u64,
    pub network_filters: usize,
    /// False means the count is not a verified current WFP inventory.
    #[serde(default)]
    pub network_state_verified: bool,
    /// Requested owned filters installed, or their verified removal when the
    /// policy allows connections. Does not imply a capture-safety guarantee.
    #[serde(default)]
    pub network_policy_applied: bool,
    #[serde(default)]
    pub sensitive_read_controls_applied: bool,
    /// Protocol-3 identities also cover identified remote hosts running as a
    /// service. This never asserts coverage of arbitrary delegated brokers.
    #[serde(default)]
    pub service_read_controls_applied: bool,
    pub driver_applied: bool,
    pub volumes_attached: bool,
    pub configured_controls_applied: bool,
    pub restricted_sessions: Vec<u32>,
    #[serde(default)]
    pub restricted_processes: Vec<u32>,
    pub observed_tools: usize,
    pub inaccessible_processes: u32,
    #[serde(default)]
    pub identity_pending: u32,
    /// PID/session enumeration and queued supplemental identity work finished.
    /// Inaccessible processes are counted separately and are not covered by
    /// this claim; even true is not universal tool detection.
    #[serde(default)]
    pub detection_inventory_complete: bool,
    #[serde(default)]
    pub detection_basis: String,
    /// Enumeration completed, not proof that every protected process was
    /// inspectable or that arbitrary screen-capture code is absent.
    pub inventory_completed: bool,
    pub remote_admission_supported: bool,
    pub universal_custom_tool_protection: bool,
    pub arbitrary_viewer_capture_protection: bool,
    pub last_error: Option<String>,
    pub note: String,
}

impl Status {
    pub fn new(mode: RemoteMode) -> Self {
        Self { schema: 3, updated_at_ms: now_ms(), service_pid: std::process::id(), mode, policy_sha256: None,
            admission: AdmissionMode::DenyConfiguredTools,
            trigger: ActivationTrigger::RunningHost, session_detection_complete: false, session_sources: Vec::new(), session_source_count: 0, session_sources_truncated: false, native_rdp_active_sessions: Vec::new(),
            scope: RemoteScope::SelectedDirectories, unknown_action: UnknownAction::Block, driver_protocol: None,
            enumerated_local_volumes: 0, supported_local_volumes: 0, volume_inventory_errors: Vec::new(), network_share_coverage_verified: false,
            generation: 0, network_filters: 0, driver_applied: false, volumes_attached: false,
            network_state_verified: false, network_policy_applied: false, sensitive_read_controls_applied: false, service_read_controls_applied: false,
            configured_controls_applied: false, restricted_sessions: Vec::new(), observed_tools: 0,
            restricted_processes: Vec::new(), inaccessible_processes: 0, identity_pending: 0, detection_inventory_complete: false,
            detection_basis: "running_remote_host_or_windows_remote_session".into(),
            inventory_completed: false, remote_admission_supported: false,
            universal_custom_tool_protection: false, arbitrary_viewer_capture_protection: false,
            last_error: None,
            note: "Existing EDM/IDM/ML decisions restrict fresh sensitive-file reads in observed desktops and identified remote host processes, including service hosts. Network blocking is optional. A running host can restrict the local user even without a connected peer. WTS events refresh native session evidence; process observation is polled and has a startup race. Applied read controls describe the observed snapshot, not complete remote-tool detection. Detection inventory completion covers enumeration and queued identity work; inaccessible processes are counted separately and can conceal a host. Pending supplemental identities can delay renamed-host detection without keeping configured network connections blocked. All-files readiness covers enumerated local volumes; network shares and arbitrary service brokers are not verified. Unknown audit leaves classification unresolved. Existing handles, displayed content, clipboard, and arbitrary capture are not revoked or secured by this file-read feature.".into() }
    }
    pub fn observe(&mut self, observation: &Observation) {
        self.native_rdp_active_sessions = observation
            .sessions
            .iter()
            .filter(|s| {
                s.protocol == Some(2)
                    && s.connection_state == super::platform::SessionConnectionState::Active
            })
            .map(|s| s.session_id)
            .collect();
        self.observed_tools = observation.tools.len();
        self.inaccessible_processes = observation.inaccessible_processes;
        self.identity_pending = observation.identity_pending;
        self.inventory_completed =
            observation.session_enumeration_complete && observation.process_enumeration_complete;
        self.detection_inventory_complete = self.inventory_completed && self.identity_pending == 0;
    }
    pub fn fail(&mut self, error: impl ToString) {
        self.configured_controls_applied = false;
        self.network_policy_applied = false;
        self.sensitive_read_controls_applied = false;
        self.service_read_controls_applied = false;
        self.last_error = Some(error.to_string());
    }
    fn normalize_readiness(&mut self) {
        // Reports written by older schema-2 services do not contain the new
        // evidence fields. Missing fields must not preserve an old aggregate
        // readiness claim. Never promote a false component or infer detection
        // completeness from a zero default count.
        self.detection_inventory_complete &= self.inventory_completed && self.identity_pending == 0;
        let service_capable = self
            .driver_protocol
            .is_some_and(|protocol| protocol >= super::wire::PROTOCOL_V3);
        self.service_read_controls_applied &= service_capable && self.mode == RemoteMode::Enforce;
        self.configured_controls_applied &= self.mode == RemoteMode::Enforce
            && service_capable
            && self.service_read_controls_applied
            && self.sensitive_read_controls_applied
            && self.network_policy_applied
            && self.detection_inventory_complete
            && (self.trigger != ActivationTrigger::ActiveSession
                || self.session_detection_complete);
        // A detection gap is not a failed installation of observed read or
        // network controls; retain those independent component reports.
    }
    pub fn write(&mut self, dir: &std::path::Path) -> anyhow::Result<()> {
        self.updated_at_ms = now_ms();
        crate::atomicfile::write_atomic(&dir.join(STATUS_FILE), &serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

pub fn policy_sha256(policy: &RemotePolicy) -> anyhow::Result<String> {
    policy.validate().map_err(anyhow::Error::msg)?;
    Ok(format!("{:x}", Sha256::digest(serde_json::to_vec(policy)?)))
}

pub fn report(dir: &std::path::Path, policy: &RemotePolicy) -> anyhow::Result<serde_json::Value> {
    let expected_policy = policy_sha256(policy)?;
    let path = dir.join(STATUS_FILE);
    if !path.exists() {
        return Ok(
            serde_json::json!({"status":"not_reported", "configured_controls_applied":false,
            "fresh":false,"policy_current":false,
            "remote_admission_supported":false,"note":"No service report. This is not proof of protection."}),
        );
    }
    use std::io::Read;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(65537)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= 65536, "remote status exceeds size limit");
    let mut status: Status = serde_json::from_slice(&bytes)?;
    let fresh = (status.schema == 3
        || (status.schema == 2 && policy.trigger == ActivationTrigger::RunningHost))
        && now_ms()
            .checked_sub(status.updated_at_ms)
            .is_some_and(|age| age < u64::from(policy.lease_ms));
    let policy_current = status.policy_sha256.as_deref() == Some(expected_policy.as_str());
    if !fresh {
        status.fail("service status is stale or has an unsupported schema; readiness is unknown");
    } else if !policy_current {
        status.fail("service status does not match the current policy; readiness is unknown until that policy is applied");
    }
    status.normalize_readiness();
    let mut out = serde_json::to_value(status)?;
    out["fresh"] = fresh.into();
    out["policy_current"] = policy_current.into();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ready_status(policy: &RemotePolicy) -> Status {
        let mut status = Status::new(policy.mode);
        status.admission = policy.admission;
        status.trigger = policy.trigger;
        status.scope = policy.scope;
        status.unknown_action = policy.unknown_action;
        status.policy_sha256 = Some(policy_sha256(policy).unwrap());
        status.driver_protocol = Some(super::super::wire::PROTOCOL_V3);
        status.driver_applied = true;
        status.volumes_attached = true;
        status.network_state_verified = true;
        status.network_policy_applied = true;
        status.sensitive_read_controls_applied = true;
        status.service_read_controls_applied = true;
        status.inventory_completed = true;
        status.detection_inventory_complete = true;
        status.configured_controls_applied = true;
        status
    }
    #[test]
    fn control_failures_never_preserve_ready_or_claim_capture_safety() {
        let mut s = Status::new(RemoteMode::Enforce);
        s.configured_controls_applied = true;
        s.sensitive_read_controls_applied = true;
        s.service_read_controls_applied = true;
        s.network_policy_applied = true;
        s.fail("driver disconnected");
        assert!(!s.configured_controls_applied);
        assert!(!s.sensitive_read_controls_applied && !s.network_policy_applied);
        assert!(!s.service_read_controls_applied);
        assert!(
            !s.remote_admission_supported
                && !s.universal_custom_tool_protection
                && !s.arbitrary_viewer_capture_protection
        );
    }

    #[test]
    fn pending_identity_work_is_not_a_complete_detection_inventory() {
        let mut s = Status::new(RemoteMode::Enforce);
        let mut observation = Observation {
            session_enumeration_complete: true,
            process_enumeration_complete: true,
            identity_pending: 3,
            ..Default::default()
        };
        s.observe(&observation);
        assert!(s.inventory_completed);
        assert!(!s.detection_inventory_complete);
        assert_eq!(s.identity_pending, 3);
        observation.identity_pending = 0;
        observation.inaccessible_processes = 2;
        s.observe(&observation);
        assert!(s.detection_inventory_complete);
        assert_eq!(
            s.inaccessible_processes, 2,
            "inaccessible processes remain separate from completed queued identity work"
        );
        assert!(!s.universal_custom_tool_protection);
    }

    #[test]
    fn allowed_connections_report_read_controls_with_zero_filters_without_capture_claims() {
        let dir = std::env::temp_dir().join(format!(
            "dlp-remote-allow-status-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let mut policy = RemotePolicy {
            mode: RemoteMode::Enforce,
            admission: AdmissionMode::AllowConnections,
            scope: RemoteScope::AllSupportedFiles,
            tool_paths: vec![r"C:\Tools\remote.exe".into()],
            ..Default::default()
        };
        let mut status = ready_status(&policy);
        status.write(&dir).unwrap();
        let ready = report(&dir, &policy).unwrap();
        assert_eq!(ready["admission"], "allow_connections");
        assert_eq!(ready["network_filters"], 0);
        assert_eq!(ready["network_state_verified"], true);
        assert_eq!(ready["sensitive_read_controls_applied"], true);
        assert_eq!(ready["configured_controls_applied"], true);
        assert_eq!(ready["remote_admission_supported"], false);
        policy.admission = AdmissionMode::DenyConfiguredTools;
        let pending = report(&dir, &policy).unwrap();
        assert_eq!(pending["policy_current"], false);
        assert_eq!(pending["sensitive_read_controls_applied"], false);
        assert_eq!(pending["network_policy_applied"], false);
        std::fs::remove_file(dir.join(STATUS_FILE)).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn policy_changes_and_legacy_reports_cannot_reuse_recent_readiness() {
        let dir = std::env::temp_dir().join(format!(
            "dlp-remote-status-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let policy = RemotePolicy {
            mode: RemoteMode::Enforce,
            protected_paths: vec![r"C:\Canary".into()],
            tool_paths: vec![r"C:\Tools\remote.exe".into()],
            ..Default::default()
        };
        let mut status = ready_status(&policy);
        status.write(&dir).unwrap();
        let current = report(&dir, &policy).unwrap();
        assert_eq!(current["configured_controls_applied"], true);
        assert_eq!(current["policy_current"], true);

        let mut changed = policy.clone();
        changed.protected_paths.push(r"D:\NewData".into());
        let pending = report(&dir, &changed).unwrap();
        assert_eq!(pending["fresh"], true);
        assert_eq!(pending["policy_current"], false);
        assert_eq!(pending["configured_controls_applied"], false);
        assert!(pending["last_error"]
            .as_str()
            .unwrap()
            .contains("current policy"));

        let mut legacy = serde_json::to_value(&status).unwrap();
        legacy.as_object_mut().unwrap().remove("policy_sha256");
        std::fs::write(dir.join(STATUS_FILE), serde_json::to_vec(&legacy).unwrap()).unwrap();
        let missing_identity = report(&dir, &policy).unwrap();
        assert_eq!(missing_identity["fresh"], true);
        assert_eq!(missing_identity["policy_current"], false);
        assert_eq!(missing_identity["configured_controls_applied"], false);

        std::fs::remove_file(dir.join(STATUS_FILE)).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn report_downgrades_legacy_and_partial_readiness_without_erasing_installed_controls() {
        let dir = std::env::temp_dir().join(format!(
            "dlp-remote-normalize-status-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir(&dir).unwrap();
        let policy = RemotePolicy {
            mode: RemoteMode::Enforce,
            admission: AdmissionMode::AllowConnections,
            scope: RemoteScope::AllSupportedFiles,
            tool_paths: vec![r"C:\Tools\remote.exe".into()],
            ..Default::default()
        };
        let status = ready_status(&policy);
        let baseline = serde_json::to_value(&status).unwrap();
        let check = |input: &serde_json::Value| {
            std::fs::write(dir.join(STATUS_FILE), serde_json::to_vec(input).unwrap()).unwrap();
            let result = report(&dir, &policy).unwrap();
            assert_eq!(result["fresh"], true);
            assert_eq!(result["policy_current"], true);
            assert_eq!(result["configured_controls_applied"], false);
            assert_eq!(result["network_state_verified"], true);
            assert_eq!(result["network_policy_applied"], true);
            assert_eq!(result["sensitive_read_controls_applied"], true);
            result
        };
        for missing in [
            "service_read_controls_applied",
            "detection_inventory_complete",
            "driver_protocol",
        ] {
            let mut legacy = baseline.clone();
            legacy.as_object_mut().unwrap().remove(missing);
            check(&legacy);
        }
        for protocol in [serde_json::Value::Null, 1.into(), 2.into()] {
            let mut old_driver = baseline.clone();
            old_driver["driver_protocol"] = protocol;
            assert_eq!(check(&old_driver)["service_read_controls_applied"], false);
        }
        let mut pending = baseline.clone();
        pending["identity_pending"] = 3.into();
        let result = check(&pending);
        assert_eq!(result["detection_inventory_complete"], false);
        assert_eq!(result["service_read_controls_applied"], true);
        let mut incomplete = baseline.clone();
        incomplete["inventory_completed"] = false.into();
        assert_eq!(check(&incomplete)["detection_inventory_complete"], false);
        for mode in ["off", "audit"] {
            let mut inactive = baseline.clone();
            inactive["mode"] = mode.into();
            assert_eq!(check(&inactive)["service_read_controls_applied"], false);
        }
        std::fs::remove_file(dir.join(STATUS_FILE)).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn aggregate_readiness_requires_every_component_and_never_promotes_a_negative_report() {
        let policy = RemotePolicy {
            mode: RemoteMode::Enforce,
            scope: RemoteScope::AllSupportedFiles,
            tool_paths: vec![r"C:\Tools\remote.exe".into()],
            ..Default::default()
        };
        let baseline = serde_json::to_value(ready_status(&policy)).unwrap();
        for field in [
            "configured_controls_applied",
            "service_read_controls_applied",
            "sensitive_read_controls_applied",
            "network_policy_applied",
            "detection_inventory_complete",
        ] {
            let mut data = baseline.clone();
            data[field] = false.into();
            let mut status: Status = serde_json::from_value(data).unwrap();
            status.normalize_readiness();
            assert!(
                !status.configured_controls_applied,
                "missing component: {field}"
            );
        }
    }

    #[test]
    fn active_trigger_cannot_claim_ready_with_missing_session_evidence() {
        let policy = RemotePolicy {
            mode: RemoteMode::Enforce,
            admission: AdmissionMode::AllowConnections,
            trigger: ActivationTrigger::ActiveSession,
            scope: RemoteScope::AllSupportedFiles,
            ..Default::default()
        };
        let mut status = ready_status(&policy);
        status.normalize_readiness();
        assert!(!status.configured_controls_applied);
        assert!(
            status.sensitive_read_controls_applied && status.network_policy_applied,
            "missing coverage must remain distinct from successfully applied observed controls"
        );
        status.configured_controls_applied = true;
        status.session_detection_complete = true;
        status.normalize_readiness();
        assert!(status.configured_controls_applied);
    }
}
