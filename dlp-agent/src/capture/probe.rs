//! Validate a bounded, live query of one instrumented process. This is a local
//! drain observation only; it cannot establish whole-session capture coverage.

use super::admission::ProcessIdentity;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DrainObservation {
    schema: u32,
    query_ok: bool,
    pid: u32,
    creation_time: u64,
    session: u32,
    required_paths: u32,
    installed_paths: u32,
    failure: u32,
    local_calls_drained: bool,
    policy_sequence: u32,
    policy_revision: u64,
    policy_heartbeat: u64,
    observed_at_ms: u64,
    in_flight: u32,
    entered: u64,
    finished: u64,
    rejected: u64,
    module_admission_closed: bool,
    domain_ready: bool,
}

impl DrainObservation {
    pub fn identity(&self) -> ProcessIdentity {
        ProcessIdentity { pid: self.pid, created: self.creation_time, session: self.session }
    }
    pub fn local_calls_drained(&self) -> bool { self.local_calls_drained }
    pub fn in_flight(&self) -> u32 { self.in_flight }
    pub fn failure(&self) -> u32 { self.failure }
    pub fn policy_sequence(&self) -> u32 { self.policy_sequence }
    pub fn policy_revision(&self) -> u64 { self.policy_revision }
    pub fn policy_heartbeat(&self) -> u64 { self.policy_heartbeat }
    pub fn observed_at_ms(&self) -> u64 { self.observed_at_ms }

    pub(super) fn parse(bytes: &[u8], identity: ProcessIdentity, paths: u32,
                         policy_revision: u64, started_at_ms: u64, finished_at_ms: u64) -> Result<Self> {
        ensure!(!bytes.is_empty() && bytes.len() <= 4096, "capture drain reply exceeds the size bound");
        ensure!(identity.pid > 4 && identity.created != 0 && identity.session != 0,
            "capture drain query identity is invalid");
        ensure!(paths != 0 && paths & !15 == 0, "capture drain query has unsupported paths");
        ensure!(policy_revision != 0, "capture drain query has no policy revision");
        ensure!(started_at_ms <= finished_at_ms, "capture drain query clock is inconsistent");
        let reply: Self = serde_json::from_slice(bytes)?;
        ensure!(reply.schema == 2 && reply.query_ok && reply.identity() == identity,
            "capture drain reply identity/protocol mismatch");
        ensure!(reply.required_paths == paths && reply.installed_paths & !15 == 0 && reply.failure <= 7,
            "capture drain reply path/failure contract mismatch");
        ensure!(!reply.module_admission_closed && !reply.domain_ready,
            "local capture drain reply cannot claim session or module containment");
        ensure!(reply.observed_at_ms >= started_at_ms && reply.observed_at_ms <= finished_at_ms,
            "capture drain reply is stale or from another clock");
        if reply.local_calls_drained {
            ensure!(reply.policy_revision == policy_revision,
                "capture drain acknowledgement belongs to another policy revision");
            ensure!(reply.failure == 0 && reply.in_flight == 0
                && reply.installed_paths & paths == paths,
                "capture drain acknowledgement has missing guards or active calls");
            ensure!(reply.policy_sequence != 0 && reply.policy_sequence & 1 == 0
                && reply.policy_heartbeat != 0 && reply.policy_heartbeat <= reply.observed_at_ms
                && finished_at_ms.saturating_sub(reply.policy_heartbeat) <= 5000,
                "capture drain acknowledgement has stale or unstable policy");
        } else {
            ensure!(reply.failure != 0, "capture drain failure is missing its reason");
        }
        Ok(reply)
    }
}

/// Query the exact process instance without injecting or enabling protection.
/// The installed payload must match the agent's pins. An absent/unready hook is
/// an error or a negative observation, never a permission to release content.
pub fn query(identity: ProcessIdentity, required_paths: u32, policy_revision: u64) -> Result<DrainObservation> {
    #[cfg(windows)]
    { super::windows::query_drain(identity, required_paths, policy_revision) }
    #[cfg(not(windows))]
    { let _ = (identity, required_paths, policy_revision); anyhow::bail!("capture drain queries require Windows") }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn identity() -> ProcessIdentity { ProcessIdentity { pid: 100, created: 200, session: 1 } }
    fn reply() -> serde_json::Value {
        serde_json::json!({"schema":2,"query_ok":true,"pid":100,"creation_time":200,
            "session":1,"required_paths":15,"installed_paths":15,"failure":0,
            "local_calls_drained":true,"policy_sequence":2,"policy_revision":7,"policy_heartbeat":90,
            "observed_at_ms":100,"in_flight":0,"entered":9,"finished":9,"rejected":2,
            "module_admission_closed":false,"domain_ready":false})
    }
    fn parse(value: &serde_json::Value) -> Result<DrainObservation> {
        DrainObservation::parse(&serde_json::to_vec(value).unwrap(), identity(), 15, 7, 95, 105)
    }
    #[test]
    fn successful_query_is_only_a_local_drain_observation() {
        let result = parse(&reply()).unwrap();
        assert!(result.local_calls_drained());
        assert_eq!(result.identity(), identity());
        for field in ["domain_ready", "module_admission_closed"] {
            let mut invalid = reply(); invalid[field] = true.into();
            assert!(parse(&invalid).is_err());
        }
    }
    #[test]
    fn rejects_reused_identity_and_replayed_observation() {
        for field in ["pid", "creation_time", "session", "policy_revision"] {
            let mut invalid = reply(); invalid[field] = 999.into();
            assert!(parse(&invalid).is_err());
        }
        for observed in [94, 106] {
            let mut invalid = reply(); invalid["observed_at_ms"] = observed.into();
            assert!(parse(&invalid).is_err());
        }
    }
    #[test]
    fn rejects_inflight_partial_guard_and_unstable_policy_acknowledgements() {
        for (field, value) in [("in_flight", 1), ("installed_paths", 7), ("failure", 6),
            ("policy_sequence", 3), ("policy_heartbeat", 101)] {
            let mut invalid = reply(); invalid[field] = value.into();
            assert!(parse(&invalid).is_err(), "{field}");
        }
        let mut invalid = reply(); invalid["observed_at_ms"] = 6000.into();
        assert!(DrainObservation::parse(&serde_json::to_vec(&invalid).unwrap(), identity(), 15, 7, 5990, 6005).is_err());
    }
    #[test]
    fn accepts_current_negative_observation_without_authorizing_anything() {
        let mut negative = reply();
        negative["local_calls_drained"] = false.into();
        negative["failure"] = 6.into(); negative["in_flight"] = 1.into();
        let result = parse(&negative).unwrap();
        assert!(!result.local_calls_drained());
        assert_eq!(result.in_flight(), 1);
    }
    #[test]
    fn strict_wire_contract_rejects_missing_or_unexpected_fields_and_excess_output() {
        let mut invalid = reply(); invalid["ready"] = true.into();
        assert!(parse(&invalid).is_err());
        let mut invalid = reply(); invalid.as_object_mut().unwrap().remove("creation_time");
        assert!(parse(&invalid).is_err());
        assert!(DrainObservation::parse(&vec![b' '; 4097], identity(), 15, 7, 0, 1).is_err());
    }
}
