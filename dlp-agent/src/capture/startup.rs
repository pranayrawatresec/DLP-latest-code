//! Receipts from the pinned native controlled launcher, bound to the actual
//! child and semantic policy revision. A receipt covers selected API providers
//! in one fresh process, never an entire session or permission to disclose data.
//! Runtime callers must hold the child and its launcher channel while checking
//! independently obtained process identity. Policy/status JSON is not an input.

use super::admission::ProcessIdentity;
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug)]
pub(super) struct ExpectedStartup {
    pub identity: ProcessIdentity,
    pub required_paths: u32,
    pub policy_revision: u64,
    pub nonce: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PreparedCreator {
    schema: u32,
    event: String,
    creator_pid: u32,
    creator_created: u64,
    creator_tid: u32,
    thread_created: u64,
    session: u32,
    nonce: u64,
    domain_ready: bool,
}

impl PreparedCreator {
    pub(super) fn parse(bytes: &[u8], helper: ProcessIdentity, session: u32) -> Result<Self> {
        ensure!(!bytes.is_empty() && bytes.len() <= 4096 && helper.pid > 4 && helper.created != 0
            && session != 0 && session != u32::MAX, "invalid capture creator request");
        let reply: Self = serde_json::from_slice(bytes)?;
        ensure!(reply.schema == 2 && reply.event == "creator_prepared" && reply.creator_pid == helper.pid
            && reply.creator_created == helper.created && reply.session == session && reply.nonce != 0
            && reply.creator_tid != 0 && reply.thread_created != 0 && !reply.domain_ready,
            "capture creator receipt identity/nonce mismatch");
        Ok(reply)
    }
    pub(super) fn nonce(&self) -> u64 { self.nonce }
    pub(super) fn thread(&self) -> super::process_domain::CreatorThread {
        super::process_domain::CreatorThread { pid: self.creator_pid, created: self.creator_created,
            tid: self.creator_tid, thread_created: self.thread_created }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Event { StartupPrepared, StartupReleased }

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    schema: u32,
    event: Event,
    evidence_flavor: u32,
    pid: u32,
    creation_time: u64,
    session: u32,
    required_paths: u32,
    pre_entry_guarded: u32,
    entry_guards: u32,
    providers_pinned: u32,
    policy_sequence: u32,
    policy_revision: u64,
    policy_mode: u32,
    policy_heartbeat: u64,
    observed_at_ms: u64,
    nonce: u64,
    authenticated_policy: bool,
    session_restricted: bool,
    observer_ready: bool,
    application_entry_released: bool,
    module_admission_closed: bool,
    domain_ready: bool,
}

impl Reply {
    fn parse(bytes: &[u8], expected: ExpectedStartup, began: u64, ended: u64) -> Result<Self> {
        ensure!(!bytes.is_empty() && bytes.len() <= 4096, "invalid startup reply length");
        ensure!(began <= ended, "startup observation clock is inconsistent");
        ensure!(expected.identity.pid > 4 && expected.identity.created != 0
            && expected.identity.session != 0 && expected.identity.session != u32::MAX
            && expected.nonce != 0 && expected.policy_revision != 0,
            "startup request has an invalid identity or revision");
        ensure!(expected.required_paths != 0 && expected.required_paths & !15 == 0,
            "startup request has unsupported paths");
        let reply: Self = serde_json::from_slice(bytes)?;
        ensure!(reply.schema == 2 && reply.evidence_flavor == 1,
            "startup reply is not production evidence");
        ensure!(reply.pid == expected.identity.pid && reply.creation_time == expected.identity.created
            && reply.session == expected.identity.session && reply.nonce == expected.nonce,
            "startup reply belongs to another launch");
        ensure!(reply.required_paths == expected.required_paths,
            "startup capture contract changed");
        for mask in [reply.pre_entry_guarded, reply.entry_guards, reply.providers_pinned] {
            ensure!(mask & !15 == 0 && mask & expected.required_paths == expected.required_paths,
                "startup is missing an early guard, entry guard, or pinned provider");
        }
        ensure!(reply.policy_revision == expected.policy_revision && reply.policy_mode == 2
            && reply.authenticated_policy && reply.session_restricted && reply.observer_ready,
            "startup has no authenticated restriction for the expected policy and session");
        ensure!(reply.observed_at_ms >= began && reply.observed_at_ms <= ended
            && reply.policy_sequence != 0 && reply.policy_sequence & 1 == 0
            && reply.policy_heartbeat != 0 && reply.policy_heartbeat <= reply.observed_at_ms
            && ended.saturating_sub(reply.policy_heartbeat) <= 5000,
            "startup evidence is stale or its policy snapshot is unstable");
        ensure!(!reply.module_admission_closed && !reply.domain_ready,
            "a startup receipt cannot claim whole-session containment");
        Ok(reply)
    }
}

/// The executable entry is still withheld. Imported initializers and TLS may
/// have run under the early guards; this does not mean the process ran no code.
#[derive(Debug, Serialize)]
pub struct PreparedStartup { reply: Reply }

#[derive(Debug, Serialize)]
pub struct ReleasedStartup { reply: Reply }

impl PreparedStartup {
    pub(super) fn parse(bytes: &[u8], expected: ExpectedStartup, began: u64, ended: u64) -> Result<Self> {
        let reply = Reply::parse(bytes, expected, began, ended)?;
        ensure!(matches!(reply.event, Event::StartupPrepared) && !reply.application_entry_released,
            "startup preparation arrived after entry release");
        Ok(Self { reply })
    }

    pub fn identity(&self) -> ProcessIdentity {
        ProcessIdentity { pid: self.reply.pid, created: self.reply.creation_time, session: self.reply.session }
    }

    pub fn policy_revision(&self) -> u64 { self.reply.policy_revision }

    pub(super) fn accept_release(self, bytes: &[u8], current_identity: ProcessIdentity,
                                 began: u64, ended: u64) -> Result<ReleasedStartup> {
        ensure!(current_identity == self.identity(), "startup child identity changed before release");
        ensure!(began >= self.reply.observed_at_ms, "startup release precedes preparation");
        let expected = ExpectedStartup { identity: current_identity,
            required_paths: self.reply.required_paths, policy_revision: self.reply.policy_revision,
            nonce: self.reply.nonce };
        let reply = Reply::parse(bytes, expected, began, ended)?;
        ensure!(matches!(reply.event, Event::StartupReleased) && reply.application_entry_released,
            "launcher did not acknowledge entry release");
        ensure!(reply.policy_heartbeat >= self.reply.policy_heartbeat,
            "startup policy heartbeat moved backwards");
        Ok(ReleasedStartup { reply })
    }
}

impl ReleasedStartup {
    pub fn identity(&self) -> ProcessIdentity {
        ProcessIdentity { pid: self.reply.pid, created: self.reply.creation_time, session: self.reply.session }
    }
    pub fn policy_revision(&self) -> u64 { self.reply.policy_revision }
    pub fn supported_paths(&self) -> u32 { self.reply.required_paths }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn expected() -> ExpectedStartup {
        ExpectedStartup { identity: ProcessIdentity { pid: 20, created: 30, session: 1 },
            required_paths: 15, policy_revision: 7, nonce: 40 }
    }
    fn reply() -> serde_json::Value {
        serde_json::json!({"schema":2,"event":"startup_prepared","evidence_flavor":1,
            "pid":20,"creation_time":30,"session":1,"required_paths":15,
            "pre_entry_guarded":15,"entry_guards":15,"providers_pinned":15,
            "policy_sequence":2,"policy_revision":7,"policy_mode":2,"policy_heartbeat":90,
            "observed_at_ms":100,"nonce":40,"authenticated_policy":true,
            "session_restricted":true,"observer_ready":true,"application_entry_released":false,
            "module_admission_closed":false,"domain_ready":false})
    }
    fn prepare(value: &serde_json::Value) -> Result<PreparedStartup> {
        PreparedStartup::parse(&serde_json::to_vec(value).unwrap(), expected(), 95, 105)
    }
    #[test]
    fn production_handshake_binds_launch_and_policy_across_heartbeat_updates() {
        let prepared = prepare(&reply()).unwrap();
        let mut release = reply();
        release["event"] = "startup_released".into();
        release["application_entry_released"] = true.into();
        release["policy_sequence"] = 4.into();
        release["policy_heartbeat"] = 110.into();
        release["observed_at_ms"] = 115.into();
        let released = prepared.accept_release(&serde_json::to_vec(&release).unwrap(), expected().identity, 110, 120).unwrap();
        assert_eq!(released.identity(), expected().identity);
        assert_eq!(released.policy_revision(), 7);
        assert_eq!(released.supported_paths(), 15);
    }
    #[test]
    fn rejects_diagnostic_and_fixture_evidence_or_reused_identity() {
        for (field, wrong) in [("schema",1),("evidence_flavor",2),("evidence_flavor",3),
            ("pid",21),("creation_time",31),("session",2),("nonce",41),("policy_revision",8)] {
            let mut value = reply(); value[field] = wrong.into();
            assert!(prepare(&value).is_err(), "{field}={wrong}");
        }
    }
    #[test]
    fn rejects_missing_guards_and_unrestricted_or_unhealthy_policy() {
        for field in ["pre_entry_guarded","entry_guards","providers_pinned","required_paths"] {
            let mut value = reply(); value[field] = 7.into();
            assert!(prepare(&value).is_err(), "{field}");
        }
        for field in ["authenticated_policy","session_restricted","observer_ready"] {
            let mut value = reply(); value[field] = false.into();
            assert!(prepare(&value).is_err(), "{field}");
        }
        for field in ["module_admission_closed","domain_ready","application_entry_released"] {
            let mut value = reply(); value[field] = true.into();
            assert!(prepare(&value).is_err(), "{field}");
        }
        for mode in [0,1,3] { let mut value = reply(); value["policy_mode"] = mode.into(); assert!(prepare(&value).is_err()); }
    }
    #[test]
    fn rejects_replayed_and_incomplete_wire_messages() {
        for (field, wrong) in [("observed_at_ms",94),("observed_at_ms",106),
            ("policy_sequence",0),("policy_sequence",3),("policy_heartbeat",0),("policy_heartbeat",101)] {
            let mut value = reply(); value[field] = wrong.into(); assert!(prepare(&value).is_err(), "{field}");
        }
        let mut value = reply(); value.as_object_mut().unwrap().remove("nonce"); assert!(prepare(&value).is_err());
        let mut value = reply(); value["ready"] = true.into(); assert!(prepare(&value).is_err());
        assert!(PreparedStartup::parse(&vec![b' ';4097], expected(),95,105).is_err());
        assert!(PreparedStartup::parse(&serde_json::to_vec(&reply()).unwrap(),expected(),95,6000).is_err());
    }
    #[test]
    fn release_must_match_preparation_and_follow_explicit_acknowledgement() {
        assert!(prepare(&reply()).unwrap().accept_release(&serde_json::to_vec(&reply()).unwrap(), expected().identity,100,105).is_err());
        let mut released = reply(); released["event"] = "startup_released".into(); released["application_entry_released"] = true.into();
        for field in ["nonce","policy_revision"] {
            let mut wrong = released.clone(); wrong[field] = 99.into();
            assert!(prepare(&reply()).unwrap().accept_release(&serde_json::to_vec(&wrong).unwrap(),expected().identity,100,105).is_err());
        }
        let changed = ProcessIdentity { created: 31, ..expected().identity };
        assert!(prepare(&reply()).unwrap().accept_release(&serde_json::to_vec(&released).unwrap(),changed,100,105).is_err());
    }
    #[test]
    fn creator_identity_and_thread_are_bound_before_any_permit() {
        let helper = ProcessIdentity { pid: 200, created: 300, session: 0 };
        let valid = serde_json::json!({"schema":2,"event":"creator_prepared","creator_pid":200,
            "creator_created":300,"creator_tid":201,"thread_created":301,"session":1,"nonce":400,"domain_ready":false});
        let parsed = PreparedCreator::parse(&serde_json::to_vec(&valid).unwrap(), helper, 1).unwrap();
        assert_eq!(parsed.thread().tid, 201);
        for field in ["creator_pid", "creator_created", "creator_tid", "thread_created", "session", "nonce"] {
            let mut wrong = valid.clone(); wrong[field] = 0.into();
            assert!(PreparedCreator::parse(&serde_json::to_vec(&wrong).unwrap(), helper, 1).is_err(), "{field}");
        }
        let mut wrong = valid.clone(); wrong["event"] = "startup_released".into();
        assert!(PreparedCreator::parse(&serde_json::to_vec(&wrong).unwrap(), helper, 1).is_err());
    }
}
