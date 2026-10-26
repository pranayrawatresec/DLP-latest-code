//! Active-peer lifecycle, independent of vendor identity and content classification.
//! A failed/stale probe cannot clear a previously observed active connection.
use super::{
    platform::{Observation, SessionConnectionState, SessionObservation, ToolObservation},
    providers::{ProviderResult, ProviderState},
    wire::{ProcessEntry, SessionEntry},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Instant;

type Key = (u32, u64);
const MAX_IN_FLIGHT: usize = 16;
const REFRESH_MS: u64 = 1_000;
// Incomplete inventories can retain old identities, so bound the ledger as
// well as the worker queues. Exceeding this limit preserves the driver's last
// snapshot rather than silently discarding a previously active host.
const MAX_TRACKED_HOSTS: usize = 4_096;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceStatus {
    pub pid: u32,
    pub process_created: u64,
    pub provider: String,
    pub state: ProviderState,
    pub sample_age_ms: Option<u64>,
    pub restriction_retained: bool,
    pub detail: String,
}

struct Host {
    tool: ToolObservation,
    result: ProviderResult,
    sampled_at: Option<u64>,
    // Survives unknown/unsupported replies and telemetry expiry. Only fresh
    // full-state Idle or complete process-exit evidence clears this latch.
    held: bool,
}

#[derive(Default)]
pub struct Ledger {
    hosts: BTreeMap<Key, Host>,
    desktops: Vec<SessionObservation>,
    rdp: BTreeMap<u32, SessionEntry>,
    inventory_seen: bool,
    inventory_overflow: bool,
}

pub struct Snapshot {
    pub sessions: Vec<SessionEntry>,
    pub processes: Vec<ProcessEntry>,
    pub sources: Vec<SourceStatus>,
    pub source_count: usize,
    pub complete: bool,
}

impl Ledger {
    pub fn inventory(&mut self, observation: &Observation) {
        if observation.session_enumeration_complete {
            self.inventory_seen = true;
            self.desktops = observation.sessions.clone();
            let present: BTreeSet<_> = self.desktops.iter().map(|s| s.session_id).collect();
            self.rdp.retain(|id, _| present.contains(id));
        } else {
            // Partial inventory still contains positive evidence. Keep missing
            // desktops, but include newly observed ones in an active service's
            // scope instead of ignoring them until enumeration recovers.
            for session in &observation.sessions {
                if let Some(existing) = self
                    .desktops
                    .iter_mut()
                    .find(|s| s.session_id == session.session_id)
                {
                    *existing = session.clone();
                } else {
                    self.desktops.push(session.clone());
                }
            }
        }
        for session in &observation.sessions {
            if session.session_id == 0 || session.session_id == u32::MAX {
                continue;
            }
            // A fresh nonzero logon identity proves the former user's logon
            // ended even if this new session's connection state is unknown.
            if session.logon_id != 0
                && self
                    .rdp
                    .get(&session.session_id)
                    .is_some_and(|old| old.logon_id != 0 && old.logon_id != session.logon_id)
            {
                self.rdp.remove(&session.session_id);
            }
            let active = session.protocol == Some(2)
                && session.connection_state == SessionConnectionState::Active;
            if active {
                self.rdp.insert(
                    session.session_id,
                    SessionEntry {
                        session_id: session.session_id,
                        logon_id: session.logon_id,
                    },
                );
            } else if session.protocol.is_some()
                && !matches!(
                    session.connection_state,
                    SessionConnectionState::Unknown
                        | SessionConnectionState::ConnectQuery
                        | SessionConnectionState::Connected
                        | SessionConnectionState::Shadow
                )
            {
                self.rdp.remove(&session.session_id);
            }
        }
        if observation.process_enumeration_complete {
            self.inventory_overflow = false;
            let current: BTreeSet<_> = observation.tools.iter().map(key).collect();
            let unidentified: BTreeSet<_> = observation
                .tools
                .iter()
                .filter(|tool| tool.created == 0)
                .map(|tool| tool.pid)
                .collect();
            self.hosts.retain(|(pid, created), _| {
                current.contains(&(*pid, *created))
                    || observation.unresolved_pids.contains(pid)
                    || unidentified.contains(pid)
            });
        }
        // Positive evidence of reuse supersedes an old incarnation even when
        // enumeration of unrelated processes failed. A zero creation time is
        // not evidence of reuse. Apply this once, not once per observed host.
        let observed_identities: BTreeMap<_, _> = observation
            .tools
            .iter()
            .filter(|tool| tool.created != 0)
            .map(|tool| (tool.pid, tool.created))
            .collect();
        self.hosts
            .retain(|(pid, created), _| match observed_identities.get(pid) {
                Some(current) => current == created,
                None => true,
            });
        for tool in &observation.tools {
            if !self.hosts.contains_key(&key(tool)) && self.hosts.len() >= MAX_TRACKED_HOSTS {
                self.inventory_overflow = true;
                continue;
            }
            let host = self.hosts.entry(key(tool)).or_insert_with(|| Host {
                tool: tool.clone(),
                result: ProviderResult {
                    provider: tool.known_tool.clone().unwrap_or_else(|| "custom".into()),
                    state: ProviderState::Unknown,
                    detail: "Waiting for a fresh authenticated session snapshot".into(),
                },
                sampled_at: None,
                held: false,
            });
            host.tool = tool.clone();
        }
    }

    pub fn sample(
        &mut self,
        host: Key,
        mut result: ProviderResult,
        sampled_at: u64,
        now: u64,
        lease: u64,
    ) {
        let Some(entry) = self.hosts.get_mut(&host) else {
            return;
        };
        // Ignore late replies for exited/reused PIDs, replayed and expired reads.
        if sampled_at > now
            || now - sampled_at >= lease
            || entry.sampled_at.is_some_and(|old| sampled_at <= old)
        {
            return;
        }
        if result.state == (ProviderState::Active { connections: 0 }) {
            result.state = ProviderState::Unknown;
            result.detail =
                "Provider returned an invalid active snapshot with zero connections".into();
        }
        match result.state {
            ProviderState::Active { connections } if connections > 0 => entry.held = true,
            ProviderState::Idle => entry.held = false,
            _ => {}
        }
        entry.result = result;
        entry.sampled_at = Some(sampled_at);
        self.refresh_delegations(now, lease);
    }

    // Delegation is a reference to one authenticated singleton's direct
    // snapshot, never permission to follow an arbitrary chain of processes.
    fn resolved_state(&self, entry: &Host, now: u64, lease: u64) -> (ProviderState, Option<u64>) {
        let age = entry.sampled_at.and_then(|sample| now.checked_sub(sample));
        if !age.is_some_and(|age| age < lease) {
            return (ProviderState::Unknown, age);
        }
        let ProviderState::Delegated { pid, created } = entry.result.state else {
            return (entry.result.state.clone(), age);
        };
        let Some(owner) = self.hosts.get(&(pid, created)) else {
            return (ProviderState::Unknown, age);
        };
        let owner_age = owner.sampled_at.and_then(|sample| now.checked_sub(sample));
        let age = age.zip(owner_age).map(|(local, owner)| local.max(owner));
        let image = super::host_identity::normalized_image_path(&entry.tool.image);
        let owner_image = super::host_identity::normalized_image_path(&owner.tool.image);
        if key(&entry.tool) == (pid, created)
            || !valid_process_identity(&owner.tool)
            || !is_rustdesk(&entry.tool)
            || !is_rustdesk(&owner.tool)
            || image.is_none()
            || image != owner_image
            || !age.is_some_and(|age| age < lease)
        {
            return (ProviderState::Unknown, age);
        }
        match owner.result.state {
            ProviderState::Idle | ProviderState::Active { connections: 1.. } => {
                (owner.result.state.clone(), age)
            }
            _ => (ProviderState::Unknown, age),
        }
    }

    fn refresh_delegations(&mut self, now: u64, lease: u64) {
        let changes: Vec<_> = self
            .hosts
            .iter()
            .filter_map(|(id, entry)| {
                if !matches!(entry.result.state, ProviderState::Delegated { .. }) {
                    return None;
                }
                match self.resolved_state(entry, now, lease).0 {
                    ProviderState::Active { connections: 1.. } => Some((*id, true)),
                    ProviderState::Idle => Some((*id, false)),
                    _ => None,
                }
            })
            .collect();
        for (id, held) in changes {
            if let Some(entry) = self.hosts.get_mut(&id) {
                entry.held = held;
            }
        }
    }

    pub fn snapshot(
        &self,
        observation: &Observation,
        now: u64,
        lease: u64,
    ) -> anyhow::Result<Snapshot> {
        anyhow::ensure!(
            !self.inventory_overflow,
            "remote host inventory capacity exceeded; retaining previous driver state"
        );
        let mut sessions = self.rdp.clone();
        let mut processes = Vec::new();
        let mut sources = Vec::new();
        let mut complete = self.inventory_seen
            && observation.session_enumeration_complete
            && observation.process_enumeration_complete
            && observation.identity_pending == 0;
        for entry in self.hosts.values() {
            let (state, age) = self.resolved_state(entry, now, lease);
            let fresh = age.is_some_and(|age| age < lease);
            complete &= fresh
                && matches!(
                    state,
                    ProviderState::Idle | ProviderState::Active { connections: 1.. }
                );
            complete &= valid_process_identity(&entry.tool);
            // Unrelated protected Windows processes are a separately reported
            // visibility gap, not proof that this known host is uncertain.
            // A retained host whose own identity is unresolved cannot provide
            // a complete reconciliation of prior driver restrictions.
            complete &= !observation.unresolved_pids.contains(&entry.tool.pid);
            if entry.held {
                anyhow::ensure!(
                    valid_process_identity(&entry.tool),
                    "active remote process identity is incomplete"
                );
                processes.push(ProcessEntry {
                    process_id: entry.tool.pid,
                    created: entry.tool.created,
                });
                match entry.tool.session_id.filter(|id| *id != 0) {
                    Some(id) => {
                        let logon_id = self
                            .desktops
                            .iter()
                            .find(|s| s.session_id == id)
                            .map(|s| s.logon_id)
                            .unwrap_or(0);
                        sessions.insert(
                            id,
                            SessionEntry {
                                session_id: id,
                                logon_id,
                            },
                        );
                    }
                    // A service can attach multiple desktops. Without an
                    // authoritative mapping do not invent a single target.
                    None => {
                        for s in &self.desktops {
                            if s.session_id != 0 {
                                sessions.insert(
                                    s.session_id,
                                    SessionEntry {
                                        session_id: s.session_id,
                                        logon_id: s.logon_id,
                                    },
                                );
                            }
                        }
                    }
                }
            }
            if sources.len() < 64 {
                sources.push(SourceStatus {
                pid: entry.tool.pid,
                process_created: entry.tool.created,
                provider: entry.result.provider.clone(),
                state: state.clone(),
                sample_age_ms: age,
                restriction_retained: entry.held,
                detail: bounded_detail(if matches!(entry.result.state, ProviderState::Delegated { .. }) {
                    match state {
                        ProviderState::Idle | ProviderState::Active { connections: 1.. } =>
                            "Current session state resolved from the verified RustDesk server process".into(),
                        _ => "Delegated RustDesk owner is missing, unverified, stale, or has no direct session snapshot".into(),
                    }
                } else if fresh {
                    entry.result.detail.clone()
                } else {
                    "Session telemetry missing or stale; this is not evidence of disconnection"
                        .into()
                }),
            });
            }
        }
        // Unknown WTS state must not be published as verified local. Existing
        // active restrictions are kept separately above.
        complete &= observation
            .sessions
            .iter()
            .all(definitive_session_observation);
        anyhow::ensure!(
            sessions.len() <= super::wire::MAX_SESSIONS
                && processes.len() <= super::wire::MAX_PROCESSES,
            "active session capacity exceeded; retaining previous driver state"
        );
        Ok(Snapshot {
            sessions: sessions.into_values().collect(),
            processes,
            sources,
            source_count: self.hosts.len(),
            complete,
        })
    }
}

fn key(tool: &ToolObservation) -> Key {
    (tool.pid, tool.created)
}

fn is_rustdesk(tool: &ToolObservation) -> bool {
    tool.known_tool.as_deref().or_else(|| {
        crate::netfilter::remote_tools::match_host_image(&tool.image).map(|tool| tool.id)
    }) == Some("rustdesk")
}

fn bounded_detail(mut value: String) -> String {
    value.retain(|ch| !ch.is_control());
    if value.len() > 256 {
        let mut end = 253;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        value.truncate(end);
        value.push_str("...");
    }
    value
}

fn valid_process_identity(tool: &ToolObservation) -> bool {
    tool.pid > 4 && tool.pid != u32::MAX && tool.created != 0
}

fn definitive_session_observation(session: &SessionObservation) -> bool {
    session.session_id != 0
        && session.session_id != u32::MAX
        && session.protocol.is_some()
        && match session.connection_state {
            SessionConnectionState::Active => session.logon_id != 0,
            SessionConnectionState::Unknown
            | SessionConnectionState::ConnectQuery
            | SessionConnectionState::Connected
            | SessionConnectionState::Shadow => false,
            _ => true,
        }
}

#[derive(Debug)]
struct Job {
    tool: ToolObservation,
    queued_at: u64,
}
#[derive(Debug)]
struct Reply {
    host: Key,
    result: ProviderResult,
    sampled_at: u64,
}

/// Two bounded workers keep vendor IPC away from the coordinator and scanner.
/// No unbounded thread creation, queue, or per-file work. Slow/unsupported hosts
/// are visible as Unknown; they never delay the driver's heartbeat.
pub struct Detector {
    pub ledger: Ledger,
    jobs: mpsc::SyncSender<Job>,
    replies: mpsc::Receiver<Reply>,
    pending: BTreeSet<Key>,
    last_attempt: BTreeMap<Key, u64>,
    clock: Instant,
}

impl Detector {
    pub fn new() -> anyhow::Result<Self> {
        let clock = Instant::now();
        let (jobs, receiver) = mpsc::sync_channel::<Job>(MAX_IN_FLIGHT);
        let (reply, replies) = mpsc::sync_channel(MAX_IN_FLIGHT);
        let receiver = Arc::new(Mutex::new(receiver));
        for index in 0..2 {
            let receiver = receiver.clone();
            let reply = reply.clone();
            std::thread::Builder::new()
                .name(format!("remote-session-{index}"))
                .spawn(move || {
                    loop {
                        let job = match receiver.lock() {
                            Ok(rx) => rx.recv(),
                            Err(_) => return,
                        };
                        let Ok(job) = job else {
                            return;
                        };
                        // A failed adapter must not permanently occupy a pending
                        // slot or terminate a worker needed by other vendors.
                        let result =
                            std::panic::catch_unwind(|| super::providers::probe(&job.tool))
                                .unwrap_or_else(|_| ProviderResult {
                                    provider: job
                                        .tool
                                        .known_tool
                                        .clone()
                                        .unwrap_or_else(|| "custom".into()),
                                    state: ProviderState::Unknown,
                                    detail: "Session provider failed while reading current state"
                                        .into(),
                                });
                        // Timestamp the beginning, so a queued/slow response cannot
                        // appear newer than evidence it actually sampled.
                        if reply
                            .send(Reply {
                                host: key(&job.tool),
                                result,
                                sampled_at: job.queued_at,
                            })
                            .is_err()
                        {
                            return;
                        }
                        super::observation_signal::request_refresh();
                    }
                })?;
        }
        Ok(Self {
            ledger: Ledger::default(),
            jobs,
            replies,
            pending: BTreeSet::new(),
            last_attempt: BTreeMap::new(),
            clock,
        })
    }

    pub fn observe(&mut self, observation: &Observation, lease: u64) -> anyhow::Result<Snapshot> {
        let now = self.clock.elapsed().as_millis() as u64;
        self.ledger.inventory(observation);
        for _ in 0..MAX_IN_FLIGHT {
            let Ok(reply) = self.replies.try_recv() else {
                break;
            };
            self.pending.remove(&reply.host);
            self.ledger
                .sample(reply.host, reply.result, reply.sampled_at, now, lease);
        }
        self.last_attempt
            .retain(|key, _| self.ledger.hosts.contains_key(key) || self.pending.contains(key));
        // Least recently sampled first prevents starvation under queue pressure.
        let mut tools: Vec<_> = observation.tools.iter().collect();
        tools.sort_by_key(|t| self.last_attempt.get(&key(t)).copied());
        for tool in tools {
            let id = key(tool);
            if self.pending.len() >= MAX_IN_FLIGHT {
                break;
            }
            if !valid_process_identity(tool) || !self.ledger.hosts.contains_key(&id) {
                continue;
            }
            if self.pending.contains(&id)
                || self
                    .last_attempt
                    .get(&id)
                    .is_some_and(|old| now.saturating_sub(*old) < REFRESH_MS)
            {
                continue;
            }
            if self
                .jobs
                .try_send(Job {
                    tool: tool.clone(),
                    queued_at: now,
                })
                .is_ok()
            {
                self.pending.insert(id);
                self.last_attempt.insert(id, now);
            }
        }
        self.ledger.snapshot(observation, now, lease)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn status_rows_and_untrusted_error_text_fit_the_status_reader_budget() {
        let mut o = inventory();
        let original = o.tools[0].clone();
        o.tools = (100..300)
            .map(|pid| ToolObservation {
                pid,
                ..original.clone()
            })
            .collect();
        let mut l = Ledger::default();
        l.inventory(&o);
        for tool in &o.tools {
            let mut reply = result(ProviderState::Unknown);
            reply.detail = "\"\\\u{0}é".repeat(4096);
            l.sample(key(tool), reply, 10, 10, 100);
        }
        let s = l.snapshot(&o, 10, 100).unwrap();
        assert_eq!(s.source_count, 200);
        assert_eq!(s.sources.len(), 64);
        assert!(s.sources.iter().all(|s| s.detail.len() <= 256));
        assert!(serde_json::to_vec_pretty(&s.sources).unwrap().len() < 60000);
    }
    fn inventory() -> Observation {
        Observation {
            sessions: vec![SessionObservation {
                session_id: 1,
                logon_id: 11,
                protocol: Some(0),
                connection_state: SessionConnectionState::Active,
            }],
            tools: vec![ToolObservation {
                pid: 100,
                created: 1000,
                session_id: Some(1),
                image: "C:\\Tools\\host.exe".into(),
                configured: true,
                known_tool: Some("test".into()),
                evidence: Default::default(),
            }],
            session_enumeration_complete: true,
            process_enumeration_complete: true,
            ..Default::default()
        }
    }
    fn result(state: ProviderState) -> ProviderResult {
        ProviderResult {
            provider: "test".into(),
            state,
            detail: "test full snapshot".into(),
        }
    }
    #[test]
    fn idle_running_host_does_not_restrict_and_last_peer_leaving_releases() {
        let o = inventory();
        let mut l = Ledger::default();
        l.inventory(&o);
        l.sample((100, 1000), result(ProviderState::Idle), 10, 10, 100);
        let s = l.snapshot(&o, 10, 100).unwrap();
        assert!(s.complete && s.sessions.is_empty());
        for (time, count) in [(11, 2), (12, 1)] {
            l.sample(
                (100, 1000),
                result(ProviderState::Active { connections: count }),
                time,
                time,
                100,
            );
            assert_eq!(l.snapshot(&o, time, 100).unwrap().sessions.len(), 1);
        }
        l.sample((100, 1000), result(ProviderState::Idle), 13, 13, 100);
        assert!(l.snapshot(&o, 13, 100).unwrap().processes.is_empty());
    }
    #[test]
    fn stale_unknown_and_unsupported_cannot_release_confirmed_active() {
        let o = inventory();
        let mut l = Ledger::default();
        l.inventory(&o);
        l.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 1 }),
            10,
            10,
            100,
        );
        for (time, state) in [
            (11, ProviderState::Unknown),
            (12, ProviderState::Unsupported),
        ] {
            l.sample((100, 1000), result(state), time, time, 100);
            let s = l.snapshot(&o, time, 100).unwrap();
            assert!(!s.complete);
            assert_eq!(s.processes.len(), 1);
        }
        let s = l.snapshot(&o, 200, 100).unwrap();
        assert!(!s.complete);
        assert_eq!(s.sessions.len(), 1);
        l.sample((100, 1000), result(ProviderState::Idle), 13, 200, 100);
        assert_eq!(l.snapshot(&o, 200, 100).unwrap().sessions.len(), 1);
    }
    #[test]
    fn process_reuse_and_old_replies_do_not_transfer_authority() {
        let mut o = inventory();
        let mut l = Ledger::default();
        l.inventory(&o);
        l.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 1 }),
            10,
            10,
            100,
        );
        o.tools[0].created = 2000;
        l.inventory(&o);
        l.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 1 }),
            11,
            11,
            100,
        );
        assert!(l.snapshot(&o, 11, 100).unwrap().processes.is_empty());
        assert!(!l.snapshot(&o, 11, 100).unwrap().complete);
    }
    #[test]
    fn incomplete_enumeration_or_inaccessible_host_does_not_release() {
        let mut o = inventory();
        let mut l = Ledger::default();
        l.inventory(&o);
        l.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 1 }),
            10,
            10,
            100,
        );
        o.tools.clear();
        o.process_enumeration_complete = false;
        l.inventory(&o);
        assert_eq!(l.snapshot(&o, 11, 100).unwrap().processes.len(), 1);
        o.process_enumeration_complete = true;
        o.unresolved_pids.push(100);
        l.inventory(&o);
        assert_eq!(l.snapshot(&o, 12, 100).unwrap().processes.len(), 1);
        o.unresolved_pids.clear();
        l.inventory(&o);
        assert!(l.snapshot(&o, 13, 100).unwrap().processes.is_empty());
    }
    #[test]
    fn native_rdp_requires_active_connection_and_retains_on_unknown() {
        let mut o = inventory();
        o.tools.clear();
        o.sessions[0].protocol = Some(2);
        o.sessions[0].connection_state = SessionConnectionState::Connected;
        let mut l = Ledger::default();
        l.inventory(&o);
        assert!(l.snapshot(&o, 10, 100).unwrap().sessions.is_empty());
        o.sessions[0].connection_state = SessionConnectionState::Active;
        l.inventory(&o);
        assert_eq!(l.snapshot(&o, 11, 100).unwrap().sessions.len(), 1);
        o.sessions[0].connection_state = SessionConnectionState::Unknown;
        l.inventory(&o);
        assert_eq!(l.snapshot(&o, 12, 100).unwrap().sessions.len(), 1);
        o.sessions[0].connection_state = SessionConnectionState::Disconnected;
        l.inventory(&o);
        assert!(l.snapshot(&o, 13, 100).unwrap().sessions.is_empty());
    }
    #[test]
    fn independent_hosts_and_service_scope_preserve_other_peers() {
        let mut o = inventory();
        let mut service = o.tools[0].clone();
        service.pid = 101;
        service.session_id = Some(0);
        o.tools.push(service);
        let mut l = Ledger::default();
        l.inventory(&o);
        for pid in [100, 101] {
            l.sample(
                (pid, 1000),
                result(ProviderState::Active { connections: 1 }),
                10,
                10,
                100,
            );
        }
        l.sample((100, 1000), result(ProviderState::Idle), 11, 11, 100);
        let s = l.snapshot(&o, 11, 100).unwrap();
        assert_eq!(s.sessions.len(), 1);
        assert_eq!(s.processes[0].process_id, 101);
    }

    #[test]
    fn first_sample_is_unknown_and_invalid_active_never_establishes_idle() {
        let o = inventory();
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        let initial = ledger.snapshot(&o, 10, 100).unwrap();
        assert!(!initial.complete);
        assert_eq!(initial.sources[0].state, ProviderState::Unknown);
        assert!(initial.sessions.is_empty() && initial.processes.is_empty());
        ledger.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 0 }),
            11,
            11,
            100,
        );
        let invalid = ledger.snapshot(&o, 11, 100).unwrap();
        assert!(!invalid.complete);
        assert_eq!(invalid.sources[0].state, ProviderState::Unknown);
        assert!(invalid.processes.is_empty());
    }

    #[test]
    fn expired_replayed_and_future_idle_cannot_clear_active() {
        let o = inventory();
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        ledger.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 1 }),
            10,
            10,
            100,
        );
        for (sampled_at, now) in [(9, 10), (10, 10), (11, 111), (200, 111)] {
            ledger.sample(
                (100, 1000),
                result(ProviderState::Idle),
                sampled_at,
                now,
                100,
            );
            assert_eq!(ledger.snapshot(&o, now, 100).unwrap().processes.len(), 1);
        }
        assert!(!ledger.snapshot(&o, 110, 100).unwrap().complete);
        ledger.sample((100, 1000), result(ProviderState::Idle), 111, 111, 100);
        assert!(ledger.snapshot(&o, 111, 100).unwrap().processes.is_empty());
    }

    #[test]
    fn partial_inventory_pid_reuse_cannot_inherit_or_restore_old_restriction() {
        let mut o = inventory();
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        ledger.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 1 }),
            10,
            10,
            100,
        );
        o.process_enumeration_complete = false;
        o.tools[0].created = 2000;
        ledger.inventory(&o);
        ledger.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 1 }),
            11,
            11,
            100,
        );
        let snapshot = ledger.snapshot(&o, 11, 100).unwrap();
        assert!(!snapshot.complete);
        assert!(snapshot.processes.is_empty() && snapshot.sessions.is_empty());
        assert_eq!(snapshot.sources.len(), 1);
        assert_eq!(snapshot.sources[0].process_created, 2000);
    }

    #[test]
    fn rdp_logon_reuse_retires_old_restriction_without_claiming_new_local_state() {
        let mut o = inventory();
        o.tools.clear();
        o.sessions[0].protocol = Some(2);
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        assert_eq!(ledger.snapshot(&o, 10, 100).unwrap().sessions.len(), 1);
        o.sessions[0].logon_id = 22;
        o.sessions[0].connection_state = SessionConnectionState::Unknown;
        o.session_enumeration_complete = false;
        ledger.inventory(&o);
        let reused = ledger.snapshot(&o, 11, 100).unwrap();
        assert!(reused.sessions.is_empty());
        assert!(!reused.complete);
        o.sessions[0].connection_state = SessionConnectionState::Active;
        ledger.inventory(&o);
        assert_eq!(
            ledger.snapshot(&o, 12, 100).unwrap().sessions[0].logon_id,
            22
        );
    }

    #[test]
    fn transitional_or_unidentified_wts_session_is_not_complete() {
        let mut o = inventory();
        o.tools.clear();
        o.sessions[0].protocol = Some(2);
        for state in [
            SessionConnectionState::Connected,
            SessionConnectionState::ConnectQuery,
            SessionConnectionState::Shadow,
            SessionConnectionState::Unknown,
        ] {
            o.sessions[0].connection_state = state;
            let mut ledger = Ledger::default();
            ledger.inventory(&o);
            let snapshot = ledger.snapshot(&o, 10, 100).unwrap();
            assert!(!snapshot.complete, "{state:?}");
            assert!(snapshot.sessions.is_empty());
        }
        o.sessions[0].connection_state = SessionConnectionState::Active;
        o.sessions[0].logon_id = 0;
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        let snapshot = ledger.snapshot(&o, 10, 100).unwrap();
        assert!(!snapshot.complete);
        assert_eq!(
            snapshot.sessions,
            vec![SessionEntry {
                session_id: 1,
                logon_id: 0
            }]
        );
    }

    #[test]
    fn partial_desktop_inventory_adds_positive_evidence_without_dropping_old_desktop() {
        let mut o = inventory();
        o.tools[0].session_id = Some(0);
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        ledger.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 1 }),
            10,
            10,
            100,
        );
        o.session_enumeration_complete = false;
        o.sessions[0].session_id = 2;
        o.sessions[0].logon_id = 22;
        ledger.inventory(&o);
        let snapshot = ledger.snapshot(&o, 11, 100).unwrap();
        assert!(!snapshot.complete);
        assert_eq!(
            snapshot
                .sessions
                .iter()
                .map(|s| s.session_id)
                .collect::<Vec<_>>(),
            vec![1, 2]
        );
    }

    #[test]
    fn unrelated_protected_processes_do_not_claim_provider_inventory_is_incomplete() {
        let mut o = inventory();
        o.tools.clear();
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        assert!(ledger.snapshot(&o, 10, 100).unwrap().complete);
        o.unresolved_pids.push(500);
        assert!(ledger.snapshot(&o, 10, 100).unwrap().complete);
        o.unresolved_pids.clear();
        o.inaccessible_processes = 1;
        assert!(ledger.snapshot(&o, 10, 100).unwrap().complete);
    }

    #[test]
    fn known_host_with_unresolved_identity_prevents_complete_reconciliation() {
        let mut o = inventory();
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        ledger.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 1 }),
            10,
            10,
            100,
        );
        o.tools.clear();
        o.unresolved_pids.push(100);
        ledger.inventory(&o);
        let snapshot = ledger.snapshot(&o, 11, 100).unwrap();
        assert!(!snapshot.complete);
        assert_eq!(snapshot.processes.len(), 1);
    }

    #[test]
    fn failed_creation_time_query_is_not_process_exit_or_pid_reuse() {
        let mut o = inventory();
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        ledger.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 1 }),
            10,
            10,
            100,
        );
        o.tools[0].created = 0;
        ledger.inventory(&o);
        let snapshot = ledger.snapshot(&o, 11, 100).unwrap();
        assert!(!snapshot.complete);
        assert_eq!(
            snapshot.processes,
            vec![ProcessEntry {
                process_id: 100,
                created: 1000
            }]
        );
    }

    #[test]
    fn learning_unknown_rdp_logon_identity_does_not_prove_reuse() {
        let mut o = inventory();
        o.tools.clear();
        o.sessions[0].protocol = Some(2);
        o.sessions[0].logon_id = 0;
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        o.sessions[0].logon_id = 11;
        o.sessions[0].connection_state = SessionConnectionState::Unknown;
        ledger.inventory(&o);
        let snapshot = ledger.snapshot(&o, 10, 100).unwrap();
        assert!(!snapshot.complete);
        assert_eq!(snapshot.sessions.len(), 1);
    }

    #[test]
    fn scheduling_is_bounded_and_new_hosts_are_not_starved_by_refreshes() {
        // Keep the receivers in the test so no vendor IPC or timing-dependent
        // worker scheduling is needed to exercise queue pressure.
        let (jobs, queued) = mpsc::sync_channel(MAX_IN_FLIGHT);
        let (reply, replies) = mpsc::sync_channel(MAX_IN_FLIGHT);
        let mut detector = Detector {
            ledger: Ledger::default(),
            jobs,
            replies,
            pending: BTreeSet::new(),
            last_attempt: BTreeMap::new(),
            clock: Instant::now(),
        };
        let mut o = inventory();
        let template = o.tools[0].clone();
        o.tools = (0..MAX_IN_FLIGHT + 2)
            .map(|index| {
                let mut tool = template.clone();
                tool.pid += index as u32;
                tool
            })
            .collect();
        let initial = detector.observe(&o, 10_000).unwrap();
        assert!(!initial.complete);
        assert_eq!(detector.pending.len(), MAX_IN_FLIGHT);
        let jobs: Vec<_> = queued.try_iter().collect();
        assert_eq!(jobs.len(), MAX_IN_FLIGHT);
        for job in jobs {
            reply
                .try_send(Reply {
                    host: key(&job.tool),
                    result: result(ProviderState::Idle),
                    sampled_at: job.queued_at,
                })
                .unwrap();
        }
        detector.clock = Instant::now() - std::time::Duration::from_millis(REFRESH_MS + 1);
        detector.observe(&o, 10_000).unwrap();
        assert_eq!(detector.pending.len(), MAX_IN_FLIGHT);
        let next: Vec<_> = queued.try_iter().collect();
        assert_eq!(next.len(), MAX_IN_FLIGHT);
        assert_eq!(next[0].tool.pid, 100 + MAX_IN_FLIGHT as u32);
        assert_eq!(next[1].tool.pid, 101 + MAX_IN_FLIGHT as u32);
    }

    #[test]
    fn host_inventory_overflow_is_bounded_and_recovers_after_complete_enumeration() {
        let mut o = inventory();
        let template = o.tools[0].clone();
        o.tools = (0..=MAX_TRACKED_HOSTS)
            .map(|index| {
                let mut tool = template.clone();
                tool.pid = index as u32 + 100;
                tool
            })
            .collect();
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        assert_eq!(ledger.hosts.len(), MAX_TRACKED_HOSTS);
        assert!(ledger.snapshot(&o, 10, 100).is_err());
        o.tools.clear();
        o.process_enumeration_complete = false;
        ledger.inventory(&o);
        assert!(ledger.snapshot(&o, 11, 100).is_err());
        o.process_enumeration_complete = true;
        ledger.inventory(&o);
        assert!(ledger.snapshot(&o, 12, 100).unwrap().complete);
    }

    fn delegated_inventory() -> Observation {
        let mut o = inventory();
        o.tools[0].known_tool = Some("rustdesk".into());
        o.tools[0].session_id = Some(0);
        let mut shadow = o.tools[0].clone();
        shadow.pid = 101;
        shadow.session_id = Some(1);
        o.tools.push(shadow);
        o
    }

    #[test]
    fn configured_only_rustdesk_instances_can_resolve_their_same_image_server() {
        let mut o = delegated_inventory();
        for tool in &mut o.tools {
            tool.known_tool = None;
            tool.configured = true;
            tool.image = r"C:\Tools\rustdesk.exe".into();
        }
        let mut l = Ledger::default();
        l.inventory(&o);
        let owner = key(&o.tools[0]);
        let shadow = key(&o.tools[1]);
        l.sample(owner, result(ProviderState::Idle), 10, 10, 100);
        l.sample(
            shadow,
            result(ProviderState::Delegated {
                pid: owner.0,
                created: owner.1,
            }),
            10,
            10,
            100,
        );
        let s = l.snapshot(&o, 10, 100).unwrap();
        assert!(s.complete);
        assert!(s.sessions.is_empty());
    }

    #[test]
    fn delegated_rustdesk_state_requires_fresh_direct_owner_and_tracks_last_peer() {
        let o = delegated_inventory();
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        ledger.sample(
            (101, 1000),
            result(ProviderState::Delegated {
                pid: 100,
                created: 1000,
            }),
            10,
            10,
            100,
        );
        let waiting = ledger.snapshot(&o, 10, 100).unwrap();
        assert!(!waiting.complete && waiting.processes.is_empty());
        assert_eq!(waiting.sources[1].state, ProviderState::Unknown);
        ledger.sample((100, 1000), result(ProviderState::Idle), 11, 11, 100);
        let idle = ledger.snapshot(&o, 11, 100).unwrap();
        assert!(idle.complete && idle.processes.is_empty());
        assert!(idle
            .sources
            .iter()
            .all(|source| source.state == ProviderState::Idle));
        ledger.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 2 }),
            12,
            12,
            100,
        );
        let active = ledger.snapshot(&o, 12, 100).unwrap();
        assert!(active.complete);
        assert_eq!(active.processes.len(), 2);
        assert_eq!(active.sessions.len(), 1);
        ledger.sample((100, 1000), result(ProviderState::Idle), 13, 13, 100);
        let idle = ledger.snapshot(&o, 13, 100).unwrap();
        assert!(idle.complete && idle.sessions.is_empty() && idle.processes.is_empty());
    }

    #[test]
    fn delegated_owner_staleness_unknown_exit_and_reuse_do_not_release_shadow() {
        let mut o = delegated_inventory();
        let mut ledger = Ledger::default();
        ledger.inventory(&o);
        ledger.sample(
            (100, 1000),
            result(ProviderState::Active { connections: 1 }),
            10,
            10,
            100,
        );
        ledger.sample(
            (101, 1000),
            result(ProviderState::Delegated {
                pid: 100,
                created: 1000,
            }),
            11,
            11,
            100,
        );
        let stale = ledger.snapshot(&o, 110, 100).unwrap();
        assert!(!stale.complete);
        assert_eq!(stale.processes.len(), 2);
        assert_eq!(stale.sources[1].state, ProviderState::Unknown);
        ledger.sample((100, 1000), result(ProviderState::Unknown), 12, 12, 100);
        assert_eq!(ledger.snapshot(&o, 12, 100).unwrap().processes.len(), 2);
        o.tools.remove(0);
        ledger.inventory(&o);
        let exited = ledger.snapshot(&o, 13, 100).unwrap();
        assert!(!exited.complete);
        assert_eq!(exited.processes[0].process_id, 101);
        let mut new_owner = o.tools[0].clone();
        new_owner.pid = 100;
        new_owner.created = 2000;
        o.tools.push(new_owner);
        ledger.inventory(&o);
        ledger.sample((100, 2000), result(ProviderState::Idle), 14, 14, 100);
        let reused = ledger.snapshot(&o, 14, 100).unwrap();
        assert!(!reused.complete);
        assert_eq!(reused.processes[0].process_id, 101);
        ledger.sample(
            (101, 1000),
            result(ProviderState::Delegated {
                pid: 100,
                created: 2000,
            }),
            15,
            15,
            100,
        );
        assert!(ledger.snapshot(&o, 15, 100).unwrap().processes.is_empty());
    }

    #[test]
    fn delegation_rejects_self_chains_and_unrelated_images_or_families() {
        for invalid in ["self", "chain", "image", "family"] {
            let mut o = delegated_inventory();
            if invalid == "image" {
                o.tools[0].image = "C:\\Other\\host.exe".into();
            }
            if invalid == "family" {
                o.tools[0].known_tool = Some("tightvnc".into());
            }
            let mut ledger = Ledger::default();
            ledger.inventory(&o);
            let owner_result = if invalid == "chain" {
                ProviderState::Delegated {
                    pid: 101,
                    created: 1000,
                }
            } else {
                ProviderState::Idle
            };
            ledger.sample((100, 1000), result(owner_result), 10, 10, 100);
            let owner = if invalid == "self" { 101 } else { 100 };
            ledger.sample(
                (101, 1000),
                result(ProviderState::Delegated {
                    pid: owner,
                    created: 1000,
                }),
                11,
                11,
                100,
            );
            let snapshot = ledger.snapshot(&o, 11, 100).unwrap();
            assert!(!snapshot.complete, "{invalid}");
            assert_eq!(
                snapshot.sources[1].state,
                ProviderState::Unknown,
                "{invalid}"
            );
            assert!(snapshot.processes.is_empty(), "{invalid}");
        }
    }
}
