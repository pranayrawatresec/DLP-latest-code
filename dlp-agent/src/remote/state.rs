//! Session-scoped coordination, independent of OS observations and transport.
//!
//! All mutations require one exclusive borrow. Callers sharing a coordinator
//! across workers must serialize through a mutex. Time is monotonic milliseconds
//! supplied by the runtime; wall-clock corrections cannot extend a lease.

use super::{AdmissionMode, RemoteMode};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SessionIdentity {
    pub boot_id: [u8; 16],
    pub logon_id: u64,
    pub session_id: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Local,
    Preparing,
    RemoteRestricted,
    Ending,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Component {
    Driver,
    ConnectionGate,
    Audit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Prepare,
    /// An authenticated observation, not a successful admission grant.
    ObservedRemote {
        connection_id: u64,
        expires_at_ms: u64,
    },
    EndRemote {
        connection_id: u64,
    },
    Acknowledge {
        component: Component,
        expires_at_ms: u64,
    },
    Fault,
    /// Only publish after a complete fresh enumeration establishes local state.
    /// This cannot be inferred from a missing heartbeat or enumeration failure.
    LocalConfirmed,
}

#[derive(Debug, Clone)]
pub struct Update {
    pub identity: SessionIdentity,
    pub generation: u64,
    pub sequence: u64,
    pub event: Event,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    WrongBoot,
    InvalidIdentity,
    Capacity,
    StaleGeneration,
    StaleSequence,
    OutOfOrder,
    MissingSession,
    ClockRegression,
    InvalidLease,
    InvalidConnection,
    OutstandingConnections,
    ControlsUnconfirmed,
    UnknownLogon,
}

#[derive(Debug, Clone)]
pub struct Snapshot {
    pub identity: SessionIdentity,
    pub generation: u64,
    pub last_sequence: u64,
    pub phase: Phase,
    pub connections: usize,
    pub controls_applied: bool,
    pub restrict_protected_reads: bool,
    /// Always false: allowing a connection is not a capture-safety attestation.
    /// Component acknowledgements do not prove that prior Acrobat surfaces are safe.
    pub remote_admission: bool,
}

struct Session {
    identity: SessionIdentity,
    generation: u64,
    sequence: u64,
    phase: Phase,
    connections: BTreeMap<u64, u64>,
    acknowledgements: BTreeMap<Component, u64>,
    // Prevent an ended connection's identifier being resurrected in this generation.
    retired: BTreeSet<u64>,
}

pub struct Coordinator {
    mode: RemoteMode,
    connection_gate_required: bool,
    boot_id: [u8; 16],
    now_ms: u64,
    sessions: BTreeMap<u32, Session>,
}

impl Coordinator {
    pub fn new(mode: RemoteMode, boot_id: [u8; 16]) -> Self {
        Self {
            mode,
            connection_gate_required: true,
            boot_id,
            now_ms: 0,
            sessions: BTreeMap::new(),
        }
    }

    pub fn for_policy(mode: RemoteMode, admission: AdmissionMode, boot_id: [u8; 16]) -> Self {
        let mut value = Self::new(mode, boot_id);
        value.connection_gate_required =
            mode == RemoteMode::Enforce && admission == AdmissionMode::DenyConfiguredTools;
        value
    }

    /// Starts a new incarnation or revokes all acknowledgements for a new
    /// generation. Existing connection evidence survives a same-logon reset.
    pub fn begin(
        &mut self,
        identity: SessionIdentity,
        generation: u64,
        now_ms: u64,
    ) -> Result<(), StateError> {
        if identity.boot_id != self.boot_id {
            return Err(StateError::WrongBoot);
        }
        if identity.session_id == 0 || identity.boot_id == [0; 16] || generation == 0 {
            return Err(StateError::InvalidIdentity);
        }
        if let Some(old) = self.sessions.get(&identity.session_id) {
            if generation <= old.generation {
                return Err(StateError::StaleGeneration);
            }
        } else if self.sessions.len() >= super::wire::MAX_SESSIONS {
            return Err(StateError::Capacity);
        }
        self.tick(now_ms)?;
        let mut connections = BTreeMap::new();
        if let Some(old) = self.sessions.remove(&identity.session_id) {
            if old.identity == identity {
                connections = old.connections;
            }
        }
        self.sessions.insert(
            identity.session_id,
            Session {
                identity,
                generation,
                sequence: 0,
                phase: if self.mode.is_off() {
                    Phase::Local
                } else {
                    Phase::Unknown
                },
                connections,
                acknowledgements: BTreeMap::new(),
                retired: BTreeSet::new(),
            },
        );
        Ok(())
    }

    pub fn apply(&mut self, update: Update, now_ms: u64) -> Result<(), StateError> {
        if update.identity.boot_id != self.boot_id {
            return Err(StateError::WrongBoot);
        }
        let s = self
            .sessions
            .get(&update.identity.session_id)
            .ok_or(StateError::MissingSession)?;
        if s.identity != update.identity || s.generation != update.generation {
            return Err(StateError::StaleGeneration);
        }
        if update.sequence <= s.sequence {
            return Err(StateError::StaleSequence);
        }
        if s.sequence.checked_add(1) != Some(update.sequence) {
            return Err(StateError::OutOfOrder);
        }
        match &update.event {
            Event::ObservedRemote {
                connection_id,
                expires_at_ms,
            } => {
                if *connection_id == 0 || s.retired.contains(connection_id) {
                    return Err(StateError::InvalidConnection);
                }
                validate_lease(*expires_at_ms, now_ms)?;
                if s.connections.len() + s.retired.len() >= 256
                    && !s.connections.contains_key(connection_id)
                {
                    return Err(StateError::Capacity);
                }
            }
            Event::Acknowledge { expires_at_ms, .. } => validate_lease(*expires_at_ms, now_ms)?,
            Event::EndRemote { connection_id } if !s.connections.contains_key(connection_id) => {
                return Err(StateError::InvalidConnection)
            }
            _ => {}
        }
        self.tick(now_ms)?;
        let s = self.sessions.get_mut(&update.identity.session_id).unwrap();
        // A malformed local transition must leave the sequence and restriction intact.
        if update.event == Event::LocalConfirmed {
            if s.identity.logon_id == 0 {
                return Err(StateError::UnknownLogon);
            }
            if !s.connections.is_empty() {
                return Err(StateError::OutstandingConnections);
            }
            if !self.mode.is_off() && !controls_applied(s, now_ms, self.connection_gate_required) {
                return Err(StateError::ControlsUnconfirmed);
            }
        }
        s.sequence = update.sequence;
        match update.event {
            Event::Prepare => {
                s.phase = Phase::Preparing;
                s.acknowledgements.clear();
            }
            Event::ObservedRemote {
                connection_id,
                expires_at_ms,
            } => {
                s.connections.insert(connection_id, expires_at_ms);
                s.phase = Phase::RemoteRestricted;
            }
            Event::EndRemote { connection_id } => {
                s.connections.remove(&connection_id);
                // Bound tombstones without deleting replay protection: require a
                // fresh generation before accepting more distinct connections.
                s.retired.insert(connection_id);
                s.phase = if s.connections.is_empty() {
                    Phase::Ending
                } else {
                    Phase::RemoteRestricted
                };
            }
            Event::Acknowledge {
                component,
                expires_at_ms,
            } => {
                s.acknowledgements.insert(component, expires_at_ms);
            }
            Event::Fault => {
                s.phase = Phase::Unknown;
                s.acknowledgements.clear();
            }
            Event::LocalConfirmed => {
                s.phase = Phase::Local;
            }
        }
        if self.mode.is_off() {
            s.phase = Phase::Local;
        }
        Ok(())
    }

    /// Expiry never means a remote peer disconnected. Retain the restriction and
    /// connection identity until an explicit end plus fresh local confirmation.
    pub fn tick(&mut self, now_ms: u64) -> Result<(), StateError> {
        if now_ms < self.now_ms {
            return Err(StateError::ClockRegression);
        }
        self.now_ms = now_ms;
        for s in self.sessions.values_mut() {
            let expired = s.connections.values().any(|expiry| *expiry <= now_ms)
                || s.acknowledgements.values().any(|expiry| *expiry <= now_ms);
            if expired {
                s.acknowledgements.clear();
                if !self.mode.is_off() {
                    s.phase = Phase::Unknown;
                }
            }
        }
        Ok(())
    }

    pub fn snapshot(&self, session_id: u32) -> Option<Snapshot> {
        self.sessions.get(&session_id).map(|s| Snapshot {
            identity: s.identity,
            generation: s.generation,
            last_sequence: s.sequence,
            phase: s.phase,
            connections: s.connections.len(),
            controls_applied: controls_applied(s, self.now_ms, self.connection_gate_required),
            restrict_protected_reads: self.mode == RemoteMode::Enforce && s.phase != Phase::Local,
            remote_admission: false,
        })
    }
}

fn validate_lease(expiry: u64, now: u64) -> Result<(), StateError> {
    match expiry.checked_sub(now) {
        Some(1..=60_000) => Ok(()),
        _ => Err(StateError::InvalidLease),
    }
}

fn controls_applied(s: &Session, now: u64, connection_gate_required: bool) -> bool {
    s.identity.logon_id != 0
        && [
            Component::Driver,
            Component::ConnectionGate,
            Component::Audit,
        ]
        .iter()
        .filter(|c| connection_gate_required || **c != Component::ConnectionGate)
        .all(|c| {
            s.acknowledgements
                .get(c)
                .is_some_and(|expiry| *expiry > now)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn read_only_enforcement_needs_no_fabricated_connection_gate_acknowledgement() {
        for admission in [
            AdmissionMode::AllowConnections,
            AdmissionMode::DenyConfiguredTools,
        ] {
            let mut coordinator = Coordinator::for_policy(RemoteMode::Enforce, admission, [7; 16]);
            let identity = identity();
            coordinator.begin(identity, 1, 1).unwrap();
            for (index, component) in [Component::Driver, Component::Audit]
                .into_iter()
                .enumerate()
            {
                coordinator
                    .apply(
                        Update {
                            identity,
                            generation: 1,
                            sequence: index as u64 + 1,
                            event: Event::Acknowledge {
                                component,
                                expires_at_ms: 1000,
                            },
                        },
                        1,
                    )
                    .unwrap();
            }
            let snapshot = coordinator.snapshot(identity.session_id).unwrap();
            assert_eq!(
                snapshot.controls_applied,
                admission == AdmissionMode::AllowConnections
            );
            assert!(snapshot.restrict_protected_reads);
            assert!(!snapshot.remote_admission);
        }
    }
    fn identity() -> SessionIdentity {
        SessionIdentity {
            boot_id: [7; 16],
            logon_id: 55,
            session_id: 1,
        }
    }
    fn coordinator() -> Coordinator {
        let mut c = Coordinator::new(RemoteMode::Enforce, [7; 16]);
        c.begin(identity(), 1, 0).unwrap();
        c
    }
    fn update(sequence: u64, event: Event) -> Update {
        Update {
            identity: identity(),
            generation: 1,
            sequence,
            event,
        }
    }
    fn acknowledge(c: &mut Coordinator, first: u64, now: u64) {
        for (i, component) in [
            Component::Driver,
            Component::ConnectionGate,
            Component::Audit,
        ]
        .into_iter()
        .enumerate()
        {
            c.apply(
                update(
                    first + i as u64,
                    Event::Acknowledge {
                        component,
                        expires_at_ms: now + 5000,
                    },
                ),
                now,
            )
            .unwrap();
        }
    }
    #[test]
    fn positive_acks_do_not_admit_uncontrolled_acrobat() {
        let mut c = coordinator();
        acknowledge(&mut c, 1, 0);
        let s = c.snapshot(1).unwrap();
        assert!(s.controls_applied);
        assert!(!s.remote_admission);
        assert!(s.restrict_protected_reads);
        assert_eq!(s.phase, Phase::Unknown);
        c.apply(update(4, Event::LocalConfirmed), 0).unwrap();
        assert!(!c.snapshot(1).unwrap().restrict_protected_reads);
    }
    #[test]
    fn concurrent_connections_and_expiry_cannot_release_restriction() {
        let mut c = coordinator();
        for id in 1..=2 {
            c.apply(
                update(
                    id,
                    Event::ObservedRemote {
                        connection_id: id,
                        expires_at_ms: 1000,
                    },
                ),
                0,
            )
            .unwrap();
        }
        c.apply(update(3, Event::EndRemote { connection_id: 1 }), 0)
            .unwrap();
        assert_eq!(c.snapshot(1).unwrap().connections, 1);
        acknowledge(&mut c, 4, 0);
        assert_eq!(
            c.apply(update(7, Event::LocalConfirmed), 0),
            Err(StateError::OutstandingConnections)
        );
        c.tick(1000).unwrap();
        let s = c.snapshot(1).unwrap();
        assert_eq!(s.phase, Phase::Unknown);
        assert!(!s.controls_applied);
        assert!(s.restrict_protected_reads);
        c.apply(update(7, Event::EndRemote { connection_id: 2 }), 1000)
            .unwrap();
        assert_eq!(
            c.apply(update(8, Event::LocalConfirmed), 1000),
            Err(StateError::ControlsUnconfirmed)
        );
        acknowledge(&mut c, 8, 1000);
        c.apply(update(11, Event::LocalConfirmed), 1000).unwrap();
        assert_eq!(c.snapshot(1).unwrap().phase, Phase::Local);
        assert_eq!(
            c.apply(
                update(
                    12,
                    Event::ObservedRemote {
                        connection_id: 1,
                        expires_at_ms: 2000
                    }
                ),
                1000
            ),
            Err(StateError::InvalidConnection)
        );
    }
    #[test]
    fn session_reuse_boot_and_generation_replays_rejected() {
        let mut c = coordinator();
        let old = update(99, Event::LocalConfirmed);
        let mut next = identity();
        next.logon_id += 1;
        c.begin(next, 2, 1).unwrap();
        assert_eq!(c.apply(old, 1), Err(StateError::StaleGeneration));
        assert_eq!(c.begin(identity(), 1, 1), Err(StateError::StaleGeneration));
        next.boot_id = [8; 16];
        assert_eq!(c.begin(next, 3, 1), Err(StateError::WrongBoot));
        assert_eq!(c.tick(0), Err(StateError::ClockRegression));
        assert!(c.snapshot(1).unwrap().restrict_protected_reads);
    }
    #[test]
    fn racing_updates_only_accept_in_order_and_fault_revokes_acks() {
        let c = std::sync::Arc::new(std::sync::Mutex::new(coordinator()));
        let threads: Vec<_> = (1..=32)
            .map(|seq| {
                let c = c.clone();
                std::thread::spawn(move || {
                    c.lock().unwrap().apply(
                        update(
                            seq,
                            Event::ObservedRemote {
                                connection_id: seq,
                                expires_at_ms: 5000,
                            },
                        ),
                        0,
                    )
                })
            })
            .collect();
        for t in threads {
            match t.join().unwrap() {
                Ok(()) | Err(StateError::OutOfOrder) => {}
                other => panic!("{other:?}"),
            }
        }
        let mut c = c.lock().unwrap();
        // Retry reordered messages in order; all independent connections must
        // remain represented, rather than silently losing low-sequence events.
        for seq in c.snapshot(1).unwrap().last_sequence + 1..=32 {
            c.apply(
                update(
                    seq,
                    Event::ObservedRemote {
                        connection_id: seq,
                        expires_at_ms: 5000,
                    },
                ),
                0,
            )
            .unwrap();
        }
        assert_eq!(c.snapshot(1).unwrap().connections, 32);
        acknowledge(&mut c, 33, 0);
        c.apply(update(36, Event::Fault), 0).unwrap();
        assert!(!c.snapshot(1).unwrap().controls_applied);
        assert_eq!(
            c.apply(update(35, Event::LocalConfirmed), 0),
            Err(StateError::StaleSequence)
        );
    }
    #[test]
    fn disabled_and_audit_never_change_file_enforcement() {
        for mode in [RemoteMode::Off, RemoteMode::Audit] {
            let mut c = Coordinator::new(mode, [7; 16]);
            c.begin(identity(), 1, 0).unwrap();
            c.apply(
                update(
                    1,
                    Event::ObservedRemote {
                        connection_id: 1,
                        expires_at_ms: 1000,
                    },
                ),
                0,
            )
            .unwrap();
            assert!(!c.snapshot(1).unwrap().restrict_protected_reads);
            assert!(!c.snapshot(1).unwrap().remote_admission);
        }
    }

    #[test]
    fn retired_connection_capacity_recovers_only_in_fresh_generation() {
        let mut c = coordinator();
        for id in 1..=256 {
            c.apply(
                update(
                    id * 2 - 1,
                    Event::ObservedRemote {
                        connection_id: id,
                        expires_at_ms: 1000,
                    },
                ),
                0,
            )
            .unwrap();
            c.apply(update(id * 2, Event::EndRemote { connection_id: id }), 0)
                .unwrap();
        }
        let old = update(
            513,
            Event::ObservedRemote {
                connection_id: 257,
                expires_at_ms: 1000,
            },
        );
        assert_eq!(c.apply(old.clone(), 0), Err(StateError::Capacity));
        c.begin(identity(), 2, 0).unwrap();
        c.apply(
            Update {
                generation: 2,
                ..update(
                    1,
                    Event::ObservedRemote {
                        connection_id: 257,
                        expires_at_ms: 1000,
                    },
                )
            },
            0,
        )
        .unwrap();
        assert_eq!(c.apply(old, 0), Err(StateError::StaleGeneration));
        assert_eq!(c.snapshot(1).unwrap().connections, 1);
        c.begin(identity(), 3, 0).unwrap();
        assert_eq!(
            c.snapshot(1).unwrap().connections,
            1,
            "generation reset cannot forget an active peer"
        );
        assert!(c.snapshot(1).unwrap().restrict_protected_reads);
    }
}
