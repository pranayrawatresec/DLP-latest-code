//! Authenticated kernel registration for a capture-domain proof and its readers.
//!
//! The kernel deliberately treats these messages as service assertions.  This
//! module only transports an already validated [`ProtectionProof`]; it never
//! converts process-gate state, native startup receipts, or JSON into readiness.

use super::{admission::ProcessIdentity, process_domain::Observation};
use anyhow::{ensure, Result};

const MAGIC: u32 = 0x4770_6143;
const PROTOCOL: u32 = 1;
const ACTIVE: u32 = 1;
const EXPOSED: u32 = 2;
const PENDING: u32 = 4;
const COVERAGE_CURRENT: u32 = 8;
const GRANT_CURRENT: u32 = 16;
const FLAGS: u32 = ACTIVE | EXPOSED | PENDING | COVERAGE_CURRENT | GRANT_CURRENT;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
enum Op {
    Activate = 0,
    Register = 1,
    Revoke = 2,
    Query = 3,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct Request {
    magic: u32,
    protocol: u32,
    operation: u32,
    session: u32,
    gate_generation: u64,
    roster_generation: u64,
    proof_id: u64,
    policy_revision: u64,
    policy_epoch: u32,
    reader_pid: u32,
    ttl_ms: u32,
    reserved: u32,
    reader_created: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct Ack {
    magic: u32,
    protocol: u32,
    operation: u32,
    session: u32,
    gate_generation: u64,
    roster_generation: u64,
    proof_id: u64,
    policy_revision: u64,
    grant_id: u64,
    flags: u32,
    policy_epoch: u32,
}

const _: () = assert!(std::mem::size_of::<Request>() == 72);
const _: () = assert!(std::mem::size_of::<Ack>() == 64);

/// Live kernel state.  Private fields stop callers from manufacturing an
/// activation or grant acknowledgement.
#[derive(Clone, Debug)]
pub struct State {
    ack: Ack,
}

impl State {
    pub fn policy_epoch(&self) -> u32 { self.ack.policy_epoch }
    pub fn active(&self) -> bool { self.ack.flags & ACTIVE != 0 }
    pub fn coverage_current(&self) -> bool { self.ack.flags & COVERAGE_CURRENT != 0 }
    pub fn exposed(&self) -> bool { self.ack.flags & EXPOSED != 0 }
    pub fn pending(&self) -> bool { self.ack.flags & PENDING != 0 }
    pub fn grant_id(&self) -> Option<u64> {
        (self.ack.flags & GRANT_CURRENT != 0).then_some(self.ack.grant_id)
    }
    pub fn proof_id(&self) -> u64 { self.ack.proof_id }
    pub fn policy_revision(&self) -> u64 { self.ack.policy_revision }
    pub fn gate_generation(&self) -> u64 { self.ack.gate_generation }
    pub fn roster_generation(&self) -> u64 { self.ack.roster_generation }

    fn parse(request: &Request, ack: Ack, returned: usize) -> Result<Self> {
        ensure!(returned == 64, "capture proof reply has an invalid size");
        ensure!(ack.magic == MAGIC && ack.protocol == PROTOCOL
            && ack.operation == request.operation && ack.session == request.session,
            "capture proof protocol/operation/session mismatch");
        ensure!(ack.flags & !FLAGS == 0 && ack.policy_epoch != 0,
            "capture proof reply has invalid flags or policy epoch");
        if request.operation == Op::Query as u32 {
            ensure!(ack.grant_id == 0 && ack.flags & GRANT_CURRENT == 0,
                "capture proof query returned a reader grant");
        } else {
            ensure!(ack.gate_generation == request.gate_generation
                && ack.roster_generation == request.roster_generation
                && ack.proof_id == request.proof_id
                && ack.policy_revision == request.policy_revision
                && ack.policy_epoch == request.policy_epoch,
                "capture proof acknowledgement belongs to another domain");
        }
        match request.operation {
            value if value == Op::Activate as u32 => ensure!(
                ack.flags & (ACTIVE | COVERAGE_CURRENT) == ACTIVE | COVERAGE_CURRENT
                    && ack.flags & GRANT_CURRENT == 0 && ack.grant_id == 0,
                "capture proof was not activated with current coverage"),
            value if value == Op::Register as u32 => ensure!(
                ack.flags & (ACTIVE | COVERAGE_CURRENT | GRANT_CURRENT)
                    == ACTIVE | COVERAGE_CURRENT | GRANT_CURRENT
                    && ack.grant_id != 0,
                "capture reader grant was not registered under current coverage"),
            value if value == Op::Revoke as u32 => ensure!(
                ack.flags & (ACTIVE | COVERAGE_CURRENT | GRANT_CURRENT) == 0
                    && ack.grant_id == 0,
                "capture proof remains active after revocation"),
            value if value == Op::Query as u32 => {}
            _ => anyhow::bail!("unsupported capture proof operation"),
        }
        Ok(Self { ack })
    }
}

fn query_request(session: u32) -> Result<Request> {
    ensure!(session != 0 && session != u32::MAX, "invalid interactive capture session");
    Ok(Request { magic: MAGIC, protocol: PROTOCOL, operation: Op::Query as u32,
        session, ..Request::default() })
}

fn domain_request(operation: Op, observed: &Observation, proof_id: u64,
                  policy_revision: u64, policy_epoch: u32, ttl_ms: u32) -> Result<Request> {
    ensure!(matches!(operation, Op::Activate | Op::Register | Op::Revoke),
        "invalid capture proof mutation");
    ensure!(observed.closed() && observed.baseline_sealed() && !observed.incomplete()
        && !observed.permit_armed(), "capture process domain is not sealed");
    ensure!(proof_id != 0 && policy_revision != 0 && policy_epoch != 0,
        "capture proof identity is incomplete");
    let expected_ttl = operation != Op::Revoke;
    ensure!((expected_ttl && (1..=10_000).contains(&ttl_ms)) || (!expected_ttl && ttl_ms == 0),
        "capture proof lifetime is invalid");
    Ok(Request {
        magic: MAGIC, protocol: PROTOCOL, operation: operation as u32,
        session: observed.session(), gate_generation: observed.gate_generation(),
        roster_generation: observed.roster_generation(), proof_id, policy_revision,
        policy_epoch, ttl_ms, ..Request::default()
    })
}

#[cfg(windows)]
impl super::process_gate::Client {
    fn exchange_proof(&self, request: Request) -> Result<State> {
        let mut ack = Ack::default();
        let input = unsafe { std::slice::from_raw_parts((&request as *const Request).cast(), 72) };
        let output = unsafe { std::slice::from_raw_parts_mut((&mut ack as *mut Ack).cast(), 64) };
        let returned = self.exchange_bytes(input, output)?;
        State::parse(&request, ack, returned)
    }

    pub fn proof_query(&self, session: u32) -> Result<State> {
        self.exchange_proof(query_request(session)?)
    }

    pub fn proof_activate(&self, observed: &Observation, proof_id: u64,
                          policy_revision: u64, policy_epoch: u32, ttl_ms: u32) -> Result<State> {
        self.exchange_proof(domain_request(Op::Activate, observed, proof_id,
            policy_revision, policy_epoch, ttl_ms)?)
    }

    pub fn proof_register_reader(&self, observed: &Observation, state: &State,
                                 reader: ProcessIdentity, ttl_ms: u32) -> Result<State> {
        ensure!(state.active() && state.coverage_current() && reader.session == observed.session()
            && reader.pid > 4 && reader.created != 0,
            "capture reader registration lacks current proof or identity");
        let mut request = domain_request(Op::Register, observed, state.proof_id(),
            state.policy_revision(), state.policy_epoch(), ttl_ms)?;
        request.reader_pid = reader.pid;
        request.reader_created = reader.created;
        self.exchange_proof(request)
    }

    pub fn proof_revoke(&self, observed: &Observation, state: &State) -> Result<State> {
        ensure!(state.active(), "capture proof is not active");
        self.exchange_proof(domain_request(Op::Revoke, observed, state.proof_id(),
            state.policy_revision(), state.policy_epoch(), 0)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(operation: Op) -> Request {
        Request { magic: MAGIC, protocol: PROTOCOL, operation: operation as u32,
            session: 1, gate_generation: 2, roster_generation: 3, proof_id: 4,
            policy_revision: 5, policy_epoch: 6, ttl_ms: if operation == Op::Revoke { 0 } else { 1000 },
            reader_pid: if operation == Op::Register { 20 } else { 0 },
            reader_created: if operation == Op::Register { 30 } else { 0 },
            ..Request::default() }
    }
    fn ack(request: &Request, flags: u32, grant_id: u64) -> Ack {
        Ack { magic: MAGIC, protocol: PROTOCOL, operation: request.operation,
            session: request.session, gate_generation: request.gate_generation,
            roster_generation: request.roster_generation, proof_id: request.proof_id,
            policy_revision: request.policy_revision, grant_id, flags,
            policy_epoch: request.policy_epoch }
    }

    #[test]
    fn activation_requires_current_coverage_and_exact_domain() {
        let request = request(Op::Activate);
        assert!(State::parse(&request, ack(&request, ACTIVE | COVERAGE_CURRENT, 0), 64).is_ok());
        assert!(State::parse(&request, ack(&request, ACTIVE, 0), 64).is_err());
        let mut wrong = ack(&request, ACTIVE | COVERAGE_CURRENT, 0);
        wrong.roster_generation += 1;
        assert!(State::parse(&request, wrong, 64).is_err());
    }

    #[test]
    fn reader_registration_requires_a_real_unique_grant() {
        let request = request(Op::Register);
        let flags = ACTIVE | COVERAGE_CURRENT | GRANT_CURRENT;
        assert_eq!(State::parse(&request, ack(&request, flags, 9), 64).unwrap().grant_id(), Some(9));
        assert!(State::parse(&request, ack(&request, flags, 0), 64).is_err());
        assert!(State::parse(&request, ack(&request, ACTIVE | COVERAGE_CURRENT, 9), 64).is_err());
    }

    #[test]
    fn query_cannot_fabricate_a_reader_grant_and_revoke_must_clear_proof() {
        let query = query_request(1).unwrap();
        let mut query_ack = Ack { magic: MAGIC, protocol: PROTOCOL, operation: Op::Query as u32,
            session: 1, policy_epoch: 7, ..Ack::default() };
        assert!(State::parse(&query, query_ack, 64).is_ok());
        query_ack.flags = GRANT_CURRENT; query_ack.grant_id = 1;
        assert!(State::parse(&query, query_ack, 64).is_err());

        let revoke = request(Op::Revoke);
        assert!(State::parse(&revoke, ack(&revoke, 0, 0), 64).is_ok());
        assert!(State::parse(&revoke, ack(&revoke, EXPOSED, 0), 64).is_ok(),
            "exposure is intentionally sticky until explicit Off cleanup");
        assert!(State::parse(&revoke, ack(&revoke, ACTIVE, 0), 64).is_err());
    }

    #[test]
    fn malformed_sizes_flags_epochs_and_sessions_are_rejected() {
        let request = request(Op::Activate);
        let valid = ack(&request, ACTIVE | COVERAGE_CURRENT, 0);
        for size in [0, 32, 63, 65] { assert!(State::parse(&request, valid, size).is_err()); }
        let mut invalid = valid; invalid.flags |= 32;
        assert!(State::parse(&request, invalid, 64).is_err());
        invalid = valid; invalid.policy_epoch = 0;
        assert!(State::parse(&request, invalid, 64).is_err());
        assert!(query_request(0).is_err());
        assert!(query_request(u32::MAX).is_err());
    }
}
