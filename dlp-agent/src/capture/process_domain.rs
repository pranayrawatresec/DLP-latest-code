//! Kernel process identities retained across a closed launch boundary. Sealing
//! the baseline only records the trusted coordinator's inventory assertion;
//! none of these observations establishes capture coverage or a read permit.

use super::admission::ProcessIdentity;
use anyhow::{ensure, Result};
use std::collections::BTreeSet;

const MAGIC: u32 = 0x5070_6143;
const PROTOCOL: u32 = 2;
const PAGE: usize = 32;
const CAPACITY: u32 = 2048;
const CLOSED: u32 = 1;
const SEALED: u32 = 2;
const INCOMPLETE: u32 = 4;
const ARMED: u32 = 8;
const CONSUMED: u32 = 16;
const EXHAUSTED: u32 = 32;
const FLAGS: u32 = CLOSED | SEALED | INCOMPLETE | ARMED | CONSUMED | EXHAUSTED;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Op { Query = 0, BaselineAdd = 1, BaselineSeal = 2, Enumerate = 3,
    PermitArm = 4, PermitCancel = 5, PermitQuery = 6, ReapExited = 7 }

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct Request {
    magic: u32, protocol: u32, operation: u32, session: u32,
    gate_generation: u64, roster_generation: u64, nonce: u64,
    subject_pid: u32, creator_pid: u32, creator_tid: u32, flags: u32,
    subject_created: u64, creator_created: u64, thread_created: u64,
    cursor: u32, count: u32, ttl_ms: u32, reserved: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct Ack {
    magic: u32, protocol: u32, operation: u32, session: u32,
    gate_generation: u64, roster_generation: u64, event_sequence: u64, nonce: u64,
    flags: u32, total: u32, returned: u32, next_cursor: u32,
    controller_created: u64, denied_creates: u64,
    controller_pid: u32, anchor_pid: u32, anchor_created: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct MemberWire {
    pid: u32, session: u32, state: u32, creator_pid: u32,
    created: u64, admitted_sequence: u64, exited_sequence: u64, permit_nonce: u64,
    creator_tid: u32, reserved: u32, creator_created: u64,
}

#[derive(Default)]
#[repr(C)]
struct Reply { ack: Ack, members: [MemberWire; PAGE] }

const _: () = assert!(std::mem::size_of::<Request>() == 96);
const _: () = assert!(std::mem::size_of::<Ack>() == 96);
const _: () = assert!(std::mem::size_of::<MemberWire>() == 64);
const _: () = assert!(std::mem::size_of::<Reply>() == 2144);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PendingOrigin { Observed, Baseline, Permitted }

#[derive(Clone, Debug)]
pub struct Member {
    identity: ProcessIdentity,
    origin: PendingOrigin,
    admitted_sequence: u64,
    exited_sequence: u64,
    permit_nonce: u64,
    creator_pid: u32,
    creator_created: u64,
    creator_tid: u32,
}

impl Member {
    pub fn identity(&self) -> ProcessIdentity { self.identity }
    pub fn origin(&self) -> PendingOrigin { self.origin }
    pub fn exited(&self) -> bool { self.exited_sequence != 0 }
    pub fn permit_nonce(&self) -> u64 { self.permit_nonce }
    pub fn creator(&self) -> (u32, u64, u32) { (self.creator_pid, self.creator_created, self.creator_tid) }
    pub fn admitted_sequence(&self) -> u64 { self.admitted_sequence }
}

#[derive(Clone, Debug)]
pub struct Observation { ack: Ack, members: Vec<Member> }

impl Observation {
    pub fn session(&self) -> u32 { self.ack.session }
    pub fn gate_generation(&self) -> u64 { self.ack.gate_generation }
    pub fn roster_generation(&self) -> u64 { self.ack.roster_generation }
    pub fn baseline_sealed(&self) -> bool { self.ack.flags & SEALED != 0 }
    pub fn incomplete(&self) -> bool { self.ack.flags & (INCOMPLETE | EXHAUSTED) != 0 }
    pub fn closed(&self) -> bool { self.ack.flags & CLOSED != 0 }
    pub fn permit_armed(&self) -> bool { self.ack.flags & ARMED != 0 }
    pub fn permit_consumed(&self) -> bool { self.ack.flags & CONSUMED != 0 }
    pub fn nonce(&self) -> u64 { self.ack.nonce }
    pub fn members(&self) -> &[Member] { &self.members }

    fn parse(request: &Request, reply: Reply, returned: usize) -> Result<Self> {
        let ack = reply.ack;
        ensure!(ack.magic == MAGIC && ack.protocol == PROTOCOL && ack.operation == request.operation
            && ack.session == request.session, "capture roster protocol/operation/session mismatch");
        ensure!(ack.flags & !FLAGS == 0 && ack.flags & (ARMED | CONSUMED) != (ARMED | CONSUMED),
            "capture roster has unknown or conflicting state flags");
        ensure!(ack.total <= CAPACITY && ack.returned <= PAGE as u32
            && returned == 96 + ack.returned as usize * 64 && ack.next_cursor <= CAPACITY,
            "capture roster reply is truncated or exceeds its bounds");
        if ack.flags & CLOSED != 0 {
            ensure!(ack.gate_generation != 0 && ack.roster_generation != 0
                && ack.anchor_pid > 4 && ack.anchor_created != 0
                && ack.controller_pid > 4 && ack.controller_created != 0,
                "closed capture roster has invalid provenance");
        }
        if request.operation != Op::Query as u32 {
            ensure!(ack.flags & CLOSED != 0 && ack.gate_generation == request.gate_generation
                && ack.roster_generation >= request.roster_generation,
                "capture gate changed during the roster operation");
        }
        if request.operation == Op::Enumerate as u32 {
            ensure!(ack.roster_generation == request.roster_generation
                && ack.returned <= request.count && ack.returned <= ack.total
                && ack.next_cursor > request.cursor,
                "capture roster enumeration is stale or failed to advance");
        } else if request.operation != Op::PermitQuery as u32 {
            ensure!(ack.returned == 0 && ack.next_cursor == 0,
                "unexpected members in capture roster acknowledgement");
        }
        if request.operation == Op::BaselineSeal as u32 {
            ensure!(ack.flags & SEALED != 0 && ack.flags & (INCOMPLETE | EXHAUSTED) == 0,
                "capture roster baseline was not sealed");
        }
        if request.operation == Op::PermitArm as u32 {
            ensure!(ack.flags & ARMED != 0 && ack.nonce == request.nonce,
                "capture launch permit was not armed for this request");
        }
        if request.operation == Op::PermitCancel as u32 {
            ensure!(ack.flags & ARMED == 0, "capture launch permit remains armed");
        }
        if request.operation == Op::PermitQuery as u32 {
            ensure!(ack.nonce == request.nonce && ack.returned <= 1 && ack.next_cursor == 0,
                "capture launch permit reply belongs to another request");
            if ack.flags & CONSUMED != 0 {
                ensure!(ack.returned == 1, "consumed launch permit has no child identity");
            } else { ensure!(ack.returned == 0, "unconsumed launch permit claims a child"); }
        }
        let mut members = Vec::with_capacity(ack.returned as usize);
        let mut identities = BTreeSet::new();
        for member in reply.members.into_iter().take(ack.returned as usize) {
            ensure!(member.pid > 4 && member.created != 0 && member.session == request.session
                && member.reserved == 0 && member.admitted_sequence != 0
                // Member sequence values come from the roster clock. The
                // process-event clock advances independently (for example a
                // rejected create has no corresponding roster member).
                && member.admitted_sequence <= ack.roster_generation
                && (member.exited_sequence == 0 || (member.exited_sequence >= member.admitted_sequence
                    && member.exited_sequence <= ack.roster_generation)), "invalid capture roster member");
            let identity = ProcessIdentity { pid: member.pid, created: member.created, session: member.session };
            ensure!(identities.insert(identity), "capture roster contains a duplicate member");
            let origin = match member.state {
                1 => PendingOrigin::Observed, 2 => PendingOrigin::Baseline, 3 => PendingOrigin::Permitted,
                _ => anyhow::bail!("capture roster member claims an unsupported readiness state"),
            };
            if origin == PendingOrigin::Permitted {
                ensure!(member.permit_nonce != 0 && member.creator_pid > 4
                    && member.creator_created != 0 && member.creator_tid != 0,
                    "permitted capture child has invalid creator provenance");
            }
            if request.operation == Op::PermitQuery as u32 {
                ensure!(origin == PendingOrigin::Permitted && member.permit_nonce == request.nonce,
                    "capture permit returned an unrelated child");
            }
            members.push(Member { identity, origin, admitted_sequence: member.admitted_sequence,
                exited_sequence: member.exited_sequence, permit_nonce: member.permit_nonce,
                creator_pid: member.creator_pid, creator_created: member.creator_created,
                creator_tid: member.creator_tid });
        }
        Ok(Self { ack, members })
    }
}

fn query_request(session: u32) -> Result<Request> {
    ensure!(session != 0 && session != u32::MAX, "invalid interactive capture session");
    Ok(Request { magic: MAGIC, protocol: PROTOCOL, session, ..Request::default() })
}

fn request(observed: &Observation, op: Op) -> Result<Request> {
    ensure!(observed.closed(), "capture process gate is open");
    if !matches!(op, Op::PermitCancel | Op::PermitQuery | Op::Enumerate | Op::ReapExited) {
        ensure!(!observed.incomplete(), "capture roster is incomplete");
    }
    let mut request = query_request(observed.session())?;
    request.operation = op as u32;
    request.gate_generation = observed.gate_generation();
    request.roster_generation = observed.roster_generation();
    Ok(request)
}

/// A retained helper process AND thread identity, obtained independently from
/// their handles. The kernel also verifies SYSTEM + DLPAgent service identity.
#[derive(Clone, Copy, Debug)]
pub struct CreatorThread { pub pid: u32, pub created: u64, pub tid: u32, pub thread_created: u64 }

#[cfg(windows)]
impl super::process_gate::Client {
    fn exchange_domain(&self, request: Request) -> Result<Observation> {
        let mut reply = Reply::default();
        // Fixed C layouts above consist only of integer fields with no padding.
        let input = unsafe { std::slice::from_raw_parts((&request as *const Request).cast(), 96) };
        let output = unsafe { std::slice::from_raw_parts_mut((&mut reply as *mut Reply).cast(), 2144) };
        let returned = self.exchange_bytes(input, output)?;
        Observation::parse(&request, reply, returned)
    }

    pub fn domain_query(&self, session: u32) -> Result<Observation> {
        self.exchange_domain(query_request(session)?)
    }

    pub fn domain_add_baseline(&self, observed: &Observation, subject: ProcessIdentity) -> Result<Observation> {
        ensure!(subject.pid > 4 && subject.created != 0 && subject.session == observed.session(),
            "capture baseline identity is invalid");
        let mut request = request(observed, Op::BaselineAdd)?;
        request.subject_pid = subject.pid; request.subject_created = subject.created;
        self.exchange_domain(request)
    }

    /// Invoke only after a complete independently pinned baseline inventory.
    /// A successful response asserts membership, never native capture readiness.
    pub fn domain_seal_baseline(&self, observed: &Observation) -> Result<Observation> {
        self.exchange_domain(request(observed, Op::BaselineSeal)?)
    }

    /// Kernel removal requires the retained process object to be signaled; an
    /// inaccessible PID or a user-mode enumeration miss is not exit evidence.
    pub fn domain_reap_exited(&self, observed: &Observation, subject: ProcessIdentity) -> Result<Observation> {
        ensure!(subject.pid > 4 && subject.created != 0 && subject.session == observed.session(),
            "capture retirement identity is invalid");
        let mut request = request(observed, Op::ReapExited)?;
        request.subject_pid = subject.pid; request.subject_created = subject.created;
        self.exchange_domain(request)
    }

    pub fn domain_roster(&self, observed: &Observation) -> Result<Vec<Member>> {
        let mut cursor = 0;
        let mut members = Vec::new();
        let mut identities = BTreeSet::new();
        loop {
            let mut request = request(observed, Op::Enumerate)?;
            request.cursor = cursor; request.count = PAGE as u32;
            let page = self.exchange_domain(request)?;
            ensure!(page.ack.total == observed.ack.total,
                "capture roster changed while collecting its pages");
            for member in page.members {
                ensure!(identities.insert(member.identity), "duplicate identity across capture roster pages");
                members.push(member);
            }
            ensure!(members.len() <= observed.ack.total as usize, "capture roster exceeded its declared count");
            cursor = page.ack.next_cursor;
            if cursor == CAPACITY { break; }
        }
        ensure!(members.len() == observed.ack.total as usize, "capture roster is incomplete");
        Ok(members)
    }

    pub fn domain_arm_launch(&self, observed: &Observation, creator: CreatorThread,
                            nonce: u64, ttl_ms: u32) -> Result<Observation> {
        ensure!(creator.pid > 4 && creator.created != 0 && creator.tid != 0
            && creator.thread_created != 0 && nonce != 0 && (1..=10000).contains(&ttl_ms),
            "capture creator permit is invalid");
        let mut request = request(observed, Op::PermitArm)?;
        request.creator_pid = creator.pid; request.creator_created = creator.created;
        request.creator_tid = creator.tid; request.thread_created = creator.thread_created;
        request.nonce = nonce; request.ttl_ms = ttl_ms;
        self.exchange_domain(request)
    }

    pub fn domain_cancel_launch(&self, observed: &Observation, nonce: u64) -> Result<Observation> {
        ensure!(nonce != 0, "capture launch permit nonce is missing");
        let mut request = request(observed, Op::PermitCancel)?; request.nonce = nonce;
        self.exchange_domain(request)
    }

    pub fn domain_query_launch(&self, observed: &Observation, nonce: u64) -> Result<Observation> {
        ensure!(nonce != 0, "capture launch permit nonce is missing");
        let mut request = request(observed, Op::PermitQuery)?; request.nonce = nonce;
        self.exchange_domain(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Request, Reply) {
        let request = Request { magic: MAGIC, protocol: 2, operation: 3, session: 1,
            gate_generation: 2, roster_generation: 5, count: 32, ..Request::default() };
        let mut reply = Reply::default();
        reply.ack = Ack { magic: MAGIC, protocol: 2, operation: 3, session: 1, gate_generation: 2,
            roster_generation: 5, event_sequence: 3, flags: CLOSED | SEALED, total: 1, returned: 1,
            controller_created: 8, controller_pid: 20, anchor_pid: 21, anchor_created: 9,
            next_cursor: CAPACITY, ..Ack::default() };
        reply.members[0] = MemberWire { pid: 22, session: 1, created: 10, state: 1,
            admitted_sequence: 4, ..MemberWire::default() };
        (request, reply)
    }
    #[test]
    fn observed_member_remains_pending_even_after_baseline_seal() {
        let (request, reply) = fixture();
        let observed = Observation::parse(&request, reply, 160).unwrap();
        assert!(observed.baseline_sealed());
        assert_eq!(observed.members()[0].origin(), PendingOrigin::Observed);
        assert!(!observed.members()[0].exited());
    }
    #[test]
    fn membership_uses_roster_clock_not_independent_process_events() {
        let (request, mut reply) = fixture();
        reply.members[0].exited_sequence = 5;
        assert!(Observation::parse(&request, reply, 160).unwrap().members()[0].exited());
        let (request, mut reply) = fixture();
        reply.ack.event_sequence = 500;
        reply.members[0].admitted_sequence = 6;
        assert!(Observation::parse(&request, reply, 160).is_err());
    }
    #[test]
    fn rejects_stale_pagination_and_truncated_or_oversized_replies() {
        for bytes in [0, 96, 159, 161, 2145] {
            let (request, reply) = fixture(); assert!(Observation::parse(&request, reply, bytes).is_err());
        }
        let (request, mut reply) = fixture(); reply.ack.roster_generation += 1;
        assert!(Observation::parse(&request, reply, 160).is_err());
        let (mut request, mut reply) = fixture(); request.cursor = 4; reply.ack.next_cursor = 4;
        assert!(Observation::parse(&request, reply, 160).is_err());
    }
    #[test]
    fn rejects_unknown_readiness_and_invalid_member_provenance() {
        for state in [0,4,u32::MAX] {
            let (request, mut reply) = fixture(); reply.members[0].state = state;
            assert!(Observation::parse(&request, reply, 160).is_err());
        }
        let (request, mut reply) = fixture(); reply.members[0].state = 3;
        assert!(Observation::parse(&request, reply, 160).is_err());
        let (request, mut reply) = fixture(); reply.members[0].created = 0;
        assert!(Observation::parse(&request, reply, 160).is_err());
        let (request, mut reply) = fixture(); reply.members[0].exited_sequence = 3;
        assert!(Observation::parse(&request, reply, 160).is_err());
    }
    #[test]
    fn rejects_incomplete_seal_and_unrelated_permit_child() {
        let (mut request, mut reply) = fixture(); request.operation = Op::BaselineSeal as u32;
        reply.ack.operation = request.operation; reply.ack.returned = 0; reply.ack.next_cursor = 0; reply.ack.flags |= INCOMPLETE;
        assert!(Observation::parse(&request, reply, 96).is_err());
        let (mut request, mut reply) = fixture(); request.operation = Op::PermitQuery as u32; request.nonce = 50;
        reply.ack.operation = request.operation; reply.ack.nonce = 50; reply.ack.next_cursor = 0; reply.ack.flags |= CONSUMED;
        assert!(Observation::parse(&request, reply, 160).is_err());
    }
    #[test]
    fn rejects_bad_session_and_duplicate_members() {
        assert!(query_request(0).is_err()); assert!(query_request(u32::MAX).is_err());
        let (request, mut reply) = fixture(); reply.ack.returned = 2; reply.ack.total = 2;
        reply.members[1] = reply.members[0];
        assert!(Observation::parse(&request, reply, 224).is_err());
    }
}
