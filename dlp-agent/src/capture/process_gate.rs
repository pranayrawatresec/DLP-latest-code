//! Authenticated control of the kernel's per-session process-creation gate.
//!
//! A closed gate rejects subsequent process-create callbacks. It is NOT proof
//! that processes admitted earlier have finished starting, nor that existing
//! processes, graphics modules, or capture operations are contained. Protocol 1
//! explicitly reports that settling is unverified. Never turn this receipt into
//! a `ProtectionProof` or a sensitive-read permission.
//!
//! Losing a client handle must not reopen the gate: pixels may already have
//! escaped into a reader. Opening requires a deliberate request with the exact
//! kernel generation and anchor identity. Recovery after a service restart uses
//! a fresh authenticated query, not a deserialized status/configuration flag.

use super::admission::ProcessIdentity;
use anyhow::{bail, ensure, Context, Result};

const MAGIC: u32 = 0x5070_6143;
const PROTOCOL: u32 = 1;
const REGISTERED: u32 = 1;
const CLOSED: u32 = 2;
const SETTLING_UNVERIFIED: u32 = 4;
const SEQUENCE_EXHAUSTED: u32 = 8;
const KNOWN_FLAGS: u32 = REGISTERED | CLOSED | SETTLING_UNVERIFIED | SEQUENCE_EXHAUSTED;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
enum Operation {
    Query = 0,
    Close = 1,
    Open = 2,
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
struct Request {
    magic: u32,
    protocol: u32,
    operation: u32,
    session: u32,
    anchor_pid: u32,
    reserved: u32,
    expected_generation: u64,
    anchor_created: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
struct Ack {
    magic: u32,
    protocol: u32,
    flags: u32,
    session: u32,
    generation: u64,
    anchor_pid: u32,
    controller_pid: u32,
    anchor_created: u64,
    controller_created: u64,
    denied_creates: u64,
    event_sequence: u64,
}

const _: () = assert!(std::mem::size_of::<Request>() == 40);
const _: () = assert!(std::mem::size_of::<Ack>() == 64);

/// A kernel observation, not a reusable authorization. Fields are deliberately
/// private and this type has no Deserialize implementation.
#[derive(Clone, Debug)]
pub struct GateObservation {
    ack: Ack,
}

impl GateObservation {
    pub fn session(&self) -> u32 { self.ack.session }
    pub fn generation(&self) -> u64 { self.ack.generation }
    pub fn closed(&self) -> bool { self.ack.flags & CLOSED != 0 }
    pub fn registered(&self) -> bool { self.ack.flags & REGISTERED != 0 }
    pub fn settling_unverified(&self) -> bool { self.ack.flags & SETTLING_UNVERIFIED != 0 }
    pub fn sequence_exhausted(&self) -> bool { self.ack.flags & SEQUENCE_EXHAUSTED != 0 }
    pub fn event_sequence(&self) -> u64 { self.ack.event_sequence }
    pub fn denied_creates(&self) -> u64 { self.ack.denied_creates }

    pub fn anchor(&self) -> Option<ProcessIdentity> {
        (self.ack.anchor_pid != 0).then_some(ProcessIdentity {
            pid: self.ack.anchor_pid,
            created: self.ack.anchor_created,
            session: self.ack.session,
        })
    }

    fn from_ack(request: &Request, ack: Ack, returned: usize) -> Result<Self> {
        ensure!(returned == std::mem::size_of::<Ack>(), "capture process gate reply has an invalid size");
        ensure!(ack.magic == MAGIC && ack.protocol == PROTOCOL, "capture process gate protocol mismatch");
        ensure!(ack.flags & !KNOWN_FLAGS == 0, "capture process gate reply has unknown flags");
        ensure!(ack.session == request.session && ack.session != 0, "capture process gate session mismatch");
        let closed = ack.flags & CLOSED != 0;
        if closed {
            ensure!(ack.flags & REGISTERED != 0 && ack.flags & SETTLING_UNVERIFIED != 0,
                "capture process gate closed-state contract is invalid");
            ensure!(ack.generation != 0 && ack.anchor_pid > 4 && ack.anchor_created != 0
                && ack.controller_pid > 4 && ack.controller_created != 0,
                "capture process gate closed-state identities are invalid");
        }
        match request.operation {
            value if value == Operation::Query as u32 => {}
            value if value == Operation::Close as u32 => {
                ensure!(closed && ack.flags & SEQUENCE_EXHAUSTED == 0,
                    "capture process gate did not establish a usable closure");
                ensure!(ack.anchor_pid == request.anchor_pid && ack.anchor_created == request.anchor_created,
                    "capture process gate closure belongs to another anchor");
                ensure!(ack.generation > request.expected_generation,
                    "capture process gate closure did not advance its generation");
            }
            value if value == Operation::Open as u32 => {
                ensure!(!closed && ack.generation > request.expected_generation,
                    "capture process gate did not acknowledge opening this generation");
            }
            _ => bail!("unsupported capture process gate operation"),
        }
        Ok(Self { ack })
    }
}

fn query_request(session: u32) -> Result<Request> {
    ensure!(session != 0, "capture process gate cannot target session zero");
    Ok(Request {
        magic: MAGIC, protocol: PROTOCOL, operation: Operation::Query as u32,
        session, anchor_pid: 0, reserved: 0, expected_generation: 0, anchor_created: 0,
    })
}

fn close_request(observation: &GateObservation, anchor: ProcessIdentity) -> Result<Request> {
    ensure!(observation.registered() && !observation.sequence_exhausted(),
        "capture process gate registration or generation is unavailable");
    ensure!(!observation.closed(), "capture process gate is already closed; query its existing owner");
    ensure!(anchor.pid > 4 && anchor.created != 0 && anchor.session == observation.session(),
        "capture process gate anchor identity does not match the observed session");
    let mut request = query_request(anchor.session)?;
    request.operation = Operation::Close as u32;
    request.expected_generation = observation.generation();
    request.anchor_pid = anchor.pid;
    request.anchor_created = anchor.created;
    Ok(request)
}

fn open_request(observation: &GateObservation) -> Result<Request> {
    ensure!(observation.closed(), "capture process gate is not closed");
    let anchor = observation.anchor().context("capture process gate anchor is unavailable")?;
    let mut request = query_request(observation.session())?;
    request.operation = Operation::Open as u32;
    request.expected_generation = observation.generation();
    request.anchor_pid = anchor.pid;
    request.anchor_created = anchor.created;
    Ok(request)
}

/// This client does not activate process restrictions at construction, query, or
/// drop. Mutations are only explicit operations by the running scanner service;
/// the kernel authenticates its live process and service SID on each request.
#[cfg(windows)]
pub struct Client {
    port: ::windows::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl Client {
    pub fn connect() -> Result<Self> {
        use ::windows::{core::w, Win32::Storage::InstallableFileSystems::FilterConnectCommunicationPort};
        let role = crate::exfil::DLP_EXFIL_VERSION;
        let port = unsafe {
            FilterConnectCommunicationPort(w!("\\DlpFltPort"), 0,
                Some((&role as *const u32).cast()), std::mem::size_of::<u32>() as u16, None)
        }.context("capture process gate control connection failed")?;
        Ok(Self { port })
    }

    pub(super) fn exchange_bytes(&self, input: &[u8], output: &mut [u8]) -> Result<usize> {
        use ::windows::Win32::Storage::InstallableFileSystems::FilterSendMessage;
        let mut returned = 0;
        unsafe {
            FilterSendMessage(self.port, input.as_ptr().cast(), input.len().try_into()?,
                Some(output.as_mut_ptr().cast()), output.len().try_into()?, &mut returned)
        }.context("capture domain control request failed; query current state before recovery")?;
        ensure!(returned as usize <= output.len(), "capture domain reply exceeds its buffer");
        Ok(returned as usize)
    }

    fn exchange(&self, request: Request) -> Result<GateObservation> {
        use ::windows::Win32::Storage::InstallableFileSystems::FilterSendMessage;
        let mut ack = Ack::default();
        let mut returned = 0;
        unsafe {
            FilterSendMessage(self.port, (&request as *const Request).cast(),
                std::mem::size_of::<Request>() as u32,
                Some((&mut ack as *mut Ack).cast()), std::mem::size_of::<Ack>() as u32,
                &mut returned)
        }.context("capture process gate request failed; closure state must be queried before retry/recovery")?;
        GateObservation::from_ack(&request, ack, returned as usize)
    }

    pub fn query(&self, session: u32) -> Result<GateObservation> {
        self.exchange(query_request(session)?)
    }

    pub fn close(&self, observation: &GateObservation, anchor: ProcessIdentity) -> Result<GateObservation> {
        self.exchange(close_request(observation, anchor)?)
    }

    /// Only call after a verified end of protected-content exposure or an
    /// explicit maintenance/recovery decision. Reader exit alone is not enough.
    pub fn open(&self, observation: &GateObservation) -> Result<GateObservation> {
        self.exchange(open_request(observation)?)
    }
}

#[cfg(windows)]
impl Drop for Client {
    fn drop(&mut self) {
        let _ = unsafe { ::windows::Win32::Foundation::CloseHandle(self.port) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observed(closed: bool, generation: u64) -> GateObservation {
        let request = query_request(1).unwrap();
        GateObservation::from_ack(&request, Ack {
            magic: MAGIC, protocol: PROTOCOL,
            flags: REGISTERED | if closed { CLOSED | SETTLING_UNVERIFIED } else { 0 },
            session: 1, generation, anchor_pid: 20, anchor_created: 100,
            controller_pid: 30, controller_created: 200, event_sequence: 5,
            ..Ack::default()
        }, 64).unwrap()
    }

    #[test]
    fn kernel_closure_never_implies_settled_processes() {
        let observed = observed(true, 7);
        assert!(observed.closed() && observed.settling_unverified());
        let mut ack = observed.ack;
        ack.flags &= !SETTLING_UNVERIFIED;
        assert!(GateObservation::from_ack(&query_request(1).unwrap(), ack, 64).is_err());
    }

    #[test]
    fn cannot_close_wrong_session_reused_pid_or_already_closed_gate() {
        let observation = observed(false, 4);
        let mut anchor = ProcessIdentity { pid: 20, created: 100, session: 1 };
        let request = close_request(&observation, anchor).unwrap();
        let mut ack = observed(true, 5).ack;
        assert!(GateObservation::from_ack(&request, ack, 64).is_ok());
        ack.anchor_created += 1;
        assert!(GateObservation::from_ack(&request, ack, 64).is_err());
        anchor.session = 2;
        assert!(close_request(&observation, anchor).is_err());
        anchor.session = 1;
        assert!(close_request(&observed(true, 5), anchor).is_err());
    }

    #[test]
    fn open_requires_exact_anchor_and_new_kernel_generation() {
        let observation = observed(true, 9);
        let request = open_request(&observation).unwrap();
        assert_eq!(request.expected_generation, 9);
        assert_eq!(request.anchor_pid, 20);
        assert_eq!(request.anchor_created, 100);
        assert!(GateObservation::from_ack(&request, observation.ack, 64).is_err());
        assert!(GateObservation::from_ack(&request, observed(false, 9).ack, 64).is_err());
        assert!(GateObservation::from_ack(&request, observed(false, 10).ack, 64).is_ok());
        assert!(open_request(&observed(false, 10)).is_err());
    }

    #[test]
    fn rejects_truncated_cross_session_and_unknown_protocol_replies() {
        let request = query_request(1).unwrap();
        let ack = observed(true, 1).ack;
        for returned in [0, 16, 56, 63, 65] {
            assert!(GateObservation::from_ack(&request, ack, returned).is_err());
        }
        let mut invalid = ack;
        invalid.session = 2;
        assert!(GateObservation::from_ack(&request, invalid, 64).is_err());
        invalid = ack; invalid.protocol += 1;
        assert!(GateObservation::from_ack(&request, invalid, 64).is_err());
        invalid = ack; invalid.flags |= 16;
        assert!(GateObservation::from_ack(&request, invalid, 64).is_err());
        assert!(query_request(0).is_err());
    }

    #[test]
    fn uncertain_counter_state_never_becomes_new_closure() {
        let mut observation = observed(false, 6);
        let anchor = ProcessIdentity { pid: 20, created: 100, session: 1 };
        observation.ack.flags |= SEQUENCE_EXHAUSTED;
        assert!(close_request(&observation, anchor).is_err());
        observation.ack.flags = 0;
        assert!(close_request(&observation, anchor).is_err());
        let request = close_request(&observed(false, 6), anchor).unwrap();
        assert!(GateObservation::from_ack(&request, observed(true, 6).ack, 64).is_err());
    }
}
