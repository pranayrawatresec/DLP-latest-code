//! Admission contract for releasing a sensitive document to a managed session.
//!
//! A successful DLL injection is deliberately not evidence for this contract.
//! Evidence must come from a trusted runtime coordinator and a kernel launch
//! barrier. No type in this module is deserializable from policy or status JSON.
//!
//! The coordinator must close process admission before taking its inventory,
//! publish capture denial, and drain previously admitted capture operations.
//! Every member of the managed capture domain must acknowledge that revision.
//! The barrier must remain closed while protected pixels may remain visible.
//! New processes, module implementations, policy changes and lost health revoke
//! the proof by advancing a generation or clearing barrier/liveness state.
//!
//! `admit_sensitive_read` checks evidence; it does not implement those barriers.
//! Its caller must hold the real domain lease through the kernel's authorization
//! decision. A check followed by an unguarded release would recreate the race.

use std::collections::BTreeSet;

/// The bounded API paths for which the runtime has actually installed guards.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CapturePaths(u8);

impl CapturePaths {
    pub const NONE: Self = Self(0);
    pub const GDI_DISPLAY: Self = Self(1);
    pub const PRINT_WINDOW: Self = Self(2);
    pub const DXGI_DUPLICATION: Self = Self(4);
    pub const WINDOWS_GRAPHICS_CAPTURE: Self = Self(8);
    pub const IMPLEMENTED: Self = Self(15);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn covers(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }
    pub const fn wire(self) -> u32 { self.0 as u32 }
    pub const fn from_wire(value: u32) -> Option<Self> {
        if value != 0 && value & !15 == 0 { Some(Self(value as u8)) } else { None }
    }
}

/// PID reuse must never transfer an old process's capture authorization.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub created: u64,
    pub session: u32,
}

impl ProcessIdentity {
    fn valid_for(self, session: u32) -> bool {
        self.pid > 4 && self.created != 0 && self.session == session && session != 0
    }
}

/// A capture denial acknowledgement from one admitted process.
///
/// All path guards must prevent both new capture calls and delivery from
/// existing capture objects. Module admission must prevent a later unguarded
/// implementation from appearing. A polling module watcher cannot assert this.
#[derive(Clone, Debug)]
pub struct ProcessEvidence {
    pub identity: ProcessIdentity,
    /// Guarded processes can invoke the supported capture APIs and therefore
    /// need native path/drain evidence. Reviewed non-capturers are exact-image
    /// members of an enforced fresh-session profile: they have no capture
    /// implementation or pre-existing capture object and cannot admit another
    /// module while the proof is live.
    pub role: ProcessRole,
    pub paths: CapturePaths,
    pub policy_revision: u64,
    pub barrier_generation: u64,
    pub module_generation: u64,
    pub capture_calls_in_flight: u32,
    pub module_admission_closed: bool,
    pub existing_objects_guarded: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ProcessRole {
    GuardedCapturer,
    ReviewedNonCapturer,
}

/// Evidence collected after the process barrier closes and captures drain.
///
/// This is runtime evidence, never a user-configurable protection switch.
/// `members` must describe the entire declared managed capture domain. Merely
/// omitting an inaccessible process is not a complete inventory. Unreviewed
/// Windows capture brokers must prevent this evidence from being issued.
#[derive(Clone, Debug)]
pub struct ProtectionEvidence {
    pub session: u32,
    pub policy_revision: u64,
    pub barrier_generation: u64,
    pub process_generation: u64,
    pub module_generation: u64,
    pub observed_at_ms: u64,
    pub expires_at_ms: u64,
    pub process_admission_closed: bool,
    pub inventory_complete: bool,
    pub unresolved_existing_capturers: u32,
    pub pending_process_admissions: u32,
    pub members: Vec<ProcessEvidence>,
}

/// Current facts read under the same domain lease as the read authorization.
#[derive(Clone, Debug)]
pub struct DomainState {
    pub session: u32,
    pub policy_revision: u64,
    pub barrier_generation: u64,
    pub process_generation: u64,
    pub module_generation: u64,
    pub process_admission_closed: bool,
    pub coordinator_alive: bool,
    /// A current, complete roster, including the document reader itself.
    pub live_members: Vec<ProcessIdentity>,
}

#[derive(Clone, Copy, Debug)]
pub struct SensitiveRead {
    pub reader: ProcessIdentity,
    pub required_paths: CapturePaths,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AdmissionDenied {
    NoProtectionEvidence,
    InvalidIdentity,
    EmptyCaptureContract,
    InvalidGeneration,
    InvalidLifetime,
    ProcessAdmissionOpen,
    IncompleteInventory,
    UnresolvedCapturers,
    PendingProcessAdmission,
    MissingDomainMembers,
    DuplicateDomainMember,
    StalePolicy,
    StaleBarrier,
    ChangedProcessDomain,
    ChangedModuleDomain,
    CaptureCallsInFlight,
    ModuleAdmissionOpen,
    ExistingObjectsUnverified,
    MissingCapturePaths,
    CoordinatorUnavailable,
    ClockMovedBackwards,
    EvidenceExpired,
    ReaderOutsideDomain,
}

impl AdmissionDenied {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoProtectionEvidence => "capture protection has not been established",
            Self::InvalidIdentity => "capture domain has an invalid process or session identity",
            Self::EmptyCaptureContract => "no supported capture paths were requested",
            Self::InvalidGeneration => "capture protection has no valid generation",
            Self::InvalidLifetime => "capture evidence has no bounded valid lifetime",
            Self::ProcessAdmissionOpen => "new capture-capable processes are not contained",
            Self::IncompleteInventory => "capture domain inventory is incomplete",
            Self::UnresolvedCapturers => "an existing capturer is not covered",
            Self::PendingProcessAdmission => "a process admission has not settled",
            Self::MissingDomainMembers => "capture domain has no verified members",
            Self::DuplicateDomainMember => "capture domain contains a duplicate process identity",
            Self::StalePolicy => "capture evidence belongs to another policy revision",
            Self::StaleBarrier => "capture evidence belongs to another admission barrier",
            Self::ChangedProcessDomain => "capture process membership changed",
            Self::ChangedModuleDomain => "capture module coverage changed",
            Self::CaptureCallsInFlight => "an earlier capture operation has not finished",
            Self::ModuleAdmissionOpen => "future capture implementations are not contained",
            Self::ExistingObjectsUnverified => "previously created capture objects are unverified",
            Self::MissingCapturePaths => "a process is missing a required capture guard",
            Self::CoordinatorUnavailable => "capture coordinator is unavailable",
            Self::ClockMovedBackwards => "capture evidence clock is inconsistent",
            Self::EvidenceExpired => "capture evidence expired",
            Self::ReaderOutsideDomain => "document reader is outside the protected capture domain",
        }
    }
}

/// Validated evidence. Its private fields prevent a public `ready = true` API.
#[derive(Clone, Debug)]
pub struct ProtectionProof {
    evidence: ProtectionEvidence,
    covered_paths: CapturePaths,
}

impl ProtectionProof {
    /// Validate trusted runtime observations. This does not create coverage.
    pub fn verify(evidence: ProtectionEvidence) -> Result<Self, AdmissionDenied> {
        use AdmissionDenied::*;
        if evidence.session == 0 {
            return Err(InvalidIdentity);
        }
        if evidence.policy_revision == 0
            || evidence.barrier_generation == 0
            || evidence.process_generation == 0
            || evidence.module_generation == 0
        {
            return Err(InvalidGeneration);
        }
        if evidence.observed_at_ms == 0 || evidence.expires_at_ms <= evidence.observed_at_ms {
            return Err(InvalidLifetime);
        }
        if !evidence.process_admission_closed {
            return Err(ProcessAdmissionOpen);
        }
        if !evidence.inventory_complete {
            return Err(IncompleteInventory);
        }
        if evidence.unresolved_existing_capturers != 0 {
            return Err(UnresolvedCapturers);
        }
        if evidence.pending_process_admissions != 0 {
            return Err(PendingProcessAdmission);
        }
        if evidence.members.is_empty() {
            return Err(MissingDomainMembers);
        }
        let mut identities = BTreeSet::new();
        let mut covered_paths = CapturePaths::IMPLEMENTED;
        for member in &evidence.members {
            if !member.identity.valid_for(evidence.session) {
                return Err(InvalidIdentity);
            }
            if !identities.insert(member.identity) {
                return Err(DuplicateDomainMember);
            }
            if member.policy_revision != evidence.policy_revision {
                return Err(StalePolicy);
            }
            if member.barrier_generation != evidence.barrier_generation {
                return Err(StaleBarrier);
            }
            if member.module_generation != evidence.module_generation {
                return Err(ChangedModuleDomain);
            }
            if member.capture_calls_in_flight != 0 {
                return Err(CaptureCallsInFlight);
            }
            if !member.module_admission_closed {
                return Err(ModuleAdmissionOpen);
            }
            match member.role {
                ProcessRole::GuardedCapturer => {
                    if !member.existing_objects_guarded {
                        return Err(ExistingObjectsUnverified);
                    }
                    covered_paths = CapturePaths(covered_paths.0 & member.paths.0);
                }
                ProcessRole::ReviewedNonCapturer => {
                    // A non-capturer is an exclusion proven by the external
                    // enforced profile, not an uninstrumented capture process.
                    // Any path bit/object claim would mix the two evidence kinds.
                    if member.paths != CapturePaths::NONE || member.existing_objects_guarded {
                        return Err(ExistingObjectsUnverified);
                    }
                }
            }
        }
        Ok(Self {
            evidence,
            covered_paths,
        })
    }
}

/// A short-lived authorization result, not a reusable clean-file cache entry.
///
/// The caller must keep the actual domain lease held until release is committed.
/// The generations identify that lease; they do not substitute for holding it.
#[derive(Debug, Eq, PartialEq)]
pub struct ReadPermit {
    session: u32,
    policy_revision: u64,
    barrier_generation: u64,
    expires_at_ms: u64,
}

pub fn admit_sensitive_read(
    request: SensitiveRead,
    proof: Option<&ProtectionProof>,
    current: &DomainState,
    now_ms: u64,
) -> Result<ReadPermit, AdmissionDenied> {
    use AdmissionDenied::*;
    if !request.reader.valid_for(current.session) {
        return Err(InvalidIdentity);
    }
    if request.required_paths == CapturePaths::NONE {
        return Err(EmptyCaptureContract);
    }
    let proof = proof.ok_or(NoProtectionEvidence)?;
    let evidence = &proof.evidence;
    if evidence.session != current.session {
        return Err(InvalidIdentity);
    }
    if !current.coordinator_alive {
        return Err(CoordinatorUnavailable);
    }
    if !current.process_admission_closed {
        return Err(ProcessAdmissionOpen);
    }
    if current.policy_revision != evidence.policy_revision {
        return Err(StalePolicy);
    }
    if current.barrier_generation != evidence.barrier_generation {
        return Err(StaleBarrier);
    }
    if current.process_generation != evidence.process_generation {
        return Err(ChangedProcessDomain);
    }
    if current.module_generation != evidence.module_generation {
        return Err(ChangedModuleDomain);
    }
    if now_ms < evidence.observed_at_ms {
        return Err(ClockMovedBackwards);
    }
    if now_ms >= evidence.expires_at_ms {
        return Err(EvidenceExpired);
    }
    if !proof.covered_paths.covers(request.required_paths) {
        return Err(MissingCapturePaths);
    }
    let live: BTreeSet<_> = current.live_members.iter().copied().collect();
    if live.len() != current.live_members.len() {
        return Err(DuplicateDomainMember);
    }
    let proved: BTreeSet<_> = evidence.members.iter().map(|m| m.identity).collect();
    if live != proved {
        return Err(ChangedProcessDomain);
    }
    if !live.contains(&request.reader) {
        return Err(ReaderOutsideDomain);
    }
    Ok(ReadPermit {
        session: current.session,
        policy_revision: current.policy_revision,
        barrier_generation: current.barrier_generation,
        expires_at_ms: evidence.expires_at_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (ProtectionEvidence, DomainState, SensitiveRead) {
        let reader = ProcessIdentity {
            pid: 120,
            created: 900,
            session: 1,
        };
        let capturer = ProcessIdentity {
            pid: 124,
            created: 901,
            session: 1,
        };
        let members = [reader, capturer]
            .into_iter()
            .map(|identity| ProcessEvidence {
                identity,
                role: ProcessRole::GuardedCapturer,
                paths: CapturePaths::IMPLEMENTED,
                policy_revision: 6,
                barrier_generation: 3,
                module_generation: 5,
                capture_calls_in_flight: 0,
                module_admission_closed: true,
                existing_objects_guarded: true,
            })
            .collect();
        (
            ProtectionEvidence {
                session: 1,
                policy_revision: 6,
                barrier_generation: 3,
                process_generation: 4,
                module_generation: 5,
                observed_at_ms: 1_000,
                expires_at_ms: 1_250,
                process_admission_closed: true,
                inventory_complete: true,
                unresolved_existing_capturers: 0,
                pending_process_admissions: 0,
                members,
            },
            DomainState {
                session: 1,
                policy_revision: 6,
                barrier_generation: 3,
                process_generation: 4,
                module_generation: 5,
                process_admission_closed: true,
                coordinator_alive: true,
                live_members: vec![reader, capturer],
            },
            SensitiveRead {
                reader,
                required_paths: CapturePaths::IMPLEMENTED,
            },
        )
    }

    #[test]
    fn closed_complete_drained_domain_can_admit_sensitive_content() {
        let (evidence, current, request) = fixture();
        let proof = ProtectionProof::verify(evidence).unwrap();
        assert!(admit_sensitive_read(request, Some(&proof), &current, 1_100).is_ok());
    }

    #[test]
    fn missing_proof_never_degrades_to_injection_success() {
        let (_, current, request) = fixture();
        assert_eq!(
            admit_sensitive_read(request, None, &current, 1_100),
            Err(AdmissionDenied::NoProtectionEvidence)
        );
    }

    #[test]
    fn policy_publication_must_drain_previous_capture_operations() {
        let (mut evidence, _, _) = fixture();
        evidence.members[1].capture_calls_in_flight = 1;
        assert_eq!(
            ProtectionProof::verify(evidence).unwrap_err(),
            AdmissionDenied::CaptureCallsInFlight
        );
    }

    #[test]
    fn process_and_module_polling_are_not_admission_barriers() {
        let (mut evidence, _, _) = fixture();
        evidence.process_admission_closed = false;
        assert_eq!(
            ProtectionProof::verify(evidence.clone()).unwrap_err(),
            AdmissionDenied::ProcessAdmissionOpen
        );
        evidence.process_admission_closed = true;
        evidence.members[1].module_admission_closed = false;
        assert_eq!(
            ProtectionProof::verify(evidence).unwrap_err(),
            AdmissionDenied::ModuleAdmissionOpen
        );
    }

    #[test]
    fn unverified_cached_capture_objects_prevent_admission() {
        let (mut evidence, _, _) = fixture();
        evidence.members[1].existing_objects_guarded = false;
        assert_eq!(
            ProtectionProof::verify(evidence).unwrap_err(),
            AdmissionDenied::ExistingObjectsUnverified
        );
    }

    #[test]
    fn exact_profile_non_capturers_do_not_need_fake_path_or_object_receipts() {
        let (mut evidence, current, request) = fixture();
        evidence.members[1].role = ProcessRole::ReviewedNonCapturer;
        evidence.members[1].paths = CapturePaths::NONE;
        evidence.members[1].existing_objects_guarded = false;
        let proof = ProtectionProof::verify(evidence.clone()).unwrap();
        assert!(admit_sensitive_read(request, Some(&proof), &current, 1_100).is_ok());

        evidence.members[1].paths = CapturePaths::GDI_DISPLAY;
        assert_eq!(ProtectionProof::verify(evidence.clone()).unwrap_err(),
            AdmissionDenied::ExistingObjectsUnverified);
        evidence.members[1].paths = CapturePaths::NONE;
        evidence.members[1].existing_objects_guarded = true;
        assert_eq!(ProtectionProof::verify(evidence).unwrap_err(),
            AdmissionDenied::ExistingObjectsUnverified);
    }

    #[test]
    fn unresolved_or_in_flight_process_creation_prevents_proof() {
        let (mut evidence, _, _) = fixture();
        evidence.unresolved_existing_capturers = 1;
        assert_eq!(
            ProtectionProof::verify(evidence.clone()).unwrap_err(),
            AdmissionDenied::UnresolvedCapturers
        );
        evidence.unresolved_existing_capturers = 0;
        evidence.pending_process_admissions = 1;
        assert_eq!(
            ProtectionProof::verify(evidence).unwrap_err(),
            AdmissionDenied::PendingProcessAdmission
        );
    }

    #[test]
    fn all_domain_members_need_every_required_capture_path() {
        let (mut evidence, current, request) = fixture();
        evidence.members[1].paths = CapturePaths::GDI_DISPLAY.union(CapturePaths::PRINT_WINDOW);
        let proof = ProtectionProof::verify(evidence).unwrap();
        assert_eq!(
            admit_sensitive_read(request, Some(&proof), &current, 1_100),
            Err(AdmissionDenied::MissingCapturePaths)
        );
        let gdi = SensitiveRead {
            required_paths: CapturePaths::GDI_DISPLAY,
            ..request
        };
        assert!(admit_sensitive_read(gdi, Some(&proof), &current, 1_100).is_ok());
    }

    #[test]
    fn process_exit_launch_and_pid_reuse_revoke_the_proof() {
        let (evidence, mut current, request) = fixture();
        let proof = ProtectionProof::verify(evidence).unwrap();
        current.live_members[1].created += 1;
        assert_eq!(
            admit_sensitive_read(request, Some(&proof), &current, 1_100),
            Err(AdmissionDenied::ChangedProcessDomain)
        );
        current.live_members[1].created -= 1;
        current.process_generation += 1;
        assert_eq!(
            admit_sensitive_read(request, Some(&proof), &current, 1_100),
            Err(AdmissionDenied::ChangedProcessDomain)
        );
    }

    #[test]
    fn policy_barrier_and_module_changes_revoke_the_proof() {
        let (evidence, current, request) = fixture();
        let proof = ProtectionProof::verify(evidence).unwrap();
        for (changed, expected) in [
            (
                DomainState {
                    policy_revision: 7,
                    ..current.clone()
                },
                AdmissionDenied::StalePolicy,
            ),
            (
                DomainState {
                    barrier_generation: 4,
                    ..current.clone()
                },
                AdmissionDenied::StaleBarrier,
            ),
            (
                DomainState {
                    module_generation: 6,
                    ..current.clone()
                },
                AdmissionDenied::ChangedModuleDomain,
            ),
            (
                DomainState {
                    coordinator_alive: false,
                    ..current.clone()
                },
                AdmissionDenied::CoordinatorUnavailable,
            ),
            (
                DomainState {
                    process_admission_closed: false,
                    ..current.clone()
                },
                AdmissionDenied::ProcessAdmissionOpen,
            ),
        ] {
            assert_eq!(
                admit_sensitive_read(request, Some(&proof), &changed, 1_100),
                Err(expected)
            );
        }
    }

    #[test]
    fn proof_cannot_outlive_its_monotonic_lease() {
        let (evidence, current, request) = fixture();
        let proof = ProtectionProof::verify(evidence).unwrap();
        assert_eq!(
            admit_sensitive_read(request, Some(&proof), &current, 999),
            Err(AdmissionDenied::ClockMovedBackwards)
        );
        assert_eq!(
            admit_sensitive_read(request, Some(&proof), &current, 1_250),
            Err(AdmissionDenied::EvidenceExpired)
        );
    }

    #[test]
    fn empty_or_duplicate_inventory_cannot_make_a_vacuous_proof() {
        let (mut evidence, _, _) = fixture();
        evidence.members.push(evidence.members[0].clone());
        assert_eq!(
            ProtectionProof::verify(evidence.clone()).unwrap_err(),
            AdmissionDenied::DuplicateDomainMember
        );
        evidence.members.clear();
        assert_eq!(
            ProtectionProof::verify(evidence).unwrap_err(),
            AdmissionDenied::MissingDomainMembers
        );
    }

    #[test]
    fn a_reader_outside_the_verified_domain_cannot_receive_content() {
        let (evidence, current, mut request) = fixture();
        let proof = ProtectionProof::verify(evidence).unwrap();
        request.reader.pid += 100;
        assert_eq!(
            admit_sensitive_read(request, Some(&proof), &current, 1_100),
            Err(AdmissionDenied::ReaderOutsideDomain)
        );
    }
}
