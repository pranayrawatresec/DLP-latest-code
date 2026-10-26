//! Managed-session capture coordinator.
//!
//! Version 1 deliberately supports a strict profile made only of reviewed
//! non-capturers.  App Control closes module admission and the kernel process
//! gate closes process admission before sensitive bytes are released.  A future
//! guarded-capturer profile must add controlled-startup and existing-object
//! evidence; this implementation refuses such a rule instead of inventing it.

use super::{
    admission::{self, CapturePaths, DomainState, ProcessEvidence, ProcessIdentity,
        ProcessRole, ProtectionEvidence, ProtectionProof, SensitiveRead},
    process_domain, process_gate, profile::{ManagedProfile, MatchedMember, ProcessSnapshot},
    proof,
};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, BTreeSet}, fs::File, path::{Path, PathBuf}, sync::Mutex};

const PROFILE_FILE: &str = "capture-domain-v1.json";
const PROOF_TTL_MS: u32 = 4_000;
const READER_TTL_MS: u32 = 4_000;

struct ActiveDomain {
    profile: ManagedProfile,
    profile_generation: u64,
    observation: process_domain::Observation,
    proof: ProtectionProof,
    kernel: proof::State,
    members: Vec<MatchedMember>,
    authorized_readers: BTreeSet<ProcessIdentity>,
    refresh_readers_at_ms: u64,
    _locks: Vec<File>,
}

#[derive(Clone, Debug, Default)]
pub struct CoordinatorStatus {
    pub ready: bool,
    pub profile_id: Option<String>,
    pub session: Option<u32>,
    pub members: usize,
    pub error: Option<String>,
}

struct Runtime {
    active: Option<ActiveDomain>,
    status: CoordinatorStatus,
}

static RUNTIME: Mutex<Runtime> = Mutex::new(Runtime {
    active: None,
    status: CoordinatorStatus { ready: false, profile_id: None, session: None, members: 0, error: None },
});

pub fn status() -> CoordinatorStatus {
    RUNTIME.lock().unwrap_or_else(|p| p.into_inner()).status.clone()
}

fn profile_path(state_dir: &Path) -> PathBuf { state_dir.join(PROFILE_FILE) }

#[cfg(windows)]
fn tick_ms() -> u64 {
    #[link(name = "kernel32")]
    unsafe extern "system" { fn GetTickCount64() -> u64; }
    unsafe { GetTickCount64() }
}

#[cfg(not(windows))]
fn tick_ms() -> u64 { 1 }

fn profile_generation(path: &Path) -> Result<u64> {
    let bytes = std::fs::read(path)?;
    let digest = Sha256::digest(&bytes);
    let mut value = u64::from_le_bytes(digest[..8].try_into().unwrap());
    if value == 0 { value = 1; }
    Ok(value)
}

fn evidence(profile: &ManagedProfile, generation: u64,
    observation: &process_domain::Observation, members: &[MatchedMember], now: u64)
    -> Result<ProtectionProof> {
    ensure!(members.iter().all(|m| m.role == ProcessRole::ReviewedNonCapturer),
        "managed-session v1 refuses capture-capable baseline processes; controlled-startup evidence is required");
    let policy_revision = super::revision();
    ProtectionProof::verify(ProtectionEvidence {
        session: profile.session_id,
        policy_revision,
        barrier_generation: observation.gate_generation(),
        process_generation: observation.roster_generation(),
        module_generation: generation,
        observed_at_ms: now,
        expires_at_ms: now + u64::from(PROOF_TTL_MS),
        process_admission_closed: observation.closed(),
        inventory_complete: observation.baseline_sealed() && !observation.incomplete(),
        unresolved_existing_capturers: 0,
        pending_process_admissions: u32::from(observation.permit_armed()),
        members: members.iter().map(|member| ProcessEvidence {
            identity: member.identity,
            role: member.role,
            paths: CapturePaths::NONE,
            policy_revision,
            barrier_generation: observation.gate_generation(),
            module_generation: generation,
            capture_calls_in_flight: 0,
            module_admission_closed: true,
            existing_objects_guarded: false,
        }).collect(),
    }).map_err(|error| anyhow::anyhow!(error.as_str()))
}

fn current_state(active: &ActiveDomain, observation: &process_domain::Observation,
                 roster: &[process_domain::Member]) -> DomainState {
    DomainState {
        session: active.profile.session_id,
        policy_revision: super::revision(),
        barrier_generation: observation.gate_generation(),
        process_generation: observation.roster_generation(),
        module_generation: active.profile_generation,
        process_admission_closed: observation.closed(),
        coordinator_alive: true,
        live_members: roster.iter().filter(|m| !m.exited()).map(|m| m.identity()).collect(),
    }
}

#[cfg(windows)]
fn hash_image(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut file = File::open(path)?; let mut digest = Sha256::new(); let mut bytes = [0u8;32768];
    loop { let n=file.read(&mut bytes)?; if n==0 {break;} digest.update(&bytes[..n]); }
    Ok(format!("{:X}", digest.finalize()))
}

#[cfg(windows)]
fn accessible_inventory(session: u32) -> Result<Vec<ProcessSnapshot>> {
    let processes = crate::exfil::enumerate_processes_with_image()
        .context("capture process inventory failed")?;
    let mut hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut result = Vec::new();
    for (pid, image, created) in processes {
        if pid <= 4 || image.is_empty() || created == 0 { continue; }
        let Ok((reader, _)) = super::windows::identity(pid) else { continue; };
        if reader.session != session || reader.created != created { continue; }
        let path = std::fs::canonicalize(image)?;
        let key = path.to_string_lossy().to_ascii_lowercase();
        let hash = if let Some(value) = hashes.get(&key) { value.clone() } else {
            let value = hash_image(&path)?; hashes.insert(key, value.clone()); value
        };
        let name = path.file_stem().context("capture process image has no name")?.to_string_lossy().into_owned();
        result.push(ProcessSnapshot { identity: ProcessIdentity { pid, created, session },
            name, image: Some(path), sha256: Some(hash) });
    }
    Ok(result)
}

#[cfg(windows)]
fn establish(state_dir: &Path) -> Result<ActiveDomain> {
    let path = profile_path(state_dir);
    let profile = ManagedProfile::load(&path)?;
    ensure!(super::policy().mode == super::Mode::Enforce,
        "managed capture domain activates only in Enforce");
    ensure!(super::OBSERVER_READY.load(std::sync::atomic::Ordering::Acquire),
        "capture observer has not acknowledged the current policy");
    let locks = super::windows::verify_managed_profile(&path, &profile)?;
    let generation = profile_generation(&path)?;
    let accessible = accessible_inventory(profile.session_id)?;
    let anchor = accessible.iter().filter_map(|process|
        profile.match_process(process).ok().map(|(_, member)| member)).find(|m| m.anchor)
        .context("managed capture profile anchor is not running with its pinned image")?;

    let client = process_gate::Client::connect()?;
    let gate = client.query(profile.session_id)?;
    let gate = if gate.closed() {
        ensure!(gate.anchor() == Some(anchor.identity),
            "existing capture process gate belongs to another anchor");
        gate
    } else { client.close(&gate, anchor.identity)? };
    ensure!(gate.closed(), "capture process admission did not close");

    let mut observation = client.domain_query(profile.session_id)?;
    ensure!(observation.closed() && observation.gate_generation() == gate.generation(),
        "kernel process-domain generations disagree");
    // Union the callback roster with every independently pinned process we can
    // open. Protected system members must already be represented by the kernel.
    for process in &accessible {
        observation = client.domain_add_baseline(&observation, process.identity)?;
    }
    let roster = client.domain_roster(&observation)?;
    let inventory = super::windows::managed_inventory(profile.session_id, &roster)?;
    let members = profile.match_inventory(&inventory)?;
    ensure!(members.iter().all(|m| m.role == ProcessRole::ReviewedNonCapturer),
        "managed-session v1 cannot admit a capture-capable baseline process");
    observation = client.domain_seal_baseline(&observation)?;
    let roster = client.domain_roster(&observation)?;
    let proved: BTreeSet<_> = members.iter().map(|m| m.identity).collect();
    let kernel: BTreeSet<_> = roster.iter().filter(|m| !m.exited()).map(|m| m.identity()).collect();
    ensure!(proved == kernel, "capture profile membership changed while sealing the baseline");

    let now = tick_ms();
    let proof = evidence(&profile, generation, &observation, &members, now)?;
    let current = current_state(&ActiveDomain {
        profile: profile.clone(), profile_generation: generation, observation: observation.clone(),
        proof: proof.clone(), kernel: client.proof_query(profile.session_id)?,
        members: members.clone(), authorized_readers: BTreeSet::new(), refresh_readers_at_ms: 0,
        _locks: Vec::new(),
    }, &observation, &roster);
    // Validate one eligible reader against the same proof/state shape before
    // asking the kernel to accept the service assertion.
    let sample = members.iter().find(|m| m.sensitive_reader)
        .context("capture profile has no live sensitive reader")?;
    admission::admit_sensitive_read(SensitiveRead { reader: sample.identity,
        required_paths: profile.required_capture_paths() }, Some(&proof), &current, now)
        .map_err(|error| anyhow::anyhow!(error.as_str()))?;
    let queried = client.proof_query(profile.session_id)?;
    let proof_id = rand::random::<u64>().max(1);
    let kernel = client.proof_activate(&observation, proof_id, super::revision(),
        queried.policy_epoch(), PROOF_TTL_MS)?;
    Ok(ActiveDomain { profile, profile_generation: generation, observation,
        proof, kernel, members, authorized_readers: BTreeSet::new(),
        refresh_readers_at_ms: now, _locks: locks })
}

#[cfg(windows)]
fn refresh(active: &mut ActiveDomain) -> Result<()> {
    ensure!(super::policy().mode == super::Mode::Enforce
        && super::OBSERVER_READY.load(std::sync::atomic::Ordering::Acquire),
        "capture policy/observer no longer supports the managed domain");
    let client = process_gate::Client::connect()?;
    let observation = client.domain_query(active.profile.session_id)?;
    ensure!(observation.closed() && observation.baseline_sealed() && !observation.incomplete()
        && observation.gate_generation() == active.observation.gate_generation()
        && observation.roster_generation() == active.observation.roster_generation(),
        "capture process domain changed");
    let roster = client.domain_roster(&observation)?;
    let current = current_state(active, &observation, &roster);
    let now = tick_ms();
    let proof = evidence(&active.profile, active.profile_generation, &observation,
        &active.members, now)?;
    let sample = active.members.iter().find(|m| m.sensitive_reader).context("sensitive reader disappeared")?;
    admission::admit_sensitive_read(SensitiveRead { reader: sample.identity,
        required_paths: active.profile.required_capture_paths() }, Some(&proof), &current, now)
        .map_err(|error| anyhow::anyhow!(error.as_str()))?;
    let queried = client.proof_query(active.profile.session_id)?;
    ensure!(queried.active() && queried.coverage_current()
        && queried.proof_id() == active.kernel.proof_id()
        && queried.policy_revision() == super::revision(), "kernel capture proof is no longer current");
    let kernel = client.proof_activate(&observation, active.kernel.proof_id(),
        super::revision(), queried.policy_epoch(), PROOF_TTL_MS)?;
    if now >= active.refresh_readers_at_ms {
        for reader in &active.authorized_readers {
            client.proof_register_reader(&observation, &kernel, *reader, READER_TTL_MS)?;
        }
        active.refresh_readers_at_ms = now.saturating_add(2_000);
    }
    active.observation = observation; active.proof = proof; active.kernel = kernel;
    Ok(())
}

#[cfg(windows)]
fn recover_off(runtime: &mut Runtime) -> Result<()> {
    let session = runtime.active.as_ref().map(|a| a.profile.session_id)
        .or(runtime.status.session);
    runtime.active = None;
    let Some(session) = session else { return Ok(()); };
    let client = process_gate::Client::connect()?;
    let gate = client.query(session)?;
    if gate.closed() {
        let proof = client.proof_query(session)?;
        ensure!(!proof.active() && !proof.pending() && !proof.exposed(),
            "capture domain cannot open until durable Off cleanup clears proof/exposure");
        client.open(&gate)?;
    }
    Ok(())
}

pub fn reconcile(state_dir: &Path) -> Result<()> {
    #[cfg(windows)] {
        let mut runtime = RUNTIME.lock().unwrap_or_else(|p| p.into_inner());
        if super::policy().mode != super::Mode::Enforce {
            let recovery_session = runtime.active.as_ref().map(|a| a.profile.session_id)
                .or(runtime.status.session);
            let result = recover_off(&mut runtime);
            runtime.status = CoordinatorStatus { ready: false,
                session: result.is_err().then_some(recovery_session).flatten(),
                error: result.as_ref().err().map(|e| format!("{e:#}")),
                ..CoordinatorStatus::default() };
            return result;
        }
        let candidate_session = runtime.active.as_ref().map(|active| active.profile.session_id)
            .or(runtime.status.session)
            .or_else(|| ManagedProfile::load(&profile_path(state_dir)).ok().map(|profile| profile.session_id));
        let result = if let Some(active) = runtime.active.as_mut() { refresh(active) }
            else { establish(state_dir).map(|active| { runtime.active = Some(active); }) };
        match result {
            Ok(()) => {
                let active = runtime.active.as_ref().unwrap();
                runtime.status = CoordinatorStatus { ready: true,
                    profile_id: Some(active.profile.profile_id.clone()), session: Some(active.profile.session_id),
                    members: active.members.len(), error: None };
                Ok(())
            }
            Err(error) => {
                runtime.active = None;
                runtime.status = CoordinatorStatus { ready: false, session: candidate_session,
                    error: Some(format!("{error:#}")),
                    ..CoordinatorStatus::default() };
                Err(error)
            }
        }
    }
    #[cfg(not(windows))] { let _=state_dir; anyhow::bail!("capture coordinator requires Windows") }
}

pub fn authorize_reader(pid: u32) -> Result<()> {
    #[cfg(windows)] {
        let mut runtime = RUNTIME.lock().unwrap_or_else(|p| p.into_inner());
        let active = runtime.active.as_mut().context("managed capture domain is not ready")?;
        let (reader, _) = super::windows::identity(pid)?;
        let identity = ProcessIdentity { pid: reader.pid, created: reader.created, session: reader.session };
        ensure!(active.members.iter().any(|m| m.identity == identity && m.sensitive_reader),
            "sensitive reader is not an approved member of the managed capture profile");
        let client = process_gate::Client::connect()?;
        let observation = client.domain_query(active.profile.session_id)?;
        let roster = client.domain_roster(&observation)?;
        let current = current_state(active, &observation, &roster);
        let now = tick_ms();
        admission::admit_sensitive_read(SensitiveRead { reader: identity,
            required_paths: active.profile.required_capture_paths() }, Some(&active.proof), &current, now)
            .map_err(|error| anyhow::anyhow!(error.as_str()))?;
        let queried = client.proof_query(active.profile.session_id)?;
        ensure!(queried.active() && queried.coverage_current()
            && queried.proof_id() == active.kernel.proof_id(), "kernel capture proof is stale");
        let grant = client.proof_register_reader(&observation, &queried, identity, READER_TTL_MS)?;
        ensure!(grant.grant_id().is_some(), "kernel did not register the sensitive reader grant");
        active.authorized_readers.insert(identity);
        active.refresh_readers_at_ms = now.saturating_add(2_000);
        super::windows::record_reader(pid)?;
        Ok(())
    }
    #[cfg(not(windows))] { let _=pid; anyhow::bail!("capture coordinator requires Windows") }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn profile_generation_is_stable_nonzero_and_content_bound() {
        let dir=std::env::temp_dir().join(format!("dlp-domain-generation-{}",rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap(); let path=dir.join("profile.json");
        std::fs::write(&path,b"one").unwrap(); let one=profile_generation(&path).unwrap();
        assert_ne!(one,0); assert_eq!(one,profile_generation(&path).unwrap());
        std::fs::write(&path,b"two").unwrap(); assert_ne!(one,profile_generation(&path).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
