//! Service-owned fresh-read controls and optional exact-image network denies.
//! Allowing connections does not attest that rendered content is protected.
use super::{
    platform::{self, Observation, SessionObservation, ToolObservation},
    state::{Component, Coordinator, Event, SessionIdentity, Update},
    status::{self, Status},
    wire::{ProcessEntry, SessionEntry},
    ActivationTrigger, AdmissionMode, RemoteMode, RemoteScope, UnknownAction,
};
use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, RwLock,
};
use std::time::{Duration, Instant};

/// Preserve previous tool evidence if a formerly visible process becomes
/// inaccessible. A failed enumeration must never turn a restriction into LOCAL.
#[derive(Default)]
pub struct Evidence {
    sessions: Vec<SessionObservation>,
    tools: BTreeMap<(u32, u64), ToolObservation>,
    // A fresh worker cannot reconstruct identities from the driver's count-only
    // ACK. It must not replace a retained snapshot before a complete inventory.
    session_inventory_seen: bool,
}

impl Evidence {
    pub fn update(&mut self, observation: &Observation) {
        if observation.session_enumeration_complete {
            self.sessions = observation.sessions.clone();
            self.session_inventory_seen = true;
        }
        if observation.process_enumeration_complete {
            let current: BTreeSet<_> = observation
                .tools
                .iter()
                .map(|p| (p.pid, p.created))
                .collect();
            self.tools.retain(|key, _| {
                current.contains(key) || observation.unresolved_pids.contains(&key.0)
            });
        }
        for tool in &observation.tools {
            self.tools.insert((tool.pid, tool.created), tool.clone());
        }
        // A remote process can expose a session even when WTS enumeration
        // fails or races a logon. Preserve it as an unknown-logon restriction.
        for session_id in observation
            .tools
            .iter()
            .filter_map(|p| p.session_id)
            .filter(|id| *id != 0)
        {
            if !self.sessions.iter().any(|s| s.session_id == session_id) {
                self.sessions.push(SessionObservation {
                    session_id,
                    logon_id: 0,
                    protocol: None,
                    connection_state: platform::SessionConnectionState::Unknown,
                });
            }
        }
        self.sessions.sort_by_key(|s| s.session_id);
    }

    /// Compute a full restrictive snapshot. Process presence is intentionally
    /// conservative; it does not assert a vendor session is actually connected.
    pub fn restricted_sessions(
        &self,
        observation: &Observation,
        controls_available: bool,
        scope: RemoteScope,
    ) -> Result<Vec<SessionEntry>> {
        anyhow::ensure!(
            self.session_inventory_seen,
            "initial session inventory is incomplete; retaining previous driver restrictions"
        );
        anyhow::ensure!(
            self.sessions.len() <= super::wire::MAX_SESSIONS,
            "session capacity exceeded; retaining previous driver state"
        );
        // A disconnected disk or failed WFP installation is a readiness fault,
        // not evidence that a verified local session is remote. Preserve the
        // legacy selected-folder fallback, but never turn a volume inventory
        // outage into an estate-wide unknown-content denial on local desktops.
        let uncertain = (scope == RemoteScope::SelectedDirectories && !controls_available)
            || !observation.session_enumeration_complete
            || !observation.process_enumeration_complete;
        let shared_service = self
            .tools
            .values()
            .any(|p| p.session_id.is_none() || p.session_id == Some(0));
        let sessions = self
            .sessions
            .iter()
            .filter(|s| {
                uncertain
                    || shared_service
                    || s.logon_id == 0
                    || s.protocol.is_none()
                    || s.remote_connection_evidence()
                    || self
                        .tools
                        .values()
                        .any(|p| p.session_id == Some(s.session_id))
            })
            .map(|s| SessionEntry {
                session_id: s.session_id,
                logon_id: s.logon_id,
            })
            .collect();
        Ok(sessions)
    }

    /// Restrict the remote host itself as well as its exposed desktop. A
    /// service's transfers do not run in the interactive Windows session.
    /// Never turn this into a blanket restriction on unrelated services.
    pub fn restricted_processes(&self) -> Result<Vec<ProcessEntry>> {
        anyhow::ensure!(
            self.tools.len() <= super::wire::MAX_PROCESSES,
            "remote process capacity exceeded; retaining previous driver state"
        );
        let mut processes = Vec::with_capacity(self.tools.len());
        for tool in self.tools.values() {
            anyhow::ensure!(
                tool.pid > 4 && tool.pid != u32::MAX && tool.created != 0,
                "remote host process identity is incomplete; retaining previous driver state"
            );
            processes.push(ProcessEntry {
                process_id: tool.pid,
                created: tool.created,
            });
        }
        Ok(processes)
    }
}

/// Full-snapshot coordination uses one fresh generation; observations retained
/// above survive incomplete scans. An ACK proves applied controls only, never
/// absence of sensitive material on a desktop or permission to share it.
fn validate_snapshot(
    mode: RemoteMode,
    admission: AdmissionMode,
    evidence: &Evidence,
    sessions: &[SessionEntry],
    generation: u64,
    boot: [u8; 16],
    controls: bool,
    connection_gate: bool,
    now: u64,
    lease: u64,
) -> Result<()> {
    let mut coordinator = Coordinator::for_policy(mode, admission, boot);
    for s in &evidence.sessions {
        let identity = SessionIdentity {
            boot_id: boot,
            logon_id: s.logon_id,
            session_id: s.session_id,
        };
        coordinator
            .begin(identity, generation, now)
            .map_err(|e| anyhow::anyhow!("session initialization: {e:?}"))?;
        let mut sequence = 0;
        let mut apply = |event| -> Result<()> {
            coordinator
                .apply(
                    Update {
                        identity,
                        generation,
                        sequence: sequence + 1,
                        event,
                    },
                    now,
                )
                .map_err(|e| anyhow::anyhow!("session transition: {e:?}"))?;
            sequence += 1;
            Ok(())
        };
        if sessions.iter().any(|r| r.session_id == s.session_id) {
            apply(Event::ObservedRemote {
                connection_id: 1,
                expires_at_ms: now.saturating_add(lease),
            })?;
        }
        if controls {
            for component in [Component::Driver, Component::Audit]
                .into_iter()
                .chain(connection_gate.then_some(Component::ConnectionGate))
            {
                apply(Event::Acknowledge {
                    component,
                    expires_at_ms: now.saturating_add(lease),
                })?;
            }
            if !sessions.iter().any(|r| r.session_id == s.session_id) {
                apply(Event::LocalConfirmed)?;
            }
        } else {
            apply(Event::Fault)?;
        }
        anyhow::ensure!(
            !coordinator.snapshot(s.session_id).unwrap().remote_admission,
            "unsupported remote admission"
        );
    }
    Ok(())
}

fn poll_interval(lease_ms: u32) -> Duration {
    Duration::from_millis(u64::from(lease_ms.clamp(5_000, 60_000) / 3).min(5_000))
}

fn pause(stop: &AtomicBool, duration: Duration) {
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::Acquire) {
        if super::observation_signal::take_refresh() {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(100)));
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DriverSnapshot {
    mode: RemoteMode,
    scope: RemoteScope,
    unknown_action: UnknownAction,
    sessions: Vec<SessionEntry>,
    processes: Vec<ProcessEntry>,
    roots: Vec<String>,
}

#[derive(Clone, Debug)]
struct AppliedDriver {
    snapshot: DriverSnapshot,
    ack: super::wire::Acknowledgement,
}

trait DriverBackend {
    fn query(&self) -> Result<super::wire::Acknowledgement>;
    fn replace(
        &self,
        desired: &DriverSnapshot,
        generation: u64,
    ) -> Result<super::wire::Acknowledgement>;
}

#[cfg(windows)]
impl DriverBackend for super::control::ControlPort {
    fn query(&self) -> Result<super::wire::Acknowledgement> {
        super::control::ControlPort::query(self)
    }
    fn replace(
        &self,
        desired: &DriverSnapshot,
        generation: u64,
    ) -> Result<super::wire::Acknowledgement> {
        super::control::ControlPort::replace(
            self,
            desired.mode,
            desired.scope,
            desired.unknown_action,
            generation,
            &desired.sessions,
            &desired.processes,
            &desired.roots,
        )
    }
}

/// Queries refresh proof without publishing another generation. The kernel
/// protocol has no heartbeat lease: only a changed snapshot or lost/mismatched
/// acknowledgement requires REPLACE. No content-cache epoch is touched here.
fn synchronize_driver(
    backend: &impl DriverBackend,
    applied: &mut Option<AppliedDriver>,
    desired: DriverSnapshot,
) -> Result<super::wire::Acknowledgement> {
    let current = backend.query()?;
    anyhow::ensure!(
        desired.mode.is_off() || current.protocol >= super::wire::PROTOCOL_V3,
        "remote host read protection requires driver protocol 3; previous controls retained"
    );
    if applied
        .as_ref()
        .is_some_and(|old| old.snapshot == desired && old.ack == current)
    {
        return Ok(current);
    }
    let generation = current
        .generation
        .checked_add(1)
        .context("remote driver generation exhausted")?;
    let ack = backend.replace(&desired, generation)?;
    anyhow::ensure!(
        ack.mode == desired.mode
            && ack.scope == desired.scope
            && ack.unknown_action == desired.unknown_action
            && ack.generation == generation
            && ack.session_count as usize == desired.sessions.len()
            && ack.process_count as usize == desired.processes.len()
            && ack.root_count as usize == desired.roots.len(),
        "remote driver acknowledgement mismatch"
    );
    *applied = Some(AppliedDriver {
        snapshot: desired,
        ack,
    });
    Ok(ack)
}

/// Only this subsystem's persistent WFP scope is touched. A fresh process can
/// discover old filters without an in-memory session or a remembered count.
trait ConnectionGate {
    fn installed_count(&self) -> Result<usize>;
    fn clear(&mut self) -> Result<()>;
}

#[cfg(windows)]
impl ConnectionGate for Option<crate::netfilter::wfp::RuleSession> {
    fn installed_count(&self) -> Result<usize> {
        crate::netfilter::wfp::persistent_installed_count(status::NETWORK_SCOPE)
    }
    fn clear(&mut self) -> Result<()> {
        use crate::netfilter::wfp::{RuleLifetime, RuleSession};
        if self.is_none() {
            *self = Some(RuleSession::open(
                status::NETWORK_SCOPE,
                RuleLifetime::Persistent,
            )?);
        }
        self.as_mut().unwrap().clear()?;
        anyhow::ensure!(
            self.as_ref().unwrap().verify(&[])?,
            "remote filter removal could not be confirmed"
        );
        Ok(())
    }
}

/// Never relax an existing connection block for read-only enforcement until
/// the current policy's driver snapshot, volumes and observation are ready.
/// This check also applies after restart when only persistent WFP rules remain.
fn release_connection_gate(
    gate: &mut impl ConnectionGate,
    policy: &super::RemotePolicy,
    read_controls_ready: bool,
) -> Result<()> {
    anyhow::ensure!(
        !policy.blocks_connections(),
        "policy still requires connection blocking"
    );
    anyhow::ensure!(
        policy.mode != RemoteMode::Enforce || read_controls_ready,
        "fresh-read controls are not ready; previous connection blocks retained"
    );
    if gate.installed_count()? != 0 {
        gate.clear()?;
    }
    anyhow::ensure!(
        gate.installed_count()? == 0,
        "remote filter removal could not be confirmed"
    );
    Ok(())
}

#[cfg(windows)]
pub fn run(
    shared: Arc<RwLock<crate::config::Config>>,
    dir: &std::path::Path,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    use super::control::ControlPort;
    use crate::netfilter::wfp::{plan_tool_block, RuleLifetime, RuleSession, DEFAULT_WEIGHT};
    let mut network: Option<RuleSession> = None;
    let mut port: Option<ControlPort> = None;
    let mut applied_driver: Option<AppliedDriver> = None;
    let mut resolved_cache: Option<(super::RemotePolicy, platform::ResolvedPolicy)> = None;
    let mut last_resolution = Instant::now() - Duration::from_secs(60);
    let mut tool_cache: Option<(super::RemotePolicy, Vec<String>)> = None;
    let mut last_tool_resolution = Instant::now() - Duration::from_secs(60);
    let mut intent: Option<super::RemotePolicy> = None;
    let mut evidence = Evidence::default();
    let mut session_detector: Option<super::sessions::Detector> = None;
    let mut status = Status::new(RemoteMode::Off);
    let start = Instant::now();
    let mut incarnation: [u8; 16] = rand::random();
    if incarnation == [0; 16] {
        incarnation[0] = 1;
    }
    let managed = dir.join(status::MANAGED_FILE);
    while !stop.load(Ordering::Acquire) {
        let config = crate::supervise::snapshot_config(&shared);
        let policy = config.remote;
        status.last_error = None;
        status.configured_controls_applied = false;
        status.driver_applied = false;
        status.volumes_attached = false;
        status.network_filters = 0;
        status.network_state_verified = false;
        status.network_policy_applied = false;
        status.sensitive_read_controls_applied = false;
        status.service_read_controls_applied = false;
        status.inventory_completed = false;
        status.detection_inventory_complete = false;
        status.session_detection_complete = false;
        status.session_sources.clear();
        status.session_source_count = 0;
        status.session_sources_truncated = false;
        status.native_rdp_active_sessions.clear();
        status.driver_protocol = None;
        status.enumerated_local_volumes = 0;
        status.supported_local_volumes = 0;
        status.volume_inventory_errors.clear();
        let result = (|| -> Result<()> {
            if let Some(error) = config.remote_policy_error {
                anyhow::bail!("remote policy is invalid; previous controls retained: {error}");
            }
            policy.validate().map_err(anyhow::Error::msg)?;
            status.mode = policy.mode;
            status.admission = policy.admission;
            status.trigger = policy.trigger;
            status.detection_basis = match policy.trigger {
                ActivationTrigger::RunningHost => "running_remote_host_or_windows_remote_session",
                ActivationTrigger::ActiveSession => {
                    "authenticated_vendor_snapshot_or_active_windows_rdp"
                }
            }
            .into();
            if policy.trigger == ActivationTrigger::ActiveSession {
                status.note = "Active-session mode controls new EDM/IDM/ML-sensitive reads after a supported provider observes an authorized connection. Vendor queries are polled and can race a read. Unsupported, stale and unavailable providers are not proof of idle; previous confirmed active restrictions are retained. Initially unsupported hosts are not covered by this trigger. Service hosts without an authoritative desktop mapping restrict all enumerated interactive desktops while active. This mode does not blank already displayed content, revoke existing handles, or guarantee unknown-tool detection. See session_sources for actual endpoint coverage.".into();
            } else {
                status.note = Status::new(policy.mode).note;
            }
            status.scope = policy.scope;
            status.unknown_action = policy.unknown_action;
            status.policy_sha256 = Some(status::policy_sha256(&policy)?);
            // The compatibility default has no live control or inventory calls.
            if policy.mode.is_off()
                && !managed.exists()
                && network.is_none()
                && applied_driver
                    .as_ref()
                    .is_none_or(|a| a.snapshot.mode.is_off())
            {
                session_detector = None;
                status.restricted_sessions.clear();
                status.restricted_processes.clear();
                return Ok(());
            }

            // Durable intent precedes BOTH audit and enforced driver changes.
            // A failed intent write cannot create an orphaned persistent policy.
            if !policy.mode.is_off() && (intent.as_ref() != Some(&policy) || !managed.exists()) {
                crate::atomicfile::write_atomic(&managed, &serde_json::to_vec(&policy)?)?;
                intent = Some(policy.clone());
            }
            let mut errors = Vec::new();
            let mut network_ready = false;
            let mut tool_resolution_ready = true;
            let resolved_tools = if policy.mode == RemoteMode::Enforce {
                let result = (|| -> Result<Vec<String>> {
                    if tool_cache.as_ref().is_some_and(|(p, _)| *p == policy)
                        && last_tool_resolution.elapsed() < Duration::from_secs(30)
                    {
                        return Ok(tool_cache.as_ref().unwrap().1.clone());
                    }
                    let paths = platform::resolve_tool_paths(&policy)?;
                    tool_cache = Some((policy.clone(), paths.clone()));
                    last_tool_resolution = Instant::now();
                    Ok(paths)
                })();
                match result {
                    Ok(paths) => Some(paths),
                    Err(error) => {
                        tool_resolution_ready = false;
                        errors.push(format!("tool identities: {error:#}"));
                        None
                    }
                }
            } else {
                None
            };
            if policy.blocks_connections() {
                let updated = (|| -> Result<usize> {
                    let paths = resolved_tools
                        .as_ref()
                        .context("configured tool identities could not be resolved")?;
                    let specs: Vec<_> = paths
                        .iter()
                        .flat_map(|p| plan_tool_block(p, DEFAULT_WEIGHT))
                        .collect();
                    if network.is_none() {
                        network = Some(RuleSession::open(
                            status::NETWORK_SCOPE,
                            RuleLifetime::Persistent,
                        )?);
                    }
                    let session = network.as_mut().unwrap();
                    // Read actual owner keys every poll, including after BFE
                    // restart. Cached counts cannot prove installed policy.
                    if !session.verify(&specs)? {
                        session.replace(&specs)?;
                        anyhow::ensure!(
                            session.verify(&specs)?,
                            "installed remote filter identities do not match the desired policy"
                        );
                    }
                    Ok(specs.len())
                })();
                match updated {
                    Ok(count) => {
                        network_ready = true;
                        status.network_filters = count;
                        status.network_state_verified = true;
                        status.network_policy_applied = true;
                    }
                    Err(e) => {
                        errors.push(format!("connection gate: {e:#}"));
                        // Persistent filters remain on Drop; reconnect after a
                        // broken BFE handle instead of trusting stale success.
                        network = None;
                    }
                }
            }
            let mut resolution_ready = true;
            let resolved = if policy.mode.is_off() {
                platform::ResolvedPolicy {
                    nt_roots: vec![],
                    tool_paths: vec![],
                    volumes: vec![],
                    volume_inventory: None,
                }
            } else if resolved_cache.as_ref().is_some_and(|(p, _)| *p == policy)
                // Mounted volumes can change between polls. All-files scope
                // inventories every poll; path-scoped identities are cached.
                && policy.scope == RemoteScope::SelectedDirectories
                && last_resolution.elapsed() < Duration::from_secs(30)
            {
                resolved_cache.as_ref().unwrap().1.clone()
            } else {
                match platform::resolve_protected_paths(&policy) {
                    Ok(resolved) => {
                        resolved_cache = Some((policy.clone(), resolved.clone()));
                        last_resolution = Instant::now();
                        resolved
                    }
                    Err(e) => {
                        errors.push(format!("policy paths: {e:#}"));
                        resolution_ready = false;
                        // Do not discard the last successfully resolved scope.
                        // If none exists in this incarnation, retain kernel and
                        // persistent network state untouched and report failure.
                        match &resolved_cache {
                            Some((_, resolved)) => resolved.clone(),
                            None => anyhow::bail!("{}", errors.join("; ")),
                        }
                    }
                }
            };
            status.enumerated_local_volumes = resolved
                .volume_inventory
                .as_ref()
                .map(|i| i.volumes.len())
                .unwrap_or(resolved.volumes.len());
            status.supported_local_volumes = resolved.volumes.len();
            status.volume_inventory_errors = resolved
                .volume_inventory
                .as_ref()
                .map(|i| i.errors())
                .unwrap_or_default();
            errors.extend(status.volume_inventory_errors.iter().cloned());
            if !status.volume_inventory_errors.is_empty() {
                resolution_ready = false;
            }

            let observation = if policy.mode.is_off() {
                Observation::default()
            } else {
                platform::observe(&policy)
            };
            if !policy.mode.is_off() {
                evidence.update(&observation);
            }
            status.observe(&observation);
            // Failure to install the connection gate does NOT skip the file
            // control update: observed sessions become conservatively restricted.
            let controls_available =
                resolution_ready && (!policy.blocks_connections() || network_ready);
            let (sessions, processes) = if policy.mode.is_off() {
                session_detector = None;
                (vec![], vec![])
            } else if policy.trigger == ActivationTrigger::ActiveSession {
                if session_detector.is_none() {
                    session_detector = Some(super::sessions::Detector::new()?);
                }
                let snapshot = session_detector
                    .as_mut()
                    .unwrap()
                    .observe(&observation, u64::from(policy.lease_ms))?;
                status.session_detection_complete = snapshot.complete;
                status.session_source_count = snapshot.source_count;
                status.session_sources_truncated = snapshot.sources.len() < snapshot.source_count;
                status.session_sources = snapshot.sources;
                (snapshot.sessions, snapshot.processes)
            } else {
                session_detector = None;
                (
                    evidence.restricted_sessions(&observation, controls_available, policy.scope)?,
                    evidence.restricted_processes()?,
                )
            };
            if port.is_none() {
                port = Some(ControlPort::connect()?);
            }
            // The protocol returns counts, not recoverable process/session
            // identities. After service restart do not overwrite a retained
            // active snapshot with a first Unknown/empty observation.
            if !policy.mode.is_off()
                && policy.trigger == ActivationTrigger::ActiveSession
                && applied_driver.is_none()
                && !status.session_detection_complete
            {
                let retained = port.as_ref().unwrap().query()?;
                anyhow::ensure!(retained.session_count == 0 && retained.process_count == 0,
                    "active session sources are unresolved after restart; previous driver restrictions retained until fresh reconciliation");
            }
            // A broken new scope must not downgrade a previously enforced one.
            let driver_mode = if !resolution_ready
                && applied_driver
                    .as_ref()
                    .is_some_and(|a| a.snapshot.mode == RemoteMode::Enforce)
            {
                RemoteMode::Enforce
            } else {
                policy.mode
            };
            let desired = DriverSnapshot {
                mode: driver_mode,
                scope: if policy.mode.is_off() {
                    RemoteScope::SelectedDirectories
                } else if !resolution_ready {
                    resolved_cache
                        .as_ref()
                        .map(|(p, _)| p.scope)
                        .unwrap_or(policy.scope)
                } else {
                    policy.scope
                },
                unknown_action: if policy.mode.is_off() {
                    UnknownAction::Block
                } else if !resolution_ready {
                    resolved_cache
                        .as_ref()
                        .map(|(p, _)| p.unknown_action)
                        .unwrap_or(policy.unknown_action)
                } else {
                    policy.unknown_action
                },
                sessions: sessions.clone(),
                processes: processes.clone(),
                roots: resolved.nt_roots.clone(),
            };
            let ack = synchronize_driver(port.as_ref().unwrap(), &mut applied_driver, desired)?;
            status.driver_applied = true;
            status.driver_protocol = Some(ack.protocol);
            status.generation = ack.generation;
            status.restricted_sessions = sessions.iter().map(|s| s.session_id).collect();
            status.restricted_processes = processes.iter().map(|p| p.process_id).collect();
            platform::attach_volumes(&resolved.volumes)?;
            status.volumes_attached = status.volume_inventory_errors.is_empty();

            errors.extend(observation.errors.iter().cloned());
            let read_controls_ready = resolution_ready
                && tool_resolution_ready
                && status.driver_applied
                && status.volumes_attached
                && status.inventory_completed
                && observation.errors.is_empty();
            // This is readiness of the observed session/process snapshot, not
            // completed supplemental renamed-host discovery. Configured paths
            // are inspected synchronously. Waiting for every unrelated binary's
            // metadata/signature here could retain connection blocks forever;
            // report that discovery gap separately below instead.
            if !policy.mode.is_off() {
                validate_snapshot(
                    policy.mode,
                    policy.admission,
                    &evidence,
                    &sessions,
                    ack.generation,
                    incarnation,
                    read_controls_ready && (!policy.blocks_connections() || network_ready),
                    network_ready,
                    start.elapsed().as_millis() as u64,
                    policy.lease_ms as u64,
                )?;
            }
            status.sensitive_read_controls_applied =
                policy.mode == RemoteMode::Enforce && read_controls_ready;
            status.service_read_controls_applied = status.sensitive_read_controls_applied
                && ack.protocol >= 3
                && ack.process_count as usize == processes.len();

            if !policy.blocks_connections() && resolution_ready {
                release_connection_gate(&mut network, &policy, read_controls_ready)?;
                network = None;
                status.network_filters = 0;
                status.network_state_verified = true;
                status.network_policy_applied = true;
                if policy.mode.is_off() {
                    std::fs::remove_file(&managed).or_else(|e| {
                        if e.kind() == std::io::ErrorKind::NotFound {
                            Ok(())
                        } else {
                            Err(e)
                        }
                    })?;
                    intent = None;
                    resolved_cache = None;
                    tool_cache = None;
                }
            }

            let available = policy.mode == RemoteMode::Enforce
                && status.sensitive_read_controls_applied
                && status.network_policy_applied
                && status.detection_inventory_complete
                && (policy.trigger != ActivationTrigger::ActiveSession
                    || status.session_detection_complete)
                && errors.is_empty();
            status.configured_controls_applied = available;
            if !errors.is_empty() {
                status.fail(errors.join("; "));
            }
            Ok(())
        })();
        if let Err(e) = result {
            status.fail(format!("{e:#}"));
            port = None;
            // WFP handles can become invalid across BFE restarts. Persistent
            // filters survive Drop; reopen rather than retrying a broken handle.
            network = None;
            // A zero count is meaningful only with verification. On degraded
            // polls report retained rules when available, never a fabricated
            // successful gate or an assumed empty scope.
            match network.installed_count() {
                Ok(count) => {
                    status.network_filters = count;
                    status.network_state_verified = true;
                }
                Err(_) => status.network_state_verified = false,
            }
        }
        // One bounded heartbeat write per poll, including degraded reports.
        // Audit/status disk work never runs in the scanner callback.
        if let Err(e) = status.write(dir) {
            status.fail(format!("remote status persistence failed: {e:#}"));
            tracing::error!(error = %e, "remote status persistence failed");
        }
        if let Some(error) = &status.last_error {
            tracing::warn!(
                error,
                "remote protection degraded; previous controls retained"
            );
        }
        pause(
            &stop,
            if policy.trigger == ActivationTrigger::ActiveSession && !policy.mode.is_off() {
                Duration::from_secs(1)
            } else {
                poll_interval(policy.lease_ms)
            },
        );
    }
    status.fail("remote coordinator stopped; persistent network blocks retained; observation readiness is unknown");
    status.write(dir)?;
    Ok(())
}

#[cfg(not(windows))]
pub fn run(
    _shared: Arc<RwLock<crate::config::Config>>,
    _dir: &std::path::Path,
    _stop: Arc<AtomicBool>,
) -> Result<()> {
    anyhow::bail!("remote protection requires Windows")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn session(id: u32) -> SessionObservation {
        SessionObservation {
            session_id: id,
            logon_id: id as u64 + 10,
            protocol: Some(0),
            connection_state: platform::SessionConnectionState::Active,
        }
    }
    fn tool(sid: Option<u32>) -> ToolObservation {
        ToolObservation {
            pid: 88,
            created: 9,
            session_id: sid,
            image: r"C:\Tools\remote.exe".into(),
            configured: true,
            known_tool: None,
            evidence: platform::ToolEvidence::ConfiguredPath,
        }
    }
    fn observed() -> Observation {
        Observation {
            sessions: vec![session(1), session(2)],
            process_enumeration_complete: true,
            session_enumeration_complete: true,
            ..Default::default()
        }
    }
    #[test]
    fn service_risk_covers_all_sessions_but_user_tool_does_not_affect_other_user() {
        let mut o = observed();
        o.tools.push(tool(Some(1)));
        let mut e = Evidence::default();
        e.update(&o);
        assert_eq!(
            e.restricted_sessions(&o, true, RemoteScope::SelectedDirectories)
                .unwrap()
                .iter()
                .map(|s| s.session_id)
                .collect::<Vec<_>>(),
            vec![1]
        );
        o.tools[0].session_id = Some(0);
        e.update(&o);
        assert_eq!(
            e.restricted_sessions(&o, true, RemoteScope::SelectedDirectories)
                .unwrap()
                .len(),
            2
        );
    }
    #[test]
    fn all_files_control_fault_is_not_remote_evidence_but_known_tools_still_restrict() {
        let mut o = observed();
        let mut evidence = Evidence::default();
        evidence.update(&o);
        assert!(
            evidence
                .restricted_sessions(&o, false, RemoteScope::AllSupportedFiles)
                .unwrap()
                .is_empty(),
            "a local volume or WFP failure must not label healthy local sessions remote"
        );
        o.tools.push(tool(Some(1)));
        evidence.update(&o);
        assert_eq!(
            evidence
                .restricted_sessions(&o, false, RemoteScope::AllSupportedFiles)
                .unwrap(),
            vec![SessionEntry {
                session_id: 1,
                logon_id: 11
            }],
            "network gate failure cannot suppress observed remote-tool protection"
        );
        o.tools.clear();
        o.unresolved_pids.push(88);
        evidence.update(&o);
        assert_eq!(
            evidence
                .restricted_sessions(&o, false, RemoteScope::AllSupportedFiles)
                .unwrap()
                .len(),
            1,
            "a now-inaccessible observed process retains its restriction"
        );
        o.process_enumeration_complete = false;
        evidence.update(&o);
        assert_eq!(
            evidence
                .restricted_sessions(&o, false, RemoteScope::AllSupportedFiles)
                .unwrap()
                .len(),
            2,
            "incomplete risk inventory still conservatively restricts retained sessions"
        );
    }
    #[test]
    fn lost_inventory_or_inaccessible_previous_tool_retains_restrictions() {
        let mut o = observed();
        o.tools.push(tool(Some(1)));
        let mut e = Evidence::default();
        e.update(&o);
        o.tools.clear();
        o.unresolved_pids.push(88);
        e.update(&o);
        assert_eq!(
            e.restricted_sessions(&o, true, RemoteScope::SelectedDirectories)
                .unwrap()
                .len(),
            1
        );
        o.process_enumeration_complete = false;
        e.update(&o);
        assert_eq!(
            e.restricted_sessions(&o, true, RemoteScope::SelectedDirectories)
                .unwrap()
                .len(),
            2
        );
        o.process_enumeration_complete = true;
        o.unresolved_pids.clear();
        e.update(&o);
        assert!(e
            .restricted_sessions(&o, true, RemoteScope::SelectedDirectories)
            .unwrap()
            .is_empty());
        assert_eq!(
            e.restricted_sessions(&o, false, RemoteScope::SelectedDirectories)
                .unwrap()
                .len(),
            2
        );
    }
    #[test]
    fn unknown_protocol_and_logon_never_authorize_local_read_scope() {
        let mut o = observed();
        o.sessions[0].protocol = None;
        o.sessions[1].logon_id = 0;
        let mut e = Evidence::default();
        e.update(&o);
        let restricted = e
            .restricted_sessions(&o, true, RemoteScope::SelectedDirectories)
            .unwrap();
        assert_eq!(restricted.len(), 2);
        validate_snapshot(
            RemoteMode::Enforce,
            AdmissionMode::DenyConfiguredTools,
            &e,
            &restricted,
            1,
            [1; 16],
            true,
            true,
            1,
            15000,
        )
        .unwrap();
    }

    #[test]
    fn failed_first_inventory_cannot_replace_retained_driver_restrictions() {
        let mut o = Observation {
            tools: vec![tool(Some(7))],
            process_enumeration_complete: true,
            ..Default::default()
        };
        let mut evidence = Evidence::default();
        evidence.update(&o);
        assert!(
            evidence
                .restricted_sessions(&o, false, RemoteScope::SelectedDirectories)
                .is_err(),
            "partial new evidence must not discard other sessions retained by the driver"
        );
        o.sessions = vec![session(7), session(8)];
        o.session_enumeration_complete = true;
        evidence.update(&o);
        assert_eq!(
            evidence
                .restricted_sessions(&o, true, RemoteScope::SelectedDirectories)
                .unwrap(),
            vec![SessionEntry {
                session_id: 7,
                logon_id: 17
            }]
        );
        o.session_enumeration_complete = false;
        o.sessions.clear();
        evidence.update(&o);
        assert_eq!(evidence.restricted_sessions(&o, true, RemoteScope::SelectedDirectories).unwrap().len(), 2,
            "after a complete baseline, a failed inventory conservatively restricts retained sessions");
    }

    struct FakeDriver {
        current: std::cell::Cell<super::super::wire::Acknowledgement>,
        writes: std::cell::Cell<u32>,
        fail: std::cell::Cell<bool>,
    }
    impl DriverBackend for FakeDriver {
        fn query(&self) -> Result<super::super::wire::Acknowledgement> {
            Ok(self.current.get())
        }
        fn replace(
            &self,
            desired: &DriverSnapshot,
            generation: u64,
        ) -> Result<super::super::wire::Acknowledgement> {
            self.writes.set(self.writes.get() + 1);
            anyhow::ensure!(!self.fail.get(), "simulated transport failure");
            let ack = super::super::wire::Acknowledgement {
                protocol: super::super::wire::PROTOCOL_V3,
                mode: desired.mode,
                scope: desired.scope,
                unknown_action: desired.unknown_action,
                generation,
                session_count: desired.sessions.len() as u32,
                root_count: desired.roots.len() as u32,
                process_count: desired.processes.len() as u32,
            };
            self.current.set(ack);
            Ok(ack)
        }
    }
    struct FakeGate {
        // Shared state models filters surviving the old worker's exit.
        filters: std::rc::Rc<std::cell::Cell<usize>>,
        clears: usize,
        fail: bool,
        leave_residue: bool,
    }
    impl ConnectionGate for FakeGate {
        fn installed_count(&self) -> Result<usize> {
            Ok(self.filters.get())
        }
        fn clear(&mut self) -> Result<()> {
            self.clears += 1;
            anyhow::ensure!(!self.fail, "simulated WFP failure");
            if !self.leave_residue {
                self.filters.set(0);
            }
            Ok(())
        }
    }
    #[test]
    fn allowing_connections_preserves_persistent_gates_until_reads_are_ready_including_restart() {
        let mut policy = super::super::RemotePolicy {
            mode: RemoteMode::Enforce,
            admission: AdmissionMode::AllowConnections,
            scope: RemoteScope::AllSupportedFiles,
            tool_paths: vec![r"C:\Tools\remote.exe".into()],
            ..Default::default()
        };
        let persistent = std::rc::Rc::new(std::cell::Cell::new(4));
        {
            let mut gate = FakeGate {
                filters: persistent.clone(),
                clears: 0,
                fail: false,
                leave_residue: false,
            };
            // Missing current driver/volume/observation readiness cannot release
            // gates installed by the previous deny-configured-tools policy.
            assert!(release_connection_gate(&mut gate, &policy, false).is_err());
            assert_eq!(gate.clears, 0);
            assert_eq!(persistent.get(), 4);
        }
        let mut restarted = FakeGate {
            filters: persistent.clone(),
            clears: 0,
            fail: false,
            leave_residue: false,
        };
        assert!(release_connection_gate(&mut restarted, &policy, false).is_err());
        assert_eq!(persistent.get(), 4);
        release_connection_gate(&mut restarted, &policy, true).unwrap();
        assert_eq!(restarted.clears, 1);
        assert_eq!(persistent.get(), 0);
        release_connection_gate(&mut restarted, &policy, true).unwrap();
        assert_eq!(
            restarted.clears, 1,
            "steady-state removal must not churn WFP"
        );
        policy.admission = AdmissionMode::DenyConfiguredTools;
        persistent.set(4);
        assert!(release_connection_gate(&mut restarted, &policy, true).is_err());
        assert_eq!(persistent.get(), 4);
    }
    #[test]
    fn network_removal_failure_and_residue_never_report_success() {
        let policy = super::super::RemotePolicy {
            mode: RemoteMode::Enforce,
            admission: AdmissionMode::AllowConnections,
            ..Default::default()
        };
        let mut gate = FakeGate {
            filters: std::rc::Rc::new(std::cell::Cell::new(4)),
            clears: 0,
            fail: true,
            leave_residue: false,
        };
        assert!(release_connection_gate(&mut gate, &policy, true).is_err());
        assert_eq!(gate.filters.get(), 4);
        gate.fail = false;
        gate.leave_residue = true;
        assert!(release_connection_gate(&mut gate, &policy, true).is_err());
        assert_eq!(gate.filters.get(), 4);
    }
    #[test]
    fn allowed_connections_still_apply_observed_session_fresh_read_restrictions() {
        let mut observation = observed();
        observation.tools.push(tool(Some(1)));
        let mut evidence = Evidence::default();
        evidence.update(&observation);
        let sessions = evidence
            .restricted_sessions(&observation, true, RemoteScope::AllSupportedFiles)
            .unwrap();
        assert_eq!(
            sessions,
            vec![SessionEntry {
                session_id: 1,
                logon_id: 11
            }]
        );
        validate_snapshot(
            RemoteMode::Enforce,
            AdmissionMode::AllowConnections,
            &evidence,
            &sessions,
            1,
            [1; 16],
            true,
            false,
            1,
            15000,
        )
        .unwrap();
    }
    #[test]
    fn unchanged_heartbeats_do_not_republish_and_driver_restart_reconciles() {
        let driver = FakeDriver {
            current: std::cell::Cell::new(super::super::wire::Acknowledgement {
                protocol: super::super::wire::PROTOCOL_V3,
                mode: RemoteMode::Off,
                scope: RemoteScope::SelectedDirectories,
                unknown_action: UnknownAction::Block,
                generation: 0,
                session_count: 0,
                root_count: 0,
                process_count: 0,
            }),
            writes: std::cell::Cell::new(0),
            fail: std::cell::Cell::new(false),
        };
        let initial = driver.current.get();
        let desired = DriverSnapshot {
            mode: RemoteMode::Enforce,
            scope: RemoteScope::SelectedDirectories,
            unknown_action: UnknownAction::Block,
            sessions: vec![SessionEntry {
                session_id: 1,
                logon_id: 11,
            }],
            roots: vec![r"\Device\HarddiskVolume3\Data".into()],
            processes: vec![ProcessEntry {
                process_id: 88,
                created: 9,
            }],
        };
        let mut applied = None;
        synchronize_driver(&driver, &mut applied, desired.clone()).unwrap();
        for _ in 0..50 {
            synchronize_driver(&driver, &mut applied, desired.clone()).unwrap();
        }
        assert_eq!(driver.writes.get(), 1);
        driver.current.set(initial);
        synchronize_driver(&driver, &mut applied, desired.clone()).unwrap();
        assert_eq!(driver.writes.get(), 2);
        let mut new = desired.clone();
        new.sessions.push(SessionEntry {
            session_id: 2,
            logon_id: 12,
        });
        driver.fail.set(true);
        assert!(synchronize_driver(&driver, &mut applied, new.clone()).is_err());
        assert_eq!(applied.as_ref().unwrap().snapshot, desired);
        driver.fail.set(false);
        synchronize_driver(&driver, &mut applied, new.clone()).unwrap();
        assert_eq!(applied.as_ref().unwrap().snapshot, new);
        let before = driver.writes.get();
        new.scope = RemoteScope::AllSupportedFiles;
        new.roots.clear();
        synchronize_driver(&driver, &mut applied, new.clone()).unwrap();
        assert_eq!(
            driver.writes.get(),
            before + 1,
            "scope widening must publish a fresh driver snapshot"
        );
        new.unknown_action = UnknownAction::Audit;
        synchronize_driver(&driver, &mut applied, new.clone()).unwrap();
        assert_eq!(
            driver.writes.get(),
            before + 2,
            "unknown disposition is part of the acknowledged snapshot"
        );
    }

    #[test]
    fn polling_refreshes_before_lease_without_one_second_default_churn() {
        assert_eq!(poll_interval(15000), Duration::from_secs(5));
        for lease in [5000, 6000, 15000, 60000] {
            assert!(poll_interval(lease).as_millis() * 2 < u128::from(lease));
        }
    }

    #[test]
    fn disconnected_rdp_is_local_until_a_host_is_observed() {
        let mut o = observed();
        o.sessions[0].protocol = Some(2);
        o.sessions[0].connection_state = platform::SessionConnectionState::Disconnected;
        let mut e = Evidence::default();
        e.update(&o);
        assert!(e
            .restricted_sessions(&o, true, RemoteScope::AllSupportedFiles)
            .unwrap()
            .is_empty());
        o.sessions[0].connection_state = platform::SessionConnectionState::Active;
        e.update(&o);
        assert_eq!(
            e.restricted_sessions(&o, true, RemoteScope::AllSupportedFiles)
                .unwrap()
                .len(),
            1
        );
        o.sessions[0].connection_state = platform::SessionConnectionState::Disconnected;
        o.tools.push(tool(Some(1)));
        e.update(&o);
        assert_eq!(
            e.restricted_sessions(&o, true, RemoteScope::AllSupportedFiles)
                .unwrap()
                .len(),
            1,
            "an independent host remains evidence even if RDP disconnected"
        );
    }

    #[test]
    fn service_hosts_restrict_exact_process_identity_and_exposed_desktops() {
        let mut o = observed();
        o.tools.push(tool(Some(0)));
        let mut e = Evidence::default();
        e.update(&o);
        assert_eq!(
            e.restricted_sessions(&o, true, RemoteScope::AllSupportedFiles)
                .unwrap()
                .len(),
            2
        );
        assert_eq!(
            e.restricted_processes().unwrap(),
            vec![ProcessEntry {
                process_id: 88,
                created: 9
            }]
        );
        o.tools.clear();
        o.unresolved_pids.push(88);
        e.update(&o);
        assert_eq!(
            e.restricted_processes().unwrap().len(),
            1,
            "an inaccessible previously identified host is not proof of exit"
        );
        o.unresolved_pids.clear();
        let mut replacement = tool(Some(1));
        replacement.created = 10;
        o.tools.push(replacement);
        e.update(&o);
        assert_eq!(
            e.restricted_processes().unwrap(),
            vec![ProcessEntry {
                process_id: 88,
                created: 10
            }],
            "PID reuse must replace, not authorize by old incarnation"
        );
        o.tools.clear();
        e.update(&o);
        assert!(e.restricted_processes().unwrap().is_empty());
        assert!(e
            .restricted_sessions(&o, true, RemoteScope::AllSupportedFiles)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn unverifiable_process_identity_is_never_published_as_pid_only_rule() {
        for (pid, created) in [(0, 9), (4, 9), (88, 0)] {
            let mut o = observed();
            let mut host = tool(Some(0));
            host.pid = pid;
            host.created = created;
            o.tools.push(host);
            let mut e = Evidence::default();
            e.update(&o);
            assert!(e.restricted_processes().is_err());
        }
    }

    #[test]
    fn old_driver_cannot_acknowledge_service_process_protection() {
        let driver = FakeDriver {
            current: std::cell::Cell::new(super::super::wire::Acknowledgement {
                protocol: super::super::wire::PROTOCOL_V2,
                mode: RemoteMode::Off,
                scope: RemoteScope::SelectedDirectories,
                unknown_action: UnknownAction::Block,
                generation: 0,
                session_count: 0,
                root_count: 0,
                process_count: 0,
            }),
            writes: std::cell::Cell::new(0),
            fail: std::cell::Cell::new(false),
        };
        let desired = DriverSnapshot {
            mode: RemoteMode::Enforce,
            scope: RemoteScope::AllSupportedFiles,
            unknown_action: UnknownAction::Audit,
            sessions: vec![],
            roots: vec![],
            processes: vec![ProcessEntry {
                process_id: 88,
                created: 9,
            }],
        };
        let mut applied = None;
        assert!(synchronize_driver(&driver, &mut applied, desired).is_err());
        assert_eq!(driver.writes.get(), 0);
        assert!(applied.is_none());
    }
}
