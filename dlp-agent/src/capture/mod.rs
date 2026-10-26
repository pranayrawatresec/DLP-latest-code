//! Capture containment for sensitive readers, by window exclusion.
//!
//! Fingerprint/ML sensitivity and capture containment are separate decisions.
//! A sensitive read is released only once the reader's visible windows are
//! verified excluded from composition, which denies every capture
//! implementation rather than the four the native hooks gate by hand.
//!
//! The legacy reader ledger is observation state; reader exit cannot prove that
//! displayed or delegated data is gone. A reader is held for the life of its
//! process: a thread inside it excludes each window it opens, including ones it
//! opens after the read, and re-applies the flag if the process clears it.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Mutex, RwLock,
};

pub mod affinity;
pub mod central;
pub mod admission;
pub mod coordinator;
mod hold;
pub mod process_gate;
pub mod process_domain;
pub mod proof;
pub mod profile;
pub mod probe;
pub mod startup;
#[cfg(windows)]
mod launch;
#[cfg(windows)]
mod windows;
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    #[default]
    Off,
    Audit,
    Enforce,
}
impl Mode {
    pub fn wire(self) -> u32 {
        match self {
            Self::Off => 0,
            Self::Audit => 1,
            Self::Enforce => 2,
        }
    }
}
/// Which files capture protection covers.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    /// Every file; the fingerprint/ML classification decides. The default.
    #[default]
    Sensitivity,
    /// Only `protected_paths`. Legacy, for upgrades that kept a narrow scope.
    Directories,
}
impl Scope {
    pub fn wire(self) -> u32 {
        match self {
            Self::Sensitivity => SCOPE_SENSITIVITY,
            Self::Directories => SCOPE_DIRECTORIES,
        }
    }
}
/// What happens to a file the agent could not classify.
///
/// Only meaningful under `Scope::Sensitivity`, where "unclassified" means every
/// unclassifiable read on the machine rather than one inside a configured
/// folder. A file that *is* classified sensitive is never decided by this: its
/// bytes are released only once the reader's windows are excluded from capture.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UnknownAction {
    /// Deny the read of a document that has no verdict yet. Strictest, and the
    /// only setting under which a document is never on screen unverified, but it
    /// makes every classification timeout a file that will not open, across the
    /// whole machine. Files no extractor can read (DLLs, executables) are out of
    /// scope and never reach this.
    Block,
    /// Release a document that has no verdict. Files CONFIRMED sensitive are
    /// still held until the reader's windows are excluded, and the protection
    /// then stays on for the life of the process; only a document that has not
    /// been classified yet is released without it. The default: the gate is
    /// narrow (positive verdicts only) so it can never starve the machine of the
    /// files Windows needs to run.
    #[default]
    Allow,
}
impl UnknownAction {
    pub fn wire(self) -> u32 {
        match self {
            Self::Block => UNKNOWN_BLOCK,
            Self::Allow => UNKNOWN_ALLOW,
        }
    }
}
/// What Enforce does with screen capture while a sensitive reader is running.
///
/// Both settings release a sensitive file only after the reader's windows are
/// verified excluded from capture; they differ in what happens to everyone else.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Containment {
    /// Every capture call of every hooked process in the reader's session is
    /// refused until the reader exits. The behaviour before this setting
    /// existed, and the default: it also covers content a window exclusion
    /// cannot (see `limitations` in the status file).
    #[default]
    SessionDeny,
    /// The reader's own windows are hidden from capture by Windows and other
    /// applications (Meet, Teams, Zoom) may share the screen. A session is still
    /// refused wholesale while one of its readers is not confirmed held, so an
    /// exclusion that breaks fails closed rather than open.
    WindowExclusion,
}
impl Containment {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionDeny => "session_deny",
            Self::WindowExclusion => "window_exclusion",
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub mode: Mode,
    /// Which files capture protection covers. The default — and the product
    /// behaviour — is `Sensitivity`: protection follows the fingerprint/ML
    /// classification wherever the file lives, exactly as the other egress
    /// channels work. A directory list is not a classification.
    pub scope: Scope,
    /// Only consulted under `Scope::Directories`. Kept so an existing console
    /// policy still parses (`deny_unknown_fields`) and so a deployment that
    /// deliberately narrowed its scope keeps that scope across an upgrade.
    pub protected_paths: Vec<PathBuf>,
    /// Only consulted under `Scope::Sensitivity`; the directory scope keeps its
    /// existing fail-closed handling and the driver rejects any other value
    /// there.
    pub unknown_action: UnknownAction,
    /// Only meaningful in Enforce. Not part of the driver configuration: it
    /// changes which sessions the agent publishes as restricted, nothing else.
    pub containment: Containment,
    pub poll_interval_ms: u64,
    pub max_processes: usize,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: Mode::Off,
            scope: Scope::Sensitivity,
            protected_paths: vec![],
            unknown_action: UnknownAction::default(),
            containment: Containment::SessionDeny,
            poll_interval_ms: 1000,
            max_processes: 512,
        }
    }
}
/// Why capture cannot be armed in `scope`, or `None` when it can.
///
/// `Scope::Directories` uses the driver's create-time containment, whose CREATE
/// admission (`dlpflt.c`, `DlpCaptureActivationReady`) requires a
/// managed-session domain proof that only the retired WDAC coordinator could
/// register. Nothing registers one, so arming that scope would deny the
/// directory it covers while protecting nothing.
///
/// `Scope::Sensitivity` does not use that path at all. It enforces on the read
/// path, where the classification is already known and the driver holds the
/// read until the agent has excluded the reader's windows from capture —
/// `authorize_sensitive_reader` is the admission, and a failure to protect
/// fails the read closed.
pub fn admission_unavailable(scope: Scope) -> Option<&'static str> {
    match scope {
        Scope::Sensitivity => None,
        Scope::Directories => Some(
            "capture scope \"directories\" is unavailable: its create-time containment still \
             requires a managed-session grant that nothing registers, so arming it would deny \
             the protected folders without protecting them. Use the default scope \
             \"sensitivity\", which protects by classification.",
        ),
    }
}
impl Policy {
    /// The policy as it can actually be enforced right now.
    ///
    /// While admission is unavailable for the selected scope the effective mode
    /// is `Off`. Clamping here rather than refusing to build a driver config
    /// keeps one coherent view: the driver is handed a valid "capture off"
    /// config and acknowledges it, the observer handshake completes, and the
    /// status reports both the mode the console asked for and the reason it is
    /// not in force.
    pub fn clamped_to_available_admission(mut self) -> Self {
        if admission_unavailable(self.scope).is_some() {
            self.mode = Mode::Off;
        }
        self
    }
    /// The unknown-classification action as published to the driver. Only the
    /// sensitivity scope may carry a selection; the driver's validator rejects
    /// one anywhere else, so the canonical shape is sent instead.
    pub fn effective_unknown_action_wire(&self) -> u32 {
        if self.mode == Mode::Off || self.scope != Scope::Sensitivity {
            UNKNOWN_BLOCK
        } else {
            self.unknown_action.wire()
        }
    }
    /// The scope as published to the driver. Capture off carries no scope
    /// selection, which is the canonical shape the driver's validator persists.
    pub fn effective_scope_wire(&self) -> u32 {
        if self.mode == Mode::Off { SCOPE_SENSITIVITY } else { self.scope.wire() }
    }
    pub fn load(path: &Path) -> Result<Self> {
        #[derive(Default, Deserialize)]
        struct Envelope {
            #[serde(default)]
            capture: Policy,
        }
        let policy = if path.exists() {
            toml::from_str::<Envelope>(&std::fs::read_to_string(path)?)?.capture
        } else {
            Self::default()
        };
        policy.validate()?;
        Ok(policy)
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (250..=5000).contains(&self.poll_interval_ms),
            "capture.poll_interval_ms must be 250..5000"
        );
        ensure!(
            (1..=512).contains(&self.max_processes),
            "capture.max_processes must be 1..512"
        );
        ensure!(
            self.protected_paths.len() <= 16,
            "capture supports at most 16 protected directories"
        );
        // Sensitivity scope covers every file, so a directory list would only
        // mislead a reader of the policy into thinking the scope is narrower.
        if self.scope == Scope::Sensitivity {
            ensure!(
                self.protected_paths.is_empty(),
                "capture scope \"sensitivity\" covers every file; remove protected_paths or set scope = \"directories\""
            );
        }
        if self.mode != Mode::Off && self.scope == Scope::Directories {
            ensure!(
                !self.protected_paths.is_empty(),
                "capture scope \"directories\" requires explicit protected data folders"
            );
            for path in &self.protected_paths {
                let text = path.to_string_lossy().replace('/', "\\");
                ensure!(text.len()>3 && text.as_bytes().get(1)==Some(&b':') && text.as_bytes().get(2)==Some(&b'\\'),"capture paths must be local absolute data directories, not drive roots or UNC paths");
                ensure!(
                    !text.contains('"') && !text.contains('\0'),
                    "invalid capture data directory"
                );
            }
        }
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Reader {
    pub pid: u32,
    pub created: u64,
    pub session: u32,
}
#[derive(Default)]
struct Ledger {
    readers: BTreeMap<(u32, u64), Reader>,
    unresolved: bool,
}
impl Ledger {
    fn observe(&mut self, reader: Reader) -> bool {
        if reader.pid == 0 || reader.created == 0 || reader.session == 0 {
            self.unresolved = true;
            return false;
        }
        if !self.readers.contains_key(&(reader.pid, reader.created)) && self.readers.len() == 512 {
            self.unresolved = true;
            return false;
        }
        self.readers.insert((reader.pid, reader.created), reader);
        true
    }
    fn sessions(&self) -> Vec<u32> {
        let mut result: Vec<_> = self.readers.values().map(|r| r.session).collect();
        result.sort_unstable();
        result.dedup();
        result
    }
    /// Sessions holding a reader whose window exclusion is not confirmed. A
    /// confirmed reader is contained by Windows itself and needs no session-wide
    /// refusal; one that is observed but not held (a hold that broke, or a
    /// reader recorded without a hold) keeps its session closed.
    fn sessions_not_held(&self, held: &BTreeSet<(u32, u64)>) -> Vec<u32> {
        self.sessions_where(|key| !held.contains(key))
    }
    /// Sessions holding a reader that is not a held reader with no window. A held
    /// reader's standing exclusion hides any window it opens the moment it
    /// appears, so while it has none there is nothing on screen to protect and
    /// its session stays open (a browser left running after its last window).
    fn sessions_visible(&self, held: &BTreeSet<(u32, u64)>, windowless: &BTreeSet<(u32, u64)>) -> Vec<u32> {
        self.sessions_where(|key| !(held.contains(key) && windowless.contains(key)))
    }
    fn sessions_where(&self, denied: impl Fn(&(u32, u64)) -> bool) -> Vec<u32> {
        let mut result: Vec<_> = self
            .readers
            .iter()
            .filter(|(key, _)| denied(key))
            .map(|(_, r)| r.session)
            .collect();
        result.sort_unstable();
        result.dedup();
        result
    }
    fn prune(&mut self, alive: impl Fn(Reader) -> bool) {
        self.readers.retain(|_, r| alive(*r));
    }
}
struct ActivePolicy {
    policy: Policy,
    version: Option<String>,
}
static POLICY: RwLock<ActivePolicy> = RwLock::new(ActivePolicy {
    policy: Policy {
        mode: Mode::Off,
        scope: Scope::Sensitivity,
        protected_paths: Vec::new(),
        unknown_action: UnknownAction::Allow,
        containment: Containment::SessionDeny,
        poll_interval_ms: 1000,
        max_processes: 512,
    },
    version: None,
});
static REVISION: AtomicU64 = AtomicU64::new(1);
static ACKNOWLEDGED_REVISION: AtomicU64 = AtomicU64::new(0);
static LEDGER: Mutex<Ledger> = Mutex::new(Ledger {
    readers: BTreeMap::new(),
    unresolved: false,
});
static OBSERVER_READY: AtomicBool = AtomicBool::new(false);
pub fn configure(path: &Path) -> Result<()> {
    let policy = Policy::load(path)?;
    preflight(&policy)?;
    install(policy, None);
    Ok(())
}
pub fn preflight(policy: &Policy) -> Result<()> {
    let _ = driver_config_for(policy)?;
    #[cfg(windows)]
    if policy.mode != Mode::Off {
        windows::validate_payload()?;
    }
    Ok(())
}
// Validation and durable storage precede this publication. Never clear readers
// during a policy transition: displayed content may still live in the process.
pub(super) fn install(policy: Policy, version: Option<String>) {
    let policy = policy.clamped_to_available_admission();
    let mut active = POLICY.write().unwrap_or_else(|p| p.into_inner());
    if active.policy == policy && active.version == version {
        return;
    }
    OBSERVER_READY.store(false, Ordering::Release);
    ACKNOWLEDGED_REVISION.store(0, Ordering::Release);
    active.policy = policy;
    active.version = version;
    REVISION.fetch_add(1, Ordering::AcqRel);
}
pub fn policy() -> Policy {
    POLICY
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .policy
        .clone()
}
pub fn runtime_snapshot() -> (Policy, Option<String>, u64) {
    let active = POLICY.read().unwrap_or_else(|p| p.into_inner());
    (
        active.policy.clone(),
        active.version.clone(),
        REVISION.load(Ordering::Acquire),
    )
}
pub fn revision() -> u64 {
    REVISION.load(Ordering::Acquire)
}
pub fn observer_acknowledged(revision: u64, ready: bool) {
    let _active = POLICY.read().unwrap_or_else(|p| p.into_inner());
    if revision == self::revision() {
        ACKNOWLEDGED_REVISION.store(revision, Ordering::Release);
        OBSERVER_READY.store(ready, Ordering::Release);
    }
}
pub fn observer_ready_for(revision: u64, ready: bool) {
    let _active = POLICY.read().unwrap_or_else(|p| p.into_inner());
    if revision == self::revision() {
        OBSERVER_READY.store(
            ready && ACKNOWLEDGED_REVISION.load(Ordering::Acquire) == revision,
            Ordering::Release,
        );
    }
}
pub fn observer_ready(ready: bool) {
    if !ready {
        ACKNOWLEDGED_REVISION.store(0, Ordering::Release);
    }
    OBSERVER_READY.store(ready, Ordering::Release);
}
pub const CONFIG_VERSION: u32 = 0x4370_6143;
/// 4: sensitivity-scoped capture with an explicit unknown-classification
/// action. An older driver is rejected by the ACK rather than silently
/// protecting only the directories it knows about, or silently choosing for a
/// whole machine what happens to an unclassified read.
pub const PROTOCOL: u32 = 4;
/// Every file is in scope; the fingerprint/ML classification decides, as on
/// the USB, clipboard and network channels.
pub const SCOPE_SENSITIVITY: u32 = 0;
/// Only the listed directories are in scope. Retained so an existing
/// deployment can keep its narrower scope across an upgrade.
pub const SCOPE_DIRECTORIES: u32 = 1;
/// Deny a read the agent could not classify.
pub const UNKNOWN_BLOCK: u32 = 0;
/// Allow it. Confirmed-sensitive files are protected either way.
pub const UNKNOWN_ALLOW: u32 = 1;
pub const OBSERVE_REASON: u32 = 8;
pub const READ_REASON: u32 = 9;
pub const CACHED_REASON: u32 = 10;
static SENSITIVE_READ_DENIALS: AtomicU64 = AtomicU64::new(0);
const ADMISSION_UNAVAILABLE: &str = "Sensitive access denied: capture containment is not established (process-start barrier, capture-call drain, and path readiness are unverified)";
#[repr(C)]
pub struct DriverConfig {
    pub version: u32,
    pub protocol: u32,
    pub mode: u32,
    pub count: u32,
    pub scope: u32,
    pub unknown_action: u32,
    pub roots: [[u16; 260]; 16],
}
#[repr(C)]
#[derive(Default)]
pub struct DriverAck {
    pub version: u32,
    pub protocol: u32,
    pub mode: u32,
    pub count: u32,
    pub scope: u32,
    pub unknown_action: u32,
}
const _: () = assert!(std::mem::size_of::<DriverConfig>() == 8344);
const _: () = assert!(std::mem::size_of::<DriverAck>() == 24);
#[repr(C)]
struct Snapshot {
    magic: u32,
    version: u32,
    sequence: u32,
    mode: u32,
    heartbeat: u64,
    policy_revision: u64,
    ready: u32,
    count: u32,
    sessions: [u32; 64],
}
const _: () = assert!(std::mem::size_of::<Snapshot>() == 296);
/// The sessions in which hooked processes must refuse capture, as the hooks will
/// read them from the shared snapshot. `session_deny` closes every session that
/// has a reader that can currently show something (a held reader with no window
/// does not count); `window_exclusion` only those with a reader not confirmed held.
fn denied_sessions(
    containment: Containment,
    ledger: &Ledger,
    held: &BTreeSet<(u32, u64)>,
    windowless: &BTreeSet<(u32, u64)>,
) -> Vec<u32> {
    match containment {
        Containment::SessionDeny => ledger.sessions_visible(held, windowless),
        Containment::WindowExclusion => ledger.sessions_not_held(held),
    }
}
/// Held readers that last reported no visible window.
fn windowless_readers() -> BTreeSet<(u32, u64)> {
    #[cfg(windows)]
    {
        windows::windowless_readers()
    }
    #[cfg(not(windows))]
    {
        BTreeSet::new()
    }
}
/// Readers whose windows are verified excluded. Taken before the ledger lock so
/// the two never nest (the hold set and the ledger have independent writers).
fn held_readers() -> BTreeSet<(u32, u64)> {
    #[cfg(windows)]
    {
        windows::held_readers()
    }
    #[cfg(not(windows))]
    {
        BTreeSet::new()
    }
}
fn snapshot() -> Snapshot {
    let active = POLICY.read().unwrap_or_else(|p| p.into_inner());
    let policy_revision = REVISION.load(Ordering::Acquire);
    let held = held_readers();
    let windowless = windowless_readers();
    let ledger = LEDGER.lock().unwrap_or_else(|p| p.into_inner());
    let sessions = denied_sessions(active.policy.containment, &ledger, &held, &windowless);
    let mut s = Snapshot {
        magic: 0x4350_4c44,
        version: 2,
        sequence: 0,
        mode: active.policy.mode.wire(),
        heartbeat: 0,
        policy_revision,
        ready: u32::from(
            OBSERVER_READY.load(Ordering::Acquire)
                && ACKNOWLEDGED_REVISION.load(Ordering::Acquire) == policy_revision
                && !ledger.unresolved
                && sessions.len() <= 64,
        ),
        count: sessions.len().min(64) as u32,
        sessions: [0; 64],
    };
    let count = s.count as usize;
    s.sessions[..count].copy_from_slice(&sessions[..count]);
    s
}
pub fn driver_config() -> Result<Box<DriverConfig>> {
    let policy = policy();
    driver_config_for(&policy)
}
pub fn driver_config_for(policy: &Policy) -> Result<Box<DriverConfig>> {
    policy.validate()?;
    // Stays a pure function of the policy it is handed: `install` owns the
    // clamp, so there is one gate, not two that can drift apart the way the
    // previous readiness flag drifted from what the driver actually enforced.
    let mut config = Box::new(DriverConfig {
        version: CONFIG_VERSION,
        protocol: PROTOCOL,
        mode: policy.mode.wire(),
        count: 0,
        // Capture off carries no scope selection, so the driver's validator
        // sees the same canonical shape it persists.
        scope: policy.effective_scope_wire(),
        unknown_action: policy.effective_unknown_action_wire(),
        roots: [[0; 260]; 16],
    });
    if policy.mode != Mode::Off && policy.scope == Scope::Directories {
        for (i, path) in policy.protected_paths.iter().enumerate() {
            #[cfg(windows)]
            let name = windows::nt_root(path)?;
            #[cfg(not(windows))]
            let name = path.to_string_lossy().into_owned();
            let units: Vec<_> = name.encode_utf16().collect();
            ensure!(units.len() < 260, "capture NT root exceeds wire limit");
            config.roots[i][..units.len()].copy_from_slice(&units);
            config.count += 1;
        }
    }
    Ok(config)
}
pub fn acknowledge(ack: &DriverAck, config: &DriverConfig) -> bool {
    config.protocol == PROTOCOL
        && ack.version == config.version
        && ack.protocol == config.protocol
        && ack.mode == config.mode
        && ack.count == config.count
        && ack.scope == config.scope
        && ack.unknown_action == config.unknown_action
}
pub fn record_reader(pid: u32) -> Result<()> {
    #[cfg(windows)]
    {
        windows::record_reader(pid)
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        anyhow::bail!("capture observation requires Windows")
    }
}
/// This reply authorizes disclosure, not merely publication of a restriction.
/// The caller holds the driver's pending read until it returns, so Enforce
/// releases sensitive bytes only once every process that could show them is
/// HELD: its windows are excluded from capture and a thread inside it keeps
/// them excluded, including windows it opens later. Audit may observe the
/// reader but must never return an enforcement grant to a driver that still has
/// an older Enforce policy during a transition.
pub fn authorize_sensitive_reader(pid: u32, on_slow: &dyn Fn()) -> Result<()> {
    if policy().mode == Mode::Audit {
        record_reader(pid)?;
        anyhow::bail!("Capture audit observes sensitivity but does not establish containment");
    }
    match hold_reader(pid, on_slow) {
        Ok(()) => Ok(()),
        Err(error) => {
            SENSITIVE_READ_DENIALS.fetch_add(1, Ordering::Relaxed);
            Err(error).context(ADMISSION_UNAVAILABLE)
        }
    }
}
fn hold_reader(pid: u32, on_slow: &dyn Fn()) -> Result<()> {
    #[cfg(windows)]
    {
        windows::authorize_reader(pid, on_slow)
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, on_slow);
        anyhow::bail!("capture protection requires Windows")
    }
}
pub fn run(state_dir: &Path, stop: std::sync::Arc<AtomicBool>) -> Result<()> {
    #[cfg(windows)]
    {
        windows::run(state_dir, stop)
    }
    #[cfg(not(windows))]
    {
        let _ = (state_dir, stop);
        anyhow::bail!("capture enforcement requires Windows")
    }
}
pub fn status(state_dir: &Path) -> Result<serde_json::Value> {
    let path = state_dir.join("capture-status.json");
    let mut value: serde_json::Value = serde_json::from_slice(
        &std::fs::read(&path)
            .with_context(|| format!("capture status unavailable: {}", path.display()))?,
    )?;
    let updated = value["updated_at_ms"].as_u64().unwrap_or(0);
    let now = now_ms();
    value["fresh"] = serde_json::json!(updated != 0 && now >= updated && now - updated <= 10000);
    if value["fresh"] != true {
        value["instrumentation_current"] = serde_json::json!(false);
        value["protection_ready"] = serde_json::json!(false);
    }
    Ok(value)
}
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_transition_requires_new_observer_ack_and_retains_readers() {
        let before = runtime_snapshot();
        let mut test_policy = Policy {
            mode: Mode::Audit,
            scope: Scope::Directories,
            protected_paths: vec![r"C:\Data".into()],
            ..Default::default()
        };
        install(test_policy.clone(), Some("2".into()));
        let old_revision = revision();
        observer_acknowledged(old_revision, true);
        assert!(OBSERVER_READY.load(Ordering::Acquire));
        assert_eq!(snapshot().policy_revision, old_revision);
        // `install` clamps the mode while admission is unavailable; the
        // transition semantics below are unaffected by which mode is in force.
        assert_eq!(snapshot().mode, Mode::Off.wire());
        assert_eq!(snapshot().ready, 1);
        LEDGER.lock().unwrap().observe(reader(42, 100, 1));
        test_policy.protected_paths = vec![r"C:\OtherData".into()];
        install(test_policy.clone(), Some("3".into()));
        let new_revision = revision();
        assert!(!OBSERVER_READY.load(Ordering::Acquire));
        assert_eq!(snapshot().policy_revision, new_revision);
        assert_eq!(snapshot().ready, 0);
        observer_acknowledged(old_revision, true);
        observer_ready_for(new_revision, true);
        assert!(
            !OBSERVER_READY.load(Ordering::Acquire),
            "same root count cannot validate the previous scope"
        );
        observer_acknowledged(new_revision, true);
        assert!(OBSERVER_READY.load(Ordering::Acquire));
        observer_ready(false);
        observer_ready_for(new_revision, true);
        assert!(
            !OBSERVER_READY.load(Ordering::Acquire),
            "scanner disconnect requires renegotiation even without a policy edit"
        );
        observer_acknowledged(new_revision, true);
        test_policy.mode = Mode::Off;
        install(test_policy, Some("4".into()));
        assert_eq!(
            LEDGER.lock().unwrap().readers.len(),
            1,
            "Off must not forget cached display readers"
        );
        LEDGER.lock().unwrap().readers.clear();
        install(before.0, before.1);
    }
    fn reader(pid: u32, created: u64, session: u32) -> Reader {
        Reader {
            pid,
            created,
            session,
        }
    }
    #[test]
    fn absent_policy_is_off() {
        assert_eq!(Policy::default().mode, Mode::Off);
    }
    #[test]
    fn rejects_drive_root_and_unc() {
        for path in [r"C:\", r"\\host\share"] {
            let p = Policy {
                mode: Mode::Enforce,
                scope: Scope::Directories,
                protected_paths: vec![path.into()],
                ..Policy::default()
            };
            assert!(p.validate().is_err());
        }
    }
    #[test]
    fn protected_read_is_sticky_until_process_exit() {
        let mut l = Ledger::default();
        assert!(l.observe(reader(9, 100, 1)));
        assert_eq!(l.sessions(), [1]);
        l.prune(|_| true);
        assert_eq!(l.sessions(), [1]);
        l.prune(|_| false);
        assert!(l.sessions().is_empty());
    }
    #[test]
    fn pid_reuse_is_a_different_reader() {
        let mut l = Ledger::default();
        l.observe(reader(9, 100, 1));
        l.prune(|r| r.created == 200);
        assert!(l.sessions().is_empty());
        l.observe(reader(9, 200, 2));
        assert_eq!(l.sessions(), [2]);
    }
    #[test]
    fn unresolved_and_overflow_are_not_clean() {
        let mut l = Ledger::default();
        assert!(!l.observe(reader(0, 0, 0)));
        assert!(l.unresolved);
        let mut l = Ledger::default();
        for i in 1..=512 {
            assert!(l.observe(reader(i, 1, 1)));
        }
        assert!(!l.observe(reader(513, 1, 1)));
        assert!(l.unresolved);
    }
    #[test]
    fn driver_ack_must_match_exact_policy() {
        let config = DriverConfig {
            version: CONFIG_VERSION,
            protocol: PROTOCOL,
            mode: 2,
            count: 1,
            scope: SCOPE_DIRECTORIES,
            unknown_action: UNKNOWN_BLOCK,
            roots: [[0; 260]; 16],
        };
        let mut ack = DriverAck {
            version: CONFIG_VERSION,
            protocol: PROTOCOL,
            mode: 2,
            count: 1,
            scope: SCOPE_DIRECTORIES,
            unknown_action: UNKNOWN_BLOCK,
        };
        assert!(acknowledge(&ack, &config));
        ack.mode = 1;
        assert!(!acknowledge(&ack, &config));
        ack.mode = 2;
        ack.protocol = 1;
        assert!(!acknowledge(&ack, &config), "old observer-only driver is not an admission gate");
        ack.protocol = PROTOCOL;
        // A driver that confirmed a NARROWER scope than we asked for would
        // leave files outside its roots unprotected while the agent reports
        // machine-wide coverage.
        ack.scope = SCOPE_SENSITIVITY;
        assert!(!acknowledge(&ack, &config), "a scope the driver did not confirm is not protection");
        ack.scope = SCOPE_DIRECTORIES;
        // Likewise for the unclassified rule: a driver that silently chose the
        // other one decides machine-wide behaviour the admin did not ask for.
        ack.unknown_action = UNKNOWN_ALLOW;
        assert!(
            !acknowledge(&ack, &config),
            "an unclassified-read rule the driver did not confirm is not the configured policy"
        );
    }
    #[test]
    fn sensitivity_scope_is_the_default_and_carries_no_paths() {
        let p = Policy::default();
        assert_eq!(p.scope, Scope::Sensitivity);
        assert!(p.protected_paths.is_empty());
        // Enforce needs no directory list at all: the classification is the scope.
        let enforcing = Policy { mode: Mode::Enforce, ..Policy::default() };
        enforcing.validate().expect("sensitivity scope must not require protected folders");
        let config = driver_config_for(&enforcing).expect("config");
        assert_eq!(config.scope, SCOPE_SENSITIVITY);
        assert_eq!(config.count, 0, "sensitivity scope sends no roots");
        assert_eq!(config.mode, Mode::Enforce.wire());
    }
    #[test]
    fn the_sensitivity_scope_arms_because_its_admission_is_the_window_exclusion() {
        // It enforces on the read path: the driver holds the read and
        // `authorize_sensitive_reader` excludes the reader's windows before any
        // byte is released. No managed-session grant is involved, so nothing
        // clamps it.
        assert!(admission_unavailable(Scope::Sensitivity).is_none());
        for requested in [Mode::Audit, Mode::Enforce] {
            let policy = Policy { mode: requested, ..Policy::default() }
                .clamped_to_available_admission();
            assert_eq!(policy.mode, requested, "{requested:?} must arm");
            let config = driver_config_for(&policy).expect("config");
            assert_eq!(config.mode, requested.wire());
            assert_eq!(config.scope, SCOPE_SENSITIVITY);
        }
    }
    #[test]
    fn the_directory_scope_stays_clamped_while_its_grant_is_unregistered() {
        // Its create-time containment still needs the managed-session proof
        // nothing registers, so arming it would seal the configured folders
        // while protecting nothing — which is what sealed C:\dlp-capture-test.
        // Delete this test with `admission_unavailable`.
        let reason = admission_unavailable(Scope::Directories).expect("still unavailable");
        assert!(reason.contains("directories"));
        for requested in [Mode::Audit, Mode::Enforce] {
            let clamped = Policy {
                mode: requested,
                scope: Scope::Directories,
                protected_paths: vec![std::env::temp_dir()],
                ..Policy::default()
            }
            .clamped_to_available_admission();
            assert_eq!(clamped.mode, Mode::Off, "{requested:?} must not be armed");
            let config = driver_config_for(&clamped).expect("off config is always publishable");
            assert_eq!(config.mode, 0);
            assert_eq!(config.scope, SCOPE_SENSITIVITY, "off carries no scope selection");
            assert_eq!(config.unknown_action, UNKNOWN_BLOCK, "off carries no selection");
            assert_eq!(config.count, 0);
        }
    }
    #[test]
    fn the_unclassified_rule_is_only_published_where_it_applies() {
        // The driver's validator rejects a selection outside the sensitivity
        // scope, so one coercion point owns it — not a second gate that can
        // drift from what the driver enforces.
        // The gate is narrow (positive verdicts), so the default must not make
        // a classification timeout a file that will not open.
        assert_eq!(Policy::default().unknown_action, UnknownAction::Allow);
        let p = Policy { mode: Mode::Enforce, unknown_action: UnknownAction::Allow, ..Policy::default() };
        assert_eq!(driver_config_for(&p).expect("config").unknown_action, UNKNOWN_ALLOW);
        let blocking = Policy { unknown_action: UnknownAction::Block, ..p.clone() };
        assert_eq!(driver_config_for(&blocking).expect("config").unknown_action, UNKNOWN_BLOCK);
        let directories = Policy {
            scope: Scope::Directories,
            protected_paths: vec![std::env::temp_dir()],
            ..p.clone()
        };
        assert_eq!(
            driver_config_for(&directories).expect("config").unknown_action,
            UNKNOWN_BLOCK,
            "the directory scope keeps its fail-closed handling"
        );
        let off = Policy { mode: Mode::Off, ..p };
        assert_eq!(driver_config_for(&off).expect("config").unknown_action, UNKNOWN_BLOCK);
    }
    #[test]
    fn sensitivity_scope_rejects_a_path_list_that_would_misdescribe_it() {
        let p = Policy {
            mode: Mode::Enforce,
            scope: Scope::Sensitivity,
            protected_paths: vec![r"C:\Data".into()],
            ..Policy::default()
        };
        assert!(p.validate().is_err());
    }
    #[test]
    fn directory_scope_still_requires_and_sends_its_roots() {
        let p = Policy {
            mode: Mode::Enforce,
            scope: Scope::Directories,
            ..Policy::default()
        };
        assert!(p.validate().is_err(), "directory scope with no folders protects nothing");
        // `driver_config_for` resolves each root, so this must be a real directory.
        let p = Policy { protected_paths: vec![std::env::temp_dir()], ..p };
        p.validate().expect("valid directory scope");
        let config = driver_config_for(&p).expect("config");
        assert_eq!(config.scope, SCOPE_DIRECTORIES);
        assert_eq!(config.count, 1);
        // Off carries neither a scope selection nor roots, which is the shape
        // the driver's validator persists.
        let config = driver_config_for(&Policy { mode: Mode::Off, ..p }).expect("config");
        assert_eq!(config.scope, SCOPE_SENSITIVITY);
        assert_eq!(config.count, 0);
    }
    #[test]
    fn capture_off_sends_the_canonical_empty_shape() {
        // The driver's validator rejects Off carrying a scope selection or roots.
        let config = driver_config_for(&Policy {
            scope: Scope::Directories,
            protected_paths: vec![r"C:\Data".into()],
            ..Policy::default()
        })
        .expect("config");
        assert_eq!(config.mode, 0);
        assert_eq!(config.scope, SCOPE_SENSITIVITY);
        assert_eq!(config.count, 0);
    }
    #[test]
    fn rejects_unknown_capture_settings() {
        #[derive(Deserialize)]
        struct E {
            capture: Policy,
        }
        assert_eq!(
            toml::from_str::<E>("[capture]\nmode='off'")
                .unwrap()
                .capture
                .mode,
            Mode::Off
        );
        assert!(toml::from_str::<E>("[capture]\nuniversal_capture_protection=true").is_err());
    }
    #[test]
    fn window_exclusion_closes_only_sessions_with_an_unconfirmed_reader() {
        let mut l = Ledger::default();
        l.observe(reader(10, 100, 1));
        l.observe(reader(11, 100, 2));
        let held: BTreeSet<(u32, u64)> = [(10, 100)].into();
        // Today's behaviour is untouched: every session with a reader is closed.
        let none = BTreeSet::new();
        assert_eq!(denied_sessions(Containment::SessionDeny, &l, &held, &none), [1, 2]);
        // Session 1's only reader is confirmed excluded; session 2's is not.
        assert_eq!(denied_sessions(Containment::WindowExclusion, &l, &held, &none), [2]);
        // A held reader and an unheld one in the same session: the unheld one decides.
        l.observe(reader(12, 100, 1));
        assert_eq!(denied_sessions(Containment::WindowExclusion, &l, &held, &none), [1, 2]);
        // Nothing held (agent restart, every hold broken) fails closed, never open.
        assert_eq!(
            denied_sessions(Containment::WindowExclusion, &l, &BTreeSet::new(), &none),
            [1, 2]
        );
        // PID reuse is a different reader: a new instance is not covered by the old hold.
        let mut reused = Ledger::default();
        reused.observe(reader(10, 200, 1));
        assert_eq!(denied_sessions(Containment::WindowExclusion, &reused, &held, &none), [1]);
        // All confirmed: nothing is denied.
        let all: BTreeSet<(u32, u64)> = [(10, 100), (11, 100), (12, 100)].into();
        assert!(denied_sessions(Containment::WindowExclusion, &l, &all, &none).is_empty());
    }
    #[test]
    fn session_deny_ignores_a_held_reader_with_no_window() {
        let mut l = Ledger::default();
        l.observe(reader(10, 100, 1)); // held, no window (a browser left running)
        l.observe(reader(11, 100, 2)); // held, shows a window
        l.observe(reader(12, 100, 3)); // no window, but its hold is not confirmed
        let held: BTreeSet<(u32, u64)> = [(10, 100), (11, 100)].into();
        let windowless: BTreeSet<(u32, u64)> = [(10, 100), (12, 100)].into();
        // Only a held reader without a window releases its session; an unconfirmed
        // reader keeps the session closed whatever it last reported.
        assert_eq!(denied_sessions(Containment::SessionDeny, &l, &held, &windowless), [2, 3]);
        // It shows a window again: the session closes again.
        let none = BTreeSet::new();
        assert_eq!(denied_sessions(Containment::SessionDeny, &l, &held, &none), [1, 2, 3]);
        // Window exclusion does not look at windows at all.
        assert_eq!(denied_sessions(Containment::WindowExclusion, &l, &held, &windowless), [3]);
    }
    #[test]
    fn containment_defaults_to_strict_and_parses_from_local_policy() {
        assert_eq!(Policy::default().containment, Containment::SessionDeny);
        let p: Policy = toml::from_str("mode = \"enforce\"
containment = \"window_exclusion\"").unwrap();
        assert_eq!(p.containment, Containment::WindowExclusion);
        assert!(toml::from_str::<Policy>("containment = \"loose\"").is_err());
        assert_eq!(Containment::WindowExclusion.as_str(), "window_exclusion");
        // It is not a driver setting: the wire configuration is identical.
        let a = Policy { mode: Mode::Enforce, ..Policy::default() };
        let b = Policy { containment: Containment::WindowExclusion, ..a.clone() };
        let (ca, cb) = (driver_config_for(&a).unwrap(), driver_config_for(&b).unwrap());
        assert_eq!((ca.mode, ca.scope, ca.unknown_action, ca.count), (cb.mode, cb.scope, cb.unknown_action, cb.count));
    }
}
