//! A machine-specific support profile for the bounded managed-session backend.
//!
//! The profile is an allowlist, not a discovery shortcut.  Every live process
//! in the protected interactive session must match one exact rule and every
//! required rule must be present.  Unknown processes, excess instances,
//! user-writable images, and an inactive/mismatched App Control policy keep the
//! endpoint fail-closed.

use super::admission::{CapturePaths, ProcessIdentity, ProcessRole};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::{Path, PathBuf}};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodeIntegrityProfile {
    pub policy_path: PathBuf,
    pub sha256: String,
    pub require_umci_enforced: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberKind {
    GuardedCapturer,
    ReviewedNonCapturer,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemberRule {
    pub name: String,
    pub image: Option<PathBuf>,
    pub sha256: Option<String>,
    pub kind: MemberKind,
    pub required: bool,
    pub max_instances: u32,
    pub sensitive_reader: bool,
    pub anchor: bool,
    #[serde(default)]
    pub protected_system_image: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedProfile {
    pub schema: u32,
    pub profile_id: String,
    pub os_build: u32,
    pub session_id: u32,
    pub fresh_session: bool,
    pub block_new_processes: bool,
    pub required_paths: u32,
    pub code_integrity: CodeIntegrityProfile,
    pub members: Vec<MemberRule>,
}

#[derive(Clone, Debug)]
pub struct ProcessSnapshot {
    pub identity: ProcessIdentity,
    pub name: String,
    pub image: Option<PathBuf>,
    pub sha256: Option<String>,
}

#[derive(Clone, Debug)]
pub struct MatchedMember {
    pub identity: ProcessIdentity,
    pub role: ProcessRole,
    pub sensitive_reader: bool,
    pub anchor: bool,
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn normalized(path: &Path) -> String {
    let mut value = path.to_string_lossy().replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase();
    if let Some(stripped) = value.strip_prefix(r"\\?\unc\") {
        value = format!(r"\\{}", stripped);
    } else if let Some(stripped) = value.strip_prefix(r"\\?\") {
        value = stripped.to_owned();
    } else if let Some(stripped) = value.strip_prefix(r"\??\") {
        value = stripped.to_owned();
    }
    value
}

fn protected_image_path(path: &Path) -> bool {
    let value = normalized(path);
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_ascii_lowercase();
    let program = std::env::var("ProgramW6432").unwrap_or_else(|_| r"C:\Program Files".into()).to_ascii_lowercase();
    let program_x86 = std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into()).to_ascii_lowercase();
    let defender = r"c:\programdata\microsoft\windows defender\platform".to_owned();
    [root, program, program_x86, defender].into_iter().any(|prefix|
        value.starts_with(&(prefix.trim_end_matches('\\').to_owned() + "\\")))
}

impl ManagedProfile {
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = std::fs::read(path)
            .with_context(|| format!("capture domain profile unavailable: {}", path.display()))?;
        ensure!(bytes.len() <= 256 * 1024, "capture domain profile exceeds size limit");
        let value: Self = serde_json::from_slice(&bytes)?;
        value.validate()?;
        Ok(value)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(self.schema == 1, "unsupported capture domain profile schema");
        ensure!(!self.profile_id.is_empty() && self.profile_id.len() <= 96
            && self.profile_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "capture domain profile id is invalid");
        ensure!(self.os_build >= 19041 && self.session_id != 0 && self.session_id != u32::MAX,
            "capture domain profile OS/session is invalid");
        ensure!(self.fresh_session && self.block_new_processes,
            "capture domain requires a fresh session with the process gate closed");
        ensure!(CapturePaths::from_wire(self.required_paths).is_some()
            && self.required_paths == CapturePaths::IMPLEMENTED.wire(),
            "capture domain profile must require every implemented capture path");
        ensure!(self.code_integrity.require_umci_enforced
            && valid_hash(&self.code_integrity.sha256)
            && self.code_integrity.policy_path.is_absolute()
            && normalized(&self.code_integrity.policy_path).contains("\\windows\\system32\\codeintegrity\\"),
            "capture domain requires a pinned enforced App Control policy");
        ensure!(!self.members.is_empty() && self.members.len() <= 512,
            "capture domain profile member count is invalid");
        let mut keys = std::collections::BTreeSet::new();
        let mut anchors = 0usize;
        let mut readers = 0usize;
        for rule in &self.members {
            ensure!(!rule.name.is_empty() && rule.name.len() <= 128
                && !rule.name.contains(['\\', '/', '\0']), "capture profile process name is invalid");
            ensure!((1..=64).contains(&rule.max_instances), "capture profile instance bound is invalid");
            ensure!(keys.insert((rule.name.to_ascii_lowercase(), rule.image.as_ref().map(|p| normalized(p)))),
                "capture profile contains a duplicate process rule");
            match (&rule.image, &rule.sha256, rule.protected_system_image) {
                (Some(path), Some(hash), false) => ensure!(path.is_absolute() && protected_image_path(path)
                    && valid_hash(hash), "capture profile image {} ({}) must be protected and hash-pinned",
                    rule.name, path.display()),
                (None, None, true) => ensure!(rule.kind == MemberKind::ReviewedNonCapturer
                    && !rule.sensitive_reader, "protected system exclusions cannot read sensitive documents"),
                _ => anyhow::bail!("capture profile image/hash/protected-system tuple is invalid"),
            }
            if rule.anchor { anchors += 1; }
            if rule.sensitive_reader { readers += 1; }
        }
        ensure!(anchors == 1 && readers >= 1, "capture profile requires one anchor and a supported reader");
        Ok(())
    }

    pub fn required_capture_paths(&self) -> CapturePaths {
        CapturePaths::from_wire(self.required_paths).expect("validated capture paths")
    }

    pub fn match_process(&self, process: &ProcessSnapshot) -> Result<(usize, MatchedMember)> {
        ensure!(process.identity.session == self.session_id && process.identity.pid > 4
            && process.identity.created != 0, "capture process identity is invalid");
        let candidates: Vec<_> = self.members.iter().enumerate().filter(|(_, rule)| {
            if !rule.name.eq_ignore_ascii_case(&process.name) { return false; }
            match (&rule.image, &rule.sha256, &process.image, &process.sha256) {
                (Some(expected_path), Some(expected_hash), Some(actual_path), Some(actual_hash)) =>
                    normalized(expected_path) == normalized(actual_path)
                        && expected_hash.eq_ignore_ascii_case(actual_hash),
                (None, None, None, None) if rule.protected_system_image => true,
                _ => false,
            }
        }).collect();
        ensure!(candidates.len() == 1, "process {} ({}) is not uniquely allowed by the capture profile",
            process.identity.pid, process.name);
        let (index, rule) = candidates[0];
        Ok((index, MatchedMember {
            identity: process.identity,
            role: match rule.kind {
                MemberKind::GuardedCapturer => ProcessRole::GuardedCapturer,
                MemberKind::ReviewedNonCapturer => ProcessRole::ReviewedNonCapturer,
            },
            sensitive_reader: rule.sensitive_reader,
            anchor: rule.anchor,
        }))
    }

    pub fn match_inventory(&self, processes: &[ProcessSnapshot]) -> Result<Vec<MatchedMember>> {
        ensure!(!processes.is_empty() && processes.len() <= 2048,
            "capture session inventory is empty or exceeds its bound");
        let mut counts = vec![0u32; self.members.len()];
        let mut identities = std::collections::BTreeSet::new();
        let mut matched = Vec::with_capacity(processes.len());
        for process in processes {
            ensure!(process.identity.session == self.session_id && process.identity.pid > 4
                && process.identity.created != 0 && identities.insert(process.identity),
                "capture session inventory has an invalid or duplicate identity");
            let (index, member) = self.match_process(process)?;
            let rule = &self.members[index];
            counts[index] = counts[index].saturating_add(1);
            ensure!(counts[index] <= rule.max_instances,
                "capture profile process {} exceeds its instance bound", rule.name);
            matched.push(member);
        }
        for (index, rule) in self.members.iter().enumerate() {
            ensure!(!rule.required || counts[index] != 0,
                "required capture profile process {} is absent", rule.name);
        }
        ensure!(matched.iter().filter(|m| m.anchor).count() == 1,
            "capture profile anchor is not uniquely present");
        Ok(matched)
    }
}

/// Generate the one supported v1 profile from a stable, already logged-on test
/// session. The command is intended to run as LocalSystem from session 0. It
/// refuses a pre-existing profile so an active domain cannot be silently
/// redefined underneath the service.
#[cfg(windows)]
pub fn create_v1(state_dir: &Path, session_id: u32, reader_pid: u32,
                 profile_id: &str) -> Result<PathBuf> {
    ensure!(session_id != 0 && reader_pid > 4, "capture profile session/reader is invalid");
    let policy_path = PathBuf::from(r"C:\Windows\System32\CodeIntegrity\SiPolicy.p7b");
    let policy_hash = super::windows::sha256_file(&policy_path)?;
    let profile = ManagedProfile {
        schema: 1,
        profile_id: profile_id.to_owned(),
        os_build: super::windows::os_build()?,
        session_id,
        fresh_session: true,
        block_new_processes: true,
        required_paths: CapturePaths::IMPLEMENTED.wire(),
        code_integrity: CodeIntegrityProfile {
            policy_path,
            sha256: policy_hash,
            require_umci_enforced: true,
        },
        members: super::windows::profile_members(session_id, reader_pid)?,
    };
    profile.validate()?;
    let target = state_dir.join("capture-domain-v1.json");
    ensure!(!target.exists(), "capture domain profile already exists; use explicit Off recovery before replacing it");
    std::fs::create_dir_all(state_dir)?;
    let temporary = state_dir.join(format!("capture-domain-v1-{}.tmp", std::process::id()));
    let bytes = serde_json::to_vec_pretty(&profile)?;
    let result = (|| {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&temporary)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        // Verify live UMCI, OS build and the exact active policy before publish.
        drop(super::windows::verify_managed_profile(&temporary, &profile)?);
        std::fs::rename(&temporary, &target)?;
        Ok(target.clone())
    })();
    if result.is_err() { let _ = std::fs::remove_file(&temporary); }
    result
}

pub fn group_by_role(members: &[MatchedMember]) -> BTreeMap<ProcessRole, Vec<ProcessIdentity>> {
    let mut result = BTreeMap::new();
    for member in members { result.entry(member.role).or_insert_with(Vec::new).push(member.identity); }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile() -> ManagedProfile {
        ManagedProfile {
            schema: 1, profile_id: "vm-19045-v1".into(), os_build: 19045, session_id: 1,
            fresh_session: true, block_new_processes: true, required_paths: 15,
            code_integrity: CodeIntegrityProfile {
                policy_path: r"C:\Windows\System32\CodeIntegrity\CiPolicies\Active\{1}.cip".into(),
                sha256: "A".repeat(64), require_umci_enforced: true,
            },
            members: vec![
                MemberRule { name: "notepad".into(), image: Some(r"C:\Windows\System32\notepad.exe".into()),
                    sha256: Some("B".repeat(64)), kind: MemberKind::ReviewedNonCapturer,
                    required: true, max_instances: 1, sensitive_reader: true, anchor: true,
                    protected_system_image: false },
                MemberRule { name: "csrss".into(), image: None, sha256: None,
                    kind: MemberKind::ReviewedNonCapturer, required: true, max_instances: 1,
                    sensitive_reader: false, anchor: false, protected_system_image: true },
            ],
        }
    }
    fn inventory() -> Vec<ProcessSnapshot> {
        vec![
            ProcessSnapshot { identity: ProcessIdentity { pid: 20, created: 100, session: 1 },
                name: "notepad".into(), image: Some(r"C:\Windows\System32\notepad.exe".into()),
                sha256: Some("b".repeat(64)) },
            ProcessSnapshot { identity: ProcessIdentity { pid: 24, created: 101, session: 1 },
                name: "csrss".into(), image: None, sha256: None },
        ]
    }

    #[test]
    fn exact_complete_profile_accepts_only_its_pinned_inventory() {
        let profile = profile(); profile.validate().unwrap();
        let matched = profile.match_inventory(&inventory()).unwrap();
        assert_eq!(matched.len(), 2);
        assert!(matched[0].sensitive_reader && matched[0].anchor);
    }

    #[test]
    fn unknown_changed_duplicate_or_excess_processes_fail_closed() {
        let profile = profile();
        let mut changed = inventory(); changed[0].sha256 = Some("C".repeat(64));
        assert!(profile.match_inventory(&changed).is_err());
        let mut unknown = inventory(); unknown.push(ProcessSnapshot { identity: ProcessIdentity { pid: 30, created: 102, session: 1 },
            name: "powershell".into(), image: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into()), sha256: Some("D".repeat(64)) });
        assert!(profile.match_inventory(&unknown).is_err());
        let mut excess = inventory(); let mut duplicate = excess[0].clone(); duplicate.identity.pid = 21; duplicate.identity.created = 103; excess.push(duplicate);
        assert!(profile.match_inventory(&excess).is_err());
    }

    #[test]
    fn incomplete_or_unenforced_profiles_are_rejected() {
        let mut candidate = profile(); candidate.code_integrity.require_umci_enforced = false;
        assert!(candidate.validate().is_err());
        candidate = profile(); candidate.fresh_session = false;
        assert!(candidate.validate().is_err());
        candidate = profile(); candidate.members[0].image = Some(r"C:\Users\Public\notepad.exe".into());
        assert!(candidate.validate().is_err());
        let mut missing = inventory(); missing.pop();
        assert!(profile().match_inventory(&missing).is_err());
    }

    #[test]
    fn extended_windows_paths_are_normalized_before_protected_path_checks() {
        assert!(protected_image_path(Path::new(r"\\?\C:\Windows\System32\notepad.exe")));
        assert!(protected_image_path(Path::new(r"\??\C:\Program Files\DLP Agent\dlp-agent.exe")));
        assert!(!protected_image_path(Path::new(r"\\?\C:\Users\Public\capture.exe")));
        assert_eq!(normalized(Path::new(r"\\?\UNC\server\share\file.exe")),
            r"\\server\share\file.exe");
    }
}
