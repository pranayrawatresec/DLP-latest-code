//! Strict, opt-in configuration for the implemented remote-access boundary.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteMode {
    #[default]
    Off,
    Audit,
    Enforce,
}

impl RemoteMode {
    pub fn is_off(self) -> bool {
        self == Self::Off
    }
    pub fn wire(self) -> u32 {
        match self {
            Self::Off => 0,
            Self::Enforce => 1,
            Self::Audit => 2,
        }
    }
}

/// Network policy is separate from fresh sensitive-file read enforcement.
/// AllowConnections does not attest capture safety or revoke existing content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionMode {
    #[default]
    DenyConfiguredTools,
    AllowConnections,
}

/// Existing policies remain host-presence based until an operator opts in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActivationTrigger {
    #[default]
    RunningHost,
    ActiveSession,
}

/// Legacy documents remain directory-scoped until explicitly migrated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteScope {
    #[default]
    SelectedDirectories,
    AllSupportedFiles,
}

impl RemoteScope {
    pub fn wire(self) -> u32 {
        match self {
            Self::SelectedDirectories => 0,
            Self::AllSupportedFiles => 1,
        }
    }
}

/// Audit preserves an unresolved verdict. It never creates a clean cache entry
/// or overrides an existing DLP denial; it only avoids the remote unknown deny.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownAction {
    #[default]
    Block,
    Audit,
}

impl UnknownAction {
    pub fn wire(self) -> u32 {
        match self {
            Self::Block => 0,
            Self::Audit => 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RemotePolicy {
    pub mode: RemoteMode,
    pub admission: AdmissionMode,
    pub trigger: ActivationTrigger,
    pub scope: RemoteScope,
    pub unknown_action: UnknownAction,
    /// Selected mode: protection boundary. All-files mode: optional ML scan
    /// priorities only, never a condition for applying the driver restriction.
    pub protected_paths: Vec<String>,
    /// Exact remote-tool executable paths, used for observation in both modes
    /// and connection denial only with DenyConfiguredTools.
    pub tool_paths: Vec<String>,
    /// Known-tool process detection adds risk observations; it cannot attest
    /// that a connection is active, absent, or safe to admit.
    pub detect_known_tools: bool,
    pub lease_ms: u32,
}

impl Default for RemotePolicy {
    fn default() -> Self {
        Self {
            mode: RemoteMode::Off,
            admission: AdmissionMode::DenyConfiguredTools,
            trigger: ActivationTrigger::RunningHost,
            scope: RemoteScope::SelectedDirectories,
            unknown_action: UnknownAction::Block,
            protected_paths: Vec::new(),
            tool_paths: Vec::new(),
            detect_known_tools: true,
            lease_ms: 15_000,
        }
    }
}

impl RemotePolicy {
    pub fn blocks_connections(&self) -> bool {
        self.mode == RemoteMode::Enforce && self.admission == AdmissionMode::DenyConfiguredTools
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.trigger == ActivationTrigger::ActiveSession
            && self.admission != AdmissionMode::AllowConnections
        {
            return Err("remote.trigger active_session requires admission allow_connections".into());
        }
        if !(5_000..=60_000).contains(&self.lease_ms) {
            return Err("remote.lease_ms must be between 5000 and 60000".into());
        }
        if self.protected_paths.len() > super::wire::MAX_ROOTS {
            return Err("remote.protected_paths exceeds the driver root capacity".into());
        }
        if self.tool_paths.len() > 128 {
            return Err("remote.tool_paths must contain at most 128 executable paths".into());
        }
        if self.mode != RemoteMode::Off
            && ((self.scope == RemoteScope::SelectedDirectories && self.protected_paths.is_empty())
                || (self.tool_paths.is_empty()
                    && (self.admission == AdmissionMode::DenyConfiguredTools
                        || !self.detect_known_tools)))
        {
            return Err(
                "enabled remote protection requires tool_paths when blocking connections or automatic detection is disabled; selected-directory scope requires protected_paths".into(),
            );
        }
        let mut roots = std::collections::BTreeSet::new();
        for path in &self.protected_paths {
            let path = normalize_local_path(path)?;
            let tail = &path[3..];
            let first = tail.split('\\').next().unwrap_or_default();
            if tail.is_empty()
                || matches!(
                    first,
                    "windows" | "program files" | "program files (x86)" | "programdata"
                )
            {
                return Err("remote protected_paths must name data directories outside drive roots and operating-system/application trees".into());
            }
            if !roots.insert(path) {
                return Err("duplicate remote protected path".into());
            }
        }
        let mut images = std::collections::BTreeSet::new();
        for path in &self.tool_paths {
            let path = normalize_local_path(path)?;
            let base = path.rsplit('\\').next().unwrap_or_default();
            if !base.ends_with(".exe") || base.len() <= 4 {
                return Err("remote tool_paths must be exact .exe image paths".into());
            }
            if matches!(
                base,
                "svchost.exe"
                    | "services.exe"
                    | "lsass.exe"
                    | "winlogon.exe"
                    | "csrss.exe"
                    | "smss.exe"
                    | "wininit.exe"
                    | "dwm.exe"
                    | "explorer.exe"
                    | "dlp-agent.exe"
                    | "fontdrvhost.exe"
                    | "sihost.exe"
                    | "logonui.exe"
            ) {
                return Err(
                    "remote tool_paths cannot target Windows session services or the DLP agent"
                        .into(),
                );
            }
            if !images.insert(path) {
                return Err("duplicate remote tool image".into());
            }
        }
        let mut canonical = self.clone();
        canonical.protected_paths = roots.into_iter().collect();
        canonical.tool_paths = images.into_iter().collect();
        if serde_json::to_vec(&canonical)
            .map_err(|e| e.to_string())?
            .len()
            > 60000
        {
            return Err("remote policy exceeds the 60000-byte delivery limit".into());
        }
        Ok(())
    }

    pub fn normalized_tool_paths(&self) -> Result<Vec<String>, String> {
        self.validate()?;
        self.tool_paths
            .iter()
            .map(|p| normalize_local_path(p))
            .collect()
    }

    pub fn normalized_protected_paths(&self) -> Result<Vec<String>, String> {
        self.validate()?;
        self.protected_paths
            .iter()
            .map(|p| normalize_local_path(p))
            .collect()
    }
}

/// Lexical validation only. The Windows runtime must still resolve volume and
/// reparse identities; a spelling check is not an authorization identity.
pub fn normalize_local_path(path: &str) -> Result<String, String> {
    if path.encode_utf16().count() > 32767 {
        return Err("remote paths exceed the Windows UTF-16 path limit".into());
    }
    let p = path.replace('/', "\\");
    let b = p.as_bytes();
    if b.len() < 3
        || !b[0].is_ascii_alphabetic()
        || b[1] != b':'
        || b[2] != b'\\'
        || p.chars()
            .any(|c| c.is_control() || matches!(c, '*' | '?' | '"' | '<' | '>' | '|'))
        || p[2..].contains(':')
        || p.contains('%')
    {
        return Err("remote paths require an absolute local drive path without ADS, devices, wildcards, or variables".into());
    }
    let tail = p[3..].trim_end_matches('\\');
    if !tail.is_empty()
        && tail.split('\\').any(|s| {
            s.is_empty()
                || s == "."
                || s == ".."
                || s.ends_with(' ')
                || s.ends_with('.')
                || s.contains('~')
                || reserved_component(s)
        })
    {
        return Err(
            "remote paths cannot contain ambiguous, relative, short-name or empty components"
                .into(),
        );
    }
    Ok(format!(
        "{}:\\{}",
        (b[0] as char).to_ascii_lowercase(),
        tail.to_lowercase()
    ))
}

fn reserved_component(component: &str) -> bool {
    let stem = component
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_lowercase();
    if matches!(stem.as_str(), "con" | "prn" | "aux" | "nul") {
        return true;
    }
    let suffix = stem
        .strip_prefix("com")
        .or_else(|| stem.strip_prefix("lpt"));
    suffix.is_some_and(|s| {
        matches!(
            s,
            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> RemotePolicy {
        RemotePolicy {
            mode: RemoteMode::Enforce,
            protected_paths: vec![r"D:\Data".into()],
            tool_paths: vec![r"C:\Program Files\RustDesk\rustdesk.exe".into()],
            ..Default::default()
        }
    }
    #[test]
    fn allow_connections_keeps_read_enforcement_and_allows_automatic_observation() {
        let mut p = policy();
        assert!(p.blocks_connections());
        p.admission = AdmissionMode::AllowConnections;
        assert!(p.validate().is_ok());
        assert!(!p.blocks_connections());
        assert_eq!(p.mode, RemoteMode::Enforce);
        assert_eq!(
            serde_json::to_value(&p).unwrap()["admission"],
            "allow_connections"
        );
        p.tool_paths.clear();
        assert!(p.validate().is_ok());
        p.detect_known_tools = false;
        assert!(p.validate().is_err());
        for mode in [RemoteMode::Audit, RemoteMode::Off] {
            let mut p = policy();
            p.mode = mode;
            assert!(!p.blocks_connections());
        }
    }
    #[test]
    fn defaults_are_inert_and_unsupported_guarantees_are_rejected() {
        let p: RemotePolicy = serde_json::from_str("{}").unwrap();
        assert_eq!(p.mode, RemoteMode::Off);
        assert_eq!(p.scope, RemoteScope::SelectedDirectories);
        assert_eq!(p.trigger, ActivationTrigger::RunningHost);
        assert_eq!(p.unknown_action, UnknownAction::Block);
        assert!(p.validate().is_ok());
        assert!(serde_json::from_str::<RemotePolicy>(r#"{"admission":"shield_acrobat"}"#).is_err());
        assert!(
            serde_json::from_str::<RemotePolicy>(r#"{"universal_capture_protection":true}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<RemotePolicy>(r#"{"mode":"enfore"}"#).is_err());
        assert!(serde_json::from_str::<RemotePolicy>(r#"{"trigger":"connected"}"#).is_err());
        assert!(policy().validate().is_ok());
    }
    #[test]
    fn active_session_is_explicit_and_requires_allowed_connections_in_every_mode() {
        for mode in [RemoteMode::Off, RemoteMode::Audit, RemoteMode::Enforce] {
            let mut p = policy();
            p.mode = mode;
            p.trigger = ActivationTrigger::ActiveSession;
            assert!(p.validate().is_err());
            p.admission = AdmissionMode::AllowConnections;
            p.tool_paths.clear();
            assert!(p.validate().is_ok());
            p.detect_known_tools = false;
            assert_eq!(p.validate().is_ok(), mode.is_off());
        }
    }
    #[test]
    fn all_files_needs_no_protection_root_but_keeps_explicit_unknown_policy() {
        let mut p = policy();
        p.protected_paths.clear();
        assert!(p.validate().is_err());
        p.scope = RemoteScope::AllSupportedFiles;
        assert!(p.validate().is_ok());
        p.unknown_action = UnknownAction::Audit;
        assert!(p.validate().is_ok());
        assert!(serde_json::from_str::<RemotePolicy>(r#"{"scope":"all"}"#).is_err());
        assert!(serde_json::from_str::<RemotePolicy>(r#"{"unknown_action":"clean"}"#).is_err());
    }
    #[test]
    fn unsafe_scope_and_ambiguous_identity_are_rejected() {
        for root in [
            r"C:\",
            r"C:\Windows\Temp",
            r"C:\Program Files\Adobe",
            r"C:\ProgramData\DLPAgent",
            r"C:relative",
            r"C:\Data\..\Windows",
            r"\\server\share",
            r"C:\Data:ads",
            r"C:\Data.\x",
            r"C:\PROGRA~1\x",
        ] {
            let mut p = policy();
            p.protected_paths = vec![root.into()];
            assert!(p.validate().is_err(), "accepted {root}");
        }
        for image in [
            r"C:\Windows\System32\svchost.exe",
            r"C:\Tools\*.exe",
            r"C:\Tools",
            r"C:\Tools\rustdesk.exe:payload",
            r"C:\Tools\\rustdesk.exe",
        ] {
            let mut p = policy();
            p.tool_paths = vec![image.into()];
            assert!(p.validate().is_err(), "accepted {image}");
        }
        let mut p = policy();
        p.lease_ms = 4999;
        assert!(p.validate().is_err());
        p.lease_ms = 60001;
        assert!(p.validate().is_err());
        p.lease_ms = 15000;
        p.tool_paths.clear();
        assert!(p.validate().is_err());
        assert!(normalize_local_path(&format!("D:\\{}", "x".repeat(32765))).is_err());
        assert!(normalize_local_path("D:\\Data\u{0085}x").is_err());
        let mut oversized = policy();
        oversized.tool_paths = (0..128)
            .map(|i| format!("C:\\Tools\\{}{}\\remote.exe", "x".repeat(480), i))
            .collect();
        assert!(oversized.validate().is_err());
        for component in [
            "CON",
            "nul.txt",
            "COM1.exe",
            "LPT9",
            "COM¹.log",
            "LPT²",
            "AUX.backup",
            "PRN .txt",
        ] {
            assert!(
                normalize_local_path(&format!("D:\\Data\\{component}")).is_err(),
                "accepted {component}"
            );
        }
        assert!(normalize_local_path(r"D:\Data\communications\lpt10.txt").is_ok());
    }
}
