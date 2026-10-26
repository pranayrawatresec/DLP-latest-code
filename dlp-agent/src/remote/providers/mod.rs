//! Read-only vendor session observations. Host presence and transport connectivity
//! are deliberately not accepted as proof that a remote person authenticated.
use super::platform::ToolObservation;
use serde::{Deserialize, Serialize};

#[cfg(windows)]
mod ipc;
mod rustdesk;
mod tightvnc;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ProviderState {
    Active {
        connections: u32,
    },
    /// A stock RustDesk UI/service process is represented by its same-image
    /// main IPC server. This is a dependency, not a connected/idle assertion.
    Delegated {
        pid: u32,
        created: u64,
    },
    Idle,
    Unknown,
    Unsupported,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderResult {
    pub provider: String,
    pub state: ProviderState,
    pub detail: String,
}

impl ProviderResult {
    fn new(provider: &str, state: ProviderState, detail: impl Into<String>) -> Self {
        Self {
            provider: provider.into(),
            state,
            detail: detail.into(),
        }
    }
    fn unknown(provider: &str, error: impl std::fmt::Display) -> Self {
        Self::new(provider, ProviderState::Unknown, error.to_string())
    }
}

/// Runs only on the bounded session-provider worker. All pipe reads/writes use
/// a single deadline; no vendor executable, shell command, or config mutation.
pub fn probe(tool: &ToolObservation) -> ProviderResult {
    let family = tool
        .known_tool
        .as_deref()
        .or_else(|| crate::netfilter::remote_tools::match_host_image(&tool.image).map(|t| t.id));
    match family {
        Some("rustdesk") => rustdesk::probe(),
        Some("tightvnc") => tightvnc::probe(tool),
        Some("anydesk") => ProviderResult::new("anydesk", ProviderState::Unsupported,
            "AnyDesk active-session detection requires a configured and validated licensed API integration with endpoint identity and fresh session state; no such integration is installed."),
        Some("teamviewer") => ProviderResult::new("teamviewer", ProviderState::Unsupported,
            "No validated TeamViewer authorized-session integration is installed. A TeamViewer service, transport connection, or completed-session report is not proof of a current authorized session."),
        Some("realvnc") => ProviderResult::new("realvnc", ProviderState::Unsupported,
            "RealVNC authentication and disconnection events exist, but a validated complete Windows Event Log session adapter is not installed; process presence is not a connected session."),
        Some("ultravnc") => ProviderResult::new("ultravnc", ProviderState::Unsupported,
            "No validated UltraVNC authenticated-session query adapter is installed; TCP connections and server presence are not treated as authentication."),
        Some(name) => ProviderResult::new(name, ProviderState::Unsupported,
            "No validated authenticated-session adapter is installed for this remote host."),
        None => ProviderResult::new("custom", ProviderState::Unsupported,
            "A configured executable path identifies a host, not an authenticated remote session; a supported session adapter is required."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::platform::ToolEvidence;

    #[test]
    fn custom_host_is_unsupported_never_idle() {
        let tool = ToolObservation {
            pid: 100,
            created: 99,
            session_id: Some(1),
            image: r"C:\Tools\custom-host.exe".into(),
            configured: true,
            known_tool: None,
            evidence: ToolEvidence::ConfiguredPath,
        };
        assert_eq!(probe(&tool).state, ProviderState::Unsupported);
    }

    #[test]
    fn rustdesk_known_identity_has_no_external_pipe_capability() {
        // An unusable process identity would fail any pipe-opening path. The
        // result instead reports capability without inspecting the process.
        let tool = ToolObservation {
            pid: 0,
            created: 0,
            session_id: None,
            image: r"C:\Tools\renamed-remote-host.exe".into(),
            configured: false,
            known_tool: Some("rustdesk".into()),
            evidence: ToolEvidence::VerifiedHostIdentity,
        };
        let result = probe(&tool);
        assert_eq!(result.provider, "rustdesk");
        assert_eq!(result.state, ProviderState::Unsupported);
        assert!(result.detail.contains("No session query is attempted"));
    }

    #[test]
    fn configured_rustdesk_path_cannot_enable_the_rejected_ipc_adapter() {
        let tool = ToolObservation {
            pid: 0,
            created: 0,
            session_id: None,
            image: r"C:\Program Files\RustDesk\rustdesk.exe".into(),
            configured: true,
            known_tool: None,
            evidence: ToolEvidence::ConfiguredPath,
        };
        let result = probe(&tool);
        assert_eq!(result.provider, "rustdesk");
        assert_eq!(result.state, ProviderState::Unsupported);
        assert!(result.detail.contains("No session query is attempted"));
    }
}
