//! RustDesk has no validated external active-session integration in this agent.
//!
//! Stock 1.4.9 authenticates the main-pipe client executable before processing
//! count queries. DLPAgent is not RustDesk and is rejected even as LocalSystem:
//! https://github.com/rustdesk/rustdesk/blob/1.4.9/src/ipc/auth.rs#L624-L654
//! Do not infer this from a version string or a pipe-close error: either can
//! occur on a custom build or for other reasons. Unsupported describes this
//! agent's integration capability, not a claimed state of a particular host.
use super::{ProviderResult, ProviderState};

pub(super) fn probe() -> ProviderResult {
    // Deliberately do not open the vendor pipe. Rejected probes produce vendor
    // log spam and cannot establish either an active or an idle session.
    ProviderResult::new(
        "rustdesk",
        ProviderState::Unsupported,
        "No validated RustDesk session integration is installed. Stock 1.4.9 rejects external IPC clients. No session query is attempted; connected-only protection is unavailable for this host.",
    )
}
