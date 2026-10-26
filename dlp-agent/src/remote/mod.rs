//! Conservative remote-access controls. Disabled unless explicitly configured.
//!
//! This module does not claim that arbitrary existing viewers can be shielded.
//! Configured tools can be denied network access or left connected while observed
//! sessions receive fresh protected-data read restrictions. Observation
//! of a process is evidence of risk, not proof of an established connection.

pub mod control;
pub mod host_identity;
pub mod observation_signal;
pub mod platform;
pub mod policy;
pub mod providers;
pub mod sessions;
pub mod runtime;
pub mod state;
pub mod status;
pub mod wire;

pub use policy::{ActivationTrigger, AdmissionMode, RemoteMode, RemotePolicy, RemoteScope, UnknownAction};
