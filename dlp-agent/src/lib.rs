//! Library surface of the DLP agent. Exposes the pure-computation pieces so
//! integration tests (tests/golden_vectors.rs, tests/usb_audit.rs) can gate
//! them, and the shared config/storage/USB-channel modules so the binary and
//! the tests use ONE set of types (no duplicate-type mismatches).
//!
//! Windows-only side effects inside these modules are `#[cfg(windows)]`-gated
//! with non-Windows stubs, so the library still builds and its pure logic still
//! runs cross-platform (the golden-vector tests are cross-platform).

pub mod atomicfile;
pub mod background;
pub mod incident_dispatch;
pub mod browser_host;
pub mod capture;
pub mod client;
pub mod clipboard;
pub mod config;
pub mod crypto;
pub mod decrypt;
pub mod detect;
pub mod exfil;
pub mod bluetooth;
pub mod livebundle;
pub mod markfile;
pub mod netfilter;
pub mod notify;
pub mod storage;
pub mod supervise;
pub mod trustdest;
pub mod trustedreaders;
pub mod previewhost;
pub mod packtools;
pub mod ml;
pub mod mlpolicy;
pub mod readstate;
pub mod readdenypolicy;
pub mod remote;
pub mod clippolicy;
pub mod usersession;
pub mod trustsync;
pub mod usb;
