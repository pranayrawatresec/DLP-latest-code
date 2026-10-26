//! Verified window exclusion for one sensitive reader.
//!
//! The viewer's own visible top-level windows are excluded from composition, so
//! the compositor never hands their pixels to any capture implementation. That
//! denies implementations nobody enumerated, unlike gating the four capture APIs
//! this project instruments by hand.
//!
//! The flag is owner-only (a cross-process attempt fails with ERROR_ACCESS_DENIED),
//! so the work happens inside the viewer and this module only validates what it
//! reported. A set call that did not read back is not protection.
//!
//! A verified reply describes the windows that existed during one scan AND
//! confirms the viewer is now held: a thread inside it excludes each window the
//! viewer opens afterwards as it appears and re-applies the flag if the viewer
//! clears it, so the protection is a standing condition for the life of the
//! process rather than an instant. It says nothing about pixels already
//! captured before the scan, and the gap between a window appearing and that
//! thread running is scheduling latency, not zero.

use super::admission::ProcessIdentity;
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Protection {
    schema: u32,
    protect_ok: bool,
    pid: u32,
    creation_time: u64,
    session: u32,
    failure: u32,
    windows_seen: u32,
    windows_protected: u32,
    windows_unverified: u32,
    win32_error: u32,
    /// The viewer's standing exclusion is running: every window it opens from
    /// now on is excluded as it appears, and a flag it clears is re-applied.
    holding: bool,
}

impl Protection {
    pub fn windows_protected(&self) -> u32 {
        self.windows_protected
    }
    pub fn windows_seen(&self) -> u32 {
        self.windows_seen
    }
    pub fn identity(&self) -> ProcessIdentity {
        ProcessIdentity {
            pid: self.pid,
            created: self.creation_time,
            session: self.session,
        }
    }

    /// Accepts only a reply that proves every visible window of this exact
    /// process instance read back as excluded. A failure reply, a partial
    /// result or a different process instance must never release content.
    pub(super) fn parse(bytes: &[u8], identity: ProcessIdentity) -> Result<Self> {
        let text = std::str::from_utf8(bytes)
            .context("capture protection helper returned non-UTF-8 output")?;
        let parsed: Self = serde_json::from_str(text.trim())
            .context("capture protection helper returned no valid success reply")?;
        ensure!(parsed.schema == 1, "unexpected capture protection schema");
        ensure!(
            parsed.pid == identity.pid
                && parsed.creation_time == identity.created
                && parsed.session == identity.session,
            "capture protection reply describes a different process instance"
        );
        ensure!(
            parsed.protect_ok && parsed.failure == 0,
            "the sensitive reader's windows are not verified excluded from capture"
        );
        // A viewer with no window yet is a valid, protected result ONLY because
        // it is held: any window it opens later is excluded as it appears. A
        // process with nothing on screen and no standing exclusion is not.
        ensure!(
            parsed.holding,
            "the sensitive reader's standing exclusion is not running"
        );
        ensure!(
            parsed.windows_unverified == 0 && parsed.windows_protected == parsed.windows_seen,
            "only {} of {} visible windows read back as excluded",
            parsed.windows_protected,
            parsed.windows_seen
        );
        Ok(parsed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> ProcessIdentity {
        ProcessIdentity { pid: 1234, created: 99, session: 1 }
    }

    fn reply() -> serde_json::Value {
        serde_json::json!({
            "schema": 1, "protect_ok": true, "pid": 1234, "creation_time": 99,
            "session": 1, "failure": 0, "windows_seen": 2, "windows_protected": 2,
            "windows_unverified": 0, "win32_error": 0, "holding": true
        })
    }

    fn parse(value: &serde_json::Value) -> Result<Protection> {
        Protection::parse(value.to_string().as_bytes(), identity())
    }

    #[test]
    fn accepts_a_fully_verified_exclusion() {
        let protection = parse(&reply()).expect("a fully verified reply must be accepted");
        assert_eq!(protection.windows_protected(), 2);
        assert_eq!(protection.identity(), identity());
    }

    #[test]
    fn rejects_a_different_process_instance() {
        for (field, value) in [("pid", 4321u64), ("creation_time", 100), ("session", 2)] {
            let mut value_json = reply();
            value_json[field] = serde_json::json!(value);
            assert!(parse(&value_json).is_err(), "{field} mismatch must be refused");
        }
    }

    #[test]
    fn rejects_partial_or_failed_protection() {
        // A viewer with a window that did not read back as excluded can still
        // show that window's pixels to any capturer.
        for (field, value) in [
            ("protect_ok", serde_json::json!(false)),
            ("failure", serde_json::json!(4)),
            ("holding", serde_json::json!(false)),
            ("windows_unverified", serde_json::json!(1)),
            ("windows_protected", serde_json::json!(1)),
        ] {
            let mut value_json = reply();
            value_json[field] = value;
            assert!(parse(&value_json).is_err(), "{field} must refuse release");
        }
    }

    #[test]
    fn a_reader_with_no_window_yet_is_protected_because_it_is_held() {
        // The usual double-click case: the viewer reads the file before its
        // window exists. Refusing it would mean the file never opens, and the
        // hold is what makes the window excluded the moment it appears.
        let mut value = reply();
        value["windows_seen"] = serde_json::json!(0);
        value["windows_protected"] = serde_json::json!(0);
        let protection = parse(&value).expect("a held reader with no window yet is protected");
        assert_eq!(protection.windows_seen(), 0);
    }

    #[test]
    fn a_reader_with_no_window_and_no_hold_is_not_protected() {
        // Nothing on screen AND nothing watching for the next window is just an
        // empty process claiming success.
        let mut value = reply();
        value["windows_seen"] = serde_json::json!(0);
        value["windows_protected"] = serde_json::json!(0);
        value["holding"] = serde_json::json!(false);
        assert!(parse(&value).is_err());
    }

    #[test]
    fn strict_wire_contract_rejects_malformed_replies() {
        let mut unknown = reply();
        unknown["unexpected"] = serde_json::json!(1);
        assert!(parse(&unknown).is_err(), "unknown fields must be refused");

        let mut missing = reply();
        missing.as_object_mut().unwrap().remove("windows_unverified");
        assert!(parse(&missing).is_err(), "missing fields must be refused");

        // A helper that predates the standing exclusion cannot report it, and
        // must not be read as having provided it.
        let mut old_helper = reply();
        old_helper.as_object_mut().unwrap().remove("holding");
        assert!(parse(&old_helper).is_err(), "a helper that cannot report the hold is refused");

        assert!(
            Protection::parse(b"", identity()).is_err(),
            "empty helper output must be refused"
        );
        // The helper's failure path prints a different shape; it must never be
        // read as a success.
        let failure = br#"{"schema":1,"protect_ok":false,"stage":"open-process","win32_error":5,"indeterminate":false,"windows_seen":0,"windows_protected":0,"windows_unverified":0}"#;
        assert!(
            Protection::parse(failure, identity()).is_err(),
            "a helper error reply must be refused"
        );
        let trailing = format!("{}\n{{}}", reply());
        assert!(
            Protection::parse(trailing.as_bytes(), identity()).is_err(),
            "excess output must be refused"
        );
    }
}
