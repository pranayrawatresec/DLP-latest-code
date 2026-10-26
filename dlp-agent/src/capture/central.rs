//! Console authority for capture controls. mTLS delivery, complete versioned
//! documents, durable offline cache, and metadata-only endpoint reports.
use super::{Mode, Policy};
use crate::{client, config::Config, storage::Storage};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

static SYNC_ERROR: Mutex<Option<String>> = Mutex::new(None);
pub fn sync_error() -> Option<String> {
    SYNC_ERROR.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

fn required_policy<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Policy, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Required {
        mode: Mode,
        protected_paths: Vec<PathBuf>,
        poll_interval_ms: u64,
        max_processes: usize,
        // A console that predates sensitivity scope sends no `scope`. Infer the
        // scope it meant from the paths it sent rather than rejecting the
        // policy, which in Enforce would fail every sensitive open closed.
        #[serde(default)]
        scope: Option<super::Scope>,
        // Likewise: a console that sends no selection gets the default, rather
        // than a rejected policy. The field only bites under sensitivity scope.
        #[serde(default)]
        unknown_action: Option<super::UnknownAction>,
        // Absent from a console that predates containment, and deliberately
        // withheld by a current one from an agent that does not report it:
        // the strict behaviour is the default.
        #[serde(default)]
        containment: Option<super::Containment>,
    }
    let value = Required::deserialize(deserializer)?;
    let scope = value.scope.unwrap_or(if value.protected_paths.is_empty() {
        super::Scope::Sensitivity
    } else {
        super::Scope::Directories
    });
    Ok(Policy {
        mode: value.mode,
        scope,
        // Sensitivity scope covers every file, so a path list carries no
        // meaning there; `validate` rejects the pair outright.
        protected_paths: if scope == super::Scope::Sensitivity {
            Vec::new()
        } else {
            value.protected_paths
        },
        unknown_action: value.unknown_action.unwrap_or_default(),
        containment: value.containment.unwrap_or_default(),
        poll_interval_ms: value.poll_interval_ms,
        max_processes: value.max_processes,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cached {
    schema: u32,
    version: String,
    #[serde(deserialize_with = "required_policy")]
    policy: Policy,
}
fn validate_version(version: &str) -> Result<()> {
    ensure!(
        !version.is_empty()
            && !version.starts_with('0')
            && version.len() <= 19
            && version.bytes().all(|b| b.is_ascii_digit()),
        "capture policy version must be canonical positive decimal"
    );
    let number: u64 = version.parse()?;
    ensure!(
        number <= i64::MAX as u64,
        "capture policy version exceeds server range"
    );
    Ok(())
}
fn cached(storage: &Storage) -> Result<Option<Cached>> {
    let Some(bytes) = storage.load_capture_policy()? else {
        return Ok(None);
    };
    let value: Cached = serde_json::from_slice(&bytes).context("invalid capture policy cache")?;
    ensure!(value.schema == 1, "unsupported capture policy cache schema");
    validate_version(&value.version)?;
    value.policy.validate()?;
    Ok(Some(value))
}
pub fn saved_policy(config_path: &Path, storage: &Storage) -> Result<(Policy, Option<String>)> {
    match cached(storage)? {
        Some(value) => Ok((value.policy, Some(value.version))),
        None => Ok((Policy::load(config_path)?, None)),
    }
}
pub fn initialize(config_path: &Path, storage: &Storage) -> Result<()> {
    let (policy, version) = saved_policy(config_path, storage)?;
    // The guard validates actual folders before acknowledging observation.
    // Removed cached folders must not prevent receiving a later Off/fixed policy.
    policy.validate()?;
    super::install(policy, version);
    Ok(())
}
fn accept(bytes: &[u8], previous: Option<&Cached>) -> Result<Option<Cached>> {
    #[derive(Deserialize)]
    struct Response {
        version: String,
        managed: bool,
        #[serde(deserialize_with = "required_policy")]
        policy: Policy,
    }
    ensure!(
        bytes.len() <= 65536,
        "capture policy response exceeds size limit"
    );
    let value: Response =
        serde_json::from_slice(bytes).context("invalid capture policy response")?;
    validate_version(&value.version)?;
    value.policy.validate()?;
    if !value.managed {
        ensure!(
            previous.is_none(),
            "console capture authority cannot revert to an unsaved default"
        );
        return Ok(None);
    }
    if let Some(old) = previous {
        ensure!(
            value.version.parse::<u64>()? >= old.version.parse::<u64>()?,
            "capture policy rollback rejected"
        );
        ensure!(
            value.version != old.version || value.policy == old.policy,
            "capture policy changed without a new version"
        );
    }
    Ok(Some(Cached {
        schema: 1,
        version: value.version,
        policy: value.policy,
    }))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Report {
    contract: u32,
    source: String,
    policy_version: Option<String>,
    mode: Mode,
    fresh: bool,
    observer_ready: bool,
    unresolved_reader: bool,
    reader_count: u64,
    instrumented: u64,
    failed: u64,
    inaccessible: u64,
    last_error: Option<String>,
    file_gate: String,
    protection_ready: bool,
    sensitive_read_denials: u64,
    admission_error: Option<String>,
    containment: super::Containment,
    held_readers: u64,
    hold_failures: u64,
    denied_sessions: u64,
}
pub fn report(state_dir: &Path) -> Report {
    let (runtime, _, _) = super::runtime_snapshot();
    let status = super::status(state_dir).ok();
    assemble_report(runtime.mode, runtime.containment, status, sync_error())
}
fn assemble_report(runtime_mode: Mode, runtime_containment: super::Containment, status: Option<serde_json::Value>, sync_error: Option<String>) -> Report {
    let version = status
        .as_ref()
        .and_then(|s| s["policy_version"].as_str())
        .map(str::to_owned);
    let number = |key: &str| status.as_ref().and_then(|s| s[key].as_u64()).unwrap_or(0);
    let inventory = |key: &str| {
        status
            .as_ref()
            .and_then(|s| s["inventory"][key].as_u64())
            .unwrap_or(0)
    };
    let error = sync_error
        .or_else(|| {
            status
                .as_ref()
                .and_then(|s| s["last_error"].as_str())
                .map(str::to_owned)
        })
        .or_else(|| {
            status
                .is_none()
                .then(|| "Service capture report unavailable".into())
        });
    Report {
        contract: 3,
        source: if version.is_some() {
            "console"
        } else {
            "local"
        }
        .into(),
        policy_version: version,
        mode: status
            .as_ref()
            .and_then(|s| serde_json::from_value(s["mode"].clone()).ok())
            .unwrap_or(runtime_mode),
        fresh: status.as_ref().is_some_and(|s| s["fresh"] == true),
        observer_ready: status.as_ref().is_some_and(|s| s["observer_ready"] == true),
        unresolved_reader: status
            .as_ref()
            .is_some_and(|s| s["unresolved_reader"] == true),
        reader_count: number("reader_count"),
        instrumented: inventory("instrumented"),
        failed: inventory("failed"),
        inaccessible: inventory("inaccessible"),
        last_error: error.map(|s| s.chars().take(1000).collect()),
        file_gate: "sensitivity_and_containment".into(),
        // Receipt, observers and injected DLLs do not establish containment.
        // An old/missing coordinator report must never imply readiness.
        protection_ready: status.as_ref().is_some_and(|s|
            s["file_gate"] == "sensitivity_and_containment" && s["protection_ready"] == true
                && s["fresh"] == true && s["observer_ready"] == true
                && s["unresolved_reader"] == false && s["mode"] == "enforce"),
        // JSON consumers must retain exact integers. Runtime accounting remains
        // u64; only console telemetry saturates at the largest safe JS integer.
        sensitive_read_denials: number("sensitive_read_denials").min(9_007_199_254_740_991),
        admission_error: status.as_ref().and_then(|s| s["admission_error"].as_str())
            .map(|s| s.chars().take(1000).collect())
            .or_else(|| status.as_ref().is_none_or(|s| s["file_gate"] != "sensitivity_and_containment")
                .then(|| "Service capture containment is unverified".into())),
        // Contract 3: what the agent applies and the counters that explain it.
        // The configured value is the fallback while the service status is
        // missing, never a claim that containment is in force.
        containment: status
            .as_ref()
            .and_then(|s| serde_json::from_value(s["containment"].clone()).ok())
            .unwrap_or(runtime_containment),
        held_readers: number("held_readers").min(9_007_199_254_740_991),
        hold_failures: number("hold_failures").min(9_007_199_254_740_991),
        denied_sessions: number("denied_session_count").min(9_007_199_254_740_991),
    }
}
pub fn sync_once(cfg: &Config, storage: &Storage) -> Result<()> {
    let result = (|| {
        let previous = cached(storage);
        let (identity, ca) = storage.load_identity()?;
        let client = client::checkin_client(&ca, &identity)?;
        let response = client
            .post(cfg.capture_policy_url())
            .query(&[("contract", "1")])
            .timeout(Duration::from_secs(10))
            .json(&report(&cfg.state_dir))
            .send()
            .context("capture policy request failed")?;
        ensure!(
            response.status().is_success(),
            "capture policy refused [{}]",
            response.status()
        );
        let mut bytes = Vec::new();
        response.take(65537).read_to_end(&mut bytes)?;
        let previous = previous?;
        if let Some(value) = accept(&bytes, previous.as_ref())? {
            let (active, version, _) = super::runtime_snapshot();
            if version.as_ref() != Some(&value.version) || active != value.policy {
                super::preflight(&value.policy)?;
                storage.store_capture_policy(&serde_json::to_vec(&value)?)?;
                super::install(value.policy, Some(value.version));
            }
        }
        Ok(())
    })();
    *SYNC_ERROR.lock().unwrap_or_else(|p| p.into_inner()) =
        result.as_ref().err().map(|e| format!("{e:#}"));
    result
}
pub fn run(cfg: &Config, stop: Arc<AtomicBool>) {
    let storage = Storage::new(cfg.state_dir.clone());
    while !stop.load(Ordering::Acquire) {
        if let Err(error) = sync_once(cfg, &storage) {
            tracing::warn!(error=%error, "capture policy sync failed; retaining last valid controls");
        }
        for _ in 0..100 {
            if stop.load(Ordering::Acquire) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn response(version: &str, mode: Mode) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"version":version,"managed":true,"policy":Policy { mode, protected_paths:vec![r"C:\Data".into()], ..Default::default() }})).unwrap()
    }
    #[test]
    fn all_modes_use_complete_versioned_documents() {
        for mode in [Mode::Off, Mode::Audit, Mode::Enforce] {
            assert_eq!(
                accept(&response("2", mode), None)
                    .unwrap()
                    .unwrap()
                    .policy
                    .mode,
                mode
            );
        }
        let old = accept(&response("2", Mode::Audit), None).unwrap().unwrap();
        assert!(accept(&response("2", Mode::Audit), Some(&old)).is_ok());
        assert!(accept(&response("1", Mode::Off), Some(&old)).is_err());
        assert!(accept(&response("2", Mode::Off), Some(&old)).is_err());
        assert_eq!(
            accept(&response("3", Mode::Off), Some(&old))
                .unwrap()
                .unwrap()
                .policy
                .mode,
            Mode::Off
        );
    }
    #[test]
    fn partial_invalid_and_overlarge_updates_are_rejected() {
        for version in ["", "0", "02", "-1", "9223372036854775808"] {
            assert!(accept(&response(version, Mode::Audit), None).is_err());
        }
        let original: serde_json::Value =
            serde_json::from_slice(&response("2", Mode::Audit)).unwrap();
        for key in [
            "mode",
            "protected_paths",
            "poll_interval_ms",
            "max_processes",
        ] {
            let mut value = original.clone();
            value["policy"].as_object_mut().unwrap().remove(key);
            assert!(accept(&serde_json::to_vec(&value).unwrap(), None).is_err());
        }
        for value in [
            serde_json::json!({"mode":"audit"}),
            serde_json::json!({"version":"2","policy":Policy::default()}),
            serde_json::json!({"version":2,"managed":true,"policy":Policy::default()}),
        ] {
            assert!(accept(&serde_json::to_vec(&value).unwrap(), None).is_err());
        }
        let mut value = original;
        value["policy"]["universal"] = true.into();
        assert!(accept(&serde_json::to_vec(&value).unwrap(), None).is_err());
        assert!(accept(&vec![b' '; 65537], None).is_err());
    }
    #[test]
    fn unsaved_console_default_preserves_local_authority() {
        let mut value: serde_json::Value =
            serde_json::from_slice(&response("2", Mode::Off)).unwrap();
        value["managed"] = false.into();
        assert!(accept(&serde_json::to_vec(&value).unwrap(), None)
            .unwrap()
            .is_none());
        let previous = accept(&response("2", Mode::Enforce), None)
            .unwrap()
            .unwrap();
        assert!(accept(&serde_json::to_vec(&value).unwrap(), Some(&previous)).is_err());
    }
    #[test]
    fn durable_cache_survives_rejected_update_and_rejects_corruption() {
        let dir = std::env::temp_dir().join(format!(
            "dlp-capture-central-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let storage = Storage::new(dir.clone());
        assert!(cached(&storage).unwrap().is_none());
        let value = accept(&response("2", Mode::Enforce), None)
            .unwrap()
            .unwrap();
        storage
            .store_capture_policy(&serde_json::to_vec(&value).unwrap())
            .unwrap();
        assert!(accept(&response("1", Mode::Off), Some(&value)).is_err());
        assert_eq!(
            cached(&storage).unwrap().unwrap().policy.mode,
            Mode::Enforce
        );
        storage
            .store_capture_policy(br#"{"schema":1,"version":"2","policy":{"mode":"off"}}"#)
            .unwrap();
        assert!(cached(&storage).is_err());
        std::fs::remove_file(dir.join("capture-policy.json")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn report_omits_file_paths_and_marks_missing_coordinator_unavailable() {
        let dir =
            std::env::temp_dir().join(format!("dlp-capture-report-{}", rand::random::<u64>()));
        let json = serde_json::to_value(report(&dir)).unwrap();
        assert_eq!(json["contract"], 3);
        assert_eq!(json["containment"], "session_deny");
        assert_eq!(json["heldReaders"], 0);
        assert_eq!(json["holdFailures"], 0);
        assert_eq!(json["deniedSessions"], 0);
        assert_eq!(json["fresh"], false);
        assert_eq!(json["fileGate"], "sensitivity_and_containment");
        assert_eq!(json["protectionReady"], false);
        assert_eq!(json["sensitiveReadDenials"], 0);
        assert!(json["admissionError"].is_string());
        assert!(json.get("protected_paths").is_none());
        assert!(json.get("restricted_sessions").is_none());
        assert!(json["lastError"].is_string());
    }
    #[test]
    fn report_requires_explicit_current_containment_and_bounds_json_counters() {
        let mut status = serde_json::json!({"mode":"enforce","policy_version":"7",
            "fresh":true,"observer_ready":true,"unresolved_reader":false,
            "inventory":{"instrumented":50,"failed":0,"inaccessible":0}});
        let value = |status| serde_json::to_value(assemble_report(Mode::Off, super::super::Containment::SessionDeny, Some(status), None)).unwrap();
        let old = value(status.clone());
        assert_eq!(old["source"], "console");
        assert_eq!(old["policyVersion"], "7");
        assert_eq!(old["protectionReady"], false, "receipt and injection counts are not proof");
        assert!(old["admissionError"].is_string());
        status["file_gate"] = "sensitivity_and_containment".into();
        status["protection_ready"] = false.into();
        status["sensitive_read_denials"] = u64::MAX.into();
        status["admission_error"] = "capture containment unverified".into();
        let gated = value(status.clone());
        assert_eq!(gated["sensitiveReadDenials"], 9_007_199_254_740_991u64);
        assert_eq!(gated["admissionError"], "capture containment unverified");
        assert_eq!(gated["protectionReady"], false);
        status["protection_ready"] = true.into();
        status["admission_error"] = serde_json::Value::Null;
        assert_eq!(value(status.clone())["protectionReady"], true);
        for field in ["fresh", "observer_ready"] {
            let mut stale = status.clone(); stale[field] = false.into();
            assert_eq!(value(stale)["protectionReady"], false);
        }
        status["unresolved_reader"] = true.into();
        assert_eq!(value(status)["protectionReady"], false);
    }

    // The documents below are the management server's own output
    // (lib/capturePolicy.js `policyJson`, captured verbatim, extra metadata
    // fields included). The two sides parse each other strictly, so a change to
    // either shape has to fail HERE, not as an endpoint that silently keeps a
    // stale policy.
    const SERVER_MACHINE_WIDE: &str = r#"{"policy":{"mode":"enforce","scope":"sensitivity","protected_paths":[],"unknown_action":"allow","poll_interval_ms":1000,"max_processes":512},"version":"9","managed":true,"updatedAt":"2026-10-16T12:00:00.000Z","updatedBy":"author@example.test","scope":"global"}"#;
    const SERVER_STRICT_AUDIT: &str = r#"{"policy":{"mode":"audit","scope":"sensitivity","protected_paths":[],"unknown_action":"block","poll_interval_ms":1000,"max_processes":512},"version":"10","managed":true,"updatedAt":"2026-10-16T12:00:00.000Z","updatedBy":"author@example.test","scope":"global"}"#;
    // The row a live deployment holds (four keys) and the same row after the
    // server started normalizing it on read.
    const SERVER_FOUR_KEYS: &str = r#"{"policy":{"mode":"enforce","protected_paths":["c:\\dlp-capture-test"],"poll_interval_ms":1000,"max_processes":512},"version":"8","managed":true,"updatedAt":"2026-10-14T11:20:39.047Z","updatedBy":"author@example.test","scope":"global"}"#;
    const SERVER_FOUR_KEYS_NORMALIZED: &str = r#"{"policy":{"mode":"enforce","scope":"directories","protected_paths":["c:\\dlp-capture-test"],"unknown_action":"allow","poll_interval_ms":1000,"max_processes":512},"version":"8","managed":true,"updatedAt":"2026-10-14T11:20:39.047Z","updatedBy":"author@example.test","scope":"global"}"#;

    #[test]
    fn accepts_the_machine_wide_documents_the_server_delivers() {
        let wide = accept(SERVER_MACHINE_WIDE.as_bytes(), None).unwrap().unwrap();
        assert_eq!(wide.version, "9");
        assert_eq!(wide.policy.mode, Mode::Enforce);
        assert_eq!(wide.policy.scope, crate::capture::Scope::Sensitivity);
        assert!(wide.policy.protected_paths.is_empty());
        assert_eq!(wide.policy.unknown_action, crate::capture::UnknownAction::Allow);
        let strict = accept(SERVER_STRICT_AUDIT.as_bytes(), Some(&wide)).unwrap().unwrap();
        assert_eq!(strict.policy.mode, Mode::Audit);
        assert_eq!(strict.policy.unknown_action, crate::capture::UnknownAction::Block);
    }

    #[test]
    fn the_server_normalizing_a_stored_row_is_not_a_policy_change() {
        // Same version, and the four-key and six-key documents must parse to the
        // SAME policy; otherwise the agent rejects the server's first normalized
        // document with "changed without a new version".
        let before = accept(SERVER_FOUR_KEYS.as_bytes(), None).unwrap().unwrap();
        assert_eq!(before.policy.scope, crate::capture::Scope::Directories, "folders mean the folder scope");
        assert_eq!(before.policy.unknown_action, crate::capture::UnknownAction::Allow);
        let after = accept(SERVER_FOUR_KEYS_NORMALIZED.as_bytes(), Some(&before)).unwrap().unwrap();
        assert_eq!(before.policy, after.policy);
        assert_eq!(after.version, "8");
    }
    #[test]
    fn report_carries_containment_counters_from_the_service_status() {
        let status = serde_json::json!({"mode":"enforce","containment":"window_exclusion",
            "held_readers":2,"hold_failures":u64::MAX,"denied_session_count":1});
        let json = serde_json::to_value(assemble_report(
            Mode::Enforce,
            super::super::Containment::SessionDeny,
            Some(status),
            None,
        ))
        .unwrap();
        assert_eq!(json["containment"], "window_exclusion", "the service's applied value wins");
        assert_eq!(json["heldReaders"], 2);
        assert_eq!(json["holdFailures"], 9_007_199_254_740_991u64);
        assert_eq!(json["deniedSessions"], 1);
        // No service status: the configured value, and no counter is invented.
        let missing = serde_json::to_value(assemble_report(
            Mode::Enforce,
            super::super::Containment::WindowExclusion,
            None,
            None,
        ))
        .unwrap();
        assert_eq!(missing["containment"], "window_exclusion");
        assert_eq!(missing["deniedSessions"], 0);
    }
    #[test]
    fn containment_is_optional_on_the_wire_and_strict_when_present() {
        let parse = |policy: &str| {
            serde_json::from_str::<Cached>(&format!(
                r#"{{"schema":1,"version":"3","policy":{policy}}}"#
            ))
        };
        let base = r#""mode":"enforce","scope":"sensitivity","protected_paths":[],"unknown_action":"allow","poll_interval_ms":1000,"max_processes":512"#;
        let none = parse(&format!("{{{base}}}")).unwrap();
        assert_eq!(none.policy.containment, super::super::Containment::SessionDeny);
        let wide = parse(&format!(r#"{{{base},"containment":"window_exclusion"}}"#)).unwrap();
        assert_eq!(wide.policy.containment, super::super::Containment::WindowExclusion);
        assert!(parse(&format!(r#"{{{base},"containment":"nothing"}}"#)).is_err());
        assert!(parse(&format!(r#"{{{base},"containment":null,"surprise":1}}"#)).is_err());
        // What the agent caches round-trips with the new key.
        let again: Cached = serde_json::from_slice(&serde_json::to_vec(&wide).unwrap()).unwrap();
        assert_eq!(again.policy.containment, super::super::Containment::WindowExclusion);
    }
}
