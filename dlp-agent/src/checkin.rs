//! Check-in: the mutual-TLS heartbeat. Proves identity with the client
//! certificate, refreshes state, and (Phase 3) will receive the licensed
//! entitlement token and signed policy bundle.
use crate::readdenypolicy::{self, ReadDenyPolicy};
use crate::clippolicy::ClipboardPolicy;
// Addressed through the library crate rather than `crate::mlpolicy`: the
// crate-root re-export list that gives the binary's submodules their `crate::*`
// aliases lives in main.rs, which this change deliberately does not touch.
use dlp_agent::ml;
use dlp_agent::mlpolicy::{self, MlPolicy};
use crate::trustedreaders::{self, SyncedReader};
use crate::trustsync::{self, SyncedDestination, TrustedConfig};
use crate::{client, config::Config, storage::Storage};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Serialize)]
struct CheckinRequest<'a> {
    #[serde(rename = "agentVersion")]
    agent_version: &'a str,
    /// ML classification coverage — NUMBERS ONLY, and only once the pipeline is
    /// actually doing something. See [`MlCoverage`]. Additive: a server that has
    /// never heard of it ignores it (the check-in handler reads `agentVersion`
    /// and nothing else off the body), and an agent whose ML policy is inert
    /// omits the field entirely, so the pre-feature payload is unchanged.
    #[serde(rename = "mlCoverage", skip_serializing_if = "Option::is_none")]
    ml_coverage: Option<MlCoverage>,
}

// ---------------------------------------------------------------------------
// ML coverage telemetry
// ---------------------------------------------------------------------------

/// **"Has this endpoint been covered yet?"** — the one question an operator must
/// be able to answer before turning `denyUnclassified` on, asked of a fleet
/// rather than of one PC.
///
/// `dlp-agent ml-status` answers it at a terminal, on the box. That does not
/// scale to ten thousand endpoints, so the same counts ride the heartbeat the
/// agent already sends: the console can then show which machines have a
/// completed discovery sweep under the CURRENT model, and which would start
/// denying first reads the moment the flag flipped.
///
/// WHAT MAY BE IN HERE, AND WHAT MAY NOT (cache contract C6, house rules).
/// Counts, flags, a model version string and unix seconds. **Never a path,
/// never a file name, never a label distribution, never content.** "How many
/// files were covered" is an operations metric; "which files" is the customer's
/// data, and it stays on the endpoint. The one string is `modelVersion`, which
/// is a build identifier the server issued in the first place.
///
/// It is also NOT an incident (contract F5): classifying a file is not a
/// detection, so coverage arrives as a property of the agent, on the existing
/// heartbeat, and never as an incident report.
#[derive(Serialize, Debug, Clone, Default, PartialEq)]
pub struct MlCoverage {
    /// Is the ONNX graph resident in the enforcing process right now?
    #[serde(rename = "modelLoaded")]
    pub model_loaded: bool,
    /// The version coverage is claimed under. Cache entries and sweep records
    /// written under any other version read as stale (cache contract C3), so a
    /// console comparing this against the completion record below is doing
    /// exactly what the read path does.
    #[serde(rename = "modelVersion")]
    pub model_version: String,
    #[serde(rename = "policyEnabled")]
    pub policy_enabled: bool,
    /// How many classes the console marked sensitive. A COUNT — the selection
    /// itself is the server's own configuration and needs no echo.
    #[serde(rename = "policyLabels")]
    pub policy_labels: usize,
    /// The flag this whole surface exists to gate.
    #[serde(rename = "denyUnclassified")]
    pub deny_unclassified: bool,
    /// Absent when no verdict cache is open in this process.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<MlCacheCoverage>,
    /// Absent when this process runs no on-demand classifier worker.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue: Option<MlQueueCoverage>,
    pub discovery: MlDiscoveryCoverage,
}

/// [`ml::CacheStats`] on the wire. Re-stated rather than serialized directly so
/// the internal counter struct can change shape without moving the contract.
#[derive(Serialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MlCacheCoverage {
    pub entries: u64,
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    /// **Any non-zero value is a tamper signal**, not a performance note.
    #[serde(rename = "hmacFailures")]
    pub hmac_failures: u64,
    #[serde(rename = "bytesOnDisk")]
    pub bytes_on_disk: u64,
}

impl From<ml::CacheStats> for MlCacheCoverage {
    fn from(s: ml::CacheStats) -> Self {
        MlCacheCoverage {
            entries: s.entries as u64,
            hits: s.hits,
            misses: s.misses,
            evictions: s.evictions,
            hmac_failures: s.hmac_failures,
            bytes_on_disk: s.bytes_on_disk,
        }
    }
}

/// [`ml::queue::QueueStats`] on the wire.
#[derive(Serialize, Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MlQueueCoverage {
    pub capacity: usize,
    pub depth: usize,
    pub queued: u64,
    pub classified: u64,
    pub failed: u64,
    pub unextractable: u64,
    /// **Non-zero means this endpoint is missing coverage**, not merely that it
    /// is busy: a dropped job is content nothing classified.
    pub dropped: u64,
    pub deduped: u64,
    /// Reads denied by `denyUnclassified`. The counter that stands in for the
    /// per-read incident we deliberately do not raise (F5).
    #[serde(rename = "readsDenied")]
    pub reads_denied: u64,
}

impl From<ml::queue::QueueStats> for MlQueueCoverage {
    fn from(s: ml::queue::QueueStats) -> Self {
        MlQueueCoverage {
            capacity: s.capacity,
            depth: s.depth,
            queued: s.queued,
            classified: s.classified,
            failed: s.failed,
            unextractable: s.unextractable,
            dropped: s.dropped,
            deduped: s.deduped,
            reads_denied: s.deny_unclassified,
        }
    }
}

/// The at-rest walker's coverage evidence, read from its own state files rather
/// than from a live `Walker` handle — so a process that does not own the sweeper
/// (and the `ml-status` CLI) reports the same facts as the one that does.
#[derive(Serialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct MlDiscoveryCoverage {
    /// A full sweep has completed at least once on this endpoint.
    #[serde(rename = "sweepCompleted")]
    pub sweep_completed: bool,
    /// Unix seconds; 0 = never.
    #[serde(rename = "completedAt")]
    pub completed_at: u64,
    /// Files the completed sweep actually looked at.
    #[serde(rename = "filesCovered")]
    pub files_covered: u64,
    /// The completed sweep ran under the model version now in force. **False
    /// with `sweepCompleted` true means the endpoint is NOT covered**: every
    /// entry that sweep wrote is stale.
    #[serde(rename = "coversCurrentModel")]
    pub covers_current_model: bool,
    /// A sweep is resumable right now, i.e. one is in progress.
    #[serde(rename = "inProgress")]
    pub in_progress: bool,
    /// Candidates the in-progress sweep has processed so far.
    #[serde(rename = "inProgressCandidates")]
    pub in_progress_candidates: u64,
    /// How many trees the producers cover. A COUNT — the scope paths are the
    /// console's own configuration and never echo back from an endpoint.
    pub scopes: usize,
}

/// Gather the coverage counts for this process. Cheap and side-effect free: it
/// reads published counters and small state files, and inventories local volume
/// metadata for all-files scope. It reads and classifies no document content.
pub fn ml_coverage(cfg: &Config) -> MlCoverage {
    let policy = mlpolicy::active();
    let model_version = ml::queue::model_version_for_cache();
    let completion = ml::walk::load_completion(&cfg.state_dir);
    let checkpoint = ml::walk::load_checkpoint(&cfg.state_dir);
    let inventory = cfg.ml_discovery_inventory();

    MlCoverage {
        model_loaded: ml::active().is_some(),
        policy_enabled: policy.enabled,
        policy_labels: policy.labels.len(),
        deny_unclassified: policy.deny_unclassified,
        cache: ml::queue::verdict_cache().map(|c| MlCacheCoverage::from(c.stats())),
        queue: ml::queue::running().then(|| MlQueueCoverage::from(ml::queue::stats())),
        discovery: MlDiscoveryCoverage {
            sweep_completed: completion.is_some(),
            completed_at: completion.as_ref().map(|c| c.completed_at).unwrap_or(0),
            files_covered: completion.as_ref().map(|c| c.files_covered()).unwrap_or(0),
            covers_current_model: completion
                .as_ref()
                .is_some_and(|c| c.covers_model(&model_version)
                    && inventory.as_ref().is_ok_and(|(scopes, ids)| c.covers_scopes(scopes) && c.covers_volumes(ids))),
            in_progress: checkpoint.is_some(),
            in_progress_candidates: checkpoint.map(|c| c.counts.candidates).unwrap_or(0),
            scopes: inventory.as_ref().map(|(scopes, _)| scopes.len()).unwrap_or(0),
        },
        model_version,
    }
}

/// Should this check-in carry coverage at all?
///
/// NO when the ML policy is inert AND no cache is open — contract F3: an
/// endpoint whose console has not selected a single label must behave exactly
/// like the agent that predates this feature, and that includes the bytes it
/// puts on the wire. There is also nothing to say: no producer has run, so every
/// count would be zero.
fn ml_coverage_for_checkin(cfg: &Config) -> Option<MlCoverage> {
    if mlpolicy::active().is_inert() && ml::queue::verdict_cache().is_none() {
        return None;
    }
    Some(ml_coverage(cfg))
}

#[derive(Deserialize)]
struct CheckinResponse {
    status: String,
    #[serde(rename = "agentId")]
    agent_id: String,
    #[serde(rename = "checkinIntervalSeconds")]
    checkin_interval_seconds: u64,
    #[serde(rename = "policyBundle")]
    policy_bundle: Option<serde_json::Value>,
    /// Latest compiled index bundle advertisement. Tolerant: servers without
    /// the detection feature omit it entirely (→ latest 0).
    #[serde(default)]
    index: Option<IndexAdvert>,
}

#[derive(Deserialize, Default)]
struct IndexAdvert {
    #[serde(default)]
    latest: u64,
}

/// What one check-in told us, beyond "still trusted".
pub struct CheckinOutcome {
    pub interval_seconds: u64,
    /// Latest index bundle version on the server (0 = none advertised).
    pub index_latest: u64,
}

/// Perform one check-in. Returns the server-directed interval until the next.
pub fn checkin(cfg: &Config, storage: &Storage) -> Result<u64> {
    checkin_full(cfg, storage).map(|o| o.interval_seconds)
}

/// Perform one check-in and return the full outcome (interval + index
/// advertisement) — used by `index-update`.
pub fn checkin_full(cfg: &Config, storage: &Storage) -> Result<CheckinOutcome> {
    let (identity_pem, ca_pem) = storage.load_identity()?;
    let client = client::checkin_client(&ca_pem, &identity_pem)?;

    let resp = client
        .post(cfg.checkin_url())
        .json(&CheckinRequest {
            agent_version: env!("CARGO_PKG_VERSION"),
            ml_coverage: ml_coverage_for_checkin(cfg),
        })
        .send()
        .context("check-in request failed")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        // 403 here means de-enrolled/retired — the server has revoked us.
        bail!("check-in refused [{status}]: {body}");
    }
    let cr: CheckinResponse = resp.json().context("parsing check-in response")?;
    if cr.status != "active" {
        bail!("unexpected check-in status: {}", cr.status);
    }

    // Cache the policy for fail-secure enforcement when offline (null in Phase 2).
    if let Some(bundle) = &cr.policy_bundle {
        let _ = storage.cache_policy(&bundle.to_string());
    }

    tracing::info!(agent_id = %cr.agent_id, next_in = cr.checkin_interval_seconds, "checked in");
    Ok(CheckinOutcome {
        interval_seconds: cr.checkin_interval_seconds,
        index_latest: cr.index.map(|i| i.latest).unwrap_or(0),
    })
}

/// M6: pull the console-authored trusted-destination whitelist + encryption
/// keys from the management server over the agent's mTLS identity
/// (`GET /agent/trusted-config`, PINNED contract), persist the keyring (DPAPI at
/// rest) and the destinations (metadata only), and return the parsed config.
///
/// FAIL SOFT (offline fail-secure): on ANY network/parse error, log a warning
/// and return the LAST-persisted destinations — the DPAPI-sealed keyring at rest
/// already survives — so the channels keep enforcing the last known whitelist
/// with no server round-trip on the hot path. NEVER logs key material: only key
/// **ids** and counts.
pub fn sync_trusted_config(cfg: &Config, storage: &Storage) -> Result<TrustedConfig> {
    match fetch_trusted_config(cfg, storage) {
        Ok(tc) => {
            // Keyring first: the raw KEK bytes go ONLY into the DPAPI-sealed
            // store (never a log, never the destinations file).
            match tc.to_keyring_json() {
                Some(json) => {
                    if let Err(e) = storage.store_keyring(&json) {
                        tracing::warn!(error = %e, "could not persist synced keyring at rest");
                    }
                }
                None => tracing::warn!(
                    "trusted-config delivered no keys — keeping any keyring already at rest"
                ),
            }
            // Destinations: metadata only (channel/matcher/mode/key IDS/band).
            if let Err(e) =
                storage.store_trusted_destinations(&trustsync::serialize_destinations(&tc.destinations))
            {
                tracing::warn!(error = %e, "could not persist synced trusted destinations");
            }
            tracing::info!(
                destinations = tc.destinations.len(),
                keys = tc.keys.len(),
                "synced trusted config from server"
            );
            Ok(tc)
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "trusted-config sync failed — using last-persisted whitelist (offline, fail secure)"
            );
            Ok(TrustedConfig {
                destinations: load_synced_destinations(storage),
                keys: Vec::new(),
            })
        }
    }
}

/// The mTLS GET half of the sync — the SAME CA-pinned client identity as
/// check-in. Separated so `sync_trusted_config` owns the fail-soft persistence.
fn fetch_trusted_config(cfg: &Config, storage: &Storage) -> Result<TrustedConfig> {
    let (identity_pem, ca_pem) = storage.load_identity()?;
    let client = client::checkin_client(&ca_pem, &identity_pem)?;
    let resp = client
        .get(cfg.trusted_config_url())
        .send()
        .context("trusted-config request failed")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        bail!("trusted-config refused [{status}]: {body}");
    }
    resp.json::<TrustedConfig>()
        .context("parsing trusted-config response")
}

/// The last-persisted trusted destinations (metadata only). Empty when the agent
/// has never synced, or when the persisted file is unparseable (logged). Never
/// returns key material.
pub fn load_synced_destinations(storage: &Storage) -> Vec<SyncedDestination> {
    match storage.load_trusted_destinations() {
        Some(bytes) => match trustsync::parse_destinations(&bytes) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!(error = %e, "persisted trusted-destinations unparseable — ignoring");
                Vec::new()
            }
        },
        None => Vec::new(),
    }
}

/// Read-deny allowlist posture: pull the console-authored sanctioned-reader
/// allowlist from the management server over the agent's mTLS identity
/// (`GET /agent/trusted-readers`), persist it (metadata only), and return it.
///
/// FAIL SOFT (offline fail-secure, matching `sync_trusted_config`): on ANY
/// network/parse error, log a warning and return the LAST-persisted allowlist —
/// so a curated list keeps enforcing with no server round-trip on the hot path.
/// Independent of encryption config (no Org Root Key involved).
pub fn sync_trusted_readers(cfg: &Config, storage: &Storage) -> Vec<SyncedReader> {
    match fetch_trusted_readers(cfg, storage) {
        Ok(readers) => {
            if let Err(e) = storage.store_trusted_readers(&trustedreaders::serialize_readers(&readers)) {
                tracing::warn!(error = %e, "could not persist synced trusted readers");
            }
            tracing::info!(readers = readers.len(), "synced trusted readers from server");
            readers
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "trusted-readers sync failed — using last-persisted allowlist (offline, fail secure)"
            );
            load_synced_readers(storage)
        }
    }
}

/// The mTLS GET half of the reader sync — same CA-pinned client identity as
/// check-in. Response shape: `{ "readers": [ {matchType, value} ] }`.
fn fetch_trusted_readers(cfg: &Config, storage: &Storage) -> Result<Vec<SyncedReader>> {
    #[derive(Deserialize)]
    struct ReadersResponse {
        #[serde(default)]
        readers: Vec<SyncedReader>,
    }
    let (identity_pem, ca_pem) = storage.load_identity()?;
    let client = client::checkin_client(&ca_pem, &identity_pem)?;
    let resp = client
        .get(cfg.trusted_readers_url())
        .send()
        .context("trusted-readers request failed")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        bail!("trusted-readers refused [{status}]: {body}");
    }
    Ok(resp
        .json::<ReadersResponse>()
        .context("parsing trusted-readers response")?
        .readers)
}

/// Fetch the read-deny policy from the console, PERSIST + APPLY it (driver registry
/// knobs + volume attach — no CLI), and return it for the `[kguard]` config
/// override. On an unreachable server, reuse the last-persisted policy (fail-secure
/// offline); the driver already holds the last-applied knobs from a prior success.
pub fn sync_read_deny_policy(cfg: &Config, storage: &Storage) -> ReadDenyPolicy {
    match fetch_read_deny_policy(cfg, storage) {
        Ok(policy) => {
            if let Ok(json) = serde_json::to_vec(&policy) {
                if let Err(e) = storage.store_read_deny_policy(&json) {
                    tracing::warn!(error = %e, "could not persist read-deny policy");
                }
            }
            tracing::info!(
                mode = %policy.mode,
                posture = %policy.posture,
                scan_fixed = policy.scan_fixed,
                "synced read-deny policy from server"
            );
            readdenypolicy::apply_to_driver(&policy);
            policy
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "read-deny policy sync failed — using last-persisted policy (offline, fail secure)"
            );
            load_read_deny_policy(storage)
        }
    }
}

fn fetch_read_deny_policy(cfg: &Config, storage: &Storage) -> Result<ReadDenyPolicy> {
    #[derive(Deserialize)]
    struct PolicyResponse {
        policy: ReadDenyPolicy,
    }
    let (identity_pem, ca_pem) = storage.load_identity()?;
    let client = client::checkin_client(&ca_pem, &identity_pem)?;
    let resp = client
        .get(cfg.read_deny_policy_url())
        .send()
        .context("read-deny-policy request failed")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        bail!("read-deny-policy refused [{status}]: {body}");
    }
    Ok(resp
        .json::<PolicyResponse>()
        .context("parsing read-deny-policy response")?
        .policy)
}

/// The last-persisted read-deny policy, or the default (off) when never synced.
pub fn load_read_deny_policy(storage: &Storage) -> ReadDenyPolicy {
    match storage.load_read_deny_policy() {
        Some(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        None => ReadDenyPolicy::default(),
    }
}

/// Pull the console-managed CLIPBOARD policy and persist it (metadata only) so the
/// per-session helper keeps applying it if the server is briefly unreachable
/// (fail-soft to the last-persisted policy — default off when never synced).
pub fn sync_clipboard_policy(cfg: &Config, storage: &Storage) -> ClipboardPolicy {
    match fetch_clipboard_policy(cfg, storage) {
        Ok(policy) => {
            if let Ok(json) = serde_json::to_vec(&policy) {
                if let Err(e) = storage.store_clipboard_policy(&json) {
                    tracing::warn!(error = %e, "could not persist clipboard policy");
                }
            }
            tracing::info!(
                mode = %policy.mode,
                block_images = policy.block_images,
                "synced clipboard policy from server"
            );
            policy
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "clipboard policy sync failed — using last-persisted policy (offline)"
            );
            load_clipboard_policy(storage)
        }
    }
}

fn fetch_clipboard_policy(cfg: &Config, storage: &Storage) -> Result<ClipboardPolicy> {
    #[derive(Deserialize)]
    struct PolicyResponse {
        policy: ClipboardPolicy,
    }
    let (identity_pem, ca_pem) = storage.load_identity()?;
    let client = client::checkin_client(&ca_pem, &identity_pem)?;
    let resp = client
        .get(cfg.clipboard_policy_url())
        .send()
        .context("clipboard-policy request failed")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        bail!("clipboard-policy refused [{status}]: {body}");
    }
    Ok(resp
        .json::<PolicyResponse>()
        .context("parsing clipboard-policy response")?
        .policy)
}

/// The last-persisted clipboard policy, or the default (off) when never synced.
pub fn load_clipboard_policy(storage: &Storage) -> ClipboardPolicy {
    match storage.load_clipboard_policy() {
        Some(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        None => ClipboardPolicy::default(),
    }
}

/// Fetch a candidate ML policy, retaining the persisted candidate offline.
/// The service's activate_ml transaction publishes policy/engine/cache together
/// and persists only after the driver accepts its semantic BEGIN. Fetching a
/// candidate must never make a rejected transition live through the disk cache.
///
/// FAIL SOFT (offline fail-secure, matching the clipboard/read-deny syncs): on ANY
/// network/parse error, log a warning and fall back to the LAST-PERSISTED policy —
/// the endpoint keeps applying the last console decision instead of silently
/// dropping to "off". Never synced at all ⇒ the inert default (disabled, no
/// labels), which is the pre-ML behaviour.
///
/// Logs `enabled` + a label COUNT only. The selected label set is admin
/// configuration, not endpoint content, but a count is all any operator needs and
/// it keeps this line free of anything resembling classification output.
pub fn sync_ml_policy(cfg: &Config, storage: &Storage) -> MlPolicy {
    let policy = match fetch_ml_policy(cfg, storage) {
        Ok(policy) => {
            tracing::info!(
                enabled = policy.enabled,
                labels = policy.labels.len(),
                action = %policy.action,
                model_version = %policy.model_version,
                "received ML policy candidate from server"
            );
            policy
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "ml policy sync failed — using last-persisted policy (offline, fail secure)"
            );
            load_ml_policy(storage)
        }
    };
    policy
}

fn fetch_ml_policy(cfg: &Config, storage: &Storage) -> Result<MlPolicy> {
    #[derive(Deserialize)]
    struct PolicyResponse {
        policy: MlPolicy,
    }
    let (identity_pem, ca_pem) = storage.load_identity()?;
    let client = client::checkin_client(&ca_pem, &identity_pem)?;
    let resp = client
        .get(cfg.ml_policy_url())
        .send()
        .context("ml-policy request failed")?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        bail!("ml-policy refused [{status}]: {body}");
    }
    Ok(resp
        .json::<PolicyResponse>()
        .context("parsing ml-policy response")?
        .policy)
}

/// The last-persisted ML policy, or the inert default (disabled, no labels) when
/// never synced or the cache is unparseable.
pub fn load_ml_policy(storage: &Storage) -> MlPolicy {
    match storage.load_ml_policy() {
        Some(bytes) => serde_json::from_slice(&bytes).unwrap_or_default(),
        None => MlPolicy::default(),
    }
}

/// The last-persisted sanctioned-reader allowlist (metadata only). Empty when
/// the agent has never synced, or when the persisted file is unparseable (logged).
pub fn load_synced_readers(storage: &Storage) -> Vec<SyncedReader> {
    match storage.load_trusted_readers() {
        Some(bytes) => match trustedreaders::parse_readers(&bytes) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "persisted trusted-readers unparseable — ignoring");
                Vec::new()
            }
        },
        None => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_policy_rejects_rollback_same_version_mutation_and_unsupported_modes() {
        let policy = dlp_agent::remote::RemotePolicy::default();
        let old = CachedRemotePolicy { schema: 1, version: 3, policy: policy.clone() };
        let response = |version: &str, p: &dlp_agent::remote::RemotePolicy| serde_json::to_vec(&serde_json::json!({"version":version,"policy":p})).unwrap();
        assert!(accept_remote_policy(&response("3", &policy), Some(&old)).is_ok());
        assert!(accept_remote_policy(&response("2", &policy), Some(&old)).is_err());
        let mut changed = policy.clone(); changed.detect_known_tools = false;
        assert!(accept_remote_policy(&response("3", &changed), Some(&old)).is_err());
        assert!(accept_remote_policy(&response("4", &changed), Some(&old)).is_ok());
        assert!(accept_remote_policy(br#"{"version":"4","policy":{"mode":"shield_acrobat"}}"#, Some(&old)).is_err());
        assert!(accept_remote_policy(&response("0", &policy), None).is_err());
        for invalid in ["01", "+1", "-1", " 1", "1 ", "9223372036854775808"] {
            assert!(accept_remote_policy(&response(invalid, &policy), None).is_err());
        }
        assert!(accept_remote_policy(br#"{"version":"4","policy":{}}"#, None).is_err());
        let complete = serde_json::to_value(&policy).unwrap();
        for field in ["mode", "admission", "trigger", "scope", "unknown_action", "protected_paths", "tool_paths", "detect_known_tools", "lease_ms"] {
            let mut incomplete = complete.clone();
            incomplete.as_object_mut().unwrap().remove(field);
            let bytes = serde_json::to_vec(&serde_json::json!({"version":"4","policy":incomplete})).unwrap();
            assert!(accept_remote_policy(&bytes, None).is_err(), "missing central field {field}");
        }
        for suffix in [r#", "mode":"off"}"#, r#", "trigger":"running_host"}"#, r#", "extra":false}"#] {
            let json = serde_json::to_string(&policy).unwrap();
            let malformed = format!(r#"{{"version":"4","policy":{}{}}}"#, &json[..json.len() - 1], suffix);
            assert!(serde_json::from_str::<serde_json::Value>(&malformed).is_ok());
            assert!(accept_remote_policy(malformed.as_bytes(), None).is_err(), "duplicate or unknown field");
        }
        // Local configuration defaults remain compatible; strictness belongs
        // to authoritative central/cache documents, not the shared TOML type.
        assert_eq!(serde_json::from_str::<dlp_agent::remote::RemotePolicy>("{}").unwrap(), policy);
        assert!(accept_remote_policy(&vec![b' ';65537], None).is_err());
    }

    #[test]
    fn corrupt_or_future_remote_cache_is_an_error_instead_of_off() {
        let dir = std::env::temp_dir().join(format!("dlp-remote-cache-{}-{}", std::process::id(), rand::random::<u64>()));
        let storage = Storage::new(dir.clone());
        assert!(cached_remote_policy(&storage).unwrap().is_none());
        storage.store_remote_policy(b"{").unwrap();
        assert!(cached_remote_policy(&storage).is_err());
        let future = CachedRemotePolicy { schema: 5, version: 1, policy: Default::default() };
        storage.store_remote_policy(&serde_json::to_vec(&future).unwrap()).unwrap();
        assert!(cached_remote_policy(&storage).is_err());
        let valid = CachedRemotePolicy { schema: 1, version: 1, policy: Default::default() };
        storage.store_remote_policy(&serde_json::to_vec(&valid).unwrap()).unwrap();
        assert_eq!(cached_remote_policy(&storage).unwrap().unwrap().version,1);
        storage.store_remote_policy(br#"{"schema":1,"version":1,"policy":{}}"#).unwrap();
        assert!(cached_remote_policy(&storage).is_err());
        for field in ["mode", "admission", "protected_paths", "tool_paths", "detect_known_tools", "lease_ms"] {
            let mut incomplete = serde_json::to_value(&valid).unwrap();
            incomplete["policy"].as_object_mut().unwrap().remove(field);
            storage.store_remote_policy(&serde_json::to_vec(&incomplete).unwrap()).unwrap();
            assert!(cached_remote_policy(&storage).is_err(), "missing cached field {field}");
        }
        for suffix in [r#", "mode":"off"}"#, r#", "extra":false}"#] {
            let json = serde_json::to_string(&valid.policy).unwrap();
            let malformed = format!(r#"{{"schema":1,"version":1,"policy":{}{}}}"#, &json[..json.len() - 1], suffix);
            assert!(serde_json::from_str::<serde_json::Value>(&malformed).is_ok());
            storage.store_remote_policy(malformed.as_bytes()).unwrap();
            assert!(cached_remote_policy(&storage).is_err(), "duplicate or unknown cached field");
        }
        let excessive = CachedRemotePolicy { version: i64::MAX as u64 + 1, ..valid };
        storage.store_remote_policy(&serde_json::to_vec(&excessive).unwrap()).unwrap();
        assert!(cached_remote_policy(&storage).is_err());
        std::fs::remove_file(dir.join("remote-policy.json")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn legacy_cache_migrates_without_widening_and_v2_cannot_omit_scope() {
        let dir = std::env::temp_dir().join(format!("dlp-remote-cache-v2-{}-{}", std::process::id(), rand::random::<u64>()));
        let storage = Storage::new(dir.clone());
        let legacy = br#"{"schema":1,"version":4,"policy":{"mode":"audit","admission":"deny_configured_tools","protected_paths":["D:\\Data"],"tool_paths":["C:\\Tools\\remote.exe"],"detect_known_tools":true,"lease_ms":15000}}"#;
        storage.store_remote_policy(legacy).unwrap();
        let old = cached_remote_policy(&storage).unwrap().unwrap();
        assert_eq!(old.policy.scope, dlp_agent::remote::RemoteScope::SelectedDirectories);
        assert_eq!(old.policy.unknown_action, dlp_agent::remote::UnknownAction::Block);
        let mut policy = old.policy.clone();
        policy.scope = dlp_agent::remote::RemoteScope::AllSupportedFiles;
        policy.protected_paths.clear();
        let response = serde_json::to_vec(&serde_json::json!({"version":"5", "policy":policy})).unwrap();
        let accepted = accept_remote_policy(&response, Some(&old)).unwrap();
        assert_eq!(accepted.schema, 4);
        storage.store_remote_policy(&serde_json::to_vec(&accepted).unwrap()).unwrap();
        assert_eq!(cached_remote_policy(&storage).unwrap().unwrap().policy, policy);
        for field in ["scope", "unknown_action"] {
            let mut incomplete = serde_json::to_value(&accepted).unwrap();
            incomplete["policy"].as_object_mut().unwrap().remove(field);
            storage.store_remote_policy(&serde_json::to_vec(&incomplete).unwrap()).unwrap();
            assert!(cached_remote_policy(&storage).is_err());
        }
        let mut downgraded = accepted;
        downgraded.schema = 1;
        storage.store_remote_policy(&serde_json::to_vec(&downgraded).unwrap()).unwrap();
        assert!(cached_remote_policy(&storage).is_err());
        std::fs::remove_file(dir.join("remote-policy.json")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn legacy_cache_admission_migration_is_inert_only_and_schema3_prevents_downgrade() {
        use dlp_agent::remote::{AdmissionMode, RemoteMode, RemotePolicy, RemoteScope};
        let dir = std::env::temp_dir().join(format!("dlp-remote-cache-v3-{}-{}", std::process::id(), rand::random::<u64>()));
        let storage = Storage::new(dir.clone());
        let response = |version: &str, policy: &RemotePolicy|
            serde_json::to_vec(&serde_json::json!({"version":version,"policy":policy})).unwrap();
        for schema in [1, 2] {
            let old = CachedRemotePolicy { schema, version: 7, policy: RemotePolicy {
                protected_paths: vec![r"D:\Data".into()],
                tool_paths: vec![r"C:\Tools\remote.exe".into()],
                ..Default::default()
            } };
            storage.store_remote_policy(&serde_json::to_vec(&old).unwrap()).unwrap();
            let loaded = cached_remote_policy(&storage).unwrap().unwrap();
            assert_eq!(loaded.policy.admission, AdmissionMode::DenyConfiguredTools);
            let mut requested = old.policy.clone();
            requested.admission = AdmissionMode::AllowConnections;
            let accepted = accept_remote_policy(&response("7", &requested), Some(&loaded)).unwrap();
            assert_eq!(accepted.schema, 4);
            storage.store_remote_policy(&serde_json::to_vec(&accepted).unwrap()).unwrap();
            let reloaded = cached_remote_policy(&storage).unwrap().unwrap();
            assert_eq!(reloaded.policy.admission, AdmissionMode::AllowConnections);
            assert!(accept_remote_policy(&response("7", &old.policy), Some(&reloaded)).is_err());
            let forged_legacy = CachedRemotePolicy { schema, ..accepted };
            storage.store_remote_policy(&serde_json::to_vec(&forged_legacy).unwrap()).unwrap();
            assert!(cached_remote_policy(&storage).is_err());

            for mode in [RemoteMode::Audit, RemoteMode::Enforce] {
                let mut enabled = loaded.clone(); enabled.policy.mode = mode;
                requested.mode = mode;
                assert!(accept_remote_policy(&response("7", &requested), Some(&enabled)).is_err());
                let accepted = accept_remote_policy(&response("8", &requested), Some(&enabled)).unwrap();
                assert_eq!(accepted.schema, 4);
            }
            if schema == 2 {
                requested.mode = RemoteMode::Off;
                requested.scope = RemoteScope::AllSupportedFiles;
                assert!(accept_remote_policy(&response("7", &requested), Some(&loaded)).is_err(),
                    "schema2 already knew scope; an admission upgrade cannot excuse scope mutation");
            }
        }
        std::fs::remove_file(dir.join("remote-policy.json")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn upgraded_agent_accepts_same_version_legacy_off_projection_once() {
        use dlp_agent::remote::{RemoteMode, RemoteScope, UnknownAction};
        let dir = std::env::temp_dir().join(format!("dlp-remote-off-upgrade-{}-{}", std::process::id(), rand::random::<u64>()));
        let storage = Storage::new(dir.clone());
        let legacy = br#"{"schema":1,"version":2,"policy":{"mode":"off","admission":"deny_configured_tools","protected_paths":["D:\\Data"],"tool_paths":["C:\\Tools\\remote.exe"],"detect_known_tools":true,"lease_ms":15000}}"#;
        storage.store_remote_policy(legacy).unwrap();
        let old = cached_remote_policy(&storage).unwrap().unwrap();
        let response = |version: &str, p: &dlp_agent::remote::RemotePolicy|
            serde_json::to_vec(&serde_json::json!({"version":version,"policy":p})).unwrap();
        let mut full = old.policy.clone();
        full.scope = RemoteScope::AllSupportedFiles;
        full.unknown_action = UnknownAction::Audit;
        let upgraded = accept_remote_policy(&response("2", &full), Some(&old)).unwrap();
        assert_eq!(upgraded.schema, 4);
        assert_eq!(upgraded.version, 2);
        assert_eq!(upgraded.policy, full);
        storage.store_remote_policy(&serde_json::to_vec(&upgraded).unwrap()).unwrap();
        let reloaded = cached_remote_policy(&storage).unwrap().unwrap();
        assert_eq!(reloaded.schema, 4);
        assert!(accept_remote_policy(&response("2", &full), Some(&reloaded)).is_ok());

        // Migration cannot excuse rollback or any change to the legacy fields.
        assert!(accept_remote_policy(&response("1", &full), Some(&old)).is_err());
        let mut changes = Vec::new();
        let mut changed = full.clone(); changed.mode = RemoteMode::Audit; changes.push(changed);
        let mut changed = full.clone(); changed.protected_paths.clear(); changes.push(changed);
        let mut changed = full.clone(); changed.tool_paths.clear(); changes.push(changed);
        let mut changed = full.clone(); changed.detect_known_tools = false; changes.push(changed);
        let mut changed = full.clone(); changed.lease_ms = 20000; changes.push(changed);
        for changed in changes {
            changed.validate().unwrap();
            assert!(accept_remote_policy(&response("2", &changed), Some(&old)).is_err());
        }
        for mode in [RemoteMode::Audit, RemoteMode::Enforce] {
            let mut enabled_old = old.clone(); enabled_old.policy.mode = mode;
            let mut enabled_new = full.clone(); enabled_new.mode = mode;
            enabled_old.policy.validate().unwrap(); enabled_new.validate().unwrap();
            assert!(accept_remote_policy(&response("2", &enabled_new), Some(&enabled_old)).is_err());
        }
        // After schema2 persistence, even Off scope/action changes need a version.
        let mut changed = full.clone(); changed.unknown_action = UnknownAction::Block;
        assert!(accept_remote_policy(&response("2", &changed), Some(&reloaded)).is_err());
        changed = full.clone(); changed.scope = RemoteScope::SelectedDirectories;
        assert!(accept_remote_policy(&response("2", &changed), Some(&reloaded)).is_err());
        assert!(accept_remote_policy(&response("2", &old.policy), Some(&reloaded)).is_err());
        assert!(accept_remote_policy(&response("3", &changed), Some(&reloaded)).is_ok());
        std::fs::remove_file(dir.join("remote-policy.json")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn schema4_trigger_is_explicit_and_legacy_off_projection_changes_only_omitted_fields() {
        use dlp_agent::remote::{ActivationTrigger, AdmissionMode, RemoteMode, RemotePolicy};
        let dir = std::env::temp_dir().join(format!("dlp-remote-cache-v4-{}-{}", std::process::id(), rand::random::<u64>()));
        let storage = Storage::new(dir.clone());
        let response = |version: &str, policy: &RemotePolicy|
            serde_json::to_vec(&serde_json::json!({"version":version,"policy":policy})).unwrap();
        for schema in [1, 2, 3] {
            let old = CachedRemotePolicy { schema, version: 7, policy: RemotePolicy {
                admission: if schema == 3 { AdmissionMode::AllowConnections } else { AdmissionMode::DenyConfiguredTools },
                protected_paths: vec![r"D:\Data".into()],
                tool_paths: vec![r"C:\Tools\remote.exe".into()],
                ..Default::default()
            } };
            let mut legacy = serde_json::to_value(&old).unwrap();
            legacy["policy"].as_object_mut().unwrap().remove("trigger");
            storage.store_remote_policy(&serde_json::to_vec(&legacy).unwrap()).unwrap();
            let loaded = cached_remote_policy(&storage).unwrap().unwrap();
            assert_eq!(loaded.policy.trigger, ActivationTrigger::RunningHost);
            let mut requested = loaded.policy.clone();
            requested.admission = AdmissionMode::AllowConnections;
            requested.trigger = ActivationTrigger::ActiveSession;
            let accepted = accept_remote_policy(&response("7", &requested), Some(&loaded)).unwrap();
            assert_eq!(accepted.schema, 4);
            storage.store_remote_policy(&serde_json::to_vec(&accepted).unwrap()).unwrap();
            assert_eq!(cached_remote_policy(&storage).unwrap().unwrap().policy, requested);
            assert!(accept_remote_policy(&response("7", &loaded.policy), Some(&accepted)).is_err());
            let mut incomplete = serde_json::to_value(&accepted).unwrap();
            incomplete["policy"].as_object_mut().unwrap().remove("trigger");
            storage.store_remote_policy(&serde_json::to_vec(&incomplete).unwrap()).unwrap();
            assert!(cached_remote_policy(&storage).is_err());
            let forged = CachedRemotePolicy { schema, ..accepted };
            storage.store_remote_policy(&serde_json::to_vec(&forged).unwrap()).unwrap();
            assert!(cached_remote_policy(&storage).is_err());
            let mut changed = requested.clone(); changed.lease_ms = 20000;
            assert!(accept_remote_policy(&response("7", &changed), Some(&loaded)).is_err());
            if schema == 3 {
                let mut deny = loaded.clone();
                deny.policy.admission = AdmissionMode::DenyConfiguredTools;
                assert!(accept_remote_policy(&response("7", &requested), Some(&deny)).is_err(),
                    "schema3 already represents admission; a trigger upgrade cannot excuse its mutation");
            }
            for mode in [RemoteMode::Audit, RemoteMode::Enforce] {
                let mut enabled = loaded.clone(); enabled.policy.mode = mode;
                requested.mode = mode;
                assert!(accept_remote_policy(&response("7", &requested), Some(&enabled)).is_err());
                assert!(accept_remote_policy(&response("8", &requested), Some(&enabled)).is_ok());
            }
        }
        // Contract 3 required configured images, even for allow_connections.
        let pathless = CachedRemotePolicy { schema: 3, version: 8, policy: RemotePolicy {
            mode: RemoteMode::Enforce, admission: AdmissionMode::AllowConnections,
            scope: dlp_agent::remote::RemoteScope::AllSupportedFiles, ..Default::default()
        } };
        storage.store_remote_policy(&serde_json::to_vec(&pathless).unwrap()).unwrap();
        assert!(cached_remote_policy(&storage).is_err());
        let current = CachedRemotePolicy { schema: 4, ..pathless };
        storage.store_remote_policy(&serde_json::to_vec(&current).unwrap()).unwrap();
        assert!(cached_remote_policy(&storage).is_ok());
        std::fs::remove_file(dir.join("remote-policy.json")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    /// F3, on the wire: an endpoint whose ML policy is inert sends the payload
    /// it sent before this feature existed — not an empty `mlCoverage` object.
    #[test]
    fn a_checkin_without_coverage_is_byte_identical_to_the_pre_feature_payload() {
        let body = serde_json::to_string(&CheckinRequest {
            agent_version: "9.9.9",
            ml_coverage: None,
        })
        .unwrap();
        assert_eq!(body, r#"{"agentVersion":"9.9.9"}"#);
    }

    /// C6: coverage telemetry is COUNTS. The only strings that may ever appear
    /// in it are build identifiers — never a path, a file name or a label.
    #[test]
    fn coverage_telemetry_carries_numbers_and_no_endpoint_strings() {
        let coverage = MlCoverage {
            model_loaded: true,
            model_version: "V6.2.01".into(),
            policy_enabled: true,
            policy_labels: 2,
            deny_unclassified: false,
            cache: Some(MlCacheCoverage {
                entries: 41_207,
                hits: 900,
                misses: 12,
                evictions: 0,
                hmac_failures: 3,
                bytes_on_disk: 7_654_321,
            }),
            queue: Some(MlQueueCoverage {
                capacity: 256,
                depth: 4,
                queued: 41_195,
                classified: 41_100,
                failed: 60,
                unextractable: 35,
                dropped: 7,
                deduped: 12,
                reads_denied: 0,
            }),
            discovery: MlDiscoveryCoverage {
                sweep_completed: true,
                completed_at: 1_788_946_333,
                files_covered: 41_207,
                covers_current_model: true,
                in_progress: false,
                in_progress_candidates: 0,
                scopes: 2,
            },
        };
        let v = serde_json::to_value(CheckinRequest {
            agent_version: "9.9.9",
            ml_coverage: Some(coverage),
        })
        .unwrap();

        // The camelCase field names the console will read.
        assert_eq!(v["mlCoverage"]["cache"]["hmacFailures"], 3);
        assert_eq!(v["mlCoverage"]["cache"]["bytesOnDisk"], 7_654_321);
        assert_eq!(v["mlCoverage"]["queue"]["readsDenied"], 0);
        assert_eq!(v["mlCoverage"]["queue"]["dropped"], 7);
        assert_eq!(v["mlCoverage"]["discovery"]["filesCovered"], 41_207);
        assert_eq!(v["mlCoverage"]["discovery"]["coversCurrentModel"], true);
        assert_eq!(v["mlCoverage"]["denyUnclassified"], false);

        // And NOTHING else that is a string. Two build identifiers, no more:
        // a path or a file name reaching the server would be a data-residency
        // bug, not a formatting one.
        let mut strings = Vec::new();
        collect_strings(&v, &mut strings);
        strings.sort();
        assert_eq!(strings, vec!["9.9.9", "V6.2.01"]);
    }

    fn collect_strings(v: &serde_json::Value, out: &mut Vec<String>) {
        match v {
            serde_json::Value::String(s) => out.push(s.clone()),
            serde_json::Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
            serde_json::Value::Object(o) => o.values().for_each(|x| collect_strings(x, out)),
            _ => {}
        }
    }
}

/// Central documents must be complete. The shared RemotePolicy deliberately
/// defaults absent fields for local TOML compatibility; using it directly here
/// would turn a truncated authoritative policy into a valid Off policy.
fn deserialize_required_remote_policy<'de, D>(deserializer: D) -> std::result::Result<dlp_agent::remote::RemotePolicy, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RequiredRemotePolicy {
        mode: dlp_agent::remote::RemoteMode,
        admission: dlp_agent::remote::AdmissionMode,
        trigger: dlp_agent::remote::ActivationTrigger,
        scope: dlp_agent::remote::RemoteScope,
        unknown_action: dlp_agent::remote::UnknownAction,
        protected_paths: Vec<String>,
        tool_paths: Vec<String>,
        detect_known_tools: bool,
        lease_ms: u32,
    }
    let required = RequiredRemotePolicy::deserialize(deserializer)?;
    Ok(dlp_agent::remote::RemotePolicy {
        mode: required.mode,
        admission: required.admission,
        trigger: required.trigger,
        scope: required.scope,
        unknown_action: required.unknown_action,
        protected_paths: required.protected_paths,
        tool_paths: required.tool_paths,
        detect_known_tools: required.detect_known_tools,
        lease_ms: required.lease_ms,
    })
}

/// Only historical caches may omit fields introduced after their schema.
/// Required field presence is checked against the envelope below.
fn deserialize_cached_remote_policy<'de, D>(deserializer: D) -> std::result::Result<dlp_agent::remote::RemotePolicy, D::Error>
where D: serde::Deserializer<'de> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LegacyCompatible {
        mode: dlp_agent::remote::RemoteMode,
        admission: dlp_agent::remote::AdmissionMode,
        #[serde(default)] trigger: dlp_agent::remote::ActivationTrigger,
        #[serde(default)] scope: dlp_agent::remote::RemoteScope,
        #[serde(default)] unknown_action: dlp_agent::remote::UnknownAction,
        protected_paths: Vec<String>, tool_paths: Vec<String>,
        detect_known_tools: bool, lease_ms: u32,
    }
    let p = LegacyCompatible::deserialize(deserializer)?;
    Ok(dlp_agent::remote::RemotePolicy {
        mode:p.mode, admission:p.admission, trigger:p.trigger, scope:p.scope, unknown_action:p.unknown_action,
        protected_paths:p.protected_paths, tool_paths:p.tool_paths,
        detect_known_tools:p.detect_known_tools, lease_ms:p.lease_ms,
    })
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CachedRemotePolicy {
    schema: u32,
    version: u64,
    #[serde(deserialize_with = "deserialize_cached_remote_policy")]
    policy: dlp_agent::remote::RemotePolicy,
}

fn cached_remote_policy(storage: &Storage) -> Result<Option<CachedRemotePolicy>> {
    let Some(bytes) = storage.load_remote_policy()? else { return Ok(None); };
    let cached: CachedRemotePolicy = serde_json::from_slice(&bytes).context("invalid remote policy cache")?;
    anyhow::ensure!(matches!(cached.schema, 1 | 2 | 3 | 4) && cached.version != 0 && cached.version <= i64::MAX as u64,
        "unsupported remote policy cache schema/version");
    anyhow::ensure!(cached.schema >= 3 || cached.policy.admission == dlp_agent::remote::AdmissionMode::DenyConfiguredTools,
        "legacy remote cache cannot represent allow_connections");
    let document: serde_json::Value = serde_json::from_slice(&bytes)?;
    if cached.schema == 4 {
        anyhow::ensure!(document["policy"].get("trigger").is_some(), "v4 remote cache requires trigger");
    } else {
        anyhow::ensure!(cached.policy.trigger == dlp_agent::remote::ActivationTrigger::RunningHost,
            "legacy remote cache cannot represent active_session");
        anyhow::ensure!(cached.policy.mode.is_off() || !cached.policy.tool_paths.is_empty(),
            "legacy enabled remote cache requires exact tool_paths");
    }
    if cached.schema == 1 {
        anyhow::ensure!(cached.policy.scope == dlp_agent::remote::RemoteScope::SelectedDirectories
            && cached.policy.unknown_action == dlp_agent::remote::UnknownAction::Block,
            "v1 remote cache cannot represent widened scope or unknown audit");
    } else {
        anyhow::ensure!(document["policy"].get("scope").is_some()
            && document["policy"].get("unknown_action").is_some(), "v2/v3/v4 remote cache requires scope and unknown_action");
    }
    cached.policy.validate().map_err(anyhow::Error::msg)?;
    Ok(Some(cached))
}

pub fn load_remote_policy(cfg: &Config, storage: &Storage) -> Result<dlp_agent::remote::RemotePolicy> {
    match cached_remote_policy(storage)? {
        Some(cached) => Ok(cached.policy),
        None => { cfg.remote.validate().map_err(anyhow::Error::msg)?; Ok(cfg.remote.clone()) }
    }
}

fn accept_remote_policy(bytes: &[u8], previous: Option<&CachedRemotePolicy>) -> Result<CachedRemotePolicy> {
    #[derive(Deserialize)]
    struct Response {
        #[serde(deserialize_with = "deserialize_required_remote_policy")]
        policy: dlp_agent::remote::RemotePolicy,
        version: String,
    }
    anyhow::ensure!(bytes.len() <= 65536, "remote policy response exceeds size limit");
    let response: Response = serde_json::from_slice(bytes).context("invalid remote policy response")?;
    response.policy.validate().map_err(anyhow::Error::msg)?;
    anyhow::ensure!(!response.version.starts_with('0') && response.version.len() <= 19 &&
        !response.version.is_empty() && response.version.bytes().all(|b| b.is_ascii_digit()),
        "remote policy version must be canonical positive decimal");
    let version: u64 = response.version.parse().context("invalid remote policy version")?;
    anyhow::ensure!(version <= i64::MAX as u64, "remote policy version exceeds server range");
    anyhow::ensure!(version != 0, "remote policy version cannot be zero");
    if let Some(old) = previous {
        anyhow::ensure!(version >= old.version, "remote policy rollback rejected");
        // Old agents may cache inert Off projections. On upgrade the complete
        // policy arrives at the same version. Only omitted/projected fields
        // may differ; enabled policies always require a newer version.
        let legacy_off_projection = matches!(old.schema, 1 | 2 | 3)
            && old.policy.mode.is_off() && response.policy.mode.is_off()
            && old.policy.trigger == dlp_agent::remote::ActivationTrigger::RunningHost
            && {
                let mut projected = response.policy.clone();
                projected.trigger = dlp_agent::remote::ActivationTrigger::RunningHost;
                if old.schema < 3 {
                    projected.admission = dlp_agent::remote::AdmissionMode::DenyConfiguredTools;
                }
                if old.schema == 1 {
                    projected.scope = dlp_agent::remote::RemoteScope::SelectedDirectories;
                    projected.unknown_action = dlp_agent::remote::UnknownAction::Block;
                }
                projected == old.policy
            };
        anyhow::ensure!(version != old.version || response.policy == old.policy || legacy_off_projection,
            "remote policy content changed without a new version");
    }
    Ok(CachedRemotePolicy { schema: 4, version, policy: response.policy })
}

/// Publish only after durable persistence. Network faults preserve the validated
/// cache; a malformed local cache is surfaced to the remote worker without
/// stopping unrelated endpoint protection or resetting the remote mode to Off.
pub fn sync_remote_policy(cfg: &Config, storage: &Storage) -> Result<dlp_agent::remote::RemotePolicy> {
    let previous = cached_remote_policy(storage)?;
    let fetched = (|| -> Result<CachedRemotePolicy> {
        use std::io::Read;
        let (identity_pem, ca_pem) = storage.load_identity()?;
        let client = client::checkin_client(&ca_pem, &identity_pem)?;
        let resp = client.get(cfg.remote_policy_url()).query(&[("contract", "4")]).send().context("remote-policy request failed")?;
        anyhow::ensure!(resp.status().is_success(), "remote-policy refused [{}]", resp.status());
        let mut bytes = Vec::new(); resp.take(65537).read_to_end(&mut bytes)?;
        let accepted = accept_remote_policy(&bytes, previous.as_ref())?;
        storage.store_remote_policy(&serde_json::to_vec(&accepted)?)?;
        Ok(accepted)
    })();
    match fetched {
        Ok(value) => Ok(value.policy),
        Err(e) => {
            tracing::warn!(error = %e, "remote policy sync failed; retaining validated offline policy");
            match previous {
                Some(value) => Ok(value.policy),
                None => { cfg.remote.validate().map_err(anyhow::Error::msg)?; Ok(cfg.remote.clone()) }
            }
        }
    }
}
