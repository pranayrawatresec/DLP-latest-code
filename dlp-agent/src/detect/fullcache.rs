//! Off-path whole-file fingerprint results, keyed by exact bytes and bundle
//! generation. Only metadata is retained; extracted text is never cached.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use super::{Bundle, Verdict};
use crate::ml::CacheKey;
static BUNDLE: RwLock<Option<(u64, Arc<Bundle>)>> = RwLock::new(None);
const MAX_ENTRIES: usize = 4096;
const MAX_BYTES: usize = 32 * 1024 * 1024;
type Key = (CacheKey, String);
struct Entry { generation: u64, verdict: Verdict, used: u64, bytes: usize }
#[derive(Default)]
struct Results { entries: HashMap<Key, Entry>, clock: u64, bytes: usize }
impl Results {
    fn insert(&mut self, key: Key, generation: u64, mut verdict: Verdict) {
        // Only fingerprint metadata is retained; current ML/policy is reapplied.
        verdict.ml = None;
        let bytes = serde_json::to_vec(&verdict).map(|v| v.len().saturating_mul(2) + 512).unwrap_or(MAX_BYTES + 1);
        if bytes > MAX_BYTES { return; }
        if let Some(old) = self.entries.remove(&key) { self.bytes -= old.bytes; }
        while self.entries.len() >= MAX_ENTRIES || self.bytes + bytes > MAX_BYTES {
            let Some(oldest) = self.entries.iter().min_by_key(|(_, e)| e.used).map(|(k, _)| k.clone()) else { break; };
            if let Some(old) = self.entries.remove(&oldest) { self.bytes -= old.bytes; }
        }
        self.clock = self.clock.wrapping_add(1);
        self.bytes += bytes;
        self.entries.insert(key, Entry { generation, verdict, used: self.clock, bytes });
    }
    fn lookup(&mut self, key: &Key, generation: u64, filename: &str) -> Option<Verdict> {
        let e = self.entries.get_mut(key)?;
        if e.generation != generation { return None; }
        self.clock = self.clock.wrapping_add(1);
        e.used = self.clock;
        let mut verdict = e.verdict.clone();
        verdict.file_name = filename.to_owned();
        Some(verdict)
    }
}
fn key_for(key: CacheKey, filename: &str) -> Key {
    // Identical bytes under different extensions can use different extractors.
    (key, std::path::Path::new(filename).extension().unwrap_or_default().to_string_lossy().to_ascii_lowercase())
}
static RESULTS: std::sync::OnceLock<Mutex<Results>> = std::sync::OnceLock::new();
fn results() -> &'static Mutex<Results> { RESULTS.get_or_init(|| Mutex::new(Results::default())) }
pub fn set_bundle(generation: u64, bundle: Option<Arc<Bundle>>) {
    let mut current = BUNDLE.write().unwrap_or_else(|p| p.into_inner());
    if current.as_ref().zip(bundle.as_ref()).is_some_and(|((g, old), new)|
        *g == generation && Arc::ptr_eq(old, new)) { return; }
    *current = bundle.map(|b| (generation, b));
    *results().lock().unwrap_or_else(|p| p.into_inner()) = Results::default();
}
/// Cache a complete inline inspection under the bundle that produced it.
/// Unsupported results remain UNKNOWN; this never authorizes a read itself.
pub fn store(key: CacheKey, filename: &str, bundle: &Bundle, verdict: &Verdict) {
    if !matches!(&verdict.extraction, super::Extraction::Ok { .. } | super::Extraction::Incomplete { .. }) &&
        !matches!(&verdict.extraction, super::Extraction::Unreadable { reason } if reason == "unsupported-format") {
        return; // transient parser failures must remain retryable
    }
    let current = BUNDLE.read().unwrap_or_else(|p| p.into_inner());
    let Some((generation, active)) = current.as_ref() else { return; };
    if !std::ptr::eq(active.as_ref(), bundle) { return; }
    results().lock().unwrap_or_else(|p| p.into_inner()).insert(key_for(key, filename), *generation, verdict.clone());
}
pub fn classify(bytes: &[u8], filename: &str, complete: bool) {
    if !complete { return; }
    let snapshot = BUNDLE.read().unwrap_or_else(|p| p.into_inner()).clone();
    let Some((_, bundle)) = snapshot else { return; };
    let verdict = super::verdict_bytes(bytes, filename, &bundle);
    store(crate::ml::VerdictCache::key_for(bytes), filename, &bundle, &verdict);
}
pub fn lookup(key: CacheKey, filename: &str) -> Option<Verdict> {
    let current = BUNDLE.read().unwrap_or_else(|p| p.into_inner());
    let generation = current.as_ref()?.0;
    results().lock().unwrap_or_else(|p| p.into_inner()).lookup(&key_for(key, filename), generation, filename)
}

/// Fingerprint healing also runs when ML is disabled. The callback sends only
/// an expected digest and a path; bounded whole-file I/O runs on this worker.
pub fn request(key: CacheKey, path: std::path::PathBuf, filename: String) {
    use std::sync::mpsc::{sync_channel, SyncSender};
    type Job = (CacheKey, std::path::PathBuf, String);
    static WORKER: std::sync::OnceLock<SyncSender<Job>> = std::sync::OnceLock::new();
    static PENDING: std::sync::OnceLock<Mutex<std::collections::HashSet<Key>>> = std::sync::OnceLock::new();
    let pending = PENDING.get_or_init(|| Mutex::new(Default::default()));
    let job_key = key_for(key, &filename);
    {
        let mut jobs = pending.lock().unwrap_or_else(|p| p.into_inner());
        if jobs.len() >= 64 || !jobs.insert(job_key.clone()) { return; }
    }
    let worker = WORKER.get_or_init(|| {
        let (tx, rx) = sync_channel::<Job>(64);
        std::thread::Builder::new().name("dlp-full-fingerprints".into()).spawn(move || {
            crate::background::lower_priority();
            for (key, path, name) in rx {
                // Shared read: files held open for write (SQLite, logs) must still
                // reach the cache; the digest check below rejects torn bytes.
                if let Ok((bytes, true)) = super::streams::read_shared(&path, 64 * 1024 * 1024) {
                    if crate::ml::VerdictCache::key_for(&bytes) == key { classify(&bytes, &name, true); }
                }
                pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&key_for(key, &name));
            }
        }).expect("fingerprint worker");
        tx
    });
    if worker.try_send((key, path, filename)).is_err() {
        pending.lock().unwrap_or_else(|p| p.into_inner()).remove(&job_key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn unknown() -> Verdict {
        Verdict { file_name: "x.dat".into(), file_sha256: "00".into(), extraction: super::super::Extraction::Unreadable { reason: "unsupported-format".into() }, idm: vec![], edm: vec![], ml: None }
    }
    #[test]
    fn eviction_keeps_recent_entries_unknown_and_generation() {
        let mut c = Results::default();
        let hot = key_for(CacheKey::from_bytes([255; 32]), "x.dat");
        c.insert(hot.clone(), 7, unknown());
        for i in 0..MAX_ENTRIES {
            assert!(matches!(c.lookup(&hot, 7, "x.dat").unwrap().extraction, super::super::Extraction::Unreadable { .. }));
            let mut digest = [0; 32]; digest[..8].copy_from_slice(&(i as u64).to_le_bytes());
            c.insert(key_for(CacheKey::from_bytes(digest), "x.dat"), 7, unknown());
        }
        assert_eq!(c.entries.len(), MAX_ENTRIES);
        assert!(c.lookup(&hot, 7, "x.dat").is_some());
        assert!(c.lookup(&hot, 8, "x.dat").is_none());
        assert!(c.lookup(&key_for(hot.0, "x.pdf"), 7, "x.pdf").is_none());
        assert!(c.bytes <= MAX_BYTES);
    }
}
