//! Bounded inline inspection for synchronous read up-calls.
//!
//! The driver waits `DLP_REPLY_TIMEOUT_MS` (500 ms) for a read verdict and then
//! applies the read-deny fail mode, which ALLOWS when `fail_block` is off; eight
//! consecutive timeouts also open its circuit breaker, after which every
//! untrusted read gets the fail mode without being asked about. Fingerprinting a
//! multi-megabyte text takes seconds on a slow PC, so a large sensitive file was
//! readable by an untrusted tool on its first opens (VM, 2026-12-02: a 3.5 MB
//! copy of a protected document was read in full three times by PowerShell
//! before the first deny, and a tailed 3.6 MB log kept the breaker tripping).
//!
//! Content above [`INLINE_MAX_BYTES`] is therefore scored on a helper thread.
//! A verdict ready within the caller's deadline is used as usual. Otherwise the
//! caller answers PENDING: the driver denies that one open and caches nothing,
//! and a live reply keeps its breaker closed. The helper keeps working, so the
//! next open of the same bytes gets the real verdict from this table (and from
//! the whole-file cache through `on_done`).
//!
//! At most [`MAX_RUNNING`] helpers run at once. When all are busy a new large
//! read is answered PENDING without starting work: a flood of big files costs
//! untrusted readers availability, never protection.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Instant;

use sha2::{Digest, Sha256};

use super::{Bundle, Verdict};

/// Content up to this size is scored inline: well under the reply budget even
/// on a slow PC.
pub const INLINE_MAX_BYTES: usize = 64 * 1024;
/// Time from receiving the up-call to answering it, leaving margin under the
/// driver's 500 ms reply timeout for the rest of the decision and the reply.
pub const BUDGET: std::time::Duration = std::time::Duration::from_millis(300);
/// Helper threads scoring at the same time.
pub const MAX_RUNNING: usize = 2;
/// Finished results kept for the next open of the same bytes.
const MAX_DONE: usize = 256;

pub enum Bounded {
    /// The verdict for exactly these bytes.
    Ready(Verdict),
    /// Not known yet: deny this open without caching anything.
    Pending,
}

/// Identical bytes under different extensions can use different extractors.
type Key = ([u8; 32], String);

#[derive(Default)]
struct Job {
    result: Mutex<Option<Verdict>>,
    done: Condvar,
}

#[derive(Default)]
struct Table {
    bundle: Option<Arc<Bundle>>,
    jobs: HashMap<Key, Arc<Job>>,
    order: VecDeque<Key>,
}

static TABLE: Mutex<Option<Table>> = Mutex::new(None);
static RUNNING: AtomicUsize = AtomicUsize::new(0);

struct RunningSlot;
impl Drop for RunningSlot {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, Ordering::AcqRel);
    }
}

fn key_for(content: &[u8], filename: &str) -> Key {
    let digest: [u8; 32] = Sha256::digest(content).into();
    let ext = std::path::Path::new(filename).extension().unwrap_or_default().to_string_lossy().to_ascii_lowercase();
    (digest, ext)
}

/// The verdict for `content` if it can be had by `deadline`; otherwise
/// [`Bounded::Pending`] while (capacity permitting) a helper finishes it.
/// `on_done` runs on the helper with the finished verdict, also when the caller
/// has already answered PENDING.
pub fn verdict_within(
    content: &[u8],
    filename: &str,
    bundle: &Arc<Bundle>,
    deadline: Instant,
    on_done: impl FnOnce(&Verdict) + Send + 'static,
) -> Bounded {
    let key = key_for(content, filename);
    let job = {
        let mut guard = TABLE.lock().unwrap_or_else(|p| p.into_inner());
        let table = guard.get_or_insert_with(Table::default);
        if !table.bundle.as_ref().is_some_and(|b| Arc::ptr_eq(b, bundle)) {
            *table = Table { bundle: Some(bundle.clone()), ..Table::default() };
        }
        if let Some(job) = table.jobs.get(&key) {
            job.clone()
        } else {
            if RUNNING.load(Ordering::Acquire) >= MAX_RUNNING {
                return Bounded::Pending;
            }
            RUNNING.fetch_add(1, Ordering::AcqRel);
            let slot = RunningSlot;
            let job = Arc::new(Job::default());
            let (worker_job, bytes, name, b) = (job.clone(), content.to_vec(), filename.to_owned(), bundle.clone());
            let spawned = std::thread::Builder::new().name("dlp-read-inspect".into()).spawn(move || {
                let _slot = slot;
                let verdict = super::verdict_bytes(&bytes, &name, &b);
                drop(bytes);
                on_done(&verdict);
                *worker_job.result.lock().unwrap_or_else(|p| p.into_inner()) = Some(verdict);
                worker_job.done.notify_all();
            });
            if spawned.is_err() {
                // The closure (and its slot) was dropped with the error.
                return Bounded::Pending;
            }
            table.jobs.insert(key.clone(), job.clone());
            table.order.push_back(key);
            while table.order.len() > MAX_DONE {
                if let Some(old) = table.order.pop_front() {
                    table.jobs.remove(&old);
                }
            }
            job
        }
    };

    let result = job.result.lock().unwrap_or_else(|p| p.into_inner());
    let wait = deadline.saturating_duration_since(Instant::now());
    let (result, _) = job.done.wait_timeout_while(result, wait, |r| r.is_none())
        .unwrap_or_else(|p| p.into_inner());
    match result.as_ref() {
        Some(verdict) => {
            let mut verdict = verdict.clone();
            verdict.file_name = filename.to_owned();
            Bounded::Ready(verdict)
        }
        None => Bounded::Pending,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn fixture() -> Arc<Bundle> {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../dlp-management-server/test/fixtures/bundle-sample");
        Arc::new(Bundle::load(&std::fs::read(dir.join("sample.bundle")).unwrap(),
            &std::fs::read(dir.join("ca-cert.pem")).unwrap()).unwrap())
    }

    // One test so the process-wide table and helper count are not shared
    // between concurrently running tests.
    #[test]
    fn pending_then_ready_and_same_verdict_as_inline() {
        let bundle = fixture();
        let text = "The convoy departed at dawn and reached the ridge by noon. ".repeat(40_000);
        let inline = super::super::verdict_bytes(text.as_bytes(), "a.txt", &bundle);

        // A deadline already passed: PENDING now, the helper still finishes.
        let (tx, rx) = std::sync::mpsc::channel();
        let first = verdict_within(text.as_bytes(), "a.txt", &bundle, Instant::now(), move |v| {
            let _ = tx.send(v.file_sha256.clone());
        });
        assert!(matches!(first, Bounded::Pending));
        let done_sha = rx.recv_timeout(Duration::from_secs(60)).expect("helper finished");
        assert_eq!(done_sha, inline.file_sha256);

        // The next open of the same bytes is answered from the table at once,
        // under the caller's file name.
        match verdict_within(text.as_bytes(), "b.txt", &bundle, Instant::now(), |_| panic!("no new work")) {
            Bounded::Ready(v) => {
                assert_eq!(v.file_name, "b.txt");
                assert_eq!(v.file_sha256, inline.file_sha256);
                assert_eq!(v.idm.len(), inline.idm.len());
                assert_eq!(v.edm, inline.edm);
                assert_eq!(v.extraction, inline.extraction);
            }
            Bounded::Pending => panic!("finished result must be reused"),
        }

        // A generous deadline waits for a fresh helper and returns its verdict.
        let other = format!("{text} tail");
        match verdict_within(other.as_bytes(), "c.txt", &bundle, Instant::now() + Duration::from_secs(60), |_| {}) {
            Bounded::Ready(v) => assert_eq!(v.file_sha256, super::super::verdict_bytes(other.as_bytes(), "c.txt", &bundle).file_sha256),
            Bounded::Pending => panic!("a long deadline must see the result"),
        }

        // Capacity: with every helper slot taken, new content gets PENDING
        // without starting work.
        RUNNING.fetch_add(MAX_RUNNING, Ordering::AcqRel);
        let busy = verdict_within(b"fresh bytes never seen", "d.txt", &bundle, Instant::now() + Duration::from_secs(5), |_| panic!("no work when busy"));
        RUNNING.fetch_sub(MAX_RUNNING, Ordering::AcqRel);
        assert!(matches!(busy, Bounded::Pending));
    }
}
