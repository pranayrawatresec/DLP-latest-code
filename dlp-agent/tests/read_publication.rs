//! One isolated process exercises real publishers against a rejecting driver
//! observer. Other integration binaries keep their default unbound behavior.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use dlp_agent::livebundle::{LiveBundle, Refresh};
use dlp_agent::ml::{
    cache::{CachedVerdict, VerdictCache},
    queue,
};
use dlp_agent::{mlpolicy, readstate, storage::Storage};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/livebundle")
        .join(name)
}

#[test]
fn refusal_preserves_publishers_and_cache_population_is_distinct_from_semantics() {
    let root = std::env::temp_dir().join(format!(
        "dlp-publication-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir(&root).unwrap();
    let state = root.join("state");
    let storage = Storage::new(state.clone());
    storage
        .store_index_bundle(&std::fs::read(fixture("v1.bundle")).unwrap())
        .unwrap();
    let live = LiveBundle::open(&state, &fixture("ca-cert.pem"), "publication-test");
    let bravo = std::fs::read_to_string(fixture("bravo.txt")).unwrap();
    let detects_bravo = || {
        dlp_agent::detect::verdict_text(&bravo, &live.current().unwrap())
            .idm
            .iter()
            .any(|hit| hit.title == "Fixture Plan Bravo")
    };
    assert!(!detects_bravo());

    let cache = Arc::new(VerdictCache::open(&root.join("cache"), 16).unwrap());
    let replacement = Arc::new(VerdictCache::open(&root.join("replacement"), 16).unwrap());
    queue::try_set_verdict_cache(Some(cache.clone())).unwrap();
    let prior = mlpolicy::active();
    let mut candidate = prior.clone();
    candidate.enabled = true;
    candidate.labels.push(mlpolicy::MlLabelRule {
        id: "FIN".into(),
        min_confidence: None,
    });
    let verdict = CachedVerdict {
        model_version: "test-model".into(),
        label_id: "FIN".into(),
        label_index: 1,
        confidence: 0.99,
        chunks: 1,
        tokens: 32,
        truncated: false,
        classified_at: 1,
    };
    let first = VerdictCache::key_for(b"first document");
    let second = VerdictCache::key_for(b"second document");
    cache.put(first, verdict.clone()).unwrap();

    let semantic_denied = Arc::new(AtomicBool::new(true));
    let result_denied = Arc::new(AtomicBool::new(true));
    let phases = Arc::new(Mutex::new(Vec::new()));
    let (semantic, result, recorded) = (
        semantic_denied.clone(),
        result_denied.clone(),
        phases.clone(),
    );
    let binding = readstate::bind(Arc::new(move |phase, policy| {
        recorded.lock().unwrap().push((phase, policy));
        anyhow::ensure!(
            phase != 1
                || !(if policy {
                    semantic.load(Ordering::Acquire)
                } else {
                    result.load(Ordering::Acquire)
                }),
            "driver rejected publication"
        );
        Ok(())
    }));

    assert!(mlpolicy::try_set_active(candidate.clone()).is_err());
    assert_eq!(mlpolicy::active(), prior);
    assert!(queue::try_set_verdict_cache(Some(replacement.clone())).is_err());
    assert!(Arc::ptr_eq(&queue::verdict_cache().unwrap(), &cache));
    let before_bytes = cache.stats().bytes_on_disk;
    assert!(cache.put(second, verdict.clone()).is_err());
    assert!(cache.get(&second, "test-model").is_none());
    assert_eq!(cache.get(&first, "test-model"), Some(verdict.clone()));
    assert_eq!(
        cache.stats().bytes_on_disk,
        before_bytes,
        "refused result was not persisted"
    );

    storage
        .store_index_bundle(&std::fs::read(fixture("v2.bundle")).unwrap())
        .unwrap();
    assert_eq!(live.refresh(), Refresh::Deferred);
    assert_eq!(live.version(), Some(1));
    assert!(
        !detects_bravo(),
        "refused bundle cannot change actual classification"
    );
    assert!(
        phases.lock().unwrap().iter().all(|(phase, _)| *phase == 1),
        "rejected BEGIN has no END and no protocol escape"
    );

    // An immutable stream pins its terminal verdict in the driver. Populating
    // a different content hash must still work while semantics remain frozen.
    result_denied.store(false, Ordering::Release);
    cache.put(second, verdict.clone()).unwrap();
    assert_eq!(cache.get(&second, "test-model"), Some(verdict.clone()));
    assert_eq!(cache.get(&first, "test-model"), Some(verdict));
    assert!(mlpolicy::try_set_active(candidate.clone()).is_err());
    assert_eq!(mlpolicy::active(), prior);

    semantic_denied.store(false, Ordering::Release);
    assert_eq!(
        live.refresh(),
        Refresh::Loaded {
            from: Some(1),
            to: 2
        },
        "the same deferred disk candidate must be retried"
    );
    assert!(detects_bravo());
    phases.lock().unwrap().clear();
    {
        let _transaction = readstate::begin(true).unwrap();
        mlpolicy::try_set_active(candidate.clone()).unwrap();
        queue::try_set_verdict_cache(Some(replacement.clone())).unwrap();
    }
    assert_eq!(mlpolicy::active(), candidate);
    assert!(Arc::ptr_eq(&queue::verdict_cache().unwrap(), &replacement));
    assert_eq!(*phases.lock().unwrap(), vec![(1, true), (2, true)]);
    queue::try_set_verdict_cache(None).unwrap();
    drop(binding);
    assert!(
        mlpolicy::try_set_active(prior).is_err(),
        "disconnection cannot authorize changes"
    );

    drop(cache);
    drop(replacement);
    drop(live);
    let resolved = root.canonicalize().unwrap();
    assert!(resolved.starts_with(std::env::temp_dir().canonicalize().unwrap()));
    assert!(resolved
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("dlp-publication-"));
    std::fs::remove_dir_all(resolved).unwrap();
}
