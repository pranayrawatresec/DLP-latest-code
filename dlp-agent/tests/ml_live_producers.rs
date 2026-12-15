//! LIVE PRODUCER CHECK — the real at-rest walker and the real at-creation
//! watcher, driving the real ONNX model, on a real directory tree.
//!
//! `ml_walk.rs` exercises the walker with a fake sink and `ml_pipeline_e2e.rs`
//! exercises the queue → engine → cache path with hand-fed bytes. Neither runs
//! the actual `walk::run` loop or the actual `ReadDirectoryChangesW` watcher
//! against the model. This file does, and answers two questions:
//!
//!   A. AT REST   — files that already exist when discovery starts are found by
//!                  the walker, classified by the model, and land in the cache
//!                  under the key the read path computes.
//!   B. ON THE FLY — a file that is CREATED, MOVED IN (rename), COPIED IN or
//!                  REWRITTEN inside a watched scope is noticed by the watcher
//!                  after it settles, classified, and cached — with the walker
//!                  stopped, so the credit is the watcher's alone.
//!
//! Machinery (a `.dll`, a file under `node_modules`) must be skipped, not
//! classified.
//!
//! Opt-in (slow, writes a scratch tree beside the crate, Windows only):
//!
//!   set DLP_ML_STRICT=1
//!   cargo test --test ml_live_producers -- --ignored --nocapture

#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dlp_agent::ml::{self, engine, queue, MlConfig, VerdictCache};
use dlp_agent::ml::filter::FilterConfig;
use dlp_agent::ml::walk::{self, WalkConfig, Walker};
use dlp_agent::ml::watch::{self, CreationWatcher, QueueSink, WatchConfig};
use dlp_agent::mlpolicy::{self, MlLabelRule, MlPolicy};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf()
}

fn load_engine() {
    let config = MlConfig::under(&repo_root().join("Document_classification"));
    let strict = std::env::var("DLP_ML_STRICT").is_ok_and(|v| v == "1");
    if !config.artifacts_present() || config.dylib.is_none() {
        assert!(!strict, "DLP_ML_STRICT=1 but the model or onnxruntime.dll is not staged");
        panic!("model artifacts / runtime not staged under Document_classification");
    }
    let e = engine::load(&config).expect("engine must load");
    engine::set_active(e);
}

/// Every label live at a 0.0 floor: this test is about whether the producers
/// RUN the model, not about which labels an admin would pick.
fn live_policy() -> MlPolicy {
    MlPolicy {
        enabled: true,
        min_confidence: 0.0,
        labels: ml::LABELS
            .iter()
            .map(|l| MlLabelRule { id: l.id.to_string(), min_confidence: Some(0.0) })
            .collect(),
        ..MlPolicy::default()
    }
}

/// The key the kernel read path would compute for this file today.
fn key_of(path: &Path) -> ml::CacheKey {
    let (bytes, _) = ml::read_prefix_for_hashing(path).expect("read for hashing");
    VerdictCache::key_for(&bytes)
}

fn wait_cached(cache: &VerdictCache, path: &Path, timeout: Duration) -> Option<(ml::CachedVerdict, Duration)> {
    let key = key_of(path);
    let version = queue::model_version_for_cache();
    let t0 = Instant::now();
    while t0.elapsed() < timeout {
        if let Some(v) = cache.get(&key, &version) {
            return Some((v, t0.elapsed()));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

fn is_cached(cache: &VerdictCache, path: &Path) -> bool {
    cache.get(&key_of(path), &queue::model_version_for_cache()).is_some()
}

/// A unique document (distinct bytes ⇒ distinct cache key) on a defence topic.
fn unique_doc(tag: &str) -> String {
    format!(
        "Weapons Integration Trial Report — {tag}\n\n\
         The integration trial validated the seeker head, warhead fuzing chain and \
         launcher interface of the surface-to-surface missile against the qualification \
         specification. Range safety parameters, propellant grain inspection results and \
         the arming sequence interlocks were verified across six live firings. Two \
         anomalies in the inertial navigation alignment were closed by software patch. \
         Recommend clearance for limited series production subject to environmental \
         qualification of the canister seals.\n"
    )
}

#[test]
#[ignore = "live, slow: run with --ignored --nocapture"]
fn walker_at_rest_and_watcher_on_the_fly_both_run_the_model() {
    load_engine();
    mlpolicy::set_active(live_policy());

    let root = repo_root().join(format!("ml-live-scratch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let state = root.join("state");
    let rest = root.join("rest");
    let live = root.join("live");
    let outside = root.join("outside");
    for d in [&state, &rest, &live, &outside, &rest.join("node_modules")] {
        std::fs::create_dir_all(d).unwrap();
    }

    let cache = Arc::new(VerdictCache::open(&state, 10_000).expect("open cache"));
    queue::set_verdict_cache(Some(cache.clone()));
    queue::start(cache.clone(), 64, None);

    // ------------------------------------------------------------ A. AT REST
    let samples = repo_root().join("samples");
    let mut rest_docs: Vec<PathBuf> = Vec::new();
    for name in [
        "unregistered_reactor.txt",
        "hotreload_kestrel_order.txt",
        "lunch_menu.txt",
        "OperationHimalayanShield_OPORD.pdf",
    ] {
        let dst = rest.join(name);
        std::fs::copy(samples.join(name), &dst).expect("copy sample");
        rest_docs.push(dst);
    }
    let nested = rest.join("deep").join("er");
    std::fs::create_dir_all(&nested).unwrap();
    let dst = nested.join("mission_para.txt");
    std::fs::copy(samples.join("paras").join("mission_para.txt"), &dst).unwrap();
    rest_docs.push(dst);
    // Machinery that must NOT be classified.
    let junk_dll = rest.join("helper.dll");
    std::fs::write(&junk_dll, unique_doc("dll-bytes")).unwrap();
    let junk_nm = rest.join("node_modules").join("readme.txt");
    std::fs::write(&junk_nm, unique_doc("node-modules")).unwrap();

    let mut wcfg = WalkConfig::new(&state, vec![rest.clone()]);
    wcfg.files_per_minute = 6_000;
    wcfg.burst = 100;
    wcfg.rescan_interval_secs = 3_600;
    let walker = Arc::new(Walker::new(wcfg, cache.clone(), Arc::new(QueueSink)));
    let walk_stop = Arc::new(AtomicBool::new(false));
    let t_walk = Instant::now();
    let walk_handle = walk::spawn(walker.clone(), walk_stop.clone()).expect("spawn walker");

    let deadline = Instant::now() + Duration::from_secs(120);
    while walker.stats().snapshot().sweeps_completed == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(queue::drain_for_test(Duration::from_secs(180)), "queue did not drain");
    walk_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    walk_handle.join().unwrap();

    println!("\n=== A. AT REST (walker) — sweep took {:.1}s ===", t_walk.elapsed().as_secs_f64());
    println!("walker stats: {:?}", walker.stats().snapshot());
    let mut rest_ok = 0;
    for p in &rest_docs {
        match cache.get(&key_of(p), &queue::model_version_for_cache()) {
            Some(v) => {
                rest_ok += 1;
                println!("  CLASSIFIED  {:<40} -> {} {:.3} ({} chunks)",
                    p.file_name().unwrap().to_string_lossy(), v.label_id, v.confidence, v.chunks);
            }
            None => println!("  NOT CACHED  {}", p.file_name().unwrap().to_string_lossy()),
        }
    }
    let dll_cached = is_cached(&cache, &junk_dll);
    let nm_cached = is_cached(&cache, &junk_nm);
    println!("  machinery skipped: helper.dll={} node_modules/readme.txt={}", !dll_cached, !nm_cached);

    // ------------------------------------------------------- B. ON THE FLY
    let mut vcfg = WatchConfig::default();
    vcfg.scopes = vec![live.clone()];
    vcfg.settle_ms = 1_000;
    vcfg.settle_timeout_ms = 10_000;
    vcfg.filter = FilterConfig::with_state_dir(&state);
    let watcher = Arc::new(CreationWatcher::new(vcfg, cache.clone(), Arc::new(QueueSink)));
    let watch_stop = Arc::new(AtomicBool::new(false));
    let watch_handles = watch::spawn(watcher.clone(), watch_stop.clone());
    std::thread::sleep(Duration::from_millis(1_500)); // let ReadDirectoryChangesW arm

    // 1. created in place
    let created = live.join("new_report.txt");
    std::fs::write(&created, unique_doc("created")).unwrap();
    // 2. moved in from an unwatched folder (same volume ⇒ a rename)
    let staged = outside.join("moved_report.txt");
    std::fs::write(&staged, unique_doc("moved")).unwrap();
    let moved = live.join("moved_report.txt");
    std::fs::rename(&staged, &moved).unwrap();
    // 3. copied into a NEW sub-folder
    let src = outside.join("copied_report.txt");
    std::fs::write(&src, unique_doc("copied")).unwrap();
    std::fs::create_dir_all(live.join("incoming")).unwrap();
    let copied = live.join("incoming").join("copied_report.txt");
    std::fs::copy(&src, &copied).unwrap();
    // 4. a real-format document copied in
    let pdf = live.join("opord_copy.pdf");
    std::fs::copy(samples.join("OperationHimalayanShield_OPORD.pdf"), &pdf).unwrap();
    // 5. junk created in scope
    let live_junk = live.join("cache.dll");
    std::fs::write(&live_junk, unique_doc("live-dll")).unwrap();

    println!("\n=== B. ON THE FLY (watcher only; walker stopped) ===");
    let mut fly_ok = 0;
    for (what, p) in [("created", &created), ("moved in", &moved), ("copied in", &copied), ("pdf copied in", &pdf)] {
        match wait_cached(&cache, p, Duration::from_secs(60)) {
            Some((v, dt)) => {
                fly_ok += 1;
                println!("  CLASSIFIED  {:<14} -> {} {:.3}  cached {:.1}s after the write",
                    what, v.label_id, v.confidence, dt.as_secs_f64());
            }
            None => println!("  NOT CACHED  {what} (60 s)"),
        }
    }

    // 6. an existing file REWRITTEN: new bytes ⇒ new key ⇒ classified again
    std::fs::write(&created, unique_doc("created-then-edited")).unwrap();
    let edited = wait_cached(&cache, &created, Duration::from_secs(60));
    match &edited {
        Some((v, dt)) => {
            fly_ok += 1;
            println!("  CLASSIFIED  {:<14} -> {} {:.3}  cached {:.1}s after the write",
                "edited", v.label_id, v.confidence, dt.as_secs_f64());
        }
        None => println!("  NOT CACHED  edited (60 s)"),
    }
    std::thread::sleep(Duration::from_secs(3));
    let live_junk_cached = is_cached(&cache, &live_junk);
    println!("  machinery skipped: cache.dll={}", !live_junk_cached);
    println!("watcher stats: {:?}", watcher.stats().snapshot());
    println!("queue stats:   {:?}", queue::stats());
    println!("cache stats:   {:?}", cache.stats());

    watch_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    // Nudge the blocking ReadDirectoryChangesW so the scope thread sees the flag.
    let _ = std::fs::write(live.join("zz_stop.tmp"), b"x");
    for h in watch_handles {
        let _ = h.join();
    }
    queue::stop_worker();
    queue::set_verdict_cache(None);
    drop(cache);
    // DLP_ML_LIVE_KEEP=1 keeps the tree (files + state dir with the verdict
    // cache) so `dlp-agent ml-lookup` can be pointed at it afterwards.
    if std::env::var("DLP_ML_LIVE_KEEP").is_ok_and(|v| v == "1") {
        println!("
kept scratch tree: {}", root.display());
    } else {
        let _ = std::fs::remove_dir_all(&root);
    }

    assert_eq!(rest_ok, rest_docs.len(), "every at-rest document must be classified by the walker");
    assert!(!dll_cached && !nm_cached, "walker must skip machinery");
    assert_eq!(fly_ok, 5, "every on-the-fly change must be classified by the watcher");
    assert!(!live_junk_cached, "watcher must skip machinery");
}
