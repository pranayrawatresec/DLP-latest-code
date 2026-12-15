//! Live ownership of the service's bounded ML discovery producers.
//!
//! Policy refresh and mount changes replace one producer generation at a time.
//! The old generation is cancelled and joined before its successor is created:
//! there is never a second walker spending another rate-limit budget or writing
//! the same checkpoint. Reads in progress finish before replacement; the service
//! resync and enforcement threads never wait for those joins.

use crate::config::Config;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

static CONFIG: RwLock<Option<(u64, Config)>> = RwLock::new(None);

/// Cap all-files notification threads on hosts with thousands of mounted volumes.
/// Remaining scopes retain periodic walking and on-demand read classification.
pub const MAX_WATCH_SCOPES: usize = 32;

enum ScopeAuthority {
    // Standalone walker/guard callers retain their existing behavior.
    Unmanaged,
    Unavailable,
    Known {
        scopes: Vec<PathBuf>,
        volume_ids: Vec<String>,
    },
}

static SCOPE_AUTHORITY: RwLock<ScopeAuthority> = RwLock::new(ScopeAuthority::Unmanaged);

/// A retained old walker must not re-arm coverage after inventory has failed or
/// a new estate was selected while its last I/O was still finishing.
#[cfg(test)]
fn scope_is_current(scopes: &[PathBuf], volume_ids: &[String]) -> bool {
    authority_covers(
        &SCOPE_AUTHORITY.read().unwrap_or_else(|e| e.into_inner()),
        scopes,
        volume_ids,
    )
}

fn authority_covers(authority: &ScopeAuthority, scopes: &[PathBuf], volume_ids: &[String]) -> bool {
    match authority {
        ScopeAuthority::Unmanaged => true,
        ScopeAuthority::Unavailable => false,
        ScopeAuthority::Known {
            scopes: current,
            volume_ids: ids,
        } => current == scopes && ids == volume_ids,
    }
}

/// Publish while holding the authority read lock. Otherwise a policy update
/// could revoke authority between checking it and writing `true` to the legacy
/// interlock, allowing an old sweep to re-arm readiness after invalidation.
pub fn publish_coverage(scopes: &[PathBuf], volume_ids: &[String], covered: bool) -> bool {
    let authority = SCOPE_AUTHORITY.read().unwrap_or_else(|e| e.into_inner());
    let current = covered && authority_covers(&authority, scopes, volume_ids);
    crate::detect::decide::set_sweep_completed(current);
    current
}

/// Restore verified persisted coverage immediately at boot, without waiting for
/// the discovery backoff or starting any producers. A service caller supplies
/// its publication revision; stale policy snapshots cannot authorize coverage.
/// Standalone guard/helper processes have no discovery owner and retain their
/// previous persisted-completion behavior.
pub fn restore_persisted_coverage(
    cfg: &Config,
    revision: Option<u64>,
    scopes: &[PathBuf],
    volume_ids: &[String],
    covered: bool,
) -> bool {
    let current = CONFIG.read().unwrap_or_else(|e| e.into_inner());
    match current.as_ref() {
        Some((latest, snapshot)) if revision == Some(*latest) && same_intent(snapshot, cfg) => {
            if covered {
                set_scope_authority(Some((scopes.to_vec(), volume_ids.to_vec())));
            }
            publish_coverage(scopes, volume_ids, covered)
        }
        None if revision.is_none() => publish_coverage(scopes, volume_ids, covered),
        _ => false,
    }
}

fn set_scope_authority(scopes: Option<(Vec<PathBuf>, Vec<String>)>) {
    let mut authority = SCOPE_AUTHORITY.write().unwrap_or_else(|e| e.into_inner());
    *authority = match scopes {
        Some((scopes, volume_ids)) => ScopeAuthority::Known { scopes, volume_ids },
        None => ScopeAuthority::Unavailable,
    };
    if matches!(*authority, ScopeAuthority::Unavailable) {
        crate::detect::decide::set_sweep_completed(false);
    }
}

/// Called on every service policy refresh, including when ML becomes inert.
pub fn publish_config(cfg: &Config) -> u64 {
    let mut current = CONFIG.write().unwrap_or_else(|e| e.into_inner());
    let changed = current
        .as_ref()
        .is_none_or(|(_, previous)| !same_intent(previous, cfg));
    let revision = current
        .as_ref()
        .map_or(0, |(revision, _)| *revision)
        .saturating_add(u64::from(changed));
    if changed {
        // Immediately revoke old sweep authority. Waiting for the 30-second
        // mount refresh would let a just-finishing old walker re-arm coverage.
        set_scope_authority(None);
    }
    *current = Some((revision, cfg.clone()));
    revision
}

fn same_intent(a: &Config, b: &Config) -> bool {
    a.remote == b.remote
        && a.remote_policy_error == b.remote_policy_error
        && a.kguard.watch_paths == b.kguard.watch_paths
        && a.ml.scopes == b.ml.scopes
        && a.ml.enabled == b.ml.enabled
        && a.ml.model_path == b.ml.model_path
        && Plan::new(a, vec![], vec![]) == Plan::new(b, vec![], vec![])
}

#[cfg(windows)]
fn authorize_snapshot(revision: u64, plan: &Plan) -> bool {
    // Hold the publication read lock until authority is installed. A config
    // update can then only precede this check or invalidate what we just wrote.
    let current = CONFIG.read().unwrap_or_else(|e| e.into_inner());
    if !current
        .as_ref()
        .is_some_and(|(latest, _)| *latest == revision)
    {
        return false;
    }
    set_scope_authority(Some((plan.scopes.clone(), plan.volume_ids.clone())));
    true
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Plan {
    scopes: Vec<PathBuf>,
    volume_ids: Vec<String>,
    priorities: Vec<PathBuf>,
    state_dir: PathBuf,
    model_dir: Option<PathBuf>,
    model_version: String,
    max_file_bytes: u64,
    watch: bool,
    walk: bool,
    source_files: bool,
    files_per_minute: u32,
    interval_hours: u64,
}

impl Plan {
    fn watch_limit(&self) -> usize {
        if self.volume_ids.is_empty() {
            usize::MAX
        } else {
            MAX_WATCH_SCOPES
        }
    }
    fn new(cfg: &Config, scopes: Vec<PathBuf>, volume_ids: Vec<String>) -> Self {
        Self {
            scopes,
            volume_ids,
            priorities: cfg.ml_priority_scopes(),
            state_dir: cfg.state_dir.clone(),
            model_dir: cfg.ml.model_path.parent().map(PathBuf::from),
            model_version: super::queue::model_version_for_cache(),
            max_file_bytes: cfg.ml.max_file_bytes,
            watch: cfg.ml.watch_enabled,
            walk: cfg.ml.walk_enabled,
            source_files: cfg.ml.walk_scan_source_files,
            files_per_minute: cfg.ml.walk_files_per_minute,
            interval_hours: cfg.ml.walk_interval_hours,
        }
    }

    fn restore_coverage(&self) {
        let covered = super::walk::load_completion(&self.state_dir).is_some_and(|c| {
            c.covers_model(&self.model_version)
                && c.covers_scopes(&self.scopes)
                && c.covers_volumes(&self.volume_ids)
        });
        publish_coverage(&self.scopes, &self.volume_ids, covered);
    }
}

#[cfg(windows)]
mod service {
    use super::*;
    use anyhow::{Context, Result};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    // Independent of central policy polling: a newly mounted volume must not
    // wait for the console to change a policy version to receive discovery.
    const REFRESH_SECONDS: u64 = 30;

    fn exclude_guid_alias(
        filter: &mut super::super::filter::FilterConfig,
        path: &std::path::Path,
    ) -> Result<()> {
        use std::path::{Component, Prefix};
        let network = matches!(path.components().next(), Some(Component::Prefix(p))
            if matches!(p.kind(), Prefix::UNC(..) | Prefix::VerbatimUNC(..)));
        if !network {
            let guid = crate::remote::platform::volume_guid_path(path)
                .context("resolving ML discovery exclusion identity")?;
            filter.exclude_prefix(&guid);
        }
        Ok(())
    }

    struct Generation {
        plan: Plan,
        stop: Arc<AtomicBool>,
        watcher: Arc<super::super::watch::CreationWatcher>,
        watches: HashMap<PathBuf, JoinHandle<()>>,
        walker: Option<JoinHandle<()>>,
    }

    impl Generation {
        fn start(plan: Plan) -> Result<Self> {
            let mut filter = super::super::filter::FilterConfig::with_state_dir(&plan.state_dir);
            filter.max_file_bytes = plan.max_file_bytes;
            // Document tier for BOTH proactive producers, not just the walker.
            // A watcher that admits every extractor-readable extension turns
            // each app's config/journal rewrite (`.json`, `.log`, `.xml`) into
            // an inference job; on a 2-core endpoint that held one core at ~97%
            // indefinitely. Source/config files are still classified when they
            // are actually read on an exfil channel (on-demand path).
            if !plan.source_files {
                filter.extensions = super::super::filter::DOCUMENT_EXTENSIONS;
            }
            // A folder-mounted volume is discovered by GUID to avoid pruning it
            // beneath its parent volume. Keep self/model exclusions valid under
            // that alias, or the agent could classify its own verdict writes.
            if !plan.volume_ids.is_empty() {
                exclude_guid_alias(&mut filter, &plan.state_dir)?;
            }
            if let Some(dir) = &plan.model_dir {
                filter.exclude_prefix(dir);
                if !plan.volume_ids.is_empty() {
                    exclude_guid_alias(&mut filter, dir)?;
                }
            }
            let watcher = Arc::new(
                super::super::watch::CreationWatcher::with_shared_queue(
                    super::super::watch::WatchConfig {
                        scopes: plan.scopes.clone(),
                        filter: filter.clone(),
                        ..Default::default()
                    },
                )
                .context("ML discovery needs the live verdict cache")?,
            );
            let mut generation = Self {
                plan,
                stop: Arc::new(AtomicBool::new(false)),
                watcher,
                watches: HashMap::new(),
                walker: None,
            };
            if generation.plan.walk {
                let p = &generation.plan;
                let mut cfg = super::super::walk::WalkConfig::new(&p.state_dir, p.scopes.clone());
                cfg.priority_scopes = p.priorities.clone();
                cfg.volume_ids = p.volume_ids.clone();
                cfg.filter = filter;
                cfg.files_per_minute = p.files_per_minute;
                if p.interval_hours > 0 {
                    cfg.rescan_interval_secs = p.interval_hours.saturating_mul(3_600);
                }
                let walker = Arc::new(
                    super::super::walk::Walker::with_shared_queue(cfg)
                        .context("ML discovery needs the live verdict cache")?
                        .with_sweep_flags(generation.watcher.sweep_flags()),
                );
                let stop = generation.stop.clone();
                generation.walker = Some(
                    thread::Builder::new()
                        .name("ml-walk".into())
                        .spawn(move || super::super::walk::run(walker, stop))
                        .context("starting ML discovery walker")?,
                );
            }
            generation.refresh_watches();
            tracing::info!(
                scopes = generation.plan.scopes.len(),
                priority_scopes = generation.plan.priorities.len(),
                "ML discovery generation started; bounded queue and rate limit retained"
            );
            if generation.plan.watch && generation.plan.scopes.len() > generation.plan.watch_limit()
            {
                tracing::warn!(scopes = generation.plan.scopes.len(), watcher_limit = MAX_WATCH_SCOPES,
                    "ML notification scope limit reached; remaining scopes use periodic and on-demand discovery");
            }
            Ok(generation)
        }

        fn refresh_watches(&mut self) {
            if !self.plan.watch {
                return;
            }
            // A missing/offline root only retries its own watcher. It must not
            // repeatedly restart the walker and starve every healthy volume.
            let finished: Vec<_> = self
                .watches
                .iter()
                .filter(|(_, h)| h.is_finished())
                .map(|(root, _)| root.clone())
                .collect();
            for root in finished {
                if self
                    .watches
                    .remove(&root)
                    .is_some_and(|h| h.join().is_err())
                {
                    tracing::warn!("ML discovery watcher panicked; will restart it");
                }
            }
            for scope in &self.plan.scopes {
                if self.watches.len() >= self.plan.watch_limit() {
                    break;
                }
                if self.watches.contains_key(scope) {
                    continue;
                }
                let root = scope.clone();
                let watcher = self.watcher.clone();
                let stop = self.stop.clone();
                match thread::Builder::new()
                    .name("ml-watch".into())
                    .spawn(move || super::super::watch::run_scope(&watcher, &root, &stop))
                {
                    Ok(h) => {
                        self.watches.insert(scope.clone(), h);
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "ML discovery: watcher spawn failed; will retry")
                    }
                }
            }
        }

        fn walker_failed(&self) -> bool {
            self.plan.walk && self.walker.as_ref().is_none_or(JoinHandle::is_finished)
        }
    }

    impl Drop for Generation {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            for (_, h) in self.watches.drain() {
                if h.join().is_err() {
                    tracing::warn!("ML discovery watcher panicked");
                }
            }
            if let Some(h) = self.walker.take() {
                if h.join().is_err() {
                    tracing::warn!("ML discovery walker panicked");
                }
            }
        }
    }

    pub fn run(stop: Arc<AtomicBool>) {
        crate::background::lower_priority();
        // Preserve the existing boot backoff. No synchronous boot-time estate scan.
        if !crate::background::wait_for_discovery(&stop) {
            return;
        }
        let mut current: Option<Generation> = None;
        while !stop.load(Ordering::Relaxed) {
            let cfg = CONFIG.read().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some((revision, cfg)) = cfg {
                if cfg.ml.enabled
                    && !crate::mlpolicy::active().is_inert()
                    && super::super::active().is_some()
                {
                    match cfg.ml_discovery_inventory() {
                        Ok((scopes, volume_ids)) => {
                            let plan = Plan::new(&cfg, scopes, volume_ids);
                            if current
                                .as_ref()
                                .is_none_or(|g| g.plan != plan || g.walker_failed())
                            {
                                set_scope_authority(None);
                                drop(current.take());
                                if stop.load(Ordering::Relaxed) {
                                    break;
                                }
                                if !authorize_snapshot(revision, &plan) {
                                    continue;
                                }
                                plan.restore_coverage();
                                match Generation::start(plan) {
                                    Ok(g) => current = Some(g),
                                    Err(e) => {
                                        tracing::warn!(error = %e, "ML discovery could not start; will retry")
                                    }
                                }
                            } else if let Some(g) = current.as_mut() {
                                if !authorize_snapshot(revision, &plan) {
                                    continue;
                                }
                                plan.restore_coverage();
                                g.refresh_watches();
                            }
                        }
                        Err(e) => {
                            // Preserve the last working producers on transient
                            // inventory failures; never call a partial estate complete.
                            set_scope_authority(None);
                            tracing::warn!(error = %e, "ML scope inventory incomplete; retaining prior discovery");
                        }
                    }
                } else {
                    set_scope_authority(None);
                    drop(current.take());
                }
            }
            for _ in 0..REFRESH_SECONDS * 4 {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                thread::sleep(Duration::from_millis(250));
            }
        }
        set_scope_authority(None);
        drop(current);
    }
}

#[cfg(windows)]
pub use service::run;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn policy_publication_immediately_revokes_old_scope_and_stale_inventory() {
        let mut cfg: Config = toml::from_str(
            r#"
server_url = "https://localhost:8443"
ca_cert_path = "C:\\DLP\\ca.pem"
state_dir = "C:\\DLP\\state"
"#,
        )
        .unwrap();
        let plan = Plan::new(&cfg, vec![PathBuf::from(r"C:\")], vec!["volume-a".into()]);
        assert!(restore_persisted_coverage(&cfg, None, &plan.scopes, &plan.volume_ids, true),
            "standalone guard/helper restores existing verified completion without a discovery owner");
        publish_config(&cfg);
        let revision = CONFIG.read().unwrap().as_ref().unwrap().0;
        assert!(!scope_is_current(&plan.scopes, &plan.volume_ids));
        assert!(
            restore_persisted_coverage(&cfg, Some(revision), &plan.scopes, &plan.volume_ids, true),
            "Off boot restores persisted coverage before any supervisor or boot-delay wait runs"
        );
        assert!(authorize_snapshot(revision, &plan));
        assert!(scope_is_current(&plan.scopes, &plan.volume_ids));
        let old_cfg = cfg.clone();
        cfg.remote.scope = crate::remote::RemoteScope::AllSupportedFiles;
        publish_config(&cfg);
        assert!(
            !scope_is_current(&plan.scopes, &plan.volume_ids),
            "old walker cannot re-arm during refresh interval"
        );
        assert!(
            !authorize_snapshot(revision, &plan),
            "inventory begun before publication cannot restore old authority"
        );
        assert!(
            !restore_persisted_coverage(
                &old_cfg,
                Some(revision),
                &plan.scopes,
                &plan.volume_ids,
                true
            ),
            "a stale boot/restoration caller cannot restore coverage after policy publication"
        );
        let current_revision = CONFIG.read().unwrap().as_ref().unwrap().0;
        publish_config(&cfg);
        assert_eq!(
            CONFIG.read().unwrap().as_ref().unwrap().0,
            current_revision,
            "unchanged periodic publication must not churn producer generations"
        );
        let new_plan = Plan::new(&cfg, plan.scopes.clone(), vec!["volume-b".into()]);
        assert!(
            !restore_persisted_coverage(
                &cfg,
                Some(current_revision),
                &new_plan.scopes,
                &new_plan.volume_ids,
                false
            ),
            "missing or mismatched persisted completion must not authorize boot coverage"
        );
        assert!(!scope_is_current(&new_plan.scopes, &new_plan.volume_ids));
        assert!(authorize_snapshot(current_revision, &new_plan));
        assert!(
            !scope_is_current(&plan.scopes, &plan.volume_ids),
            "same path on another disk is not the old estate"
        );
        *CONFIG.write().unwrap() = None;
        *SCOPE_AUTHORITY.write().unwrap() = ScopeAuthority::Unmanaged;
    }

    #[test]
    fn scope_and_rate_changes_replace_generation_but_unrelated_config_does_not() {
        let mut cfg: Config = toml::from_str(
            r#"
server_url = "https://localhost:8443"
ca_cert_path = "C:\\DLP\\ca.pem"
state_dir = "C:\\DLP\\state"
"#,
        )
        .unwrap();
        let scopes = vec![PathBuf::from(r"C:\")];
        let a = Plan::new(&cfg, scopes.clone(), vec![]);
        assert_eq!(
            a.watch_limit(),
            usize::MAX,
            "legacy Off/selected discovery retains its watcher behavior"
        );
        let all_volumes = Plan::new(&cfg, scopes.clone(), vec!["volume-a".into()]);
        assert_eq!(all_volumes.watch_limit(), MAX_WATCH_SCOPES);
        cfg.checkin_interval_seconds += 1;
        assert_eq!(a, Plan::new(&cfg, scopes.clone(), vec![]));
        cfg.ml.walk_files_per_minute += 1;
        assert_ne!(a, Plan::new(&cfg, scopes.clone(), vec![]));
        cfg.ml.walk_files_per_minute -= 1;
        assert_ne!(
            a,
            Plan::new(
                &cfg,
                vec![PathBuf::from(r"C:\"), PathBuf::from(r"D:\")],
                vec![]
            )
        );
    }
}
