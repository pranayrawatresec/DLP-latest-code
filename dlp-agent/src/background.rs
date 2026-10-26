//! Scheduling only. Deferring estate discovery never disables read enforcement,
//! the creation watcher, or the on-demand classifier.
use std::sync::{OnceLock, atomic::{AtomicBool, Ordering}};
use std::time::{Duration, Instant};
static DISCOVERY_AFTER: OnceLock<Instant> = OnceLock::new();
pub fn defer_startup_discovery() {
    let _ = DISCOVERY_AFTER.set(Instant::now() + Duration::from_secs(45));
}
pub fn wait_for_discovery(stop: &AtomicBool) -> bool {
    while DISCOVERY_AFTER.get().is_some_and(|deadline| Instant::now() < *deadline) {
        if stop.load(Ordering::Relaxed) { return false; }
        std::thread::sleep(Duration::from_millis(250));
    }
    !stop.load(Ordering::Relaxed)
}
pub fn lower_priority() {
    #[cfg(windows)]
    unsafe {
        use windows::Win32::System::Threading::{GetCurrentThread, SetThreadPriority, THREAD_PRIORITY_BELOW_NORMAL};
        if let Err(e) = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL) {
            tracing::warn!(error = %e, "background priority could not be reduced");
        }
    }
}
