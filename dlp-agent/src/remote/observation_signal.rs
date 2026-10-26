//! Coalesced wake-up hints. SCM callbacks do no inventory or driver I/O; the
//! coordinator must enumerate current state rather than trust event ordering.
use std::sync::atomic::{AtomicBool, Ordering};
static REFRESH: AtomicBool = AtomicBool::new(false);

pub fn request_refresh() {
    REFRESH.store(true, Ordering::Release);
}
pub fn take_refresh() -> bool {
    REFRESH.swap(false, Ordering::AcqRel)
}
