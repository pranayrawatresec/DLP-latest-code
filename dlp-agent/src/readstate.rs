//! Bracket changes to read classification before publishing their result.
//! The scanner owns the binding; detaching waits for an active publication.
use anyhow::{ensure, Result};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard};
type Observer = Arc<dyn Fn(u32, bool) -> Result<()> + Send + Sync>;
struct Changes {
    serial: Mutex<()>,
    observer: RwLock<Option<Observer>>,
    required: AtomicBool,
    failed: AtomicBool,
}
impl Changes {
    const fn new() -> Self {
        Self {
            serial: Mutex::new(()),
            observer: RwLock::new(None),
            required: AtomicBool::new(false),
            failed: AtomicBool::new(false),
        }
    }
}
static CHANGES: Changes = Changes::new();
// Nested setters belong to the outer policy transaction. They must not send a
// second BEGIN or release the kernel's publication barrier prematurely.
thread_local! { static ACTIVE: Cell<(usize, usize, bool)> = const { Cell::new((0, 0, false)) }; }
pub struct Binding<'a> {
    changes: &'a Changes,
}
pub struct Publication<'a> {
    _serial: Option<MutexGuard<'a, ()>>,
    observer: Option<RwLockReadGuard<'a, Option<Observer>>>,
    changes: &'a Changes,
    policy: bool,
}
impl Changes {
    fn bind(&self, observer: Observer) -> Binding<'_> {
        let mut current = self.observer.write().unwrap_or_else(|p| p.into_inner());
        self.required.store(true, Ordering::Release);
        self.failed.store(false, Ordering::Release);
        *current = Some(observer);
        Binding { changes: self }
    }
    fn begin(&self, policy: bool) -> Result<Publication<'_>> {
        let owner = self as *const Self as usize;
        let (active, depth, outer_policy) = ACTIVE.with(Cell::get);
        if depth != 0 {
            ensure!(
                active == owner && (!policy || outer_policy),
                "invalid nested classification publication"
            );
            ACTIVE.with(|state| state.set((owner, depth + 1, outer_policy)));
            return Ok(Publication {
                _serial: None,
                observer: None,
                changes: self,
                policy,
            });
        }
        let serial = self.serial.lock().unwrap_or_else(|p| p.into_inner());
        let observer = self.observer.read().unwrap_or_else(|p| p.into_inner());
        ensure!(
            !self.failed.load(Ordering::Acquire),
            "classification publication acknowledgement was lost; reconnect required"
        );
        if let Some(callback) = observer.as_ref() {
            callback(1, policy)?;
        } else {
            ensure!(
                !self.required.load(Ordering::Acquire),
                "classification scanner is disconnected; retaining active state"
            );
        }
        ACTIVE.with(|state| state.set((owner, 1, policy)));
        Ok(Publication {
            _serial: Some(serial),
            observer: Some(observer),
            changes: self,
            policy,
        })
    }
}
impl Drop for Publication<'_> {
    fn drop(&mut self) {
        ACTIVE.with(|state| {
            let (owner, depth, policy) = state.get();
            state.set(if depth > 1 {
                (owner, depth - 1, policy)
            } else {
                (0, 0, false)
            });
        });
        if let Some(observer) = self.observer.as_ref() {
            if let Some(callback) = observer.as_ref() {
                if let Err(error) = callback(2, self.policy) {
                    self.changes.failed.store(true, Ordering::Release);
                    tracing::error!(error=%error, "classification publication END failed; further changes frozen until scanner reconnect");
                }
            }
        }
    }
}
impl Drop for Binding<'_> {
    fn drop(&mut self) {
        *self
            .changes
            .observer
            .write()
            .unwrap_or_else(|p| p.into_inner()) = None;
    }
}
pub fn bind(observer: Observer) -> Binding<'static> {
    CHANGES.bind(observer)
}
pub fn begin(policy: bool) -> Result<Publication<'static>> {
    CHANGES.begin(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invalidation_brackets_publication_and_survives_unwinding() {
        let changes = Changes::new();
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = events.clone();
        let binding = changes.bind(Arc::new(move |phase, policy| {
            captured.lock().unwrap().push((phase, policy));
            Ok(())
        }));
        {
            let _publication = changes.begin(false).unwrap();
            assert_eq!(*events.lock().unwrap(), vec![(1, false)]);
            events.lock().unwrap().push((0, false)); // cache mutation
        }
        assert_eq!(
            *events.lock().unwrap(),
            vec![(1, false), (0, false), (2, false)]
        );
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _publication = changes.begin(true).unwrap();
            panic!("simulated failed publication");
        }));
        assert_eq!(&events.lock().unwrap()[3..], &[(1, true), (2, true)]);
        drop(binding);
        let count = events.lock().unwrap().len();
        assert!(
            changes.begin(false).is_err(),
            "a previously bound scanner cannot silently publish while disconnected"
        );
        assert_eq!(
            events.lock().unwrap().len(),
            count,
            "closed scanner binding is never called"
        );
    }
    #[test]
    fn rejected_begin_preserves_state_and_sends_no_end() {
        let changes = Changes::new();
        let phases = Arc::new(Mutex::new(Vec::new()));
        let seen = phases.clone();
        let _binding = changes.bind(Arc::new(move |phase, _| {
            seen.lock().unwrap().push(phase);
            anyhow::bail!("immutable lease busy")
        }));
        let mut value = 7;
        if let Ok(_publication) = changes.begin(true) {
            value = 9;
        }
        assert_eq!(value, 7);
        assert_eq!(*phases.lock().unwrap(), vec![1]);
    }
    #[test]
    fn nested_policy_transition_has_one_kernel_barrier() {
        let changes = Changes::new();
        let phases = Arc::new(Mutex::new(Vec::new()));
        let seen = phases.clone();
        let _binding = changes.bind(Arc::new(move |phase, policy| {
            seen.lock().unwrap().push((phase, policy));
            Ok(())
        }));
        {
            let _outer = changes.begin(true).unwrap();
            {
                let _model = changes.begin(true).unwrap();
                let _cache = changes.begin(false).unwrap();
            }
            assert_eq!(*phases.lock().unwrap(), vec![(1, true)]);
        }
        assert_eq!(*phases.lock().unwrap(), vec![(1, true), (2, true)]);
    }
    #[test]
    fn failed_end_freezes_changes_and_initial_unbound_mode_is_unchanged() {
        let changes = Changes::new();
        drop(changes.begin(true).unwrap());
        let binding = changes.bind(Arc::new(|phase, _| {
            ensure!(phase == 1, "lost END");
            Ok(())
        }));
        drop(changes.begin(false).unwrap());
        assert!(changes.begin(false).is_err());
        drop(binding);
        assert!(changes.begin(true).is_err());
        let _binding = changes.bind(Arc::new(|_, _| Ok(())));
        drop(changes.begin(true).unwrap());
    }
}
