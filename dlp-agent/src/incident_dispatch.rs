//! A bounded metadata-only handoff. The driver reply loop never performs network
//! or filesystem I/O for audit delivery. The consumer persists the existing wire
//! body before the separate sender can release it.
use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, atomic::{AtomicBool, AtomicU64, Ordering}};
use std::time::Duration;
const MAX_ENTRIES: usize = 1000;
const MAX_BYTES: usize = 32 * 1024 * 1024;
struct Queue<T> { bodies: VecDeque<(T, usize)>, bytes: usize }
struct Shared<T> { queue: Mutex<Queue<T>>, wake: Condvar, dropped: AtomicU64 }
pub struct Dispatcher<T = String> { shared: Arc<Shared<T>> }
impl<T> Clone for Dispatcher<T> {
    fn clone(&self) -> Self { Self { shared: self.shared.clone() } }
}
impl<T: Send + 'static> Dispatcher<T> {
    pub fn start(stop: Arc<AtomicBool>, mut persist: impl FnMut(T) + Send + 'static) -> std::io::Result<Self> {
        let dispatcher = Self { shared: Arc::new(Shared { queue: Mutex::new(Queue { bodies: VecDeque::new(), bytes: 0 }), wake: Condvar::new(), dropped: AtomicU64::new(0) }) };
        let s = dispatcher.shared.clone();
        std::thread::Builder::new().name("dlp-incident-spool".into()).spawn(move || {
            crate::background::lower_priority();
            loop {
                let body = {
                    let mut q = s.queue.lock().unwrap_or_else(|p| p.into_inner());
                    while q.bodies.is_empty() {
                        if stop.load(Ordering::Relaxed) { return; }
                        q = s.wake.wait_timeout(q, Duration::from_millis(250)).unwrap_or_else(|p| p.into_inner()).0;
                    }
                    let (body, bytes) = q.bodies.pop_front().unwrap();
                    q.bytes -= bytes;
                    body
                };
                persist(body);
            }
        })?;
        Ok(dispatcher)
    }
    pub fn send(&self, body: T, bytes: usize) -> bool {
        let mut q = self.shared.queue.lock().unwrap_or_else(|p| p.into_inner());
        if bytes > MAX_BYTES {
            self.shared.dropped.fetch_add(1, Ordering::Relaxed);
            tracing::error!(bytes, "incident exceeds bounded handoff; audit delivery lost");
            return false;
        }
        let mut dropped = 0;
        while q.bodies.len() >= MAX_ENTRIES || q.bytes + bytes > MAX_BYTES {
            if let Some((_, old_bytes)) = q.bodies.pop_front() { q.bytes -= old_bytes; dropped += 1; }
        }
        if dropped != 0 {
            self.shared.dropped.fetch_add(dropped, Ordering::Relaxed);
            tracing::error!(dropped, "incident handoff full; oldest undelivered audit records dropped");
        }
        q.bytes += bytes;
        q.bodies.push_back((body, bytes));
        drop(q);
        self.shared.wake.notify_one();
        true
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blocked_consumer_does_not_stall_sender_and_stop_drains_metadata() {
        let stop = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let d = Dispatcher::start(stop.clone(), move |body| {
            if body == "first" { entered_tx.send(()).unwrap(); release_rx.recv().unwrap(); }
            done_tx.send(body).unwrap();
        }).unwrap();
        assert!(d.send(String::from("first"), 5));
        // The real worker deliberately runs at background priority. CPU-heavy
        // parallel builds can delay its first schedule; that is not queue lock
        // contention. Test forward progress while the consumer is held instead
        // of imposing a wall-clock performance budget on the test machine.
        entered_rx.recv_timeout(Duration::from_secs(15)).unwrap();
        let (sent_tx, sent_rx) = std::sync::mpsc::channel();
        let sender = std::thread::spawn(move || {
            let _ = sent_tx.send(d.send(String::from("second"), 6));
        });
        let sent_while_consumer_blocked = sent_rx.recv_timeout(Duration::from_secs(15));
        stop.store(true, Ordering::Relaxed);
        release_tx.send(()).unwrap();
        assert!(sent_while_consumer_blocked.unwrap());
        sender.join().unwrap();
        assert_eq!(done_rx.recv_timeout(Duration::from_secs(15)).unwrap(), "first");
        assert_eq!(done_rx.recv_timeout(Duration::from_secs(15)).unwrap(), "second");
    }
    #[test]
    fn bounded_handoff_counts_drops() {
        let d = Dispatcher { shared: Arc::new(Shared { queue: Mutex::new(Queue { bodies: VecDeque::new(), bytes: 0 }), wake: Condvar::new(), dropped: AtomicU64::new(0) }) };
        for i in 0..=MAX_ENTRIES { let body = i.to_string(); let size = body.len(); assert!(d.send(body, size)); }
        let q = d.shared.queue.lock().unwrap();
        assert_eq!(q.bodies.len(), MAX_ENTRIES);
        assert_eq!(q.bodies.front().unwrap().0, "1");
        assert!(q.bytes <= MAX_BYTES);
        assert_eq!(d.shared.dropped.load(Ordering::Relaxed), 1);
    }
}
