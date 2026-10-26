//! Full AEAD authentication off the filesystem callback. Receipts identify
//! exact ciphertext bytes and their KEK, never a filename or a prefix.
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock, RwLock};
use super::Keyring;
use sha2::{Digest, Sha256};

#[derive(Default)]
struct State { epoch: u64, ring: Option<Keyring>, fingerprint: Option<[u8; 32]> }
static KEYS: RwLock<State> = RwLock::new(State { epoch: 0, ring: None, fingerprint: None });
static RECEIPTS: OnceLock<Mutex<HashMap<[u8; 32], (u64, String)>>> = OnceLock::new();
fn receipts() -> &'static Mutex<HashMap<[u8; 32], (u64, String)>> {
    RECEIPTS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn set_keyring(ring: Option<Keyring>) {
    let fingerprint = ring.as_ref().map(Keyring::fingerprint);
    let mut state = KEYS.write().unwrap_or_else(|p| p.into_inner());
    if state.fingerprint == fingerprint { return; }
    state.epoch = state.epoch.wrapping_add(1);
    state.fingerprint = fingerprint;
    state.ring = ring;
    receipts().lock().unwrap_or_else(|p| p.into_inner()).clear();
}

pub fn key_id(bytes: &[u8]) -> Option<String> {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    key_id_for_digest(&digest)
}

/// A receipt for a driver-supplied WHOLE ciphertext digest can prove a large
/// envelope without treating its inline prefix as authenticated ciphertext.
pub fn key_id_for_digest(digest: &[u8; 32]) -> Option<String> {
    let state = KEYS.read().unwrap_or_else(|p| p.into_inner());
    let records = receipts().lock().unwrap_or_else(|p| p.into_inner());
    records.get(digest).filter(|(epoch, key)| *epoch == state.epoch
        && state.ring.as_ref().is_some_and(|ring| ring.lookup(key).is_ok())).map(|(_, key)| key.clone())
}

pub fn is_active(key: &str) -> bool {
    KEYS.read().unwrap_or_else(|p| p.into_inner()).ring.as_ref()
        .is_some_and(|ring| ring.active_key_id() == key && ring.lookup(key).is_ok())
}

/// Only complete successful authentication creates a receipt. Plaintext is
/// immediately zeroized; cache persistence never contains keys or content.
pub fn authenticate(bytes: &[u8]) -> bool {
    let (epoch, ring) = {
        let state = KEYS.read().unwrap_or_else(|p| p.into_inner());
        (state.epoch, state.ring.clone())
    };
    let Some(ring) = ring else { return false; };
    let Ok((header, plaintext)) = super::envelope::open(bytes, &ring) else { return false; };
    let _plaintext = zeroize::Zeroizing::new(plaintext);
    let digest = Sha256::digest(bytes).into();
    let state = KEYS.read().unwrap_or_else(|p| p.into_inner());
    if state.epoch != epoch { return false; }
    let mut records = receipts().lock().unwrap_or_else(|p| p.into_inner());
    if records.len() >= 4096 { records.clear(); }
    records.insert(digest, (epoch, header.key_id));
    true
}

pub fn request(bytes: &[u8]) {
    if bytes.len() > 4 * 1024 * 1024 { return; } // callback input is bounded
    static WORKER: OnceLock<std::sync::mpsc::SyncSender<Vec<u8>>> = OnceLock::new();
    let sender = WORKER.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(4);
        std::thread::Builder::new().name("dlp-envelope-auth".into()).spawn(move || {
            for bytes in rx { let _ = authenticate(&bytes); }
        }).expect("envelope validation worker");
        tx
    });
    let _ = sender.try_send(bytes.to_vec());
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receipts_require_full_authentication_and_live_keys() {
        let mut ring = Keyring::new("test/v1");
        ring.insert(super::super::Kek::new("test/v1", [7; 32]));
        let ciphertext = super::super::envelope::seal(b"sensitive test data", "file.txt",
            ring.active().unwrap(), "test-agent", 1).unwrap();
        set_keyring(Some(ring.clone()));
        assert!(key_id(&ciphertext).is_none());
        assert!(!authenticate(b"DLPEsensitive plaintext"));
        assert!(authenticate(&ciphertext));
        assert_eq!(key_id(&ciphertext).as_deref(), Some("test/v1"));
        let whole: [u8; 32] = Sha256::digest(&ciphertext).into();
        let prefix: [u8; 32] = Sha256::digest(&ciphertext[..ciphertext.len() - 1]).into();
        assert_eq!(key_id_for_digest(&whole).as_deref(), Some("test/v1"));
        assert!(key_id_for_digest(&prefix).is_none());
        let mut tampered = ciphertext.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(!authenticate(&tampered));
        assert!(key_id(&tampered).is_none());
        assert!(!authenticate(&ciphertext[..ciphertext.len() - 1]));
        ring.destroy("test/v1");
        set_keyring(Some(ring));
        assert!(key_id(&ciphertext).is_none());
        assert!(!authenticate(&ciphertext));
        set_keyring(None);
    }
}
