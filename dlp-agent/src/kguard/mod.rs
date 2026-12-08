//! User-mode port client for the DLP filesystem minifilter (`dlpflt.sys`).
//!
//! This is the process the kernel driver talks to over the filter communication
//! port `\DlpFltPort` (SPEC §3). The flow, per message:
//!
//! 1. `FilterGetMessage` blocks until the driver hands us a scan request. As of
//!    wire protocol v2 the driver reads the file IN-KERNEL (it is inside the FS
//!    stack, so no sharing conflict with a process holding the file locked) and
//!    ships the first up-to-4-MiB of content inline after the fixed header. We
//!    NEVER re-open the file in user mode.
//! 2. We score those bytes with `detect::verdict_bytes()` against the cached,
//!    signature-verified index bundle. Content is used only for the fingerprint
//!    math and is NEVER logged.
//! 3. We fuse the two detection signals through `detect::decide` (SPEC §3):
//!    BLOCK if any matched document's `containment >= block_at`, or
//!    `coverage >= coverage_block_at`, or any EDM row hit — OR if the ONNX
//!    document classifier hit a business-function class the admin marked
//!    sensitive. On a WRITE the model RUNS inline (and deposits its answer in
//!    `ml::cache`); on the SYNCHRONOUS read up-call it is only ever CONSULTED —
//!    a content-keyed cache lookup, with a miss handed to the background
//!    classifier and the read decided on fingerprints alone unless the console
//!    opted into `denyUnclassified` (see `detect::decide::read_path_ml` and
//!    `detect::decide::read_path_reply`).
//! 4. `FilterReplyMessage` returns `{allow|block}` to the driver, which
//!    quarantines on BLOCK.
//! 5. On a match we raise an incident, reusing the exact mTLS/offline-queue path
//!    the `usb` channel already uses (a `UsbIncident` through the injected sink).
//!
//! **Skip-self:** the driver records THIS process's PID at connect and passes
//! its own I/O through untouched (SPEC §2.4). `usb-guard` must therefore be the
//! process that connects — do not proxy the connection through another process.
//!
//! **Coexistence with the user-mode sealer (`usb-monitor`):** the monitor runs
//! as a DIFFERENT PID, so its writes are NOT skip-self and the guard scans
//! them. Two user-mode accommodations make the pair safe together (the driver
//! retain their behavior; protocol v3 adds the Bluetooth read reason):
//! * `.dlpenc` envelopes (the `DLPE` magic, `crypto::envelope::MAGIC`) pass
//!   through unscanned on BOTH scan reasons — an envelope is already the
//!   strongest protected state; scanning ciphertext is noise, and quarantining
//!   the sealer's own output would undo the seal.
//! * WRITE scans headed to a whitelisted `action = "encrypt"` device stand
//!   aside per `trustdest::decide_seal` (only while `[usb] enabled = true` —
//!   with the monitor off nobody would seal, so the guard behaves exactly as
//!   before). READ-scan (read-deny) semantics are unchanged in every case.
//!
//! **Verification boundary:** this module COMPILES and is analyzed here. End to
//! end it needs the loaded driver, which requires test-signing + reboot on a
//! test machine — that is the operator's manual test (SPEC §8). Nothing here
//! claims runtime behavior as verified.
//!
//! The wire structs mirror `dlp-minifilter/src/dlpflt.h` byte-for-byte via
//! `#[repr(C)]`; keep them in sync and bump `DLP_MSG_VERSION` on any change.

use crate::config::{Config, KguardConfig, UsbConfig};
use crate::crypto::envelope::MAGIC as DLPENC_MAGIC;
use crate::detect::{self, Bundle, Verdict};
use crate::storage::Storage;
use crate::supervise::SealerHealth;
#[cfg(windows)]
use crate::supervise::snapshot_config;
use crate::trustdest::{decide_seal, EncryptBands, SealDecision};
use crate::usb::{Action, ActionTaken, DeviceIdentity, IncidentKind, UsbIncident};

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};

use anyhow::Result;

/// Wire protocol version — must equal `DLP_MSG_VERSION` in `dlpflt.h`.
/// v2 = content-over-port: the fixed header is followed by `content_length`
/// bytes of file content in the same message buffer.
pub const DLP_MSG_VERSION: u32 = 4;
/// Max path chars carried inline — must equal `DLP_MAX_PATH_CHARS` in `dlpflt.h`.
pub const DLP_MAX_PATH_CHARS: usize = 512;
/// Max bytes of file content that follow the header — must equal
/// `DLP_MAX_CONTENT` in `dlpflt.h` (4 MiB cap). Larger files are truncated to
/// this by the driver, which sets `truncated = 1`.
pub const DLP_MAX_CONTENT: usize = 4 * 1024 * 1024;
/// How often the reader-grant table is recomputed and pushed to the driver. A
/// trusted program that starts and reads a protected file is refused until its
/// grant lands, so this bounds that window. It was 2 s plus a multi-second
/// recompute; with per-process signature memoisation a cycle is cheap, so it is
/// now 500 ms. Must be a multiple of 100 (the sleep granularity).
const READER_PUSH_INTERVAL_MS: u64 = 500;
/// The per-cycle "pushed untrusted-reader PID set" line is logged at INFO at most
/// this often (DEBUG in between).
const READER_PUSH_LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
/// Verdict codes — must equal `DLP_VERDICT_*` in `dlpflt.h`.
pub const DLP_VERDICT_ALLOW: u32 = 0;
pub const DLP_VERDICT_BLOCK: u32 = 1;
pub const DLP_VERDICT_PENDING: u32 = 3;
pub const DLP_VERDICT_STABLE_UNKNOWN: u32 = 4;
pub const DLP_VERDICT_RESCAN: u32 = 5;
/// The agent could not classify this content (e.g. no verified fingerprint bundle
/// is cached yet — the startup blind window). The driver must fail SAFE and cache
/// NOTHING: an un-scored file must never be remembered as clean. Must equal
/// `DLP_VERDICT_NOVERDICT` in `dlpflt.h`.
pub const DLP_VERDICT_NOVERDICT: u32 = 2;

/// Read-deny mode (driver `ExfilReadBlockEnabled` registry value): 0=off,
/// 1=enforce, 2=monitor. In MONITOR the driver classifies and reports would-blocks
/// but ALLOWS (safe-rollout dry run). Must equal `DLP_EXFILREAD_MONITOR` in `dlpflt.h`.
pub const DLP_EXFILREAD_MONITOR: u32 = 2;

/// Scan reason — must equal `DLP_REASON_*` in `dlpflt.h`. This REPURPOSES the
/// formerly-unused `ULONG Reserved` at offset 4. Wire v4 adds 48 bytes of
/// whole-stream identity and requires the matching agent and driver.
///
/// * `WRITE` (0) — legacy write/quarantine scan.
/// * `READ` (1) — read-deny classify scan: an exfil-channel PID is reading a
///   file; on BLOCK the driver denies the read/mapping (read-deny-LLD §3).
pub const DLP_REASON_WRITE: u32 = 0;
pub const DLP_REASON_READ: u32 = 1;
/// Built-in Bluetooth transfer read; independent policy, fail closed on unknown.
pub const DLP_REASON_BLUETOOTH: u32 = 2;
pub const DLP_REASON_READ_CACHED: u32 = 3;
pub const DLP_REASON_REMOTE_READ: u32 = 4;
pub const DLP_REASON_REMOTE_AUDIT: u32 = 5;
pub const DLP_REASON_REMOTE_READ_CACHED: u32 = 6;
pub const DLP_REASON_REMOTE_AUDIT_CACHED: u32 = 7;

fn remote_reason(reason: u32) -> bool {
    matches!(reason, DLP_REASON_REMOTE_READ | DLP_REASON_REMOTE_AUDIT |
        DLP_REASON_REMOTE_READ_CACHED | DLP_REASON_REMOTE_AUDIT_CACHED)
}

fn capture_read_reason(reason: u32) -> bool {
    matches!(reason, dlp_agent::capture::READ_REASON | dlp_agent::capture::CACHED_REASON)
}

fn cached_read_reason(reason: u32) -> bool {
    matches!(reason, DLP_REASON_READ_CACHED | DLP_REASON_REMOTE_READ_CACHED | DLP_REASON_REMOTE_AUDIT_CACHED | dlp_agent::capture::CACHED_REASON)
}

fn classification_reason(reason: u32) -> u32 {
    if cached_read_reason(reason) || remote_reason(reason) || capture_read_reason(reason) { DLP_REASON_READ } else { reason }
}

fn cached_scan_needs_content(reason: u32, identity: Option<(crate::ml::CacheKey, u64)>, filename: &str) -> bool {
    cached_read_reason(reason) && identity.and_then(|(key, _)| detect::fullcache::lookup(key, filename)).is_none()
}

/// Remote UNKNOWN is a scoped driver decision. It must never publish a global
/// PENDING lease just because the independent remote policy is restrictive.
fn unknown_read_reply(reason: u32, deny_unclassified: bool, stable_reads: bool, unsupported: bool) -> Option<u32> {
    // Capture protects documents on screen. A file whose bytes are in no format
    // the extractor reads (DLLs, executables, resources: detected by content,
    // not by name) cannot be a document, so it is out of capture scope rather
    // than "unknown". Without this, a machine-wide capture policy that blocks
    // unclassified reads would deny kernel32.dll and nothing could start.
    // Every other unclassifiable file stays UNKNOWN, so the admin's
    // unclassified-read setting still decides real documents with no verdict.
    if capture_read_reason(reason) {
        if unsupported { Some(DLP_VERDICT_ALLOW) } else { Some(DLP_VERDICT_NOVERDICT) }
    }
    else if remote_reason(reason) { Some(DLP_VERDICT_NOVERDICT) }
    else if classification_reason(reason) != DLP_REASON_READ { None }
    else if deny_unclassified { Some(DLP_VERDICT_PENDING) }
    else if stable_reads && unsupported { Some(DLP_VERDICT_STABLE_UNKNOWN) }
    else { None }
}

fn scan_reply_verdict(reason: u32, block: Option<bool>, reply_override: Option<u32>, deny_unclassified: bool) -> u32 {
    reply_override.unwrap_or_else(|| match block {
        Some(true) => DLP_VERDICT_BLOCK,
        Some(false) => DLP_VERDICT_ALLOW,
        None if remote_reason(reason) || capture_read_reason(reason) => DLP_VERDICT_NOVERDICT,
        None if classification_reason(reason) == DLP_REASON_READ && deny_unclassified => DLP_VERDICT_PENDING,
        None => DLP_VERDICT_NOVERDICT,
    })
}

fn remote_incident_context(incident: &mut UsbIncident, wire_reason: u32, block: Option<bool>) {
    if !remote_reason(wire_reason) { return; }
    incident.channel = "remote".into();
    incident.device.bus_type = "remote".into();
    incident.device.removable = false;
    if block == Some(true) {
        if matches!(wire_reason, DLP_REASON_REMOTE_AUDIT | DLP_REASON_REMOTE_AUDIT_CACHED) {
            incident.action_taken = ActionTaken::Audited;
            incident.note = Some("remote-read-would-block".into());
        } else {
            incident.action_taken = ActionTaken::Blocked;
            incident.note = Some("remote-read-denied".into());
        }
    }
    // Relabel only an actual positive restrictive verdict. An allowed incident
    // must not be presented as a denied read by this channel wrapper.
}

#[cfg(test)]
mod remote_request_tests {
    use super::*;
    #[test]
    fn remote_scan_variants_use_read_fusion_and_validate_metadata_identity() {
        for reason in 0..=DLP_REASON_REMOTE_AUDIT_CACHED {
            let mut r: DlpScanRequest = unsafe { std::mem::zeroed() };
            r.version = DLP_MSG_VERSION; r.reason = reason;
            r.file_size = 10; r.hash_complete = 1;
            if cached_read_reason(reason) { r.truncated = 1; }
            else { r.content_length = 10; }
            assert!(valid_scan_request(&r), "reason {reason}");
            if remote_reason(reason) { assert_eq!(classification_reason(reason), DLP_REASON_READ); }
            if cached_read_reason(reason) { r.hash_complete = 0; assert!(!valid_scan_request(&r)); }
        }
        assert_eq!(classification_reason(DLP_REASON_WRITE), DLP_REASON_WRITE);
        assert_eq!(classification_reason(DLP_REASON_BLUETOOTH), DLP_REASON_BLUETOOTH);
    }

    #[test]
    fn malformed_remote_requests_never_authorize_clean_or_metadata_rescan() {
        let corruptions: &[fn(&mut DlpScanRequest)] = &[
            |r| r.version = DLP_MSG_VERSION - 1,
            |r| r.reason = dlp_agent::capture::CACHED_REASON + 1,
            |r| r.path_length = 1,
            |r| r.path_length = (DLP_MAX_PATH_CHARS * 2 + 2) as u16,
            |r| r.pad = 1,
            |r| r.hash_pad = 1,
            |r| r.hash_complete = 2,
            |r| r.truncated = 2,
            |r| r.content_length = DLP_MAX_CONTENT as u32 + 1,
            |r| r.file_size = 0,
        ];
        for reason in [DLP_REASON_REMOTE_READ, DLP_REASON_REMOTE_AUDIT,
            DLP_REASON_REMOTE_READ_CACHED, DLP_REASON_REMOTE_AUDIT_CACHED] {
            let mut valid: DlpScanRequest = unsafe { std::mem::zeroed() };
            valid.version = DLP_MSG_VERSION; valid.reason = reason;
            valid.file_size = 10; valid.hash_complete = 1;
            if cached_read_reason(reason) { valid.truncated = 1; }
            else { valid.content_length = 10; }
            assert!(valid_scan_request(&valid));
            for corrupt in corruptions {
                let mut invalid = valid;
                corrupt(&mut invalid);
                assert!(!valid_scan_request(&invalid));
                // Invalid requests take no classify/rescan branch or override.
                assert_eq!(scan_reply_verdict(invalid.reason, None, None, true), DLP_VERDICT_NOVERDICT);
            }
            if cached_read_reason(reason) {
                for corrupt in [|r: &mut DlpScanRequest| r.hash_complete = 0,
                    |r: &mut DlpScanRequest| r.content_length = 1] {
                    let mut invalid = valid;
                    corrupt(&mut invalid);
                    assert!(!valid_scan_request(&invalid));
                }
            }
        }
    }

    #[test]
    fn remote_unknown_reply_does_not_change_local_pending_or_native_lease_policy() {
        for reason in [DLP_REASON_REMOTE_READ, DLP_REASON_REMOTE_AUDIT,
            DLP_REASON_REMOTE_READ_CACHED, DLP_REASON_REMOTE_AUDIT_CACHED] {
            for deny in [false, true] {
                for stable in [false, true] {
                    for unsupported in [false, true] {
                        let reply = unknown_read_reply(reason, deny, stable, unsupported);
                        assert_eq!(reply, Some(DLP_VERDICT_NOVERDICT));
                        assert_eq!(scan_reply_verdict(reason, None, reply, deny), DLP_VERDICT_NOVERDICT);
                    }
                }
                assert_eq!(scan_reply_verdict(reason, None, None, deny), DLP_VERDICT_NOVERDICT);
                assert_eq!(scan_reply_verdict(reason, Some(true), None, deny), DLP_VERDICT_BLOCK);
                assert_eq!(scan_reply_verdict(reason, Some(false), None, deny), DLP_VERDICT_ALLOW);
                assert_eq!(scan_reply_verdict(reason, None, Some(DLP_VERDICT_RESCAN), deny), DLP_VERDICT_RESCAN);
            }
        }
        for reason in [DLP_REASON_READ, DLP_REASON_READ_CACHED] {
            assert_eq!(unknown_read_reply(reason, true, true, true), Some(DLP_VERDICT_PENDING));
            assert_eq!(unknown_read_reply(reason, false, true, true), Some(DLP_VERDICT_STABLE_UNKNOWN));
            assert_eq!(unknown_read_reply(reason, false, false, true), None);
            assert_eq!(scan_reply_verdict(reason, None, None, true), DLP_VERDICT_PENDING);
        }
        for reason in [DLP_REASON_WRITE, DLP_REASON_BLUETOOTH] {
            assert_eq!(classification_reason(reason), reason);
            assert_eq!(unknown_read_reply(reason, true, true, true), None);
            assert_eq!(scan_reply_verdict(reason, None, None, true), DLP_VERDICT_NOVERDICT);
        }
    }
}

/// `#[repr(C)]` mirror of `DLP_SCAN_REQUEST` (dlpflt.h, `#pragma pack(8)`).
/// Field order + natural x64 alignment reproduce the C layout exactly
/// (Path at offset 24, total size 1104). The fixed header is followed in the
/// message buffer by `content_length` bytes of file content.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DlpScanRequest {
    pub version: u32,
    /// Scan reason (`DLP_REASON_*`). Byte-identical to the former `Reserved`
    /// field (same offset 4, same size).
    pub reason: u32,
    pub file_id: u64,
    pub process_id: u32,
    pub path_length: u16, // bytes valid in `path`
    pub pad: u16,         // alignment to match the C `USHORT Pad`
    pub path: [u16; DLP_MAX_PATH_CHARS], // NT device path (logging/incident only)
    pub content_length: u32, // bytes of content that FOLLOW this header (<= DLP_MAX_CONTENT)
    pub truncated: u32,      // 1 if the file was larger than the cap
    pub content_hash: [u8; 32],
    pub file_size: u64,
    pub hash_complete: u32,
    pub hash_pad: u32,
}

fn valid_scan_request(request: &DlpScanRequest) -> bool {
    request.version == DLP_MSG_VERSION
        && request.reason <= dlp_agent::capture::CACHED_REASON
        && request.path_length as usize <= DLP_MAX_PATH_CHARS * 2
        && request.path_length % 2 == 0 && request.pad == 0 && request.hash_pad == 0
        && request.content_length as usize <= DLP_MAX_CONTENT
        && request.truncated <= 1 && request.hash_complete <= 1
        && (!capture_read_reason(request.reason) || (request.path_length > 0 && request.process_id > 0))
        && (request.reason != dlp_agent::capture::OBSERVE_REASON ||
            (request.content_length == 0 && request.truncated == 0 && request.file_size == 0
                && request.hash_complete == 0 && request.content_hash == [0;32]
                && request.path_length > 0 && request.process_id > 0))
        && (!cached_read_reason(request.reason) ||
            (request.hash_complete == 1 && request.content_length == 0 && request.truncated == 1))
        && if request.truncated == 0 { request.file_size == request.content_length as u64 }
            else { request.file_size > request.content_length as u64 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScanFrameError { ShortHeader, InvalidHeader, PayloadLength }

/// Bound every later access by bytes actually completed, not buffer capacity.
fn received_scan_payload(buffer: &[u8], received: usize, filter_header_bytes: usize) -> Option<&[u8]> {
    if received < filter_header_bytes { return None; }
    buffer.get(filter_header_bytes..received)
}

fn decode_scan_payload(payload: &[u8]) -> std::result::Result<DlpScanRequest, ScanFrameError> {
    let header_bytes = std::mem::size_of::<DlpScanRequest>();
    if payload.len() < header_bytes { return Err(ScanFrameError::ShortHeader); }
    // Every field is integer/array POD; alignment is not assumed by this parser.
    let request = unsafe { std::ptr::read_unaligned(payload.as_ptr().cast::<DlpScanRequest>()) };
    if !valid_scan_request(&request) { return Err(ScanFrameError::InvalidHeader); }
    if payload.len() != header_bytes + request.content_length as usize { return Err(ScanFrameError::PayloadLength); }
    Ok(request)
}

fn available_file_id(payload: &[u8]) -> u64 {
    payload.get(8..16).map(|bytes| u64::from_le_bytes(bytes.try_into().expect("fixed range"))).unwrap_or(0)
}

#[cfg(test)]
mod frame_tests {
    use super::*;
    const FILTER_HEADER_BYTES: usize = 16;

    #[test]
    fn capture_observations_require_bounded_metadata_without_content() {
        let mut request:DlpScanRequest=unsafe{std::mem::zeroed()};
        request.version=DLP_MSG_VERSION;request.reason=dlp_agent::capture::OBSERVE_REASON;
        request.process_id=42;request.path_length=2;request.path[0]=b'C' as u16;
        assert!(valid_scan_request(&request));
        for mutate in [
            |r:&mut DlpScanRequest|r.process_id=0,
            |r:&mut DlpScanRequest|r.path_length=0,
            |r:&mut DlpScanRequest|{r.content_length=1;r.file_size=1;},
            |r:&mut DlpScanRequest|r.hash_complete=1,
            |r:&mut DlpScanRequest|r.content_hash[0]=1,
        ]{let mut invalid=request;mutate(&mut invalid);assert!(!valid_scan_request(&invalid));}
    }

    #[test]
    fn capture_classification_requests_require_exact_metadata_and_keep_unknown_scoped() {
        for reason in [dlp_agent::capture::READ_REASON, dlp_agent::capture::CACHED_REASON] {
            let mut request: DlpScanRequest = unsafe { std::mem::zeroed() };
            request.version = DLP_MSG_VERSION; request.reason = reason;
            request.path_length = 2; request.path[0] = b'C' as u16; request.process_id = 42;
            request.hash_complete = 1; request.file_size = 10;
            if cached_read_reason(reason) { request.truncated = 1; }
            else { request.content_length = 10; }
            assert!(valid_scan_request(&request));
            assert_eq!(classification_reason(reason), DLP_REASON_READ);
            assert!(!remote_reason(reason));
            for mutate in [
                |r: &mut DlpScanRequest| r.process_id = 0,
                |r: &mut DlpScanRequest| r.path_length = 0,
                |r: &mut DlpScanRequest| r.hash_complete = 2,
                |r: &mut DlpScanRequest| r.file_size = 0,
            ] {
                let mut invalid = request; mutate(&mut invalid);
                assert!(!valid_scan_request(&invalid));
            }
            if cached_read_reason(reason) {
                let mut invalid = request; invalid.hash_complete = 0;
                assert!(!valid_scan_request(&invalid));
                invalid = request; invalid.content_length = 1;
                assert!(!valid_scan_request(&invalid));
            }
            for deny in [false, true] {
                // A file no extractor reads cannot be a document: out of scope,
                // whatever the unclassified-read setting. Anything else with no
                // verdict stays UNKNOWN so that setting still decides it.
                assert_eq!(unknown_read_reply(reason, deny, true, true), Some(DLP_VERDICT_ALLOW));
                assert_eq!(unknown_read_reply(reason, deny, true, false), Some(DLP_VERDICT_NOVERDICT));
                assert_eq!(scan_reply_verdict(reason, None, None, deny), DLP_VERDICT_NOVERDICT);
                assert_eq!(scan_reply_verdict(reason, Some(true), None, deny), DLP_VERDICT_BLOCK);
                assert_eq!(scan_reply_verdict(reason, Some(false), None, deny), DLP_VERDICT_ALLOW);
            }
        }
        assert_eq!(unknown_read_reply(DLP_REASON_READ, true, true, true), Some(DLP_VERDICT_PENDING));
        assert_eq!(unknown_read_reply(DLP_REASON_READ, false, true, true), Some(DLP_VERDICT_STABLE_UNKNOWN));
    }

    fn frame(reason: u32, content: &[u8]) -> Vec<u8> {
        let mut request: DlpScanRequest = unsafe { std::mem::zeroed() };
        request.version = DLP_MSG_VERSION; request.reason = reason;
        request.file_id = 0x0123456789abcdef;
        request.file_size = content.len() as u64;
        request.content_length = content.len() as u32;
        request.hash_complete = 1;
        if cached_read_reason(reason) {
            assert!(content.is_empty());
            request.truncated = 1; request.file_size = 100;
        }
        let header = unsafe { std::slice::from_raw_parts((&request as *const DlpScanRequest).cast::<u8>(), std::mem::size_of_val(&request)) };
        let mut bytes = vec![0u8; FILTER_HEADER_BYTES];
        bytes.extend_from_slice(header);
        bytes.extend_from_slice(content);
        bytes
    }

    #[test]
    fn only_completed_bytes_are_parsed_even_when_old_buffer_holds_a_valid_request() {
        let bytes = frame(DLP_REASON_REMOTE_READ, b"current content");
        for received in 0..bytes.len() {
            match received_scan_payload(&bytes, received, FILTER_HEADER_BYTES) {
                None => assert!(received < FILTER_HEADER_BYTES),
                Some(payload) => assert!(decode_scan_payload(payload).is_err(), "accepted short completion {received}"),
            }
        }
        assert!(received_scan_payload(&bytes, bytes.len() + 1, FILTER_HEADER_BYTES).is_none());
        let payload = received_scan_payload(&bytes, bytes.len(), FILTER_HEADER_BYTES).unwrap();
        let decoded = decode_scan_payload(payload).unwrap();
        assert_eq!(decoded.content_length as usize, b"current content".len());
        assert_eq!(decoded.file_id, 0x0123456789abcdef);
    }

    #[test]
    fn malformed_length_and_extra_payload_never_create_clean_or_stale_content() {
        for reason in [DLP_REASON_WRITE, DLP_REASON_READ, DLP_REASON_BLUETOOTH,
            DLP_REASON_REMOTE_READ, DLP_REASON_REMOTE_AUDIT] {
            let bytes = frame(reason, b"data");
            let payload = &bytes[FILTER_HEADER_BYTES..];
            assert!(decode_scan_payload(payload).is_ok());
            assert_eq!(decode_scan_payload(&payload[..payload.len()-1]).err(), Some(ScanFrameError::PayloadLength));
            let mut extra = payload.to_vec(); extra.push(0);
            assert_eq!(decode_scan_payload(&extra).err(), Some(ScanFrameError::PayloadLength));
            let mut invalid = payload.to_vec(); invalid[0..4].copy_from_slice(&0u32.to_le_bytes());
            assert_eq!(decode_scan_payload(&invalid).err(), Some(ScanFrameError::InvalidHeader));
            assert_eq!(scan_reply_verdict(reason, None, Some(DLP_VERDICT_NOVERDICT), true), DLP_VERDICT_NOVERDICT);
        }
    }

    #[test]
    fn metadata_and_empty_frames_need_exact_headers_and_preserve_file_id_only_when_available() {
        for reason in [DLP_REASON_READ_CACHED, DLP_REASON_REMOTE_READ_CACHED, DLP_REASON_REMOTE_AUDIT_CACHED] {
            let bytes = frame(reason, b"");
            let payload = &bytes[FILTER_HEADER_BYTES..];
            assert!(decode_scan_payload(payload).is_ok());
            assert_eq!(decode_scan_payload(&payload[..payload.len()-1]).err(), Some(ScanFrameError::ShortHeader));
            let mut extra = payload.to_vec(); extra.push(0);
            assert_eq!(decode_scan_payload(&extra).err(), Some(ScanFrameError::PayloadLength));
            for length in 0..16 { assert_eq!(available_file_id(&payload[..length]), 0); }
            assert_eq!(available_file_id(&payload[..16]), 0x0123456789abcdef);
            // The decoder accepts an unaligned byte slice without reading past it.
            let mut unaligned = vec![0u8]; unaligned.extend_from_slice(payload);
            assert!(decode_scan_payload(&unaligned[1..]).is_ok());
        }
        let empty = frame(DLP_REASON_READ, b"");
        assert!(decode_scan_payload(&empty[FILTER_HEADER_BYTES..]).is_ok());
        assert_eq!(std::mem::offset_of!(DlpScanRequest, file_id), 8);
    }
}

/// `#[repr(C)]` mirror of `DLP_SCAN_REPLY` (dlpflt.h). Unchanged in v2.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DlpScanReply {
    pub file_id: u64,
    pub verdict: u32,
}

// Lock the wire layout to the C header (dlpflt.h, #pragma pack(8)). If either
// side drifts, this fails to compile rather than silently misparsing messages.
//   DLP_SCAN_REQUEST: 4+4+8+4+2+2 (=24) + 512*2 (=1024, ends at 1048)
//                     + 4 (ContentLength) + 4 (Truncated) + 48 (identity) = 1104
//   DLP_SCAN_REPLY:   8+4, aligned to 8                                = 16
const _: () = {
    assert!(core::mem::size_of::<DlpScanRequest>() == 1104);
    assert!(core::mem::align_of::<DlpScanRequest>() == 8);
    assert!(core::mem::size_of::<DlpScanReply>() == 16);
    assert!(core::mem::align_of::<DlpScanReply>() == 8);
};

/// Config version — must equal `DLP_CONFIG.Version` the driver validates.
pub const DLP_CONFIG_VERSION: u32 = 1;
/// Max watch prefixes carried — must equal the `Watch[16][260]` bound in dlpflt.h.
pub const DLP_MAX_WATCH: usize = 16;
/// Max wchar length of one watch prefix — must equal the `260` in dlpflt.h.
pub const DLP_MAX_WATCH_CHARS: usize = 260;

/// `#[repr(C)]` mirror of `DLP_CONFIG` (dlpflt.h, `#pragma pack(8)`). The
/// user-mode `usb-guard` sends this to the driver once at connect
/// (`FilterSendMessage`); the driver's `MessageNotifyCallback` stores it in a
/// filter-global and switches its attach/inspect scope accordingly. An empty
/// watch-set (`watch_count == 0`, `scan_fixed == 0`) means removable-only —
/// the backward-compatible default (spec §3.0).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DlpConfig {
    pub version: u32,
    pub scan_fixed: u32,
    pub scan_network: u32,
    pub watch_count: u32,
    pub watch_len: [u16; DLP_MAX_WATCH],
    pub watch: [[u16; DLP_MAX_WATCH_CHARS]; DLP_MAX_WATCH],
}

// Lock the DLP_CONFIG layout to the C header. Header 4*4=16, WatchLen[16]=32
// (offset 16..48), Watch[16][260] wchar = 16*260*2 = 8320 (offset 48..8368).
//   total = 8368 bytes.
const _: () = {
    assert!(core::mem::size_of::<DlpConfig>() == 8368);
};

impl DlpConfig {
    /// Build the config message from the kguard watch-set (spec §3.0). Prefixes
    /// beyond `DLP_MAX_WATCH` are dropped; each is truncated to
    /// `DLP_MAX_WATCH_CHARS` wchars. Pure — no I/O — so it is unit-tested. An
    /// empty `watch_paths` yields `watch_count == 0` (removable-only).
    pub fn from_kguard(kg: &KguardConfig) -> DlpConfig {
        let mut cfg = DlpConfig {
            version: DLP_CONFIG_VERSION,
            scan_fixed: u32::from(kg.scan_fixed),
            scan_network: u32::from(kg.scan_network),
            watch_count: 0,
            watch_len: [0u16; DLP_MAX_WATCH],
            watch: [[0u16; DLP_MAX_WATCH_CHARS]; DLP_MAX_WATCH],
        };
        for (i, prefix) in kg.watch_paths.iter().take(DLP_MAX_WATCH).enumerate() {
            let units: Vec<u16> = prefix.encode_utf16().take(DLP_MAX_WATCH_CHARS).collect();
            cfg.watch_len[i] = units.len() as u16;
            cfg.watch[i][..units.len()].copy_from_slice(&units);
            cfg.watch_count += 1;
        }
        cfg
    }
}

/// Pure block decision (SPEC §3), unit-tested below without any I/O.
/// BLOCK if any EDM row hit, or any matched document reaches the containment or
/// coverage threshold.
pub fn should_block(v: &Verdict, cfg: &KguardConfig) -> bool {
    if !v.edm.is_empty() {
        return true;
    }
    v.idm
        .iter()
        .any(|m| m.containment >= cfg.block_at || m.coverage >= cfg.coverage_block_at)
}

/// Pure block decision for a WRITE to a NON-whitelisted removable device
/// (encrypt-on-write containment). BLOCK if any EDM row hit, any matched
/// document reaches `removable_write_block_at` containment, or any reaches the
/// coverage threshold.
///
/// Distinct from [`should_block`]: this uses `removable_write_block_at`
/// (default 0.15) — a TIGHTER containment ceiling for data leaving the machine
/// on an untrusted stick — while `should_block` keeps `block_at` (0.30) for the
/// read-scan path and the trusted-side seal band. Coverage and EDM behave the
/// same in both.
pub fn should_block_removable_write(v: &Verdict, cfg: &KguardConfig) -> bool {
    if !v.edm.is_empty() {
        return true;
    }
    v.idm.iter().any(|m| {
        m.containment >= cfg.removable_write_block_at || m.coverage >= cfg.coverage_block_at
    })
}

/// Human label for a scan reason, for structured logs. An unrecognised value
/// (a newer driver) is reported as `unknown` rather than misattributed — the
/// verdict path runs identically for every reason.
fn reason_label(reason: u32) -> &'static str {
    match reason {
        DLP_REASON_WRITE => "write",
        DLP_REASON_READ => "read",
        DLP_REASON_BLUETOOTH => "bluetooth-read",
        _ => "unknown",
    }
}

/// The incident note for a kernel BLOCK, chosen by scan reason (pure, tested).
/// A read-deny classify scan (`DLP_REASON_READ`) that blocks is labelled
/// `exfil-read-denied` so a reviewer can tell "an exfil-channel process was
/// denied this read" from the legacy write/quarantine block, which keeps its
/// `kernel-blocked` note.
fn block_note(reason: u32) -> &'static str {
    if reason == DLP_REASON_BLUETOOTH {
        "bluetooth-read-denied"
    } else if reason == DLP_REASON_READ {
        "exfil-read-denied"
    } else {
        "kernel-blocked"
    }
}

/// Best-effort drive letter from an NT device path. The driver sends a
/// normalized name like `\Device\HarddiskVolume3\dir\file.txt`, which has no
/// drive letter; we leave it empty in that case. Only a genuine `X:\...` yields
/// a letter. Never panics.
fn drive_letter_of(path: &str) -> String {
    let bytes = path.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        return format!("{}:", (bytes[0] as char).to_ascii_uppercase());
    }
    String::new()
}

/// Synthesize a minimal removable `DeviceIdentity` for a kguard incident. The
/// driver only gives us a path; other fields are best-effort/empty (SPEC digest
/// §5). Marked removable because the driver attaches to removable volumes only.
fn synthetic_device(path: &str) -> DeviceIdentity {
    DeviceIdentity {
        drive_letter: drive_letter_of(path),
        vendor_id: String::new(),
        product_id: String::new(),
        serial: String::new(),
        product_name: String::new(),
        bus_type: "usb".into(),
        removable: true,
    }
}

/// Build the incident for a scored file, if any is warranted:
/// * BLOCK (match past threshold) → `Match`, action `Blocked`.
/// * an unreadable file on removable media → `UnreadableOnRemovable` (fail-safe
///   visibility), action per `blocked`.
/// * innocent, readable, below threshold → `None`.
fn incident_for(
    display_path: &str,
    verdict: Verdict,
    blocked: bool,
    channel: &str,
    reason: u32,
) -> Option<UsbIncident> {
    let mut device = synthetic_device(display_path);
    let channel = if reason == DLP_REASON_BLUETOOTH {
        device.bus_type = "bluetooth".into();
        device.removable = false;
        crate::bluetooth::CHANNEL
    } else { channel };
    let action = if blocked { ActionTaken::Blocked } else { ActionTaken::Audited };

    if blocked {
        return Some(UsbIncident {
            kind: IncidentKind::Match,
            channel: channel.to_string(),
            file_name: verdict.file_name.clone(),
            file_sha256: verdict.file_sha256.clone(),
            verdict: Some(verdict),
            device,
            action_taken: action,
            // `exfil-read-denied` for a read-scan block, `kernel-blocked` for a write.
            note: Some(block_note(reason).into()),
            key_id: None,
            sealed_sha256: None,
        });
    }

    if matches!(verdict.extraction, detect::Extraction::Unreadable { .. }) {
        return Some(UsbIncident {
            kind: IncidentKind::UnreadableOnRemovable,
            channel: channel.to_string(),
            file_name: verdict.file_name.clone(),
            file_sha256: verdict.file_sha256.clone(),
            verdict: Some(verdict),
            device,
            action_taken: action,
            note: Some("unreadable-on-removable".into()),
            key_id: None,
            sealed_sha256: None,
        });
    }

    // A model hit the console is only AUDITING (`action = "audit"`) did not block,
    // but it is still a detection: an unregistered document in a category the
    // admin marked sensitive left the machine. Without this branch the one case
    // the classifier exists for would pass with nothing to review.
    if verdict.ml.as_ref().is_some_and(|m| m.is_ok() && m.sensitive) {
        return Some(UsbIncident {
            kind: IncidentKind::Match,
            channel: channel.to_string(),
            file_name: verdict.file_name.clone(),
            file_sha256: verdict.file_sha256.clone(),
            verdict: Some(verdict),
            device,
            action_taken: action,
            note: Some("ml-audited".into()),
            key_id: None,
            sealed_sha256: None,
        });
    }

    None
}

/// A complete authenticated envelope may pass a WRITE after the caller has
/// checked the actual destination and key authorization. A header alone does
/// not authorize anything. Reads never receive this export exception.
fn envelope_passthrough(content: &[u8], reason: u32) -> Option<(bool, Option<UsbIncident>)> {
    if reason == DLP_REASON_READ || !content.starts_with(&DLPENC_MAGIC) { return None; }
    if crate::crypto::verified::key_id(content).is_some() { Some((false, None)) }
    else { crate::crypto::verified::request(content); None }

}

/// PURE write-path whitelist gate (sealer-coexistence defect 2), factored out
/// of `decide()` so the whole matrix is table-testable without FFI — the
/// Windows-only device resolution lives in `resolve_device_identity`.
///
/// A WRITE scan whose target volume resolves to an `Action::Encrypt` trusted
/// destination defers to the `usb-monitor` sealer instead of quarantining the
/// very file the monitor is about to armour. Gates, in order:
/// * READ scans are NEVER overridden — read-deny semantics are unchanged.
/// * `usb.enabled` must be true: with the monitor channel off there is nobody
///   to seal, so an allow here would strand plaintext on the stick. Fail
///   secure: guard behaviour is exactly as before.
/// * `device` is `None` when the volume could not be resolved ⇒ no override
///   (fail secure — never guess a whitelist match).
/// * The device's policy action (same first-match-wins rule engine the monitor
///   uses) must be `Encrypt`; every other action keeps today's behaviour.
///
/// Then `trustdest::decide_seal` (with the rule's mode + `on_block_band`):
/// * `Block` ⇒ `None` — the kernel block path runs unchanged (whitelisting
///   never weakens the block band unless the rule opted in).
/// * `Seal`  ⇒ depends on `sealer_healthy` (the in-process sealer's liveness):
///   * `true`  ⇒ ALLOW + an `allowed-pending-seal` incident: the audit trail
///     shows the kernel deliberately stood aside for the sealer.
///   * `false` ⇒ BLOCK + a `seal-unavailable-blocked` incident (fail secure):
///     if nobody can seal it, a seal-eligible file must NOT leave as plaintext.
/// * `Plain` ⇒ ALLOW, no incident (today's clean behaviour).
///
/// `sealer_healthy` reflects the shared [`crate::supervise::SealerHealth`] in
/// `run-endpoint`; the standalone `usb-guard` passes `true` (no in-process
/// sealer to gate on — it keeps today's allow-pending-seal behaviour exactly).
///
/// `verdict` is `None` when no verified bundle is cached — on an Encrypt
/// destination that still resolves to `Seal` (the monitor seals fail-secure
/// without a bundle), preferred over `fail_block`.
#[allow(clippy::too_many_arguments)]
fn write_scan_override(
    reason: u32,
    usb: &UsbConfig,
    bands: &EncryptBands,
    device: Option<&DeviceIdentity>,
    verdict: Option<&Verdict>,
    display_path: &str,
    channel: &str,
    sealer_healthy: bool,
) -> Option<(bool, Option<UsbIncident>)> {
    if reason == DLP_REASON_READ || !usb.enabled {
        return None;
    }
    let dev = device?;
    let (action, _rule) = crate::usb::policy::decide(&usb.to_policy(), dev);
    if action != Action::Encrypt {
        return None;
    }
    let (mode, _key_id, on_block_band) = usb.encrypt_params(dev);
    match decide_seal(mode, bands, on_block_band, verdict) {
        SealDecision::Block => None,
        SealDecision::Plain => Some((false, None)),
        SealDecision::Seal if sealer_healthy => Some((
            false,
            Some(seal_incident(
                verdict.cloned(),
                dev.clone(),
                display_path,
                channel,
                ActionTaken::Audited,
                "allowed-pending-seal",
            )),
        )),
        // Fail secure: the sealer can't seal (dead / no keyring), so a
        // seal-eligible file is BLOCKED rather than allowed to land as plaintext.
        SealDecision::Seal => Some((
            true,
            Some(seal_incident(
                verdict.cloned(),
                dev.clone(),
                display_path,
                channel,
                ActionTaken::Blocked,
                "seal-unavailable-blocked",
            )),
        )),
    }
}

/// The audit record for a seal-eligible write on an Encrypt destination. Two
/// dispositions share this shape (only `action_taken` + `note` differ):
/// * ALLOW (`Audited`, note `allowed-pending-seal`) — the guard stood aside so
///   the `usb-monitor` sealer can armour the file (the healthy-sealer case).
/// * BLOCK (`Blocked`, note `seal-unavailable-blocked`) — the sealer is
///   unavailable, so the file is blocked instead of allowed as plaintext.
///
/// Metadata + verdict only — never content. Kinds mirror `incident_for`:
/// `Match` for a scored file, `UnreadableOnRemovable` for unreadable content;
/// `verdict: None` (no bundle) is recorded metadata-only as `Sealed` — the kind
/// whose contract already covers "the fail-secure seal when no verdict could be
/// produced" — with the note distinguishing it from the monitor's own post-seal
/// incident.
fn seal_incident(
    verdict: Option<Verdict>,
    device: DeviceIdentity,
    display_path: &str,
    channel: &str,
    action_taken: ActionTaken,
    note: &str,
) -> UsbIncident {
    let (kind, file_name, file_sha256) = match &verdict {
        Some(v) if matches!(v.extraction, detect::Extraction::Unreadable { .. }) => {
            (IncidentKind::UnreadableOnRemovable, v.file_name.clone(), v.file_sha256.clone())
        }
        Some(v) => (IncidentKind::Match, v.file_name.clone(), v.file_sha256.clone()),
        None => (IncidentKind::Sealed, basename_of(display_path), String::new()),
    };
    UsbIncident {
        kind,
        channel: channel.to_string(),
        file_name,
        file_sha256,
        verdict,
        device,
        action_taken,
        note: Some(note.into()),
        key_id: None,
        sealed_sha256: None,
    }
}

/// PURE: match an NT device path (e.g. `\Device\HarddiskVolume3\dir\f.txt`)
/// against a map of UPPERCASE NT volume prefixes (`\DEVICE\HARDDISKVOLUME3`) →
/// drive letters (`"E:"`). The character after the prefix must be `\` — or the
/// path must end exactly at the prefix — so `...Volume1` never claims
/// `...Volume10\...`. Case-insensitive on the path side.
fn letter_for_nt_prefix(
    map: &std::collections::HashMap<String, String>,
    path: &str,
) -> Option<String> {
    let upper = path.to_ascii_uppercase();
    for (prefix, letter) in map {
        if let Some(rest) = upper.strip_prefix(prefix.as_str()) {
            if rest.is_empty() || rest.starts_with('\\') {
                return Some(letter.clone());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Windows: the live port client.
// ---------------------------------------------------------------------------
#[cfg(windows)]
pub fn run<R>(
    shared_cfg: &Arc<RwLock<Config>>,
    storage: &Storage,
    health: Option<&Arc<SealerHealth>>,
    stop: Option<&Arc<AtomicBool>>,
    mut report: R,
) -> Result<()>
where
    R: FnMut(UsbIncident, Option<u32>),
{
    use anyhow::Context;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::InstallableFileSystems::FilterConnectCommunicationPort;

    // Startup values (bundle, CA, watch-set, exfil flag) come from an initial
    // snapshot; per-scan decisions in `message_loop` re-snapshot so a live
    // whitelist re-sync (run-endpoint) is picked up without a restart.
    let initial = snapshot_config(shared_cfg);
    let kg = &initial.kguard;

    // The verified index, kept CURRENT for the life of this guard: a bundle the
    // check-in worker downloads later (a newly registered document, or the
    // first one on a fresh or recovered endpoint) is picked up within
    // `DEFAULT_POLL_INTERVAL`, with no restart. This used to be a one-shot load,
    // so a new document was not enforced on USB until the service restarted,
    // and a guard that started with no index stayed blind even after one was
    // downloaded. With no bundle the guard answers per `fail_block`
    // (fail-secure knob, SPEC §3) — see `decide`.
    let live = crate::livebundle::LiveBundle::start(
        storage.dir(),
        &initial.ca_cert_path,
        "kguard",
        crate::livebundle::DEFAULT_POLL_INTERVAL,
    );
    if live.current().is_none() {
        tracing::warn!(
            fail_block = kg.fail_block,
            "no verified index bundle yet — kguard answers per fail_block until one is downloaded (picked up automatically)"
        );
    }

    // Connect to \DlpFltPort. Failure here almost always means the driver is
    // not loaded (operator manual step, SPEC §8). Also used to RE-connect when
    // the content generation changes (see the loop below).
    let connect = || -> Result<HANDLE> {
        let current = snapshot_config(shared_cfg);
        let port_name: Vec<u16> = "\\DlpFltPort".encode_utf16().chain(std::iter::once(0)).collect();
        let port: HANDLE = unsafe {
            FilterConnectCommunicationPort(PCWSTR(port_name.as_ptr()), 0, None, 0, None)
        }
        .context("FilterConnectCommunicationPort(\\DlpFltPort) failed — is dlpflt.sys loaded?")?;
        tracing::info!("connected to \\DlpFltPort — this PID is the driver's skip-self identity");

        // Send the watch-set config (spec §3.0) so the driver knows whether to
        // inspect fixed/network volumes and which path prefixes to watch. An empty
        // watch-set leaves the driver in removable-only mode (backward compatible).
        send_config(port, &current.kguard);

        // Fixed-volume attach (console read-deny policy, scan_fixed=on). The driver's
        // InstanceSetup only accepts a FIXED volume once its config says ScanFixed=1
        // AND WatchCount>0 — so this attach MUST follow send_config above, or it comes
        // back STATUS_FLT_DO_NOT_ATTACH. Doing it here (on the guard's own single
        // \DlpFltPort connection, in the correct order) is what actually puts an
        // instance on C:; the run-endpoint apply path only writes the registry knobs.
        // Idempotent: "already attached" is success. Runs each (re)connect.
        if current.kguard.exfil_read_block && current.kguard.scan_fixed {
            #[cfg(windows)]
            crate::readdenypolicy::attach_fixed_volume("C:");
        }
        Ok(port)
    };
    let mut port = connect()?;

    // Read-deny: run a background tracker that pushes the exfil-channel PID set so
    // the driver's DlpPreRead can DENY sensitive reads by exfil processes. Always
    // started: the console can switch read-deny on live, and the tracker skips its
    // enumeration while [kguard] exfil_read_block is off (the driver ignores reader
    // sets then). It also re-applies a changed scan scope either way. Joined before
    // the port closes so the pusher never touches a closed handle. (This local
    // `pusher_stop` is distinct from the caller's `stop` shutdown signal.)
    let pusher_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    // A disconnected push handle is also a scanner-health signal. FltMgr can
    // leave an overlapped receive idle on the old handle after driver reload;
    // waiting only for its event would never reconnect the scanner.
    let connection_lost = Arc::new(AtomicBool::new(false));
    let pusher = {
        let pusher_stop = pusher_stop.clone();
        let connection_lost = connection_lost.clone();
        // The pusher reads the SHARED config each cycle so a live re-sync
        // (run-endpoint) picks up posture / allowlist changes without a restart.
        let pusher_cfg = shared_cfg.clone();
        // The pusher opens its OWN push-only connection (below) — it never touches
        // this scanner handle, so FilterSendMessage cannot collide with the
        // scanner's FilterGetMessage.
        std::thread::spawn(move || {
            exfil_push_loop(&pusher_stop, &pusher_cfg);
            if !pusher_stop.load(std::sync::atomic::Ordering::Acquire) {
                connection_lost.store(true, std::sync::atomic::Ordering::Release);
            }
        })
    };

    let _ = storage; // identity/CA already consumed above; kept for symmetry

    // THE RECONNECT LOOP. The driver caches verdicts — known-clean and
    // known-sensitive file ids, per-open verdicts, the known-bad hash ring — all
    // stamped with a content EPOCH it bumps on exactly one event: an agent
    // (re)connect (comms.c DlpPortConnect). So when the fingerprint index or the
    // ML policy changes, a document the driver already cached as CLEAN keeps
    // being served clean without ever asking us again — a document registered
    // today stays readable by an exfil tool that read it yesterday. Reconnecting
    // is the driver's own, designed invalidation: it bumps the epoch (every cached
    // verdict becomes a miss and is re-scored under the new index) and resets the
    // IPC circuit breaker. Between the close and the reconnect — milliseconds —
    // the driver applies its "no agent connected" FailMode, exactly as it does
    // during a service restart. The PID-push connection is separate and untouched.
    let result = loop {
        match message_loop(port, shared_cfg, &live, health, stop, &connection_lost, &mut report) {
            Ok(LoopEnd::ContentChanged) => {
                dlp_agent::capture::observer_ready(false);
                unsafe {
                    let _ = CloseHandle(port);
                }
                match connect() {
                    Ok(p) => {
                        port = p;
                        tracing::info!(
                            index_version = ?live.version(),
                            "detection content or endpoint policy changed — reconnected the scanner and negotiated current controls"
                        );
                    }
                    Err(e) => break Err(e),
                }
            }
            Ok(LoopEnd::Stopped) | Ok(LoopEnd::PortClosed) => {
                dlp_agent::capture::observer_ready(false);
                unsafe {
                    let _ = CloseHandle(port);
                }
                break Ok(());
            }
            Err(e) => {
                dlp_agent::capture::observer_ready(false);
                unsafe {
                    let _ = CloseHandle(port);
                }
                break Err(e);
            }
        }
    };

    // Stop + join the pusher (it uses its OWN connection, never `port`).
    pusher_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = pusher.join();
    result
}

/// Background loop: recompute the untrusted-reader PID set and push it to the
/// driver every ~2s. Opens its OWN push-only port connection (context =
/// DLP_EXFIL_VERSION) so `FilterSendMessage` never shares a handle with the
/// scanner's blocking `FilterGetMessage` (which conflict). WHICH set is computed
/// is chosen per cycle by `[kguard] exfil_posture` read from the shared config:
/// `blocklist` (signature/behaviour/VM — unchanged) or `allowlist` (every
/// process NOT on the sanctioned-reader allowlist). Exits on `stop` or a send error.
#[cfg(windows)]
fn exfil_push_loop(stop: &std::sync::atomic::AtomicBool, shared_cfg: &Arc<RwLock<Config>>) {
    use crate::config::ExfilPosture;
    use std::sync::atomic::Ordering;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::InstallableFileSystems::{
        FilterConnectCommunicationPort, FilterSendMessage,
    };

    // Open a dedicated push-only connection. The 4-byte context is the exfil magic
    // so the driver's DlpPortConnect marks it push-only (never the ClientPort).
    let port_name: Vec<u16> = "\\DlpFltPort".encode_utf16().chain(std::iter::once(0)).collect();
    let ctx: u32 = crate::exfil::DLP_EXFIL_VERSION;
    let port: HANDLE = match unsafe {
        FilterConnectCommunicationPort(
            PCWSTR(port_name.as_ptr()),
            0,
            Some(&ctx as *const u32 as *const core::ffi::c_void),
            core::mem::size_of::<u32>() as u16,
            None,
        )
    } {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(error = %e, "exfil pusher could not open its push connection — read-deny will not receive PID updates");
            return;
        }
    };

    let self_pid = std::process::id();
    // Runtime scan-scope re-apply. The resync/apply path only writes the driver's
    // registry knobs; `send_config` (the live DLP_CONFIG message) otherwise runs
    // ONLY at guard startup — so a console watch/scope change would not reach the
    // running driver until the guard restarted or the box rebooted. Track the last
    // scope we pushed and re-send DLP_CONFIG on THIS connection (the driver accepts
    // config on any handle) whenever it changes, so a live re-sync applies within one
    // push cycle (READER_PUSH_INTERVAL_MS). `None` forces one send on the first cycle (idempotent with startup).
    let mut last_scope: Option<(bool, Vec<String>)> = None;
    let mut last_readers = None;
    let mut last_push_log: Option<std::time::Instant> = None;
    while !stop.load(Ordering::Relaxed) {
        // Re-snapshot each cycle so a live re-sync picks up posture / allowlist
        // changes. `blocklist` (default) is the UNCHANGED signature/behaviour set;
        // `allowlist` pushes every process NOT on the sanctioned-reader allowlist.
        let snap = snapshot_config(shared_cfg);

        // Runtime scan-scope re-apply (see note above the loop). Re-send DLP_CONFIG
        // to the driver whenever the watch-set or scan_fixed flag changes, so a live
        // console policy change takes effect without an agent restart / reboot.
        let scope = (snap.kguard.scan_fixed, snap.kguard.watch_paths.clone());
        if last_scope.as_ref() != Some(&scope) {
            send_config(port, &snap.kguard);
            // A fixed-volume attach must follow the watch-set (InstanceSetup gates on
            // ScanFixed=1/WatchCount>0). Idempotent — "already attached" is success.
            if snap.kguard.scan_fixed {
                crate::readdenypolicy::attach_fixed_volume("C:");
            }
            tracing::info!(
                scan_fixed = scope.0,
                watch_count = scope.1.len(),
                "re-applied read-deny scan scope to driver (runtime policy change)"
            );
            last_scope = Some(scope);
        }

        if !snap.kguard.exfil_read_block {
            // Read-deny off: the driver ignores reader sets, so skip the costly
            // enumeration. Forget the last reader policy, so switching read-deny
            // on again revokes stale grants before the first fresh push.
            last_readers = None;
            for _ in 0..READER_PUSH_INTERVAL_MS / 100 {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            continue;
        }

        let allowlist = matches!(snap.kguard.exfil_posture, ExfilPosture::Allowlist);
        let (allow, deny) = crate::trustedreaders::resolve_split(&snap.trusted_readers);
        let identity_policy = (allowlist, allow.clone(), deny.clone(), snap.kguard.readers_central);
        // Revoke grants immediately on any reader-policy change, before the
        // expensive signature scan. All new incarnations remain Pending too.
        if allowlist && last_readers.as_ref() != Some(&identity_policy) {
            let pending = crate::exfil::DlpReaderUpdate::new(true, &[]);
            if let Err(e) = unsafe { FilterSendMessage(port, &pending as *const _ as *const core::ffi::c_void,
                core::mem::size_of_val(&pending) as u32, None, 0, &mut 0u32) } {
                tracing::error!(error = %e, "driver lacks reader-grant protocol; install paired driver and agent");
                break;
            }
        }
        last_readers = Some(identity_policy);
        let pids;
        let rc = if allowlist {
            match crate::exfil::compute_reader_snapshot(self_pid, &allow, &deny, snap.kguard.readers_central) {
                Some(snapshot) => {
                    pids = snapshot.restricted;
                    let mut grants = crate::supervise::service_readers();
                    grants.extend(snapshot.grants);
                    let msg = crate::exfil::DlpReaderUpdate::new(true, &grants);
                    unsafe { FilterSendMessage(port, &msg as *const _ as *const core::ffi::c_void,
                        core::mem::size_of_val(&msg) as u32, None, 0, &mut 0u32) }
                }
                None => {
                    // Enumeration failure must not retain grants forever.
                    let msg = crate::exfil::DlpReaderUpdate::new(true, &[]);
                    let _ = unsafe { FilterSendMessage(port, &msg as *const _ as *const core::ffi::c_void,
                        core::mem::size_of_val(&msg) as u32, None, 0, &mut 0u32) };
                    tracing::warn!("reader enumeration failed; pending protected reads until recovery");
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    continue;
                }
            }
        } else {
            pids = crate::exfil::compute_exfil_pids(self_pid);
            let msg = crate::exfil::DlpExfilUpdate::new(&pids);
            unsafe { FilterSendMessage(port, &msg as *const _ as *const core::ffi::c_void,
                core::mem::size_of_val(&msg) as u32, None, 0, &mut 0u32) }
        };
        let posture = if allowlist { "allowlist" } else { "blocklist" };
        if let Err(e) = rc {
            tracing::warn!(error = %e, "reader-set push failed; ending pusher for reconnect");
            break;
        }

        // RDP session-aware read-deny (strict / token model). Push the set of REMOTE
        // (RDP) session IDs — NOT the PIDs inside them — so a brand-new process in an
        // already-flagged RDP session is denied IMMEDIATELY (a session is remote for
        // its whole life), closing the launch-to-flag race a per-PID push leaves open
        // (a fast reader like a browser's PDF renderer reads before a PID push lands).
        // Empty set when the policy is off, so toggling it clears the driver. Classic
        // RDP only; AnyDesk/RustDesk sit on the console session and stay covered by the
        // allowlist. A failure here never ends the pusher (the PID channel is primary).
        let sessions: Vec<u32> = if snap.kguard.deny_remote_sessions {
            crate::exfil::remote_session_ids()
        } else {
            Vec::new()
        };
        let smsg = crate::exfil::DlpSessionUpdate::new(&sessions);
        if let Err(e) = unsafe {
            FilterSendMessage(
                port,
                &smsg as *const crate::exfil::DlpSessionUpdate as *const core::ffi::c_void,
                core::mem::size_of::<crate::exfil::DlpSessionUpdate>() as u32,
                None,
                0,
                &mut 0u32,
            )
        } {
            tracing::warn!(error = %e, "remote-session push failed — RDP read-deny may lag this cycle");
        }

        // The push runs several times a second; log it at INFO once per
        // `READER_PUSH_LOG_EVERY` and at DEBUG otherwise.
        if last_push_log.map_or(true, |t| t.elapsed() >= READER_PUSH_LOG_EVERY) {
            last_push_log = Some(std::time::Instant::now());
            tracing::info!(count = pids.len(), posture, remote_sessions = sessions.len(), "pushed untrusted-reader PID set to driver");
        } else {
            tracing::debug!(count = pids.len(), posture, remote_sessions = sessions.len(), "pushed untrusted-reader PID set to driver");
        }
        tracing::debug!(posture, pids = ?pids, sessions = ?sessions, "untrusted-reader PID set (full list)");
        // Checking stop every 100ms so shutdown is prompt.
        for _ in 0..READER_PUSH_INTERVAL_MS / 100 {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
    unsafe {
        let _ = CloseHandle(port);
    }
}

/// Drain the driver's read-deny AUDIT ring (cache-hit denies that never up-call,
/// e.g. a SECOND untrusted process reading an already-flagged file) and hand each
/// event to `report`. Opens its OWN push-only connection (like the pusher) so it
/// never blocks the scanner's `FilterGetMessage`. Exits on `stop` or a send error.
/// `report` runs in THIS thread (no `Send` bound), so the caller can raise a full
/// incident with its own storage/queue.
#[cfg(windows)]
pub fn deny_drain_loop(
    stop: &std::sync::atomic::AtomicBool,
    interval_ms: u64,
    mut report: impl FnMut(u32, u64, u32),
) {
    use std::sync::atomic::Ordering;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Storage::InstallableFileSystems::{
        FilterConnectCommunicationPort, FilterSendMessage,
    };

    let port_name: Vec<u16> = "\\DlpFltPort".encode_utf16().chain(std::iter::once(0)).collect();
    let ctx: u32 = crate::exfil::DLP_EXFIL_VERSION; // push-only connection (never ClientPort)
    let port: HANDLE = match unsafe {
        FilterConnectCommunicationPort(
            PCWSTR(port_name.as_ptr()),
            0,
            Some(&ctx as *const u32 as *const core::ffi::c_void),
            core::mem::size_of::<u32>() as u16,
            None,
        )
    } {
        Ok(h) => h,
        Err(e) => {
            tracing::warn!(error = %e, "deny-drain: could not connect \\DlpFltPort — cache-hit denies won't be audited");
            return;
        }
    };
    tracing::info!(interval_ms, "deny-drain: connected to \\DlpFltPort — auditing cache-hit repeat denies");

    let req = crate::exfil::DlpDrainRequest { version: crate::exfil::DLP_DRAIN_VERSION };
    let steps = (interval_ms / 100).max(1);
    while !stop.load(Ordering::Relaxed) {
        for _ in 0..steps {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }

        let mut reply: crate::exfil::DlpDenyDrainReply = unsafe { std::mem::zeroed() };
        let mut returned: u32 = 0;
        let rc = unsafe {
            FilterSendMessage(
                port,
                &req as *const crate::exfil::DlpDrainRequest as *const core::ffi::c_void,
                core::mem::size_of::<crate::exfil::DlpDrainRequest>() as u32,
                Some(&mut reply as *mut crate::exfil::DlpDenyDrainReply as *mut core::ffi::c_void),
                core::mem::size_of::<crate::exfil::DlpDenyDrainReply>() as u32,
                &mut returned,
            )
        };
        if let Err(e) = rc {
            tracing::warn!(error = %e, "deny-drain: send failed (driver unloaded?) — ending");
            break;
        }
        let count = (reply.count as usize).min(crate::exfil::DLP_DENYRING_MAX);
        if count > 0 {
            tracing::info!(count, "deny-drain: pulled cache-hit deny events from driver ring");
        }
        if reply.dropped > 0 {
            tracing::warn!(
                dropped = reply.dropped,
                "deny-drain: audit ring overflowed — some repeat-deny events were lost"
            );
        }
        if count > 0 {
            // The incident carries only the file id, so name the denied processes
            // here: the pid is the one fact that says WHICH reader was refused.
            let images = dlp_agent::exfil::process_images();
            let mut seen = std::collections::BTreeSet::new();
            for ev in &reply.events[..count] {
                if seen.insert((ev.pid, ev.file_id)) {
                    let image = images.iter().find(|(pid, _)| *pid == ev.pid)
                        .map_or("(exited)", |(_, image)| if image.is_empty() { "(unreadable)" } else { image.as_str() });
                    tracing::info!(pid = ev.pid, file_id = format_args!("0x{:x}", ev.file_id),
                        reason = ev.reason, image, "deny-drain: read refused");
                }
            }
        }
        for i in 0..count {
            let ev = reply.events[i];
            report(ev.pid, ev.file_id, ev.reason);
        }
    }
    unsafe {
        let _ = CloseHandle(port);
    }
}

/// Send the `DLP_CONFIG` watch-set to the driver (spec §3.0). Best-effort: a
/// failure is logged, not fatal — the driver keeps its current (removable-only)
/// scope. The message is one-shot at connect; the driver's `MessageNotifyCallback`
/// validates `Version`/size and stores it in a filter-global.
#[cfg(windows)]
fn send_config(port: windows::Win32::Foundation::HANDLE, kg: &KguardConfig) {
    use std::mem::size_of;
    use windows::Win32::Storage::InstallableFileSystems::FilterSendMessage;

    let cfg = DlpConfig::from_kguard(kg);
    let rc = unsafe {
        FilterSendMessage(
            port,
            &cfg as *const DlpConfig as *const core::ffi::c_void,
            size_of::<DlpConfig>() as u32,
            None,
            0,
            &mut 0u32,
        )
    };
    match rc {
        Ok(()) => tracing::info!(
            scan_fixed = kg.scan_fixed,
            scan_network = kg.scan_network,
            watch_count = cfg.watch_count,
            "sent DLP_CONFIG watch-set to driver"
        ),
        Err(e) => {
            tracing::warn!(error = %e, "FilterSendMessage(DLP_CONFIG) failed — driver keeps removable-only scope");
            return;
        }
    }
    // The watch-set alone does not put the filter on the system disk. The
    // driver's InstanceSetup refuses fixed volumes while no config has arrived
    // (dlpflt.c: !DlpConfigScanFixed()), and every fixed volume is already
    // mounted by the time we connect, so InstanceSetup will not run again for
    // them. Without this attach, read-deny silently covers removable media
    // only — it previously worked on C: only because the capture channel
    // attached the same volumes, so it broke the moment capture went off.
    if kg.scan_fixed && cfg.watch_count > 0 {
        let volumes = fixed_volume_names();
        if volumes.is_empty() {
            tracing::error!("read-deny found no fixed local volume to attach; fixed-disk reads are not gated");
        } else if let Err(error) = crate::remote::platform::attach_volumes(&volumes) {
            tracing::error!(error = %error, volumes = ?volumes,
                "read-deny fixed volumes are not verified attached; reads on them are not gated");
        } else {
            tracing::info!(volumes = ?volumes, "read-deny fixed volumes attached");
        }
    }
}

/// Every fixed local volume, as the two-character names `attach_volumes` takes.
/// DRIVE_FIXED only: read-deny and capture both cover documents at rest on this
/// machine, and removable/network volumes are the other channels' scope.
#[cfg(windows)]
fn fixed_volume_names() -> Vec<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
    const DRIVE_FIXED: u32 = 3;
    let mask = unsafe { GetLogicalDrives() };
    (0..26u32)
        .filter(|n| mask & (1 << n) != 0)
        .filter_map(|n| {
            let letter = (b'A' + n as u8) as char;
            let root: Vec<u16> = format!("{letter}:\\").encode_utf16().chain(Some(0)).collect();
            (unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } == DRIVE_FIXED)
                .then(|| format!("{}:", letter.to_ascii_lowercase()))
        })
        .collect()
}

/// Negotiate the metadata observer and verify every configured local volume.
#[cfg(windows)]
fn send_capture_config(port: windows::Win32::Foundation::HANDLE) -> u64 {
    use windows::Win32::Storage::InstallableFileSystems::FilterSendMessage;
    dlp_agent::capture::observer_ready(false);
    let (policy, _, revision)=dlp_agent::capture::runtime_snapshot();
    let config=match dlp_agent::capture::driver_config_for(&policy){Ok(config)=>config,Err(error)=>{tracing::error!(error=%error,"capture data scope is invalid");return revision;}};
    let mut ack=dlp_agent::capture::DriverAck::default();let mut returned=0;
    let result=unsafe{FilterSendMessage(port,(&*config as *const dlp_agent::capture::DriverConfig).cast(),std::mem::size_of::<dlp_agent::capture::DriverConfig>() as u32,Some((&mut ack as *mut dlp_agent::capture::DriverAck).cast()),std::mem::size_of::<dlp_agent::capture::DriverAck>() as u32,&mut returned)};
    if result.is_err() || returned!=std::mem::size_of::<dlp_agent::capture::DriverAck>() as u32 || !dlp_agent::capture::acknowledge(&ack,&config) {
        if config.mode!=0{tracing::error!("capture observer protocol not acknowledged; matching new kernel is required");}return revision;
    }
    if config.mode!=0 {
        // Sensitivity scope covers every file, so every fixed local volume must
        // be attached — deriving the set from protected_paths would attach
        // nothing and leave the channel silently unprotected.
        let mut volumes:Vec<String> = if policy.scope == dlp_agent::capture::Scope::Sensitivity {
            fixed_volume_names()
        } else {
            policy.protected_paths.iter().map(|p|p.to_string_lossy()[..2].to_owned()).collect()
        };
        volumes.sort_unstable();volumes.dedup();
        if volumes.is_empty(){tracing::error!("capture found no local volume to attach; the channel is not protected");return revision;}
        if let Err(error)=crate::remote::platform::attach_volumes(&volumes){tracing::error!(error=%error,"capture data volumes are not verified attached");return revision;}
    }
    dlp_agent::capture::observer_acknowledged(revision,config.mode!=0);
    revision
}

/// The blocking receive/score/reply loop. Split out so the connect/close
/// bracket stays tidy. Returns Ok when the port closes cleanly.
#[cfg(windows)]
/// Read the driver's read-deny mode from its service registry key (0=off,
/// 1=enforce, 2=monitor). The guard runs as SYSTEM/elevated, so HKLM is readable;
/// any failure returns 0 (incidents simply aren't relabelled). Windows-only.
#[cfg(windows)]
fn driver_read_deny_mode() -> u32 {
    use windows::core::w;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD};
    let mut data: u32 = 0;
    let mut size = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SYSTEM\\CurrentControlSet\\Services\\dlpflt"),
            w!("ExfilReadBlockEnabled"),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut data as *mut u32 as *mut core::ffi::c_void),
            Some(&mut size),
        )
    };
    if rc == ERROR_SUCCESS {
        data
    } else {
        0
    }
}

#[cfg(not(windows))]
fn driver_read_deny_mode() -> u32 {
    0
}

/// Why [`message_loop`] returned.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoopEnd {
    /// The caller's stop flag was set.
    Stopped,
    /// The port closed or errored (driver unloaded) — the supervisor retries.
    PortClosed,
    /// The fingerprint index or the ML policy changed since this connection was
    /// made: reconnect, so the driver drops verdicts cached under the old ones.
    ContentChanged,
}

/// Everything a verdict the DRIVER caches depends on besides the file's bytes.
/// When it differs from its value at connect time, those cached verdicts are
/// stale. The index is identified by how many newer bundles have gone live, the
/// ML policy by its serialized form (thresholds, labels, action).
#[cfg(windows)]
fn content_generation(live: &crate::livebundle::LiveBundle) -> (u64, String) {
    (
        live.reloads(),
        serde_json::to_string(&crate::mlpolicy::active()).unwrap_or_default(),
    )
}

/// How long the receive waits before re-checking the stop flag and the content
/// generation. Also bounds how long an index change can wait for a reconnect on
/// an idle endpoint — the case that matters, because a file the driver cached
/// clean produces NO up-call that could otherwise trigger it.
#[cfg(windows)]
const RECV_WAKE_MS: u32 = 1_000;

#[cfg(windows)]
fn message_loop<R>(
    port: windows::Win32::Foundation::HANDLE,
    shared_cfg: &Arc<RwLock<Config>>,
    live: &crate::livebundle::LiveBundle,
    health: Option<&Arc<SealerHealth>>,
    stop: Option<&Arc<AtomicBool>>,
    connection_lost: &AtomicBool,
    report: &mut R,
) -> Result<LoopEnd>
where
    R: FnMut(UsbIncident, Option<u32>),
{
    use std::sync::atomic::Ordering;

    // Snapshot the EXACT mode sent, before issuing any overlapped receive. A
    // subsequent live policy change then safely cancels/drains and reconnects.
    let connected_bluetooth = snapshot_config(shared_cfg).kguard.bluetooth_mode;
    send_bluetooth_policy(port, connected_bluetooth)?;
    let connected_read_policy = snapshot_config(shared_cfg).kguard.read_policy();
    let live_read_mode = send_read_policy(port, connected_read_policy);
    let connected_capture = send_capture_config(port);
    let stable_reads = negotiate_inspection_cache(port);
    let _publication_binding = stable_reads.then(|| bind_read_publication(port));

    // Read-deny mode the driver is running with: the one just sent, or (old
    // driver / no console policy) the registry value it read at load. In MONITOR
    // the driver classifies + reports but ALLOWS, so a read incident is a
    // WOULD-block, not a real block — relabel below so the console distinguishes
    // the two. A console mode change reconnects (see `connected_read_policy`).
    let monitor = live_read_mode.unwrap_or_else(driver_read_deny_mode) == DLP_EXFILREAD_MONITOR;
    if monitor {
        tracing::info!(
            "read-deny MONITOR mode — reporting would-block incidents without enforcing"
        );
    }
    let connected_generation = content_generation(live);
    detect::fullcache::set_bundle(live.reloads(), live.current());

    // SCAN WORKERS. One serial receive loop meant a single slow scan (a 4 MiB
    // extraction, a capture OBSERVE hold of up to 20 s) stalled every later
    // request behind it until the driver's 500 ms reply timeout fired. Each worker
    // owns its own receive buffer, event and OVERLAPPED and issues its own
    // FilterGetMessage on the SAME connection; FltMgr hands each queued request
    // to one waiting receiver. Decisions are unchanged — only the head-of-line
    // blocking goes. Incidents are handed back over a channel so `report` (not
    // `Send`) stays on this thread.
    let ctl = ScanShared {
        port: SendPort(port),
        shared_cfg,
        live,
        health,
        stop,
        connection_lost,
        connected_generation,
        connected_bluetooth,
        connected_read_policy,
        connected_capture,
        stable_reads,
        monitor,
        done: AtomicBool::new(false),
        end: std::sync::Mutex::new(None),
    };
    let (tx, rx) = std::sync::mpsc::channel::<(UsbIncident, u32)>();
    let outcomes: Vec<Result<()>> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..SCAN_WORKERS)
            .map(|_| {
                let tx = tx.clone();
                let ctl = &ctl;
                scope.spawn(move || {
                    // Whatever ends this worker (return, error, panic) tells the
                    // others to leave too, so none keeps a receive pending on a
                    // connection the supervisor is about to close.
                    struct Leave<'a, 'b>(&'a ScanShared<'b>);
                    impl Drop for Leave<'_, '_> {
                        fn drop(&mut self) { self.0.done.store(true, Ordering::Release); }
                    }
                    let _leave = Leave(ctl);
                    scan_worker(ctl, tx)
                })
            })
            .collect();
        drop(tx);
        while let Ok((incident, pid)) = rx.recv() {
            report(incident, Some(pid));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_else(|_| Err(anyhow::anyhow!("kguard scan worker panicked"))))
            .collect()
    });
    for outcome in outcomes {
        outcome?;
    }
    let end = ctl.end.lock().map(|g| *g).unwrap_or(None).unwrap_or(LoopEnd::PortClosed);
    if end == LoopEnd::Stopped {
        tracing::info!("kguard stop signalled — ending message loop");
    }
    Ok(end)
}

/// Number of concurrent receivers on the scanner connection. Small on purpose:
/// the goal is to stop one slow scan blocking quick ones, not raw throughput,
/// and each worker holds a 4 MiB receive buffer.
#[cfg(windows)]
const SCAN_WORKERS: usize = 3;

/// The port handle crosses threads; the kernel object it names is thread-safe
/// and outlives every worker (the scope joins them before the caller closes it).
#[cfg(windows)]
#[derive(Clone, Copy)]
struct SendPort(windows::Win32::Foundation::HANDLE);
#[cfg(windows)]
unsafe impl Send for SendPort {}
#[cfg(windows)]
unsafe impl Sync for SendPort {}
#[cfg(windows)]
impl SendPort {
    fn get(&self) -> windows::Win32::Foundation::HANDLE { self.0 }
}

/// State every scan worker shares for one connection.
#[cfg(windows)]
struct ScanShared<'a> {
    port: SendPort,
    shared_cfg: &'a Arc<RwLock<Config>>,
    live: &'a crate::livebundle::LiveBundle,
    health: Option<&'a Arc<SealerHealth>>,
    stop: Option<&'a Arc<AtomicBool>>,
    connection_lost: &'a AtomicBool,
    connected_generation: (u64, String),
    connected_bluetooth: crate::bluetooth::Mode,
    connected_read_policy: Option<(u32, bool)>,
    connected_capture: u64,
    stable_reads: bool,
    monitor: bool,
    /// Set when any worker is leaving; the rest follow.
    done: AtomicBool,
    /// Why the connection ended (first reason wins).
    end: std::sync::Mutex<Option<LoopEnd>>,
}

#[cfg(windows)]
impl ScanShared<'_> {
    /// Record the first reason the connection ends and tell every worker.
    fn finish(&self, end: LoopEnd) -> LoopEnd {
        let mut slot = self.end.lock().unwrap_or_else(|p| p.into_inner());
        let first = *slot.get_or_insert(end);
        self.done.store(true, std::sync::atomic::Ordering::Release);
        first
    }
}

/// One receive/score/reply loop. See the note at its call site in `message_loop`.
#[cfg(windows)]
fn scan_worker(ctl: &ScanShared<'_>, incidents: std::sync::mpsc::Sender<(UsbIncident, u32)>) -> Result<()> {
    use std::mem::size_of;
    use std::sync::atomic::Ordering;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_IO_PENDING, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows::Win32::Storage::InstallableFileSystems::{
        FilterGetMessage, FilterReplyMessage, FILTER_MESSAGE_HEADER, FILTER_REPLY_HEADER,
    };
    use windows::Win32::System::Threading::{CreateEventW, ResetEvent, WaitForSingleObject};
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use anyhow::Context as _;

    #[repr(C)]
    struct ReplyMessage {
        header: FILTER_REPLY_HEADER,
        reply: DlpScanReply,
    }
    let port = ctl.port.get();
    let shared_cfg = ctl.shared_cfg;
    let live = ctl.live;
    let health = ctl.health;
    let stop = ctl.stop;
    let connection_lost = ctl.connection_lost;
    let connected_generation = &ctl.connected_generation;
    let connected_bluetooth = ctl.connected_bluetooth;
    let connected_read_policy = ctl.connected_read_policy;
    let connected_capture = ctl.connected_capture;
    let stable_reads = ctl.stable_reads;
    let monitor = ctl.monitor;

    // Receive buffer sized for the filter-manager header + our fixed request
    // header + up to DLP_MAX_CONTENT (4 MiB) of trailing file content, since
    // `FilterGetMessage` fills header + content into ONE buffer (v2 content-over-
    // port). This is a heap allocation, NEVER the stack — 4 MiB would overflow a
    // thread stack. Backed by a `Vec<u64>` so the start is 8-aligned, which the
    // 8-byte-aligned `FILTER_MESSAGE_HEADER`/`DlpScanRequest` require. Allocated
    // once and reused across iterations. We trust the driver's `content_length`
    // (it is our own signed kernel component) but do NOT let a hypothetical driver
    // bug leak a PREVIOUS message's bytes: before each receive we zero the content
    // region up to the high-water mark of content ever placed, so if a message ever
    // reported more content than it actually delivered, the unfilled tail reads as
    // zeros — never another file's stale bytes (defense-in-depth; audit item
    // "reported content size trusted blindly"). Bytes above the high-water mark are
    // still the Vec's pristine zeros, so this is fully correct at bounded cost.
    let header_size = size_of::<FILTER_MESSAGE_HEADER>();
    let req_size = size_of::<DlpScanRequest>();
    let total_size = header_size + req_size + DLP_MAX_CONTENT;
    let mut backing: Vec<u64> = vec![0u64; total_size.div_ceil(8)];
    let buf_ptr = backing.as_mut_ptr() as *mut u8;
    let content_start = header_size + req_size;
    // Actual body bytes of the previous receive. Earlier bodies were already
    // wiped; zeroing this prefix before each receive clears all previous content.
    let mut content_hw: usize = 0;

    // The receive is OVERLAPPED so the loop can wake without a message: a
    // `FilterGetMessage` that simply blocked could not notice a stop request or
    // an index change until the driver next up-called — and a document the
    // driver has cached clean produces no up-call at all.
    //
    // The OVERLAPPED is boxed and lives for the whole loop, and every path that
    // abandons a pending receive CANCELS it and WAITS for the completion before
    // the buffer or the OVERLAPPED is touched again — the same rule
    // `ml::watch::drain_pending` enforces, for the same reason: the kernel
    // writes into both until the I/O has actually completed.
    let event = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
        .context("creating the kguard receive event")?;
    let mut ovl = Box::new(OVERLAPPED { hEvent: event, ..Default::default() });
    let drain = |ovl: &OVERLAPPED| -> Option<usize> {
        // Some(bytes) = completion raced cancellation and must be answered;
        // None = cancelled or failed. Always wait before reusing the buffer.
        unsafe {
            let _ = CancelIoEx(port, Some(ovl));
            let mut n = 0u32;
            GetOverlappedResult(port, ovl, &mut n, true).ok().map(|_| n as usize)
        }
    };
    let wants_to_leave = || -> Option<LoopEnd> {
        // Another worker already decided why the connection ends: follow it.
        if ctl.done.load(Ordering::Acquire) {
            let slot = ctl.end.lock().unwrap_or_else(|p| p.into_inner());
            return Some(slot.unwrap_or(LoopEnd::PortClosed));
        }
        if stop.is_some_and(|s| s.load(Ordering::Relaxed)) {
            return Some(ctl.finish(LoopEnd::Stopped));
        }
        if connection_lost.load(Ordering::Acquire) {
            tracing::warn!("reader push connection ended; reconnecting the scanner");
            return Some(ctl.finish(LoopEnd::PortClosed));
        }
        if content_generation(live) != *connected_generation
            || snapshot_config(shared_cfg).kguard.bluetooth_mode != connected_bluetooth
            || snapshot_config(shared_cfg).kguard.read_policy() != connected_read_policy
            || dlp_agent::capture::revision() != connected_capture
        {
            return Some(ctl.finish(LoopEnd::ContentChanged));
        }
        None
    };
    // Set when a message raced a cancel: answer it, THEN leave.
    let mut leave_after_reply: Option<LoopEnd> = None;

    let end = 'recv: loop {
        if let Some(end) = leave_after_reply.take().or_else(wants_to_leave) {
            break 'recv end;
        }

        // Clear any content a PRIOR message left in the buffer before receiving the
        // next one, so an under-delivered message can never expose stale bytes (see
        // the buffer comment above). SAFETY: [content_start, content_start+content_hw)
        // is within the `total_size`-byte allocation (content_hw <= DLP_MAX_CONTENT).
        if content_hw > 0 {
            unsafe { std::ptr::write_bytes(buf_ptr.add(content_start), 0, content_hw) };
        }

        unsafe {
            let _ = ResetEvent(event);
        }
        *ovl = OVERLAPPED { hEvent: event, ..Default::default() };
        let recv = unsafe {
            FilterGetMessage(
                port,
                buf_ptr as *mut FILTER_MESSAGE_HEADER,
                total_size as u32,
                Some(&mut *ovl),
            )
        };
        let received = match recv {
            Ok(()) => {
                // Even immediate completion must provide its actual byte count.
                let mut n = 0u32;
                match unsafe { GetOverlappedResult(port, &*ovl, &mut n, false) } {
                    Ok(()) => n as usize,
                    Err(e) => {
                        if let Some(n) = drain(&ovl) { n }
                        else {
                            tracing::warn!(error = %e, "FilterGetMessage immediate completion length unavailable");
                            break 'recv LoopEnd::PortClosed;
                        }
                    }
                }
            }
            Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => {
                // Wait for the message, waking every RECV_WAKE_MS to look at the
                // stop flag and the content generation.
                loop {
                    match unsafe { WaitForSingleObject(event, RECV_WAKE_MS) } {
                        WAIT_OBJECT_0 => {
                            let mut n = 0u32;
                            match unsafe { GetOverlappedResult(port, &*ovl, &mut n, false) } {
                                Ok(()) => break n as usize,
                                Err(e) => {
                                    // A signalled event does not prove the I/O
                                    // finished — drain before leaving either way.
                                    if let Some(n) = drain(&ovl) {
                                        break n;
                                    }
                                    tracing::warn!(error = %e, "FilterGetMessage completed with an error — ending kguard loop");
                                    break 'recv LoopEnd::PortClosed;
                                }
                            }
                        }
                        WAIT_TIMEOUT => {
                            if let Some(end) = wants_to_leave() {
                                if let Some(n) = drain(&ovl) {
                                    // A scan arrived in the same instant: answer
                                    // it (with the CURRENT bundle), then leave.
                                    leave_after_reply = Some(end);
                                    break n;
                                }
                                break 'recv end;
                            }
                        }
                        other => {
                            tracing::warn!(code = other.0, "kguard receive wait failed — ending kguard loop");
                            let _ = drain(&ovl);
                            break 'recv LoopEnd::PortClosed;
                        }
                    }
                }
            }
            Err(e) => {
                // Port closed (driver unloaded) or a transient error: stop the loop
                // and let the caller decide whether to reconnect.
                tracing::warn!(error = %e, "FilterGetMessage returned error — ending kguard loop");
                break 'recv LoopEnd::PortClosed;
            }
        };

        // All storage is initialized, but only completed bytes belong to this
        // message. A partial Filter Manager header has no trustworthy MessageId.
        let buffer = unsafe { std::slice::from_raw_parts(buf_ptr, total_size) };
        let payload = match received_scan_payload(buffer, received, header_size) {
            Some(payload) => payload,
            None => {
                tracing::warn!(received, header_size, "invalid FilterGetMessage completion length; reconnecting without using stale header");
                break 'recv LoopEnd::PortClosed;
            }
        };
        // The previous contents were wiped before this receive. Also wipe extra
        // actual bytes of a malformed packet, even if its declared length is zero.
        content_hw = received.saturating_sub(content_start).min(DLP_MAX_CONTENT);
        // The driver's reply clock is already running: every budget below is
        // measured from here.
        let received_at = std::time::Instant::now();
        let (mut req, valid_frame) = match decode_scan_payload(payload) {
            Ok(request) => (request, true),
            Err(error) => {
                tracing::warn!(?error, received, "invalid scan frame; replying UNKNOWN without classification");
                let mut request: DlpScanRequest = unsafe { std::mem::zeroed() };
                request.file_id = available_file_id(payload);
                (request, false)
            }
        };

        // Fresh config snapshot per scan so a live whitelist re-sync (run-endpoint)
        // takes effect without a restart; standalone usb-guard's config is fixed.
        let cfg = snapshot_config(shared_cfg);
        let kg = &cfg.kguard;
        // Guard-side sealer-health gate: healthy iff a real signal says so;
        // absent signal (standalone usb-guard has no in-process sealer) ⇒ treat as
        // healthy to preserve today's allow-pending-seal behaviour exactly.
        let sealer_healthy = health
            .map(|h| h.is_healthy(kg.sealer_health_timeout_secs.saturating_mul(1000)))
            .unwrap_or(true);

        // The complete Filter Manager header was bounded by `received` above.
        let message_id = unsafe { (*(buf_ptr as *const FILTER_MESSAGE_HEADER)).MessageId };
        let wire_reason = req.reason;
        let is_remote = remote_reason(wire_reason);

        // Decode the inline path (bytes → UTF-16 units), bounded.
        let nchars = (req.path_length as usize / 2).min(DLP_MAX_PATH_CHARS);
        let device_path = String::from_utf16_lossy(&req.path[..nchars]);

        // Guard the wire version: a mismatch means driver/client are out of sync
        // — fail-safe per fail_block rather than misparse the payload.
        let (block_opt, mut incident, reply_override) = if !valid_frame {
            (None, None, Some(DLP_VERDICT_NOVERDICT))
        } else if wire_reason == dlp_agent::capture::OBSERVE_REASON {
            let hold_started = std::time::Instant::now();
            match dlp_agent::capture::authorize_sensitive_reader(req.process_id, &|| dlp_agent::notify::on_capture_wait(&cfg.notify, dlp_agent::usersession::process_session(req.process_id))) {
                Ok(()) => (Some(false), None, Some(DLP_VERDICT_ALLOW)),
                Err(error) => {
                    tracing::warn!(elapsed_ms = hold_started.elapsed().as_millis() as u64, error=format_args!("{error:#}"),"sensitive reader capture protection is unverified; protected read must fail closed in Enforce");
                    (None, None, Some(DLP_VERDICT_PENDING))
                }
            }
        } else {
            // The content that FOLLOWS the fixed header in the same buffer,
            // bounded to the 4 MiB cap. SAFETY: content occupies
            // [header_size + req_size, +content_len) inside the allocation.
            let content_len = req.content_length as usize;
            let content = &payload[req_size..req_size + content_len];
            let truncated = req.truncated != 0;
            // Score the in-memory content (NO file re-open), or fall back to the
            // configured fail behavior. `req.reason` selects the write vs
            // read-deny incident labelling (verdict semantics are identical).
            // One snapshot per scan: the whole decision uses a single bundle
            // even if the watcher swaps in a newer one mid-scan.
            let bundle = live.current();
            detect::fullcache::set_bundle(live.reloads(), bundle.clone());
            let identity = (req.hash_complete == 1).then(|| (crate::ml::CacheKey::from_bytes(req.content_hash), req.file_size));
            req.reason = classification_reason(req.reason);
            let filename = basename_of(&device_path);
            // Large content on a synchronous read is scored within the reply
            // budget or held PENDING (see detect::bounded), never left to time
            // out into the fail mode.
            let mut precomputed = None;
            let mut hold = false;
            let own_log = wire_reason == DLP_REASON_READ && is_agent_own_log(&device_path);
            if wire_reason == DLP_REASON_READ && !own_log && content.len() > detect::bounded::INLINE_MAX_BYTES {
                if let Some(b) = bundle.as_ref() {
                    if identity.and_then(|(key, _)| detect::fullcache::lookup(key, &filename)).is_none() {
                        let store = identity.filter(|_| !truncated).map(|(key, _)| (key, filename.clone(), b.clone()));
                        let on_done = move |v: &detect::Verdict| {
                            if let Some((key, name, b)) = store {
                                detect::fullcache::store(key, &name, &b, v);
                            }
                        };
                        match detect::bounded::verdict_within(content, &filename, b, received_at + detect::bounded::BUDGET, on_done) {
                            detect::bounded::Bounded::Ready(v) => precomputed = Some(v),
                            detect::bounded::Bounded::Pending => hold = true,
                        }
                    }
                }
            }
            if own_log {
                // The agent's own log: written only by this service, never
                // sensitive, and re-read by anything that tails it. Scoring
                // it each time cost seconds per append (see is_agent_own_log).
                (Some(false), None, Some(DLP_VERDICT_ALLOW))
            } else if hold {
                tracing::info!(pid = req.process_id, filename = %filename, content_len,
                    "large read held until its inspection completes (this open is denied; the next one gets the verdict)");
                (None, None, Some(DLP_VERDICT_PENDING))
            } else if cached_scan_needs_content(wire_reason, identity, &filename) {
                (None, None, Some(DLP_VERDICT_RESCAN))
            } else {
                let (block, incident) = decide_with_verdict(&cfg, kg, bundle.as_deref(), &device_path, content, truncated, wire_reason, sealer_healthy, identity, precomputed);
                let override_reply = if block.is_none() && req.reason == DLP_REASON_READ {
                    // Unknown bytes still consult current ML and policy on every
                    // metadata request. Only the configured policy may deny an
                    // unclassified read; startup adds no implicit restriction.
                    let unsupported = identity.and_then(|(key, _)| detect::fullcache::lookup(key, &filename))
                        .is_some_and(|v| matches!(v.extraction, detect::Extraction::Unreadable { reason } if reason == "unsupported-format"));
                    unknown_read_reply(wire_reason, detect::decide::deny_unclassified(), stable_reads, unsupported)
                } else { None };
                (block, incident, override_reply)
            }
        };

        // Monitor mode: a read-reason "block" is really a WOULD-block — the driver
        // classified and reported it but ALLOWED the read. Relabel the incident so
        // the console/audit shows measured coverage, not a real block. Only the READ
        // reason (read-deny) is affected; write-path incidents are untouched.
        if !is_remote && monitor && req.reason == DLP_REASON_READ {
            if let Some(inc) = incident.as_mut() {
                if inc.note.as_deref() == Some("exfil-read-denied") {
                    inc.note = Some("exfil-read-would-block".to_string());
                }
            }
        }

        if let Some(inc) = incident.as_mut() { remote_incident_context(inc, wire_reason, block_opt); }

        if req.reason == DLP_REASON_BLUETOOTH
            && kg.bluetooth_mode == crate::bluetooth::Mode::Monitor
        {
            if let Some(inc) = incident.as_mut() {
                inc.action_taken = ActionTaken::Audited;
                inc.note = Some("bluetooth-read-would-block".into());
            }
        }

        // Reply to the driver.
        let mut out: ReplyMessage = unsafe { std::mem::zeroed() };
        out.header.MessageId = message_id;
        out.header.Status = windows::Win32::Foundation::NTSTATUS(0); // STATUS_SUCCESS
        out.reply.file_id = req.file_id;
        // Some(true)=block, Some(false)=allow, None=could-not-score. The driver reads
        // the VERDICT field (not the header status); NOVERDICT tells it to fail safe
        // AND cache nothing, so a file read before the bundle loaded is never cached
        // clean (startup blind-window fix).
        out.reply.verdict = scan_reply_verdict(wire_reason, block_opt, reply_override, detect::decide::deny_unclassified());

        let sent = unsafe {
            FilterReplyMessage(port, &out.header, size_of::<ReplyMessage>() as u32)
        };
        let elapsed_ms = received_at.elapsed().as_millis() as u64;
        if let Err(e) = sent {
            tracing::warn!(error = %e, pid = req.process_id, image = %process_image(req.process_id),
                filename = %basename_of(&device_path), content_len = req.content_length, elapsed_ms,
                "FilterReplyMessage failed — the driver will apply FailMode");
        } else if elapsed_ms >= 250 {
            tracing::warn!(pid = req.process_id, image = %process_image(req.process_id),
                filename = %basename_of(&device_path), content_len = req.content_length, elapsed_ms,
                "slow scan reply (driver timeout is 500 ms)");
        }

        // The endpoint sink only hands audit metadata to its bounded spooler.
        // Reply first; neither HTTP nor disk persistence runs on this loop.
        if let Some(inc) = incident {
            let _ = incidents.send((inc, req.process_id));
        }
    };

    // No receive is pending on any path that reaches here (each break above
    // either never issued one, saw it complete, or drained it).
    unsafe {
        let _ = CloseHandle(event);
    }
    ctl.finish(end);
    Ok(())
}

/// `DLP_READ_POLICY` (dlp-minifilter/src/read_policy.h): the read-deny mode and
/// fail behaviour, applied by the running driver without a reboot.
pub const DLP_READ_POLICY_VERSION: u32 = 0x5070_6c44; // "DlpP"
pub const DLP_READ_POLICY_PROTOCOL: u32 = 1;

/// Wire mirror of `DLP_READ_POLICY`. Size-locked to 16 bytes in the tests.
#[repr(C)]
pub struct ReadPolicyMessage {
    pub version: u32,
    pub protocol: u32,
    pub mode: u32,
    pub fail_block: u32,
}

impl ReadPolicyMessage {
    pub fn new(mode: u32, fail_block: bool) -> Self {
        ReadPolicyMessage {
            version: DLP_READ_POLICY_VERSION,
            protocol: DLP_READ_POLICY_PROTOCOL,
            mode,
            fail_block: fail_block as u32,
        }
    }
}

/// Set the running driver's read-deny mode + fail behaviour on the scanner
/// connection. Returns the mode now in force, or `None` when there is no console
/// policy to send or the driver predates the message. An older driver still
/// enforces the registry value it read at load, so that is a warning (the new
/// mode applies after a restart), not a reason to stop scanning.
#[cfg(windows)]
fn send_read_policy(port: windows::Win32::Foundation::HANDLE, policy: Option<(u32, bool)>) -> Option<u32> {
    use windows::Win32::Storage::InstallableFileSystems::FilterSendMessage;
    let (mode, fail_block) = policy?;
    let msg = ReadPolicyMessage::new(mode, fail_block);
    match unsafe {
        FilterSendMessage(port, &msg as *const _ as *const core::ffi::c_void,
            core::mem::size_of_val(&msg) as u32, None, 0, &mut 0u32)
    } {
        Ok(()) => {
            tracing::info!(mode, fail_block, "read-deny policy applied to the running driver");
            Some(mode)
        }
        Err(e) => {
            tracing::warn!(error = %e, mode, fail_block,
                "driver does not accept live read-deny policy; the new mode applies only after a restart (update the driver)");
            None
        }
    }
}

/// Negotiate on the scanner connection. An old driver rejects the magic/version;
/// propagate that error so the supervisor reports failure, never false protection.
#[cfg(windows)]
fn send_bluetooth_policy(
    port: windows::Win32::Foundation::HANDLE,
    mode: crate::bluetooth::Mode,
) -> Result<()> {
    use windows::Win32::Storage::InstallableFileSystems::FilterSendMessage;
    let msg = crate::bluetooth::PolicyMessage {
        magic: crate::bluetooth::POLICY_MAGIC,
        protocol: crate::bluetooth::PROTOCOL,
        mode: mode.wire(),
    };
    unsafe {
        FilterSendMessage(port, &msg as *const _ as *const core::ffi::c_void,
            core::mem::size_of_val(&msg) as u32, None, 0, &mut 0u32)
    }.map_err(|e| anyhow::anyhow!("Bluetooth policy handshake failed; deploy matching driver and agent: {e}"))?;
    if mode != crate::bluetooth::Mode::Off {
        attach_bluetooth_volumes();
    }
    tracing::info!(?mode, "Bluetooth driver policy applied");
    Ok(())
}

#[cfg(windows)]
fn attach_bluetooth_volumes() {
    use windows::core::{HSTRING, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_FLT_INSTANCE_ALTITUDE_COLLISION,
        ERROR_FLT_INSTANCE_NAME_COLLISION};
    use windows::Win32::Storage::FileSystem::{FindFirstVolumeW, FindNextVolumeW,
        FindVolumeClose, GetLogicalDrives, GetDriveTypeW};
    use windows::Win32::Storage::InstallableFileSystems::FilterAttach;
    let attach = |volume: &str| {
        match unsafe { FilterAttach(&HSTRING::from("dlpflt"), &HSTRING::from(volume),
            PCWSTR::null(), 0, PWSTR::null()) } {
            Ok(()) => tracing::info!(volume, "Bluetooth source volume attached"),
            Err(e) if e.code() == ERROR_FLT_INSTANCE_NAME_COLLISION
                || e.code() == ERROR_FLT_INSTANCE_ALTITUDE_COLLISION => {},
            Err(e) => tracing::warn!(volume, error = %e,
                "Bluetooth source volume attach failed; this volume is not confirmed protected"),
        }
    };
    // Volume GUIDs cover local volumes mounted into folders as well as letters.
    let mut name = [0u16; 1024];
    match unsafe { FindFirstVolumeW(&mut name) } {
        Ok(find) => {
            loop {
                let len = name.iter().position(|&x| x == 0).unwrap_or(name.len());
                attach(&String::from_utf16_lossy(&name[..len]));
                if unsafe { FindNextVolumeW(find, &mut name) }.is_err() { break; }
            }
            unsafe { let _ = FindVolumeClose(find); }
        }
        Err(e) => tracing::error!(error = %e, "Bluetooth source-volume enumeration failed"),
    }
    // FindFirstVolume excludes mapped network drives. New mounts are handled by
    // the driver's InstanceSetup while Bluetooth mode is active.
    let mask = unsafe { GetLogicalDrives() };
    for n in 0..26 {
        if mask & (1 << n) != 0 {
            let drive = format!("{}:", (b'A' + n) as char);
            let root: Vec<u16> = format!("{drive}\\").encode_utf16().chain(Some(0)).collect();
            if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } == 4 { attach(&drive); }
        }
    }
}

#[cfg(windows)]
fn decide_bluetooth(
    kg: &KguardConfig, bundle: Option<&Bundle>, path: &str, content: &[u8], truncated: bool,
) -> (Option<bool>, Option<UsbIncident>) {
    let filename = basename_of(path);
    let mut verdict = bundle.map(|b| detect::verdict_bytes(content, &filename, b));
    if let Some(v) = verdict.as_mut() {
        // Cache lookup + bounded background enqueue only. Never inline inference.
        v.ml = detect::decide::read_path_ml_bounded(content, &filename, truncated).0;
    }
    let decision = crate::bluetooth::decide(verdict.as_ref(),
        &detect::Bands::new(kg.block_at, kg.coverage_block_at),
        !crate::mlpolicy::active().is_inert(), truncated);
    match decision {
        crate::bluetooth::Decision::Sensitive => {
            let inc = incident_for(path, verdict.unwrap(), true,
                crate::bluetooth::CHANNEL, DLP_REASON_BLUETOOTH);
            (Some(true), inc)
        }
        crate::bluetooth::Decision::Clean => (Some(false), None),
        crate::bluetooth::Decision::Unknown(reason) => {
            crate::ml::queue::note_deny_unclassified();
            tracing::debug!(reason, "Bluetooth transfer unverifiable; no clean verdict cached");
            (None, None)
        }
    }
}

/// The basename (final path component) of an NT device path, used only to give
/// extraction the file extension so it picks the right format. Splits on both NT
/// (`\`) and DOS/POSIX (`/`) separators; falls back to the whole path when the
/// last component is empty (trailing separator). Never panics.
fn basename_of(path: &str) -> String {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    if base.is_empty() {
        path.to_string()
    } else {
        base.to_string()
    }
}

/// Where the service writes its log (`init_file_logging`).
pub(crate) const AGENT_LOG_DIR: &str = r"C:\ProgramData\DLPAgent\logs";
/// The live log and the copy rotated at start-up.
const AGENT_LOG_NAMES: &[&str] = &["dlp-agent.log", "dlp-agent.log.1"];

/// Whether a read targets the service's own log. Anything tailing it (an admin's
/// `Get-Content -Wait`) re-opened a multi-megabyte file after every append, and
/// each open cost a full inspection that outlived the driver's reply timeout.
///
/// The name alone is not trusted: ordinary users may create files in the logs
/// directory. The file must be a plain file with a single link whose owner is
/// SYSTEM or Administrators. A user-created file is owned by that user, and a
/// hard link planted under the log's name (which could carry an admin-owned
/// sensitive file's owner) has a second link, so neither is exempted.
#[cfg(windows)]
fn is_agent_own_log(device_path: &str) -> bool {
    let Some(path) = ntvol::dos_path(device_path) else { return false };
    let (Some(parent), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return false;
    };
    parent.to_string_lossy().eq_ignore_ascii_case(AGENT_LOG_DIR)
        && AGENT_LOG_NAMES.iter().any(|n| n.eq_ignore_ascii_case(name))
        && single_link_owned_by_system(&path)
}

#[cfg(not(windows))]
fn is_agent_own_log(_device_path: &str) -> bool {
    false
}

#[cfg(windows)]
fn single_link_owned_by_system(path: &std::path::Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT};
    use windows::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    use windows::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT,
    };
    const READ_CONTROL: u32 = 0x0002_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    // This service's own opens are passed through by the driver (self-skip).
    let Ok(file) = std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(7)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    else {
        return false;
    };
    let handle = HANDLE(file.as_raw_handle());
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(handle, &mut info) }.is_err()
        || info.nNumberOfLinks != 1
        || info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY.0 | FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
    {
        return false;
    }
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let rc = unsafe {
        GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, Some(&mut descriptor))
    };
    if rc.0 != 0 || owner.0.is_null() {
        if !descriptor.0.is_null() {
            unsafe { let _ = LocalFree(HLOCAL(descriptor.0)); }
        }
        return false;
    }
    let mut text = PWSTR::null();
    let ok = unsafe { ConvertSidToStringSidW(owner, &mut text) }.is_ok() && !text.is_null();
    let sid = if ok { unsafe { text.to_string().unwrap_or_default() } } else { String::new() };
    unsafe {
        if ok { let _ = LocalFree(HLOCAL(text.0 as *mut core::ffi::c_void)); }
        let _ = LocalFree(HLOCAL(descriptor.0));
    }
    sid == "S-1-5-18" || sid == "S-1-5-32-544"
}

/// Image path of a process for diagnostics; empty when it cannot be read.
#[cfg(windows)]
fn process_image(pid: u32) -> String {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
        return String::new();
    };
    let mut buf = [0u16; 1024];
    let mut size = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, PROCESS_NAME_FORMAT(0), PWSTR(buf.as_mut_ptr()), &mut size) }.is_ok();
    unsafe { let _ = CloseHandle(handle); }
    if ok { String::from_utf16_lossy(&buf[..size as usize]) } else { String::new() }
}

#[cfg(windows)]
fn negotiate_inspection_cache(port: windows::Win32::Foundation::HANDLE) -> bool {
    use windows::Win32::Storage::InstallableFileSystems::FilterSendMessage;
    let protocol = [0x49706c44u32, 2];
    let mut returned = 0;
    let stable = unsafe { FilterSendMessage(port, protocol.as_ptr().cast(), 8, None, 0, &mut returned) }.is_ok();
    let negotiated = stable || unsafe { FilterSendMessage(port, [0x49706c44u32, 1].as_ptr().cast(), 8, None, 0, &mut returned) }.is_ok();
    tracing::info!(negotiated, stable, "read inspection metadata protocol");
    stable
}

#[cfg(windows)]
fn bind_read_publication(port: windows::Win32::Foundation::HANDLE) -> dlp_agent::readstate::Binding<'static> {
    use anyhow::Context as _;
    use windows::Win32::Storage::InstallableFileSystems::FilterSendMessage;
    let raw = port.0 as usize;
    // Binding drop waits for a publication callback before this borrowed port
    // closes. Messages perform only bounded in-kernel invalidation, never I/O.
    dlp_agent::readstate::bind(std::sync::Arc::new(move |phase, policy| {
        let port = windows::Win32::Foundation::HANDLE(raw as *mut core::ffi::c_void);
        let mut returned = 0;
        let change = [0x4d706c44u32, phase, policy as u32, 0];
        unsafe { FilterSendMessage(port, change.as_ptr().cast(), 16, None, 0, &mut returned) }
            .context("classification publication rejected by the driver; active state retained")?;
        anyhow::ensure!(returned == 0, "classification publication acknowledgement is malformed");
        // A rejected BEGIN is a real refusal (including immutable lease freeze),
        // never permission to downgrade the protocol and publish regardless.
        Ok(())
    }))
}

/// Compute the block decision + optional incident for one requested file. The
/// driver already read the file IN-KERNEL and shipped the bytes inline (v2
/// content-over-port), so we score `content` directly with `verdict_bytes` and
/// NEVER re-open the file — that was the source of the CLEANUP sharing violation.
/// `device_path` is used only as the incident/display label and to derive the
/// filename for extension-based extraction; `content` is NEVER logged. With no
/// verified bundle we honor `fail_block` (unless a whitelisted Encrypt
/// destination stands aside first — see `write_scan_override`).
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
fn decide_with_identity(
    cfg: &Config, kg: &KguardConfig, bundle: Option<&Bundle>, device_path: &str,
    content: &[u8], truncated: bool, reason: u32, sealer_healthy: bool,
    identity: Option<(crate::ml::CacheKey, u64)>,
) -> (Option<bool>, Option<UsbIncident>) {
    decide_with_verdict(cfg, kg, bundle, device_path, content, truncated, reason, sealer_healthy, identity, None)
}

/// [`decide_with_identity`] with the fingerprint verdict for `content` already
/// computed off the reply path (`detect::bounded`); `None` scores it inline.
#[allow(clippy::too_many_arguments)]
fn decide_with_verdict(
    cfg: &Config, kg: &KguardConfig, bundle: Option<&Bundle>, device_path: &str,
    content: &[u8], truncated: bool, reason: u32, sealer_healthy: bool,
    identity: Option<(crate::ml::CacheKey, u64)>, precomputed: Option<detect::Verdict>,
) -> (Option<bool>, Option<UsbIncident>) {
    // The remote scope makes an independent access decision from sensitivity;
    // retain it before normalizing the content/ML execution path to READ.
    let is_remote = remote_reason(reason);
    let is_capture = capture_read_reason(reason);
    // Keep this invariant at the classifier entry too: a remote/cached READ
    // can never fall into inline WRITE inference or encryption exemptions.
    let reason = classification_reason(reason);
    if reason == DLP_REASON_BLUETOOTH {
        return decide_bluetooth(kg, bundle, device_path, content, truncated);
    }

    // Authenticated ciphertext still requires export authorization. A receipt
    // bound to the driver's WHOLE hash also covers envelopes beyond its inline
    // payload cap; a partial hash never proves successful authentication.
    if content.starts_with(&DLPENC_MAGIC) && reason != DLP_REASON_READ && cfg.usb.enabled {
        // Authentication proves encryption, not export authorization. Also
        // require the actual destination's Encrypt rule and its selected KEK.
        if let Some(device) = resolve_device_identity(device_path) {
            let (action, _) = crate::usb::policy::decide(&cfg.usb.to_policy(), &device);
            let (_, selected_key, _) = cfg.usb.encrypt_params(&device);
            if action == Action::Encrypt && sealer_healthy {
                let verified_key = identity.and_then(|(key, _)| crate::crypto::verified::key_id_for_digest(key.as_bytes()))
                    .or_else(|| if !truncated { crate::crypto::verified::key_id(content) } else { None });
                if let Some(key_id) = verified_key {
                    if selected_key.as_deref().map(|key| key == key_id).unwrap_or_else(|| crate::crypto::verified::is_active(&key_id)) {
                        if truncated { return (Some(false), None); }
                        if let Some(pass) = envelope_passthrough(content, reason) { return (Some(pass.0), pass.1); }
                    }
                } else if !truncated { crate::crypto::verified::request(content); }
            }
        }
    }

    // Derive a synthetic filename (basename of the NT path) so extraction picks
    // the right format from the extension. `verdict_bytes` is infallible —
    // unreadable/unsupported content is a valid verdict, not an error. No
    // bundle ⇒ no verdict ⇒ fail per `fail_block` below (unless an Encrypt
    // destination overrides — the monitor seals fail-secure without a bundle).
    let filename = basename_of(device_path);
    let full = identity.and_then(|(key, _)| detect::fullcache::lookup(key, &filename));
    // Fullcache proves complete bytes; extraction completeness is still checked
    // separately below. An incomplete parser result must not trigger full I/O
    // repeatedly, and must never authorize CLEAN.
    let fingerprint_complete = !truncated || full.is_some();
    if reason == DLP_REASON_READ && !fingerprint_complete {
        if let Some((key, _)) = identity {
            if let Some(path) = ntvol::dos_path(device_path) {
                detect::fullcache::request(key, path, filename.clone());
            }
        }
    }
    let mut verdict = bundle.map(|b| full.or(precomputed).unwrap_or_else(|| detect::verdict_bytes(content, &filename, b)));
    // Capture classification has two independent positive signals. A missing
    // fingerprint bundle cannot suppress an already known ML positive, but it
    // can never establish CLEAN. This placeholder carries that missing signal
    // through the same cache-only ML path; it is never stored or reported.
    if is_capture && verdict.is_none() {
        verdict = Some(detect::Verdict {
            file_name: filename.clone(), file_sha256: String::new(),
            extraction: detect::Extraction::Unreadable { reason: "fingerprints-unavailable".into() },
            idm: Vec::new(), edm: Vec::new(), ml: None,
        });
    }
    if !truncated {
        if let (Some((key, _)), Some(b), Some(v)) = (identity, bundle, verdict.as_ref()) {
            detect::fullcache::store(key, &filename, b, v);
        }
    }

    let unsupported = verdict.as_ref().is_some_and(|v| matches!(&v.extraction,
        detect::Extraction::Unreadable { reason } if reason == "unsupported-format"));
    // The SECOND detection signal, attached to the verdict BEFORE any block
    // decision is taken — where the contract says it may run, and only there:
    //
    // * WRITE scan — the driver is not blocked on our reply the way the read
    //   up-call is, so the model runs inline on the async budget. This is the
    //   path that catches a classified document that was never fingerprinted:
    //   a plan drafted this morning, copied to a stick.
    // * READ scan (`DLP_REASON_READ`) — a SYNCHRONOUS kernel up-call with the
    //   filesystem stack waiting on us. A DistilBERT forward pass has no place
    //   in that budget, so the model is CONSULTED, never run: a content-keyed
    //   lookup in `ml::cache` (a SHA-256 of the buffer the driver already gave
    //   us plus a `HashMap` read) answers with what an off-path producer — the
    //   at-creation watcher, the at-rest walker, or the WRITE deposit two lines
    //   above — already learned about exactly these bytes. A MISS hands the
    //   bytes to the background queue and degrades to fingerprints alone, which
    //   is precisely the pre-cache behaviour.
    //
    // Every helper returns `None`/`Inert` while the console policy is inert, so
    // an endpoint with the feature off produces byte-identical verdicts.
    if !fingerprint_complete {
        if let Some(v) = verdict.as_mut() {
            v.extraction = detect::Extraction::Incomplete { format: "prefix".into(), reason: "content-truncated".into() };
        }
    }
    let mut read_cache_miss = false;
    if let Some(v) = verdict.as_mut() {
        if reason == DLP_REASON_READ {
            let (ml, miss) = if let Some((key, _)) = identity {
                use detect::decide::CacheOutcome;
                match detect::decide::ml_from_cache_key(key, &filename) {
                    CacheOutcome::Inert => (None, false),
                    CacheOutcome::Hit(ml) => (Some(ml), false),
                    CacheOutcome::Miss => (detect::decide::ml_unclassified_result(), true),
                }
            } else {
                use detect::decide::CacheOutcome;
                match detect::decide::ml_from_cache(content, &filename) {
                    CacheOutcome::Inert => (None, false),
                    CacheOutcome::Hit(ml) => (Some(ml), false),
                    CacheOutcome::Miss => (detect::decide::ml_unclassified_result(), true),
                }
            };
            v.ml = ml;
            read_cache_miss = miss;
            if !unsupported && !crate::mlpolicy::active().is_inert() && (miss || !fingerprint_complete) {
                if let Some((key, size)) = identity {
                    if let Some(path) = ntvol::dos_path(device_path) {
                        let _ = crate::ml::queue::enqueue_read_path(key, path, filename.clone(), size);
                    }
                } else {
                    let _ = crate::ml::queue::enqueue_read_bytes(crate::ml::VerdictCache::key_for(content), content.to_vec(), filename.clone(), truncated);
                }
            }
        } else {
            // WRITE: classify inline on the async budget AND deposit the answer,
            // keyed on the driver's prefix, so the same file read later by
            // RustDesk/AnyDesk is already known (contract P4).
            v.ml = detect::decide::ml_for_bytes_caching(content, &filename, truncated);
        }
    }
    if let Some(v) = verdict.as_ref().filter(|_| !content.is_empty()) {
        // DIAGNOSTIC: exactly what the driver shipped for this scan. Label, score
        // and counts only — NEVER content.
        tracing::info!(
            reason,
            filename = %filename,
            path_len = device_path.len(),
            content_len = content.len(),
            extraction = ?v.extraction,
            idm = v.idm.len(),
            edm = v.edm.len(),
            ml = v.ml.as_ref().map(|m| m.status.as_str()).unwrap_or("off"),
            ml_label = v.ml.as_ref().and_then(|m| m.label_id.as_deref()).unwrap_or(""),
            ml_confidence = v.ml.as_ref().map(|m| m.confidence).unwrap_or(0.0),
            "kguard scan decide"
        );
    }

    // Sealer coexistence, defect 2: a WRITE headed to a whitelisted
    // `action = "encrypt"` device defers to the user-mode sealer instead of
    // quarantining what the monitor would seal. Device resolution is the FFI
    // shim (`resolve_device_identity`); the decision matrix is the pure
    // `write_scan_override`. The outer gate here only avoids the resolution
    // FFI on read scans / disabled channel — the pure fn re-checks both.
    if reason != DLP_REASON_READ && cfg.usb.enabled {
        let dev = resolve_device_identity(device_path);
        if let Some((block, incident)) = write_scan_override(
            reason,
            &cfg.usb,
            &cfg.encrypt_bands(),
            dev.as_ref(),
            verdict.as_ref(),
            device_path,
            &kg.channel_label,
            sealer_healthy,
        ) {
            // A destination/sealer policy denial is not a content finding and
            // must not seed the driver's known-sensitive hash cache.
            return (if block { None } else { Some(false) }, incident);
        }
        // None ⇒ no override (unresolved device, non-Encrypt destination, or a
        // block-band verdict under the default `on_block_band = "block"`):
        // fall through to today's behaviour unchanged.
    }

    let v = match verdict {
        Some(v) => v,
        None => {
            // No verified bundle: cannot score. On the READ (read-deny) path return
            // "no verdict" so the driver fails SAFE and caches NOTHING — never poison
            // the read-deny cache with a clean verdict we could not actually produce
            // (the startup blind-window fix). The WRITE path keeps today's
            // fail-per-config behaviour exactly.
            //
            // DELIBERATELY not an ML-only verdict: without a bundle there is no
            // `Verdict` to hang a result on, and `fail_block` here already blocks
            // the write. Synthesising one would mean a second, parallel fail-secure
            // path through the blind window for no protection gain — the model
            // cannot name a document either way.
            if reason == DLP_REASON_READ {
                return (None, None);
            }
            return (None, None);
        }
    };
    if is_capture {
        // The capture driver asks for sensitivity, then independently asks for
        // authorization before exposing a sensitive file. Reporting this as an
        // exfil/read block would be false: no authorization has happened yet.
        // ML Audit affects other channels' disposition, never this sensitivity.
        let sensitive = detect::decide(&v, &detect::Bands::new(kg.block_at, kg.coverage_block_at)).sensitive;
        if sensitive { return (Some(true), None); }
        if bundle.is_some() && fingerprint_complete && v.inspection_complete() && !read_cache_miss {
            return (Some(false), None);
        }
        return (None, None);
    }
    // ---- THE FUSION -----------------------------------------------------
    // Half 1, FINGERPRINT: unchanged, still the two unit-tested band tests.
    let fingerprint_block = if matches!(v.extraction, detect::Extraction::Unreadable { .. }) {
        // Content we can't parse. Fail-secure ONLY on the exfil-to-removable/network
        // (write) path, and only when `fail_block` is set: an unverifiable file must
        // not leave the machine. NEVER on the READ (read-deny classify) path — the
        // driver applies its own `ExfilReadFailBlock` policy to unverifiable reads
        // by exfil PIDs; an agent-side block here would deny ordinary binary/image
        // reads on a genuine-allow verdict. (Unextractable content also yields no
        // ML answer to weigh — `status = "empty"`, never `unavailable` — so this
        // branch behaves exactly as it did before the model existed.)
        false
    } else if reason == DLP_REASON_READ {
        // Read-deny classify path: keep the `block_at` (0.30) band.
        should_block(&v, kg)
    } else {
        // WRITE (or forward-compat unknown) to a NON-whitelisted removable device:
        // apply the tighter containment ceiling (`removable_write_block_at`, 0.15).
        should_block_removable_write(&v, kg)
    };

    // Half 2, ML. BOTH paths weigh a positive model hit; they differ only in what
    // an UNAVAILABLE model means:
    //   WRITE — a hit blocks per `action`, and an unavailable model blocks per
    //           `failBlock` (nothing unverified leaves the machine).
    //   READ  — a hit blocks per `action`, and an unavailable model blocks NOTHING
    //           (a model that will not load must not deny every read on the box).
    // The read arm is what makes the verdict cache mean anything: a document the
    // walker/watcher classified as NUC is denied to an exfil reader here. An
    // earlier version wrote `reason != DLP_REASON_READ && ml_blocks_egress(..)`,
    // which suppressed the fail-block arm by discarding the positive answer with
    // it — every cache hit replied ALLOW and the whole pipeline was inert.
    let ml_block = if reason == DLP_REASON_READ {
        detect::decide::ml_blocks_read(v.ml.as_ref())
    } else {
        detect::decide::ml_blocks_egress(v.ml.as_ref())
    };

    // OR, never AND: fingerprinting cannot see an unregistered document and the
    // model cannot name which document leaked. ML only ever ADDS.
    // Only a positive detection is a cacheable BLOCK. A model failure or
    // incomplete scan remains UNKNOWN even when the failure policy denies it.
    let ml_positive = v.ml.as_ref().is_some_and(|m| m.is_ok() && m.sensitive);
    // Selected positive ML sensitivity remains sensitive when the local ML
    // action is Audit. The separately enabled remote policy decides whether to
    // enforce this result or report would-block. Legacy channels keep their
    // existing ML action semantics.
    let block = fingerprint_block || ((is_remote || ml_block) && ml_positive);

    if reason == DLP_REASON_READ && !block
        && (!fingerprint_complete || !v.inspection_complete() || read_cache_miss)
    {
        // A missing ML result, unreadable format or prefix is UNKNOWN, never
        // a reusable clean verdict. The driver applies the configured unknown
        // policy and retries classification after the background worker runs.
        return (None, None);
    }

    // denyUnclassified (contract P2) — the last word on a read whose content the
    // model has never seen. See `detect::decide::read_path_reply` for the rule,
    // and why a denial here deliberately raises NO incident.
    if detect::decide::read_path_reply(block, read_cache_miss, detect::decide::deny_unclassified())
        .is_none()
    {
        crate::ml::queue::note_deny_unclassified();
        return (None, None);
    }

    // `detect::decide` states the same two halves in the channel-independent form
    // the incident feed reports (`signal`, `severity`); for these bands its
    // fingerprint half is exactly what the band tests above compute — the
    // equivalence is asserted in this module's tests.
    let bands = if reason == DLP_REASON_READ {
        detect::Bands::new(kg.block_at, kg.coverage_block_at)
    } else {
        detect::Bands::new(kg.removable_write_block_at, kg.coverage_block_at)
    };
    let decision = detect::decide(&v, &bands);
    if decision.sensitive {
        // Metadata only — signal, severity, disposition. Never content.
        tracing::info!(
            reason = reason_label(reason),
            signal = decision.signal.as_deref().unwrap_or(""),
            severity = decision.severity.map(|s| s.as_str()).unwrap_or(""),
            block,
            "kguard fusion decision"
        );
    }
    if reason != DLP_REASON_READ && !block &&
        (!fingerprint_complete || !v.inspection_complete()) { return (None, None); }
    let inc = incident_for(device_path, v, block, &kg.channel_label, reason);
    (Some(block), inc)
}

/// Resolve the identity of the volume a driver scan-path targets (sealer
/// coexistence, defect 2). Driver paths are usually NT form
/// `\Device\HarddiskVolumeN\...` (no drive letter — `drive_letter_of` returns
/// `""`); those go through the cached `QueryDosDeviceW` prefix map. A genuine
/// `X:\...` path uses its letter directly. Identity then comes from the SAME
/// `usb::device` IOCTL lookup the monitor's enumeration uses — no duplicated
/// identity logic. `None` ⇒ unresolvable: the caller falls through to today's
/// fail-secure behaviour, never guessing a whitelist match.
#[cfg(windows)]
fn resolve_device_identity(device_path: &str) -> Option<DeviceIdentity> {
    let direct = drive_letter_of(device_path);
    let letter = if direct.is_empty() {
        ntvol::drive_letter_for_nt_path(device_path)?
    } else {
        direct
    };
    crate::usb::device::query_device_identity(&letter).ok()
}

/// NT-volume-prefix → drive-letter map, built via `QueryDosDeviceW` over
/// `A:`..`Z:`, cached process-wide, refreshed once on a lookup miss so a
/// newly-mounted stick resolves without polling. FFI shim only — the prefix
/// matching itself is the pure `letter_for_nt_prefix` in the parent module.
#[cfg(windows)]
mod ntvol {
    use std::collections::HashMap;
    use std::sync::Mutex;

    static CACHE: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

    /// One `QueryDosDeviceW` sweep of the 26 letters. Cheap (no I/O to the
    /// volumes themselves); only run at first use and on a lookup miss.
    fn build_map() -> HashMap<String, String> {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::QueryDosDeviceW;

        let mut map = HashMap::new();
        for i in 0..26u8 {
            let letter = format!("{}:", (b'A' + i) as char);
            let wide: Vec<u16> =
                letter.encode_utf16().chain(std::iter::once(0)).collect();
            let mut buf = [0u16; 1024];
            let n = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buf)) };
            if n == 0 {
                continue; // letter not mapped
            }
            // The buffer holds a MULTI_SZ; the first string is the current
            // device target (e.g. `\Device\HarddiskVolume3`).
            let end = buf.iter().position(|&c| c == 0).unwrap_or(0);
            if end > 0 {
                map.insert(String::from_utf16_lossy(&buf[..end]).to_ascii_uppercase(), letter);
            }
        }
        map
    }

    pub fn dos_path(path: &str) -> Option<std::path::PathBuf> {
        if std::path::Path::new(path).is_absolute() && path.as_bytes().get(1) == Some(&b':') { return Some(path.into()); }
        if let Some(rest) = path.strip_prefix(r"\Device\Mup\") { return Some(format!(r"\\{rest}").into()); }
        let _ = drive_letter_for_nt_path(path)?;
        let guard = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        let map = guard.as_ref()?;
        let upper = path.to_ascii_uppercase();
        map.iter().filter(|(prefix, _)| upper.starts_with(prefix.as_str()) && path.as_bytes().get(prefix.len()) == Some(&b'\\'))
            .max_by_key(|(prefix, _)| prefix.len()).map(|(prefix, drive)| format!("{}{}", drive, &path[prefix.len()..]).into())
    }

    /// Drive letter (`"E:"`) for an NT device path. Consults the cache first;
    /// a miss rebuilds the map once (newly-mounted volumes appear there) and
    /// retries. `None` ⇒ genuinely unmapped (caller fails secure).
    pub fn drive_letter_for_nt_path(path: &str) -> Option<String> {
        let mut guard = match CACHE.lock() {
            Ok(g) => g,
            // The map is plain data — a poisoned lock (panicked holder) is
            // still safe to reuse; never panic the scan loop over it.
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(map) = guard.as_ref() {
            if let Some(letter) = super::letter_for_nt_prefix(map, path) {
                return Some(letter);
            }
        }
        let map = build_map();
        let hit = super::letter_for_nt_prefix(&map, path);
        *guard = Some(map);
        hit
    }
}

// ---------------------------------------------------------------------------
// Non-Windows stub so the crate still builds cross-platform (tests, CI).
// ---------------------------------------------------------------------------
#[cfg(not(windows))]
pub fn run<R>(
    _shared_cfg: &Arc<RwLock<Config>>,
    _storage: &Storage,
    _health: Option<&Arc<SealerHealth>>,
    _stop: Option<&Arc<AtomicBool>>,
    _report: R,
) -> Result<()>
where
    R: FnMut(UsbIncident, Option<u32>),
{
    anyhow::bail!("usb-guard (kernel minifilter port client) is only available on Windows")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{Extraction, IdmMatch};

    // Both real classifier fixtures change process-wide policy/cache slots.
    // Hold the same guard for the entire fixture and reset before unlocking,
    // including when an assertion unwinds, so the parallel harness is safe.
    #[cfg(windows)]
    static CLASSIFIER_GLOBALS: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(windows)]
    struct ClassifierGlobals {
        _guard: std::sync::MutexGuard<'static, ()>,
    }

    #[cfg(windows)]
    impl ClassifierGlobals {
        fn reset() {
            crate::mlpolicy::set_active(crate::mlpolicy::MlPolicy::default());
            crate::ml::queue::set_verdict_cache(None);
            detect::fullcache::set_bundle(0, None);
        }

        fn acquire() -> Self {
            let guard = CLASSIFIER_GLOBALS.lock().unwrap_or_else(|p| p.into_inner());
            Self::reset();
            Self { _guard: guard }
        }
    }

    #[cfg(windows)]
    impl Drop for ClassifierGlobals {
        fn drop(&mut self) {
            Self::reset();
        }
    }

    fn verdict_with(containment: f64, coverage: f64) -> Verdict {
        Verdict {
            file_name: "f.txt".into(),
            file_sha256: "sha".into(),
            extraction: Extraction::Ok { format: "text".into() },
            idm: vec![IdmMatch {
                version_id: "v".into(),
                document_id: "d".into(),
                collection_id: "c".into(),
                title: "t".into(),
                containment,
                coverage,
                matched_count: 1,
                total_count: 1,
                matched_hashes: vec!["1".into()],
            }],
            edm: vec![],
            ml: None,
        }
    }

    fn clean_verdict() -> Verdict {
        Verdict {
            file_name: "f.txt".into(),
            file_sha256: "sha".into(),
            extraction: Extraction::Ok { format: "text".into() },
            idm: vec![],
            edm: vec![],
            ml: None,
        }
    }

    #[cfg(windows)]
    #[test]
    fn capture_classifies_real_fingerprints_and_never_reports_access_enforcement() {
        let _globals = ClassifierGlobals::acquire();
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../dlp-management-server/test/fixtures/bundle-sample");
        let bundle = Arc::new(Bundle::load(&std::fs::read(fixture.join("sample.bundle")).unwrap(),
            &std::fs::read(fixture.join("ca-cert.pem")).unwrap()).unwrap());
        detect::fullcache::set_bundle(501, Some(bundle.clone()));
        let cfg: Config = toml::from_str("server_url='https://localhost:8443'\nca_cert_path='unused'\nstate_dir='unused'\n").unwrap();
        let enrolled = format!("Operation fixture alpha. {}", (1..=12).map(|i| format!(
            "Unit {i} advances to grid reference alpha {i} and holds the river crossing until the fuel convoy has cleared checkpoint delta {i}."
        )).collect::<Vec<_>>().join(" "));
        let clean = b"Coffee with friends at ten, followed by a picnic.";
        for (bytes, truncated, expected) in [
            (enrolled.as_bytes(), false, Some(true)),
            (enrolled.as_bytes(), true, Some(true)),
            (clean.as_slice(), false, Some(false)),
            (clean.as_slice(), true, None),
        ] {
            let result = decide_with_identity(&cfg, &cfg.kguard, Some(&bundle), "capture.txt",
                bytes, truncated, dlp_agent::capture::READ_REASON, true, None);
            assert_eq!(result.0, expected);
            assert!(result.1.is_none(), "classification must not claim that a read or screenshot was blocked");
        }
        let no_bundle = decide_with_identity(&cfg, &cfg.kguard, None, "capture.txt",
            clean, false, dlp_agent::capture::READ_REASON, true, None);
        assert_eq!(no_bundle.0, None, "no detector must never establish CLEAN");
        assert!(no_bundle.1.is_none());
        let unreadable = decide_with_identity(&cfg, &cfg.kguard, Some(&bundle), "capture.unsupported",
            &[0, 1, 2, 3], false, dlp_agent::capture::READ_REASON, true, None);
        assert_eq!(unreadable.0, None);
        assert!(unreadable.1.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn capture_metadata_fuses_ml_independently_and_never_clears_missing_or_partial_content() {
        use crate::ml::{CacheKey, CachedVerdict, VerdictCache};
        use crate::mlpolicy::{MlPolicy, MlAction, MlLabelRule};
        let _globals = ClassifierGlobals::acquire();
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../dlp-management-server/test/fixtures/bundle-sample");
        let bundle = Arc::new(Bundle::load(&std::fs::read(fixture.join("sample.bundle")).unwrap(),
            &std::fs::read(fixture.join("ca-cert.pem")).unwrap()).unwrap());
        detect::fullcache::set_bundle(502, Some(bundle.clone()));
        let cfg: Config = toml::from_str("server_url='https://localhost:8443'\nca_cert_path='unused'\nstate_dir='unused'\n").unwrap();
        let key = CacheKey::from_bytes([121; 32]);
        let identity = Some((key, 100));
        let cached = dlp_agent::capture::CACHED_REASON;
        assert!(cached_scan_needs_content(cached, identity, "capture.txt"), "evicted/missing metadata requires bytes");
        assert!(!cached_scan_needs_content(dlp_agent::capture::READ_REASON, identity, "capture.txt"));
        detect::fullcache::store(key, "capture.txt", &bundle, &clean_verdict());
        assert!(!cached_scan_needs_content(cached, identity, "capture.txt"));
        assert!(cached_scan_needs_content(cached, identity, "capture.pdf"), "another extractor has no clean proof");
        assert!(cached_scan_needs_content(cached, Some((CacheKey::from_bytes([122; 32]), 100)), "capture.txt"));
        let classify = |reason, source| decide_with_identity(&cfg, &cfg.kguard, source, "capture.txt",
            b"", true, reason, true, identity);
        assert_eq!(classify(cached, Some(bundle.as_ref())).0, Some(false));

        let cache_dir = std::env::temp_dir().join(format!("dlp-capture-classification-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let cache = Arc::new(VerdictCache::open(&cache_dir, 10).unwrap());
        crate::ml::queue::set_verdict_cache(Some(cache.clone()));
        crate::mlpolicy::set_active(MlPolicy { enabled: true, action: MlAction::Audit,
            labels: vec![MlLabelRule { id: "NUC".into(), min_confidence: None }], ..MlPolicy::default() });
        assert_eq!(classify(cached, Some(bundle.as_ref())).0, None, "fingerprint clean + missing ML is UNKNOWN");
        detect::fullcache::store(key, "capture.txt", &bundle, &verdict_with(1.0, 1.0));
        assert_eq!(classify(cached, Some(bundle.as_ref())).0, Some(true), "fingerprint positive survives unavailable ML");
        detect::fullcache::store(key, "capture.txt", &bundle, &clean_verdict());
        let mut prediction = CachedVerdict { model_version: "V6.2.01".into(), label_id: "NUC".into(),
            label_index: 0, confidence: 0.99, chunks: 1, tokens: 100, truncated: false, classified_at: 1 };
        cache.put(key, prediction.clone()).unwrap();
        for reason in [dlp_agent::capture::READ_REASON, cached] {
            let (sensitive, incident) = classify(reason, Some(bundle.as_ref()));
            assert_eq!(sensitive, Some(true), "selected ML sensitivity applies while ML action is Audit");
            assert!(incident.is_none());
            assert_eq!(classify(reason, None).0, Some(true), "ML positive survives missing fingerprint bundle");
        }
        let local = classify(DLP_REASON_READ, Some(bundle.as_ref()));
        assert_eq!(local.0, Some(false), "capture must not change legacy ML Audit disposition");
        assert_eq!(local.1.unwrap().note.as_deref(), Some("ml-audited"));
        crate::mlpolicy::set_active(MlPolicy { enabled: true, action: MlAction::Audit,
            labels: vec![MlLabelRule { id: "FIN".into(), min_confidence: None }], ..MlPolicy::default() });
        assert_eq!(classify(cached, Some(bundle.as_ref())).0, Some(false), "live labels re-evaluate cached ML");
        assert_eq!(classify(cached, None).0, None, "negative ML does not substitute for missing fingerprints");
        prediction.truncated = true;
        cache.put(key, prediction).unwrap();
        assert_eq!(classify(cached, Some(bundle.as_ref())).0, None, "partial negative ML cannot clear the file");
        crate::mlpolicy::set_active(MlPolicy::default());
        let mut incomplete = clean_verdict();
        incomplete.extraction = Extraction::Incomplete { format: "text".into(), reason: "incomplete".into() };
        detect::fullcache::store(key, "capture.txt", &bundle, &incomplete);
        assert_eq!(classify(cached, Some(bundle.as_ref())).0, None, "whole bytes with incomplete extraction remain UNKNOWN");
        detect::fullcache::set_bundle(503, Some(bundle.clone()));
        assert!(cached_scan_needs_content(cached, identity, "capture.txt"), "a new bundle invalidates prior proof");
        crate::ml::queue::set_verdict_cache(None);
        drop(cache);
        let _ = std::fs::remove_dir_all(cache_dir);
    }

    #[cfg(windows)]
    #[test]
    fn metadata_read_preserves_fingerprints_ml_policy_unknown_and_exact_identity() {
        use crate::ml::{CacheKey, CachedVerdict, VerdictCache};
        use crate::mlpolicy::{MlPolicy, MlAction, MlLabelRule};
        let _globals = ClassifierGlobals::acquire();
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../dlp-management-server/test/fixtures/bundle-sample");
        let bundle = Arc::new(Bundle::load(&std::fs::read(fixture.join("sample.bundle")).unwrap(), &std::fs::read(fixture.join("ca-cert.pem")).unwrap()).unwrap());
        let cfg: Config = toml::from_str("server_url='https://localhost:8443'\nca_cert_path='unused'\nstate_dir='unused'\n").unwrap();
        let key = CacheKey::from_bytes([23; 32]);
        detect::fullcache::set_bundle(91, Some(bundle.clone()));
        crate::mlpolicy::set_active(MlPolicy::default());
        detect::fullcache::store(key, "f.txt", &bundle, &verdict_with(1.0, 1.0));
        let read = || decide_with_identity(&cfg, &cfg.kguard, Some(&bundle), "f.txt", b"", true, DLP_REASON_READ, true, Some((key, 100)));
        assert_eq!(read().0, Some(true), "zero-payload recheck must retain IDM blocks");
        let remote_read = |reason| decide_with_identity(&cfg, &cfg.kguard, Some(&bundle), "f.txt", b"", true, reason, true, Some((key, 100)));
        let remote_variants = [DLP_REASON_REMOTE_READ, DLP_REASON_REMOTE_AUDIT,
            DLP_REASON_REMOTE_READ_CACHED, DLP_REASON_REMOTE_AUDIT_CACHED];
        for reason in remote_variants { assert_eq!(remote_read(reason).0, Some(true), "remote fingerprint reason {reason}"); }
        detect::fullcache::store(key, "f.txt", &bundle, &clean_verdict());
        let cache_dir = std::env::temp_dir().join(format!("dlp-metadata-read-{}", std::process::id()));
        let cache = Arc::new(VerdictCache::open(&cache_dir, 100).unwrap());
        cache.put(key, CachedVerdict { model_version: "V6.2.01".into(), label_id: "NUC".into(), label_index: 0, confidence: 0.99, chunks: 1, tokens: 100, truncated: false, classified_at: 1 }).unwrap();
        crate::ml::queue::set_verdict_cache(Some(cache));
        crate::mlpolicy::set_active(MlPolicy { enabled: true, action: MlAction::Block, labels: vec![MlLabelRule { id: "NUC".into(), min_confidence: None }], ..MlPolicy::default() });
        assert_eq!(read().0, Some(true), "metadata recheck must retain ML-only blocks");
        for reason in remote_variants { assert_eq!(remote_read(reason).0, Some(true), "remote ML-only reason {reason}"); }
        crate::mlpolicy::set_active(MlPolicy { enabled: true, action: MlAction::Audit, labels: vec![MlLabelRule { id: "NUC".into(), min_confidence: None }], ..MlPolicy::default() });
        let (local_block, local_incident) = read();
        assert_eq!(local_block, Some(false), "local ML audit must still allow the read");
        assert_eq!(local_incident.unwrap().note.as_deref(), Some("ml-audited"));
        for reason in remote_variants {
            let (block, incident) = remote_read(reason);
            assert_eq!(block, Some(true), "remote scope must restrict selected ML sensitivity even under local ML audit, reason {reason}");
            assert_eq!(scan_reply_verdict(reason, block, None, false), DLP_VERDICT_BLOCK);
            let mut incident = incident.expect("remote ML sensitivity must produce a positive incident");
            remote_incident_context(&mut incident, reason, block);
            if matches!(reason, DLP_REASON_REMOTE_AUDIT | DLP_REASON_REMOTE_AUDIT_CACHED) {
                assert_eq!(incident.action_taken, ActionTaken::Audited);
                assert_eq!(incident.note.as_deref(), Some("remote-read-would-block"));
            } else {
                assert_eq!(incident.action_taken, ActionTaken::Blocked);
                assert_eq!(incident.note.as_deref(), Some("remote-read-denied"));
            }
        }
        let never_classified = CacheKey::from_bytes([25; 32]);
        detect::fullcache::store(never_classified, "f.txt", &bundle, &clean_verdict());
        for reason in remote_variants {
            let (block, incident) = decide_with_identity(&cfg, &cfg.kguard, Some(&bundle), "f.txt", b"", true,
                reason, true, Some((never_classified, 100)));
            assert_eq!(block, None, "a fingerprint-clean ML cache miss stays UNKNOWN, reason {reason}");
            assert!(incident.is_none(), "UNKNOWN must not invent a positive detection");
            assert_eq!(scan_reply_verdict(reason, block, None, false), DLP_VERDICT_NOVERDICT);
        }
        crate::mlpolicy::set_active(MlPolicy { enabled: true, action: MlAction::Block, labels: vec![MlLabelRule { id: "FIN".into(), min_confidence: None }], ..MlPolicy::default() });
        assert_eq!(read().0, Some(false), "live label changes must reevaluate cached predictions");
        for reason in remote_variants { assert_eq!(remote_read(reason).0, Some(false), "remote policy reevaluation {reason}"); }
        crate::mlpolicy::set_active(MlPolicy::default());
        let mut unknown = clean_verdict();
        unknown.extraction = Extraction::Unreadable { reason: "unsupported-format".into() };
        detect::fullcache::store(key, "f.txt", &bundle, &unknown);
        assert_eq!(read().0, None, "unsupported metadata must not become clean");
        for reason in remote_variants { assert_eq!(remote_read(reason).0, None, "remote unsupported format {reason}"); }
        crate::mlpolicy::set_active(MlPolicy { enabled: true, action: MlAction::Block, labels: vec![MlLabelRule { id: "NUC".into(), min_confidence: None }], ..MlPolicy::default() });
        assert_eq!(read().0, Some(true), "UNKNOWN metadata must consult newly applicable ML positives");
        for reason in remote_variants { assert_eq!(remote_read(reason).0, Some(true), "remote late-positive ML {reason}"); }
        crate::mlpolicy::set_active(MlPolicy::default());
        unknown.extraction = Extraction::Incomplete { format: "text".into(), reason: "inspection-incomplete".into() };
        detect::fullcache::store(key, "f.txt", &bundle, &unknown);
        assert_eq!(read().0, None, "bounded incomplete inspection must remain UNKNOWN");
        for reason in remote_variants { assert_eq!(remote_read(reason).0, None, "remote incomplete content {reason}"); }
        detect::fullcache::store(key, "f.txt", &bundle, &verdict_with(0.20, 0.0));
        for reason in remote_variants { assert_eq!(remote_read(reason).0, Some(false), "remote uses read threshold, not USB write threshold {reason}"); }
        assert_eq!(decide_with_identity(&cfg, &cfg.kguard, Some(&bundle), "f.txt", b"", true,
            DLP_REASON_WRITE, true, Some((key, 100))).0, Some(true), "legacy write keeps its tighter threshold");
        assert!(detect::fullcache::lookup(CacheKey::from_bytes([24; 32]), "f.txt").is_none());
        assert!(detect::fullcache::lookup(key, "f.pdf").is_none());
        detect::fullcache::set_bundle(92, Some(bundle));
        assert!(detect::fullcache::lookup(key, "f.txt").is_none(), "bundle changes must invalidate inspections");
    }

    #[test]
    fn blocks_on_containment_threshold() {
        let cfg = KguardConfig::default(); // block_at 0.30
        assert!(should_block(&verdict_with(0.30, 0.0), &cfg));
        assert!(should_block(&verdict_with(0.95, 0.0), &cfg));
        assert!(!should_block(&verdict_with(0.29, 0.0), &cfg));
    }

    #[test]
    fn blocks_on_coverage_threshold() {
        let cfg = KguardConfig::default(); // coverage_block_at 0.60
        assert!(should_block(&verdict_with(0.0, 0.60), &cfg));
        assert!(!should_block(&verdict_with(0.0, 0.59), &cfg));
    }

    #[test]
    fn blocks_on_any_edm_row_hit() {
        let cfg = KguardConfig::default();
        let mut v = clean_verdict();
        v.edm.push(crate::detect::EdmSourceHit {
            source_id: "s".into(),
            name: "PII".into(),
            rows_hit: vec![crate::detect::EdmRowHit { row_id: 1, fields: vec!["x".into()] }],
        });
        assert!(should_block(&v, &cfg));
    }

    #[cfg(windows)]
    #[test]
    fn real_edm_rows_use_the_same_read_decision_for_local_and_remote_without_ml() {
        let _globals = ClassifierGlobals::acquire();
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../dlp-management-server/test/fixtures/bundle-sample");
        let bundle = Arc::new(Bundle::load(&std::fs::read(fixture.join("sample.bundle")).unwrap(),
            &std::fs::read(fixture.join("ca-cert.pem")).unwrap()).unwrap());
        let cfg: Config = toml::from_str("server_url='https://localhost:8443'\nca_cert_path='unused'\nstate_dir='unused'\n").unwrap();
        let hit = b"Duty roster update: Jane Doe (service number CD-5678) reported to the depot on 1990-07-02.";
        let single = b"Jane Doe attended the morning briefing as scheduled.";
        assert!(detect::verdict_bytes(hit, "roster.txt", &bundle).idm.is_empty());
        for reason in [DLP_REASON_READ, DLP_REASON_REMOTE_READ, DLP_REASON_REMOTE_AUDIT,
            DLP_REASON_REMOTE_READ_CACHED, DLP_REASON_REMOTE_AUDIT_CACHED] {
            let (block, incident) = decide_with_identity(&cfg, &cfg.kguard, Some(&bundle),
                "roster.txt", hit, false, reason, true, None);
            assert_eq!(block, Some(true), "registered EDM row must block independent of ML: {reason}");
            assert!(incident.is_some());
            assert_eq!(scan_reply_verdict(reason, block, None, false), DLP_VERDICT_BLOCK);
            let (block, _) = decide_with_identity(&cfg, &cfg.kguard, Some(&bundle),
                "mention.txt", single, false, reason, true, None);
            assert_eq!(block, Some(false), "one field must not be invented into an EDM hit: {reason}");
        }
        crate::mlpolicy::set_active(crate::mlpolicy::MlPolicy {
            enabled: true, action: crate::mlpolicy::MlAction::Block,
            labels: vec![crate::mlpolicy::MlLabelRule { id: "NUC".into(), min_confidence: None }],
            ..Default::default()
        });
        let (block, _) = decide_with_identity(&cfg, &cfg.kguard, Some(&bundle),
            "roster.txt", hit, false, DLP_REASON_REMOTE_READ, true, None);
        assert_eq!(block, Some(true), "a missing ML verdict cannot cancel an EDM positive");
        let (block, _) = decide_with_identity(&cfg, &cfg.kguard, Some(&bundle),
            "mention.txt", single, false, DLP_REASON_REMOTE_READ, true, None);
        assert_eq!(block, None, "no EDM hit plus missing ML remains unknown, not clean");
    }

    #[test]
    fn allows_clean_file() {
        let cfg = KguardConfig::default();
        assert!(!should_block(&clean_verdict(), &cfg));
    }

    // --- Fusion equivalence: the shared `detect::decide` fingerprint half is
    // --- EXACTLY what these two hand-rolled band tests compute. This is the
    // --- guard that lets `decide()` (the fn in this file) route both scan
    // --- reasons through the shared fusion without changing what blocks.

    #[test]
    fn shared_fusion_fingerprint_half_matches_should_block() {
        let cfg = KguardConfig::default();
        let read_bands = crate::detect::Bands::new(cfg.block_at, cfg.coverage_block_at);
        let write_bands =
            crate::detect::Bands::new(cfg.removable_write_block_at, cfg.coverage_block_at);

        let mut cases = vec![
            clean_verdict(),
            verdict_with(0.0, 0.0),
            verdict_with(0.14, 0.0),
            verdict_with(0.15, 0.0),
            verdict_with(0.20, 0.0),
            verdict_with(0.30, 0.0),
            verdict_with(0.0, 0.59),
            verdict_with(0.0, 0.60),
            verdict_with(1.0, 1.0),
        ];
        let mut edm = clean_verdict();
        edm.edm.push(crate::detect::EdmSourceHit {
            source_id: "s".into(),
            name: "PII".into(),
            rows_hit: vec![crate::detect::EdmRowHit { row_id: 1, fields: vec!["x".into()] }],
        });
        cases.push(edm);

        for v in &cases {
            assert_eq!(
                crate::detect::decide(v, &read_bands).fingerprint,
                should_block(v, &cfg),
                "read band must agree with should_block"
            );
            assert_eq!(
                crate::detect::decide(v, &write_bands).fingerprint,
                should_block_removable_write(v, &cfg),
                "removable-write band must agree with should_block_removable_write"
            );
        }
    }

    #[test]
    fn shared_fusion_is_inert_without_an_ml_result() {
        // No `ml` on the verdict (the state every fingerprint-only channel and
        // every frozen golden vector is in) ⇒ severity/signal come from the
        // fingerprint half alone, and nothing is added.
        let cfg = KguardConfig::default();
        let bands = crate::detect::Bands::new(cfg.block_at, cfg.coverage_block_at);
        let d = crate::detect::decide(&verdict_with(1.0, 1.0), &bands);
        assert!(d.sensitive && d.fingerprint && !d.ml);
        assert_eq!(d.signal.as_deref(), Some("idm"));
        assert_eq!(d.severity, Some(crate::detect::Severity::High));
        assert!(!crate::detect::decide(&clean_verdict(), &bands).sensitive);
    }

    // --- Removable-write containment threshold (removable_write_block_at) -----

    #[test]
    fn removable_write_blocks_at_tighter_containment() {
        // Default removable_write_block_at = 0.15 — tighter than block_at (0.30).
        let cfg = KguardConfig::default();
        assert!(!should_block_removable_write(&verdict_with(0.14, 0.0), &cfg)); // below
        assert!(should_block_removable_write(&verdict_with(0.15, 0.0), &cfg)); // at
        assert!(should_block_removable_write(&verdict_with(0.20, 0.0), &cfg)); // above
        // A row that would NOT trip the read-scan band (0.30) DOES trip the
        // tighter removable-write band — the whole point of the new threshold.
        assert!(!should_block(&verdict_with(0.20, 0.0), &cfg));
    }

    #[test]
    fn removable_write_blocks_on_coverage_and_edm() {
        let cfg = KguardConfig::default(); // coverage_block_at 0.60
        assert!(should_block_removable_write(&verdict_with(0.0, 0.60), &cfg));
        assert!(!should_block_removable_write(&verdict_with(0.0, 0.59), &cfg));
        // Any EDM row hit blocks regardless of containment/coverage.
        let mut v = clean_verdict();
        v.edm.push(crate::detect::EdmSourceHit {
            source_id: "s".into(),
            name: "PII".into(),
            rows_hit: vec![crate::detect::EdmRowHit { row_id: 1, fields: vec!["x".into()] }],
        });
        assert!(should_block_removable_write(&v, &cfg));
    }

    #[test]
    fn removable_write_allows_clean_file() {
        let cfg = KguardConfig::default();
        assert!(!should_block_removable_write(&clean_verdict(), &cfg));
    }

    #[test]
    fn drive_letter_parsing() {
        assert_eq!(drive_letter_of("E:\\dir\\f.txt"), "E:");
        assert_eq!(drive_letter_of("e:\\f"), "E:");
        assert_eq!(drive_letter_of("\\Device\\HarddiskVolume3\\f.txt"), "");
    }

    #[test]
    fn incident_for_block_is_match_blocked() {
        // A write-scan block (legacy path) keeps the `kernel-blocked` note.
        let inc = incident_for("E:\\x.docx", verdict_with(1.0, 1.0), true, "usb-kguard", DLP_REASON_WRITE)
            .expect("a block must raise an incident");
        assert_eq!(inc.kind, IncidentKind::Match);
        assert_eq!(inc.action_taken, ActionTaken::Blocked);
        assert_eq!(inc.device.drive_letter, "E:");
        assert!(inc.verdict.is_some());
        assert_eq!(inc.note.as_deref(), Some("kernel-blocked"));
    }

    #[test]
    fn incident_for_clean_allow_is_none() {
        assert!(incident_for("E:\\ok.txt", clean_verdict(), false, "usb-kguard", DLP_REASON_WRITE).is_none());
    }

    // --- Read-scan reason plumbing (read-deny) -----------------------------

    #[test]
    fn read_scan_block_is_labelled_exfil_read_denied() {
        // A read-scan (DLP_REASON_READ) block drives the read-deny incident:
        // same Match/Blocked shape, but the note distinguishes it for reviewers.
        let inc = incident_for("E:\\secret.docx", verdict_with(1.0, 1.0), true, "usb-kguard", DLP_REASON_READ)
            .expect("a read-deny block must raise an incident");
        assert_eq!(inc.kind, IncidentKind::Match);
        assert_eq!(inc.action_taken, ActionTaken::Blocked);
        assert_eq!(inc.note.as_deref(), Some("exfil-read-denied"));
    }

    #[cfg(windows)]
    #[test]
    fn bluetooth_real_bundle_and_cached_ml_pipeline() {
        use crate::ml::cache::{CachedVerdict, VerdictCache};
        use crate::mlpolicy::{self, MlAction, MlLabelRule, MlPolicy};
        let _globals = ClassifierGlobals::acquire();
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../dlp-management-server/test/fixtures/bundle-sample");
        let bundle = Bundle::load(&std::fs::read(fixture.join("sample.bundle")).unwrap(),
            &std::fs::read(fixture.join("ca-cert.pem")).unwrap()).unwrap();
        let kg = KguardConfig::default();
        let text = format!("Operation fixture alpha. {}", (1..=12).map(|i| format!(
            "Unit {i} advances to grid reference alpha {i} and holds the river crossing until the fuel convoy has cleared checkpoint delta {i}."
        )).collect::<Vec<_>>().join(" "));
        let (block, incident) = decide_bluetooth(&kg, Some(&bundle), "renamed.txt", text.as_bytes(), false);
        assert_eq!(block, Some(true));
        assert_eq!(incident.unwrap().channel, "bluetooth");
        let clean = b"Coffee with friends at ten, followed by a picnic.";
        assert_eq!(decide_bluetooth(&kg, Some(&bundle), "clean.txt", clean, false).0, Some(false));
        // An enabled model must have classified this exact content. Audit action
        // does not override the Bluetooth channel's enforcement disposition.
        let policy = MlPolicy { enabled: true, action: MlAction::Audit,
            labels: vec![MlLabelRule { id: "FIN".into(), min_confidence: None }],
            ..MlPolicy::default() };
        let model_version = policy.model_version.clone();
        mlpolicy::set_active(policy);
        assert_eq!(decide_bluetooth(&kg, Some(&bundle), "clean.txt", clean, false).0, None);
        let dir = std::env::temp_dir().join(format!("dlp-bluetooth-cache-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let cache = std::sync::Arc::new(VerdictCache::open(&dir, 10).unwrap());
        cache.put(VerdictCache::key_for(clean), CachedVerdict { model_version,
            label_id: "FIN".into(), label_index: 3, confidence: 0.99, chunks: 1,
            tokens: 20, truncated: false, classified_at: 1_700_000_000 }).unwrap();
        crate::ml::queue::set_verdict_cache(Some(cache.clone()));
        let (block, incident) = decide_bluetooth(&kg, Some(&bundle), "clean.txt", clean, false);
        assert_eq!(block, Some(true));
        let v = incident.unwrap().verdict.unwrap();
        assert!(v.idm.is_empty() && v.edm.is_empty());
        assert!(v.ml.unwrap().sensitive);
        crate::ml::queue::set_verdict_cache(None);
        drop(cache);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bluetooth_incident_is_not_mislabelled_as_usb() {
        let inc = incident_for("C:\\secret.txt", verdict_with(1.0, 1.0), true,
            "usb-kguard", DLP_REASON_BLUETOOTH).unwrap();
        assert_eq!(inc.channel, "bluetooth");
        assert_eq!(inc.device.bus_type, "bluetooth");
        assert!(!inc.device.removable);
        assert_eq!(inc.note.as_deref(), Some("bluetooth-read-denied"));
        assert_eq!(inc.action_taken, ActionTaken::Blocked);
    }

    #[test]
    fn remote_incidents_preserve_actual_disposition_and_do_not_claim_usb_transfer() {
        for reason in [DLP_REASON_REMOTE_READ, DLP_REASON_REMOTE_AUDIT,
            DLP_REASON_REMOTE_READ_CACHED, DLP_REASON_REMOTE_AUDIT_CACHED] {
            let mut inc = incident_for("C:\\protected\\f.txt", verdict_with(1.0, 1.0), true,
                "usb-kguard", DLP_REASON_READ).unwrap();
            remote_incident_context(&mut inc, reason, Some(true));
            assert_eq!(inc.channel, "remote");
            assert_eq!(inc.device.bus_type, "remote");
            assert!(!inc.device.removable);
            if matches!(reason, DLP_REASON_REMOTE_AUDIT | DLP_REASON_REMOTE_AUDIT_CACHED) {
                assert_eq!(inc.action_taken, ActionTaken::Audited);
                assert_eq!(inc.note.as_deref(), Some("remote-read-would-block"));
            } else {
                assert_eq!(inc.action_taken, ActionTaken::Blocked);
                assert_eq!(inc.note.as_deref(), Some("remote-read-denied"));
            }
            // The channel wrapper must preserve an explicitly allowed incident.
            inc.action_taken = ActionTaken::Audited;
            inc.note = Some("ml-audited".into());
            remote_incident_context(&mut inc, reason, Some(false));
            assert_eq!(inc.action_taken, ActionTaken::Audited);
            assert_eq!(inc.note.as_deref(), Some("ml-audited"));
        }
        for reason in [DLP_REASON_WRITE, DLP_REASON_BLUETOOTH, DLP_REASON_READ] {
            let mut inc = incident_for("C:\\f.txt", verdict_with(1.0, 1.0), true, "usb-kguard", reason).unwrap();
            let original = (inc.channel.clone(), inc.device.bus_type.clone(), inc.device.removable, inc.note.clone());
            remote_incident_context(&mut inc, reason, Some(true));
            assert_eq!((inc.channel, inc.device.bus_type, inc.device.removable, inc.note), original);
        }
    }

    #[test]
    fn block_note_selects_by_reason() {
        assert_eq!(block_note(DLP_REASON_READ), "exfil-read-denied");
        assert_eq!(block_note(DLP_REASON_WRITE), "kernel-blocked");
    }

    #[test]
    fn reason_label_names_known_and_unknown() {
        assert_eq!(reason_label(DLP_REASON_WRITE), "write");
        assert_eq!(reason_label(DLP_REASON_READ), "read");
        assert_eq!(reason_label(99), "unknown"); // forward-compat: newer driver
    }

    #[test]
    fn read_policy_message_matches_the_driver_layout() {
        // dlp-minifilter/src/read_policy.h: four ULONGs, magic first.
        assert_eq!(core::mem::size_of::<ReadPolicyMessage>(), 16);
        assert_eq!(DLP_READ_POLICY_VERSION.to_le_bytes(), *b"DlpP");
        let m = ReadPolicyMessage::new(DLP_EXFILREAD_MONITOR, true);
        assert_eq!((m.version, m.protocol, m.mode, m.fail_block), (DLP_READ_POLICY_VERSION, 1, 2, 1));
    }

    #[test]
    fn console_policy_drives_the_live_read_policy() {
        let base: Config = toml::from_str("server_url='https://localhost:8443'
ca_cert_path='unused'
state_dir='unused'
").unwrap();
        assert_eq!(base.kguard.read_policy(), None, "no console policy: leave the driver's registry mode");
        let mut p = crate::readdenypolicy::ReadDenyPolicy::default();
        for (mode, wire) in [("off", 0), ("enforce", 1), ("monitor", 2)] {
            p.mode = mode.into();
            p.fail_block = mode == "enforce";
            let merged = base.with_read_deny_policy(&p);
            assert_eq!(merged.kguard.read_policy(), Some((wire, mode == "enforce")));
        }
    }

    #[test]
    fn wire_v4_layout_and_bounds_are_locked() {
        assert_eq!(core::mem::size_of::<DlpScanRequest>(), 1104);
        assert_eq!(core::mem::align_of::<DlpScanRequest>(), 8);
        assert_eq!(core::mem::size_of::<DlpScanReply>(), 16);
        assert_eq!(core::mem::offset_of!(DlpScanRequest, content_hash), 1056);
        assert_eq!(core::mem::offset_of!(DlpScanRequest, file_size), 1088);
        assert_eq!(core::mem::offset_of!(DlpScanRequest, hash_complete), 1096);
        // The reason field occupies the former Reserved slot at offset 4.
        let mut req = DlpScanRequest {
            version: DLP_MSG_VERSION,
            reason: DLP_REASON_READ,
            file_id: 0,
            process_id: 0,
            path_length: 0,
            pad: 0,
            path: [0u16; DLP_MAX_PATH_CHARS],
            content_length: 0,
            truncated: 0,
            content_hash: [0; 32], file_size: 0, hash_complete: 0, hash_pad: 0,
        };
        assert_eq!(req.reason, DLP_REASON_READ);
        assert!(valid_scan_request(&req));
        req.content_length = DLP_MAX_CONTENT as u32 + 1;
        assert!(!valid_scan_request(&req));
        req.content_length = 0;
        req.path_length = 1;
        assert!(!valid_scan_request(&req));
        req.path_length = 0;
        req.truncated = 1;
        assert!(!valid_scan_request(&req), "a truncation flag must describe an unseen tail");
        req.reason = DLP_REASON_READ_CACHED;
        req.file_size = 100;
        req.hash_complete = 1;
        assert!(valid_scan_request(&req));
        req.hash_complete = 0;
        assert!(!valid_scan_request(&req), "metadata lookup needs a whole-stream identity");
    }

    // --- DLP_CONFIG watch-set builder (spec §3.0) --------------------------

    #[test]
    fn empty_watch_set_is_removable_only() {
        // Back-compat invariant: default kguard config ⇒ no fixed/network scan,
        // no watch prefixes. The driver stays removable-only.
        let kg = KguardConfig::default();
        let cfg = DlpConfig::from_kguard(&kg);
        assert_eq!(cfg.version, DLP_CONFIG_VERSION);
        assert_eq!(cfg.scan_fixed, 0);
        assert_eq!(cfg.scan_network, 0);
        assert_eq!(cfg.watch_count, 0);
        assert!(cfg.watch_len.iter().all(|&l| l == 0));
    }

    #[test]
    fn watch_paths_are_encoded_utf16_with_lengths() {
        let mut kg = KguardConfig::default();
        kg.scan_fixed = true;
        kg.scan_network = true;
        kg.watch_paths = vec![r"\Users\alice\OneDrive".into(), r"\Dropbox".into()];
        let cfg = DlpConfig::from_kguard(&kg);
        assert_eq!(cfg.scan_fixed, 1);
        assert_eq!(cfg.scan_network, 1);
        assert_eq!(cfg.watch_count, 2);
        assert_eq!(cfg.watch_len[0] as usize, r"\Users\alice\OneDrive".encode_utf16().count());
        assert_eq!(cfg.watch_len[1] as usize, r"\Dropbox".encode_utf16().count());
        // First prefix reproduces exactly in the wide buffer.
        let n = cfg.watch_len[0] as usize;
        let round: String = String::from_utf16_lossy(&cfg.watch[0][..n]);
        assert_eq!(round, r"\Users\alice\OneDrive");
    }

    #[test]
    fn watch_set_is_capped_at_sixteen() {
        let mut kg = KguardConfig::default();
        kg.watch_paths = (0..40).map(|i| format!(r"\dir{i}")).collect();
        let cfg = DlpConfig::from_kguard(&kg);
        assert_eq!(cfg.watch_count as usize, DLP_MAX_WATCH);
    }

    #[test]
    fn overlong_prefix_is_truncated() {
        let mut kg = KguardConfig::default();
        kg.watch_paths = vec!["A".repeat(400)];
        let cfg = DlpConfig::from_kguard(&kg);
        assert_eq!(cfg.watch_len[0] as usize, DLP_MAX_WATCH_CHARS);
    }

    // --- Sealer coexistence: `.dlpenc` envelope passthrough (defect 1) ------

    #[test]
    fn envelope_magic_is_the_dlpe_constant() {
        // The gate reuses crypto::envelope::MAGIC — pin its value so a drift
        // there would be caught here too.
        assert_eq!(&DLPENC_MAGIC, b"DLPE");
    }

    #[test]
    fn forged_envelope_never_creates_an_exemption() {
        // magic + version byte + arbitrary ciphertext-looking tail.
        let mut env = DLPENC_MAGIC.to_vec();
        env.extend_from_slice(&[0x01, 0x42, 0x00, 0xFF, 0x13]);
        for reason in [DLP_REASON_WRITE, DLP_REASON_READ] {
            assert!(envelope_passthrough(&env, reason).is_none());
        }
        assert!(envelope_passthrough(&DLPENC_MAGIC, DLP_REASON_WRITE).is_none());
    }

    #[test]
    fn non_envelope_content_is_not_passed_through() {
        for content in [
            &b""[..],
            &b"DLP"[..],                  // shorter than the magic
            &b"DLPX not an envelope"[..], // wrong 4th byte
            &b"plain text file body"[..],
        ] {
            for reason in [DLP_REASON_WRITE, DLP_REASON_READ] {
                assert!(
                    envelope_passthrough(content, reason).is_none(),
                    "non-envelope content must fall through to scoring"
                );
            }
        }
    }

    // --- Sealer coexistence: whitelist-aware write scans (defect 2) ---------

    use crate::config::UsbRule;
    use crate::trustdest::{BlockBandPolicy, EncryptMode};

    /// `[usb]` config with one `action = "encrypt"` rule for serial COURIER.
    fn encrypt_usb_cfg(on_block_band: BlockBandPolicy, mode: Option<EncryptMode>) -> UsbConfig {
        UsbConfig {
            enabled: true,
            rules: vec![UsbRule {
                match_serial: Some("COURIER".into()),
                match_vid: None,
                match_pid: None,
                match_bus_type: None,
                match_any: false,
                action: Action::Encrypt,
                note: None,
                mode,
                key_id: None,
                on_block_band,
            }],
            ..UsbConfig::default()
        }
    }

    fn dev_with_serial(serial: &str) -> DeviceIdentity {
        DeviceIdentity {
            drive_letter: "E:".into(),
            vendor_id: "Kingston".into(),
            product_id: "DataTraveler".into(),
            serial: serial.into(),
            product_name: "Kingston DataTraveler".into(),
            bus_type: "usb".into(),
            removable: true,
        }
    }

    fn unreadable_verdict() -> Verdict {
        Verdict {
            file_name: "f.zip".into(),
            file_sha256: "sha".into(),
            extraction: Extraction::Unreadable { reason: "encrypted-zip".into() },
            idm: vec![],
            edm: vec![],
            ml: None,
        }
    }

    const NT_PATH: &str = "\\Device\\HarddiskVolume7\\out\\plan.docx";
    const CHANNEL: &str = "usb-kguard";

    /// Sealer is HEALTHY for every legacy assertion below (`sealer_healthy =
    /// true`) — the standalone-guard / healthy-run-endpoint behaviour. The
    /// `sealer_healthy = false` fail-secure path has its own tests further down.
    const HEALTHY: bool = true;

    #[test]
    fn block_band_with_rule_seal_opt_in_allows_pending_seal() {
        let usb = encrypt_usb_cfg(BlockBandPolicy::Seal, None);
        let dev = dev_with_serial("COURIER");
        let v = verdict_with(1.0, 1.0); // deep in the block band
        let (block, inc) = write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            Some(&dev),
            Some(&v),
            NT_PATH,
            CHANNEL,
            HEALTHY,
        )
        .expect("seal opt-in must override the kernel block");
        assert!(!block, "the guard stands aside for the sealer");
        let inc = inc.expect("standing aside must leave an audit record");
        assert_eq!(inc.kind, IncidentKind::Match);
        assert_eq!(inc.action_taken, ActionTaken::Audited);
        assert_eq!(inc.note.as_deref(), Some("allowed-pending-seal"));
        assert_eq!(inc.device.serial, "COURIER", "the RESOLVED device is on record");
        assert!(inc.verdict.is_some(), "the full verdict travels with the incident");
    }

    #[test]
    fn block_band_with_default_rule_still_blocks_unchanged() {
        // on_block_band defaults to Block (spec §10): the override declines and
        // decide() runs the existing kernel-block path, incident unchanged
        // (shape pinned by `incident_for_block_is_match_blocked` above).
        let usb = encrypt_usb_cfg(BlockBandPolicy::Block, None);
        let dev = dev_with_serial("COURIER");
        let v = verdict_with(1.0, 1.0);
        assert!(write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            Some(&dev),
            Some(&v),
            NT_PATH,
            CHANNEL,
            HEALTHY,
        )
        .is_none());
    }

    #[test]
    fn unreadable_on_encrypt_volume_is_allow_pending_seal() {
        // decide_seal treats Unreadable as sensitive ⇒ Seal; the guard lets it
        // through for the sealer instead of fail_block-quarantining it.
        let usb = encrypt_usb_cfg(BlockBandPolicy::Block, None);
        let dev = dev_with_serial("COURIER");
        let v = unreadable_verdict();
        let (block, inc) = write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            Some(&dev),
            Some(&v),
            NT_PATH,
            CHANNEL,
            HEALTHY,
        )
        .expect("unreadable on an encrypt destination must defer to the sealer");
        assert!(!block);
        let inc = inc.unwrap();
        assert_eq!(inc.kind, IncidentKind::UnreadableOnRemovable);
        assert_eq!(inc.action_taken, ActionTaken::Audited);
        assert_eq!(inc.note.as_deref(), Some("allowed-pending-seal"));
    }

    #[test]
    fn unreadable_on_non_encrypt_volume_keeps_fail_block() {
        // The device matches NO encrypt rule (policy default is ReadOnly): the
        // override declines and decide() applies today's fail_block path.
        let usb = encrypt_usb_cfg(BlockBandPolicy::Block, None);
        let dev = dev_with_serial("SOME-OTHER-STICK");
        let v = unreadable_verdict();
        assert!(write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            Some(&dev),
            Some(&v),
            NT_PATH,
            CHANNEL,
            HEALTHY,
        )
        .is_none());
    }

    #[test]
    fn clean_file_on_encrypt_sensitive_volume_is_plain_allow() {
        // SealDecision::Plain ⇒ allow with NO incident — today's clean path.
        let usb = encrypt_usb_cfg(BlockBandPolicy::Block, None);
        let dev = dev_with_serial("COURIER");
        let v = clean_verdict();
        let (block, inc) = write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            Some(&dev),
            Some(&v),
            NT_PATH,
            CHANNEL,
            HEALTHY,
        )
        .expect("a resolved encrypt destination always yields a decision for non-block rows");
        assert!(!block);
        assert!(inc.is_none(), "clean files raise no incident");
    }

    #[test]
    fn seal_band_verdict_on_encrypt_volume_is_allow_pending_seal() {
        // Containment inside the encrypt band (0.05..0.30) ⇒ Seal ⇒ stand aside.
        let usb = encrypt_usb_cfg(BlockBandPolicy::Block, None);
        let dev = dev_with_serial("COURIER");
        let v = verdict_with(0.20, 0.0);
        let (block, inc) = write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            Some(&dev),
            Some(&v),
            NT_PATH,
            CHANNEL,
            HEALTHY,
        )
        .unwrap();
        assert!(!block);
        assert_eq!(inc.unwrap().kind, IncidentKind::Match);
    }

    #[test]
    fn usb_disabled_never_overrides() {
        // With the monitor channel off there is nobody to seal — the guard
        // behaves exactly as before for EVERY input (fail secure).
        let mut usb = encrypt_usb_cfg(BlockBandPolicy::Seal, Some(EncryptMode::EncryptAll));
        usb.enabled = false;
        let dev = dev_with_serial("COURIER");
        for v in [None, Some(clean_verdict()), Some(unreadable_verdict()), Some(verdict_with(1.0, 1.0))]
        {
            assert!(
                write_scan_override(
                    DLP_REASON_WRITE,
                    &usb,
                    &EncryptBands::default(),
                    Some(&dev),
                    v.as_ref(),
                    NT_PATH,
                    CHANNEL,
                    HEALTHY,
                )
                .is_none(),
                "usb.enabled=false must leave guard behaviour untouched"
            );
        }
    }

    #[test]
    fn read_reason_is_never_overridden() {
        // Read-deny semantics unchanged: even a seal-opt-in courier stick
        // never suppresses a read-scan verdict.
        let usb = encrypt_usb_cfg(BlockBandPolicy::Seal, Some(EncryptMode::EncryptAll));
        let dev = dev_with_serial("COURIER");
        for v in [None, Some(verdict_with(1.0, 1.0)), Some(unreadable_verdict())] {
            assert!(write_scan_override(
                DLP_REASON_READ,
                &usb,
                &EncryptBands::default(),
                Some(&dev),
                v.as_ref(),
                NT_PATH,
                CHANNEL,
                HEALTHY,
            )
            .is_none());
        }
    }

    #[test]
    fn no_bundle_on_encrypt_volume_is_allow_pending_seal_metadata_only() {
        // verdict None (no verified bundle): prefer allow + a metadata-only
        // record over kg.fail_block — the monitor seals fail-secure without a
        // bundle, and the trail still shows the kernel stood aside.
        let usb = encrypt_usb_cfg(BlockBandPolicy::Block, None);
        let dev = dev_with_serial("COURIER");
        let (block, inc) = write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            Some(&dev),
            None,
            NT_PATH,
            CHANNEL,
            HEALTHY,
        )
        .expect("no-bundle on an encrypt destination must defer to the sealer");
        assert!(!block);
        let inc = inc.unwrap();
        assert_eq!(inc.kind, IncidentKind::Sealed);
        assert_eq!(inc.action_taken, ActionTaken::Audited);
        assert_eq!(inc.note.as_deref(), Some("allowed-pending-seal"));
        assert!(inc.verdict.is_none(), "metadata-only: no verdict existed");
        assert!(inc.file_sha256.is_empty(), "metadata-only: nothing was scored");
        assert_eq!(inc.file_name, "plan.docx", "basename of the NT path");
        assert_eq!(inc.channel, CHANNEL);
    }

    #[test]
    fn no_bundle_elsewhere_keeps_fail_block() {
        let usb = encrypt_usb_cfg(BlockBandPolicy::Block, None);
        // Non-matching device ⇒ decline (decide() then applies fail_block).
        let other = dev_with_serial("SOME-OTHER-STICK");
        assert!(write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            Some(&other),
            None,
            NT_PATH,
            CHANNEL,
            HEALTHY,
        )
        .is_none());
        // Unresolved device ⇒ decline too — never guess a whitelist match.
        assert!(write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            None,
            None,
            NT_PATH,
            CHANNEL,
            HEALTHY,
        )
        .is_none());
    }

    #[test]
    fn unresolved_device_never_guesses_a_whitelist_match() {
        // Even with a seal-band verdict in hand, no resolved device ⇒ no
        // override: today's behaviour, fail secure.
        let usb = encrypt_usb_cfg(BlockBandPolicy::Seal, None);
        let v = verdict_with(0.20, 0.0);
        assert!(write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            None,
            Some(&v),
            NT_PATH,
            CHANNEL,
            HEALTHY,
        )
        .is_none());
    }

    #[test]
    fn encrypt_all_clean_file_is_still_pending_seal() {
        // Courier mode seals EVERYTHING — a clean verdict is still deferred to
        // the sealer (kind Match carries the clean verdict for the record).
        let usb = encrypt_usb_cfg(BlockBandPolicy::Block, Some(EncryptMode::EncryptAll));
        let dev = dev_with_serial("COURIER");
        let v = clean_verdict();
        let (block, inc) = write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            Some(&dev),
            Some(&v),
            NT_PATH,
            CHANNEL,
            HEALTHY,
        )
        .unwrap();
        assert!(!block);
        assert_eq!(inc.unwrap().note.as_deref(), Some("allowed-pending-seal"));
    }

    // --- Sealer-health fail-secure gate (run-endpoint) ----------------------

    #[test]
    fn unhealthy_sealer_blocks_seal_eligible_write() {
        // sealer_healthy = false: a Seal decision must BLOCK (not allow), so a
        // seal-eligible file never lands as plaintext when nobody can seal it.
        // Covers seal-band, block-band-opt-in, unreadable, and no-bundle inputs.
        let usb = encrypt_usb_cfg(BlockBandPolicy::Seal, None);
        let dev = dev_with_serial("COURIER");
        let cases: Vec<(Option<Verdict>, IncidentKind)> = vec![
            (Some(verdict_with(0.20, 0.0)), IncidentKind::Match), // seal band
            (Some(verdict_with(1.0, 1.0)), IncidentKind::Match),  // block band, seal opt-in
            (Some(unreadable_verdict()), IncidentKind::UnreadableOnRemovable),
            (None, IncidentKind::Sealed), // no bundle
        ];
        for (v, expect_kind) in cases {
            let (block, inc) = write_scan_override(
                DLP_REASON_WRITE,
                &usb,
                &EncryptBands::default(),
                Some(&dev),
                v.as_ref(),
                NT_PATH,
                CHANNEL,
                false, // sealer UNHEALTHY
            )
            .expect("a seal-eligible file must yield a decision even when the sealer is down");
            assert!(block, "unhealthy sealer must BLOCK a seal-eligible write");
            let inc = inc.expect("a fail-secure block must be audited");
            assert_eq!(inc.kind, expect_kind);
            assert_eq!(inc.action_taken, ActionTaken::Blocked);
            assert_eq!(inc.note.as_deref(), Some("seal-unavailable-blocked"));
        }
    }

    #[test]
    fn unhealthy_sealer_still_plain_allows_clean_files() {
        // A clean file resolves to Plain regardless of sealer health: nothing to
        // seal, so ALLOW with no incident — health only gates the Seal arm.
        let usb = encrypt_usb_cfg(BlockBandPolicy::Block, None);
        let dev = dev_with_serial("COURIER");
        let v = clean_verdict();
        let (block, inc) = write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            Some(&dev),
            Some(&v),
            NT_PATH,
            CHANNEL,
            false, // sealer UNHEALTHY
        )
        .expect("a resolved encrypt destination always yields a decision for non-block rows");
        assert!(!block, "a clean (Plain) file is never blocked by sealer health");
        assert!(inc.is_none());
    }

    #[test]
    fn unhealthy_sealer_still_defers_block_band_to_kernel() {
        // Default on_block_band = Block: the override declines (returns None)
        // regardless of sealer health — the kernel block path owns the block band.
        let usb = encrypt_usb_cfg(BlockBandPolicy::Block, None);
        let dev = dev_with_serial("COURIER");
        let v = verdict_with(1.0, 1.0);
        assert!(write_scan_override(
            DLP_REASON_WRITE,
            &usb,
            &EncryptBands::default(),
            Some(&dev),
            Some(&v),
            NT_PATH,
            CHANNEL,
            false,
        )
        .is_none());
    }

    // --- NT volume-prefix → drive-letter matching (pure part of the shim) ---

    #[test]
    fn nt_prefix_matching_resolves_letters_without_digit_confusion() {
        let mut map = std::collections::HashMap::new();
        map.insert("\\DEVICE\\HARDDISKVOLUME1".to_string(), "C:".to_string());
        map.insert("\\DEVICE\\HARDDISKVOLUME10".to_string(), "E:".to_string());

        // Exact-boundary matching: Volume1 never claims Volume10's paths.
        assert_eq!(
            letter_for_nt_prefix(&map, "\\Device\\HarddiskVolume1\\Users\\a\\f.txt").as_deref(),
            Some("C:")
        );
        assert_eq!(
            letter_for_nt_prefix(&map, "\\Device\\HarddiskVolume10\\out\\f.txt").as_deref(),
            Some("E:")
        );
        // Path ending exactly at the prefix still resolves.
        assert_eq!(letter_for_nt_prefix(&map, "\\Device\\HarddiskVolume10").as_deref(), Some("E:"));
        // Unknown volume ⇒ None (caller refreshes the cache, then fails secure).
        assert!(letter_for_nt_prefix(&map, "\\Device\\HarddiskVolume3\\f.txt").is_none());
        // Case-insensitive on the path side.
        assert_eq!(
            letter_for_nt_prefix(&map, "\\DEVICE\\harddiskvolume1\\F.TXT").as_deref(),
            Some("C:")
        );
    }
}
