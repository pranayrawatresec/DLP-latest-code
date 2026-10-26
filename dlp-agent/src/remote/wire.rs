//! Explicit little-endian driver protocol. Never cast a Rust struct containing
//! implicit padding into a wire message. Driver updates are atomic full snapshots.

use super::{RemoteMode, RemoteScope, UnknownAction};

pub const MAGIC: u32 = 0x5276_6d44;
pub const PROTOCOL: u32 = 1;
pub const PROTOCOL_V2: u32 = 2;
pub const PROTOCOL_V3: u32 = 3;
pub const QUERY: u32 = 0;
pub const REPLACE: u32 = 1;
pub const MAX_SESSIONS: usize = 64;
pub const MAX_PROCESSES: usize = 128;
pub const MAX_ROOTS: usize = 16;
pub const ROOT_CHARS: usize = 512;
pub const HEADER_BYTES: usize = 32;
pub const SESSION_BYTES: usize = 16;
pub const PROCESS_BYTES: usize = 16;
pub const ACK_BYTES: usize = 32;
pub const ACK_V2_BYTES: usize = 40;
pub const HEADER_V2_BYTES: usize = 40;
pub const ACK_V3_BYTES: usize = 48;
pub const HEADER_V3_BYTES: usize = 48;
pub const MESSAGE_BYTES: usize =
    HEADER_BYTES + MAX_SESSIONS * SESSION_BYTES + MAX_ROOTS * ROOT_CHARS * 2;
pub const MESSAGE_V2_BYTES: usize = MESSAGE_BYTES + 8;
pub const MESSAGE_V3_BYTES: usize = MESSAGE_V2_BYTES + 8 + MAX_PROCESSES * PROCESS_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionEntry {
    pub session_id: u32,
    /// Observed WTS user's AuthenticationId; zero means observation unknown.
    /// It identifies snapshots, not authorized requestors. The driver's deny
    /// covers all logons in this visible SessionId, including RunAs processes.
    pub logon_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProcessEntry {
    pub process_id: u32,
    /// Windows creation FILETIME, never a wall-clock approximation or PID alone.
    pub created: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    TooManySessions,
    TooManyProcesses,
    TooManyRoots,
    InvalidSession,
    DuplicateSession,
    InvalidProcess,
    DuplicateProcess,
    InvalidOffState,
    InvalidRoot,
    InvalidGeneration,
    InvalidReply,
    UnsupportedContract,
    Rejected(u32),
    Mismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Acknowledgement {
    pub protocol: u32,
    pub mode: RemoteMode,
    pub scope: RemoteScope,
    pub unknown_action: UnknownAction,
    pub generation: u64,
    pub session_count: u32,
    pub root_count: u32,
    pub process_count: u32,
}

/// Capability/status queries use the full fixed message size and zero unused
/// fields, like REPLACE. A successful query is not an applied-policy ACK.
pub fn query() -> Vec<u8> {
    let mut out = vec![0; MESSAGE_BYTES];
    put32(&mut out, 0, MAGIC);
    put32(&mut out, 4, PROTOCOL);
    put32(&mut out, 8, QUERY);
    out
}

pub fn query_v2() -> Vec<u8> {
    let mut out = vec![0; MESSAGE_V2_BYTES];
    put32(&mut out, 0, MAGIC);
    put32(&mut out, 4, PROTOCOL_V2);
    put32(&mut out, 8, QUERY);
    out
}

pub fn query_v3() -> Vec<u8> {
    let mut out = vec![0; MESSAGE_V3_BYTES];
    put32(&mut out, 0, MAGIC);
    put32(&mut out, 4, PROTOCOL_V3);
    put32(&mut out, 8, QUERY);
    out
}

pub fn replace(
    mode: RemoteMode,
    generation: u64,
    sessions: &[SessionEntry],
    nt_roots: &[String],
) -> Result<Vec<u8>, WireError> {
    replace_scoped(
        PROTOCOL,
        mode,
        RemoteScope::SelectedDirectories,
        UnknownAction::Block,
        generation,
        sessions,
        nt_roots,
    )
}

pub fn replace_scoped(
    protocol: u32,
    mode: RemoteMode,
    scope: RemoteScope,
    unknown_action: UnknownAction,
    generation: u64,
    sessions: &[SessionEntry],
    nt_roots: &[String],
) -> Result<Vec<u8>, WireError> {
    replace_scoped_processes(
        protocol,
        mode,
        scope,
        unknown_action,
        generation,
        sessions,
        &[],
        nt_roots,
    )
}

pub fn replace_scoped_processes(
    protocol: u32,
    mode: RemoteMode,
    scope: RemoteScope,
    unknown_action: UnknownAction,
    generation: u64,
    sessions: &[SessionEntry],
    processes: &[ProcessEntry],
    nt_roots: &[String],
) -> Result<Vec<u8>, WireError> {
    if !matches!(protocol, PROTOCOL | PROTOCOL_V2 | PROTOCOL_V3)
        || (protocol != PROTOCOL_V3 && !processes.is_empty())
        || (protocol == PROTOCOL
            && (scope != RemoteScope::SelectedDirectories
                || unknown_action != UnknownAction::Block))
    {
        return Err(WireError::UnsupportedContract);
    }
    if generation == 0 {
        return Err(WireError::InvalidGeneration);
    }
    if sessions.len() > MAX_SESSIONS {
        return Err(WireError::TooManySessions);
    }
    if processes.len() > MAX_PROCESSES {
        return Err(WireError::TooManyProcesses);
    }
    if nt_roots.len() > MAX_ROOTS {
        return Err(WireError::TooManyRoots);
    }
    if mode.is_off() && (!sessions.is_empty() || !processes.is_empty() || !nt_roots.is_empty()) {
        return Err(WireError::InvalidOffState);
    }
    // An enabled policy without scoped data roots is never a valid ACK target.
    if !mode.is_off() && scope == RemoteScope::SelectedDirectories && nt_roots.is_empty() {
        return Err(WireError::InvalidRoot);
    }
    // No fabricated roots or ML priority paths in the global security contract.
    if scope == RemoteScope::AllSupportedFiles && !nt_roots.is_empty() {
        return Err(WireError::InvalidRoot);
    }
    let mut ids = std::collections::BTreeSet::new();
    let (header, bytes) = match protocol {
        PROTOCOL_V3 => (HEADER_V3_BYTES, MESSAGE_V3_BYTES),
        PROTOCOL_V2 => (HEADER_V2_BYTES, MESSAGE_V2_BYTES),
        _ => (HEADER_BYTES, MESSAGE_BYTES),
    };
    let mut out = vec![0; bytes];
    put32(&mut out, 0, MAGIC);
    put32(&mut out, 4, protocol);
    put32(&mut out, 8, REPLACE);
    put32(&mut out, 12, mode.wire());
    put64(&mut out, 16, generation);
    put32(&mut out, 24, sessions.len() as u32);
    put32(&mut out, 28, nt_roots.len() as u32);
    if protocol != PROTOCOL {
        put32(&mut out, 32, scope.wire());
        put32(&mut out, 36, unknown_action.wire());
    }
    if protocol == PROTOCOL_V3 {
        put32(&mut out, 40, processes.len() as u32);
        let mut process_ids = std::collections::BTreeSet::new();
        let start = header + MAX_SESSIONS * SESSION_BYTES + MAX_ROOTS * ROOT_CHARS * 2;
        for (i, process) in processes.iter().enumerate() {
            if process.process_id <= 4 || process.process_id == u32::MAX || process.created == 0 {
                return Err(WireError::InvalidProcess);
            }
            if !process_ids.insert(process.process_id) {
                return Err(WireError::DuplicateProcess);
            }
            let offset = start + i * PROCESS_BYTES;
            put32(&mut out, offset, process.process_id);
            put64(&mut out, offset + 8, process.created);
        }
    }
    for (i, s) in sessions.iter().enumerate() {
        if s.session_id == 0 || s.session_id == u32::MAX {
            return Err(WireError::InvalidSession);
        }
        if !ids.insert(s.session_id) {
            return Err(WireError::DuplicateSession);
        }
        let offset = header + i * SESSION_BYTES;
        put32(&mut out, offset, s.session_id);
        put64(&mut out, offset + 8, s.logon_id);
    }
    let mut roots = std::collections::BTreeSet::new();
    for (i, root) in nt_roots.iter().enumerate() {
        let normalized = validate_nt_root(root)?;
        if !roots.insert(normalized.to_lowercase()) {
            return Err(WireError::InvalidRoot);
        }
        let encoded: Vec<u16> = normalized.encode_utf16().collect();
        if encoded.len() >= ROOT_CHARS {
            return Err(WireError::InvalidRoot);
        }
        let offset = header + MAX_SESSIONS * SESSION_BYTES + i * ROOT_CHARS * 2;
        for (j, w) in encoded.iter().enumerate() {
            out[offset + j * 2..offset + j * 2 + 2].copy_from_slice(&w.to_le_bytes());
        }
    }
    Ok(out)
}

fn validate_nt_root(root: &str) -> Result<String, WireError> {
    if !root.to_ascii_lowercase().starts_with("\\device\\")
        || root.contains('/')
        || root
            .chars()
            .any(|c| c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
    {
        return Err(WireError::InvalidRoot);
    }
    let root = root.trim_end_matches('\\');
    let parts: Vec<_> = root[1..].split('\\').collect();
    // A volume root alone would scope the entire OS, which is never intended.
    if parts.len() < 3
        || parts.iter().any(|p| {
            p.is_empty() || *p == "." || *p == ".." || p.ends_with(' ') || p.ends_with('.')
        })
    {
        return Err(WireError::InvalidRoot);
    }
    Ok(root.into())
}

pub fn parse_ack(bytes: &[u8]) -> Result<Acknowledgement, WireError> {
    if !matches!(bytes.len(), ACK_BYTES | ACK_V2_BYTES | ACK_V3_BYTES) || get32(bytes, 0) != MAGIC {
        return Err(WireError::InvalidReply);
    }
    let protocol = get32(bytes, 4);
    if !((protocol == PROTOCOL && bytes.len() == ACK_BYTES)
        || (protocol == PROTOCOL_V2 && bytes.len() == ACK_V2_BYTES)
        || (protocol == PROTOCOL_V3 && bytes.len() == ACK_V3_BYTES && get32(bytes, 44) == 0))
    {
        return Err(WireError::InvalidReply);
    }
    let status = get32(bytes, 8);
    if status != 0 {
        return Err(WireError::Rejected(status));
    }
    let mode = match get32(bytes, 12) {
        0 => RemoteMode::Off,
        1 => RemoteMode::Enforce,
        2 => RemoteMode::Audit,
        _ => return Err(WireError::InvalidReply),
    };
    let ack = Acknowledgement {
        protocol,
        mode,
        scope: if protocol == PROTOCOL {
            RemoteScope::SelectedDirectories
        } else {
            match get32(bytes, 32) {
                0 => RemoteScope::SelectedDirectories,
                1 => RemoteScope::AllSupportedFiles,
                _ => return Err(WireError::InvalidReply),
            }
        },
        unknown_action: if protocol == PROTOCOL {
            UnknownAction::Block
        } else {
            match get32(bytes, 36) {
                0 => UnknownAction::Block,
                1 => UnknownAction::Audit,
                _ => return Err(WireError::InvalidReply),
            }
        },
        generation: get64(bytes, 16),
        session_count: get32(bytes, 24),
        root_count: get32(bytes, 28),
        process_count: if protocol == PROTOCOL_V3 {
            get32(bytes, 40)
        } else {
            0
        },
    };
    if ack.session_count as usize > MAX_SESSIONS
        || ack.root_count as usize > MAX_ROOTS
        || ack.process_count as usize > MAX_PROCESSES
        || (ack.mode.is_off()
            && (ack.session_count != 0 || ack.process_count != 0 || ack.root_count != 0))
        || (ack.scope == RemoteScope::AllSupportedFiles && ack.root_count != 0)
    {
        return Err(WireError::InvalidReply);
    }
    Ok(ack)
}

pub fn validate_ack(
    bytes: &[u8],
    mode: RemoteMode,
    generation: u64,
    session_count: usize,
    root_count: usize,
) -> Result<Acknowledgement, WireError> {
    validate_scoped_ack(
        bytes,
        PROTOCOL,
        mode,
        RemoteScope::SelectedDirectories,
        UnknownAction::Block,
        generation,
        session_count,
        root_count,
    )
}

pub fn validate_scoped_ack(
    bytes: &[u8],
    protocol: u32,
    mode: RemoteMode,
    scope: RemoteScope,
    unknown_action: UnknownAction,
    generation: u64,
    session_count: usize,
    root_count: usize,
) -> Result<Acknowledgement, WireError> {
    validate_process_ack(
        bytes,
        protocol,
        mode,
        scope,
        unknown_action,
        generation,
        session_count,
        0,
        root_count,
    )
}

pub fn validate_process_ack(
    bytes: &[u8],
    protocol: u32,
    mode: RemoteMode,
    scope: RemoteScope,
    unknown_action: UnknownAction,
    generation: u64,
    session_count: usize,
    process_count: usize,
    root_count: usize,
) -> Result<Acknowledgement, WireError> {
    let ack = parse_ack(bytes)?;
    if generation == 0
        || ack.protocol != protocol
        || ack.mode != mode
        || ack.scope != scope
        || ack.unknown_action != unknown_action
        || ack.generation != generation
        || ack.session_count as usize != session_count
        || ack.root_count as usize != root_count
        || ack.process_count as usize != process_count
    {
        return Err(WireError::Mismatch);
    }
    Ok(ack)
}

fn put32(b: &mut [u8], offset: usize, value: u32) {
    b[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
fn put64(b: &mut [u8], offset: usize, value: u64) {
    b[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}
fn get32(b: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(b[offset..offset + 4].try_into().unwrap())
}
fn get64(b: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(b[offset..offset + 8].try_into().unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn process_wire_coexists_with_sessions_and_acks_exact_count() {
        let message = replace_scoped_processes(
            PROTOCOL_V3,
            RemoteMode::Enforce,
            RemoteScope::AllSupportedFiles,
            UnknownAction::Audit,
            42,
            &[SessionEntry {
                session_id: 9,
                logon_id: 11,
            }],
            &[ProcessEntry {
                process_id: 456,
                created: 0x1234_5678_9abc_def0,
            }],
            &[],
        )
        .unwrap();
        assert_eq!(message.len(), 19504);
        assert_eq!(get32(&message, 4), 3);
        assert_eq!(get32(&message, 24), 1);
        assert_eq!(get32(&message, 28), 0);
        assert_eq!(get32(&message, 40), 1);
        assert_eq!(get32(&message, 44), 0);
        assert_eq!(get32(&message, 48), 9);
        assert_eq!(get64(&message, 56), 11);
        assert_eq!(get32(&message, 17456), 456);
        assert_eq!(get32(&message, 17460), 0);
        assert_eq!(get64(&message, 17464), 0x1234_5678_9abc_def0);
        assert!(message[64..17456].iter().all(|b| *b == 0));
        assert!(message[17472..].iter().all(|b| *b == 0));
        assert_eq!(query_v3().len(), MESSAGE_V3_BYTES);
        assert!(query_v3()[12..].iter().all(|b| *b == 0));
        let mut ack = message[..ACK_V3_BYTES].to_vec();
        put32(&mut ack, 8, 0);
        assert!(validate_process_ack(
            &ack,
            PROTOCOL_V3,
            RemoteMode::Enforce,
            RemoteScope::AllSupportedFiles,
            UnknownAction::Audit,
            42,
            1,
            1,
            0
        )
        .is_ok());
        assert_eq!(
            validate_process_ack(
                &ack,
                PROTOCOL_V3,
                RemoteMode::Enforce,
                RemoteScope::AllSupportedFiles,
                UnknownAction::Audit,
                42,
                1,
                0,
                0
            ),
            Err(WireError::Mismatch)
        );
        // A session-only consumer must not mistake process restriction ACKs for
        // confirmation of a different snapshot.
        assert_eq!(
            validate_scoped_ack(
                &ack,
                PROTOCOL_V3,
                RemoteMode::Enforce,
                RemoteScope::AllSupportedFiles,
                UnknownAction::Audit,
                42,
                1,
                0
            ),
            Err(WireError::Mismatch)
        );
        for length in [0, 31, 32, 39, 40, 47] {
            assert_eq!(parse_ack(&ack[..length]), Err(WireError::InvalidReply));
        }
        let mut malformed = ack.clone();
        malformed.push(0);
        assert_eq!(parse_ack(&malformed), Err(WireError::InvalidReply));
        put32(&mut ack, 44, 1);
        assert_eq!(parse_ack(&ack), Err(WireError::InvalidReply));
        put32(&mut ack, 44, 0);
        put32(&mut ack, 40, MAX_PROCESSES as u32 + 1);
        assert_eq!(parse_ack(&ack), Err(WireError::InvalidReply));
        put32(&mut ack, 40, 1);
        put32(&mut ack, 4, PROTOCOL_V2);
        assert_eq!(parse_ack(&ack), Err(WireError::InvalidReply));
    }

    #[test]
    fn process_identity_validation_never_truncates_or_downgrades() {
        let encode = |protocol, processes: &[ProcessEntry]| {
            replace_scoped_processes(
                protocol,
                RemoteMode::Enforce,
                RemoteScope::AllSupportedFiles,
                UnknownAction::Block,
                1,
                &[],
                processes,
                &[],
            )
        };
        let process = ProcessEntry {
            process_id: 456,
            created: 17,
        };
        for protocol in [PROTOCOL, PROTOCOL_V2, 4] {
            assert_eq!(
                encode(protocol, &[process]),
                Err(WireError::UnsupportedContract)
            );
        }
        for process_id in [0, 1, 4, u32::MAX] {
            assert_eq!(
                encode(
                    PROTOCOL_V3,
                    &[ProcessEntry {
                        process_id,
                        ..process
                    }]
                ),
                Err(WireError::InvalidProcess)
            );
        }
        assert_eq!(
            encode(
                PROTOCOL_V3,
                &[ProcessEntry {
                    created: 0,
                    ..process
                }]
            ),
            Err(WireError::InvalidProcess)
        );
        assert_eq!(
            encode(PROTOCOL_V3, &[process, process]),
            Err(WireError::DuplicateProcess)
        );
        assert_eq!(
            encode(
                PROTOCOL_V3,
                &[
                    process,
                    ProcessEntry {
                        created: 18,
                        ..process
                    }
                ]
            ),
            Err(WireError::DuplicateProcess)
        );
        let mut processes: Vec<_> = (0..MAX_PROCESSES)
            .map(|i| ProcessEntry {
                process_id: i as u32 + 20,
                created: i as u64 + 1,
            })
            .collect();
        assert!(encode(PROTOCOL_V3, &processes).is_ok());
        processes.push(ProcessEntry {
            process_id: 1000,
            created: 999,
        });
        assert_eq!(
            encode(PROTOCOL_V3, &processes),
            Err(WireError::TooManyProcesses)
        );
    }

    #[test]
    fn service_only_snapshot_and_off_keep_scope_and_unknown_contract() {
        let process = ProcessEntry {
            process_id: 456,
            created: 17,
        };
        let roots = [r"\Device\HarddiskVolume3\Data".into()];
        for mode in [RemoteMode::Audit, RemoteMode::Enforce] {
            for unknown in [UnknownAction::Audit, UnknownAction::Block] {
                for scope in [
                    RemoteScope::SelectedDirectories,
                    RemoteScope::AllSupportedFiles,
                ] {
                    let active_roots: &[String] = if scope == RemoteScope::SelectedDirectories {
                        &roots
                    } else {
                        &[]
                    };
                    let message = replace_scoped_processes(
                        PROTOCOL_V3,
                        mode,
                        scope,
                        unknown,
                        1,
                        &[],
                        &[process],
                        active_roots,
                    )
                    .unwrap();
                    let mut ack = message[..ACK_V3_BYTES].to_vec();
                    put32(&mut ack, 8, 0);
                    let parsed = validate_process_ack(
                        &ack,
                        PROTOCOL_V3,
                        mode,
                        scope,
                        unknown,
                        1,
                        0,
                        1,
                        active_roots.len(),
                    )
                    .unwrap();
                    assert_eq!(parsed.process_count, 1);
                }
            }
        }
        assert_eq!(
            replace_scoped_processes(
                PROTOCOL_V3,
                RemoteMode::Off,
                RemoteScope::AllSupportedFiles,
                UnknownAction::Audit,
                2,
                &[],
                &[process],
                &[]
            ),
            Err(WireError::InvalidOffState)
        );
        let message = replace_scoped_processes(
            PROTOCOL_V3,
            RemoteMode::Off,
            RemoteScope::AllSupportedFiles,
            UnknownAction::Audit,
            2,
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert!(message[40..].iter().all(|b| *b == 0));
        let mut ack = message[..ACK_V3_BYTES].to_vec();
        put32(&mut ack, 8, 0);
        assert!(validate_process_ack(
            &ack,
            PROTOCOL_V3,
            RemoteMode::Off,
            RemoteScope::AllSupportedFiles,
            UnknownAction::Audit,
            2,
            0,
            0,
            0
        )
        .is_ok());
        put32(&mut ack, 40, 1);
        assert_eq!(parse_ack(&ack), Err(WireError::InvalidReply));
    }

    #[test]
    fn all_files_requires_v2_and_exact_scope_ack() {
        let session = SessionEntry {
            session_id: 9,
            logon_id: 11,
        };
        let message = replace_scoped(
            PROTOCOL_V2,
            RemoteMode::Enforce,
            RemoteScope::AllSupportedFiles,
            UnknownAction::Audit,
            17,
            &[session],
            &[],
        )
        .unwrap();
        assert_eq!(message.len(), 17448);
        assert_eq!(get32(&message, 4), 2);
        assert_eq!(get32(&message, 28), 0);
        assert_eq!(get32(&message, 32), 1);
        assert_eq!(get32(&message, 36), 1);
        assert_eq!(get32(&message, 40), 9);
        assert_eq!(get64(&message, 48), 11);
        assert!(message[56..].iter().all(|b| *b == 0));
        assert_eq!(query_v2().len(), message.len());
        assert_eq!(
            replace_scoped(
                PROTOCOL,
                RemoteMode::Enforce,
                RemoteScope::AllSupportedFiles,
                UnknownAction::Block,
                17,
                &[session],
                &[]
            ),
            Err(WireError::UnsupportedContract)
        );
        assert_eq!(
            replace_scoped(
                PROTOCOL,
                RemoteMode::Enforce,
                RemoteScope::SelectedDirectories,
                UnknownAction::Audit,
                17,
                &[session],
                &[r"\Device\HarddiskVolume3\Data".into()]
            ),
            Err(WireError::UnsupportedContract)
        );
        let mut ack = message[..ACK_V2_BYTES].to_vec();
        put32(&mut ack, 8, 0);
        assert!(validate_scoped_ack(
            &ack,
            PROTOCOL_V2,
            RemoteMode::Enforce,
            RemoteScope::AllSupportedFiles,
            UnknownAction::Audit,
            17,
            1,
            0
        )
        .is_ok());
        assert_eq!(
            validate_scoped_ack(
                &ack,
                PROTOCOL_V2,
                RemoteMode::Enforce,
                RemoteScope::AllSupportedFiles,
                UnknownAction::Block,
                17,
                1,
                0
            ),
            Err(WireError::Mismatch)
        );
        assert_eq!(
            validate_scoped_ack(
                &ack,
                PROTOCOL_V2,
                RemoteMode::Enforce,
                RemoteScope::SelectedDirectories,
                UnknownAction::Audit,
                17,
                1,
                0
            ),
            Err(WireError::Mismatch)
        );
        assert_eq!(parse_ack(&ack[..ACK_BYTES]), Err(WireError::InvalidReply));
        put32(&mut ack, 32, 99);
        assert_eq!(parse_ack(&ack), Err(WireError::InvalidReply));
    }
    #[test]
    fn layout_and_zero_padding_are_explicit() {
        let msg = replace(
            RemoteMode::Enforce,
            42,
            &[SessionEntry {
                session_id: 7,
                logon_id: 0x1234_5678_9abc_def0,
            }],
            &[r"\Device\HarddiskVolume3\Sensitive".into()],
        )
        .unwrap();
        assert_eq!(msg.len(), 17440);
        assert_eq!(get32(&msg, 0), MAGIC);
        assert_eq!(get32(&msg, 8), REPLACE);
        assert_eq!(get64(&msg, 16), 42);
        assert_eq!(get32(&msg, 32), 7);
        assert_eq!(get64(&msg, 40), 0x1234_5678_9abc_def0);
        assert!(msg[36..40].iter().all(|b| *b == 0));
        assert!(msg[48..1056].iter().all(|b| *b == 0));
        assert_eq!(get32(&query(), 8), QUERY);
    }
    #[test]
    fn missing_partial_stale_or_rejected_ack_is_never_success() {
        let mut ack = vec![0; ACK_BYTES];
        put32(&mut ack, 0, MAGIC);
        put32(&mut ack, 4, PROTOCOL);
        put32(&mut ack, 12, 1);
        put64(&mut ack, 16, 42);
        put32(&mut ack, 24, 1);
        put32(&mut ack, 28, 1);
        assert!(validate_ack(&ack, RemoteMode::Enforce, 42, 1, 1).is_ok());
        assert_eq!(
            validate_ack(&ack, RemoteMode::Enforce, 43, 1, 1),
            Err(WireError::Mismatch)
        );
        assert_eq!(
            validate_ack(&ack[..31], RemoteMode::Enforce, 42, 1, 1),
            Err(WireError::InvalidReply)
        );
        assert_eq!(
            validate_ack(&ack, RemoteMode::Audit, 42, 1, 1),
            Err(WireError::Mismatch)
        );
        put32(&mut ack, 8, 5);
        assert_eq!(parse_ack(&ack), Err(WireError::Rejected(5)));
    }
    #[test]
    fn bounds_and_ambiguous_roots_never_truncate_silently() {
        let s = SessionEntry {
            session_id: 1,
            logon_id: 5,
        };
        assert_eq!(
            replace(
                RemoteMode::Enforce,
                1,
                &[s, s],
                &[r"\Device\HarddiskVolume3\Data".into()]
            ),
            Err(WireError::DuplicateSession)
        );
        for root in [
            r"C:\Data",
            r"\Device\HarddiskVolume3",
            r"\Device\HarddiskVolume3\Data:ads",
            r"\Device\HarddiskVolume3\Data\..\Windows",
        ] {
            assert_eq!(
                replace(RemoteMode::Enforce, 1, &[s], &[root.into()]),
                Err(WireError::InvalidRoot)
            );
        }
        assert_eq!(
            replace(
                RemoteMode::Enforce,
                1,
                &[s],
                &[format!("\\Device\\HarddiskVolume3\\{}", "x".repeat(512))]
            ),
            Err(WireError::InvalidRoot)
        );
        assert!(replace(
            RemoteMode::Enforce,
            1,
            &[SessionEntry {
                session_id: 1,
                logon_id: 0
            }],
            &[r"\Device\HarddiskVolume3\Data".into()]
        )
        .is_ok());
    }
}
