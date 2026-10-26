//! TightVNC 2.x control-protocol interoperability, independently implemented.
//! Reference: official 2.8.90 GPL source, ControlProto.h, ControlClient.cpp,
//! RfbClientManager::getClientsInfo. Command 4 is read-only and requires no
//! control password. It returns only clients in IN_NORMAL_PHASE (post-auth).
//! https://www.tightvnc.com/download/2.8.90/tightvnc-2.8.90-src-gpl.zip
use super::{ProviderResult, ProviderState};
use crate::remote::platform::ToolObservation;
use anyhow::{ensure, Result};

const MAX_CLIENTS: u32 = 4096;
const MAX_PEER_BYTES: u32 = 4096;
const MAX_REPLY_BYTES: usize = 256 * 1024;

fn client_count(reply: u32, count: u32) -> Result<u32> {
    ensure!(
        reply == 0,
        "TightVNC session query returned error or requested authorization"
    );
    ensure!(
        count <= MAX_CLIENTS,
        "TightVNC client list exceeds bounded capacity"
    );
    Ok(count)
}

fn endpoint(session: Option<u32>) -> Result<String> {
    Ok(match session {
        Some(0) => r"\\.\pipe\TightVNC_Service_Control".into(),
        Some(id) if id != u32::MAX => {
            format!(r"\\.\pipe\TightVNC_Application_Control_On_Session_{id}")
        }
        _ => anyhow::bail!("TightVNC host Windows session is unknown"),
    })
}

#[cfg(windows)]
fn read_u32(pipe: &super::ipc::Pipe) -> Result<u32> {
    let mut bytes = [0u8; 4];
    pipe.read_exact(&mut bytes)?;
    Ok(u32::from_be_bytes(bytes))
}

#[cfg(windows)]
fn read_clients(pipe: &super::ipc::Pipe) -> Result<u32> {
    let reply = read_u32(pipe)?;
    ensure!(
        reply == 0,
        "TightVNC session query returned error or requested authorization"
    );
    let count = client_count(reply, read_u32(pipe)?)?;
    let mut total = 8usize;
    let mut ids = std::collections::HashSet::new();
    for _ in 0..count {
        let id = read_u32(pipe)?;
        ensure!(
            ids.insert(id),
            "TightVNC returned duplicate client identities"
        );
        let size = read_u32(pipe)?;
        ensure!(size <= MAX_PEER_BYTES, "TightVNC peer field exceeds bound");
        total = total
            .checked_add(8 + size as usize)
            .ok_or_else(|| anyhow::anyhow!("TightVNC reply size overflow"))?;
        ensure!(
            total <= MAX_REPLY_BYTES,
            "TightVNC client list exceeds byte limit"
        );
        let mut peer = vec![0u8; size as usize];
        pipe.read_exact(&mut peer)?;
        std::str::from_utf8(&peer)?;
        // Peer addresses are deliberately neither logged nor retained.
    }
    Ok(count)
}

pub(super) fn probe(tool: &ToolObservation) -> ProviderResult {
    #[cfg(windows)]
    {
        let result = (|| -> Result<u32> {
            let pipe = super::ipc::Pipe::open(
                &endpoint(tool.session_id)?,
                tool,
                std::time::Instant::now() + super::ipc::PROBE_DEADLINE,
            )?;
            // Big-endian command 4, zero-byte body. No configuration commands.
            pipe.write_all(&[0, 0, 0, 4, 0, 0, 0, 0])?;
            read_clients(&pipe)
        })();
        match result {
            Ok(0) => ProviderResult::new("tightvnc_control", ProviderState::Idle,
                "Verified pipe owner reports an empty authenticated, initialized client list."),
            Ok(connections) => ProviderResult::new("tightvnc_control", ProviderState::Active { connections },
                "Verified pipe owner reports authenticated, initialized VNC clients, including view-only and file-transfer-capable sessions."),
            Err(error) => ProviderResult::unknown("tightvnc_control", format!("{error:#}")),
        }
    }
    #[cfg(not(windows))]
    {
        let _ = tool;
        ProviderResult::new(
            "tightvnc_control",
            ProviderState::Unsupported,
            "Windows named-pipe provider requires Windows.",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn service_and_application_endpoints_are_scoped() {
        assert_eq!(
            endpoint(Some(0)).unwrap(),
            r"\\.\pipe\TightVNC_Service_Control"
        );
        assert_eq!(
            endpoint(Some(4)).unwrap(),
            r"\\.\pipe\TightVNC_Application_Control_On_Session_4"
        );
        assert!(endpoint(None).is_err());
        assert!(endpoint(Some(u32::MAX)).is_err());
    }
    #[test]
    fn error_auth_and_oversized_replies_are_not_idle() {
        assert_eq!(client_count(0, 0).unwrap(), 0);
        assert_eq!(client_count(0, 2).unwrap(), 2);
        assert!(client_count(1, 0).is_err());
        assert!(client_count(2, 0).is_err());
        assert!(client_count(0, 4097).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn real_pipe_rejects_truncation_oversized_fields_and_duplicate_clients() {
        use crate::remote::providers::ipc::{tests::fixture, Pipe};
        use std::time::{Duration, Instant};
        use windows::Win32::Storage::FileSystem::WriteFile;
        let cases: Vec<Vec<u32>> = vec![
            vec![2],
            vec![0, 4097],
            vec![0, 1, 0, 4097],
            vec![0, 1, 0, 12],
            vec![0, 2, 0, 0, 0, 0],
        ];
        for words in cases {
            let data: Vec<u8> = words.into_iter().flat_map(u32::to_be_bytes).collect();
            let (server, name, tool) = fixture();
            let pipe =
                Pipe::open(&name, &tool, Instant::now() + Duration::from_millis(50)).unwrap();
            let mut n = 0;
            unsafe { WriteFile(server.0, Some(&data), Some(&mut n), None) }.unwrap();
            assert!(read_clients(&pipe).is_err());
        }
    }

    #[cfg(windows)]
    #[test]
    fn real_pipe_accepts_multiple_clients_and_complete_zero_snapshot() {
        use crate::remote::providers::ipc::{tests::fixture, Pipe, PROBE_DEADLINE};
        use std::time::Instant;
        use windows::Win32::Storage::FileSystem::WriteFile;
        for (words, expected) in [(vec![0u32, 0], 0), (vec![0, 2, 10, 0, 11, 0], 2)] {
            let data: Vec<u8> = words.into_iter().flat_map(u32::to_be_bytes).collect();
            let (server, name, tool) = fixture();
            let pipe = Pipe::open(&name, &tool, Instant::now() + PROBE_DEADLINE).unwrap();
            let mut n = 0;
            for part in data.chunks(3) {
                unsafe { WriteFile(server.0, Some(part), Some(&mut n), None) }.unwrap();
            }
            assert_eq!(read_clients(&pipe).unwrap(), expected);
        }
    }
}
