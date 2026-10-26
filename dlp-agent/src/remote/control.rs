//! One push-only driver connection per coordinator, never the scanner handle.
use super::{wire, RemoteMode, RemoteScope, UnknownAction};
use anyhow::{Context, Result};

#[cfg(windows)]
pub struct ControlPort(super::platform::Handle, std::cell::Cell<Option<u32>>);
#[cfg(windows)]
impl ControlPort {
    pub fn connect() -> Result<Self> {
        use windows::core::w;
        use windows::Win32::Storage::InstallableFileSystems::FilterConnectCommunicationPort;
        let role = crate::exfil::DLP_EXFIL_VERSION;
        let handle = unsafe {
            FilterConnectCommunicationPort(
                w!("\\DlpFltPort"),
                0,
                Some(&role as *const u32 as *const _),
                4,
                None,
            )
        }
        .context("opening remote driver control port")?;
        Ok(Self(
            super::platform::Handle(handle),
            std::cell::Cell::new(None),
        ))
    }
    fn send(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        use windows::Win32::Storage::InstallableFileSystems::FilterSendMessage;
        let mut out = vec![0u8; wire::ACK_V3_BYTES];
        let mut returned = 0;
        unsafe {
            FilterSendMessage(
                self.0 .0,
                bytes.as_ptr().cast(),
                bytes.len() as u32,
                Some(out.as_mut_ptr().cast()),
                out.len() as u32,
                &mut returned,
            )
        }
        .context(
            "remote driver protocol failed (matching driver and DLPAgent service SID required)",
        )?;
        anyhow::ensure!(
            matches!(
                returned as usize,
                wire::ACK_BYTES | wire::ACK_V2_BYTES | wire::ACK_V3_BYTES
            ),
            "remote driver acknowledgement has incorrect size"
        );
        out.truncate(returned as usize);
        Ok(out)
    }
    pub fn query(&self) -> Result<wire::Acknowledgement> {
        let query = |protocol| -> Result<wire::Acknowledgement> {
            let message = match protocol {
                wire::PROTOCOL_V3 => wire::query_v3(),
                wire::PROTOCOL_V2 => wire::query_v2(),
                _ => wire::query(),
            };
            let ack = wire::parse_ack(&self.send(&message)?)
                .map_err(|e| anyhow::anyhow!("remote driver query: {e:?}"))?;
            anyhow::ensure!(
                ack.protocol == protocol,
                "driver returned wrong query protocol"
            );
            Ok(ack)
        };
        if let Some(protocol) = self.1.get() {
            // A failure on the established contract must never masquerade as a
            // successful downgrade that loses process restrictions.
            return query(protocol);
        }
        let mut failures = Vec::new();
        for protocol in [wire::PROTOCOL_V3, wire::PROTOCOL_V2, wire::PROTOCOL] {
            match query(protocol) {
                Ok(ack) => {
                    self.1.set(Some(ack.protocol));
                    return Ok(ack);
                }
                Err(error) => failures.push(format!("v{protocol}: {error:#}")),
            }
        }
        anyhow::bail!("remote driver negotiation failed: {}", failures.join("; "))
    }
    pub fn replace(
        &self,
        mode: RemoteMode,
        scope: RemoteScope,
        unknown_action: UnknownAction,
        generation: u64,
        sessions: &[wire::SessionEntry],
        processes: &[wire::ProcessEntry],
        roots: &[String],
    ) -> Result<wire::Acknowledgement> {
        let protocol = self
            .1
            .get()
            .context("driver capability query is required before replacement")?;
        let bytes = wire::replace_scoped_processes(
            protocol,
            mode,
            scope,
            unknown_action,
            generation,
            sessions,
            processes,
            roots,
        )
        .map_err(|e| anyhow::anyhow!("invalid remote update: {e:?}"))?;
        wire::validate_process_ack(
            &self.send(&bytes)?,
            protocol,
            mode,
            scope,
            unknown_action,
            generation,
            sessions.len(),
            processes.len(),
            roots.len(),
        )
        .map_err(|e| anyhow::anyhow!("remote driver acknowledgement mismatch: {e:?}"))
    }
}
