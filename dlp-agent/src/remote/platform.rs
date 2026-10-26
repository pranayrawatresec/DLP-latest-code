//! Read-only Windows observations and path resolution. A successful inventory is
//! not an attestation that arbitrary capture software is absent.

use super::{RemotePolicy, RemoteScope};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// WTS connection state is independent of the protocol used at logon. A
/// disconnected RDP session still reports protocol 2, but is no longer exposed
/// by that RDP connection. Other host-process evidence can still restrict it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionConnectionState {
    Active,
    Connected,
    ConnectQuery,
    Shadow,
    Disconnected,
    Idle,
    Listen,
    Reset,
    Down,
    Init,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionObservation {
    pub session_id: u32,
    /// Zero is unknown, never a verified logon identity.
    pub logon_id: u64,
    pub protocol: Option<u16>,
    #[serde(default)]
    pub connection_state: SessionConnectionState,
}

impl SessionObservation {
    /// This is Windows RDP evidence, not detection of a vendor connection.
    pub fn remote_connection_evidence(&self) -> bool {
        self.protocol == Some(2)
            && matches!(
                self.connection_state,
                SessionConnectionState::Active
                    | SessionConnectionState::Connected
                    | SessionConnectionState::ConnectQuery
                    | SessionConnectionState::Shadow
                    | SessionConnectionState::Unknown
            )
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolEvidence {
    ConfiguredPath,
    #[default]
    KnownHostImage,
    VerifiedHostIdentity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolObservation {
    pub pid: u32,
    pub created: u64,
    pub session_id: Option<u32>,
    pub image: String,
    pub configured: bool,
    pub known_tool: Option<String>,
    /// All three values describe a running host, not an authenticated peer.
    #[serde(default)]
    pub evidence: ToolEvidence,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub sessions: Vec<SessionObservation>,
    pub tools: Vec<ToolObservation>,
    pub session_enumeration_complete: bool,
    pub process_enumeration_complete: bool,
    pub inaccessible_processes: u32,
    /// Executables waiting for bounded background identity inspection. This
    /// gap must remain visible; complete PID inventory is not complete coverage.
    #[serde(default)]
    pub identity_pending: u32,
    #[serde(skip)]
    pub unresolved_pids: Vec<u32>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPolicy {
    pub nt_roots: Vec<String>,
    pub volumes: Vec<String>,
    pub tool_paths: Vec<String>,
    pub volume_inventory: Option<VolumeInventory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeObservation {
    pub guid: String,
    pub filesystem: Option<String>,
    pub mount_paths: Vec<String>,
    pub supported: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeInventory {
    pub volumes: Vec<VolumeObservation>,
    /// A successful local GUID inventory does not enumerate UNC/SMB namespaces.
    pub network_share_coverage_verified: bool,
}

impl VolumeInventory {
    pub fn discovery_roots(&self) -> Vec<std::path::PathBuf> {
        let mut paths: Vec<_> = self
            .volumes
            .iter()
            .filter(|v| v.supported && v.error.is_none())
            .map(|v| {
                // Never choose a folder mount: nesting de-duplication would
                // drop it under its parent volume, while the walker correctly
                // refuses to follow that reparse point. A GUID root keeps such
                // volumes independent, including those without drive letters.
                let best = v
                    .mount_paths
                    .iter()
                    .filter(|p| {
                        let b = p.as_bytes();
                        b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
                    })
                    .min_by_key(|p| (p.len(), p.to_lowercase()));
                std::path::PathBuf::from(best.unwrap_or(&v.guid))
            })
            .collect();
        paths.sort();
        paths.dedup();
        paths
    }
    pub fn errors(&self) -> Vec<String> {
        self.volumes
            .iter()
            .filter_map(|v| v.error.as_ref().map(|e| format!("{}: {e}", v.guid)))
            .collect()
    }
}

/// Enumerates every local volume GUID, including folder-mounted and letterless
/// volumes. There is deliberately no drive-letter loop or fabricated root.
#[cfg(windows)]
pub fn supported_volume_inventory() -> Result<VolumeInventory> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{ERROR_NO_MORE_FILES, HANDLE};
    use windows::Win32::Storage::FileSystem::*;
    struct Enumeration(HANDLE);
    impl Drop for Enumeration {
        fn drop(&mut self) {
            unsafe {
                let _ = FindVolumeClose(self.0);
            }
        }
    }
    let mut name = vec![0u16; 1024];
    let enumeration =
        Enumeration(unsafe { FindFirstVolumeW(&mut name) }.context("enumerating local volumes")?);
    let mut inventory = VolumeInventory::default();
    loop {
        anyhow::ensure!(
            inventory.volumes.len() < 4096,
            "local volume inventory exceeds bounded capacity"
        );
        let end = name
            .iter()
            .position(|c| *c == 0)
            .context("unterminated volume GUID")?;
        let guid = String::from_utf16(&name[..end])?;
        anyhow::ensure!(
            guid.starts_with(r"\\?\Volume{") && guid.ends_with("}\\"),
            "unexpected volume GUID spelling"
        );
        let root = wide(&guid);
        let mut volume = VolumeObservation {
            guid,
            filesystem: None,
            mount_paths: vec![],
            supported: false,
            error: None,
        };
        let mut fs = vec![0u16; 256];
        match unsafe {
            GetVolumeInformationW(PCWSTR(root.as_ptr()), None, None, None, None, Some(&mut fs))
        } {
            Ok(()) => {
                let end = fs
                    .iter()
                    .position(|c| *c == 0)
                    .context("unterminated filesystem name")?;
                let filesystem = String::from_utf16(&fs[..end])?;
                // The minifilter rejects RAW/UNKNOWN filesystem instances.
                volume.supported =
                    !filesystem.is_empty() && !filesystem.eq_ignore_ascii_case("RAW");
                volume.filesystem = Some(filesystem);
            }
            Err(error) => volume.error = Some(format!("filesystem unavailable: {error}")),
        }
        let mut mounts = vec![0u16; 32768];
        let mut needed = 0;
        match unsafe {
            GetVolumePathNamesForVolumeNameW(PCWSTR(root.as_ptr()), Some(&mut mounts), &mut needed)
        } {
            Ok(()) => {
                anyhow::ensure!(
                    needed as usize <= mounts.len(),
                    "volume mount list exceeds capacity"
                );
                for entry in mounts[..needed as usize]
                    .split(|c| *c == 0)
                    .filter(|s| !s.is_empty())
                {
                    volume.mount_paths.push(String::from_utf16(entry)?);
                }
                volume.mount_paths.sort();
                volume.mount_paths.dedup();
            }
            Err(error) => volume.error = Some(format!("mount inventory unavailable: {error}")),
        }
        inventory.volumes.push(volume);
        name.fill(0);
        match unsafe { FindNextVolumeW(enumeration.0, &mut name) } {
            Ok(()) => {}
            Err(error)
                if error.code() == windows::core::HRESULT::from_win32(ERROR_NO_MORE_FILES.0) =>
            {
                break
            }
            Err(error) => return Err(error).context("local volume enumeration incomplete"),
        }
    }
    inventory.volumes.sort_by(|a, b| a.guid.cmp(&b.guid));
    Ok(inventory)
}

pub fn local_discovery_roots() -> Result<Vec<std::path::PathBuf>> {
    let inventory = supported_volume_inventory()?;
    let errors = inventory.errors();
    anyhow::ensure!(
        errors.is_empty(),
        "local volume coverage incomplete: {}",
        errors.join("; ")
    );
    Ok(inventory.discovery_roots())
}

#[cfg(not(windows))]
pub fn supported_volume_inventory() -> Result<VolumeInventory> {
    bail!("remote protection requires Windows")
}

#[cfg(windows)]
pub(crate) struct Handle(pub windows::Win32::Foundation::HANDLE);
#[cfg(windows)]
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            let _ = windows::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// Additional lexical alias for producer self-exclusion, never an authorization
/// exemption. Retain the original path too: either spelling can be discovered.
#[cfg(windows)]
pub fn volume_guid_path(path: &std::path::Path) -> Result<std::path::PathBuf> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::*;
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    anyhow::ensure!(
        !name[..name.len() - 1].contains(&0),
        "producer exclusion contains an embedded NUL"
    );
    let file = Handle(
        unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                FILE_READ_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                HANDLE::default(),
            )
        }
        .context("opening producer exclusion for volume identity")?,
    );
    let mut resolved = vec![0u16; 32768];
    let len =
        unsafe { GetFinalPathNameByHandleW(file.0, &mut resolved, VOLUME_NAME_GUID) } as usize;
    anyhow::ensure!(
        len != 0 && len < resolved.len(),
        "producer exclusion GUID resolution failed"
    );
    let resolved = String::from_utf16(&resolved[..len])?;
    anyhow::ensure!(
        resolved.starts_with(r"\\?\Volume{"),
        "producer exclusion has no local volume GUID identity"
    );
    Ok(std::path::PathBuf::from(resolved))
}

#[cfg(not(windows))]
pub fn volume_guid_path(_path: &std::path::Path) -> Result<std::path::PathBuf> {
    bail!("volume GUID resolution requires Windows")
}

/// Resolve existing directories to the exact normalized NT spelling used by
/// the minifilter. Reject reparse/short-name aliases instead of guessing scope.
#[cfg(windows)]
pub fn resolve_protected_paths(policy: &RemotePolicy) -> Result<ResolvedPolicy> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::*;
    policy.validate().map_err(anyhow::Error::msg)?;
    if policy.scope == RemoteScope::AllSupportedFiles {
        let inventory = supported_volume_inventory()?;
        let volumes = inventory
            .volumes
            .iter()
            .filter(|v| v.supported)
            .map(|v| v.guid.trim_end_matches('\\').to_owned())
            .collect();
        return Ok(ResolvedPolicy {
            nt_roots: vec![],
            volumes,
            tool_paths: vec![],
            volume_inventory: Some(inventory),
        });
    }
    let mut roots = Vec::new();
    let mut volumes = std::collections::BTreeSet::new();
    for p in policy
        .normalized_protected_paths()
        .map_err(anyhow::Error::msg)?
    {
        let volume = p[..2].to_string();
        let v = wide(&volume);
        let mut device = vec![0u16; 4096];
        let n = unsafe { QueryDosDeviceW(PCWSTR(v.as_ptr()), Some(&mut device)) };
        if n == 0 {
            return Err(windows::core::Error::from_win32()).context("resolving protected volume");
        }
        let end = device
            .iter()
            .position(|c| *c == 0)
            .context("unterminated volume mapping")?;
        let device = String::from_utf16(&device[..end])?;
        if !device
            .to_ascii_lowercase()
            .starts_with("\\device\\harddiskvolume")
        {
            bail!(
                "protected roots require a local disk volume, not SUBST, network or device aliases"
            );
        }
        let expected = format!("{}{}", device, &p[2..]);
        let name = wide(&p);
        let file = Handle(
            unsafe {
                CreateFileW(
                    PCWSTR(name.as_ptr()),
                    FILE_READ_ATTRIBUTES.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    HANDLE::default(),
                )
            }
            .context("opening protected data directory")?,
        );
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        unsafe {
            GetFileInformationByHandleEx(
                file.0,
                FileAttributeTagInfo,
                &mut info as *mut _ as *mut _,
                std::mem::size_of_val(&info) as u32,
            )
        }?;
        if info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 == 0 {
            bail!("protected root must be a directory");
        }
        let mut normalized = vec![0u16; 32768];
        let len =
            unsafe { GetFinalPathNameByHandleW(file.0, &mut normalized, VOLUME_NAME_NT) } as usize;
        if len == 0 {
            return Err(windows::core::Error::from_win32())
                .context("resolving protected directory");
        }
        if len >= normalized.len() {
            bail!("protected directory path exceeds resolution limit");
        }
        let normalized = String::from_utf16(&normalized[..len])?;
        if normalized.to_lowercase() != expected.to_lowercase() {
            bail!("protected directory resolves through a reparse or path alias; configure its canonical local path");
        }
        if normalized.encode_utf16().count() >= super::wire::ROOT_CHARS {
            bail!("protected NT path exceeds driver capacity");
        }
        roots.push(normalized);
        volumes.insert(volume);
    }
    Ok(ResolvedPolicy {
        nt_roots: roots,
        volumes: volumes.into_iter().collect(),
        tool_paths: vec![],
        volume_inventory: None,
    })
}

/// Resolve connection gates before data roots: a missing data directory must
/// not postpone otherwise valid configured tool network denies.
#[cfg(windows)]
pub fn resolve_tool_paths(policy: &RemotePolicy) -> Result<Vec<String>> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::*;
    let tools = policy.normalized_tool_paths().map_err(anyhow::Error::msg)?;
    for path in &tools {
        let metadata = std::fs::symlink_metadata(path)
            .context("configured remote executable is missing or inaccessible")?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("remote tool must be an existing regular executable");
        }
        let name = wide(path);
        let file = Handle(unsafe {
            CreateFileW(
                PCWSTR(name.as_ptr()),
                FILE_READ_ATTRIBUTES.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                HANDLE::default(),
            )
        }?);
        let mut normalized = vec![0u16; 32768];
        let len =
            unsafe { GetFinalPathNameByHandleW(file.0, &mut normalized, VOLUME_NAME_DOS) } as usize;
        if len == 0 || len >= normalized.len() {
            bail!("remote executable path could not be resolved");
        }
        let normalized = String::from_utf16(&normalized[..len])?;
        let canonical = normalized
            .strip_prefix(r"\\?\")
            .context("remote executable needs a local canonical path")?;
        if canonical.to_lowercase() != path.to_lowercase() {
            bail!("remote executable resolves through a path alias");
        }
        // Never let a renamed running agent cut its own network connection.
        let own = std::env::current_exe().context("resolving agent identity")?;
        if canonical.eq_ignore_ascii_case(&own.to_string_lossy()) {
            bail!("remote tool cannot be the running agent");
        }
    }
    Ok(tools)
}

#[cfg(windows)]
pub fn resolve_policy(policy: &RemotePolicy) -> Result<ResolvedPolicy> {
    let tools = resolve_tool_paths(policy)?;
    let mut resolved = resolve_protected_paths(policy)?;
    resolved.tool_paths = tools;
    Ok(resolved)
}

#[cfg(windows)]
pub fn attach_volumes(volumes: &[String]) -> Result<()> {
    use windows::core::{w, PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        ERROR_FLT_INSTANCE_ALTITUDE_COLLISION, ERROR_FLT_INSTANCE_NAME_COLLISION,
    };
    use windows::Win32::Storage::InstallableFileSystems::{
        FilterAttach, FilterInstanceClose, FilterInstanceCreate,
    };
    let mut errors = Vec::new();
    for volume in volumes {
        let result = (|| -> Result<()> {
            // FltLib documents the NT DOS-device form for volume GUIDs.
            // Discovery/Win32 file I/O continue to use the \\?\ spelling.
            let filter_name = volume
                .strip_prefix(r"\\?\")
                .map(|rest| format!(r"\??\{rest}"))
                .unwrap_or_else(|| volume.clone());
            let v = wide(&filter_name);
            match unsafe {
                FilterAttach(
                    w!("dlpflt"),
                    PCWSTR(v.as_ptr()),
                    PCWSTR::null(),
                    0,
                    PWSTR::null(),
                )
            } {
                Ok(()) => {}
                Err(e)
                    if e.code() == ERROR_FLT_INSTANCE_ALTITUDE_COLLISION
                        || e.code() == ERROR_FLT_INSTANCE_NAME_COLLISION => {}
                Err(e) => return Err(e).context("attaching protected volume to DLP filter"),
            }
            // A collision may belong to a different filter at our altitude. Open
            // our actual instance to prove this volume is covered before readiness.
            let instance =
                unsafe { FilterInstanceCreate(w!("dlpflt"), PCWSTR(v.as_ptr()), PCWSTR::null()) }
                    .with_context(|| format!("verifying DLP instance on {volume}"))?;
            unsafe { FilterInstanceClose(instance) }
                .context("closing DLP instance verification handle")?;
            Ok(())
        })();
        if let Err(error) = result {
            errors.push(format!("{volume}: {error:#}"));
        }
    }
    anyhow::ensure!(
        errors.is_empty(),
        "DLP volume attachment incomplete: {}",
        errors.join("; ")
    );
    Ok(())
}

#[cfg(windows)]
fn token_value<T: Default>(
    token: windows::Win32::Foundation::HANDLE,
    class: windows::Win32::Security::TOKEN_INFORMATION_CLASS,
) -> Result<T> {
    use windows::Win32::Security::GetTokenInformation;
    let mut value = T::default();
    let mut needed = 0;
    unsafe {
        GetTokenInformation(
            token,
            class,
            Some(&mut value as *mut T as *mut _),
            std::mem::size_of::<T>() as u32,
            &mut needed,
        )
    }?;
    if needed as usize != std::mem::size_of::<T>() {
        bail!("unexpected token information size");
    }
    Ok(value)
}

#[cfg(windows)]
pub fn observe(policy: &RemotePolicy) -> Observation {
    let mut out = Observation::default();
    if let Err(e) = observe_sessions(&mut out) {
        out.errors.push(format!("sessions: {e:#}"));
    }
    if let Err(e) = observe_processes(policy, &mut out) {
        out.errors.push(format!("processes: {e:#}"));
    }
    out
}

#[cfg(windows)]
#[allow(non_upper_case_globals)] // Windows WTS constants use the documented API spelling.
fn observe_sessions(out: &mut Observation) -> Result<()> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Security::{TokenStatistics, TOKEN_STATISTICS};
    use windows::Win32::System::RemoteDesktop::*;
    struct Memory(*mut std::ffi::c_void);
    impl Drop for Memory {
        fn drop(&mut self) {
            unsafe {
                WTSFreeMemory(self.0);
            }
        }
    }
    let mut ptr = std::ptr::null_mut();
    let mut count = 0;
    unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut ptr, &mut count) }?;
    let _allocation = Memory(ptr as *mut _);
    if count > 1024 || (count != 0 && ptr.is_null()) {
        bail!("invalid or excessive WTS session inventory");
    }
    let sessions = if count == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, count as usize) }
    };
    for session in sessions {
        if session.SessionId == 0 || session.State == WTSListen {
            continue;
        }
        let mut protocol_ptr = PWSTR::null();
        let mut bytes = 0;
        let queried = unsafe {
            WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                session.SessionId,
                WTSClientProtocolType,
                &mut protocol_ptr,
                &mut bytes,
            )
        };
        let _protocol_memory = Memory(protocol_ptr.0 as *mut _);
        let protocol = if queried.is_ok() && !protocol_ptr.is_null() && bytes >= 2 {
            Some(unsafe { std::ptr::read_unaligned(protocol_ptr.0) })
        } else {
            None
        };
        let mut raw_token = HANDLE::default();
        let logon_id = if unsafe { WTSQueryUserToken(session.SessionId, &mut raw_token) }.is_ok() {
            let token = Handle(raw_token);
            token_value::<TOKEN_STATISTICS>(token.0, TokenStatistics)
                .map(|s| {
                    ((s.AuthenticationId.HighPart as u32 as u64) << 32)
                        | s.AuthenticationId.LowPart as u64
                })
                .unwrap_or(0)
        } else {
            0
        };
        out.sessions.push(SessionObservation {
            session_id: session.SessionId,
            logon_id,
            protocol,
            connection_state: match session.State {
                WTSActive => SessionConnectionState::Active,
                WTSConnected => SessionConnectionState::Connected,
                WTSConnectQuery => SessionConnectionState::ConnectQuery,
                WTSShadow => SessionConnectionState::Shadow,
                WTSDisconnected => SessionConnectionState::Disconnected,
                WTSIdle => SessionConnectionState::Idle,
                WTSListen => SessionConnectionState::Listen,
                WTSReset => SessionConnectionState::Reset,
                WTSDown => SessionConnectionState::Down,
                WTSInit => SessionConnectionState::Init,
                _ => SessionConnectionState::Unknown,
            },
        });
    }
    out.sessions.sort_by_key(|s| s.session_id);
    out.session_enumeration_complete = true;
    Ok(())
}

#[cfg(windows)]
fn observe_processes(policy: &RemotePolicy, out: &mut Observation) -> Result<()> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{FILETIME, HANDLE};
    use windows::Win32::Security::{TokenSessionId, TOKEN_QUERY};
    use windows::Win32::System::ProcessStatus::EnumProcesses;
    use windows::Win32::System::Threading::*;
    let paths: Vec<_> = policy.normalized_tool_paths().map_err(anyhow::Error::msg)?
        .iter().filter_map(|p| super::host_identity::normalized_image_path(p)).collect();
    let mut identity_budget = 16;
    let mut live_identities = std::collections::HashSet::new();
    let mut pids = vec![0u32; 4096];
    let count = loop {
        let mut bytes = 0;
        unsafe { EnumProcesses(pids.as_mut_ptr(), (pids.len() * 4) as u32, &mut bytes) }?;
        if (bytes as usize) < pids.len() * 4 {
            break bytes as usize / 4;
        }
        if pids.len() >= 65536 {
            bail!("process inventory exceeded bounded capacity");
        }
        pids.resize(pids.len() * 2, 0);
    };
    let mut image_buf = vec![0u16; 32768];
    for &pid in &pids[..count] {
        if pid == 0 || pid == 4 || pid == std::process::id() {
            continue;
        }
        let proc = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
            Ok(h) => Handle(h),
            Err(_) => {
                out.inaccessible_processes += 1;
                out.unresolved_pids.push(pid);
                continue;
            }
        };
        let mut n = image_buf.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(
                proc.0,
                PROCESS_NAME_FORMAT(0),
                PWSTR(image_buf.as_mut_ptr()),
                &mut n,
            )
        }
        .is_err()
        {
            out.inaccessible_processes += 1;
            out.unresolved_pids.push(pid);
            continue;
        }
        let image = match String::from_utf16(&image_buf[..n as usize]) {
            Ok(p) => p,
            Err(_) => {
                out.inaccessible_processes += 1;
                out.unresolved_pids.push(pid);
                continue;
            }
        };
        let mut created = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let created =
            if unsafe { GetProcessTimes(proc.0, &mut created, &mut exit, &mut kernel, &mut user) }
                .is_ok()
            {
                ((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64
            } else {
                0
            };
        let image_key = super::host_identity::normalized_image_path(&image);
        let configured = image_key.as_ref().is_some_and(|key| paths.contains(key));
        let mut evidence = ToolEvidence::ConfiguredPath;
        let mut known_tool = if policy.detect_known_tools {
            crate::netfilter::remote_tools::match_host_image(&image).map(|m| m.id.to_string())
        } else {
            None
        };
        if !configured {
            evidence = ToolEvidence::KnownHostImage;
            if known_tool.is_none() && policy.detect_known_tools {
                let identity = super::host_identity::ProcessIdentity {
                    pid, created, image: image_key.unwrap_or_else(|| image.to_lowercase()),
                };
                live_identities.insert(identity.clone());
                match super::host_identity::lookup(&identity, &mut identity_budget) {
                    super::host_identity::Lookup::Host(id) => {
                        known_tool = Some(id);
                        evidence = ToolEvidence::VerifiedHostIdentity;
                    }
                    super::host_identity::Lookup::Pending => {
                        out.identity_pending += 1;
                        // Retain existing evidence if identity lookup is ever
                        // incomplete; pending never means a formerly seen host exited.
                        out.unresolved_pids.push(pid);
                    }
                    super::host_identity::Lookup::NoMatch => {}
                }
            }
        }
        if !configured && known_tool.is_none() {
            continue;
        }
        let mut raw_token = HANDLE::default();
        let session_id = if unsafe { OpenProcessToken(proc.0, TOKEN_QUERY, &mut raw_token) }.is_ok()
        {
            let token = Handle(raw_token);
            token_value::<u32>(token.0, TokenSessionId).ok()
        } else {
            None
        };
        out.tools.push(ToolObservation {
            pid,
            created,
            session_id,
            image,
            configured,
            known_tool,
            evidence,
        });
    }
    out.tools.sort_by_key(|p| (p.pid, p.created));
    out.process_enumeration_complete = true;
    super::host_identity::retain_processes(&live_identities);
    Ok(())
}

#[cfg(not(windows))]
pub fn resolve_policy(_policy: &RemotePolicy) -> Result<ResolvedPolicy> {
    bail!("remote protection requires Windows")
}
#[cfg(not(windows))]
pub fn resolve_protected_paths(_policy: &RemotePolicy) -> Result<ResolvedPolicy> {
    bail!("remote protection requires Windows")
}
#[cfg(not(windows))]
pub fn resolve_tool_paths(_policy: &RemotePolicy) -> Result<Vec<String>> {
    bail!("remote protection requires Windows")
}
#[cfg(not(windows))]
pub fn attach_volumes(_volumes: &[String]) -> Result<()> {
    bail!("remote protection requires Windows")
}
#[cfg(not(windows))]
pub fn observe(_policy: &RemotePolicy) -> Observation {
    Observation {
        errors: vec!["Windows required".into()],
        ..Default::default()
    }
}

#[cfg(test)]
mod inventory_tests {
    use super::*;

    #[test]
    fn rdp_protocol_is_not_a_connection_when_wts_reports_disconnected() {
        let mut session = SessionObservation {
            session_id: 2, logon_id: 3, protocol: Some(2),
            connection_state: SessionConnectionState::Disconnected,
        };
        for state in [SessionConnectionState::Disconnected, SessionConnectionState::Idle,
            SessionConnectionState::Down, SessionConnectionState::Reset, SessionConnectionState::Listen,
            SessionConnectionState::Init] {
            session.connection_state = state;
            assert!(!session.remote_connection_evidence());
        }
        for state in [SessionConnectionState::Active, SessionConnectionState::Connected,
            SessionConnectionState::ConnectQuery, SessionConnectionState::Shadow, SessionConnectionState::Unknown] {
            session.connection_state = state;
            assert!(session.remote_connection_evidence());
        }
        session.protocol = Some(0);
        assert!(!session.remote_connection_evidence());
    }

    #[test]
    fn discovery_covers_letterless_volumes_once_and_does_not_hide_failed_inventory() {
        let volume =
            |guid: &str, mounts: &[&str], supported, error: Option<&str>| VolumeObservation {
                guid: guid.into(),
                filesystem: Some("NTFS".into()),
                mount_paths: mounts.iter().map(|p| (*p).into()).collect(),
                supported,
                error: error.map(str::to_owned),
            };
        let inventory = VolumeInventory {
            volumes: vec![
                volume(r"\\?\Volume{A}\", &[r"C:\Mounts\Data\", r"D:\"], true, None),
                volume(r"\\?\Volume{B}\", &[], true, None),
                volume(r"\\?\Volume{E}\", &[r"C:\Mounts\OnlyFolder\"], true, None),
                volume(r"\\?\Volume{C}\", &[r"E:\"], false, None),
                volume(r"\\?\Volume{D}\", &[r"F:\"], true, Some("locked volume")),
            ],
            ..Default::default()
        };
        let roots = inventory.discovery_roots();
        assert_eq!(roots.len(), 3);
        assert!(roots.contains(&std::path::PathBuf::from(r"D:\")));
        assert!(roots.contains(&std::path::PathBuf::from(r"\\?\Volume{B}\")));
        assert!(roots.contains(&std::path::PathBuf::from(r"\\?\Volume{E}\")));
        assert_eq!(inventory.errors().len(), 1);
        assert!(!inventory.network_share_coverage_verified);
    }
}
