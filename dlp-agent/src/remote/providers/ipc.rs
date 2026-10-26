//! Small local named-pipe queries on a dedicated bounded worker. Nonblocking
//! wait mode is intentional: no outstanding kernel IO can retain stack buffers
//! after a timeout. This is synchronous polling, not simulated overlapped IO.
use crate::remote::platform::{Handle, ToolObservation};
use anyhow::{bail, ensure, Context, Result};
use std::fs::{File, OpenOptions};
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::{ERROR_NO_DATA, FILETIME, HANDLE};
use windows::Win32::Storage::FileSystem::{
    ReadFile, WriteFile, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Pipes::{
    GetNamedPipeServerProcessId, SetNamedPipeHandleState, PIPE_NOWAIT,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
};

pub(super) const PROBE_DEADLINE: Duration = Duration::from_millis(750);

pub(super) struct Pipe {
    file: File,
    // Hold the exact observed process object while querying its pipe. This is
    // separate from the numeric PID, which Windows can recycle after exit.
    _server: Handle,
    deadline: Instant,
}

impl Pipe {
    pub fn open(name: &str, tool: &ToolObservation, deadline: Instant) -> Result<Self> {
        ensure!(
            Instant::now() < deadline,
            "vendor session query deadline expired"
        );
        ensure!(
            name.starts_with(r"\\.\pipe\") && !name.contains('\0'),
            "only local named-pipe endpoints are supported"
        );
        ensure!(
            tool.pid > 4 && tool.created != 0,
            "observed host identity is incomplete"
        );
        let process = Handle(
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, tool.pid) }
                .context("opening observed remote host identity")?,
        );
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        unsafe { GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user) }
            .context("reading remote host creation identity")?;
        let stamp = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        ensure!(stamp == tool.created, "observed remote host PID was reused");
        // Identification-only impersonation prevents a spoofed local pipe
        // server from using the LocalSystem client's token to act as it.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0)
            .open(name)
            .context("opening local vendor session endpoint")?;
        let raw = HANDLE(file.as_raw_handle());
        let mut owner = 0;
        unsafe { GetNamedPipeServerProcessId(raw, &mut owner) }
            .context("verifying vendor pipe server PID")?;
        ensure!(
            owner == tool.pid,
            "vendor pipe belongs to another process; no idle inference is permitted"
        );
        unsafe { SetNamedPipeHandleState(raw, Some(&PIPE_NOWAIT), None, None) }
            .context("setting bounded nonblocking vendor query mode")?;
        Ok(Self {
            file,
            _server: process,
            deadline,
        })
    }

    fn handle(&self) -> HANDLE {
        HANDLE(self.file.as_raw_handle())
    }

    fn check_deadline(&self) -> Result<()> {
        ensure!(
            Instant::now() < self.deadline,
            "vendor session query timed out"
        );
        Ok(())
    }

    fn yield_for_data(&self) -> Result<()> {
        self.check_deadline()?;
        std::thread::sleep(
            Duration::from_millis(2).min(self.deadline.saturating_duration_since(Instant::now())),
        );
        self.check_deadline()
    }

    pub fn write_all(&self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            self.check_deadline()?;
            let mut wrote = 0;
            unsafe { WriteFile(self.handle(), Some(bytes), Some(&mut wrote), None) }
                .context("writing read-only vendor session query")?;
            ensure!(
                wrote as usize <= bytes.len(),
                "invalid vendor pipe write count"
            );
            if wrote == 0 {
                self.yield_for_data()?;
            } else {
                bytes = &bytes[wrote as usize..];
            }
        }
        Ok(())
    }

    pub fn read_exact(&self, mut bytes: &mut [u8]) -> Result<()> {
        while !bytes.is_empty() {
            self.check_deadline()?;
            let mut read = 0;
            match unsafe { ReadFile(self.handle(), Some(bytes), Some(&mut read), None) } {
                Ok(()) => {
                    if read == 0 {
                        bail!("vendor session endpoint closed without a complete reply");
                    }
                    ensure!(
                        read as usize <= bytes.len(),
                        "invalid vendor pipe read count"
                    );
                    bytes = &mut bytes[read as usize..];
                }
                Err(error) if error.code() == ERROR_NO_DATA.to_hresult() => {
                    self.yield_for_data()?
                }
                Err(error) => return Err(error).context("reading vendor session reply"),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::remote::platform::ToolEvidence;
    use std::sync::atomic::{AtomicU32, Ordering};
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;

    pub(crate) fn fixture() -> (Handle, String, ToolObservation) {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            r"\\.\pipe\DLP_Remote_Provider_Test_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let wide: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(wide.as_ptr()),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                4096,
                4096,
                0,
                None,
            )
        };
        assert!(
            !handle.is_invalid(),
            "creating isolated test pipe: {}",
            std::io::Error::last_os_error()
        );
        let server = Handle(handle);
        let _ = unsafe { ConnectNamedPipe(handle, None) };
        let mut created = FILETIME::default();
        let mut exited = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        unsafe {
            GetProcessTimes(
                GetCurrentProcess(),
                &mut created,
                &mut exited,
                &mut kernel,
                &mut user,
            )
        }
        .unwrap();
        let stamp = (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
        let tool = ToolObservation {
            pid: std::process::id(),
            created: stamp,
            session_id: Some(1),
            image: String::new(),
            configured: true,
            known_tool: None,
            evidence: ToolEvidence::ConfiguredPath,
        };
        (server, name, tool)
    }

    #[test]
    fn real_local_pipe_is_read_write_bounded_and_identity_checked() {
        let (server, name, tool) = fixture();
        let pipe = Pipe::open(&name, &tool, Instant::now() + PROBE_DEADLINE).unwrap();
        let _ = unsafe { ConnectNamedPipe(server.0, None) };
        pipe.write_all(b"query").unwrap();
        let mut request = [0u8; 5];
        let mut bytes = 0;
        unsafe { ReadFile(server.0, Some(&mut request), Some(&mut bytes), None) }.unwrap();
        assert_eq!(bytes, 5);
        assert_eq!(&request, b"query");
        for fragment in [b"rep".as_slice(), b"ly".as_slice()] {
            unsafe { WriteFile(server.0, Some(fragment), Some(&mut bytes), None) }.unwrap();
            assert_eq!(bytes as usize, fragment.len());
        }
        let mut response = [0u8; 5];
        pipe.read_exact(&mut response).unwrap();
        assert_eq!(&response, b"reply");
    }

    #[test]
    fn silent_local_server_times_out_without_an_outstanding_kernel_read() {
        let (_server, name, tool) = fixture();
        let start = Instant::now();
        let pipe = Pipe::open(&name, &tool, start + Duration::from_millis(60)).unwrap();
        let error = pipe.read_exact(&mut [0u8; 4]).unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn recycled_identity_and_remote_endpoints_are_rejected() {
        let (_server, name, mut tool) = fixture();
        tool.created += 1;
        assert!(Pipe::open(&name, &tool, Instant::now() + PROBE_DEADLINE).is_err());
        assert!(Pipe::open(
            r"\\remote-machine\pipe\something",
            &tool,
            Instant::now() + PROBE_DEADLINE
        )
        .is_err());
    }

    #[test]
    fn pipe_owned_by_another_live_process_cannot_attest_idle() {
        use windows::Win32::System::ProcessStatus::EnumProcesses;
        let (_server, name, mut tool) = fixture();
        let mut pids = [0u32; 16384];
        let mut size = 0;
        unsafe { EnumProcesses(pids.as_mut_ptr(), (pids.len() * 4) as u32, &mut size) }.unwrap();
        let other = pids[..size as usize / 4]
            .iter()
            .filter(|pid| **pid > 4 && **pid != std::process::id())
            .find_map(|pid| {
                let process = Handle(
                    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, *pid) }.ok()?,
                );
                let mut created = FILETIME::default();
                let mut exited = FILETIME::default();
                let mut kernel = FILETIME::default();
                let mut user = FILETIME::default();
                unsafe {
                    GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user)
                }
                .ok()?;
                Some((
                    process,
                    *pid,
                    (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime),
                ))
            })
            .expect("a parent process exists for this test runner");
        tool.pid = other.1;
        tool.created = other.2;
        let error = match Pipe::open(&name, &tool, Instant::now() + PROBE_DEADLINE) {
            Ok(_) => panic!("wrong server owner accepted"),
            Err(e) => e,
        };
        assert!(error.to_string().contains("another process"));
    }
}
