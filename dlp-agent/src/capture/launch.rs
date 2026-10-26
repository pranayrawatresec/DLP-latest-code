//! Service-side orchestration of the pinned native launcher's bounded protocol.
//! This creates process evidence only. Callers must establish the complete
//! managed domain separately before issuing any sensitive-file grant.

use super::{admission::ProcessIdentity, process_domain, process_gate, startup};
use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{ffi::OsString, fs::File, io::{Read, Write}, os::windows::{fs::OpenOptionsExt,
    io::AsRawHandle, process::CommandExt}, path::Path, process::{Child, ChildStdin, ChildStdout,
    Command, Stdio}, time::{Duration, Instant}};
use ::windows::Win32::{Foundation::{CloseHandle, FILETIME, HANDLE}, System::Threading::{
    GetProcessIdOfThread, GetProcessTimes, GetThreadTimes, OpenProcess, OpenThread,
    TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, THREAD_QUERY_LIMITED_INFORMATION}};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn PeekNamedPipe(handle: *mut std::ffi::c_void, buffer: *mut std::ffi::c_void,
        size: u32, read: *mut u32, available: *mut u32, left: *mut u32) -> i32;
    fn GetTickCount64() -> u64;
}

struct ThreadPin(HANDLE);
impl Drop for ThreadPin { fn drop(&mut self) { unsafe { let _ = CloseHandle(self.0); } } }

// Keep the kernel object, not merely a PID, across cancellation. Only a child
// identified by our consumed one-use launch permit can enter this guard.
struct OwnedChild { handle: HANDLE, released: bool }
impl OwnedChild {
    fn pin(expected: ProcessIdentity) -> Result<Self> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
            false, expected.pid) }?;
        let result = (|| {
            let mut created = FILETIME::default(); let mut exited = FILETIME::default();
            let mut kernel = FILETIME::default(); let mut user = FILETIME::default();
            unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) }?;
            ensure!(((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
                == expected.created && exited.dwHighDateTime == 0 && exited.dwLowDateTime == 0,
                "capture child identity changed before ownership was established");
            Ok(Self { handle, released: false })
        })();
        if result.is_err() { unsafe { let _ = CloseHandle(handle); } }
        result
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) { unsafe {
        if !self.released { let _ = TerminateProcess(self.handle, 1); }
        let _ = CloseHandle(self.handle);
    } }
}

fn pin_creator(thread: process_domain::CreatorThread) -> Result<ThreadPin> {
    let pin = ThreadPin(unsafe { OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, thread.tid) }?);
    let mut created = FILETIME::default(); let mut exited = FILETIME::default();
    let mut kernel = FILETIME::default(); let mut user = FILETIME::default();
    unsafe { GetThreadTimes(pin.0, &mut created, &mut exited, &mut kernel, &mut user) }?;
    ensure!(unsafe { GetProcessIdOfThread(pin.0) } == thread.pid
        && ((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime)) == thread.thread_created
        && exited.dwHighDateTime == 0 && exited.dwLowDateTime == 0,
        "capture launcher creator thread changed");
    Ok(pin)
}

fn identity(pid: u32) -> Result<ProcessIdentity> {
    let (reader, _) = super::windows::identity(pid)?;
    Ok(ProcessIdentity { pid: reader.pid, created: reader.created, session: reader.session })
}

struct Helper {
    child: Child,
    input: Option<ChildStdin>,
    output: ChildStdout,
    pending: Vec<u8>,
    _files: Vec<File>,
}

impl Helper {
    fn line(&mut self, timeout: Duration) -> Result<(Vec<u8>, u64, u64)> {
        let began = unsafe { GetTickCount64() };
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(end) = self.pending.iter().position(|b| *b == b'\n') {
                ensure!(end < 4096, "capture launcher reply exceeds the bound");
                let line: Vec<_> = self.pending.drain(..=end).collect();
                return Ok((line, began, unsafe { GetTickCount64() }));
            }
            ensure!(self.pending.len() <= 4096, "capture launcher reply exceeds the bound");
            let mut available = 0;
            let ok = unsafe { PeekNamedPipe(self.output.as_raw_handle(), std::ptr::null_mut(), 0,
                std::ptr::null_mut(), &mut available, std::ptr::null_mut()) };
            if ok != 0 && available > 0 {
                let mut bytes = [0u8; 4096];
                let count = self.output.read(&mut bytes[..(available as usize).min(4096)])?;
                ensure!(count != 0, "capture launcher closed its output");
                self.pending.extend_from_slice(&bytes[..count]);
                continue;
            }
            ensure!(self.child.try_wait()?.is_none(), "capture launcher exited before acknowledgement");
            ensure!(ok != 0 && Instant::now() < deadline, "capture launcher acknowledgement timed out or pipe failed");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn command(&mut self, verb: &str, nonce: u64) -> Result<()> {
        let input = self.input.as_mut().context("capture launcher input is closed")?;
        writeln!(input, "{verb} {nonce}")?;
        input.flush()?;
        Ok(())
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        // EOF makes the pinned launcher cancel an unreleased child. Never open
        // the kernel gate here: process cleanup does not retire displayed data.
        drop(self.input.take());
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if self.child.try_wait().ok().flatten().is_some() { break; }
            if Instant::now() >= deadline {
                super::windows::terminate_helper(&mut self.child);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

pub(super) struct PreparedLaunch {
    helper: Helper,
    prepared: startup::PreparedStartup,
    nonce: u64,
    _creator: ThreadPin,
    child: OwnedChild,
}

impl PreparedLaunch {
    pub(super) fn identity(&self) -> ProcessIdentity { self.prepared.identity() }

    /// Releases executable entry only. This operation does not register a
    /// capture-domain proof or authorize document contents.
    pub(super) fn release(mut self) -> Result<startup::ReleasedStartup> {
        let current = identity(self.prepared.identity().pid)?;
        let began = unsafe { GetTickCount64() };
        self.helper.command("release", self.nonce)?;
        let (bytes, _, ended) = self.helper.line(Duration::from_secs(10))?;
        let released = self.prepared.accept_release(&bytes, current, began, ended)?;
        ensure!(identity(released.identity().pid)? == released.identity(), "capture child changed after release");
        self.child.released = true;
        Ok(released)
    }
}

/// The caller obtains the application hash from its reviewed support profile,
/// never from an unauthenticated launch request. This routine holds the image
/// and native payload files against writes/deletion throughout the handshake.
pub(super) fn prepare(client: &process_gate::Client, observed: &process_domain::Observation,
    application: &Path, arguments: &[OsString], sha256: &str, x86: bool,
    required_paths: u32, policy_revision: u64) -> Result<PreparedLaunch> {
    ensure!(observed.closed() && !observed.incomplete() && policy_revision != 0
        && required_paths != 0 && required_paths & !15 == 0,
        "controlled launch requires a valid closed capture domain");
    let application = std::fs::canonicalize(application)?;
    let mut application_file = std::fs::OpenOptions::new().read(true).share_mode(1).open(&application)?;
    let mut digest = Sha256::new(); let mut block = [0u8; 32768];
    loop { let n = application_file.read(&mut block)?; if n == 0 { break; } digest.update(&block[..n]); }
    ensure!(format!("{:X}", digest.finalize()).eq_ignore_ascii_case(sha256),
        "controlled application differs from its reviewed support profile");
    let root = super::windows::native_root()?;
    let mut files = super::windows::pinned_files(&root)?; files.push(application_file);
    let arch = root.join(if x86 { "x86" } else { "x64" });
    let mut child = Command::new(arch.join("capture-launch.exe"))
        .arg("--session").arg(observed.session().to_string()).arg(arch.join("dlp-capture.dll"))
        .arg("shared").arg(required_paths.to_string()).arg(&application).args(arguments)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .creation_flags(0x08000000).spawn()?;
    let input = child.stdin.take().context("capture launcher stdin unavailable")?;
    let output = child.stdout.take().context("capture launcher stdout unavailable")?;
    let mut helper = Helper { child, input: Some(input), output, pending: Vec::new(), _files: files };
    let helper_identity = identity(helper.child.id())?;
    let (bytes, _, _) = helper.line(Duration::from_secs(10))?;
    let creator = startup::PreparedCreator::parse(&bytes, helper_identity, observed.session())?;
    let thread = pin_creator(creator.thread())?;
    let nonce = creator.nonce();
    client.domain_arm_launch(observed, creator.thread(), nonce, 10000)?;
    let began = unsafe { GetTickCount64() };
    helper.command("create", nonce)?;
    // The native kill-on-close launch job owns cancellation until the child
    // acknowledges readiness. Thereafter retain our own exact-object guard.
    let reply = helper.line(Duration::from_secs(10));
    let now = client.domain_query(observed.session())?;
    let consumed = client.domain_query_launch(&now, nonce)?;
    ensure!(consumed.permit_consumed() && consumed.members().len() == 1,
        "capture launch permit did not identify exactly one child");
    let member = &consumed.members()[0];
    ensure!(member.creator() == (helper_identity.pid, helper_identity.created, creator.thread().tid),
        "capture launch child has another creator");
    let child = OwnedChild::pin(member.identity())?;
    let (bytes, _, ended) = reply?;
    let actual = identity(member.identity().pid)?;
    ensure!(actual == member.identity(), "capture launch child identity changed");
    let expected = startup::ExpectedStartup { identity: actual, required_paths, policy_revision, nonce };
    let prepared = startup::PreparedStartup::parse(&bytes, expected, began, ended)?;
    Ok(PreparedLaunch { helper, prepared, nonce, _creator: thread, child })
}
