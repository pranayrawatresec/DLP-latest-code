use super::*;
use ::windows::Win32::{
    Foundation::{CloseHandle, BOOL, FILETIME},
    System::{
        RemoteDesktop::ProcessIdToSessionId,
        Threading::{
            GetProcessTimes, IsWow64Process, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};
use anyhow::Context;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    time::{Duration, Instant},
};
struct Publisher {
    child: Child,
    input: Option<ChildStdin>,
    output: ChildStdout,
}
static PUBLISHER: Mutex<Option<Publisher>> = Mutex::new(None);
#[link(name = "kernel32")]
unsafe extern "system" {
    fn PeekNamedPipe(
        handle: *mut std::ffi::c_void,
        buffer: *mut std::ffi::c_void,
        size: u32,
        read: *mut u32,
        available: *mut u32,
        left: *mut u32,
    ) -> i32;
    fn QueryDosDeviceW(name: *const u16, output: *mut u16, size: u32) -> u32;
    fn GetTickCount64() -> u64;
}

pub(super) fn sha256_file(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut block = [0u8; 32768];
    loop { let n = file.read(&mut block)?; if n == 0 { break; } digest.update(&block[..n]); }
    Ok(format!("{:X}", digest.finalize()))
}

pub(super) fn os_build() -> Result<u32> {
    #[repr(C)]
    struct Version { size: u32, major: u32, minor: u32, build: u32,
        platform: u32, service_pack: [u16; 128] }
    #[link(name = "ntdll")]
    unsafe extern "system" { fn RtlGetVersion(version: *mut Version) -> i32; }
    let mut version = Version { size: std::mem::size_of::<Version>() as u32,
        major: 0, minor: 0, build: 0, platform: 0, service_pack: [0; 128] };
    ensure!(unsafe { RtlGetVersion(&mut version) } >= 0 && version.build >= 19041,
        "Windows build is unavailable or unsupported");
    Ok(version.build)
}

/// Build exact v1 rules from the current session. General-purpose shells,
/// browsers, remote clients and known capture brokers are refused even when
/// App Control permits their signed images on the machine.
pub(super) fn profile_members(session: u32, reader_pid: u32)
    -> Result<Vec<super::profile::MemberRule>> {
    use ::windows::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot,
        Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS};
    let mut caller_session = u32::MAX;
    ensure!(unsafe { ProcessIdToSessionId(std::process::id(), &mut caller_session) }.is_ok()
        && caller_session == 0, "capture profile generation must run from service session 0");
    let forbidden = ["explorer", "snippingtool", "screenclippinghost", "screensketch",
        "obs32", "obs64", "sharex", "greenshot", "lightshot", "msedge", "chrome",
        "firefox", "brave", "opera", "msedgewebview2", "m365copilot", "onedrive",
        "onedrive.sync.service", "teams", "mstsc", "teamviewer", "anydesk",
        "rustdesk", "powershell", "pwsh", "cmd", "windowsterminal", "wscript",
        "cscript", "mshta", "rundll32", "regsvr32", "python", "pythonw", "java", "javaw"];
    let protected_names = ["csrss", "winlogon", "dwm", "fontdrvhost", "vm3dservice", "ctfmon"];
    let images = crate::exfil::enumerate_processes_with_image().unwrap_or_default();
    let image_by_pid: BTreeMap<u32, (String, u64)> = images.into_iter()
        .map(|(pid, image, created)| (pid, (image, created))).collect();
    #[derive(Clone)]
    struct Aggregate { name: String, image: Option<PathBuf>, sha256: Option<String>,
        protected: bool, count: u32, reader: bool }
    let mut grouped: BTreeMap<(String, String), Aggregate> = BTreeMap::new();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?;
    let result = (|| {
        let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default() };
        let mut current = unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok();
        let mut reader_seen = false;
        while current {
            let pid = entry.th32ProcessID;
            let mut process_session = 0u32;
            if pid > 4 && unsafe { ProcessIdToSessionId(pid, &mut process_session) }.is_ok()
                && process_session == session {
                let end = entry.szExeFile.iter().position(|c| *c == 0).unwrap_or(entry.szExeFile.len());
                let mut name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                if name.to_ascii_lowercase().ends_with(".exe") { name.truncate(name.len() - 4); }
                let lower = name.to_ascii_lowercase();
                ensure!(!forbidden.contains(&lower.as_str()),
                    "capture-capable or general-purpose process {name} ({pid}) is already running in session {session}");
                let is_reader = pid == reader_pid;
                if is_reader {
                    ensure!(lower == "notepad", "managed-session v1 supports one Notepad reader");
                    ensure!(!reader_seen, "reader PID occurs more than once");
                    reader_seen = true;
                }
                let (image, hash, protected, key_path) = match image_by_pid.get(&pid)
                    .filter(|(path, created)| !path.is_empty() && *created != 0) {
                    Some((path, _)) => {
                        let canonical = std::fs::canonicalize(path)?;
                        let hash = sha256_file(&canonical)?;
                        let key = canonical.to_string_lossy().to_ascii_lowercase();
                        (Some(canonical), Some(hash), false, key)
                    }
                    None => {
                        ensure!(!is_reader, "the Notepad reader image cannot be identified");
                        ensure!(protected_names.contains(&lower.as_str()),
                            "unidentified process {name} ({pid}) is not an approved protected-system member");
                        (None, None, true, String::new())
                    }
                };
                let aggregate = grouped.entry((lower, key_path)).or_insert(Aggregate {
                    name, image, sha256: hash, protected, count: 0, reader: false });
                aggregate.count = aggregate.count.checked_add(1).context("capture profile process count overflow")?;
                aggregate.reader |= is_reader;
            }
            current = unsafe { Process32NextW(snapshot, &mut entry) }.is_ok();
        }
        ensure!(reader_seen, "Notepad reader PID is absent from the target session");
        ensure!(grouped.values().filter(|v| v.reader).all(|v| v.count == 1),
            "managed Notepad image has multiple instances in the target session");
        Ok(grouped.into_values().map(|value| super::profile::MemberRule {
            name: value.name,
            image: value.image,
            sha256: value.sha256,
            kind: super::profile::MemberKind::ReviewedNonCapturer,
            required: true,
            max_instances: value.count,
            sensitive_reader: value.reader,
            anchor: value.reader,
            protected_system_image: value.protected,
        }).collect())
    })();
    unsafe { let _ = CloseHandle(snapshot); }
    result
}

/// Termination is asynchronous on Windows. Keep cleanup bounded even if the
/// owned helper is stuck in kernel I/O; a timeout remains an uncertain result.
pub(super) fn terminate_helper(child: &mut Child) {
    let _ = child.kill();
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if child.try_wait().ok().flatten().is_some() { return; }
        if Instant::now() >= deadline {
            tracing::warn!(pid=child.id(), "owned capture helper has not confirmed termination; state remains unverified");
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Run only a pinned native helper with a bounded lifetime/output. Stopping the
/// helper does not prove that a previously started remote operation stopped.
/// Callers must treat any error/timeout as indeterminate, never as protection.
pub(super) fn run_native(command: &mut Command, timeout: Duration) -> Result<(std::process::ExitStatus, Vec<u8>)> {
    use std::os::windows::process::CommandExt;
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped())
        .stderr(Stdio::null()).creation_flags(0x08000000).spawn()?;
    let result = (|| {
        let mut output = child.stdout.take().context("capture helper output is unavailable")?;
        let deadline = Instant::now() + timeout;
        let mut bytes = Vec::new();
        loop {
            let mut available = 0;
            let ok = unsafe { PeekNamedPipe(output.as_raw_handle(), std::ptr::null_mut(), 0,
                std::ptr::null_mut(), &mut available, std::ptr::null_mut()) };
            if ok != 0 && available != 0 {
                ensure!(bytes.len().saturating_add(available as usize) <= 4096,
                    "capture helper exceeded the output bound");
                let previous = bytes.len();
                bytes.resize(previous + available as usize, 0);
                output.read_exact(&mut bytes[previous..])?;
            }
            if let Some(status) = child.try_wait()? {
                // Drain a bounded tail after process exit. The pinned helper
                // starts no child process and does not transfer its pipe.
                let mut tail = Vec::new();
                output.take((4097 - bytes.len()) as u64).read_to_end(&mut tail)?;
                bytes.extend_from_slice(&tail);
                ensure!(bytes.len() <= 4096, "capture helper exceeded the output bound");
                return Ok((status, bytes));
            }
            ensure!(Instant::now() < deadline, "capture helper timed out; remote state is unverified");
            std::thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        terminate_helper(&mut child);
    }
    result
}

/// Verify the two external invariants that make a reviewed non-capturer an
/// honest exclusion: the exact App Control policy is pinned against replacement
/// and Windows reports UMCI enforcement (2), not audit (1) or off (0).
pub(super) fn verify_managed_profile(profile_path: &Path,
    profile: &super::profile::ManagedProfile) -> Result<Vec<File>> {
    use std::os::windows::process::CommandExt;
    let canonical_profile = std::fs::canonicalize(profile_path)?;
    let state_root = std::fs::canonicalize(profile_path.parent().context("capture profile parent missing")?)?;
    ensure!(canonical_profile.starts_with(&state_root), "capture profile escapes its protected state directory");
    let canonical_policy = std::fs::canonicalize(&profile.code_integrity.policy_path)?;
    let system_root = std::fs::canonicalize(
        std::env::var_os("SystemRoot").context("SystemRoot is unavailable")?)?;
    let code_integrity_root = system_root.join(r"System32\CodeIntegrity");
    let policy_text = canonical_policy.to_string_lossy().to_ascii_lowercase();
    let code_integrity_text = format!("{}\\",
        code_integrity_root.to_string_lossy().trim_end_matches('\\').to_ascii_lowercase());
    ensure!(policy_text.starts_with(&code_integrity_text),
        "active App Control policy resolves outside Windows Code Integrity");
    let mut locks = Vec::new();
    for (path, expected) in [(&canonical_profile, None),
        (&canonical_policy, Some(profile.code_integrity.sha256.as_str()))] {
        let mut file = std::fs::OpenOptions::new().read(true).share_mode(1).open(path)?;
        let mut digest = Sha256::new(); let mut block = [0u8; 32768];
        loop { let n = file.read(&mut block)?; if n == 0 { break; } digest.update(&block[..n]); }
        if let Some(expected) = expected {
            ensure!(format!("{:X}", digest.finalize()).eq_ignore_ascii_case(expected),
                "active App Control policy differs from the managed capture profile");
        }
        locks.push(file);
    }
    let powershell = PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot is unavailable")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let script = "$d=Get-CimInstance -Namespace 'root\\Microsoft\\Windows\\DeviceGuard' -ClassName Win32_DeviceGuard -ErrorAction Stop; $o=Get-CimInstance Win32_OperatingSystem; [ordered]@{umci=[int]$d.UsermodeCodeIntegrityPolicyEnforcementStatus;build=[int]$o.BuildNumber}|ConvertTo-Json -Compress";
    let mut command = Command::new(powershell);
    command.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
        .creation_flags(0x08000000);
    let (status, bytes) = run_native(&mut command, Duration::from_secs(12))?;
    ensure!(status.success(), "Windows code-integrity state query failed");
    #[derive(Deserialize)] struct DeviceGuard { umci: u32, build: u32 }
    let device: DeviceGuard = serde_json::from_slice(&bytes)?;
    ensure!(device.build == profile.os_build, "Windows build differs from the managed capture profile");
    ensure!(device.umci == 2, "App Control UMCI is not in enforcement mode");
    Ok(locks)
}

/// Construct an exact process inventory using the kernel roster for creation
/// identity and ToolHelp only for the executable name.  A protected process may
/// omit its path solely when its profile rule is an explicit system exclusion.
pub(super) fn managed_inventory(session: u32,
    roster: &[super::process_domain::Member]) -> Result<Vec<super::profile::ProcessSnapshot>> {
    use ::windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let mut roster_by_pid = BTreeMap::new();
    for member in roster {
        let identity = member.identity();
        ensure!(identity.session == session && roster_by_pid.insert(identity.pid, identity).is_none(),
            "kernel capture roster has a duplicate or cross-session member");
    }
    let images: BTreeMap<u32, (String, u64)> = crate::exfil::enumerate_processes_with_image()
        .context("capture process image inventory failed")?.into_iter()
        .map(|(pid, path, created)| (pid, (path, created))).collect();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?;
    let result = (|| {
        let mut entry = PROCESSENTRY32W::default();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut current = unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok();
        let mut result = Vec::new();
        let mut hashes: BTreeMap<String, String> = BTreeMap::new();
        let mut seen = std::collections::BTreeSet::new();
        while current {
            let pid = entry.th32ProcessID;
            let mut process_session = u32::MAX;
            if pid > 4 && unsafe { ProcessIdToSessionId(pid, &mut process_session) }.is_ok()
                && process_session == session {
                ensure!(seen.insert(pid), "ToolHelp returned a duplicate process id");
                let end = entry.szExeFile.iter().position(|u| *u == 0).unwrap_or(entry.szExeFile.len());
                let mut name = String::from_utf16(&entry.szExeFile[..end])?;
                if name.to_ascii_lowercase().ends_with(".exe") { name.truncate(name.len() - 4); }
                let roster_identity = roster_by_pid.get(&pid).copied();
                let live_identity = identity(pid).ok().map(|(reader, _)| admission::ProcessIdentity {
                    pid: reader.pid, created: reader.created, session: reader.session });
                let identity = match (roster_identity, live_identity) {
                    (Some(kernel), Some(user)) => { ensure!(kernel == user, "capture process identity differs from kernel roster"); kernel }
                    (Some(kernel), None) => kernel,
                    (None, Some(user)) => user,
                    (None, None) => anyhow::bail!("process {pid} cannot be identified or found in the kernel roster"),
                };
                let (image, hash) = if let Some((path, _created)) = images.get(&pid).filter(|(path, created)|
                    !path.is_empty() && *created == identity.created) {
                    let canonical = std::fs::canonicalize(path)?;
                    let key = canonical.to_string_lossy().to_ascii_lowercase();
                    let hash = if let Some(value) = hashes.get(&key) { value.clone() } else {
                        let mut file = File::open(&canonical)?; let mut digest = Sha256::new(); let mut block = [0u8;32768];
                        loop { let n=file.read(&mut block)?; if n==0 {break;} digest.update(&block[..n]); }
                        let value=format!("{:X}",digest.finalize()); hashes.insert(key,value.clone()); value
                    };
                    (Some(canonical), Some(hash))
                } else { (None, None) };
                result.push(super::profile::ProcessSnapshot { identity, name, image, sha256: hash });
            }
            current = unsafe { Process32NextW(snapshot, &mut entry) }.is_ok();
        }
        ensure!(result.len() == roster_by_pid.len(),
            "current session inventory and kernel roster have different membership");
        Ok(result)
    })();
    unsafe { let _ = CloseHandle(snapshot); }
    result
}

pub(super) fn query_drain(expected: admission::ProcessIdentity, paths: u32, policy_revision: u64) -> Result<probe::DrainObservation> {
    ensure!(expected.pid > 4 && expected.created != 0 && expected.session != 0
        && paths != 0 && paths & !15 == 0, "invalid capture drain request");
    let root = native_root()?;
    let _locks = pinned_files(&root)?;
    let (actual, wow) = identity(expected.pid)?;
    ensure!(actual.pid == expected.pid && actual.created == expected.created && actual.session == expected.session,
        "capture drain target identity changed");
    let directory = root.join(if wow { "x86" } else { "x64" });
    let mut command = Command::new(directory.join("dlp-capture-inject.exe"));
    command.arg("--drain").arg(expected.pid.to_string()).arg(expected.created.to_string())
        .arg(directory.join("dlp-capture.dll")).arg(paths.to_string());
    let before = unsafe { GetTickCount64() };
    let (exit, bytes) = run_native(&mut command, Duration::from_secs(4))?;
    let after = unsafe { GetTickCount64() };
    ensure!(exit.success(), "capture drain query failed (exit {:?}); process remains unverified", exit.code());
    let (actual, _) = identity(expected.pid)?;
    ensure!(actual.created == expected.created && actual.session == expected.session,
        "capture drain target identity changed after query");
    probe::DrainObservation::parse(&bytes, expected, paths, policy_revision, before, after)
}
/// Excludes a sensitive reader's visible top-level windows from capture and
/// returns only a verified result, instrumenting the process first if needed.
///
/// The caller must hold the pending read until this succeeds. Releasing bytes
/// first and protecting afterwards would recreate the race this replaces.
/// The helper's exit when the module ran in the reader but could not confirm
/// every window excluded yet (for example one still appearing).
const HELPER_WINDOWS_UNVERIFIED: i32 = 21;
#[derive(Debug)]
struct WindowsUnverified;
impl std::fmt::Display for WindowsUnverified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a reader window is not yet confirmed excluded")
    }
}
impl std::error::Error for WindowsUnverified {}

/// Injector exit when the module's start routine was still running inside the
/// reader after the helper's own 5 s wait (`capture_inject.cpp`, load step).
/// That is slow, not failed: the routine keeps running in the reader, typically
/// because the machine is busy. Nothing is released on this outcome; it only
/// lets the settle loop re-check (without re-injecting) before the read is
/// refused.
const HELPER_INIT_PENDING: i32 = 12;
#[derive(Debug)]
struct InitPending;
impl std::fmt::Display for InitPending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the capture module is still initialising in the reader")
    }
}
impl std::error::Error for InitPending {}

/// True for outcomes the settle loop may re-check within its budget. Anything
/// else (a real failure) ends the attempt and the read is refused.
fn is_settling(error: &anyhow::Error) -> bool {
    error.downcast_ref::<WindowsUnverified>().is_some() || error.downcast_ref::<InitPending>().is_some()
}
/// How long a pending read keeps re-checking a reader whose windows are still
/// settling. The driver holds the read 20 s; stay well inside it.
const SETTLE_BUDGET: Duration = Duration::from_secs(12);
const SETTLE_PAUSE: Duration = Duration::from_millis(250);
/// Wait after which the user is told the open is being verified.
const SETTLE_NOTICE: Duration = Duration::from_secs(2);
/// Protects a reader, re-checking while its windows settle. The standing hold
/// started by the first attempt keeps excluding windows as they appear, so a
/// re-check shortly after usually confirms them. After the budget the last
/// failure stands and the read is refused as before.
fn protect_settling(pid: u32, started: Instant, on_slow: &dyn Fn()) -> Result<super::affinity::Protection> {
    let mut result = protect_reader(pid);
    let mut told = false;
    while result.as_ref().is_err_and(is_settling)
        && started.elapsed() + SETTLE_PAUSE < SETTLE_BUDGET
    {
        if !told && started.elapsed() >= SETTLE_NOTICE {
            on_slow();
            told = true;
        }
        std::thread::sleep(SETTLE_PAUSE);
        result = verify_held_reader(pid);
    }
    result
}
pub(super) fn protect_reader(pid: u32) -> Result<super::affinity::Protection> {
    protect_process(pid, true)
}
/// Re-checks a reader that is already held. The module is in the process, so
/// only the protect call is needed, which also reports whether the standing
/// exclusion is still running.
fn verify_held_reader(pid: u32) -> Result<super::affinity::Protection> {
    protect_process(pid, false)
}
fn protect_process(pid: u32, load_module: bool) -> Result<super::affinity::Protection> {
    let root = native_root()?;
    let _locks = pinned_files(&root)?;
    let (reader, wow) = identity(pid)?;
    ensure!(
        reader.session != 0,
        "a sensitive reader must own an interactive session to be protected"
    );
    let directory = root.join(if wow { "x86" } else { "x64" });
    let dll = directory.join("dlp-capture.dll");
    let injector = directory.join("dlp-capture-inject.exe");

    // Loading is idempotent: an already-instrumented process just re-enters the
    // module's start entry, which reports success for an existing instance.
    if load_module {
        let mut load = Command::new(&injector);
        load.arg(reader.pid.to_string())
            .arg(reader.created.to_string())
            .arg(&dll);
        // The driver holds the read for at most DLP_CAPTURE_OBSERVE_TIMEOUT_MS
        // (20 s): load plus protect must finish well inside that.
        let (exit, _) = run_native(&mut load, Duration::from_secs(9))?;
        if !exit.success() {
            let message = format!(
                "could not instrument the sensitive reader (injector exit {:?})",
                exit.code()
            );
            return Err(match exit.code() {
                Some(HELPER_INIT_PENDING) => anyhow::Error::new(InitPending).context(message),
                _ => anyhow::anyhow!(message),
            });
        }
    }

    let mut protect = Command::new(&injector);
    protect
        .arg("--protect")
        .arg(reader.pid.to_string())
        .arg(reader.created.to_string())
        .arg(&dll);
    let (exit, bytes) = run_native(&mut protect, Duration::from_secs(6))?;
    if !exit.success() {
        // The helper's own JSON (failure code, window counts, Win32 error) says
        // why; it carries no document data.
        let message = format!(
            "capture exclusion was not verified (helper exit {:?}): {}",
            exit.code(),
            String::from_utf8_lossy(&bytes).trim()
        );
        return Err(match exit.code() {
            Some(HELPER_WINDOWS_UNVERIFIED) => anyhow::Error::new(WindowsUnverified).context(message),
            _ => anyhow::anyhow!(message),
        });
    }
    // PID reuse between the scan and the release would transfer another
    // process's protection to this read.
    let (after, _) = identity(pid)?;
    ensure!(
        after.created == reader.created && after.session == reader.session,
        "the sensitive reader identity changed while being protected"
    );
    let protection = super::affinity::Protection::parse(
        &bytes,
        super::admission::ProcessIdentity {
            pid: reader.pid,
            created: reader.created,
            session: reader.session,
        },
    )?;
    note_windows((reader.pid, reader.created), protection.windows_seen());
    Ok(protection)
}
// ---- Held readers -----------------------------------------------------------
// A reader is HELD once a thread inside it is keeping its windows excluded from
// capture. That condition belongs to the process, so it lasts until the process
// exits; this set only remembers which instances the agent has already
// confirmed, so a second sensitive file opened in the same viewer is released
// without another round of injection inside the driver's reply window.
static HELD: Mutex<std::collections::BTreeSet<(u32, u64)>> =
    Mutex::new(std::collections::BTreeSet::new());
static HOLD_FAILURES: AtomicU64 = AtomicU64::new(0);

fn held_set() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<(u32, u64)>> {
    HELD.lock().unwrap_or_else(|p| p.into_inner())
}

pub(super) fn held_readers() -> std::collections::BTreeSet<(u32, u64)> {
    held_set().clone()
}

// Readers whose last verification saw no visible window. A held reader keeps
// every window it opens excluded from the moment it appears, so while it has none
// there is nothing on screen to protect (a browser left running after its last
// window closed). The answer is as old as the last verification (`reverify_held`,
// 5 s); a window opened since is already excluded by the hold, which is why this
// only ever relaxes the session-wide refusal and never the hold itself.
static WINDOWLESS: Mutex<std::collections::BTreeSet<(u32, u64)>> =
    Mutex::new(std::collections::BTreeSet::new());

fn windowless_set() -> std::sync::MutexGuard<'static, std::collections::BTreeSet<(u32, u64)>> {
    WINDOWLESS.lock().unwrap_or_else(|p| p.into_inner())
}

fn note_windows(key: (u32, u64), seen: u32) {
    if seen == 0 {
        windowless_set().insert(key);
    } else {
        windowless_set().remove(&key);
    }
}

/// Held readers with no visible window. Never contains an unheld reader: only a
/// confirmed standing exclusion makes a missing window safe to ignore.
pub(super) fn windowless_readers() -> std::collections::BTreeSet<(u32, u64)> {
    let held = held_readers();
    windowless_set().iter().filter(|key| held.contains(key)).copied().collect()
}

fn process_table() -> Result<BTreeMap<u32, super::hold::Process>> {
    use ::windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?;
    let result = (|| -> Result<BTreeMap<u32, super::hold::Process>> {
        let mut table = BTreeMap::new();
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut current = unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok();
        while current {
            let end = entry.szExeFile.iter().position(|u| *u == 0).unwrap_or(entry.szExeFile.len());
            table.insert(
                entry.th32ProcessID,
                super::hold::Process {
                    parent: entry.th32ParentProcessID,
                    image: String::from_utf16_lossy(&entry.szExeFile[..end]),
                },
            );
            current = unsafe { Process32NextW(snapshot, &mut entry) }.is_ok();
        }
        Ok(table)
    })();
    unsafe {
        let _ = CloseHandle(snapshot);
    }
    result
}

/// Releases a sensitive read only once every process that could show it is held.
///
/// The set is the reader plus the ancestors that run the same executable, so a
/// browser's file-reading helper is held together with the process that owns the
/// window. The desktop shell and session-0 services are not held: the first has
/// no document windows (see `hold::SHELL_HOSTS`), the second has no desktop to
/// show anything on. Everything else that cannot be held refuses the read.
pub(super) fn authorize_reader(pid: u32, on_slow: &dyn Fn()) -> Result<()> {
    let started = Instant::now();
    let (reader, _) = identity(pid)?;
    if reader.session == 0 {
        return Ok(());
    }
    let table = process_table()?;
    if table.get(&pid).is_some_and(|p| super::hold::is_shell_host(&p.image)) {
        return Ok(());
    }
    let mut targets = vec![pid];
    targets.extend(super::hold::same_image_ancestors(pid, &table, |p| {
        identity(p).ok().map(|(r, _)| r.created)
    }));
    for target in targets {
        let (instance, _) = identity(target)?;
        if instance.session == 0 || held_set().contains(&(instance.pid, instance.created)) {
            continue;
        }
        let protection = protect_settling(target, started, on_slow)?;
        let confirmed = protection.identity();
        held_set().insert((confirmed.pid, confirmed.created));
        record_reader(target)?;
        tracing::info!(
            pid = target,
            windows = protection.windows_protected(),
            elapsed_ms = started.elapsed().as_millis() as u64,
            "sensitive reader held: its windows are excluded from capture and stay excluded"
        );
    }
    Ok(())
}

/// Re-checks every held reader. The exclusion runs inside the reader, so this
/// is detection, not the mechanism: it notices a reader whose hold stopped
/// working, forgets it so its next sensitive read is protected again or refused,
/// and counts the failure where status can show it.
pub(super) fn reverify_held() {
    let held: Vec<(u32, u64)> = held_set().iter().copied().collect();
    for (pid, created) in held {
        if !identity(pid).is_ok_and(|(r, _)| r.created == created) {
            held_set().remove(&(pid, created)); // exited
            windowless_set().remove(&(pid, created));
            continue;
        }
        if let Err(error) = verify_held_reader(pid) {
            held_set().remove(&(pid, created));
            windowless_set().remove(&(pid, created));
            HOLD_FAILURES.fetch_add(1, Ordering::Relaxed);
            tracing::error!(
                pid,
                error = %format!("{error:#}"),
                "a held sensitive reader is no longer verified excluded from capture; \
                 its next sensitive read will be protected again or refused"
            );
        }
    }
    // Audit observes readers and must never establish containment (see
    // `authorize_sensitive_reader`), so only Enforce re-adopts unheld readers.
    if policy().mode == Mode::Enforce {
        readopt_unheld();
    }
}

/// Most readers re-verified per pass; each costs one injector round trip.
const READOPT_PER_PASS: usize = 8;

/// Re-verifies readers the ledger remembers but the hold set does not: those
/// persisted across an agent restart, and those whose hold broke and has since
/// recovered. Under `window_exclusion` such a reader keeps its session closed to
/// every capture, so confirming it again is what lets the session reopen. A
/// reader that still fails stays unheld and its session stays closed.
fn readopt_unheld() {
    let held = held_set().clone();
    let candidates: Vec<(u32, u64)> = LEDGER
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .readers
        .keys()
        .filter(|key| !held.contains(key))
        .take(READOPT_PER_PASS)
        .copied()
        .collect();
    for (pid, created) in candidates {
        if !identity(pid).is_ok_and(|(r, _)| r.created == created) {
            continue; // exited; the ledger prune forgets it
        }
        if let Ok(protection) = verify_held_reader(pid) {
            let confirmed = protection.identity();
            if confirmed.pid == pid && confirmed.created == created {
                held_set().insert((pid, created));
                tracing::info!(pid, "sensitive reader hold re-verified: its windows are excluded from capture");
            }
        }
    }
}

pub(super) fn identity(pid: u32) -> Result<(Reader, bool)> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
            .context("capture reader is inaccessible")?;
        let mut c = FILETIME::default();
        let mut e = FILETIME::default();
        let mut k = FILETIME::default();
        let mut u = FILETIME::default();
        let mut session = 0;
        let mut wow = BOOL::default();
        let times = GetProcessTimes(handle, &mut c, &mut e, &mut k, &mut u);
        let session_result = ProcessIdToSessionId(pid, &mut session);
        let architecture = IsWow64Process(handle, &mut wow);
        let _ = CloseHandle(handle);
        times?;
        session_result?;
        architecture?;
        ensure!(e.dwHighDateTime == 0 && e.dwLowDateTime == 0,
            "capture process has exited");
        Ok((
            Reader {
                pid,
                created: (u64::from(c.dwHighDateTime) << 32) | u64::from(c.dwLowDateTime),
                session,
            },
            wow.as_bool(),
        ))
    }
}
pub(super) fn nt_root(path: &Path) -> Result<String> {
    ensure!(
        path.is_dir(),
        "capture protected path must be an existing directory: {}",
        path.display()
    );
    let resolved = std::fs::canonicalize(path)?;
    let text = resolved.to_string_lossy();
    let text = text
        .strip_prefix(r"\\?\")
        .unwrap_or(&text)
        .trim_end_matches('\\');
    ensure!(
        text.len() > 3 && text.as_bytes().get(1) == Some(&b':'),
        "capture requires a local data directory"
    );
    ensure!(text[..2].eq_ignore_ascii_case(&path.to_string_lossy()[..2]),
        "capture folder junctions to another drive are unsupported; configure the actual target directory");
    let drive: Vec<u16> = text[..2].encode_utf16().chain(Some(0)).collect();
    let mut target = vec![0u16; 32768];
    let length =
        unsafe { QueryDosDeviceW(drive.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
    ensure!(length != 0, "cannot resolve capture volume");
    let end = target
        .iter()
        .position(|u| *u == 0)
        .context("invalid volume name")?;
    let root = format!("{}{}", String::from_utf16(&target[..end])?, &text[2..]);
    ensure!(
        root.starts_with(r"\Device\") && !root.starts_with(r"\Device\Mup"),
        "capture network scope is unsupported"
    );
    Ok(root)
}
pub(super) fn native_root() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    Ok(exe
        .parent()
        .context("agent install folder missing")?
        .join("capture"))
}
pub(super) fn pinned_files(root: &Path) -> Result<Vec<File>> {
    let expected: BTreeMap<String, String> =
        serde_json::from_str(include_str!("native-pins.json"))?;
    let required = ["x64/dlp-capture.dll", "x64/dlp-capture-inject.exe", "x64/dlp-capture-host.exe",
        "x64/capture-launch.exe", "x86/dlp-capture.dll", "x86/dlp-capture-inject.exe", "x86/capture-launch.exe"];
    ensure!(expected.len() == required.len() && required.iter().all(|name| expected.contains_key(*name)),
        "native capture payload has not been built and pinned with controlled launch support");
    let actual = std::fs::canonicalize(root)?;
    let program = std::fs::canonicalize(
        std::env::var_os("ProgramW6432")
            .or_else(|| std::env::var_os("ProgramFiles"))
            .context("Program Files is unavailable")?,
    )?;
    let actual_text = actual.to_string_lossy().to_ascii_lowercase();
    let parent = format!(
        "{}\\",
        program
            .to_string_lossy()
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    );
    ensure!(
        actual_text.starts_with(&parent),
        "capture injection requires payload installed under protected Program Files"
    );
    let mut locks = Vec::new();
    for (relative, hash) in expected {
        let path = std::fs::canonicalize(root.join(&relative))?;
        ensure!(
            path.starts_with(&actual),
            "capture payload escapes install folder"
        );
        // Keep no-WRITE/no-DELETE share handles for the complete runtime, so the
        // bytes verified here cannot be replaced between hashing and injection.
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)?;
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 32768];
        loop {
            let n = file.read(&mut buffer)?;
            if n == 0 {
                break;
            }
            digest.update(&buffer[..n]);
        }
        let computed = format!("{:X}", digest.finalize());
        ensure!(
            computed == hash,
            "capture payload hash mismatch: {relative}"
        );
        locks.push(file);
    }
    Ok(locks)
}
pub(super) fn validate_payload() -> Result<()> {
    let _locks = pinned_files(&native_root()?)?;
    Ok(())
}
impl Publisher {
    fn start(root: &Path) -> Result<Self> {
        use std::os::windows::process::CommandExt;
        let mut child = Command::new(root.join(r"x64\dlp-capture-host.exe"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(0x08000000)
            .spawn()?;
        let input = child
            .stdin
            .take()
            .context("capture publisher stdin missing")?;
        let output = child
            .stdout
            .take()
            .context("capture publisher stdout missing")?;
        Ok(Self {
            child,
            input: Some(input),
            output,
        })
    }
    fn publish(&mut self) -> Result<()> {
        // Snapshot is built AFTER holding the publisher mutex; older snapshots
        // can never overwrite a newly observed reader with a clean session set.
        let s = snapshot();
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&s as *const Snapshot).cast::<u8>(),
                std::mem::size_of::<Snapshot>(),
            )
        };
        self.input
            .as_mut()
            .context("capture publisher input closed")?
            .write_all(bytes)?;
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            let mut available = 0;
            let ok = unsafe {
                PeekNamedPipe(
                    self.output.as_raw_handle(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    &mut available,
                    std::ptr::null_mut(),
                )
            };
            ensure!(ok != 0, "capture publisher pipe failed");
            if available >= 6 {
                break;
            }
            ensure!(
                Instant::now() < deadline,
                "capture publisher acknowledgement timed out"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut ack = [0u8; 6];
        self.output.read_exact(&mut ack)?;
        ensure!(
            &ack == b"READY\n",
            "capture publisher acknowledgement invalid"
        );
        Ok(())
    }
}
impl Drop for Publisher {
    fn drop(&mut self) {
        drop(self.input.take());
        let deadline = Instant::now() + Duration::from_millis(200);
        loop {
            if self.child.try_wait().ok().flatten().is_some() {
                break;
            }
            if Instant::now() >= deadline {
                terminate_helper(&mut self.child);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
fn publish() -> Result<()> {
    PUBLISHER
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_mut()
        .context("capture publisher is not running")?
        .publish()
}
fn reader_alive(reader: Reader) -> bool {
    match identity(reader.pid) {
        Ok((current, _)) => current.created == reader.created,
        Err(error) => !error
            .downcast_ref::<::windows::core::Error>()
            .is_some_and(|e| e.code().0 == 0x80070057u32 as i32),
    }
}
#[derive(Serialize, Deserialize)]
struct Persisted {
    schema: u32,
    readers: Vec<Reader>,
    unresolved: bool,
}
fn persist_ledger() -> Result<()> {
    use ::windows::{core::w, Win32::System::Registry::*};
    let ledger = LEDGER.lock().unwrap_or_else(|p| p.into_inner());
    let bytes = serde_json::to_vec(&Persisted {
        schema: 1,
        readers: ledger.readers.values().copied().collect(),
        unresolved: ledger.unresolved,
    })?;
    let mut key = HKEY::default();
    unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!("SYSTEM\\CurrentControlSet\\Services\\DLPAgent"),
            0,
            KEY_SET_VALUE,
            &mut key,
        )
        .ok()?;
    }
    let result =
        unsafe { RegSetValueExW(key, w!("CaptureReaders"), 0, REG_BINARY, Some(&bytes)).ok() };
    unsafe {
        let _ = RegCloseKey(key);
    }
    result?;
    Ok(())
}
fn restore_ledger() -> Result<()> {
    use ::windows::{core::w, Win32::System::Registry::*};
    let mut key = HKEY::default();
    unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            w!("SYSTEM\\CurrentControlSet\\Services\\DLPAgent"),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        )
        .ok()?;
    }
    let result = (|| -> Result<Option<Persisted>> {
        let mut kind = REG_VALUE_TYPE::default();
        let mut size = 0;
        let query = unsafe {
            RegQueryValueExW(
                key,
                w!("CaptureReaders"),
                None,
                Some(&mut kind),
                None,
                Some(&mut size),
            )
        };
        if query.0 == 2 {
            return Ok(None);
        }
        query.ok()?;
        ensure!(
            kind == REG_BINARY && size <= 65536,
            "invalid persisted capture reader state"
        );
        let mut bytes = vec![0u8; size as usize];
        unsafe {
            RegQueryValueExW(
                key,
                w!("CaptureReaders"),
                None,
                Some(&mut kind),
                Some(bytes.as_mut_ptr()),
                Some(&mut size),
            )
            .ok()?;
        }
        bytes.truncate(size as usize);
        let saved: Persisted = serde_json::from_slice(&bytes)?;
        ensure!(
            saved.schema == 1 && saved.readers.len() <= 512,
            "invalid persisted capture reader schema"
        );
        let mut identities = std::collections::BTreeSet::new();
        for reader in &saved.readers {
            ensure!(
                reader.pid > 0
                    && reader.created > 0
                    && reader.session > 0
                    && identities.insert((reader.pid, reader.created)),
                "invalid persisted capture reader identity"
            );
        }
        Ok(Some(saved))
    })();
    unsafe {
        let _ = RegCloseKey(key);
    }
    let mut ledger = LEDGER.lock().unwrap_or_else(|p| p.into_inner());
    match result {
        Ok(Some(saved)) => {
            ledger.unresolved |= saved.unresolved;
            for reader in saved.readers {
                if reader_alive(reader) {
                    ledger.observe(reader);
                }
            }
        }
        Ok(None) => {}
        Err(error) => {
            ledger.unresolved = true;
            return Err(error);
        }
    }
    Ok(())
}
fn verify_observer() -> Result<()> {
    use ::windows::core::{w, HSTRING, PCWSTR};
    use ::windows::Win32::Storage::InstallableFileSystems::{
        FilterConnectCommunicationPort, FilterInstanceClose, FilterInstanceCreate,
        FilterSendMessage,
    };
    let role = crate::exfil::DLP_EXFIL_VERSION;
    let port = unsafe {
        FilterConnectCommunicationPort(
            w!("\\DlpFltPort"),
            0,
            Some((&role as *const u32).cast()),
            4,
            None,
        )
    }?;
    let query = [CONFIG_VERSION, PROTOCOL];
    let mut ack = DriverAck::default();
    let mut returned = 0;
    // The driver serves this query only when the output buffer can hold a whole
    // ack, so this must track DriverAck's size rather than a literal.
    let ack_size = std::mem::size_of::<DriverAck>() as u32;
    let result = unsafe {
        FilterSendMessage(
            port,
            query.as_ptr().cast(),
            8,
            Some((&mut ack as *mut DriverAck).cast()),
            ack_size,
            &mut returned,
        )
    };
    unsafe {
        let _ = CloseHandle(port);
    }
    result?;
    let configured = policy();
    // A driver enforcing a narrower scope than the policy asks for would leave
    // files outside it unprotected, so the scope is part of what it must confirm.
    ensure!(
        returned == ack_size
            && ack.version == CONFIG_VERSION
            && ack.protocol == PROTOCOL
            && ack.mode == configured.mode.wire()
            && ack.scope == configured.effective_scope_wire()
            && ack.unknown_action == configured.effective_unknown_action_wire()
            && ack.count == configured.protected_paths.len() as u32,
        "capture observer/scanner no longer acknowledges the configured policy"
    );
    for path in configured.protected_paths {
        let drive = HSTRING::from(&path.to_string_lossy()[..2]);
        let instance = unsafe { FilterInstanceCreate(w!("dlpflt"), &drive, PCWSTR::null()) }?;
        unsafe { FilterInstanceClose(instance) }?;
    }
    Ok(())
}
pub(super) fn record_reader(pid: u32) -> Result<()> {
    if policy().mode == Mode::Off {
        return Ok(());
    }
    let mut session = 0;
    unsafe {
        if ProcessIdToSessionId(pid, &mut session).is_ok() && session == 0 {
            return Ok(());
        }
    }
    let reader = match identity(pid) {
        Ok((r, _)) => r,
        Err(error) => {
            LEDGER.lock().unwrap_or_else(|p| p.into_inner()).unresolved = true;
            let _ = persist_ledger();
            let _ = publish();
            return Err(error);
        }
    };
    let (recorded, new_reader) = {
        let mut ledger = LEDGER.lock().unwrap_or_else(|p| p.into_inner());
        let new = !ledger.readers.contains_key(&(reader.pid, reader.created));
        (ledger.observe(reader), new)
    };
    if new_reader || !recorded || LEDGER.lock().unwrap_or_else(|p| p.into_inner()).unresolved {
        if let Err(error) = persist_ledger() {
            LEDGER.lock().unwrap_or_else(|p| p.into_inner()).unresolved = true;
            let _ = publish();
            return Err(error);
        }
    }
    publish()?;
    ensure!(
        recorded && !LEDGER.lock().unwrap_or_else(|p| p.into_inner()).unresolved,
        "capture reader identity or bounded ledger is unresolved"
    );
    Ok(())
}
#[derive(Default, Serialize)]
struct Inventory {
    attempted: u64,
    instrumented: usize,
    failed: usize,
    inaccessible: usize,
    last_error: Option<String>,
}
fn injector_loop(
    root: PathBuf,
    stop: std::sync::Arc<AtomicBool>,
    inventory: std::sync::Arc<Mutex<Inventory>>,
) {
    let mut seen: BTreeMap<(u32, u64), bool> = BTreeMap::new();
    while !stop.load(Ordering::Acquire) {
        if policy().mode == Mode::Off {
            std::thread::sleep(Duration::from_millis(250));
            continue;
        }
        let Some(processes) = crate::exfil::enumerate_processes_with_image() else {
            inventory
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .last_error = Some("process inventory failed".into());
            std::thread::sleep(Duration::from_millis(250));
            continue;
        };
        seen.retain(|(pid, created), _| {
            identity(*pid).is_ok_and(|(reader, _)| reader.created == *created)
        });
        let mut inaccessible = 0;
        for (pid, image, created) in processes {
            if stop.load(Ordering::Acquire) || policy().mode == Mode::Off {
                break;
            }
            if pid == std::process::id() || pid <= 4 {
                continue;
            }
            let (reader, wow) = match identity(pid) {
                Ok(p) => p,
                Err(_) => {
                    inaccessible += 1;
                    continue;
                }
            };
            if reader.session == 0 {
                continue;
            }
            if image.is_empty() || created == 0 {
                inaccessible += 1;
                continue;
            }
            if seen.contains_key(&(pid, created)) {
                continue;
            }
            if seen.len() >= policy().max_processes {
                inventory
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .last_error =
                    Some("capture process limit reached; some processes are uncovered".into());
                break;
            }
            let arch = if wow { "x86" } else { "x64" };
            let directory = root.join(arch);
            let mut command = Command::new(directory.join("dlp-capture-inject.exe"));
            command.arg(pid.to_string()).arg(created.to_string())
                .arg(directory.join("dlp-capture.dll"));
            // The helper has two 5s remote waits. Bound its own lifetime too,
            // and do not retry this process identity after an uncertain exit:
            // its remote load/initialization thread may still be running.
            let result = run_native(&mut command, Duration::from_secs(12));
            let ok = result.as_ref().is_ok_and(|(code, _)| code.success());
            seen.insert((pid, created), ok);
            let mut state = inventory.lock().unwrap_or_else(|p| p.into_inner());
            state.attempted += 1;
            if !ok {
                state.last_error = Some(match result {
                    Ok((exit, _)) => format!("process {pid} is not instrumented (injector exit {:?})", exit.code()),
                    Err(error) => format!("process {pid} instrumentation is unverified: {error:#}"),
                });
            }
        }
        {
            let mut state = inventory.lock().unwrap_or_else(|p| p.into_inner());
            state.instrumented = seen.values().filter(|ok| **ok).count();
            state.failed = seen.values().filter(|ok| !**ok).count();
            state.inaccessible = inaccessible;
        }
        let end = Instant::now() + Duration::from_millis(policy().poll_interval_ms);
        while !stop.load(Ordering::Acquire) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
pub(super) fn run(state_dir: &Path, stop: std::sync::Arc<AtomicBool>) -> Result<()> {
    let p = policy();
    let root = native_root()?;
    if p.mode == Mode::Off && !root.exists() {
        while !stop.load(Ordering::Acquire) && policy().mode == Mode::Off {
            write_status(state_dir, &Inventory::default(), None)?;
            std::thread::sleep(Duration::from_secs(1));
        }
        if stop.load(Ordering::Acquire) {
            return Ok(());
        }
    }
    let _locks = pinned_files(&root)?;
    if let Err(error) = restore_ledger() {
        LEDGER.lock().unwrap_or_else(|p| p.into_inner()).unresolved = true;
        tracing::error!(error=%error,"capture reader state is unresolved; capture must remain denied");
    }
    *PUBLISHER.lock().unwrap_or_else(|p| p.into_inner()) = Some(Publisher::start(&root)?);
    publish()?;
    let inventory = std::sync::Arc::new(Mutex::new(Inventory::default()));
    let cloned = inventory.clone();
    let injector_stop = std::sync::Arc::new(AtomicBool::new(false));
    let child_stop = injector_stop.clone();
    let injector = std::thread::spawn(move || injector_loop(root, child_stop, cloned));
    // Held readers are kept excluded by a thread inside each of them. This one
    // only checks that they still are, off the main loop: a slow check must
    // never delay the publication that native hooks treat as a heartbeat.
    let reconcile_stop = injector_stop.clone();
    let reconciler = std::thread::spawn(move || {
        let mut last = Instant::now();
        while !reconcile_stop.load(Ordering::Acquire) {
            std::thread::sleep(Duration::from_millis(250));
            if last.elapsed() >= Duration::from_secs(5) {
                if policy().mode != Mode::Off {
                    reverify_held();
                }
                last = Instant::now();
            }
        }
    });
    let result = (|| {
        while !stop.load(Ordering::Acquire) {
            let revision = super::revision();
            let observation = if policy().mode == Mode::Off {
                Ok(())
            } else {
                verify_observer()
            };
            observer_ready_for(revision, policy().mode != Mode::Off && observation.is_ok());
            let coordinator_error = super::coordinator::reconcile(state_dir).err()
                .map(|error| format!("{error:#}"));
            LEDGER
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .prune(reader_alive);
            publish()?;
            write_status(
                state_dir,
                &inventory.lock().unwrap_or_else(|p| p.into_inner()),
                observation.err().map(|e| format!("{e:#}")).or(coordinator_error),
            )?;
            std::thread::sleep(Duration::from_millis(250));
        }
        Ok(())
    })();
    injector_stop.store(true, Ordering::Release);
    let _ = injector.join();
    let _ = reconciler.join();
    PUBLISHER.lock().unwrap_or_else(|p| p.into_inner()).take();
    if let Err(ref error) = result {
        let _ = write_status(
            state_dir,
            &inventory.lock().unwrap_or_else(|p| p.into_inner()),
            Some(format!("{error:#}")),
        );
    }
    result
}
fn write_status(state_dir: &Path, inventory: &Inventory, error: Option<String>) -> Result<()> {
    // Match snapshot's POLICY -> LEDGER order; a queued policy writer must not
    // create a lock cycle between status serialization and native publication.
    let (p, version, _) = runtime_snapshot();
    let held = held_readers();
    let windowless = windowless_readers();
    let ledger = LEDGER.lock().unwrap_or_else(|p| p.into_inner());
    // Only Enforce denies capture; Off and Audit publish the list but the hooks ignore it.
    let denied = if p.mode == Mode::Enforce {
        super::denied_sessions(p.containment, &ledger, &held, &windowless)
    } else {
        Vec::new()
    };
    // Which program each reader is, so a count above zero can be traced to a process.
    // Image names only: never a path, a file name or any content.
    let images = if ledger.readers.is_empty() { BTreeMap::new() } else { process_table().unwrap_or_default() };
    let readers: Vec<_> = ledger
        .readers
        .values()
        .map(|r| {
            let key = (r.pid, r.created);
            serde_json::json!({
                "pid": r.pid,
                "session": r.session,
                "image": images.get(&r.pid).map(|process| process.image.clone()),
                "held": held.contains(&key),
                "windowless": windowless.contains(&key),
            })
        })
        .collect();
    let coordinator = super::coordinator::status();
    let unavailable = super::admission_unavailable(p.scope);
    let protection_ready = p.mode == Mode::Enforce && unavailable.is_none()
        && OBSERVER_READY.load(Ordering::Acquire) && !ledger.unresolved;
    let scope = match p.scope {
        super::Scope::Sensitivity => "fingerprint or ML sensitive files, any location",
        super::Scope::Directories => "configured_protected_directories",
    };
    // Only the sensitivity scope has a selection to report; the directory scope
    // is always fail-closed on an unclassified read.
    let unclassified = match p.scope {
        super::Scope::Directories => "block",
        super::Scope::Sensitivity => match p.unknown_action {
            super::UnknownAction::Block => "block",
            super::UnknownAction::Allow => "allow",
        },
    };
    let value = serde_json::json!({"schema":1,"updated_at_ms":now_ms(),"mode":p.mode,"policy_source":if version.is_some(){"console"}else{"local"},"policy_version":version,"policy_sync_error":central::sync_error(),"scope":scope,"unclassified_action":unclassified,"scope_classification":"fingerprint or ML sensitive files; a confirmed-sensitive file whose reader cannot be protected always fails closed in Enforce","file_gate":"sensitivity_and_containment","protection_ready":protection_ready,"managed_profile":coordinator.profile_id,"managed_session":coordinator.session,"managed_members":coordinator.members,"sensitive_read_denials":SENSITIVE_READ_DENIALS.load(Ordering::Relaxed),"admission_error":unavailable.map(|r|r.to_string()).or_else(||if p.mode==Mode::Enforce&&!protection_ready{coordinator.error.clone().or_else(||Some(ADMISSION_UNAVAILABLE.into()))}else{None}),"containment":p.containment.as_str(),"reader_sessions":ledger.sessions(),"restricted_sessions":denied,"denied_session_count":denied.len(),"reader_count":ledger.readers.len(),"readers":readers,"windowless_readers":windowless.len(),"held_readers":held_set().len(),"hold_failures":HOLD_FAILURES.load(Ordering::Relaxed),"observer_ready":OBSERVER_READY.load(Ordering::Acquire),"unresolved_reader":ledger.unresolved,"inventory":inventory,"last_error":error.or_else(||inventory.last_error.clone()),"instrumentation_current":protection_ready,"universal_custom_tool_protection":false,"capture_attempt_audit_available":false,"implemented_capture_paths":["GDI display-source BitBlt/StretchBlt/MaskBlt/PlgBlt","PrintWindow","DXGI factory-created DuplicateOutput/DuplicateOutput1/AcquireNextFrame","Windows Graphics Capture frame-pool Create/CreateFreeThreaded/TryGetNextFrame"],"limitations":["session_deny does not refuse capture for a held reader that has no visible window (for example a browser left running); a window it opens is excluded by its standing hold at once, but the session-wide refusal returns only at the next re-verification (about 5 s)","containment window_exclusion hides only the reader's own windows from capture; sensitive content shown by another application (for example pasted text) is visible to a screen share, so use session_deny where that is not acceptable","a reader is held for the life of its process; turning capture off does not release a reader until it restarts","protection covers windows of the reading application (and same-image parents such as a browser's main process); a document shown by a different process, a console host, or Explorer's preview pane is not covered","the desktop shell is not held, so a sensitive file only copied in Explorer does not blank the desktop","a window is excluded by a thread inside the reader as it appears; the gap is scheduling latency, not zero","already acquired frames, cameras, capture hardware and a hypervisor host capturing the guest are outside this mechanism","read scope covers existing read-only files on fixed local NTFS"]});
    std::fs::create_dir_all(state_dir)?;
    crate::atomicfile::write_atomic(
        &state_dir.join("capture-status.json"),
        &serde_json::to_vec_pretty(&value)?,
    )?;
    Ok(())
}

#[cfg(test)]
mod settle_tests {
    use super::*;

    #[test]
    fn a_slow_start_and_unconfirmed_windows_are_rechecked() {
        let slow = anyhow::Error::new(InitPending).context("could not instrument the sensitive reader (injector exit Some(12))");
        let unverified = anyhow::Error::new(WindowsUnverified).context("capture exclusion was not verified");
        assert!(is_settling(&slow));
        assert!(is_settling(&unverified));
    }

    #[test]
    fn a_real_failure_is_never_rechecked_so_the_read_is_still_refused() {
        assert!(!is_settling(&anyhow::anyhow!("could not instrument the sensitive reader (injector exit Some(13))")));
        assert!(!is_settling(&anyhow::anyhow!("the sensitive reader identity changed while being protected")));
    }

    #[test]
    fn only_the_start_timeout_exit_is_treated_as_slow() {
        assert_eq!(HELPER_INIT_PENDING, 12);
        assert_ne!(HELPER_INIT_PENDING, HELPER_WINDOWS_UNVERIFIED);
    }
}
