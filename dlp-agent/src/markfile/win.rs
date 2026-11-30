//! Windows side of "mark as sensitive": the helper (credential dialog, pipe
//! client) and the service's pipe server. Protocol and decisions live in
//! `super`; this file is only the OS plumbing.

use super::{exchange, serve, Reply, Submit, MAX_FILE_BYTES, PIPE_NAME};
use anyhow::{bail, ensure, Context, Result};
use std::ffi::c_void;
use std::fs::File;
use std::mem::ManuallyDrop;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use windows::core::{w, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, HANDLE, HLOCAL, HWND,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SE_KERNEL_OBJECT,
};
use windows::Win32::Security::Credentials::{
    CredUIPromptForWindowsCredentialsW, CredUnPackAuthenticationBufferW, CREDUIWIN_GENERIC,
    CREDUI_INFOW, CRED_PACK_FLAGS,
};
use windows::Win32::Security::{
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
};
use windows::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientSessionId,
    SetNamedPipeHandleState, PIPE_NOWAIT, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_WAIT,
};
use windows::Win32::System::IO::CancelIoEx;
use windows::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, MB_ICONERROR, MB_ICONINFORMATION, MB_OK, MB_TOPMOST,
};
use zeroize::Zeroizing;

/// A client that stalls cannot hold the single pipe instance longer than this.
const CONNECTION_DEADLINE: Duration = Duration::from_secs(240);
/// SYSTEM and Administrators full control; interactive users read/write. Network
/// logons are not in the list, and the pipe also rejects remote clients.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

// ---------------------------------------------------------------------------
// Service: pipe server
// ---------------------------------------------------------------------------

fn create_pipe(first: bool) -> Result<HANDLE> {
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let sddl = wide(PIPE_SDDL);
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl.as_ptr()), 1, &mut descriptor, None)
            .context("building the pipe security descriptor")?;
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: false.into(),
    };
    let name = wide(PIPE_NAME);
    let mut open = PIPE_ACCESS_DUPLEX;
    if first {
        open |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let handle = unsafe {
        CreateNamedPipeW(
            PCWSTR(name.as_ptr()),
            open,
            PIPE_TYPE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            64 * 1024,
            64 * 1024,
            0,
            Some(&attributes),
        )
    };
    let error = std::io::Error::last_os_error();
    unsafe { let _ = LocalFree(HLOCAL(descriptor.0)); }
    if handle.is_invalid() {
        bail!("creating the mark-sensitive pipe: {error}");
    }
    Ok(handle)
}

/// Runs until `stop`. One connection at a time, each bounded by a deadline.
pub fn run_pipe_server(submit: &dyn Submit, stop: Arc<AtomicBool>) {
    // The first instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE so that
    // nothing else can have claimed the name before the service.
    let mut first = true;
    while !stop.load(Ordering::Relaxed) {
        let pipe = match create_pipe(first) {
            Ok(pipe) => pipe,
            Err(error) => {
                tracing::warn!(%error, "mark-sensitive pipe unavailable; retrying");
                std::thread::sleep(Duration::from_secs(5));
                continue;
            }
        };
        first = false;
        let mut connected = false;
        while !stop.load(Ordering::Relaxed) {
            match unsafe { ConnectNamedPipe(pipe, None) } {
                Ok(()) => { connected = true; break; }
                Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => { connected = true; break; }
                Err(e) if e.code() == ERROR_PIPE_LISTENING.to_hresult() => std::thread::sleep(Duration::from_millis(100)),
                Err(error) => {
                    tracing::warn!(%error, "mark-sensitive pipe connect failed");
                    break;
                }
            }
        }
        if connected {
            handle_connection(pipe, submit);
        }
        unsafe { let _ = DisconnectNamedPipe(pipe); let _ = CloseHandle(pipe); }
    }
}

fn handle_connection(pipe: HANDLE, submit: &dyn Submit) {
    let mut session = 0u32;
    if unsafe { GetNamedPipeClientSessionId(pipe, &mut session) }.is_err() || session == 0 {
        tracing::warn!("mark-sensitive request from a non-interactive session refused");
        return;
    }
    // Reads and writes now block, bounded by the watchdog below.
    let wait = PIPE_WAIT;
    if unsafe { SetNamedPipeHandleState(pipe, Some(&wait), None, None) }.is_err() {
        return;
    }
    let done = Arc::new(AtomicBool::new(false));
    let raw = pipe.0 as isize;
    let watchdog_done = done.clone();
    let watchdog = std::thread::spawn(move || {
        let end = Instant::now() + CONNECTION_DEADLINE;
        while Instant::now() < end {
            if watchdog_done.load(Ordering::Relaxed) { return; }
            std::thread::sleep(Duration::from_millis(200));
        }
        unsafe { let _ = CancelIoEx(HANDLE(raw as *mut c_void), None); }
    });
    // Borrowed, not owned: the caller disconnects and closes the handle.
    let mut stream = ManuallyDrop::new(unsafe { File::from_raw_handle(pipe.0 as RawHandle) });
    if let Err(error) = serve(&mut *stream, submit) {
        tracing::warn!(%error, "mark-sensitive request failed");
    }
    done.store(true, Ordering::Relaxed);
    let _ = watchdog.join();
}

// ---------------------------------------------------------------------------
// Helper: credential dialog + pipe client
// ---------------------------------------------------------------------------

fn message_box(text: &str, error: bool) {
    let text = wide(text);
    let icon = if error { MB_ICONERROR } else { MB_ICONINFORMATION };
    unsafe { MessageBoxW(HWND::default(), PCWSTR(text.as_ptr()), w!("DLP - Mark as sensitive"), MB_OK | icon | MB_TOPMOST); }
}

/// The Windows credential dialog. `auth_error` (e.g. 1326 = logon failure) makes
/// it say the previous attempt was wrong. `None` means the person cancelled.
fn prompt_credentials(file_name: &str, auth_error: u32) -> Result<Option<(String, Zeroizing<String>)>> {
    let message = wide(&format!(
        "Marking \"{file_name}\" as sensitive needs the username and password of a person allowed to change DLP policy."
    ));
    let info = CREDUI_INFOW {
        cbSize: std::mem::size_of::<CREDUI_INFOW>() as u32,
        hwndParent: HWND::default(),
        pszMessageText: PCWSTR(message.as_ptr()),
        pszCaptionText: w!("DLP - Mark as sensitive"),
        hbmBanner: Default::default(),
    };
    let mut package = 0u32;
    let mut out: *mut c_void = std::ptr::null_mut();
    let mut out_size = 0u32;
    let rc = unsafe {
        CredUIPromptForWindowsCredentialsW(
            Some(&info),
            auth_error,
            &mut package,
            None,
            0,
            &mut out,
            &mut out_size,
            None,
            CREDUIWIN_GENERIC,
        )
    };
    if rc == 1223 {
        return Ok(None); // ERROR_CANCELLED
    }
    ensure!(rc == 0 && !out.is_null(), "the credential dialog failed ({rc})");
    // Always scrub and free the dialog's buffer.
    let result = (|| -> Result<(String, Zeroizing<String>)> {
        let mut user = vec![0u16; 513];
        let mut domain = vec![0u16; 256];
        let mut pass = Zeroizing::new(vec![0u16; 1025]);
        let (mut ul, mut dl, mut pl) = (user.len() as u32, domain.len() as u32, pass.len() as u32);
        unsafe {
            CredUnPackAuthenticationBufferW(
                CRED_PACK_FLAGS(0),
                out,
                out_size,
                PWSTR(user.as_mut_ptr()),
                &mut ul,
                PWSTR(domain.as_mut_ptr()),
                Some(&mut dl),
                PWSTR(pass.as_mut_ptr()),
                &mut pl,
            )
            .context("reading the typed credentials")?;
        }
        let user = String::from_utf16_lossy(&user[..ul.saturating_sub(1) as usize]);
        let password = Zeroizing::new(String::from_utf16_lossy(&pass[..pl.saturating_sub(1) as usize]));
        Ok((user, password))
    })();
    unsafe {
        std::ptr::write_bytes(out as *mut u8, 0, out_size as usize);
        CoTaskMemFree(Some(out));
    }
    result.map(Some)
}

/// True when the pipe was created by SYSTEM or an administrator: the helper
/// must never type a password into a pipe an ordinary user is serving.
fn pipe_owned_by_system(pipe: &File) -> bool {
    use std::os::windows::io::AsRawHandle;
    let handle = HANDLE(pipe.as_raw_handle());
    let mut owner = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let rc = unsafe {
        GetSecurityInfo(handle, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None, Some(&mut descriptor))
    };
    if rc.0 != 0 || owner.0.is_null() {
        return false;
    }
    let mut text = PWSTR::null();
    let ok = unsafe { ConvertSidToStringSidW(owner, &mut text) }.is_ok() && !text.is_null();
    let sid = if ok { unsafe { text.to_string().unwrap_or_default() } } else { String::new() };
    unsafe {
        if ok { let _ = LocalFree(HLOCAL(text.0 as *mut c_void)); }
        let _ = LocalFree(HLOCAL(descriptor.0));
    }
    sid == "S-1-5-18" || sid == "S-1-5-32-544"
}

fn open_pipe() -> Result<File> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match std::fs::OpenOptions::new().read(true).write(true).open(PIPE_NAME) {
            Ok(file) => return Ok(file),
            Err(error) if Instant::now() < deadline => {
                // 2 = no pipe yet, 231 = all instances busy.
                if !matches!(error.raw_os_error(), Some(2) | Some(231)) {
                    return Err(error).context("opening the DLP service pipe");
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(error) => return Err(error).context("the DLP service is not answering"),
        }
    }
}

/// `dlp-agent mark-sensitive <file>`: everything the person sees and does.
pub fn run_helper(path: &str) -> Result<()> {
    let result = helper(path);
    if let Err(error) = &result {
        message_box(&format!("Could not mark the file as sensitive.\n\n{error:#}"), true);
    }
    Ok(())
}

fn helper(path: &str) -> Result<()> {
    let path = Path::new(path);
    let metadata = std::fs::metadata(path).context("the file cannot be read")?;
    ensure!(metadata.is_file(), "only a single file can be marked");
    ensure!(metadata.len() > 0, "the file is empty");
    ensure!(metadata.len() <= MAX_FILE_BYTES, "the file is larger than 100 MB");
    let name = path.file_name().and_then(|n| n.to_str()).context("the file name is not supported")?.to_owned();
    ensure!(super::valid_filename(&name), "the file name is not supported");

    let mut auth_error = 0u32;
    for attempt in 1..=3 {
        let Some((user, password)) = prompt_credentials(&name, auth_error)? else { return Ok(()) };
        let mut pipe = open_pipe()?;
        ensure!(pipe_owned_by_system(&pipe), "the DLP service could not be verified; nothing was sent");
        let reply = exchange(&mut pipe, &name, &user, &password, metadata.len(), || {
            File::open(path).context("the file cannot be read")
        })?;
        match reply {
            Reply::Accepted(message) => { message_box(&message, false); return Ok(()); }
            Reply::RefusedLogin(message) if attempt < 3 && message.contains("wrong") => { auth_error = 1326; }
            Reply::RefusedLogin(message) | Reply::RefusedUpload(message) => { message_box(&message, true); return Ok(()); }
        }
    }
    Ok(())
}
