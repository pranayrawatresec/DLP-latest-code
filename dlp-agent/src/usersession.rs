//! Launch and supervise a per-user-session child process from the Session-0
//! service (WTS + `CreateProcessAsUserW`). The DLPAgent service runs as LocalSystem
//! in **session 0**, which has its OWN clipboard/window-station — NOT the logged-in
//! user's. So the clipboard monitor must run as a child **inside the interactive
//! user session**. This mirrors the toast-spawn in [`crate::notify`], but returns a
//! handle so the supervisor can detect exit (logoff / crash) and relaunch.
//!
//! Non-Windows builds get inert stubs so the crate still compiles.

/// A child process launched into a user session. Closes its process handle on
/// drop; call [`terminate`](Self::terminate) first to stop the child.
#[cfg(windows)]
pub struct SessionChild {
    proc: windows::Win32::Foundation::HANDLE,
    reader_pid: Option<u32>,
    pub session: u32,
}

#[cfg(windows)]
impl SessionChild {
    /// True while the child is still running (GetExitCodeProcess == STILL_ACTIVE).
    pub fn is_alive(&self) -> bool {
        use windows::Win32::System::Threading::GetExitCodeProcess;
        const STILL_ACTIVE: u32 = 259;
        let mut code: u32 = 0;
        unsafe { GetExitCodeProcess(self.proc, &mut code).is_ok() && code == STILL_ACTIVE }
    }

    /// Ask the child to exit (TerminateProcess). Best-effort.
    pub fn terminate(&self) {
        use windows::Win32::System::Threading::TerminateProcess;
        unsafe {
            let _ = TerminateProcess(self.proc, 1);
        }
    }
}

#[cfg(windows)]
impl Drop for SessionChild {
    fn drop(&mut self) {
        if let Some(pid) = self.reader_pid { crate::supervise::unregister_reader(pid); }
        use windows::Win32::Foundation::CloseHandle;
        unsafe {
            let _ = CloseHandle(self.proc);
        }
    }
}

/// A session with a logged-on user: the physical console, a Remote Desktop
/// session, or either one disconnected but still logged on. Never session 0
/// (services) and never a login screen (no user yet).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserSession {
    pub id: u32,
    /// The user is attached to it now (console or a live RDP connection).
    pub active: bool,
}

/// Every session with a logged-on user. The console is only one of them: a user
/// connected through Remote Desktop works in an RDP session of their own while
/// the console shows the login screen, so per-user protection (the clipboard
/// helper, block notices) must follow these sessions, not the console.
///
/// Disconnected sessions are included so their helper keeps running and is
/// already in place when the user reconnects.
#[cfg(windows)]
pub fn user_sessions() -> Vec<UserSession> {
    use windows::Win32::System::RemoteDesktop::{
        WTSActive, WTSDisconnected, WTSEnumerateSessionsW, WTSFreeMemory, WTS_CURRENT_SERVER_HANDLE,
        WTS_SESSION_INFOW,
    };
    let mut out = Vec::new();
    unsafe {
        let mut info: *mut WTS_SESSION_INFOW = core::ptr::null_mut();
        let mut count: u32 = 0;
        if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut info, &mut count).is_err() || info.is_null() {
            return out;
        }
        for s in core::slice::from_raw_parts(info, count as usize) {
            let active = s.State == WTSActive;
            if s.SessionId == 0 || !(active || s.State == WTSDisconnected) {
                continue;
            }
            if session_user(s.SessionId).is_some() {
                out.push(UserSession { id: s.SessionId, active });
            }
        }
        WTSFreeMemory(info as *mut core::ffi::c_void);
    }
    out
}

/// The login name of the user in `session`, or `None` for session 0, a login
/// screen or an unknown session.
#[cfg(windows)]
pub fn session_user(session: u32) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::System::RemoteDesktop::{
        WTSFreeMemory, WTSQuerySessionInformationW, WTSUserName, WTS_CURRENT_SERVER_HANDLE,
    };
    if session == 0 {
        return None;
    }
    unsafe {
        let mut buffer = PWSTR::null();
        let mut bytes: u32 = 0;
        WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSUserName, &mut buffer, &mut bytes).ok()?;
        if buffer.is_null() {
            return None;
        }
        let name = buffer.to_string().ok().filter(|s| !s.is_empty());
        WTSFreeMemory(buffer.0 as *mut core::ffi::c_void);
        name
    }
}

/// The session `pid` runs in, if the process can be looked up.
#[cfg(windows)]
pub fn process_session(pid: u32) -> Option<u32> {
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    let mut session: u32 = 0;
    unsafe { ProcessIdToSessionId(pid, &mut session).ok()? };
    Some(session)
}

/// The session this process runs in (0 for the service).
#[cfg(windows)]
pub fn current_session() -> Option<u32> {
    process_session(std::process::id())
}

/// Where a block notice goes. The session of the process that was stopped when
/// it is a user session; otherwise (no process known, or a service process)
/// every session a user is attached to now. On a Windows client only one
/// session is attached at a time, console or Remote Desktop.
pub fn notice_sessions(target: Option<u32>, sessions: &[UserSession]) -> Vec<u32> {
    if let Some(t) = target {
        if sessions.iter().any(|s| s.id == t) {
            return vec![t];
        }
    }
    sessions.iter().filter(|s| s.active).map(|s| s.id).collect()
}

/// The user an incident is attributed to: the user of `target` (the session of
/// the process involved) when it is a user session, else the one user attached
/// now. `None` when that is ambiguous (several attached) or nobody is.
pub fn attributed_user(
    target: Option<u32>,
    sessions: &[UserSession],
    user_of: impl Fn(u32) -> Option<String>,
) -> Option<String> {
    if let Some(name) = target.filter(|t| *t != 0).and_then(&user_of) {
        return Some(name);
    }
    let mut active = sessions.iter().filter(|s| s.active);
    match (active.next(), active.next()) {
        (Some(only), None) => user_of(only.id),
        _ => None,
    }
}

/// Launch `dlp-agent <args…>` inside `session` under that user's token, on the
/// interactive desktop (`winsta0\default`). Returns a handle the caller supervises.
#[cfg(windows)]
pub fn spawn_in_session(session: u32, args: &[&str]) -> anyhow::Result<SessionChild> {
    use anyhow::anyhow;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, BOOL, HANDLE};
    use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
    use windows::Win32::System::RemoteDesktop::WTSQueryUserToken;
    use windows::Win32::System::Threading::{
        CreateProcessAsUserW, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
        STARTUPINFOW,
    };

    unsafe {
        let mut token = HANDLE::default();
        WTSQueryUserToken(session, &mut token)
            .map_err(|e| anyhow!("WTSQueryUserToken(session {session}): {e}"))?;

        // User environment (best-effort; the child still runs without it).
        let mut env: *mut core::ffi::c_void = core::ptr::null_mut();
        let have_env = CreateEnvironmentBlock(&mut env, token, BOOL(0)).is_ok();

        let exe = std::env::current_exe().map_err(|e| anyhow!("current_exe: {e}"))?;
        // Build a quoted command line: "exe" "arg1" "arg2" … . Args here are fixed
        // internal tokens (subcommand + flags), never user text; strip stray quotes
        // defensively so an argument can't break out of its quotes.
        let mut cmd = String::new();
        cmd.push('"');
        cmd.push_str(&exe.to_string_lossy());
        cmd.push('"');
        for a in args {
            cmd.push(' ');
            cmd.push('"');
            cmd.push_str(&a.replace('"', ""));
            cmd.push('"');
        }
        let mut cmd_w: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
        let mut desktop_w: Vec<u16> =
            "winsta0\\default".encode_utf16().chain(std::iter::once(0)).collect();

        let si = STARTUPINFOW {
            cb: core::mem::size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desktop_w.as_mut_ptr()),
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        let env_ptr: Option<*const core::ffi::c_void> =
            if have_env { Some(env as *const _) } else { None };

        let created = CreateProcessAsUserW(
            token,
            PCWSTR::null(),
            PWSTR(cmd_w.as_mut_ptr()),
            None,
            None,
            BOOL(0),
            CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW,
            env_ptr,
            PCWSTR::null(),
            &si,
            &mut pi,
        );

        if have_env {
            let _ = DestroyEnvironmentBlock(env);
        }
        let _ = CloseHandle(token);

        created.map_err(|e| anyhow!("CreateProcessAsUserW: {e}"))?;
        let _ = CloseHandle(pi.hThread);
        let reader_pid = if args == ["clipboard-agent"] {
            use windows::Win32::System::Threading::GetProcessTimes;
            let mut birth = windows::Win32::Foundation::FILETIME::default();
            let mut exit = birth; let mut kernel = birth; let mut user = birth;
            if GetProcessTimes(pi.hProcess, &mut birth, &mut exit, &mut kernel, &mut user).is_ok() {
                crate::supervise::register_reader(crate::exfil::ReaderGrant {
                    pid: pi.dwProcessId, reserved: 0,
                    created: ((birth.dwHighDateTime as u64) << 32) | birth.dwLowDateTime as u64,
                });
                Some(pi.dwProcessId)
            } else { None }
        } else { None };
        Ok(SessionChild { proc: pi.hProcess, reader_pid, session })
    }
}

// ---- non-Windows stubs (the crate is Windows-targeted; keep it cross-compiling) --

#[cfg(not(windows))]
pub struct SessionChild {
    pub session: u32,
}

#[cfg(not(windows))]
impl SessionChild {
    pub fn is_alive(&self) -> bool {
        false
    }
    pub fn terminate(&self) {}
}

#[cfg(not(windows))]
pub fn user_sessions() -> Vec<UserSession> {
    Vec::new()
}

#[cfg(not(windows))]
pub fn session_user(_session: u32) -> Option<String> {
    None
}

#[cfg(not(windows))]
pub fn process_session(_pid: u32) -> Option<u32> {
    None
}

#[cfg(not(windows))]
pub fn current_session() -> Option<u32> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONSOLE: UserSession = UserSession { id: 1, active: false };
    const RDP: UserSession = UserSession { id: 2, active: true };

    #[test]
    fn notice_goes_to_the_blocked_process_session() {
        assert_eq!(notice_sessions(Some(1), &[CONSOLE, RDP]), vec![1]);
        assert_eq!(notice_sessions(Some(2), &[CONSOLE, RDP]), vec![2]);
    }

    #[test]
    fn notice_without_a_user_process_goes_to_attached_users_only() {
        // A service process (session 0) or no process at all: the user working
        // over Remote Desktop gets it, the disconnected console session does not.
        assert_eq!(notice_sessions(Some(0), &[CONSOLE, RDP]), vec![2]);
        assert_eq!(notice_sessions(None, &[CONSOLE, RDP]), vec![2]);
        assert!(notice_sessions(None, &[CONSOLE]).is_empty());
        assert!(notice_sessions(None, &[]).is_empty());
    }

    #[test]
    fn incident_user_follows_the_process_then_the_only_attached_user() {
        let names = |s: u32| match s { 1 => Some("alice".to_string()), 2 => Some("bob".to_string()), _ => None };
        assert_eq!(attributed_user(Some(1), &[CONSOLE, RDP], names).as_deref(), Some("alice"));
        assert_eq!(attributed_user(Some(0), &[CONSOLE, RDP], names).as_deref(), Some("bob"));
        assert_eq!(attributed_user(None, &[CONSOLE, RDP], names).as_deref(), Some("bob"));
        let both = [UserSession { id: 1, active: true }, RDP];
        assert_eq!(attributed_user(None, &both, names), None, "ambiguous: never guess a user");
        assert_eq!(attributed_user(None, &[], names), None);
    }
}

#[cfg(not(windows))]
pub fn spawn_in_session(_session: u32, _args: &[&str]) -> anyhow::Result<SessionChild> {
    anyhow::bail!("per-session spawn is only available on Windows")
}
