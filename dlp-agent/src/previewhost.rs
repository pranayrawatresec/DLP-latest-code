//! Processes that render Explorer's preview pane never receive a read grant.
//!
//! The preview pane shows a document inside the Explorer window, outside every
//! viewer protection (capture hold, clipboard, read-deny of the viewer). Its
//! handlers run in a surrogate process: `prevhost.exe` for the inbox, Edge PDF
//! and mail previewers, `wmprph.exe` for media, `vpreview.exe` for Visio, and
//! the Office application itself, started by COM with `-Embedding`, for Word,
//! Excel and PowerPoint. Edge's PDF previewer, loaded in prevhost, renders in
//! WebView2 processes (`msedgewebview2.exe --webview-exe-name=prevhost.exe`)
//! that open the PDF themselves. All are Microsoft-signed, so the starter allowlist's
//! publisher rules used to trust them and a sensitive file previewed freely.
//!
//! A process listed here is always untrusted, whatever the allow rules say, so
//! the driver refuses it every sensitive read. The driver's preview guard
//! (`dlp-minifilter/src/preview_guard.h`) covers the other half: the handlers
//! that take a stream read the file through `explorer.exe`, which keeps its
//! grant for copies and is refused everything else on a sensitive file.
//!
//! An Office application started by COM is not always a previewer (scripts can
//! automate Word the same way); an automation server reading a sensitive file is
//! exactly the unattended read read-deny exists to stop, so it is refused too.

/// Surrogates that host preview handlers and do nothing else.
const PREVIEW_HOSTS: &[&str] = &["prevhost.exe", "wmprph.exe", "vpreview.exe"];

/// Office applications that serve their own preview handler as a COM server.
const OFFICE_PREVIEW_SERVERS: &[&str] = &["winword.exe", "excel.exe", "powerpnt.exe", "visio.exe"];

/// The WebView2 runtime. Edge's PDF previewer (`PdfPreviewHandler.dll`, loaded
/// in prevhost) renders through it, and the WebView2 processes, not prevhost,
/// read the file. Every one of them names its host on the command line with
/// `--webview-exe-name=prevhost.exe`.
const WEBVIEW_RUNTIMES: &[&str] = &["msedgewebview2.exe"];

fn leaf(image: &str) -> &str {
    image.rsplit(['\\', '/']).next().unwrap_or(image)
}

/// A dedicated preview host, from its image path alone.
pub fn is_preview_host(image: &str) -> bool {
    let name = leaf(image);
    PREVIEW_HOSTS.iter().any(|h| name.eq_ignore_ascii_case(h))
}

/// Whether this image could be an Office preview server (needs its command line).
pub fn may_serve_office_preview(image: &str) -> bool {
    let name = leaf(image);
    OFFICE_PREVIEW_SERVERS.iter().any(|h| name.eq_ignore_ascii_case(h))
}

/// Whether this image is the WebView2 runtime (needs its command line).
pub fn is_webview_runtime(image: &str) -> bool {
    let name = leaf(image);
    WEBVIEW_RUNTIMES.iter().any(|h| name.eq_ignore_ascii_case(h))
}

/// A WebView2 process whose host application is a preview host.
pub fn is_preview_webview_command_line(command_line: &str) -> bool {
    const FLAG: &str = "--webview-exe-name=";
    command_line.split_whitespace().any(|arg| {
        let arg = arg.trim_matches('"');
        arg.len() > FLAG.len()
            && arg.is_char_boundary(FLAG.len())
            && arg[..FLAG.len()].eq_ignore_ascii_case(FLAG)
            && is_preview_host(arg[FLAG.len()..].trim_matches('"'))
    })
}

/// COM starts a local server with `-Embedding` (or `/Embedding`) as an argument.
pub fn is_com_server_command_line(command_line: &str) -> bool {
    command_line
        .split_whitespace()
        .any(|arg| {
            let arg = arg.trim_matches('"');
            arg.eq_ignore_ascii_case("-embedding") || arg.eq_ignore_ascii_case("/embedding")
        })
}

/// Whether the process must never be granted a sensitive read because it renders
/// previews. `command_line` is only consulted for the Office applications.
pub fn renders_previews(image: &str, command_line: impl FnOnce() -> Option<String>) -> bool {
    if is_preview_host(image) {
        return true;
    }
    // An unreadable command line is not evidence of a previewer: an Office
    // application the user opened keeps its grant.
    if may_serve_office_preview(image) {
        return command_line().is_some_and(|c| is_com_server_command_line(&c));
    }
    is_webview_runtime(image) && command_line().is_some_and(|c| is_preview_webview_command_line(&c))
}

/// [`renders_previews`] for a live process, memoised per incarnation
/// (`pid`, create time): a command line never changes, and the grant cycle runs
/// every few hundred milliseconds.
#[cfg(windows)]
pub fn process_renders_previews(pid: u32, created: u64, image: &str) -> bool {
    use std::collections::HashMap;
    use std::sync::Mutex;
    static MEMO: Mutex<Option<HashMap<(u32, u64), bool>>> = Mutex::new(None);
    if is_preview_host(image) {
        return true;
    }
    if !(may_serve_office_preview(image) || is_webview_runtime(image)) || created == 0 {
        return false;
    }
    let key = (pid, created);
    if let Some(hit) = MEMO.lock().ok().and_then(|m| m.as_ref().and_then(|m| m.get(&key).copied())) {
        return hit;
    }
    let verdict = renders_previews(image, || command_line(pid));
    if let Ok(mut guard) = MEMO.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        if map.len() >= 1024 {
            map.clear();
        }
        map.insert(key, verdict);
    }
    verdict
}

/// Another process's command line (`ProcessCommandLineInformation`, Windows 8.1+;
/// `PROCESS_QUERY_LIMITED_INFORMATION` suffices).
#[cfg(windows)]
fn command_line(pid: u32) -> Option<String> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(
            process: HANDLE,
            class: u32,
            info: *mut core::ffi::c_void,
            length: u32,
            returned: *mut u32,
        ) -> i32;
    }
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

    #[repr(C)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    // 8-byte aligned buffer: the UNICODE_STRING header is followed by the text.
    let mut buf = vec![0u64; 4096];
    let mut returned = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut returned,
        )
    };
    unsafe {
        let _ = CloseHandle(handle);
    }
    if status < 0 || (returned as usize) < std::mem::size_of::<UnicodeString>() {
        return None;
    }
    let header = unsafe { &*(buf.as_ptr() as *const UnicodeString) };
    let start = buf.as_ptr() as usize;
    let end = start + buf.len() * 8;
    let text = header.buffer as usize;
    let bytes = header.length as usize;
    // The text must lie inside our buffer; anything else is malformed.
    if header.buffer.is_null() || text < start || text + bytes > end || bytes % 2 != 0 {
        return None;
    }
    let units = unsafe { std::slice::from_raw_parts(header.buffer, bytes / 2) };
    Some(String::from_utf16_lossy(units))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedicated_hosts_by_name_any_path_any_case() {
        assert!(is_preview_host(r"C:\Windows\System32\prevhost.exe"));
        assert!(is_preview_host(r"C:\Windows\SysWOW64\PREVHOST.EXE"));
        assert!(is_preview_host(r"C:\Program Files\Windows Media Player\wmprph.exe"));
        assert!(is_preview_host(r"C:\Program Files\Microsoft Office\root\Office16\VPREVIEW.EXE"));
        assert!(is_preview_host("prevhost.exe"));
        assert!(!is_preview_host(r"C:\Windows\explorer.exe"));
        assert!(!is_preview_host(r"C:\Windows\System32\dllhost.exe"));
        assert!(!is_preview_host(r"C:\x\prevhost.exe.bak"));
        assert!(!is_preview_host(r"C:\prevhost.exe\notepad.exe"));
    }

    #[test]
    fn com_server_switch_is_a_whole_argument() {
        assert!(is_com_server_command_line(r#""C:\Office16\WINWORD.EXE" -Embedding"#));
        assert!(is_com_server_command_line(r"C:\Office16\EXCEL.EXE /Embedding"));
        assert!(is_com_server_command_line(r"POWERPNT.EXE /automation -EMBEDDING"));
        assert!(!is_com_server_command_line(r#""C:\Office16\WINWORD.EXE" /n "C:\Docs\Plan.docx""#));
        assert!(!is_com_server_command_line(r#"WINWORD.EXE "C:\Docs\-Embedding notes.docx""#));
        assert!(!is_com_server_command_line(r"WINWORD.EXE -EmbeddingX"));
        assert!(!is_com_server_command_line(""));
    }

    #[cfg(windows)]
    #[test]
    fn reads_a_live_command_line() {
        let own = command_line(std::process::id()).expect("own command line is readable");
        let exe = std::env::current_exe().unwrap();
        let stem = exe.file_stem().unwrap().to_string_lossy().to_ascii_lowercase();
        assert!(own.to_ascii_lowercase().contains(&stem), "{own:?} should name {stem}");
        assert!(command_line(0).is_none(), "the idle process has no readable command line");
    }

    #[test]
    fn office_needs_the_com_switch_and_others_never_read_it() {
        let word = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE";
        assert!(renders_previews(word, || Some(format!("\"{word}\" -Embedding"))));
        assert!(!renders_previews(word, || Some(format!("\"{word}\" /n doc.docx"))));
        assert!(!renders_previews(word, || None), "unreadable command line keeps the grant");
        assert!(renders_previews(r"C:\Windows\System32\prevhost.exe", || panic!("host needs no command line")));
        assert!(!renders_previews(r"C:\Windows\System32\notepad.exe", || panic!("only Office is asked")));
    }

    #[test]
    fn webview2_hosted_by_a_preview_host_renders_previews() {
        let wv = r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\158.0.4370.45\msedgewebview2.exe";
        let pdf = format!(
            "\"{wv}\" --type=renderer --noerrdialogs --user-data-dir=\"C:\\Users\\u\\AppData\\LocalLow\\webviewdata\\2\\EBWebView\" --webview-exe-name=prevhost.exe --webview-exe-version=10.0.19041.4355"
        );
        assert!(renders_previews(wv, || Some(pdf.clone())));
        assert!(renders_previews(wv, || Some(format!("\"{wv}\" --embedded-browser-webview=1 --webview-exe-name=PREVHOST.EXE"))));
        // WebView2 hosted by an ordinary application (Teams, Outlook, a widget) keeps its grant.
        assert!(!renders_previews(wv, || Some(format!("\"{wv}\" --webview-exe-name=ms-teams.exe"))));
        assert!(!renders_previews(wv, || Some(format!("\"{wv}\" --webview-exe-name=prevhost.exe.evil"))));
        assert!(!renders_previews(wv, || Some(format!("\"{wv}\" --webview-exe-name="))));
        assert!(!renders_previews(wv, || None), "unreadable command line keeps the grant");
        assert!(!is_preview_webview_command_line("notes --webview-exe-name prevhost.exe"));
    }
}
