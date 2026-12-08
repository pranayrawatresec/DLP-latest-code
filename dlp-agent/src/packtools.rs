//! Tools that can pack, encode or ship a file never receive a read grant.
//!
//! Read-deny trusts an allowlisted application with sensitive content because
//! the application shows it to the user. A shell, a script host, an archiver or
//! an encoder does something else with what it reads: it turns the file into a
//! zip, a cab, a base64 blob or an upload that no longer looks like the original
//! and slips past every later content check. Many of these tools are signed by
//! Microsoft (powershell, cmd, certutil, tar, makecab, curl), so a publisher
//! allow rule used to trust them and `Compress-Archive`, `certutil -encode`,
//! `tar -a -c` or `[Convert]::ToBase64String` worked on a sensitive file.
//!
//! A process listed here is always untrusted, whatever the allow rules say. The
//! driver then refuses it every SENSITIVE file (positive classification) and
//! leaves every other file alone, so the tools keep working on ordinary data.
//!
//! Identity is the image name OR the `OriginalFilename` in the executable's
//! version resource, so copying `powershell.exe` to `notes.exe` does not escape:
//! the copy keeps its version resource (and, being catalog-signed, its
//! Microsoft signature, which is why the name alone is not enough).
//!
//! Not covered here (documented gaps): code running inside an application that
//! is legitimately trusted (an Office macro, an injected implant), and tools that
//! strip or forge their version resource and are also allowlisted by the admin.

/// Lower-case stems (no `.exe`) of the tools that must never read sensitive
/// content. `OriginalFilename` values are compared by the same stem, after
/// dropping a trailing `.mui` (`Cmd.Exe.MUI` -> `cmd`, `bsdtar` -> `bsdtar`).
const PACK_TOOLS: &[&str] = &[
    // Shells and script hosts: run any encoder in a line of script.
    "powershell", "powershell_ise", "pwsh", "cmd", "wscript", "cscript", "mshta",
    "wsl", "bash", "sh", "busybox",
    // Built-in Windows packers and encoders.
    "certutil", "certreq", "tar", "bsdtar", "makecab", "diantz", "iexpress",
    // Built-in transfer tools: ship the bytes without packing them.
    "curl", "bitsadmin", "ftp", "tftp", "scp", "sftp",
    // Build tools that compile and run inline code.
    "msbuild", "csc", "vbc",
    // Third-party archivers.
    "7z", "7za", "7zr", "7zg", "7zfm", "winrar", "rar", "bandizip", "bz", "peazip",
    "winzip32", "winzip64", "wzzip",
    // Stand-alone encoders and compressors (Git for Windows, MSYS, GnuWin).
    "base64", "base32", "uuencode", "openssl", "gzip", "zip", "xz", "bzip2", "zstd",
    // Script interpreters.
    "python", "pythonw", "py", "pyw", "node", "perl", "ruby", "php",
];

/// The comparable stem of an image or `OriginalFilename`: final path component,
/// lower-cased, without a trailing `.mui` and then without a trailing `.exe`.
fn stem(name: &str) -> String {
    let leaf = name.trim().trim_matches('"').rsplit(['\\', '/']).next().unwrap_or("");
    let mut s = leaf.to_ascii_lowercase();
    if let Some(t) = s.strip_suffix(".mui") {
        s = t.to_string();
    }
    if let Some(t) = s.strip_suffix(".exe") {
        s = t.to_string();
    }
    s
}

fn is_listed(name: &str) -> bool {
    let s = stem(name);
    !s.is_empty() && PACK_TOOLS.iter().any(|t| *t == s)
}

/// Whether the process must never be granted a sensitive read because it can
/// pack, encode or ship a file. `original_filename` is only read when the
/// image name itself is not listed.
pub fn is_pack_tool(image: &str, original_filename: impl FnOnce() -> Option<String>) -> bool {
    is_listed(image) || original_filename().is_some_and(|o| is_listed(&o))
}

/// [`is_pack_tool`] for a live process, memoised per incarnation (`pid`,
/// create time): the grant cycle runs every few hundred milliseconds and the
/// version resource is read once per process.
#[cfg(windows)]
pub fn process_is_pack_tool(pid: u32, created: u64, image: &str) -> bool {
    use std::collections::HashMap;
    use std::sync::Mutex;
    static MEMO: Mutex<Option<HashMap<(u32, u64), bool>>> = Mutex::new(None);
    if is_listed(image) {
        return true;
    }
    if created == 0 {
        return original_filename(image).is_some_and(|o| is_listed(&o));
    }
    let key = (pid, created);
    if let Some(hit) = MEMO.lock().ok().and_then(|m| m.as_ref().and_then(|m| m.get(&key).copied())) {
        return hit;
    }
    let verdict = original_filename(image).is_some_and(|o| is_listed(&o));
    if verdict {
        tracing::info!(pid, image, "renamed packing/encoding tool identified by its version resource; no sensitive reads");
    }
    if let Ok(mut guard) = MEMO.lock() {
        let map = guard.get_or_insert_with(HashMap::new);
        if map.len() >= 4096 {
            map.clear();
        }
        map.insert(key, verdict);
    }
    verdict
}

/// `OriginalFilename` from an executable's version resource, in its first
/// listed translation (then the two common English code pages).
#[cfg(windows)]
pub fn original_filename(image: &str) -> Option<String> {
    use windows::core::{HSTRING, PCWSTR};
    use windows::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};

    let path = HSTRING::from(image);
    let size = unsafe { GetFileVersionInfoSizeW(&path, None) };
    if size == 0 || size > 4 * 1024 * 1024 {
        return None;
    }
    let mut block = vec![0u8; size as usize];
    unsafe { GetFileVersionInfoW(&path, 0, size, block.as_mut_ptr().cast()) }.ok()?;

    let query = |sub: &str| -> Option<(*const u8, usize)> {
        let sub = HSTRING::from(sub);
        let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let ok = unsafe { VerQueryValueW(block.as_ptr().cast(), PCWSTR(sub.as_ptr()), &mut ptr, &mut len) };
        if !ok.as_bool() || ptr.is_null() || len == 0 {
            return None;
        }
        // The value must lie inside the block we own.
        let start = block.as_ptr() as usize;
        let at = ptr as usize;
        (at >= start && at < start + block.len()).then_some((ptr as *const u8, len as usize))
    };

    let mut pages: Vec<String> = Vec::new();
    if let Some((p, len)) = query(r"\VarFileInfo\Translation") {
        let pairs = (len / 4).min(8);
        for i in 0..pairs {
            let (lang, cp) = unsafe {
                let w = p.add(i * 4) as *const u16;
                (w.read_unaligned(), w.add(1).read_unaligned())
            };
            pages.push(format!("{lang:04x}{cp:04x}"));
        }
    }
    pages.push("040904b0".into());
    pages.push("040904e4".into());

    let end = block.as_ptr() as usize + block.len();
    for page in pages {
        if let Some((p, chars)) = query(&format!(r"\StringFileInfo\{page}\OriginalFilename")) {
            // `chars` counts UTF-16 units, including the terminator.
            let units = chars.min((end - p as usize) / 2);
            let text = unsafe { std::slice::from_raw_parts(p as *const u16, units) };
            let text = String::from_utf16_lossy(text);
            let text = text.trim_end_matches('\0').trim();
            if !text.is_empty() {
                return Some(text.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listed_by_image_name_any_path_any_case() {
        assert!(is_pack_tool(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", || None));
        assert!(is_pack_tool(r"C:\Program Files\PowerShell\7\pwsh.exe", || None));
        assert!(is_pack_tool(r"C:\Windows\SysWOW64\CMD.EXE", || None));
        assert!(is_pack_tool(r"C:\Windows\System32\certutil.exe", || None));
        assert!(is_pack_tool(r"C:\Windows\System32\tar.exe", || None));
        assert!(is_pack_tool(r"C:\Program Files\7-Zip\7zFM.exe", || None));
        assert!(is_pack_tool(r"C:\Program Files\WinRAR\WinRAR.exe", || None));
        assert!(is_pack_tool(r"C:\Program Files\Git\usr\bin\base64.exe", || None));
        assert!(is_pack_tool(r"C:\Users\u\AppData\Local\Programs\Python\Python314\python.exe", || None));
    }

    #[test]
    fn viewers_and_editors_are_not_listed() {
        for app in [
            r"C:\Windows\System32\notepad.exe",
            r"C:\Windows\explorer.exe",
            r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Windows\System32\rundll32.exe",
            r"C:\Windows\System32\robocopy.exe",
            r"C:\x\7z.dll",
            r"C:\x\cmd.exe.bak",
            r"C:\cmd.exe\notepad.exe",
        ] {
            assert!(!is_pack_tool(app, || None), "{app} must keep its grant");
        }
    }

    #[test]
    fn renamed_copy_is_caught_by_original_filename() {
        // Real version-resource values seen on Windows 10/11.
        for orig in ["PowerShell.EXE.MUI", "Cmd.Exe.MUI", "CertUtil.exe.mui", "bsdtar", "makecab.exe", "curl.exe", "python.exe"] {
            assert!(is_pack_tool(r"C:\Users\u\Desktop\notes.exe", || Some(orig.to_string())), "{orig}");
        }
        assert!(!is_pack_tool(r"C:\Users\u\Desktop\notes.exe", || Some("NOTEPAD.EXE.MUI".into())));
        assert!(!is_pack_tool(r"C:\Users\u\Desktop\notes.exe", || Some(String::new())));
        assert!(!is_pack_tool(r"C:\Users\u\Desktop\notes.exe", || None));
        assert!(is_pack_tool(r"C:\Windows\System32\cmd.exe", || panic!("a listed name needs no version read")));
    }

    #[cfg(windows)]
    #[test]
    fn reads_real_version_resources() {
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let ps = format!(r"{sys}\System32\WindowsPowerShell\v1.0\powershell.exe");
        let orig = original_filename(&ps).expect("powershell has a version resource");
        assert_eq!(stem(&orig), "powershell", "{orig}");
        let np = original_filename(&format!(r"{sys}\System32\notepad.exe")).expect("notepad has one");
        assert_eq!(stem(&np), "notepad");
        assert!(original_filename(r"C:\definitely\missing\file.exe").is_none());
        // A renamed copy keeps the resource and is still identified.
        let dir = std::env::temp_dir().join(format!("packtools-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("harmless-notes.exe");
        std::fs::copy(&ps, &copy).unwrap();
        let copy_s = copy.to_string_lossy().to_string();
        assert!(process_is_pack_tool(0, 0, &copy_s));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
