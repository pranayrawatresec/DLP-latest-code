//! Bounded NTFS stream enumeration shared by path-based detection and ML.
//! A carrier's default stream cannot authorize its named data streams.
use std::path::{Path, PathBuf};

pub fn paths(path: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut result = vec![path.to_path_buf()];
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{GetLastError, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED};
        use windows::Win32::Storage::FileSystem::{FindFirstStreamW, FindNextStreamW, FindClose,
            FindStreamInfoStandard, WIN32_FIND_STREAM_DATA};
        // A request already naming an ADS is one stream, not another carrier.
        if path.file_name().is_some_and(|n| n.to_string_lossy().contains(':')) { return Ok(result); }
        let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut entry = WIN32_FIND_STREAM_DATA::default();
        let handle = match unsafe { FindFirstStreamW(PCWSTR(wide.as_ptr()), FindStreamInfoStandard,
            &mut entry as *mut _ as *mut core::ffi::c_void, 0) } {
            Ok(h) => h,
            Err(e) => {
                let code = unsafe { GetLastError() };
                if code == ERROR_HANDLE_EOF || code == ERROR_INVALID_FUNCTION || code == ERROR_NOT_SUPPORTED {
                    return Ok(result);
                }
                return Err(std::io::Error::other(e.to_string()));
            }
        };
        let enumeration = loop {
            let len = entry.cStreamName.iter().position(|c| *c == 0).unwrap_or(entry.cStreamName.len());
            let name = String::from_utf16_lossy(&entry.cStreamName[..len]);
            if name != "::$DATA" && name.ends_with(":$DATA") {
                let mut stream = path.as_os_str().to_os_string();
                stream.push(&name);
                result.push(PathBuf::from(stream));
            }
            if result.len() > 256 { break Err(std::io::Error::other("stream-limit")); }
            if let Err(e) = unsafe { FindNextStreamW(handle, &mut entry as *mut _ as *mut core::ffi::c_void) } {
                break if unsafe { GetLastError() } == ERROR_HANDLE_EOF { Ok(()) }
                    else { Err(std::io::Error::other(e.to_string())) };
            }
        };
        unsafe { let _ = FindClose(handle); }
        enumeration?;
    }
    Ok(result)
}

/// Read a stable bounded stream snapshot. On Windows the held handle denies
/// writes and replacement until the bytes have been collected.
pub fn read(path: &Path, cap: usize) -> std::io::Result<(Vec<u8>, bool)> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)] {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(1); // FILE_SHARE_READ
    }
    let file = options.open(path)?;
    let mut data = Vec::new();
    file.take(cap as u64 + 1).read_to_end(&mut data)?;
    let complete = data.len() <= cap;
    data.truncate(cap);
    Ok((data, complete))
}
