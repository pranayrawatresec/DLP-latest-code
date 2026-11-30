//! Bounded NTFS stream enumeration shared by path-based detection and ML.
//! A carrier's default stream cannot authorize its named data streams.
use std::path::{Path, PathBuf};

pub fn paths(path: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut result = vec![path.to_path_buf()];
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{GetLastError, ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED};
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
                // FAT/exFAT (most USB sticks) answer ERROR_INVALID_PARAMETER. That means
                // "no streams" only when the volume says it has none; any other volume
                // keeps failing closed.
                if (code == ERROR_INVALID_PARAMETER || e.code().0 as u32 == 0x8007_0057)
                    && volume_lacks_named_streams(path) {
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

/// True only when Windows reports the file's volume cannot hold named streams
/// (FAT/exFAT). Any lookup failure answers false, so the caller keeps failing closed.
#[cfg(windows)]
fn volume_lacks_named_streams(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};
    const FILE_NAMED_STREAMS: u32 = 0x0004_0000;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut root = [0u16; 261];
    if unsafe { GetVolumePathNameW(PCWSTR(wide.as_ptr()), &mut root) }.is_err() { return false; }
    let mut flags = 0u32;
    unsafe { GetVolumeInformationW(PCWSTR(root.as_ptr()), None, None, None, Some(&mut flags), None) }
        .is_ok() && flags & FILE_NAMED_STREAMS == 0
}

/// Read a stable bounded stream snapshot. On Windows the held handle denies
/// writes and replacement until the bytes have been collected.
pub fn read(path: &Path, cap: usize) -> std::io::Result<(Vec<u8>, bool)> {
    read_with_share(path, cap, 1) // FILE_SHARE_READ
}

/// Bounded read that tolerates other handles holding the file open for write
/// or delete (databases, logs). The bytes may be torn, so this is only for
/// callers that discard the result unless it hashes to an expected digest;
/// with `read`'s write-denying share mode such files could never be read.
pub fn read_shared(path: &Path, cap: usize) -> std::io::Result<(Vec<u8>, bool)> {
    read_with_share(path, cap, 7) // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
}

fn read_with_share(path: &Path, cap: usize, _share: u32) -> std::io::Result<(Vec<u8>, bool)> {
    use std::io::Read;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)] {
        use std::os::windows::fs::OpenOptionsExt;
        options.share_mode(_share);
    }
    let file = options.open(path)?;
    let mut data = Vec::new();
    file.take(cap as u64 + 1).read_to_end(&mut data)?;
    let complete = data.len() <= cap;
    data.truncate(cap);
    Ok((data, complete))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn plain_file_lists_only_itself() {
        let p = std::env::temp_dir().join(format!("dlp-streams-{}.txt", std::process::id()));
        std::fs::write(&p, b"x").unwrap();
        let got = paths(&p).unwrap();
        let _ = std::fs::remove_file(&p);
        assert_eq!(got, vec![p]);
    }

    #[test]
    fn shared_read_works_while_another_handle_writes() {
        use std::os::windows::fs::OpenOptionsExt;
        let p = std::env::temp_dir().join(format!("dlp-streams-w-{}.db", std::process::id()));
        std::fs::write(&p, b"sqlite-like").unwrap();
        // How SQLite holds its database: write access, sharing read + write.
        let writer = std::fs::OpenOptions::new().read(true).write(true).share_mode(3).open(&p).unwrap();
        assert!(read(&p, 1024).is_err(), "strict snapshot must refuse a file open for write");
        let (bytes, complete) = read_shared(&p, 1024).unwrap();
        drop(writer);
        let _ = std::fs::remove_file(&p);
        assert_eq!((bytes.as_slice(), complete), (&b"sqlite-like"[..], true));
    }

    /// Needs a file on a FAT/exFAT volume: DLP_TEST_NONNTFS_FILE=F:\some\file cargo test -- --ignored
    #[test]
    #[ignore]
    fn file_on_fat_volume_has_no_extra_streams() {
        let p = PathBuf::from(std::env::var("DLP_TEST_NONNTFS_FILE").expect("set DLP_TEST_NONNTFS_FILE"));
        assert_eq!(paths(&p).unwrap(), vec![p]);
    }
}
