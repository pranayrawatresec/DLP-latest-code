//! Supplemental, bounded executable identity inspection for renamed hosts.
//! Process names and explicit administrator paths are immediate signals. PE
//! resource and signature I/O runs on one background worker, never in the
//! remote coordinator or file-read callback. This is host presence evidence,
//! not an assertion that a peer authenticated or that unknown hosts are absent.

/// Normalize only absolute local DOS spellings returned by process inventory.
/// A harmless `.\` component must not hide a configured running host. Reparse
/// aliases are not guessed; configured paths are resolved separately.
pub fn normalized_image_path(path: &str) -> Option<String> {
    if path.contains('\0') {
        return None;
    }
    let path = path.replace('/', "\\");
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    let bytes = path.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return None;
    }
    let mut parts = Vec::new();
    for part in path[3..].split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            _ if part.contains(':') || part.ends_with(' ') || part.ends_with('.') => return None,
            _ => parts.push(part),
        }
    }
    Some(format!("{}\\{}", &path[..2], parts.join("\\")).to_lowercase())
}

#[cfg(windows)]
mod windows_impl {
    use super::normalized_image_path;
    use std::collections::{HashMap, HashSet};
    use std::sync::{mpsc, Arc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    #[derive(Debug, Clone, Hash, PartialEq, Eq)]
    pub struct ProcessIdentity {
        pub pid: u32,
        pub created: u64,
        pub image: String,
    }

    pub enum Lookup {
        Host(String),
        NoMatch,
        Pending,
    }

    struct Record {
        tool: Option<String>,
        available: bool,
        at: Instant,
    }
    #[derive(Default)]
    struct Results {
        values: HashMap<ProcessIdentity, Record>,
        pending: HashSet<ProcessIdentity>,
    }
    struct Worker {
        send: mpsc::SyncSender<ProcessIdentity>,
        results: Arc<Mutex<Results>>,
    }
    static WORKER: OnceLock<Option<Worker>> = OnceLock::new();
    const CACHE_CAP: usize = 4096;
    const RETRY: Duration = Duration::from_secs(30);

    fn worker() -> Option<&'static Worker> {
        WORKER
            .get_or_init(|| {
                let (send, recv) = mpsc::sync_channel::<ProcessIdentity>(64);
                let results = Arc::new(Mutex::new(Results::default()));
                let output = results.clone();
                std::thread::Builder::new()
                    .name("remote-host-identity".into())
                    .spawn(move || {
                        let mut files = FileCache::default();
                        while let Ok(identity) = recv.recv() {
                            // Stale queued work from exited processes need not touch disk.
                            if !output.lock().is_ok_and(|s| s.pending.contains(&identity)) {
                                continue;
                            }
                            let inspected = inspect(&identity.image, &mut files);
                            let detected_host = inspected.as_ref().is_ok_and(|tool| tool.is_some());
                            if let Ok(mut state) = output.lock() {
                                if state.pending.remove(&identity)
                                    && (state.values.len() < CACHE_CAP
                                        || state.values.contains_key(&identity))
                                {
                                    let available = inspected.is_ok();
                                    state.values.insert(
                                        identity,
                                        Record {
                                            tool: inspected.ok().flatten(),
                                            available,
                                            at: Instant::now(),
                                        },
                                    );
                                }
                            }
                            // Only new positive evidence warrants an early PID
                            // scan. Waking on every ordinary OS image would turn
                            // a bounded batch into a startup enumeration loop.
                            if detected_host {
                                super::super::observation_signal::request_refresh();
                            }
                        }
                    })
                    .ok()?;
                Some(Worker { send, results })
            })
            .as_ref()
    }

    pub fn lookup(identity: &ProcessIdentity, budget: &mut usize) -> Lookup {
        let Some(worker) = worker() else {
            return Lookup::Pending;
        };
        lookup_with_worker(worker, identity, budget)
    }

    fn lookup_with_worker(
        worker: &Worker,
        identity: &ProcessIdentity,
        budget: &mut usize,
    ) -> Lookup {
        // A PID alone cannot bind evidence across reuse.
        if identity.created == 0 {
            return Lookup::Pending;
        }
        let Ok(mut state) = worker.results.lock() else {
            return Lookup::Pending;
        };
        if let Some(record) = state.values.get(identity) {
            if record.available {
                return record
                    .tool
                    .clone()
                    .map(Lookup::Host)
                    .unwrap_or(Lookup::NoMatch);
            }
            if record.at.elapsed() < RETRY {
                return Lookup::Pending;
            }
        }
        if state.pending.contains(identity)
            || *budget == 0
            || (state.values.len() + state.pending.len() >= CACHE_CAP
                && !state.values.contains_key(identity))
        {
            return Lookup::Pending;
        }
        state.pending.insert(identity.clone());
        if worker.send.try_send(identity.clone()).is_err() {
            state.pending.remove(identity);
        } else {
            *budget -= 1;
        }
        Lookup::Pending
    }

    pub fn retain_processes(live: &HashSet<ProcessIdentity>) {
        let Some(Some(worker)) = WORKER.get() else {
            return;
        };
        if let Ok(mut state) = worker.results.lock() {
            state.values.retain(|key, _| live.contains(key));
            state.pending.retain(|key| live.contains(key));
        }
    }

    // A stable handle binds metadata/signature inspection to a file identity.
    // This cache does not authorize reads; all matches increase restrictions.
    #[derive(Clone, Hash, PartialEq, Eq)]
    struct FileStamp {
        volume: u32,
        index: u64,
        size: u64,
        created: u64,
        changed: i64,
        written: u64,
    }
    #[derive(Default)]
    struct FileCache {
        values: HashMap<(String, FileStamp), (Instant, Option<String>)>,
    }

    fn stamp(handle: windows::Win32::Foundation::HANDLE) -> anyhow::Result<FileStamp> {
        use windows::Win32::Storage::FileSystem::*;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        let mut basic = FILE_BASIC_INFO::default();
        unsafe {
            GetFileInformationByHandle(handle, &mut info)?;
            GetFileInformationByHandleEx(
                handle,
                FileBasicInfo,
                &mut basic as *mut _ as *mut _,
                std::mem::size_of_val(&basic) as u32,
            )?;
        }
        Ok(FileStamp {
            volume: info.dwVolumeSerialNumber,
            index: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
            size: ((info.nFileSizeHigh as u64) << 32) | info.nFileSizeLow as u64,
            created: ((info.ftCreationTime.dwHighDateTime as u64) << 32)
                | info.ftCreationTime.dwLowDateTime as u64,
            changed: basic.ChangeTime,
            written: ((info.ftLastWriteTime.dwHighDateTime as u64) << 32)
                | info.ftLastWriteTime.dwLowDateTime as u64,
        })
    }

    fn open_stable(path: &str) -> anyhow::Result<super::super::platform::Handle> {
        use windows::core::PCWSTR;
        use windows::Win32::Foundation::{GENERIC_READ, HANDLE};
        use windows::Win32::Storage::FileSystem::*;
        let path = wide(path);
        // Prevent replacement or in-place writes until all inspection steps
        // finish. Failure is unresolved evidence, never a fabricated no-match.
        Ok(super::super::platform::Handle(unsafe {
            CreateFileW(
                PCWSTR(path.as_ptr()),
                GENERIC_READ.0,
                FILE_SHARE_READ,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                HANDLE::default(),
            )?
        }))
    }

    fn inspect(path: &str, cache: &mut FileCache) -> anyhow::Result<Option<String>> {
        use windows::Win32::Storage::FileSystem::*;
        let held = open_stable(path)?;
        let before = stamp(held.0)?;
        anyhow::ensure!(
            before.size <= 128 * 1024 * 1024,
            "host identity executable exceeds inspection limit"
        );
        let mut final_path = vec![0u16; 32768];
        let n =
            unsafe { GetFinalPathNameByHandleW(held.0, &mut final_path, VOLUME_NAME_DOS) } as usize;
        anyhow::ensure!(
            n > 0 && n < final_path.len(),
            "host identity canonical path unavailable"
        );
        let canonical = normalized_image_path(&String::from_utf16(&final_path[..n])?)
            .ok_or_else(|| anyhow::anyhow!("host identity requires a local executable"))?;
        let key = (canonical.clone(), before.clone());
        if let Some((when, result)) = cache.values.get(&key) {
            if when.elapsed() < Duration::from_secs(300) {
                return Ok(result.clone());
            }
        }
        let candidates = version_fields(&canonical)?;
        let plausible = candidates.iter().any(|(original, product)| {
            crate::netfilter::remote_tools::match_host_image(original).is_some()
                || matches!(
                    product.trim().to_ascii_lowercase().as_str(),
                    "rustdesk"
                        | "anydesk"
                        | "teamviewer"
                        | "teamviewer host"
                        | "teamviewer quicksupport"
                        | "chrome remote desktop host"
                )
        });
        let result = if plausible {
            let publisher = crate::exfil::embedded_authenticode_publisher_offline(&canonical)
                .ok_or_else(|| {
                    anyhow::anyhow!("plausible host identity lacks a verified offline signer")
                })?;
            candidates.iter().find_map(|(original, product)| {
                crate::netfilter::remote_tools::match_verified_host_identity(
                    &publisher, original, product,
                )
                .map(|tool| tool.id.to_string())
            })
        } else {
            None
        };
        // Reopen the canonical spelling to reject a path that changed while
        // the separate version/signature APIs were resolving it.
        let after = open_stable(&canonical)?;
        anyhow::ensure!(
            before == stamp(after.0)? && before == stamp(held.0)?,
            "host identity changed during inspection"
        );
        if cache.values.len() >= 1024 {
            if let Some(oldest) = cache
                .values
                .iter()
                .min_by_key(|(_, (when, _))| *when)
                .map(|(k, _)| k.clone())
            {
                cache.values.remove(&oldest);
            }
        }
        cache.values.insert(key, (Instant::now(), result.clone()));
        Ok(result)
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn version_fields(path: &str) -> anyhow::Result<Vec<(String, String)>> {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::*;
        let path = wide(path);
        let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(path.as_ptr()), None) };
        if size == 0 {
            return Ok(vec![]);
        }
        anyhow::ensure!(
            size <= 1024 * 1024,
            "host version resource exceeds inspection limit"
        );
        let mut bytes = vec![0u8; size as usize];
        unsafe {
            GetFileVersionInfoW(PCWSTR(path.as_ptr()), 0, size, bytes.as_mut_ptr().cast())?;
        }
        let query = |key: &str| -> Option<(*mut std::ffi::c_void, usize)> {
            let key = wide(key);
            let mut ptr = std::ptr::null_mut();
            let mut len = 0;
            if !unsafe {
                VerQueryValueW(
                    bytes.as_ptr().cast(),
                    PCWSTR(key.as_ptr()),
                    &mut ptr,
                    &mut len,
                )
            }
            .as_bool()
                || ptr.is_null()
            {
                return None;
            }
            Some((ptr, len as usize))
        };
        let (translations, len) = match query(r"\VarFileInfo\Translation") {
            Some(value) => value,
            None => return Ok(vec![]),
        };
        anyhow::ensure!(
            len <= 256 && len % 4 == 0,
            "host version translation list malformed"
        );
        // Windows returns pointers into its validated resource buffer. Verify
        // ranges anyway before dereferencing lengths supplied by a PE resource.
        let within = |p: *mut std::ffi::c_void, n: usize| {
            let start = p as usize;
            let base = bytes.as_ptr() as usize;
            start >= base
                && start
                    .checked_add(n)
                    .is_some_and(|end| end <= base + bytes.len())
        };
        anyhow::ensure!(
            within(translations, len),
            "host translation resource out of bounds"
        );
        let mut out = Vec::new();
        for offset in (0..len).step_by(4) {
            let language = unsafe {
                std::ptr::read_unaligned(translations.cast::<u8>().add(offset).cast::<u16>())
            };
            let codepage = unsafe {
                std::ptr::read_unaligned(translations.cast::<u8>().add(offset + 2).cast::<u16>())
            };
            let text = |field| -> String {
                let Some((ptr, chars)) = query(&format!(
                    r"\StringFileInfo\{language:04x}{codepage:04x}\{field}"
                )) else {
                    return String::new();
                };
                if chars == 0 || chars > 1024 || !within(ptr, chars * 2) {
                    return String::new();
                }
                let units: Vec<_> = (0..chars)
                    .map(|i| unsafe {
                        std::ptr::read_unaligned(ptr.cast::<u8>().add(i * 2).cast::<u16>())
                    })
                    .take_while(|c| *c != 0)
                    .collect();
                String::from_utf16(&units).unwrap_or_default()
            };
            out.push((text("OriginalFilename"), text("ProductName")));
        }
        Ok(out)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn identity(created: u64) -> ProcessIdentity {
            ProcessIdentity {
                pid: 71,
                created,
                image: r"c:\tools\custom.exe".into(),
            }
        }

        #[test]
        fn identity_queue_backpressure_and_duplicate_requests_never_block_or_lose_retry() {
            let (send, receiver) = mpsc::sync_channel(1);
            let worker = Worker {
                send,
                results: Arc::new(Mutex::new(Results::default())),
            };
            let mut budget = 4;
            assert!(matches!(
                lookup_with_worker(&worker, &identity(1), &mut budget),
                Lookup::Pending
            ));
            assert_eq!(budget, 3);
            assert!(matches!(
                lookup_with_worker(&worker, &identity(1), &mut budget),
                Lookup::Pending
            ));
            assert_eq!(
                budget, 3,
                "duplicate does not queue or spend another inspection"
            );
            assert!(matches!(
                lookup_with_worker(&worker, &identity(2), &mut budget),
                Lookup::Pending
            ));
            assert_eq!(
                budget, 3,
                "full queue does not consume budget or fabricate a clean result"
            );
            assert!(!worker
                .results
                .lock()
                .unwrap()
                .pending
                .contains(&identity(2)));
            assert_eq!(receiver.try_recv().unwrap(), identity(1));
            assert!(matches!(
                lookup_with_worker(&worker, &identity(2), &mut budget),
                Lookup::Pending
            ));
            assert_eq!(receiver.try_recv().unwrap(), identity(2));
        }

        #[test]
        fn identity_result_cannot_cross_pid_reuse_or_turn_failure_into_no_match() {
            let (send, receiver) = mpsc::sync_channel(1);
            let worker = Worker {
                send,
                results: Arc::new(Mutex::new(Results::default())),
            };
            worker.results.lock().unwrap().values.insert(
                identity(1),
                Record {
                    tool: Some("rustdesk".into()),
                    available: true,
                    at: Instant::now(),
                },
            );
            let mut budget = 0;
            assert!(
                matches!(lookup_with_worker(&worker, &identity(1), &mut budget), Lookup::Host(id) if id == "rustdesk")
            );
            assert!(matches!(
                lookup_with_worker(&worker, &identity(2), &mut budget),
                Lookup::Pending
            ));
            assert!(receiver.try_recv().is_err());
            worker.results.lock().unwrap().values.insert(
                identity(2),
                Record {
                    tool: None,
                    available: false,
                    at: Instant::now() - RETRY - Duration::from_secs(1),
                },
            );
            budget = 1;
            assert!(matches!(
                lookup_with_worker(&worker, &identity(2), &mut budget),
                Lookup::Pending
            ));
            assert_eq!(
                receiver.try_recv().unwrap(),
                identity(2),
                "failed metadata must be retried"
            );
        }
    }
}

#[cfg(windows)]
pub use windows_impl::{lookup, retain_processes, Lookup, ProcessIdentity};

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn configured_host_path_matches_dot_components_without_guessing_devices() {
        assert_eq!(
            normalized_image_path(r"C:\Users\P\AppData\Local\RustDesk\.\rustdesk.exe"),
            normalized_image_path(r"c:\users\p\appdata\local\rustdesk\rustdesk.exe")
        );
        assert_eq!(
            normalized_image_path(r"\\?\C:\Tools\Else\..\Host.exe"),
            Some(r"c:\tools\host.exe".into())
        );
        for path in [
            r"C:host.exe",
            r"\\server\share\host.exe",
            r"C:\..\host.exe",
            r"C:\Tools\host.exe:stream",
            r"C:\Tools\host.exe.",
        ] {
            assert_eq!(normalized_image_path(path), None, "{path}");
        }
    }
}
