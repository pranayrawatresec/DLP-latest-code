// rwcache-probe -- proves the read-deny verdict cache survives a file being held
// open read/write by its owner (SQLite, logs, an editor), and still refuses to
// trust a file that a process has really mapped writable.
//
//   rwcache-probe hold   <path> <secs>   open READ|WRITE, buffered-read it all, keep open
//   rwcache-probe map    <path> <secs>   open READ|WRITE + writable file mapping view, keep open
//   rwcache-probe reads  <path> <count>  (untrusted) open+read+close <count> times, time each
//
// Run `hold` (or `map`) in one window, then `reads` from C:\Users\Public (unsigned,
// so read-deny classes it untrusted). Expected with the section_sync.h fix:
//   hold + reads -> only open #1 is slow / scanned; the rest are ~0-1 ms and the
//                   agent log has ONE "kguard scan decide" line for the file.
//   map  + reads -> every open is scanned (a real mapped writer: no caching).
// Before the fix, `hold` behaved like `map`.
//
// Build (no dependencies, no cargo): rustc -O rwcache-probe.rs -o rwcache-probe.exe
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::time::{Duration, Instant};

type Handle = isize;
#[link(name = "kernel32")]
extern "system" {
    fn CreateFileW(name: *const u16, access: u32, share: u32, sa: *const core::ffi::c_void,
                   disposition: u32, flags: u32, template: Handle) -> Handle;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut core::ffi::c_void) -> i32;
    fn CloseHandle(h: Handle) -> i32;
    fn GetLastError() -> u32;
    fn CreateFileMappingW(h: Handle, sa: *const core::ffi::c_void, protect: u32, hi: u32, lo: u32,
                          name: *const u16) -> Handle;
    fn MapViewOfFile(h: Handle, access: u32, hi: u32, lo: u32, bytes: usize) -> *mut u8;
    fn UnmapViewOfFile(base: *const u8) -> i32;
}

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const SHARE_ALL: u32 = 0x7;
const OPEN_EXISTING: u32 = 3;
const NORMAL: u32 = 0x80;
const INVALID: Handle = -1;
const PAGE_READWRITE: u32 = 0x04;
const FILE_MAP_WRITE: u32 = 0x0002;

fn wide(s: &str) -> Vec<u16> { OsStr::new(s).encode_wide().chain(Some(0)).collect() }

fn open(path: &str, access: u32) -> Result<Handle, u32> {
    let name = wide(path);
    let h = unsafe { CreateFileW(name.as_ptr(), access, SHARE_ALL, std::ptr::null(), OPEN_EXISTING, NORMAL, 0) };
    if h == INVALID { Err(unsafe { GetLastError() }) } else { Ok(h) }
}

/// Reads until EOF (or the first `limit` bytes); returns bytes read or the error.
fn read_all(h: Handle, limit: u64) -> Result<u64, u32> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    while total < limit {
        let mut got = 0u32;
        if unsafe { ReadFile(h, buf.as_mut_ptr(), buf.len() as u32, &mut got, std::ptr::null_mut()) } == 0 {
            return Err(unsafe { GetLastError() });
        }
        if got == 0 { break; }
        total += got as u64;
    }
    Ok(total)
}

fn hold(path: &str, secs: u64, map: bool) {
    let h = match open(path, GENERIC_READ | GENERIC_WRITE) {
        Ok(h) => h,
        Err(e) => { println!("HOLD-OPEN-FAILED error={e}"); std::process::exit(2) }
    };
    match read_all(h, u64::MAX) {
        Ok(n) => println!("held read/write, buffered-read {n} bytes"),
        Err(e) => println!("held read/write, buffered read failed error={e}"),
    }
    let mut section = 0;
    let mut view = std::ptr::null_mut();
    if map {
        section = unsafe { CreateFileMappingW(h, std::ptr::null(), PAGE_READWRITE, 0, 0, std::ptr::null()) };
        if section != 0 { view = unsafe { MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0) }; }
        println!("writable mapping: section={} view={}", section != 0, !view.is_null());
    }
    println!("holding for {secs}s ...");
    std::thread::sleep(Duration::from_secs(secs));
    unsafe {
        if !view.is_null() { UnmapViewOfFile(view); }
        if section != 0 { CloseHandle(section); }
        CloseHandle(h);
    }
}

fn reads(path: &str, count: u32) {
    // Let the agent's ~2 s untrusted-PID push flag this process first.
    std::thread::sleep(Duration::from_secs(11));
    let mut slow = 0;
    for i in 1..=count {
        let start = Instant::now();
        let outcome = match open(path, GENERIC_READ) {
            Ok(h) => { let r = read_all(h, 4096); unsafe { CloseHandle(h); } r.map(|_| "read").unwrap_or("READ-DENIED") }
            Err(_) => "OPEN-DENIED",
        };
        let ms = start.elapsed().as_secs_f64() * 1000.0;
        if ms >= 5.0 { slow += 1; }
        println!("open {i:>3}: {outcome} {ms:8.1} ms");
        std::thread::sleep(Duration::from_millis(200));
    }
    println!("SUMMARY slow_opens(>=5ms)={slow} of {count}");
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let n = |i: usize, d: u64| a.get(i).and_then(|s| s.parse().ok()).unwrap_or(d);
    match (a.get(1).map(String::as_str), a.get(2)) {
        (Some("hold"), Some(p)) => hold(p, n(3, 600), false),
        (Some("map"), Some(p)) => hold(p, n(3, 600), true),
        (Some("reads"), Some(p)) => reads(p, n(3, 20) as u32),
        _ => { eprintln!("usage: rwcache-probe <hold|map|reads> <path> [secs|count]"); std::process::exit(1) }
    }
}
