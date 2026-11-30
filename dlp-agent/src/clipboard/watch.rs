//! Clipboard change listener (spec §1.1 `watch.rs`).
//!
//! A **message-only** window (`HWND_MESSAGE`) registers with
//! `AddClipboardFormatListener`; Windows then posts `WM_CLIPBOARDUPDATE` to its
//! queue on every clipboard change. We dedup with `GetClipboardSequenceNumber`.
//!
//! CRITICAL (spec §1.1 / DO-NOT): the message pump is `#[cfg(windows)]` and is
//! NEVER reachable from a test — a running pump would hang `cargo test`. The
//! reaction to each update is a closure the caller supplies; the pure decision
//! it calls (`clipboard::inspect`) is what the tests exercise directly. On
//! non-Windows every function here is an inert stub so the crate still builds.
//!
//! NEVER logs clipboard content — only the read bytes flow into the fingerprint
//! math via `formats` (spec §1.3).

use super::formats::{self, ClipboardPayload};

/// Current clipboard sequence number — bumps on every change, including our own
/// clear. Used for dedup/debounce and the enforce loop guard. 0 on non-Windows.
#[cfg(windows)]
pub fn sequence_number() -> u32 {
    use windows::Win32::System::DataExchange::GetClipboardSequenceNumber;
    unsafe { GetClipboardSequenceNumber() }
}

#[cfg(not(windows))]
pub fn sequence_number() -> u32 {
    0
}

/// Pauses between re-reads of a snapshot that could not be read (~0.8 s in all).
const SETTLE_DELAYS_MS: [u64; 6] = [10, 25, 50, 100, 200, 400];

/// Read the snapshot for clipboard sequence `seq`, re-reading while it could
/// not be read. At WM_CLIPBOARDUPDATE time the source app (Explorer's OLE
/// clipboard, Notepad's WinRT one) may still be finishing its publication, and
/// `GetClipboardData` then returns NULL for data that is readable moments later;
/// another listener may also hold the clipboard open. Treating that first NULL
/// as "uninspectable" made `fail_block` clear every such copy, harmless or not.
///
/// The clipboard is closed between attempts so the source can finish. Stops as
/// soon as the read succeeds, or when the sequence moves on (a newer update is
/// queued and will be inspected on its own). A snapshot still unreadable after
/// the last attempt is returned as is, and `fail_block` applies to it.
pub fn read_settled(
    seq: u32,
    mut read: impl FnMut() -> ClipboardPayload,
    mut current_seq: impl FnMut() -> u32,
    mut sleep: impl FnMut(std::time::Duration),
) -> ClipboardPayload {
    let mut payload = read();
    for ms in SETTLE_DELAYS_MS {
        if !payload.has_read_failure() || current_seq() != seq {
            break;
        }
        sleep(std::time::Duration::from_millis(ms));
        if current_seq() != seq {
            break;
        }
        payload = read();
    }
    payload
}

/// Read + classify the current clipboard into a `ClipboardPayload`, preferring
/// the most inspectable format present (files > text > html/rtf > image). A
/// clipboard locked by another process is retried a few times, then reported as
/// an `Uninspected` note rather than spun on (spec §1.4 edge 1). Delayed-render
/// data that comes back NULL is handled gracefully (edge 2).
#[cfg(windows)]
pub fn read_snapshot() -> ClipboardPayload {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::System::DataExchange::{
        CloseClipboard, IsClipboardFormatAvailable, OpenClipboard,
    };

    // Bounded open-with-backoff: never spin on a locked clipboard.
    let mut opened = false;
    for attempt in 0..5u32 {
        if unsafe { OpenClipboard(HWND::default()) }.is_ok() {
            opened = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20 * (attempt as u64 + 1)));
    }
    if !opened {
        return ClipboardPayload::Uninspected("clipboard-locked".into());
    }

    let html_fmt = register_format("HTML Format");
    let rtf_fmt = register_format("Rich Text Format");

    let available = |fmt: u32| -> bool { unsafe { IsClipboardFormatAvailable(fmt) }.is_ok() };

    let mut payloads = Vec::new();
    if available(formats::CF_HDROP) {
        payloads.push(match read_global(formats::CF_HDROP) {
            Some(bytes) => ClipboardPayload::Files(formats::parse_hdrop(&bytes)),
            None => ClipboardPayload::Uninspected("hdrop-unavailable".into()),
        });
    }
    if available(formats::CF_UNICODETEXT) {
        payloads.push(match read_global(formats::CF_UNICODETEXT) {
            Some(bytes) => ClipboardPayload::Text(formats::parse_unicode_text(&bytes)),
            None => ClipboardPayload::Uninspected("text-unavailable".into()),
        });
    }
    for (fmt, html) in [(html_fmt, true), (rtf_fmt, false)] {
        if fmt != 0 && available(fmt) {
            match read_global(fmt) {
                Some(bytes) => {
                    let (visible, raw) = formats::rich_text_views(&bytes, html);
                    payloads.push(ClipboardPayload::Text(visible));
                    // Inspect attributes/encoded payloads as well as visible text.
                    payloads.push(ClipboardPayload::Text(raw));
                }
                None => payloads.push(ClipboardPayload::Uninspected("rich-format-unavailable".into())),
            }
        }
    }
    if available(formats::CF_DIB) || available(formats::CF_BITMAP) || available(formats::CF_DIBV5) {
        payloads.push(ClipboardPayload::Image);
    }
    let payload = ClipboardPayload::Formats(payloads);

    unsafe {
        let _ = CloseClipboard();
    }
    payload
}

#[cfg(not(windows))]
pub fn read_snapshot() -> ClipboardPayload {
    ClipboardPayload::Uninspected("non-windows".into())
}

/// Register (or look up) a named clipboard format. Returns 0 on failure.
#[cfg(windows)]
fn register_format(name: &str) -> u32 {
    use windows::core::PCWSTR;
    use windows::Win32::System::DataExchange::RegisterClipboardFormatW;
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { RegisterClipboardFormatW(PCWSTR(wide.as_ptr())) }
}

/// Copy a global-memory clipboard object for `fmt` into an owned byte vector.
/// Returns None on delayed-render NULL or a failed lock (spec §1.4 edge 2). The
/// clipboard must already be open.
#[cfg(windows)]
fn read_global(fmt: u32) -> Option<Vec<u8>> {
    use windows::Win32::Foundation::HGLOBAL;
    use windows::Win32::System::DataExchange::GetClipboardData;
    use windows::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};

    let handle = unsafe { GetClipboardData(fmt) }.ok()?;
    if handle.is_invalid() {
        return None; // delayed render / not really present
    }
    let hglobal = HGLOBAL(handle.0);
    let size = unsafe { GlobalSize(hglobal) };
    if size == 0 || size > 32 * 1024 * 1024 {
        return None;
    }
    let ptr = unsafe { GlobalLock(hglobal) } as *const u8;
    if ptr.is_null() {
        return None;
    }
    let mut bytes = vec![0u8; size];
    unsafe {
        std::ptr::copy_nonoverlapping(ptr, bytes.as_mut_ptr(), size);
        let _ = GlobalUnlock(hglobal);
    }
    Some(bytes)
}

/// Create a message-only window, register the clipboard listener, and pump
/// messages, invoking `on_update` on each `WM_CLIPBOARDUPDATE`. Blocks until the
/// window is destroyed / the pump ends (operator-manual; never in a test).
///
/// Because `AddClipboardFormatListener` POSTS `WM_CLIPBOARDUPDATE` to the queue,
/// we can handle it directly in the `GetMessage` loop with a `DefWindowProc`
/// class — no custom wndproc/user-data plumbing needed.
#[cfg(windows)]
pub fn run_listener<F>(mut on_update: F) -> anyhow::Result<()>
where
    F: FnMut(),
{
    use anyhow::Context;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HINSTANCE, HWND};
    use windows::Win32::System::DataExchange::AddClipboardFormatListener;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DispatchMessageW, GetMessageW, TranslateMessage, HMENU, HWND_MESSAGE, MSG,
        WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLIPBOARDUPDATE,
    };

    // Use the always-registered built-in "STATIC" window class for the
    // message-only window (no RegisterClassW → no Win32_Graphics_Gdi dependency).
    // AddClipboardFormatListener POSTS WM_CLIPBOARDUPDATE to the thread queue, so
    // the default wndproc is fine — the GetMessage loop below handles the update.
    let class_name: Vec<u16> = "STATIC".encode_utf16().chain(std::iter::once(0)).collect();

    let hwnd: HWND = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR::null(),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            HMENU::default(),
            HINSTANCE::default(),
            None,
        )
    }
    .context("CreateWindowExW(message-only) failed")?;

    unsafe { AddClipboardFormatListener(hwnd) }
        .context("AddClipboardFormatListener failed")?;

    tracing::info!("clipboard listener window created — pumping WM_CLIPBOARDUPDATE");

    // Message pump. GetMessage returns 0 on WM_QUIT, -1 on error.
    let mut msg = MSG::default();
    loop {
        let got = unsafe { GetMessageW(&mut msg, HWND::default(), 0, 0) };
        if got.0 == 0 {
            break; // WM_QUIT
        }
        if got.0 == -1 {
            anyhow::bail!("GetMessageW failed");
        }
        if msg.message == WM_CLIPBOARDUPDATE {
            on_update();
        } else {
            unsafe {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn run_listener<F>(_on_update: F) -> anyhow::Result<()>
where
    F: FnMut(),
{
    anyhow::bail!("clipboard listener is only available on Windows")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::time::Duration;

    fn failed() -> ClipboardPayload {
        ClipboardPayload::Formats(vec![ClipboardPayload::Uninspected("text-unavailable".into())])
    }
    fn text() -> ClipboardPayload {
        ClipboardPayload::Formats(vec![ClipboardPayload::Text("hello".into())])
    }

    /// Feed `reads` in order; returns the settled payload, read count, total sleep.
    fn settle(reads: Vec<ClipboardPayload>, seqs: Vec<u32>) -> (ClipboardPayload, usize, Duration) {
        let reads = RefCell::new(reads.into_iter());
        let count = Cell::new(0);
        let seqs = RefCell::new(seqs.into_iter());
        let slept = Cell::new(Duration::ZERO);
        let out = read_settled(
            7,
            || { count.set(count.get() + 1); reads.borrow_mut().next().unwrap_or_else(failed) },
            || seqs.borrow_mut().next().unwrap_or(7),
            |d| slept.set(slept.get() + d),
        );
        (out, count.get(), slept.get())
    }

    #[test]
    fn readable_snapshot_is_read_once() {
        let (out, reads, slept) = settle(vec![text()], vec![]);
        assert_eq!(out, text());
        assert_eq!((reads, slept), (1, Duration::ZERO));
    }

    #[test]
    fn transient_null_is_re_read_until_it_succeeds() {
        let (out, reads, _) = settle(vec![failed(), failed(), text()], vec![]);
        assert_eq!(out, text(), "the copy is judged on its content, not on the first NULL");
        assert_eq!(reads, 3);
    }

    #[test]
    fn persistent_failure_is_returned_after_the_bounded_budget() {
        let (out, reads, slept) = settle(vec![], vec![]);
        assert!(out.has_read_failure(), "still unreadable → fail_block decides, fail secure");
        assert_eq!(reads, 1 + SETTLE_DELAYS_MS.len());
        assert_eq!(slept, Duration::from_millis(SETTLE_DELAYS_MS.iter().sum()));
    }

    #[test]
    fn a_newer_copy_stops_the_retry() {
        // Sequence moves on while we wait: the queued update inspects the new copy.
        let (out, reads, _) = settle(vec![failed(), text()], vec![7, 8]);
        assert!(out.has_read_failure());
        assert_eq!(reads, 1, "never reads the newer copy under the old sequence");
    }
}
