//! The Win32 side of the Windows agent: each module implements one of the
//! platform-neutral traits in `win` with the system's API. Built only on
//! Windows.

pub mod acl;
pub mod evt;
pub mod host;
pub mod process;
pub mod registry;
pub mod service;
pub mod watch;

/// A string as a nul-terminated UTF-16 buffer.
pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// UTF-16 up to the first nul, as a string.
pub fn from_wide(w: &[u16]) -> String {
    let n = w.iter().position(|c| *c == 0).unwrap_or(w.len());
    String::from_utf16_lossy(&w[..n])
}

/// A `FILETIME` (100 ns since 1601) as a time.
pub fn filetime(ft: windows::Win32::Foundation::FILETIME) -> time::OffsetDateTime {
    let ticks = (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime);
    // 1601-01-01 to 1970-01-01 in 100 ns ticks.
    const EPOCH_DIFF: i128 = 116_444_736_000_000_000;
    let nanos = (i128::from(ticks) - EPOCH_DIFF) * 100;
    time::OffsetDateTime::from_unix_timestamp_nanos(nanos)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
}

/// Closes a handle when dropped.
pub struct Owned(pub windows::Win32::Foundation::HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: the handle is owned here and closed once.
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}
