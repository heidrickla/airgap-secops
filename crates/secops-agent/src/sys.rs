//! Thin wrappers over the Linux calls the collectors use: poll, inotify and
//! fanotify. Event records are parsed by pure functions tested on bytes.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Waits up to `timeout_ms` for `fd` to become readable.
pub fn readable(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid pollfd.
    let rc = unsafe { libc::poll(&mut p, 1, timeout_ms) };
    match rc {
        r if r < 0 => {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(e)
            }
        }
        0 => Ok(false),
        _ => Ok(true),
    }
}

fn cpath(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::other("path has a NUL byte"))
}

fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for writes of its length.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::WouldBlock {
            Ok(0)
        } else {
            Err(e)
        };
    }
    Ok(n as usize)
}

/// One `inotify_event`.
#[derive(Debug, Clone, PartialEq)]
pub struct InotifyEvent {
    pub wd: i32,
    pub mask: u32,
    pub cookie: u32,
    pub name: String,
}

pub fn parse_inotify(buf: &[u8]) -> Vec<InotifyEvent> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 16 <= buf.len() {
        let word = |o: usize| u32::from_ne_bytes(buf[at + o..at + o + 4].try_into().unwrap());
        let len = word(12) as usize;
        let Some(raw) = buf.get(at + 16..at + 16 + len) else {
            break;
        };
        let name_end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
        out.push(InotifyEvent {
            wd: word(0) as i32,
            mask: word(4),
            cookie: word(8),
            name: String::from_utf8_lossy(&raw[..name_end]).into_owned(),
        });
        at += 16 + len;
    }
    out
}

pub struct Inotify {
    fd: OwnedFd,
}

impl Inotify {
    pub fn new() -> io::Result<Inotify> {
        // SAFETY: plain syscall; result checked.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor we own.
        Ok(Inotify {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    pub fn add_watch(&self, path: &Path, mask: u32) -> io::Result<i32> {
        let c = cpath(path)?;
        // SAFETY: c is a valid C string.
        let wd = unsafe { libc::inotify_add_watch(self.fd.as_raw_fd(), c.as_ptr(), mask) };
        if wd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(wd)
    }

    pub fn rm_watch(&self, wd: i32) {
        // SAFETY: removing an unknown wd only returns EINVAL.
        unsafe { libc::inotify_rm_watch(self.fd.as_raw_fd(), wd) };
    }

    pub fn read(&self, buf: &mut [u8], timeout_ms: i32) -> io::Result<Vec<InotifyEvent>> {
        if !readable(self.fd.as_raw_fd(), timeout_ms)? {
            return Ok(Vec::new());
        }
        let n = read_fd(self.fd.as_raw_fd(), buf)?;
        Ok(parse_inotify(&buf[..n]))
    }
}

pub const FAN_ACCESS: u64 = 0x1;
pub const FAN_MODIFY: u64 = 0x2;
pub const FAN_CLOSE_WRITE: u64 = 0x8;
pub const FAN_OPEN: u64 = 0x20;
const FAN_CLASS_NOTIF: u32 = 0;
const FAN_CLOEXEC: u32 = 0x1;
const FAN_NONBLOCK: u32 = 0x2;
const FAN_MARK_ADD: u32 = 0x1;
const FAN_MARK_MOUNT: u32 = 0x10;
const FAN_MARK_FLUSH: u32 = 0x80;
const FAN_METADATA_VERSION: u8 = 3;
const FAN_NOFD: i32 = -1;

/// One `fanotify_event_metadata`. The descriptor is owned and closes on drop.
#[derive(Debug)]
pub struct FanEvent {
    pub mask: u64,
    pub fd: Option<OwnedFd>,
    pub pid: i32,
}

/// Parses fanotify records; each record's descriptor becomes owned here, so
/// none leaks even when the caller ignores the event.
pub fn parse_fanotify(buf: &[u8]) -> Vec<FanEvent> {
    let mut out = Vec::new();
    let mut at = 0;
    while at + 24 <= buf.len() {
        let rec = &buf[at..];
        let len = u32::from_ne_bytes(rec[0..4].try_into().unwrap()) as usize;
        if len < 24 || at + len > buf.len() {
            break;
        }
        let version = rec[4];
        let mask = u64::from_ne_bytes(rec[8..16].try_into().unwrap());
        let fd = i32::from_ne_bytes(rec[16..20].try_into().unwrap());
        let pid = i32::from_ne_bytes(rec[20..24].try_into().unwrap());
        let fd = (fd >= 0 && fd != FAN_NOFD).then(|| {
            // SAFETY: the kernel opened this descriptor for us.
            unsafe { OwnedFd::from_raw_fd(fd) }
        });
        if version == FAN_METADATA_VERSION {
            out.push(FanEvent { mask, fd, pid });
        }
        at += len;
    }
    out
}

pub struct Fanotify {
    fd: OwnedFd,
}

impl Fanotify {
    /// Needs CAP_SYS_ADMIN.
    pub fn new() -> io::Result<Fanotify> {
        let flags = libc::O_RDONLY | libc::O_LARGEFILE | libc::O_CLOEXEC | libc::O_NOATIME;
        // SAFETY: plain syscall; result checked.
        let fd = unsafe {
            libc::fanotify_init(FAN_CLASS_NOTIF | FAN_CLOEXEC | FAN_NONBLOCK, flags as u32)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor we own.
        Ok(Fanotify {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    fn mark(&self, flags: u32, mask: u64, path: &Path) -> io::Result<()> {
        let c = cpath(path)?;
        // SAFETY: c is a valid C string; AT_FDCWD with an absolute path.
        let rc = unsafe {
            libc::fanotify_mark(self.fd.as_raw_fd(), flags, mask, libc::AT_FDCWD, c.as_ptr())
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn mark_file(&self, path: &Path, mask: u64) -> io::Result<()> {
        self.mark(FAN_MARK_ADD, mask, path)
    }

    /// Marks the whole mount `path` lives on.
    pub fn mark_mount(&self, path: &Path, mask: u64) -> io::Result<()> {
        self.mark(FAN_MARK_ADD | FAN_MARK_MOUNT, mask, path)
    }

    pub fn clear(&self) {
        let _ = self.mark(FAN_MARK_FLUSH, 0, Path::new("/"));
        let _ = self.mark(FAN_MARK_FLUSH | FAN_MARK_MOUNT, 0, Path::new("/"));
    }

    pub fn read(&self, buf: &mut [u8], timeout_ms: i32) -> io::Result<Vec<FanEvent>> {
        if !readable(self.fd.as_raw_fd(), timeout_ms)? {
            return Ok(Vec::new());
        }
        let n = read_fd(self.fd.as_raw_fd(), buf)?;
        Ok(parse_fanotify(&buf[..n]))
    }
}

/// The path an open descriptor refers to.
pub fn fd_path(fd: &OwnedFd) -> Option<String> {
    std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// Reads up to `max` bytes from the start of an open file without moving
/// anyone's offset.
pub fn pread_head(fd: &OwnedFd, max: usize) -> Vec<u8> {
    let mut buf = vec![0u8; max];
    // SAFETY: buf is valid for writes of its length.
    let n = unsafe { libc::pread(fd.as_raw_fd(), buf.as_mut_ptr().cast(), max, 0) };
    buf.truncate(usize::try_from(n).unwrap_or(0));
    buf
}

/// Sends SIGKILL.
pub fn kill(pid: u32) -> io::Result<()> {
    let pid = i32::try_from(pid).map_err(|_| io::Error::other("pid out of range"))?;
    // SAFETY: kill(2) with a positive pid and a valid signal.
    if unsafe { libc::kill(pid, libc::SIGKILL) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inotify_record(wd: i32, mask: u32, cookie: u32, name: &str) -> Vec<u8> {
        let mut padded = name.as_bytes().to_vec();
        if !name.is_empty() {
            padded.push(0);
            while !padded.len().is_multiple_of(16) {
                padded.push(0);
            }
        }
        let mut b = Vec::new();
        b.extend_from_slice(&wd.to_ne_bytes());
        b.extend_from_slice(&mask.to_ne_bytes());
        b.extend_from_slice(&cookie.to_ne_bytes());
        b.extend_from_slice(&(padded.len() as u32).to_ne_bytes());
        b.extend_from_slice(&padded);
        b
    }

    #[test]
    fn inotify_records_parse_with_and_without_names() {
        let mut buf = inotify_record(1, libc::IN_CREATE, 0, "evil.service");
        buf.extend(inotify_record(2, libc::IN_CLOSE_WRITE, 0, ""));
        buf.extend(inotify_record(1, libc::IN_MOVED_TO, 77, "x"));
        let ev = parse_inotify(&buf);
        assert_eq!(ev.len(), 3);
        assert_eq!(ev[0].name, "evil.service");
        assert_eq!((ev[1].wd, ev[1].name.as_str()), (2, ""));
        assert_eq!(ev[2].cookie, 77);
        assert_eq!(
            parse_inotify(&buf[..20]).len(),
            0,
            "a cut record is dropped"
        );
    }

    #[test]
    fn fanotify_records_parse_and_own_their_descriptors() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let f = std::fs::File::open(file.path()).unwrap();
        let raw = std::os::fd::IntoRawFd::into_raw_fd(f);
        let mut rec = Vec::new();
        rec.extend_from_slice(&24u32.to_ne_bytes());
        rec.push(FAN_METADATA_VERSION);
        rec.push(0);
        rec.extend_from_slice(&24u16.to_ne_bytes());
        rec.extend_from_slice(&(FAN_OPEN | FAN_CLOSE_WRITE).to_ne_bytes());
        rec.extend_from_slice(&raw.to_ne_bytes());
        rec.extend_from_slice(&4242i32.to_ne_bytes());
        let ev = parse_fanotify(&rec);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].pid, 4242);
        assert_eq!(ev[0].mask, FAN_OPEN | FAN_CLOSE_WRITE);
        let fd = ev[0].fd.as_ref().unwrap();
        assert_eq!(
            fd_path(fd).unwrap(),
            file.path().canonicalize().unwrap().to_string_lossy()
        );
        std::fs::write(file.path(), b"abc").unwrap();
        assert_eq!(pread_head(fd, 2), b"ab");
    }
}
