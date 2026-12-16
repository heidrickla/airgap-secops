//! Processes through Toolhelp snapshots, `GetProcessTimes` and
//! `TerminateProcess`, and the agent's own CPU and memory use.

use std::io;

use windows::Win32::Foundation::FILETIME;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, QueryFullProcessImageNameW,
    TerminateProcess,
};
use windows::core::PWSTR;

use super::{Owned, filetime, from_wide};
use crate::win::respond::{LiveProcess, Processes};

fn details(pid: u32) -> (Option<time::OffsetDateTime>, Option<String>) {
    // SAFETY: the handle is closed on drop; buffers are sized for the calls.
    unsafe {
        let Ok(h) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return (None, None);
        };
        let h = Owned(h);
        let (mut c, mut e, mut k, mut u) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        let created = GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u)
            .ok()
            .map(|()| filetime(c));
        let mut buf = vec![0u16; 1024];
        let mut size = buf.len() as u32;
        let exe =
            QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut size)
                .ok()
                .map(|()| String::from_utf16_lossy(&buf[..size as usize]));
        (created, exe)
    }
}

pub struct WinProcesses;

impl Processes for WinProcesses {
    fn get(&self, pid: u32) -> Option<LiveProcess> {
        self.list().into_iter().find(|p| p.pid == pid)
    }

    fn list(&self) -> Vec<LiveProcess> {
        let mut out = Vec::new();
        // SAFETY: the snapshot handle is closed on drop; the entry's size is set as the API requires.
        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return out;
            };
            let snap = Owned(snap);
            let mut e = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut ok = Process32FirstW(snap.0, &mut e).is_ok();
            while ok {
                let pid = e.th32ProcessID;
                let (created, executable) = details(pid);
                out.push(LiveProcess {
                    pid,
                    ppid: e.th32ParentProcessID,
                    name: from_wide(&e.szExeFile),
                    executable,
                    created: created.unwrap_or(time::OffsetDateTime::UNIX_EPOCH),
                });
                ok = Process32NextW(snap.0, &mut e).is_ok();
            }
        }
        out
    }

    fn terminate(&self, pid: u32) -> io::Result<()> {
        // SAFETY: the handle is closed on drop.
        unsafe {
            let h = Owned(
                OpenProcess(PROCESS_TERMINATE, false, pid)
                    .map_err(|e| io::Error::other(e.message()))?,
            );
            TerminateProcess(h.0, 1).map_err(|e| io::Error::other(e.message()))
        }
    }
}

/// The agent's CPU time in 100 ns units and its working set in bytes.
pub fn own_usage() -> (u64, u64) {
    // SAFETY: the pseudo handle needs no closing; the out structs are sized.
    unsafe {
        let h = GetCurrentProcess();
        let (mut c, mut e, mut k, mut u) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        let cpu = if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u).is_ok() {
            let t = |f: FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
            t(k) + t(u)
        } else {
            0
        };
        let mut m = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        let rss = if GetProcessMemoryInfo(h, &mut m, m.cb).is_ok() {
            m.WorkingSetSize as u64
        } else {
            0
        };
        (cpu, rss)
    }
}
