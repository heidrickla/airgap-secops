//! `ReadDirectoryChangesW` on each watched tree, one thread per tree,
//! feeding `win::watch`.

use std::sync::mpsc::Sender;

use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED,
    FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
    FILE_NOTIFY_CHANGE_SIZE, FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, ReadDirectoryChangesW,
};
use windows::core::PCWSTR;

use super::{Owned, wide};
use crate::win::watch::{Change, ChangeKind};

/// Watches `root` until the receiver goes away. Returns an error only when
/// the folder cannot be opened.
pub fn watch(root: String, tx: Sender<Change>) -> std::io::Result<()> {
    let w = wide(&root);
    // SAFETY: the directory handle is closed on drop; the buffer is u32
    // aligned as FILE_NOTIFY_INFORMATION needs and records are read within
    // the bytes the call returned.
    unsafe {
        let h = Owned(
            CreateFileW(
                PCWSTR(w.as_ptr()),
                FILE_LIST_DIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
            .map_err(|e| std::io::Error::other(format!("{root}: {}", e.message())))?,
        );
        let mut buf = vec![0u32; 16 * 1024];
        loop {
            let mut got = 0u32;
            if ReadDirectoryChangesW(
                h.0,
                buf.as_mut_ptr().cast(),
                (buf.len() * 4) as u32,
                true,
                FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_LAST_WRITE
                    | FILE_NOTIFY_CHANGE_SIZE,
                Some(&mut got),
                None,
                None,
            )
            .is_err()
            {
                return Ok(());
            }
            // Zero bytes: the buffer overflowed and the changes are lost; carry on.
            let base = buf.as_ptr().cast::<u8>();
            let mut off = 0usize;
            while got > 0 && off < got as usize {
                let info = &*(base.add(off).cast::<FILE_NOTIFY_INFORMATION>());
                let len = info.FileNameLength as usize / 2;
                let name = std::slice::from_raw_parts(info.FileName.as_ptr(), len);
                let kind = match info.Action {
                    FILE_ACTION_ADDED => Some(ChangeKind::Added),
                    FILE_ACTION_REMOVED => Some(ChangeKind::Removed),
                    FILE_ACTION_MODIFIED => Some(ChangeKind::Modified),
                    FILE_ACTION_RENAMED_OLD_NAME => Some(ChangeKind::RenamedFrom),
                    FILE_ACTION_RENAMED_NEW_NAME => Some(ChangeKind::RenamedTo),
                    _ => None,
                };
                if let Some(kind) = kind {
                    let path = format!(
                        "{}\\{}",
                        root.trim_end_matches('\\'),
                        String::from_utf16_lossy(name)
                    );
                    if tx.send(Change { path, kind }).is_err() {
                        return Ok(());
                    }
                }
                if info.NextEntryOffset == 0 {
                    break;
                }
                off += info.NextEntryOffset as usize;
            }
        }
    }
}
