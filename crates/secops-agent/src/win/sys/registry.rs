//! Read-only registry access for inventory and triage.

use windows::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
    REG_MULTI_SZ, REG_QWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegEnumKeyExW, RegEnumValueW,
    RegOpenKeyExW,
};
use windows::core::{PCWSTR, PWSTR};

use super::{from_wide, wide};
use crate::win::inventory::Registry;

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: owned key, closed once.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

fn open(path: &str) -> Option<Key> {
    let (root, rest) = path.split_once('\\').unwrap_or((path, ""));
    let root = match root.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKU" | "HKEY_USERS" => HKEY_USERS,
        _ => return None,
    };
    let w = wide(rest);
    let mut k = HKEY::default();
    // SAFETY: the out key is closed by `Key`.
    let r = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(w.as_ptr()),
            Some(0),
            KEY_READ | KEY_WOW64_64KEY,
            &mut k,
        )
    };
    (r == ERROR_SUCCESS).then_some(Key(k))
}

/// A value's bytes as text, by its registry type.
fn decode(ty: u32, data: &[u8]) -> String {
    let words = || -> Vec<u16> {
        data.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect()
    };
    match REG_VALUE_TYPE(ty) {
        REG_SZ | REG_EXPAND_SZ => from_wide(&words()),
        REG_MULTI_SZ => words()
            .split(|c| *c == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect::<Vec<_>>()
            .join("\n"),
        REG_DWORD if data.len() >= 4 => {
            u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string()
        }
        REG_QWORD if data.len() >= 8 => {
            u64::from_le_bytes(data[..8].try_into().unwrap_or_default()).to_string()
        }
        _ => hex::encode(data),
    }
}

pub struct WinRegistry;

impl Registry for WinRegistry {
    fn subkeys(&self, path: &str) -> Vec<String> {
        let Some(k) = open(path) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut buf = vec![0u16; 512];
        for i in 0.. {
            let mut len = buf.len() as u32;
            // SAFETY: the name buffer and its length match.
            let r = unsafe {
                RegEnumKeyExW(
                    k.0,
                    i,
                    Some(PWSTR(buf.as_mut_ptr())),
                    &mut len,
                    None,
                    None,
                    None,
                    None,
                )
            };
            if r != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        out
    }

    fn value(&self, path: &str, name: &str) -> Option<String> {
        self.values(path)
            .into_iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v)
    }

    fn values(&self, path: &str) -> Vec<(String, String)> {
        let Some(k) = open(path) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut name = vec![0u16; 16_384];
        let mut data = vec![0u8; 4096];
        let mut i = 0;
        loop {
            let mut nlen = name.len() as u32;
            let mut dlen = data.len() as u32;
            let mut ty = 0u32;
            // SAFETY: buffers and lengths match; a too-small data buffer is grown and the value read again.
            let r = unsafe {
                RegEnumValueW(
                    k.0,
                    i,
                    Some(PWSTR(name.as_mut_ptr())),
                    &mut nlen,
                    None,
                    Some(&mut ty),
                    Some(data.as_mut_ptr()),
                    Some(&mut dlen),
                )
            };
            if r == ERROR_MORE_DATA {
                data = vec![0u8; dlen as usize + 2];
                continue;
            }
            if r != ERROR_SUCCESS {
                break;
            }
            out.push((
                String::from_utf16_lossy(&name[..nlen as usize]),
                decode(ty, &data[..dlen as usize]),
            ));
            i += 1;
        }
        out
    }
}
