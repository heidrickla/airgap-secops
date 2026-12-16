//! Host facts for enrollment.

use windows::Win32::System::SystemInformation::{
    ComputerNameDnsFullyQualified, ComputerNameDnsHostname, GetComputerNameExW,
};
use windows::core::PWSTR;

use crate::win::inventory::{Registry, os_info};

fn computer_name(full: bool) -> Option<String> {
    let kind = if full {
        ComputerNameDnsFullyQualified
    } else {
        ComputerNameDnsHostname
    };
    let mut buf = vec![0u16; 256];
    let mut n = buf.len() as u32;
    // SAFETY: the buffer and its length match.
    unsafe { GetComputerNameExW(kind, Some(PWSTR(buf.as_mut_ptr())), &mut n) }.ok()?;
    let s = String::from_utf16_lossy(&buf[..n as usize]);
    (!s.is_empty()).then_some(s)
}

/// `(hostname, machine_id, os, kernel)`, as the Linux agent reports them:
/// the DNS host name, the MachineGuid, the Windows edition and the build.
pub fn host_facts(reg: &dyn Registry) -> (String, String, String, String) {
    let host = computer_name(false)
        .or_else(|| computer_name(true))
        .unwrap_or_else(|| "unknown".into());
    let machine_id = reg
        .value("HKLM\\SOFTWARE\\Microsoft\\Cryptography", "MachineGuid")
        .unwrap_or_default()
        .to_ascii_lowercase()
        .replace('-', "");
    let os = os_info(reg);
    let name = match os.display_version {
        Some(d) => format!("{} {d}", os.name),
        None => os.name,
    };
    (host, machine_id, name, os.build)
}
