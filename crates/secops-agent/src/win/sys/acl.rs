//! The state folder's ACL: SYSTEM and Administrators only, not inherited
//! from `C:\ProgramData`, passed on to everything inside.

use std::io;
use std::path::Path;

use windows::Win32::Foundation::{ERROR_SUCCESS, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows::core::{BOOL, PCWSTR};

use super::wide;

/// Owned by Administrators; full control for SYSTEM and Administrators, inherited by files and
/// folders inside, nothing inherited from above. The owner matters because any user may make
/// a folder in `C:\ProgramData` first, and an owner can change the rights again.
pub const SDDL: &str = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

pub fn restrict(path: &Path) -> io::Result<()> {
    let sddl = wide(SDDL);
    let target = wide(&path.to_string_lossy());
    // SAFETY: the descriptor is freed with LocalFree; the DACL points into it
    // and is used before that.
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| io::Error::other(e.message()))?;
        let mut present = BOOL::default();
        let mut defaulted = BOOL::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut owner = PSID::default();
        let r = GetSecurityDescriptorOwner(sd, &mut owner, &mut defaulted)
            .and_then(|()| GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted))
            .map_err(|e| io::Error::other(e.message()))
            .and_then(|()| {
                let rc = SetNamedSecurityInfoW(
                    PCWSTR(target.as_ptr()),
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION
                        | DACL_SECURITY_INFORMATION
                        | PROTECTED_DACL_SECURITY_INFORMATION,
                    Some(owner),
                    None,
                    Some(dacl),
                    None,
                );
                if rc == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(rc.0 as i32))
                }
            });
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        r
    }
}
