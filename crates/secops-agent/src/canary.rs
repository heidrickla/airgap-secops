//! Canary files: decoys the policy names, created when missing and watched for any use.

use std::path::Path;

#[cfg(not(windows))]
pub const TEXT: &str = "# backup credentials - do not share\n\
host=backup01.example\nuser=svc_backup\nkey_file=/root/.backup/svc_backup.key\n";
#[cfg(windows)]
pub const TEXT: &str = "# backup credentials - do not share\r\n\
host=backup01.example\r\nuser=svc_backup\r\nkey_file=C:\\ProgramData\\Backup\\svc_backup.key\r\n";

/// Creates the files that are missing. Returns errors by path.
pub fn plant(paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .filter(|p| !Path::new(p).exists())
        .filter_map(|p| std::fs::write(p, TEXT).err().map(|e| format!("{p}: {e}")))
        .collect()
}

/// Removes those that still hold what [`plant`] wrote; a file someone changed stays.
pub fn take_back(paths: &[String]) {
    for p in paths {
        if std::fs::read(p).is_ok_and(|b| b == TEXT.as_bytes()) {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decoy_goes_with_the_agent_and_a_changed_one_stays() {
        let d = tempfile::tempdir().unwrap();
        let paths: Vec<String> = ["a.txt", "b.txt"]
            .iter()
            .map(|n| d.path().join(n).to_string_lossy().into_owned())
            .collect();
        assert!(plant(&paths).is_empty());
        std::fs::write(&paths[1], "mine").unwrap();
        take_back(&paths);
        assert!(!Path::new(&paths[0]).exists());
        assert_eq!(std::fs::read_to_string(&paths[1]).unwrap(), "mine");
    }
}
