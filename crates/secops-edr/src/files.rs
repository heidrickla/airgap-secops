//! Files agents upload (collected files, triage bundles, pcaps), named by
//! their sha256 so the same file is kept once.

use crate::{EdrError, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FileInfo {
    pub sha256: String,
    pub size: u64,
}

pub struct FileStore {
    dir: PathBuf,
    max_bytes: u64,
}

fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl FileStore {
    pub fn new(dir: PathBuf, max_bytes: u64) -> Self {
        FileStore { dir, max_bytes }
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Writes the bytes under their sha256, through a temporary file and a
    /// rename so a half-written file never has a final name.
    pub fn put(&self, body: &[u8]) -> Result<FileInfo> {
        if body.len() as u64 > self.max_bytes {
            return Err(EdrError::Invalid(format!(
                "the file is {} bytes; the limit is {}",
                body.len(),
                self.max_bytes
            )));
        }
        let sha256 = hex::encode(Sha256::digest(body));
        let path = self.dir.join(&sha256);
        if !path.exists() {
            std::fs::create_dir_all(&self.dir)?;
            let tmp = self
                .dir
                .join(format!(".{}.part", uuid::Uuid::now_v7().simple()));
            {
                let mut f = std::fs::File::create(&tmp)?;
                f.write_all(body)?;
                f.sync_all()?;
            }
            std::fs::rename(&tmp, &path)?;
        }
        Ok(FileInfo {
            sha256,
            size: body.len() as u64,
        })
    }

    /// The path of a stored file, when the name is a sha256 and the file exists.
    pub fn path(&self, sha256: &str) -> Option<PathBuf> {
        if !is_sha256(sha256) {
            return None;
        }
        let p = self.dir.join(sha256);
        p.is_file().then_some(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_named_by_hash_capped_and_not_reachable_by_path_tricks() {
        let dir = tempfile::tempdir().unwrap();
        let fs = FileStore::new(dir.path().join("files"), 10);
        let info = fs.put(b"hello").unwrap();
        assert_eq!(
            info.sha256,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(
            std::fs::read(fs.path(&info.sha256).unwrap()).unwrap(),
            b"hello"
        );
        assert_eq!(
            fs.put(b"hello").unwrap(),
            info,
            "a second copy is the same file"
        );
        assert!(fs.put(b"far too large").is_err());
        assert!(fs.path("../etc/passwd").is_none());
        assert!(fs.path(&"0".repeat(64)).is_none());
        let names: Vec<_> = std::fs::read_dir(dir.path().join("files"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "no temporary file is left behind");
    }
}
