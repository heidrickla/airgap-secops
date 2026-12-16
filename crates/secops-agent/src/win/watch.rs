//! Canary files and the ransomware heuristic on Windows, fed by
//! `ReadDirectoryChangesW` (`win::sys::watch`). That API reports changes,
//! not reads, and not which process made them: a canary fires when it is
//! modified, renamed or deleted, and a ransomware burst is many
//! encrypted-looking rewrites in the watched trees within the window,
//! whatever wrote them. Sysmon's file events (11, 23, 26), when collected,
//! name the process on the server side.

use std::collections::HashMap;
use std::path::Path;
use std::time::{Duration, Instant};

use secops_core::agent::Policy;
use secops_core::{Event, Severity};

use super::ransomware::Detector;

/// What changed, as `FILE_NOTIFY_INFORMATION` says it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    Added,
    Removed,
    Modified,
    RenamedFrom,
    RenamedTo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub path: String,
    pub kind: ChangeKind,
}

/// Decoy content: plausible enough to be opened.
pub const CANARY_TEXT: &str = "# backup credentials - do not share\r\n\
host=backup01.example\r\nuser=svc_backup\r\nkey_file=C:\\ProgramData\\Backup\\svc_backup.key\r\n";

/// The canary and ransomware paths for Windows: the policy's `windows`
/// section, whose paths are Windows paths.
pub fn watched(policy: &Policy) -> (Vec<String>, Vec<String>) {
    let canaries = policy.windows.canary_paths.clone();
    let ransom = if policy.ransomware.enabled {
        policy.windows.ransomware_paths.clone()
    } else {
        Vec::new()
    };
    (canaries, ransom)
}

/// The directories to watch: each ransomware tree, and each canary's folder.
pub fn roots(policy: &Policy) -> Vec<String> {
    let (canaries, ransom) = watched(policy);
    let mut out: Vec<String> = ransom;
    for c in canaries {
        if let Some(parent) = c.rsplit_once('\\').map(|(p, _)| p.to_owned())
            && !out.iter().any(|r| under(&c, r))
            && !out.iter().any(|r| r.eq_ignore_ascii_case(&parent))
        {
            out.push(parent);
        }
    }
    out
}

/// Whether `path` is `root` or inside it, ignoring case and slash style.
pub fn under(path: &str, root: &str) -> bool {
    let p = path.replace('/', "\\").to_ascii_lowercase();
    let r = root.replace('/', "\\").to_ascii_lowercase();
    let r = r.trim_end_matches('\\');
    p == r || p.starts_with(&format!("{r}\\"))
}

/// Creates the canary files that are missing. Returns errors by path.
pub fn plant_canaries(paths: &[String]) -> Vec<String> {
    paths
        .iter()
        .filter(|p| !Path::new(p).exists())
        .filter_map(|p| {
            std::fs::write(p, CANARY_TEXT)
                .err()
                .map(|e| format!("{p}: {e}"))
        })
        .collect()
}

/// Reads the start of a file for the entropy check.
pub trait Sampler {
    fn head(&self, path: &str) -> Option<Vec<u8>>;
}

pub struct FileSampler;

impl Sampler for FileSampler {
    fn head(&self, path: &str) -> Option<Vec<u8>> {
        use std::io::Read;
        let mut buf = vec![0u8; 4096];
        let mut f = std::fs::File::open(path).ok()?;
        let n = f.read(&mut buf).ok()?;
        buf.truncate(n);
        Some(buf)
    }
}

/// The watch's state between changes.
#[derive(Default)]
pub struct Watcher {
    detector: Detector,
    /// No second ransomware alert until this passes.
    quiet_until: Option<Instant>,
    recent: HashMap<String, Instant>,
}

/// The file watch cannot name the writer; the detector counts all writes as one.
const ANY_WRITER: i32 = 0;

impl Watcher {
    pub fn observe(
        &mut self,
        policy: &Policy,
        change: &Change,
        sampler: &dyn Sampler,
        now: Instant,
    ) -> Option<Event> {
        let (canaries, ransom) = watched(policy);
        if canaries
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&change.path))
        {
            if self
                .recent
                .get(&change.path)
                .is_some_and(|t| now.duration_since(*t) < Duration::from_secs(60))
            {
                return None;
            }
            self.recent.insert(change.path.clone(), now);
            let what = match change.kind {
                ChangeKind::Removed => "deleted",
                ChangeKind::RenamedFrom | ChangeKind::RenamedTo => "renamed",
                _ => "modified",
            };
            let mut e = super::detection(
                "canary",
                Severity::High,
                format!("the canary file {} was {what}", change.path),
            );
            e.fields.insert("file.path".into(), change.path.clone());
            e.fields
                .insert("event.action".into(), format!("canary_{what}"));
            return Some(e);
        }
        if !matches!(
            change.kind,
            ChangeKind::Modified | ChangeKind::Added | ChangeKind::RenamedTo
        ) || !ransom.iter().any(|r| under(&change.path, r))
            || self.quiet_until.is_some_and(|t| now < t)
        {
            return None;
        }
        let head = sampler.head(&change.path)?;
        let files =
            self.detector
                .observe(&policy.ransomware, ANY_WRITER, &change.path, &head, now)?;
        // One alert per burst; the detector starts fresh after a quiet spell.
        self.detector = Detector::default();
        self.quiet_until =
            Some(now + Duration::from_secs(policy.ransomware.window_secs.max(1) * 6));
        let mut e = super::detection(
            "ransomware",
            Severity::Critical,
            format!(
                "{} files were rewritten with encrypted-looking content in {} seconds",
                files.len(),
                policy.ransomware.window_secs
            ),
        );
        e.fields.insert("file.path".into(), files[0].clone());
        e.fields.insert("detection.files".into(), files.join("\n"));
        // The Windows file watch does not name the writer, so the agent cannot kill it.
        e.fields.insert("detection.killed".into(), "false".into());
        Some(e)
    }

    pub fn sweep(&mut self, policy: &Policy, now: Instant) {
        self.detector.sweep(&policy.ransomware, now);
        self.recent
            .retain(|_, t| now.duration_since(*t) < Duration::from_secs(60));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(HashMap<String, Vec<u8>>);

    impl Sampler for Fake {
        fn head(&self, path: &str) -> Option<Vec<u8>> {
            self.0.get(path).cloned()
        }
    }

    fn random(n: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x & 0xff) as u8
            })
            .collect()
    }

    fn policy() -> Policy {
        let mut p = Policy::default();
        p.windows.canary_paths = vec!["C:\\Users\\Public\\Documents\\passwords.xlsx".into()];
        p.ransomware.min_files = 5;
        p
    }

    fn change(path: &str, kind: ChangeKind) -> Change {
        Change {
            path: path.into(),
            kind,
        }
    }

    #[test]
    fn a_touched_canary_alerts_once_a_minute() {
        let p = policy();
        let mut w = Watcher::default();
        let t = Instant::now();
        let s = Fake(HashMap::new());
        let c = change(
            "c:\\users\\public\\documents\\PASSWORDS.xlsx",
            ChangeKind::Modified,
        );
        let e = w.observe(&p, &c, &s, t).unwrap();
        assert_eq!(e.get("detection.name").as_deref(), Some("canary"));
        assert_eq!(e.severity, Severity::High);
        assert!(w.observe(&p, &c, &s, t + Duration::from_secs(5)).is_none());
        let d = change(
            "c:\\users\\public\\documents\\PASSWORDS.xlsx",
            ChangeKind::Removed,
        );
        let e = w.observe(&p, &d, &s, t + Duration::from_secs(61)).unwrap();
        assert!(e.message.contains("deleted"));
        assert_eq!(
            roots(&p),
            ["C:\\Users"],
            "the canary's folder is inside a watched tree already"
        );
    }

    #[test]
    fn a_burst_of_encrypted_rewrites_is_ransomware_once() {
        let p = policy();
        let mut w = Watcher::default();
        let t = Instant::now();
        let mut files = HashMap::new();
        for i in 0..12 {
            files.insert(
                format!("C:\\Users\\amy\\Documents\\f{i}.docx.locked"),
                random(4096, i + 7),
            );
        }
        files.insert("C:\\Users\\amy\\notes.txt".into(), b"hello ".repeat(200));
        let s = Fake(files);
        assert!(
            w.observe(
                &p,
                &change("C:\\Users\\amy\\notes.txt", ChangeKind::Modified),
                &s,
                t
            )
            .is_none()
        );
        assert!(
            w.observe(
                &p,
                &change("D:\\Other\\f0.docx.locked", ChangeKind::Modified),
                &s,
                t
            )
            .is_none()
        );
        let mut alerts = Vec::new();
        for i in 0..12 {
            let c = change(
                &format!("C:\\Users\\amy\\Documents\\f{i}.docx.locked"),
                ChangeKind::RenamedTo,
            );
            alerts.extend(w.observe(&p, &c, &s, t + Duration::from_millis(100 * i)));
        }
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].severity, Severity::Critical);
        assert_eq!(alerts[0].get("detection.files").unwrap().lines().count(), 5);
        assert_eq!(alerts[0].get("detection.killed").as_deref(), Some("false"));
    }

    #[test]
    fn canaries_are_planted_where_missing() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.txt").to_string_lossy().into_owned();
        let bad = dir
            .path()
            .join("no/such/b.txt")
            .to_string_lossy()
            .into_owned();
        let errs = plant_canaries(&[a.clone(), bad]);
        assert_eq!(errs.len(), 1);
        assert_eq!(std::fs::read_to_string(&a).unwrap(), CANARY_TEXT);
        assert!(under("C:/Users/x", "c:\\users\\"));
        assert!(!under("C:\\Users2", "C:\\Users"));
    }
}
