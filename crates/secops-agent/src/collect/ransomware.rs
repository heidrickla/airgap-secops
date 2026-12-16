//! The ransomware heuristic: one process rewriting many files with content
//! that looks encrypted, within a short window, inside the watched trees.

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use secops_core::agent::Ransomware;

/// Shannon entropy in bits per byte.
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for b in data {
        counts[*b as usize] += 1;
    }
    let n = data.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = f64::from(*c) / n;
            -p * p.log2()
        })
        .sum()
}

/// Files shorter than this say too little about their entropy.
pub const MIN_SAMPLE: usize = 512;

#[derive(Default)]
pub struct Detector {
    recent: HashMap<i32, VecDeque<(Instant, String)>>,
    fired: HashSet<i32>,
}

impl Detector {
    /// Records one closed-after-write file. Returns the burst's files the
    /// first time a process crosses the threshold; once per process.
    pub fn observe(
        &mut self,
        cfg: &Ransomware,
        pid: i32,
        path: &str,
        head: &[u8],
        now: Instant,
    ) -> Option<Vec<String>> {
        if head.len() < MIN_SAMPLE || entropy(head) < cfg.min_entropy || self.fired.contains(&pid) {
            return None;
        }
        let window = Duration::from_secs(cfg.window_secs.max(1));
        let q = self.recent.entry(pid).or_default();
        while q
            .front()
            .is_some_and(|(t, _)| now.duration_since(*t) > window)
        {
            q.pop_front();
        }
        if !q.iter().any(|(_, p)| p == path) {
            q.push_back((now, path.to_owned()));
        }
        if q.len() >= cfg.min_files.max(2) as usize {
            self.fired.insert(pid);
            let files = q.iter().map(|(_, p)| p.clone()).collect();
            self.recent.remove(&pid);
            return Some(files);
        }
        None
    }

    /// Forgets processes that went quiet, so the maps stay small.
    pub fn sweep(&mut self, cfg: &Ransomware, now: Instant) {
        let window = Duration::from_secs(cfg.window_secs.max(1));
        self.recent.retain(|_, q| {
            q.back()
                .is_some_and(|(t, _)| now.duration_since(*t) <= window)
        });
        if self.fired.len() > 10_000 {
            self.fired.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(n: usize, seed: u64) -> Vec<u8> {
        // xorshift: enough to look encrypted.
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

    #[test]
    fn entropy_tells_text_from_ciphertext() {
        assert!(entropy(b"aaaaaaaa") < 0.01);
        assert!(
            entropy(
                "the quick brown fox jumps over the lazy dog"
                    .repeat(30)
                    .as_bytes()
            ) < 5.0
        );
        assert!(entropy(&random(4096, 7)) > 7.5);
    }

    #[test]
    fn a_burst_of_encrypted_rewrites_by_one_process_fires_once() {
        let cfg = Ransomware {
            min_files: 5,
            window_secs: 10,
            ..Default::default()
        };
        let mut d = Detector::default();
        let t0 = Instant::now();
        let enc = random(4096, 3);
        let text = "quarterly report\n".repeat(100);
        for i in 0..4 {
            assert!(
                d.observe(&cfg, 66, &format!("/home/a/doc{i}.locked"), &enc, t0)
                    .is_none()
            );
            // Plain text and other processes do not count towards pid 66.
            assert!(
                d.observe(&cfg, 66, "/home/a/notes.txt", text.as_bytes(), t0)
                    .is_none()
            );
            assert!(
                d.observe(&cfg, 77, &format!("/home/b/{i}"), &enc, t0)
                    .is_none()
            );
        }
        // The same file again is not a new file.
        assert!(
            d.observe(&cfg, 66, "/home/a/doc0.locked", &enc, t0)
                .is_none()
        );
        let files = d
            .observe(&cfg, 66, "/home/a/doc9.locked", &enc, t0)
            .unwrap();
        assert_eq!(files.len(), 5);
        assert!(
            d.observe(&cfg, 66, "/home/a/docX", &enc, t0).is_none(),
            "once per process"
        );
        // Slow writers stay under the window.
        let later = t0 + Duration::from_secs(30);
        assert!(d.observe(&cfg, 77, "/home/b/late", &enc, later).is_none());
        d.sweep(&cfg, later + Duration::from_secs(60));
        assert!(d.recent.is_empty());
        assert!(
            d.observe(&cfg, 88, "/x", &enc[..100], t0).is_none(),
            "too short to judge"
        );
    }
}
