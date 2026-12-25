//! Server names for beacons. A client can put any name in its TLS hello, so a name counts
//! as confirmed only when a DNS answer to the same client held the address it connected to.

use std::collections::HashMap;
use std::hash::{BuildHasher, RandomState};

/// Answers remembered at once, 16 bytes each.
const MAX_ANSWERS: usize = 200_000;
/// How long an answer confirms new connections.
const KEEP_SECS: i64 = 86_400;

/// A host name in lower case without the final dot; `None` for anything else, so text from
/// the wire can say nothing but a name in an alert.
pub fn host_name(s: &str) -> Option<String> {
    let n = s.trim_end_matches('.').to_ascii_lowercase();
    let label = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    (n.len() <= 253 && n.contains('.') && n.split('.').all(label)).then_some(n)
}

/// Which addresses DNS gave each client for which name. Only a hash of the three is kept,
/// keyed at random per process so nobody can aim for a collision.
#[derive(Default)]
pub struct Answers {
    last: HashMap<u64, i64>,
    hasher: RandomState,
}

impl Answers {
    pub fn add(&mut self, client: &str, addr: &str, name: &str, t: i64) {
        let k = self.hasher.hash_one((client, addr, name));
        if self.last.len() >= MAX_ANSWERS && !self.last.contains_key(&k) {
            // Forget the tenth least recently seen.
            let mut times: Vec<i64> = self.last.values().copied().collect();
            let (_, &mut cut, _) = times.select_nth_unstable(MAX_ANSWERS / 10);
            self.last.retain(|_, l| *l > cut);
        }
        let l = self.last.entry(k).or_insert(t);
        *l = (*l).max(t);
    }

    pub fn holds(&self, client: &str, addr: &str, name: &str) -> bool {
        self.last
            .contains_key(&self.hasher.hash_one((client, addr, name)))
    }

    pub fn expire(&mut self, now: i64) {
        self.last.retain(|_, l| now - *l < KEEP_SECS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_host_names_pass() {
        assert_eq!(host_name("API.Example.com.").unwrap(), "api.example.com");
        assert_eq!(host_name("a_b.x-y.example").unwrap(), "a_b.x-y.example");
        for bad in [
            "",
            "localhost",
            "a..b",
            "x.example confirmed by DNS",
            "x.example,y",
        ] {
            assert_eq!(host_name(bad), None, "{bad}");
        }
        assert_eq!(host_name(&format!("{}.example", "a".repeat(64))), None);
    }

    #[test]
    fn answers_are_bounded_and_expire() {
        let mut a = Answers::default();
        for i in 0..MAX_ANSWERS + 5 {
            a.add(
                "10.0.0.5",
                "203.0.113.9",
                &format!("n{i}.example"),
                i as i64,
            );
        }
        assert!(a.last.len() <= MAX_ANSWERS);
        assert!(!a.holds("10.0.0.5", "203.0.113.9", "n0.example"));
        let newest = format!("n{}.example", MAX_ANSWERS + 4);
        assert!(a.holds("10.0.0.5", "203.0.113.9", &newest));
        a.expire((MAX_ANSWERS + 4) as i64 + KEEP_SECS);
        assert!(a.last.is_empty());
    }
}
