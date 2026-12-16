//! DNS name helpers for the tunneling and new-domain analytics: the
//! registered domain (with a short list of multi-label public suffixes, not
//! the full Public Suffix List) and the Shannon entropy of the part before it.

/// Second-level labels under which registrations sit one level deeper, for
/// the country codes where that is the norm. Partial by design.
const MULTI_LABEL: &[&str] = &[
    "ac.jp", "ac.uk", "co.id", "co.il", "co.in", "co.jp", "co.kr", "co.nz", "co.th", "co.uk",
    "co.za", "com.ar", "com.au", "com.br", "com.cn", "com.co", "com.hk", "com.mx", "com.my",
    "com.ph", "com.pl", "com.sg", "com.tr", "com.tw", "com.ua", "com.vn", "edu.au", "gov.au",
    "gov.uk", "ltd.uk", "me.uk", "ne.jp", "net.au", "net.br", "net.cn", "net.nz", "or.jp",
    "org.au", "org.br", "org.nz", "org.uk", "plc.uk", "gc.ca", "qc.ca", "on.ca",
];

/// Names that never leave the site or are reverse lookups; not judged.
pub fn is_local(name: &str) -> bool {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    !n.contains('.')
        || [
            ".local",
            ".lan",
            ".home",
            ".internal",
            ".localdomain",
            ".home.arpa",
            ".in-addr.arpa",
            ".ip6.arpa",
        ]
        .iter()
        .any(|s| n.ends_with(s))
}

/// The registered domain of `name`: `a.b.example.co.uk` gives `example.co.uk`.
pub fn registered_domain(name: &str) -> String {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = n.split('.').filter(|l| !l.is_empty()).collect();
    let k = labels.len();
    if k <= 2 {
        return labels.join(".");
    }
    let last_two = format!("{}.{}", labels[k - 2], labels[k - 1]);
    let take = if MULTI_LABEL.contains(&last_two.as_str()) {
        3
    } else {
        2
    };
    labels[k - take.min(k)..].join(".")
}

/// The labels before the registered domain.
pub fn subdomain<'a>(name: &'a str, registered: &str) -> &'a str {
    let n = name.trim_end_matches('.');
    if n.len() > registered.len() && n.is_char_boundary(n.len() - registered.len()) {
        n[..n.len() - registered.len()].trim_end_matches('.')
    } else {
        ""
    }
}

/// Shannon entropy in bits per character of the text, dots excluded.
pub fn entropy(s: &str) -> f64 {
    let mut counts = [0u32; 256];
    let mut n = 0u32;
    for b in s.bytes().filter(|b| *b != b'.') {
        counts[usize::from(b.to_ascii_lowercase())] += 1;
        n += 1;
    }
    if n == 0 {
        return 0.0;
    }
    let n = f64::from(n);
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|&c| {
            let p = f64::from(c) / n;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registered_domains() {
        assert_eq!(registered_domain("www.example.com."), "example.com");
        assert_eq!(registered_domain("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(registered_domain("example.com"), "example.com");
        assert_eq!(registered_domain("x.y.z.github.io"), "github.io");
        assert_eq!(subdomain("a.b.example.com", "example.com"), "a.b");
        assert_eq!(subdomain("example.com", "example.com"), "");
        assert!(is_local("printer.local") && is_local("nas") && is_local("4.3.2.1.in-addr.arpa"));
        assert!(!is_local("example.com"));
    }

    #[test]
    fn entropy_separates_words_from_encoded_data() {
        assert!(entropy("www") < 1.0);
        assert!(entropy("mail") < 2.1);
        assert!(entropy("4a6f686e20446f6520736563726574206b6579") > 3.0);
        assert!(entropy("dGhpcyBpcyBleGZpbHRyYXRlZCBkYXRhIQ") > 3.5);
        assert_eq!(entropy(""), 0.0);
    }
}
