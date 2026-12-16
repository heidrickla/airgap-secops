//! DNS messages (RFC 1035): header, questions and answers, with name
//! decompression that follows at most 16 pointers, only backwards, so a
//! looping or forward-pointing name is rejected instead of followed.

use crate::decode::{be16, be32};

const MAX_RECORDS: usize = 32;
const MAX_NAME: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub name: String,
    pub rtype: u16,
    pub ttl: u32,
    /// Text form of the record data: an address, a name, or a summary.
    pub data: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub questions: Vec<Question>,
    pub answers: Vec<Answer>,
}

/// Reads a possibly compressed name starting at `pos`; returns it and the
/// offset just past it in the original position.
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    // Each jump must land strictly before the label it came from.
    let mut limit = pos;
    loop {
        let len = *msg.get(pos)?;
        match len & 0xc0 {
            0x00 => {
                if len == 0 {
                    return Some((name, end.unwrap_or(pos + 1)));
                }
                let label = msg.get(pos + 1..pos + 1 + usize::from(len))?;
                if !name.is_empty() {
                    name.push('.');
                }
                for &b in label {
                    // Printable ASCII as is; anything else escaped like dig does.
                    if b.is_ascii_graphic() && b != b'.' && b != b'\\' {
                        name.push(char::from(b.to_ascii_lowercase()));
                    } else {
                        name.push_str(&format!("\\{b:03}"));
                    }
                }
                if name.len() > MAX_NAME * 4 {
                    return None;
                }
                pos += 1 + usize::from(len);
            }
            0xc0 => {
                let target = usize::from(be16(msg, pos)? & 0x3fff);
                jumps += 1;
                if jumps > 16 || target >= limit {
                    return None;
                }
                end.get_or_insert(pos + 2);
                limit = target;
                pos = target;
            }
            _ => return None,
        }
    }
}

pub fn type_name(t: u16) -> String {
    match t {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        10 => "NULL",
        12 => "PTR",
        13 => "HINFO",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        35 => "NAPTR",
        41 => "OPT",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        252 => "AXFR",
        255 => "ANY",
        other => return format!("TYPE{other}"),
    }
    .to_owned()
}

pub fn rcode_name(r: u8) -> String {
    match r {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        other => return format!("RCODE{other}"),
    }
    .to_owned()
}

fn rdata_text(msg: &[u8], rtype: u16, at: usize, len: usize) -> String {
    let Some(d) = msg.get(at..at + len) else {
        return String::new();
    };
    match (rtype, len) {
        (1, 4) => std::net::Ipv4Addr::new(d[0], d[1], d[2], d[3]).to_string(),
        (28, 16) => {
            let b: [u8; 16] = d.try_into().unwrap_or([0; 16]);
            std::net::Ipv6Addr::from(b).to_string()
        }
        (2 | 5 | 12, _) => read_name(msg, at).map(|n| n.0).unwrap_or_default(),
        (15, _) if len > 2 => read_name(msg, at + 2).map(|n| n.0).unwrap_or_default(),
        (16, _) => {
            // Character strings joined; cut so one huge TXT stays small.
            let mut out = String::new();
            let mut p = 0;
            while p < d.len() && out.len() < 256 {
                let l = usize::from(d[p]);
                let s = d.get(p + 1..(p + 1 + l).min(d.len())).unwrap_or(&[]);
                out.push_str(&String::from_utf8_lossy(s));
                p += 1 + l;
            }
            out.chars().take(256).collect()
        }
        _ => format!("{len} bytes"),
    }
}

/// Parses one DNS message; `None` when it is not one.
pub fn parse(msg: &[u8]) -> Option<Message> {
    let id = be16(msg, 0)?;
    let flags = be16(msg, 2)?;
    let qd = usize::from(be16(msg, 4)?);
    let an = usize::from(be16(msg, 6)?);
    // A real message has a question; zero or absurd counts are not DNS.
    if qd == 0 || qd > 8 || an > 512 {
        return None;
    }
    let mut pos = 12;
    let mut questions = Vec::new();
    for _ in 0..qd {
        let (name, next) = read_name(msg, pos)?;
        let qtype = be16(msg, next)?;
        be16(msg, next + 2)?;
        pos = next + 4;
        questions.push(Question { name, qtype });
    }
    let mut answers = Vec::new();
    for _ in 0..an.min(MAX_RECORDS) {
        let Some((name, next)) = read_name(msg, pos) else {
            break;
        };
        let (Some(rtype), Some(ttl), Some(rdlen)) =
            (be16(msg, next), be32(msg, next + 4), be16(msg, next + 8))
        else {
            break;
        };
        let at = next + 10;
        let rdlen = usize::from(rdlen);
        if at + rdlen > msg.len() {
            break;
        }
        answers.push(Answer {
            name,
            rtype,
            ttl,
            data: rdata_text(msg, rtype, at, rdlen),
        });
        pos = at + rdlen;
    }
    Some(Message {
        id,
        response: flags & 0x8000 != 0,
        opcode: ((flags >> 11) & 0x0f) as u8,
        rcode: (flags & 0x000f) as u8,
        questions,
        answers,
    })
}

#[cfg(test)]
pub(crate) mod build {
    /// A query or response for `name` with A answers, uncompressed question and
    /// compressed answer names.
    pub fn message(
        id: u16,
        name: &str,
        qtype: u16,
        response: bool,
        rcode: u8,
        answers: &[[u8; 4]],
    ) -> Vec<u8> {
        let mut v = id.to_be_bytes().to_vec();
        let flags: u16 = if response {
            0x8180 | u16::from(rcode)
        } else {
            0x0100
        };
        v.extend_from_slice(&flags.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes());
        v.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        v.extend_from_slice(&[0, 0, 0, 0]);
        for label in name.split('.') {
            v.push(label.len() as u8);
            v.extend_from_slice(label.as_bytes());
        }
        v.push(0);
        v.extend_from_slice(&qtype.to_be_bytes());
        v.extend_from_slice(&1u16.to_be_bytes());
        for a in answers {
            v.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4]);
            v.extend_from_slice(a);
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_query_and_compressed_answers() {
        let q = parse(&build::message(7, "www.Example.com", 1, false, 0, &[])).unwrap();
        assert!(!q.response);
        assert_eq!(q.questions[0].name, "www.example.com");
        let r = parse(&build::message(
            7,
            "www.example.com",
            1,
            true,
            0,
            &[[93, 184, 216, 34], [1, 2, 3, 4]],
        ))
        .unwrap();
        assert!(r.response);
        assert_eq!(r.answers.len(), 2);
        assert_eq!(r.answers[0].name, "www.example.com");
        assert_eq!(r.answers[0].data, "93.184.216.34");
        assert_eq!(r.answers[0].ttl, 3600);
        assert_eq!(rcode_name(r.rcode), "NOERROR");
        let nx = parse(&build::message(8, "nope.example", 28, true, 3, &[])).unwrap();
        assert_eq!(rcode_name(nx.rcode), "NXDOMAIN");
        assert_eq!(type_name(nx.questions[0].qtype), "AAAA");
    }

    #[test]
    fn pointer_loops_and_forward_pointers_are_rejected() {
        let mut m = build::message(1, "a.b", 1, true, 0, &[]);
        // Make the question name a pointer to itself.
        m[12] = 0xc0;
        m[13] = 12;
        assert!(parse(&m).is_none());
        // Answer name pointing forward past itself is dropped, not followed.
        let mut m = build::message(1, "a.b", 1, true, 0, &[[1, 1, 1, 1]]);
        let ans = m.len() - 16;
        m[ans + 1] = 200;
        assert!(parse(&m).unwrap().answers.is_empty());
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 3000, ..ProptestConfig::default() })]
        #[test]
        fn never_panics(data in prop::collection::vec(any::<u8>(), 0..300)) {
            let _ = parse(&data);
        }

        #[test]
        fn never_panics_on_mutations(at in 0usize..60, byte in any::<u8>()) {
            let mut m = build::message(9, "x.example.org", 16, true, 0, &[[1, 2, 3, 4]]);
            if at < m.len() { m[at] = byte; }
            let _ = parse(&m);
        }
    }
}
