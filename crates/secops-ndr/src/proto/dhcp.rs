//! DHCPv4 (RFC 2131 and 2132): the client MAC, the address handed out, and
//! the host name and vendor class a client announces.

use crate::decode::{Mac, be32};
use std::net::Ipv4Addr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcp {
    pub op: u8,
    pub xid: u32,
    pub message_type: Option<u8>,
    pub client_mac: Mac,
    pub your_ip: Ipv4Addr,
    pub requested_ip: Option<Ipv4Addr>,
    pub hostname: Option<String>,
    pub vendor_class: Option<String>,
}

pub fn message_type_name(t: u8) -> &'static str {
    match t {
        1 => "DISCOVER",
        2 => "OFFER",
        3 => "REQUEST",
        4 => "DECLINE",
        5 => "ACK",
        6 => "NAK",
        7 => "RELEASE",
        8 => "INFORM",
        _ => "OTHER",
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b)
        .trim_end_matches('\0')
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect()
}

pub fn parse(p: &[u8]) -> Option<Dhcp> {
    let op = *p.first()?;
    // Ethernet hardware addresses only, and the magic cookie must be there.
    if !matches!(op, 1 | 2) || *p.get(1)? != 1 || *p.get(2)? != 6 {
        return None;
    }
    if p.get(236..240)? != [99, 130, 83, 99] {
        return None;
    }
    let ip = |at: usize| -> Option<Ipv4Addr> {
        Some(Ipv4Addr::from(
            <[u8; 4]>::try_from(p.get(at..at + 4)?).ok()?,
        ))
    };
    let mut d = Dhcp {
        op,
        xid: be32(p, 4)?,
        message_type: None,
        client_mac: p.get(28..34)?.try_into().ok()?,
        your_ip: ip(16)?,
        requested_ip: None,
        hostname: None,
        vendor_class: None,
    };
    let mut at = 240;
    while let Some(&code) = p.get(at) {
        match code {
            0 => {
                at += 1;
                continue;
            }
            255 => break,
            _ => {}
        }
        let len = usize::from(*p.get(at + 1)?);
        let Some(v) = p.get(at + 2..at + 2 + len) else {
            break;
        };
        match code {
            53 if len == 1 => d.message_type = Some(v[0]),
            12 => d.hostname = Some(text(v)).filter(|s| !s.is_empty()),
            60 => d.vendor_class = Some(text(v)).filter(|s| !s.is_empty()),
            50 if len == 4 => d.requested_ip = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            _ => {}
        }
        at += 2 + len;
    }
    Some(d)
}

#[cfg(test)]
pub(crate) mod build {
    pub fn message(
        op: u8,
        msg_type: u8,
        mac: [u8; 6],
        yiaddr: [u8; 4],
        hostname: Option<&str>,
        vendor: Option<&str>,
    ) -> Vec<u8> {
        let mut v = vec![0u8; 240];
        v[0] = op;
        v[1] = 1;
        v[2] = 6;
        v[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        v[16..20].copy_from_slice(&yiaddr);
        v[28..34].copy_from_slice(&mac);
        v[236..240].copy_from_slice(&[99, 130, 83, 99]);
        v.extend_from_slice(&[53, 1, msg_type]);
        if let Some(h) = hostname {
            v.push(12);
            v.push(h.len() as u8);
            v.extend_from_slice(h.as_bytes());
        }
        if let Some(h) = vendor {
            v.push(60);
            v.push(h.len() as u8);
            v.extend_from_slice(h.as_bytes());
        }
        v.push(255);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_request_and_ack() {
        let mac = [0x3c, 0x22, 0xfb, 1, 2, 3];
        let d = parse(&build::message(
            1,
            3,
            mac,
            [0; 4],
            Some("laptop"),
            Some("MSFT 5.0"),
        ))
        .unwrap();
        assert_eq!(d.message_type, Some(3));
        assert_eq!(d.client_mac, mac);
        assert_eq!(d.hostname.as_deref(), Some("laptop"));
        assert_eq!(d.vendor_class.as_deref(), Some("MSFT 5.0"));
        let a = parse(&build::message(2, 5, mac, [10, 0, 0, 23], None, None)).unwrap();
        assert_eq!(message_type_name(a.message_type.unwrap()), "ACK");
        assert_eq!(a.your_ip, Ipv4Addr::new(10, 0, 0, 23));
        assert!(parse(b"not dhcp").is_none());
    }

    proptest! {
        #[test]
        fn never_panics(tail in prop::collection::vec(any::<u8>(), 0..200)) {
            let mut m = build::message(1, 1, [2, 0, 0, 0, 0, 1], [0; 4], None, None);
            m.truncate(240);
            m.extend_from_slice(&tail);
            let _ = parse(&m);
        }
    }
}
