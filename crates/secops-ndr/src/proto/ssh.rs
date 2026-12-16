//! SSH version banners and the cleartext KEXINIT of each side, with HASSH and
//! HASSH-server (Salesforce): md5 over the key exchange, cipher, MAC and
//! compression lists the client offers, or the server offers back.

use crate::decode::be32;
use crate::stream::Stream;
use md5::{Digest as _, Md5};

/// Lists of one KEXINIT, in protocol order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KexInit {
    pub kex: String,
    pub host_key: String,
    pub enc_c2s: String,
    pub enc_s2c: String,
    pub mac_c2s: String,
    pub mac_s2c: String,
    pub comp_c2s: String,
    pub comp_s2c: String,
}

#[derive(Debug, Default)]
pub struct SshParser {
    pub banner: [Option<String>; 2],
    pub kex: [Option<KexInit>; 2],
    stop: [bool; 2],
}

pub fn looks_like_ssh(p: &[u8]) -> bool {
    p.starts_with(b"SSH-")
}

pub fn parse_kexinit(payload: &[u8]) -> Option<KexInit> {
    // Message number 20, a 16-byte cookie, then ten name-lists.
    if *payload.first()? != 20 {
        return None;
    }
    let mut at = 17;
    let mut lists = Vec::with_capacity(10);
    for _ in 0..10 {
        let n = be32(payload, at)? as usize;
        let s = payload.get(at + 4..at + 4 + n.min(4096))?;
        if n > 4096 {
            return None;
        }
        lists.push(String::from_utf8_lossy(s).into_owned());
        at += 4 + n;
    }
    let mut it = lists.into_iter();
    let mut next = || it.next().unwrap_or_default();
    Some(KexInit {
        kex: next(),
        host_key: next(),
        enc_c2s: next(),
        enc_s2c: next(),
        mac_c2s: next(),
        mac_s2c: next(),
        comp_c2s: next(),
        comp_s2c: next(),
    })
}

fn md5_hex(s: &str) -> String {
    hex::encode(Md5::digest(s.as_bytes()))
}

pub fn hassh(k: &KexInit) -> String {
    md5_hex(&format!(
        "{};{};{};{}",
        k.kex, k.enc_c2s, k.mac_c2s, k.comp_c2s
    ))
}

pub fn hassh_server(k: &KexInit) -> String {
    md5_hex(&format!(
        "{};{};{};{}",
        k.kex, k.enc_s2c, k.mac_s2c, k.comp_s2c
    ))
}

impl SshParser {
    pub fn done(&self) -> bool {
        self.stop[0] && self.stop[1]
    }

    pub fn on_data(&mut self, dir: usize, s: &mut Stream) {
        if s.broken {
            self.stop[dir] = true;
        }
        while !self.stop[dir] {
            if self.banner[dir].is_none() {
                let Some(nl) = s.pending.iter().position(|&b| b == b'\n') else {
                    if s.pending.len() > 1024 {
                        self.stop[dir] = true;
                    }
                    return;
                };
                let line = String::from_utf8_lossy(&s.pending[..nl])
                    .trim_end_matches('\r')
                    .chars()
                    .take(255)
                    .collect::<String>();
                s.consume(nl as u64 + 1);
                // Servers may print other lines before their version line.
                if line.starts_with("SSH-") {
                    self.banner[dir] = Some(line);
                }
                continue;
            }
            // Binary packet: length, padding length, payload.
            let Some(len) = be32(&s.pending, 0) else {
                return;
            };
            let len = len as usize;
            if !(5..=35_000).contains(&len) {
                self.stop[dir] = true;
                return;
            }
            if s.pending.len() < 4 + len {
                return;
            }
            let pad = usize::from(s.pending[4]);
            let payload = s
                .pending
                .get(5..(4 + len).saturating_sub(pad))
                .unwrap_or(&[]);
            self.kex[dir] = parse_kexinit(payload);
            // The first packet is KEXINIT; everything after it is key exchange
            // and then encrypted.
            self.stop[dir] = true;
            s.consume(4 + len as u64);
        }
    }
}

#[cfg(test)]
pub(crate) mod build {
    pub fn kexinit_packet(lists: [&str; 10]) -> Vec<u8> {
        let mut payload = vec![20];
        payload.extend_from_slice(&[0x11; 16]);
        for l in lists {
            payload.extend_from_slice(&(l.len() as u32).to_be_bytes());
            payload.extend_from_slice(l.as_bytes());
        }
        payload.extend_from_slice(&[0, 0, 0, 0, 0]);
        let pad = 4u8;
        let len = (payload.len() + 1 + usize::from(pad)) as u32;
        let mut v = len.to_be_bytes().to_vec();
        v.push(pad);
        v.extend_from_slice(&payload);
        v.extend_from_slice(&[0; 4]);
        v
    }

    pub const CLIENT: [&str; 10] = [
        "curve25519-sha256,ext-info-c",
        "ssh-ed25519",
        "chacha20-poly1305@openssh.com,aes128-ctr",
        "chacha20-poly1305@openssh.com,aes256-ctr",
        "umac-64-etm@openssh.com,hmac-sha2-256",
        "hmac-sha2-512",
        "none,zlib@openssh.com",
        "none",
        "",
        "",
    ];
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn banners_and_hassh() {
        let mut p = SshParser::default();
        let mut c = Stream::new(65536);
        let mut data = b"SSH-2.0-OpenSSH_9.6\r\n".to_vec();
        data.extend(build::kexinit_packet(build::CLIENT));
        c.push(0, &data);
        p.on_data(0, &mut c);
        assert_eq!(p.banner[0].as_deref(), Some("SSH-2.0-OpenSSH_9.6"));
        let k = p.kex[0].as_ref().unwrap();
        assert_eq!(
            hassh(k),
            md5_hex(
                "curve25519-sha256,ext-info-c;chacha20-poly1305@openssh.com,aes128-ctr;umac-64-etm@openssh.com,hmac-sha2-256;none,zlib@openssh.com"
            )
        );
        assert_eq!(
            hassh_server(k),
            md5_hex(
                "curve25519-sha256,ext-info-c;chacha20-poly1305@openssh.com,aes256-ctr;hmac-sha2-512;none"
            )
        );
        let mut s = Stream::new(65536);
        s.push(0, b"Welcome\r\nSSH-2.0-dropbear\r\n");
        p.on_data(1, &mut s);
        assert_eq!(p.banner[1].as_deref(), Some("SSH-2.0-dropbear"));
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 3000, ..ProptestConfig::default() })]
        #[test]
        fn never_panics(data in prop::collection::vec(any::<u8>(), 0..300)) {
            let _ = parse_kexinit(&data);
            let mut p = SshParser::default();
            let mut s = Stream::new(65536);
            let mut d = b"SSH-2.0-x\n".to_vec();
            d.extend_from_slice(&data);
            s.push(0, &d);
            p.on_data(0, &mut s);
        }
    }
}
