//! TLS handshakes seen in the clear: ClientHello, ServerHello and the server's
//! Certificate (TLS 1.2 and earlier; TLS 1.3 encrypts it), with JA3, JA3S,
//! JA4 and JA4S fingerprints. Records are reassembled from the stream and
//! handshake messages across records, up to a byte cap.
//!
//! JA4 follows the FoxIO specification (BSD 3-Clause); JA4S is under the
//! FoxIO License, which allows this internal use.

use crate::decode::be16;
use crate::stream::Stream;
use md5::{Digest as _, Md5};
use sha2::Sha256;

/// Handshake bytes kept per direction; certificate chains fit well inside.
pub const MAX_HANDSHAKE: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClientHello {
    pub version: u16,
    pub ciphers: Vec<u16>,
    pub extensions: Vec<u16>,
    pub server_name: Option<String>,
    pub alpn: Vec<String>,
    pub groups: Vec<u16>,
    pub point_formats: Vec<u8>,
    pub sig_algs: Vec<u16>,
    pub supported_versions: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerHello {
    pub version: u16,
    pub cipher: u16,
    pub extensions: Vec<u16>,
    pub selected_version: Option<u16>,
    pub alpn: Option<String>,
}

#[derive(Debug, Default)]
pub struct TlsParser {
    hs: [Vec<u8>; 2],
    pub client: Option<ClientHello>,
    pub server: Option<ServerHello>,
    /// The leaf certificate, DER.
    pub certificate: Option<Vec<u8>>,
    encrypted: [bool; 2],
    pub done: bool,
}

pub fn is_grease(v: u16) -> bool {
    v & 0x0f0f == 0x0a0a && v >> 8 == v & 0xff
}

/// Whether a payload starts with a TLS handshake record.
pub fn looks_like_tls(p: &[u8]) -> bool {
    p.len() >= 6 && p[0] == 22 && p[1] == 3 && p[2] <= 4 && matches!(p[5], 1 | 2)
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Reader { b, at: 0 }
    }
    fn u8(&mut self) -> Option<u8> {
        let v = *self.b.get(self.at)?;
        self.at += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let v = be16(self.b, self.at)?;
        self.at += 2;
        Some(v)
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let v = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(v)
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u8()?);
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }
    fn done(&self) -> bool {
        self.at >= self.b.len()
    }
}

fn u16s(b: &[u8]) -> Vec<u16> {
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes(*c))
        .collect()
}

fn alpn_list(b: &[u8]) -> Vec<String> {
    let mut r = Reader::new(b);
    let Some(list) = r.vec16() else {
        return Vec::new();
    };
    let mut r = Reader::new(list);
    let mut out = Vec::new();
    while let Some(p) = r.vec8() {
        out.push(String::from_utf8_lossy(p).chars().take(64).collect());
        if out.len() >= 16 {
            break;
        }
    }
    out
}

pub fn parse_client_hello(body: &[u8]) -> Option<ClientHello> {
    let mut r = Reader::new(body);
    let mut ch = ClientHello {
        version: r.u16()?,
        ..ClientHello::default()
    };
    r.take(32)?;
    r.vec8()?;
    ch.ciphers = u16s(r.vec16()?);
    r.vec8()?;
    if r.done() {
        return Some(ch);
    }
    let mut ex = Reader::new(r.vec16()?);
    while !ex.done() {
        let ty = ex.u16()?;
        let data = ex.vec16()?;
        ch.extensions.push(ty);
        match ty {
            0 => {
                let mut s = Reader::new(data);
                let list = s.vec16()?;
                let mut s = Reader::new(list);
                if s.u8()? == 0 {
                    let name = s.vec16()?;
                    ch.server_name = Some(
                        String::from_utf8_lossy(name)
                            .to_ascii_lowercase()
                            .chars()
                            .take(255)
                            .collect(),
                    );
                }
            }
            10 => ch.groups = u16s(Reader::new(data).vec16().unwrap_or(&[])),
            11 => ch.point_formats = Reader::new(data).vec8().unwrap_or(&[]).to_vec(),
            13 => ch.sig_algs = u16s(Reader::new(data).vec16().unwrap_or(&[])),
            16 => ch.alpn = alpn_list(data),
            43 => ch.supported_versions = u16s(Reader::new(data).vec8().unwrap_or(&[])),
            _ => {}
        }
        if ch.extensions.len() > 128 {
            break;
        }
    }
    Some(ch)
}

pub fn parse_server_hello(body: &[u8]) -> Option<ServerHello> {
    let mut r = Reader::new(body);
    let mut sh = ServerHello {
        version: r.u16()?,
        ..ServerHello::default()
    };
    r.take(32)?;
    r.vec8()?;
    sh.cipher = r.u16()?;
    r.u8()?;
    if r.done() {
        return Some(sh);
    }
    let mut ex = Reader::new(r.vec16()?);
    while !ex.done() {
        let ty = ex.u16()?;
        let data = ex.vec16()?;
        sh.extensions.push(ty);
        match ty {
            43 => sh.selected_version = be16(data, 0),
            16 => sh.alpn = alpn_list(data).into_iter().next(),
            _ => {}
        }
        if sh.extensions.len() > 128 {
            break;
        }
    }
    Some(sh)
}

fn join_dec<T: ToString>(v: impl Iterator<Item = T>) -> String {
    v.map(|x| x.to_string()).collect::<Vec<_>>().join("-")
}

fn md5_hex(s: &str) -> String {
    hex::encode(Md5::digest(s.as_bytes()))
}

fn sha12(s: &str) -> String {
    if s.is_empty() {
        return "000000000000".into();
    }
    let mut h = hex::encode(Sha256::digest(s.as_bytes()));
    h.truncate(12);
    h
}

fn no_grease(v: &[u16]) -> impl Iterator<Item = u16> + '_ {
    v.iter().copied().filter(|x| !is_grease(*x))
}

/// The JA3 string before hashing.
pub fn ja3_string(c: &ClientHello) -> String {
    format!(
        "{},{},{},{},{}",
        c.version,
        join_dec(no_grease(&c.ciphers)),
        join_dec(no_grease(&c.extensions)),
        join_dec(no_grease(&c.groups)),
        join_dec(c.point_formats.iter())
    )
}

pub fn ja3(c: &ClientHello) -> String {
    md5_hex(&ja3_string(c))
}

pub fn ja3s(s: &ServerHello) -> String {
    md5_hex(&format!(
        "{},{},{}",
        s.version,
        s.cipher,
        join_dec(s.extensions.iter())
    ))
}

fn ja4_version(v: u16) -> &'static str {
    match v {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

fn alpn_chars(alpn: Option<&str>) -> String {
    let Some(a) = alpn.filter(|a| !a.is_empty()) else {
        return "00".into();
    };
    let (first, last) = (a.chars().next(), a.chars().last());
    match (first, last) {
        (Some(f), Some(l)) if f.is_ascii_alphanumeric() && l.is_ascii_alphanumeric() => {
            format!("{f}{l}")
        }
        _ => {
            let h = hex::encode(a.as_bytes());
            format!("{}{}", &h[..1], &h[h.len() - 1..])
        }
    }
}

fn hex4(v: impl Iterator<Item = u16>) -> Vec<String> {
    v.map(|x| format!("{x:04x}")).collect()
}

/// JA4 for a TCP ClientHello.
pub fn ja4(c: &ClientHello) -> String {
    let version = no_grease(&c.supported_versions).max().unwrap_or(c.version);
    let ciphers: Vec<u16> = no_grease(&c.ciphers).collect();
    let exts: Vec<u16> = no_grease(&c.extensions).collect();
    let a = format!(
        "t{}{}{:02}{:02}{}",
        ja4_version(version),
        if c.server_name.is_some() { 'd' } else { 'i' },
        ciphers.len().min(99),
        exts.len().min(99),
        alpn_chars(c.alpn.first().map(String::as_str))
    );
    let mut cs = hex4(ciphers.iter().copied());
    cs.sort();
    let mut es = hex4(exts.iter().copied().filter(|e| *e != 0 && *e != 0x10));
    es.sort();
    let sigs = hex4(no_grease(&c.sig_algs));
    let c_part = if es.is_empty() && sigs.is_empty() {
        String::new()
    } else if sigs.is_empty() {
        es.join(",")
    } else {
        format!("{}_{}", es.join(","), sigs.join(","))
    };
    format!("{a}_{}_{}", sha12(&cs.join(",")), sha12(&c_part))
}

/// JA4S for a TCP ServerHello.
pub fn ja4s(s: &ServerHello) -> String {
    let version = s.selected_version.unwrap_or(s.version);
    format!(
        "t{}{:02}{}_{:04x}_{}",
        ja4_version(version),
        s.extensions.len().min(99),
        alpn_chars(s.alpn.as_deref()),
        s.cipher,
        sha12(&hex4(s.extensions.iter().copied()).join(","))
    )
}

/// `1.2` style text for a protocol version number.
pub fn version_text(v: u16) -> String {
    match v {
        0x0304 => "1.3".into(),
        0x0303 => "1.2".into(),
        0x0302 => "1.1".into(),
        0x0301 => "1.0".into(),
        0x0300 => "ssl3".into(),
        other => format!("0x{other:04x}"),
    }
}

pub fn cipher_name(c: u16) -> String {
    match c {
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0xc02b => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xc02c => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xc02f => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xc030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xcca8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xcca9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xc013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xc014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0x009c => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009d => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0x002f => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x000a => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        other => return format!("0x{other:04x}"),
    }
    .to_owned()
}

impl TlsParser {
    /// Reads whole records from `dir` (0 client, 1 server) and the handshake
    /// messages they carry.
    pub fn on_data(&mut self, dir: usize, s: &mut Stream) {
        if s.broken {
            self.done = true;
        }
        while !self.done {
            let p = &s.pending;
            if p.len() < 5 {
                return;
            }
            let (ty, len) = (p[0], usize::from(be16(p, 3).unwrap_or(0)));
            if p[1] != 3 || len > 18_432 {
                self.done = true;
                return;
            }
            if p.len() < 5 + len {
                return;
            }
            match ty {
                22 if !self.encrypted[dir] => {
                    if self.hs[dir].len() + len > MAX_HANDSHAKE {
                        self.done = true;
                        return;
                    }
                    let frag = p[5..5 + len].to_vec();
                    self.hs[dir].extend_from_slice(&frag);
                    self.handshake(dir);
                }
                20 | 23 => self.encrypted[dir] = true,
                21 | 22 | 24 => {}
                _ => self.done = true,
            }
            s.consume(5 + len as u64);
            if self.encrypted == [true, true] {
                self.done = true;
            }
        }
    }

    fn handshake(&mut self, dir: usize) {
        loop {
            let b = &self.hs[dir];
            if b.len() < 4 {
                return;
            }
            let len = (usize::from(b[1]) << 16) | (usize::from(b[2]) << 8) | usize::from(b[3]);
            if b.len() < 4 + len {
                return;
            }
            let msg: Vec<u8> = b[4..4 + len].to_vec();
            let ty = b[0];
            self.hs[dir].drain(..4 + len);
            match (dir, ty) {
                (0, 1) if self.client.is_none() => self.client = parse_client_hello(&msg),
                (1, 2) if self.server.is_none() => {
                    self.server = parse_server_hello(&msg);
                    // Everything after a TLS 1.3 ServerHello is encrypted.
                    if self
                        .server
                        .as_ref()
                        .is_some_and(|s| s.selected_version == Some(0x0304))
                    {
                        self.done = true;
                    }
                }
                (1, 11) => {
                    let mut r = Reader::new(&msg);
                    let leaf = r
                        .take(3)
                        .and_then(|_| r.take(3))
                        .map(|l| {
                            (usize::from(l[0]) << 16) | (usize::from(l[1]) << 8) | usize::from(l[2])
                        })
                        .and_then(|n| r.take(n));
                    self.certificate = leaf.map(<[u8]>::to_vec);
                    self.done = true;
                }
                (1, 14) => self.done = true,
                _ => {}
            }
            if self.done {
                return;
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod build {
    //! ClientHello and ServerHello records for tests.

    fn ext(ty: u16, data: &[u8]) -> Vec<u8> {
        let mut v = ty.to_be_bytes().to_vec();
        v.extend_from_slice(&(data.len() as u16).to_be_bytes());
        v.extend_from_slice(data);
        v
    }

    fn list16(items: &[u16]) -> Vec<u8> {
        let mut v = ((items.len() * 2) as u16).to_be_bytes().to_vec();
        for i in items {
            v.extend_from_slice(&i.to_be_bytes());
        }
        v
    }

    pub fn record(hs_type: u8, body: &[u8]) -> Vec<u8> {
        let mut hs = vec![hs_type, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend_from_slice(body);
        let mut r = vec![22, 3, 1];
        r.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        r.extend_from_slice(&hs);
        r
    }

    /// The ClientHello from the JA4 specification's example, with GREASE added.
    pub fn client_hello(sni: Option<&str>) -> Vec<u8> {
        let ciphers = [
            0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013,
            0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
        ];
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.push(0);
        body.extend_from_slice(&list16(&ciphers));
        body.extend_from_slice(&[1, 0]);
        let mut exts = Vec::new();
        exts.extend(ext(0x1a1a, &[]));
        if let Some(name) = sni {
            let mut d = ((name.len() + 3) as u16).to_be_bytes().to_vec();
            d.push(0);
            d.extend_from_slice(&(name.len() as u16).to_be_bytes());
            d.extend_from_slice(name.as_bytes());
            exts.extend(ext(0, &d));
        }
        for t in [
            0x0017u16, 0xff01, 0x0005, 0x0012, 0x0023, 0x001b, 0x4469, 0x002d, 0x0033, 0x0015,
        ] {
            exts.extend(ext(t, &[]));
        }
        exts.extend(ext(0x000a, &list16(&[0x2a2a, 0x001d, 0x0017, 0x0018])));
        exts.extend(ext(0x000b, &[1, 0]));
        exts.extend(ext(
            0x000d,
            &list16(&[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            ]),
        ));
        exts.extend(ext(0x0010, &[0, 3, 2, b'h', b'2']));
        exts.extend(ext(0x002b, &[4, 0x3a, 0x3a, 3, 4]));
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        record(1, &body)
    }

    pub fn server_hello(tls13: bool) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[9; 32]);
        body.push(0);
        body.extend_from_slice(&(if tls13 { 0x1301u16 } else { 0xc02fu16 }).to_be_bytes());
        body.push(0);
        let mut exts = Vec::new();
        if tls13 {
            exts.extend(ext(0x002b, &[3, 4]));
            exts.extend(ext(0x0033, &[0, 0]));
        } else {
            exts.extend(ext(0xff01, &[0]));
            exts.extend(ext(
                0x0010,
                &[0, 9, 8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1'],
            ));
        }
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        record(2, &body)
    }

    pub fn certificate(der: &[u8]) -> Vec<u8> {
        let n = der.len();
        let mut body = vec![((n + 3) >> 16) as u8, ((n + 3) >> 8) as u8, (n + 3) as u8];
        body.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]);
        body.extend_from_slice(der);
        record(11, &body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn hello(bytes: &[u8]) -> ClientHello {
        parse_client_hello(&bytes[9..]).unwrap()
    }

    #[test]
    fn ja4_matches_the_foxio_example() {
        let c = hello(&build::client_hello(Some("example.com")));
        assert_eq!(c.server_name.as_deref(), Some("example.com"));
        assert_eq!(ja4(&c), "t13d1516h2_8daaf6152771_e5627efa2ab1");
        let c = hello(&build::client_hello(None));
        assert!(ja4(&c).starts_with("t13i1515h2_8daaf6152771_"));
    }

    #[test]
    fn ja3_drops_grease_and_keeps_order() {
        let c = hello(&build::client_hello(Some("a.b")));
        let s = ja3_string(&c);
        assert!(s.starts_with("771,4865-4866-4867-49195-"), "{s}");
        assert!(s.ends_with(",29-23-24,0"), "{s}");
        assert!(!s.contains("2570"));
        assert_eq!(ja3(&c).len(), 32);
    }

    #[test]
    fn server_hello_fingerprints() {
        let s = parse_server_hello(&build::server_hello(true)[9..]).unwrap();
        assert_eq!(s.selected_version, Some(0x0304));
        assert_eq!(ja4s(&s), format!("t130200_1301_{}", sha12("002b,0033")));
        let s = parse_server_hello(&build::server_hello(false)[9..]).unwrap();
        assert_eq!(s.alpn.as_deref(), Some("http/1.1"));
        assert!(ja4s(&s).starts_with("t1202h1_c02f_"));
        assert_eq!(ja3s(&s).len(), 32);
    }

    #[test]
    fn parser_follows_records_split_across_segments() {
        let mut p = TlsParser::default();
        let mut c = Stream::new(MAX_HANDSHAKE);
        let ch = build::client_hello(Some("split.example"));
        c.push(0, &ch[..20]);
        p.on_data(0, &mut c);
        assert!(p.client.is_none());
        c.push(20, &ch[20..]);
        p.on_data(0, &mut c);
        assert_eq!(
            p.client.as_ref().unwrap().server_name.as_deref(),
            Some("split.example")
        );
        let mut s = Stream::new(MAX_HANDSHAKE);
        let mut srv = build::server_hello(false);
        srv.extend(build::certificate(b"not really der"));
        s.push(0, &srv);
        p.on_data(1, &mut s);
        assert!(p.done);
        assert_eq!(p.certificate.as_deref(), Some(&b"not really der"[..]));
    }

    #[test]
    fn grease_values() {
        assert!(is_grease(0x0a0a) && is_grease(0xfafa));
        assert!(!is_grease(0x0a1a) && !is_grease(0x1301));
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 3000, ..ProptestConfig::default() })]
        #[test]
        fn never_panics(data in prop::collection::vec(any::<u8>(), 0..400)) {
            if let Some(c) = parse_client_hello(&data) { let _ = (ja3(&c), ja4(&c)); }
            if let Some(s) = parse_server_hello(&data) { let _ = (ja3s(&s), ja4s(&s)); }
            let mut p = TlsParser::default();
            let mut st = Stream::new(MAX_HANDSHAKE);
            let mut rec = vec![22, 3, 1, (data.len() >> 8) as u8, data.len() as u8];
            rec.extend_from_slice(&data);
            st.push(0, &rec);
            p.on_data(0, &mut st);
            p.on_data(1, &mut st);
        }

        #[test]
        fn never_panics_on_mutated_hellos(at in 0usize..300, byte in any::<u8>()) {
            let mut h = build::client_hello(Some("x.example"));
            if at < h.len() { h[at] = byte; }
            if let Some(c) = parse_client_hello(h.get(9..).unwrap_or(&[])) { let _ = ja4(&c); }
        }
    }
}
