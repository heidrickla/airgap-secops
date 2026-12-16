//! Reads a rules archive offline: a zip (stored or deflated, as SigmaHQ releases are), a tar
//! or a gzip-compressed tar, or one bare YAML file. Only `*.yml` and `*.yaml` files are kept.
//! Sizes are capped so a hostile archive cannot exhaust memory.

use flate2::read::{DeflateDecoder, MultiGzDecoder};
use std::io::Read;

/// Most bytes all kept files may hold together once unpacked.
pub const MAX_TOTAL: u64 = 256 * 1024 * 1024;
/// Largest single rule file.
pub const MAX_FILE: u64 = 4 * 1024 * 1024;
/// Most entries an archive may list.
const MAX_ENTRIES: usize = 200_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveFile {
    pub path: String,
    pub text: String,
}

/// What came out of an archive: the rule files, and the entries that were refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unpacked {
    pub files: Vec<ArchiveFile>,
    pub skipped: Vec<(String, String)>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ArchiveError {
    #[error("the archive is damaged: {0}")]
    Damaged(String),
    #[error("the archive is too large once unpacked (over {MAX_TOTAL} bytes of rule files)")]
    TooLarge,
    #[error("not a zip, tar, tar.gz or YAML file")]
    UnknownFormat,
    #[error("{0}")]
    Unsupported(String),
}

fn wanted(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    (lower.ends_with(".yml") || lower.ends_with(".yaml"))
        && !path
            .split('/')
            .any(|p| p.starts_with('.') || p == "__MACOSX")
}

struct Sink {
    out: Unpacked,
    total: u64,
}

impl Sink {
    fn new() -> Sink {
        Sink {
            out: Unpacked::default(),
            total: 0,
        }
    }

    /// Keeps a rule file; `read` yields its content and is only called for wanted paths.
    fn add(
        &mut self,
        path: &str,
        size_hint: u64,
        read: impl FnOnce() -> Result<Vec<u8>, String>,
    ) -> Result<(), ArchiveError> {
        if !wanted(path) {
            return Ok(());
        }
        if size_hint > MAX_FILE {
            self.out
                .skipped
                .push((path.to_owned(), format!("larger than {MAX_FILE} bytes")));
            return Ok(());
        }
        let bytes = match read() {
            Ok(b) => b,
            Err(e) => {
                self.out.skipped.push((path.to_owned(), e));
                return Ok(());
            }
        };
        self.total += bytes.len() as u64;
        if self.total > MAX_TOTAL {
            return Err(ArchiveError::TooLarge);
        }
        match String::from_utf8(bytes) {
            Ok(text) => self.out.files.push(ArchiveFile {
                path: path.trim_start_matches("./").to_owned(),
                text,
            }),
            Err(_) => self
                .out
                .skipped
                .push((path.to_owned(), "not UTF-8 text".into())),
        }
        Ok(())
    }
}

fn read_capped(r: impl Read, cap: u64) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    r.take(cap + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("does not unpack: {e}"))?;
    if out.len() as u64 > cap {
        return Err(format!("larger than {cap} bytes once unpacked"));
    }
    Ok(out)
}

/// Unpacks `bytes`; `name` (the upload or file name) only helps recognise a bare YAML file.
pub fn unpack(bytes: &[u8], name: &str) -> Result<Unpacked, ArchiveError> {
    if bytes.starts_with(b"PK\x03\x04") || bytes.starts_with(b"PK\x05\x06") {
        return unzip(bytes);
    }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        let tar = read_capped(MultiGzDecoder::new(bytes), MAX_TOTAL * 2)
            .map_err(ArchiveError::Damaged)?;
        return untar(&tar);
    }
    if bytes.len() >= 512 && &bytes[257..262] == b"ustar" {
        return untar(bytes);
    }
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".yml") || lower.ends_with(".yaml") {
        let mut s = Sink::new();
        let file = if wanted(name) { name } else { "rule.yml" };
        s.add(file, bytes.len() as u64, || Ok(bytes.to_vec()))?;
        return Ok(s.out);
    }
    Err(ArchiveError::UnknownFormat)
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn unzip(b: &[u8]) -> Result<Unpacked, ArchiveError> {
    let damaged = |m: &str| ArchiveError::Damaged(m.to_owned());
    // The end-of-central-directory record sits in the last 22 + 65535 bytes.
    let lowest = b.len().saturating_sub(22 + 65_535);
    let eocd = (lowest..=b.len().saturating_sub(22))
        .rev()
        .find(|&i| b[i..].starts_with(b"PK\x05\x06"))
        .ok_or_else(|| damaged("no end of central directory"))?;
    let entries = u16_at(b, eocd + 10).ok_or_else(|| damaged("short directory record"))?;
    let cd_size = u32_at(b, eocd + 12).ok_or_else(|| damaged("short directory record"))?;
    let cd_off = u32_at(b, eocd + 16).ok_or_else(|| damaged("short directory record"))?;
    if entries == 0xffff || cd_size == 0xffff_ffff || cd_off == 0xffff_ffff {
        return Err(ArchiveError::Unsupported(
            "ZIP64 archives are not supported; repack as a plain zip or tar.gz".into(),
        ));
    }
    let mut s = Sink::new();
    let mut at = cd_off as usize;
    for _ in 0..usize::from(entries).min(MAX_ENTRIES) {
        if u32_at(b, at) != Some(0x0201_4b50) {
            return Err(damaged("bad central directory entry"));
        }
        let flags = u16_at(b, at + 8).ok_or_else(|| damaged("short entry"))?;
        let method = u16_at(b, at + 10).ok_or_else(|| damaged("short entry"))?;
        let crc = u32_at(b, at + 16).ok_or_else(|| damaged("short entry"))?;
        let csize = u32_at(b, at + 20).ok_or_else(|| damaged("short entry"))? as usize;
        let usize_ = u64::from(u32_at(b, at + 24).ok_or_else(|| damaged("short entry"))?);
        let nlen = usize::from(u16_at(b, at + 28).ok_or_else(|| damaged("short entry"))?);
        let elen = usize::from(u16_at(b, at + 30).ok_or_else(|| damaged("short entry"))?);
        let clen = usize::from(u16_at(b, at + 32).ok_or_else(|| damaged("short entry"))?);
        let local = u32_at(b, at + 42).ok_or_else(|| damaged("short entry"))? as usize;
        let name = b
            .get(at + 46..at + 46 + nlen)
            .ok_or_else(|| damaged("short entry name"))?;
        let name = String::from_utf8_lossy(name).replace('\\', "/");
        at += 46 + nlen + elen + clen;
        if name.ends_with('/') {
            continue;
        }
        let read = || -> Result<Vec<u8>, String> {
            if flags & 1 != 0 {
                return Err("encrypted".into());
            }
            if u32_at(b, local) != Some(0x0403_4b50) {
                return Err("bad local header".into());
            }
            let ln = usize::from(u16_at(b, local + 26).ok_or("short local header")?);
            let le = usize::from(u16_at(b, local + 28).ok_or("short local header")?);
            let start = local + 30 + ln + le;
            let data = b
                .get(start..start + csize)
                .ok_or("data runs past the end")?;
            let out = match method {
                0 => data.to_vec(),
                8 => read_capped(DeflateDecoder::new(data), MAX_FILE)?,
                m => return Err(format!("compression method {m} is not supported")),
            };
            let mut c = flate2::Crc::new();
            c.update(&out);
            if c.sum() != crc {
                return Err("checksum mismatch".into());
            }
            Ok(out)
        };
        s.add(&name, usize_, read)?;
    }
    Ok(s.out)
}

fn octal(field: &[u8]) -> Option<u64> {
    if field.first().is_some_and(|b| b & 0x80 != 0) {
        // Base-256 for large sizes.
        let mut n: u64 = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            n = n.checked_mul(256)?.checked_add(u64::from(b))?;
        }
        return Some(n);
    }
    let s = std::str::from_utf8(field).ok()?;
    let s = s.trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(s, 8).ok()
}

fn cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// `path` from a pax extended header's `len key=value\n` records.
fn pax_path(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    let mut rest = text;
    while !rest.is_empty() {
        let (len, _) = rest.split_once(' ')?;
        let n: usize = len.parse().ok()?;
        let rec = rest.get(..n)?;
        rest = &rest[n..];
        let (_, kv) = rec.split_once(' ')?;
        if let Some(v) = kv.strip_prefix("path=") {
            return Some(v.trim_end_matches('\n').to_owned());
        }
    }
    None
}

fn untar(b: &[u8]) -> Result<Unpacked, ArchiveError> {
    let mut s = Sink::new();
    let mut at = 0usize;
    let mut long_name: Option<String> = None;
    for _ in 0..MAX_ENTRIES {
        let Some(h) = b.get(at..at + 512) else {
            break;
        };
        if h.iter().all(|&x| x == 0) {
            break;
        }
        let size = octal(&h[124..136])
            .ok_or_else(|| ArchiveError::Damaged(format!("bad size at offset {at}")))?;
        let kind = h[156];
        let mut name = cstr(&h[0..100]);
        if &h[257..262] == b"ustar" {
            let prefix = cstr(&h[345..500]);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        let start = at + 512;
        let len = usize::try_from(size).map_err(|_| ArchiveError::TooLarge)?;
        let data = b
            .get(start..start.saturating_add(len))
            .ok_or_else(|| ArchiveError::Damaged(format!("{name} runs past the end")))?;
        at = start + len.div_ceil(512) * 512;
        match kind {
            b'L' => long_name = Some(cstr(data)),
            b'x' => long_name = pax_path(data).or(long_name),
            b'0' | 0 | b'7' => {
                let path = long_name.take().unwrap_or(name);
                s.add(&path, size, || Ok(data.to_vec()))?;
            }
            _ => long_name = None,
        }
    }
    Ok(s.out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::{DeflateEncoder, GzEncoder};
    use std::io::Write;

    /// A minimal zip writer for tests: `deflate` picks method 8 over stored.
    pub(crate) fn zip(files: &[(&str, &[u8])], deflate: bool) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data) in files {
            let mut crc = flate2::Crc::new();
            crc.update(data);
            let body = if deflate {
                let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
                e.write_all(data).unwrap();
                e.finish().unwrap()
            } else {
                data.to_vec()
            };
            let method: u16 = if deflate { 8 } else { 0 };
            let off = out.len() as u32;
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&[0; 4]);
            out.extend_from_slice(&crc.sum().to_le_bytes());
            out.extend_from_slice(&(body.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(&body);
            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&[0; 4]);
            cd.extend_from_slice(&crc.sum().to_le_bytes());
            cd.extend_from_slice(&(body.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&[0; 12]);
            cd.extend_from_slice(&off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&cd);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn header(name: &str, size: usize, kind: u8) -> [u8; 512] {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        h[100..107].copy_from_slice(b"0000644");
        h[124..135].copy_from_slice(format!("{size:011o}").as_bytes());
        h[156] = kind;
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h
    }

    /// A minimal tar.gz writer for tests; a name over 100 bytes gets a GNU long-name entry.
    pub(crate) fn tar_gz(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut t = Vec::new();
        let mut push = |name: &str, data: &[u8], kind: u8| {
            t.extend_from_slice(&header(name, data.len(), kind));
            t.extend_from_slice(data);
            t.resize(t.len().div_ceil(512) * 512, 0);
        };
        for (name, data) in files {
            if name.len() > 99 {
                let mut n = name.as_bytes().to_vec();
                n.push(0);
                push("././@LongLink", &n, b'L');
                push("x", data, b'0');
            } else {
                push(name, data, b'0');
            }
        }
        push("dir/", b"", b'5');
        t.extend_from_slice(&[0; 1024]);
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&t).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn zips_stored_and_deflated_keep_only_rule_files() {
        for deflate in [false, true] {
            let z = zip(
                &[
                    ("rules/linux/a.yml", b"title: a\n"),
                    ("rules/README.md", b"# no"),
                    ("__MACOSX/rules/._a.yml", b"junk"),
                    ("rules/b.YAML", b"title: b\n"),
                ],
                deflate,
            );
            let u = unpack(&z, "x.zip").unwrap();
            let paths: Vec<_> = u.files.iter().map(|f| f.path.as_str()).collect();
            assert_eq!(paths, ["rules/linux/a.yml", "rules/b.YAML"]);
            assert_eq!(u.files[0].text, "title: a\n");
        }
    }

    #[test]
    fn a_corrupt_zip_entry_is_skipped_with_a_reason() {
        let mut z = zip(&[("a.yml", b"title: a\n")], false);
        // Flip a data byte so the checksum no longer matches.
        let pos = z.windows(8).position(|w| w == b"title: a").unwrap();
        z[pos] = b'T';
        let u = unpack(&z, "x.zip").unwrap();
        assert!(u.files.is_empty());
        assert_eq!(u.skipped[0].1, "checksum mismatch");
        assert!(unpack(&z[..10], "x.zip").is_err());
    }

    #[test]
    fn tar_gz_with_long_names() {
        let long = format!("rules/{}/deep.yml", "d".repeat(120));
        let t = tar_gz(&[("rules/a.yml", b"title: a\n"), (&long, b"title: l\n")]);
        let u = unpack(&t, "r.tar.gz").unwrap();
        assert_eq!(u.files.len(), 2);
        assert_eq!(u.files[1].path, long);
        assert_eq!(u.files[1].text, "title: l\n");
    }

    #[test]
    fn bare_yaml_and_unknown_input() {
        let u = unpack(b"title: x\n", "one.yml").unwrap();
        assert_eq!(u.files[0].path, "one.yml");
        assert_eq!(unpack(b"hello", "x.bin"), Err(ArchiveError::UnknownFormat));
        assert_eq!(
            pax_path(b"30 path=rules/a/b/c/d/e/f.yml\n"),
            Some("rules/a/b/c/d/e/f.yml".into())
        );
    }
}
