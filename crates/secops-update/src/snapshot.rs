//! Arch Linux Archive snapshot dates and the pinned mirror list.
//!
//! Every box points pacman at one day of the Arch Linux Archive
//! (`https://archive.archlinux.org/repos/YYYY/MM/DD/`), so every box in a ring installs exactly
//! the same package versions. Promoting moves the date forward; rolling back moves it back
//! and runs `pacman -Suu`.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::str::FromStr;
use time::{Date, Month};

pub const DEFAULT_ARCHIVE: &str = "https://archive.archlinux.org";
/// The archive keeps repository snapshots from this day on.
const FIRST: (i32, u8, u8) = (2013, 8, 31);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Snapshot(pub Date);

impl Snapshot {
    pub fn date(&self) -> Date {
        self.0
    }

    /// `repos/YYYY/MM/DD` under the archive base.
    pub fn repo_url(&self, archive: &str) -> String {
        format!(
            "{}/repos/{:04}/{:02}/{:02}",
            archive.trim_end_matches('/'),
            self.0.year(),
            u8::from(self.0.month()),
            self.0.day()
        )
    }

    /// The whole `/etc/pacman.d/mirrorlist` for this snapshot.
    pub fn mirrorlist(&self, archive: &str) -> String {
        format!(
            "# Pinned by airgap-update to the Arch Linux Archive snapshot {self}.\n\
             # Do not edit: airgap-update rewrites this file on every promotion and rollback.\n\
             Server = {}/$repo/os/$arch\n",
            self.repo_url(archive)
        )
    }

    /// Finds the pinned date in a mirror list written by [`Snapshot::mirrorlist`] or by hand.
    pub fn from_mirrorlist(text: &str) -> Option<Snapshot> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once("/repos/").map(|(_, rest)| rest))
            .find_map(|rest| {
                let mut p = rest.split('/');
                let (y, m, d) = (p.next()?, p.next()?, p.next()?);
                format!("{y}-{m}-{d}").parse().ok()
            })
    }
}

impl FromStr for Snapshot {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let bad = || format!("{s:?} is not a snapshot date (YYYY-MM-DD)");
        if s.len() != 10 {
            return Err(bad());
        }
        let sep = s.as_bytes()[4];
        if !(sep == b'-' || sep == b'/') || s.as_bytes()[7] != sep {
            return Err(bad());
        }
        let num = |a: usize, b: usize| -> Result<u32, String> {
            let p = &s[a..b];
            if !p.bytes().all(|c| c.is_ascii_digit()) {
                return Err(bad());
            }
            p.parse().map_err(|_| bad())
        };
        let (y, m, d) = (num(0, 4)?, num(5, 7)?, num(8, 10)?);
        let month = Month::try_from(u8::try_from(m).map_err(|_| bad())?).map_err(|_| bad())?;
        let date = Date::from_calendar_date(y as i32, month, u8::try_from(d).map_err(|_| bad())?)
            .map_err(|_| bad())?;
        let first =
            Date::from_calendar_date(FIRST.0, Month::try_from(FIRST.1).expect("static"), FIRST.2)
                .expect("static");
        if date < first {
            return Err(format!("the archive has no snapshots before {first}"));
        }
        Ok(Snapshot(date))
    }
}

impl fmt::Display for Snapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02}",
            self.0.year(),
            u8::from(self.0.month()),
            self.0.day()
        )
    }
}

impl Serialize for Snapshot {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Snapshot {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_formats_and_orders_dates() {
        let a: Snapshot = "2026-12-01".parse().unwrap();
        let b: Snapshot = "2026/12/14".parse().unwrap();
        assert!(a < b);
        assert_eq!(b.to_string(), "2026-12-14");
        for bad in [
            "2026-13-01",
            "2026-02-30",
            "26-12-01",
            "2026-12-1",
            "2012-01-01",
            "x",
        ] {
            assert!(bad.parse::<Snapshot>().is_err(), "{bad}");
        }
    }

    #[test]
    fn the_mirror_list_pins_one_day_and_reads_back() {
        let s: Snapshot = "2026-12-01".parse().unwrap();
        let m = s.mirrorlist(DEFAULT_ARCHIVE);
        assert!(
            m.contains("Server = https://archive.archlinux.org/repos/2026/12/01/$repo/os/$arch")
        );
        assert_eq!(Snapshot::from_mirrorlist(&m), Some(s));
        assert_eq!(
            Snapshot::from_mirrorlist("Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch"),
            None,
            "pacstrap's default mirrors pin nothing"
        );
        let local = s.mirrorlist("http://10.0.10.5/ala/");
        assert!(local.contains("http://10.0.10.5/ala/repos/2026/12/01/"));
    }
}
