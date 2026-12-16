//! Maintenance windows. Every box has one (03:00 to 05:00 local by default); the start is
//! staggered per box so the boxes of one ring do not all reboot at the same minute. The
//! appliances keep UTC (deploy/arch/harden.sh), so local time is UTC unless the box's
//! configuration names an offset.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use time::{Duration, OffsetDateTime, Time, UtcOffset};

/// Minutes since midnight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Hm(pub u16);

impl Hm {
    pub fn parse(s: &str) -> Result<Hm, String> {
        let bad = || format!("{s:?} is not a time of day (HH:MM)");
        let (h, m) = s.trim().split_once(':').ok_or_else(bad)?;
        if h.len() != 2 || m.len() != 2 {
            return Err(bad());
        }
        let h: u16 = h.parse().map_err(|_| bad())?;
        let m: u16 = m.parse().map_err(|_| bad())?;
        if h > 23 || m > 59 {
            return Err(bad());
        }
        Ok(Hm(h * 60 + m))
    }
}

impl fmt::Display for Hm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:02}:{:02}", self.0 / 60, self.0 % 60)
    }
}

impl Serialize for Hm {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for Hm {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Hm::parse(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub start: Hm,
    pub end: Hm,
    /// Local time's offset from UTC in minutes.
    #[serde(default)]
    pub utc_offset_minutes: i16,
}

impl Default for Window {
    fn default() -> Self {
        Window {
            start: Hm(3 * 60),
            end: Hm(5 * 60),
            utc_offset_minutes: 0,
        }
    }
}

fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

impl Window {
    pub fn len_minutes(&self) -> u16 {
        if self.end > self.start {
            self.end.0 - self.start.0
        } else {
            24 * 60 - self.start.0 + self.end.0
        }
    }

    /// This box's own window: the start moves later by a per-box multiple of `step` minutes,
    /// within the first half of the window, so at least half of it is always left.
    pub fn staggered(&self, name: &str, step: u16) -> Window {
        let step = step.max(1);
        let slots = (self.len_minutes() / 2 / step).max(1);
        let shift = (fnv(name) % u64::from(slots)) as u16 * step;
        Window {
            start: Hm((self.start.0 + shift) % (24 * 60)),
            ..*self
        }
    }

    fn offset(&self) -> UtcOffset {
        UtcOffset::from_whole_seconds(i32::from(self.utc_offset_minutes) * 60)
            .unwrap_or(UtcOffset::UTC)
    }

    pub fn contains(&self, now: OffsetDateTime) -> bool {
        let l = now.to_offset(self.offset());
        let m = l.hour() as u16 * 60 + l.minute() as u16;
        if self.end > self.start {
            m >= self.start.0 && m < self.end.0
        } else {
            m >= self.start.0 || m < self.end.0
        }
    }

    /// When the window next opens; `now` while it is open.
    pub fn next_open(&self, now: OffsetDateTime) -> OffsetDateTime {
        if self.contains(now) {
            return now;
        }
        let l = now.to_offset(self.offset());
        let start = Time::from_hms((self.start.0 / 60) as u8, (self.start.0 % 60) as u8, 0)
            .expect("minutes below 1440");
        let today = l.replace_time(start);
        let t = if today > l {
            today
        } else {
            today + Duration::days(1)
        };
        t.to_offset(UtcOffset::UTC)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn the_default_window_is_three_to_five() {
        let w = Window::default();
        assert!(w.contains(datetime!(2026-12-15 03:00 UTC)));
        assert!(w.contains(datetime!(2026-12-15 04:59 UTC)));
        assert!(!w.contains(datetime!(2026-12-15 05:00 UTC)));
        assert!(!w.contains(datetime!(2026-12-15 14:00 UTC)));
        assert_eq!(
            w.next_open(datetime!(2026-12-15 14:00 UTC)),
            datetime!(2026-12-16 03:00 UTC)
        );
        assert_eq!(
            w.next_open(datetime!(2026-12-15 01:00 UTC)),
            datetime!(2026-12-15 03:00 UTC)
        );
    }

    #[test]
    fn windows_across_midnight_and_offsets_work() {
        let w = Window {
            start: Hm::parse("23:30").unwrap(),
            end: Hm::parse("01:00").unwrap(),
            utc_offset_minutes: 60,
        };
        assert!(w.contains(datetime!(2026-12-15 22:45 UTC)));
        assert!(w.contains(datetime!(2026-12-15 23:30 UTC)));
        assert!(!w.contains(datetime!(2026-12-16 00:30 UTC)));
    }

    #[test]
    fn staggering_spreads_boxes_and_keeps_half_the_window() {
        let w = Window::default();
        let starts: std::collections::BTreeSet<u16> =
            ["sensor1", "sensor2", "sensor3", "sensor4", "graylog", "soc"]
                .iter()
                .map(|n| w.staggered(n, 10).start.0)
                .collect();
        assert!(starts.len() > 1, "boxes share one start: {starts:?}");
        for s in &starts {
            assert!((180..=240).contains(s));
        }
        assert_eq!(w.staggered("soc", 10), w.staggered("soc", 10));
    }

    #[test]
    fn times_parse_strictly() {
        assert_eq!(Hm::parse("03:05").unwrap(), Hm(185));
        for bad in ["3:05", "24:00", "03:60", "0305", ""] {
            assert!(Hm::parse(bad).is_err(), "{bad}");
        }
    }
}
