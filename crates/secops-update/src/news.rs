//! The Arch Linux news feed (`https://archlinux.org/feeds/news/`, RSS 2.0). Arch announces
//! upgrades that need a person's hands there. An OS update is held when an item published
//! between the box's current snapshot and the target asks for manual intervention; only an
//! operator's acknowledgement on the Updates page lets it through.

use crate::snapshot::Snapshot;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::{Rfc2822, Rfc3339};

pub const DEFAULT_FEED: &str = "https://archlinux.org/feeds/news/";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewsItem {
    pub title: String,
    pub link: String,
    #[serde(with = "time::serde::rfc3339")]
    pub published: OffsetDateTime,
    /// The item asks for manual intervention.
    pub manual: bool,
}

const MARKERS: &[&str] = &[
    "manual intervention",
    "requires manual",
    "intervention required",
    "intervention is required",
    "manual action",
    "action required",
];

/// Whether a news item's title or text asks for manual intervention.
pub fn needs_intervention(title: &str, text: &str) -> bool {
    let t = format!("{} {}", title, text).to_lowercase();
    MARKERS.iter().any(|m| t.contains(m))
}

fn parse_date(s: &str) -> Option<OffsetDateTime> {
    let s = s.trim();
    OffsetDateTime::parse(s, &Rfc2822)
        .or_else(|_| OffsetDateTime::parse(s, &Rfc3339))
        .ok()
}

/// Reads the feed. Items without a parseable date or link are skipped; a document that is not
/// an RSS feed is an error, so a captive portal page never reads as "no news".
pub fn parse(xml: &str) -> Result<Vec<NewsItem>, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("the news feed: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "rss" {
        return Err("the news feed is not RSS".into());
    }
    let channel = root
        .children()
        .find(|n| n.has_tag_name("channel"))
        .ok_or("the news feed has no channel")?;
    let text = |n: roxmltree::Node<'_, '_>, tag: &str| -> String {
        n.children()
            .find(|c| c.has_tag_name(tag))
            .and_then(|c| c.text())
            .unwrap_or("")
            .trim()
            .to_owned()
    };
    let mut out = Vec::new();
    for item in channel.children().filter(|n| n.has_tag_name("item")) {
        let title = text(item, "title");
        let link = text(item, "link");
        let Some(published) = parse_date(&text(item, "pubDate")) else {
            continue;
        };
        if link.is_empty() || title.is_empty() {
            continue;
        }
        let manual = needs_intervention(&title, &text(item, "description"));
        out.push(NewsItem {
            title: title.chars().take(300).collect(),
            link: link.chars().take(500).collect(),
            published,
            manual,
        });
    }
    out.sort_by_key(|i| i.published);
    Ok(out)
}

/// The items that hold an update from `current` to `target`: manual-intervention items
/// published on or after the current snapshot's day and on or before the target's.
pub fn holds(items: &[NewsItem], current: Snapshot, target: Snapshot) -> Vec<NewsItem> {
    items
        .iter()
        .filter(|i| i.manual)
        .filter(|i| {
            let d = i.published.to_offset(time::UtcOffset::UTC).date();
            d >= current.date() && d <= target.date()
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    pub const FEED: &str = include_str!("../tests/data/arch-news.xml");

    #[test]
    fn reads_the_feed_and_flags_manual_intervention() {
        let items = parse(FEED).unwrap();
        assert_eq!(items.len(), 4);
        let manual: Vec<&str> = items
            .iter()
            .filter(|i| i.manual)
            .map(|i| i.title.as_str())
            .collect();
        assert_eq!(
            manual,
            vec![
                "Sample package split: action required before upgrading",
                "examplefs 3.0 upgrade requires manual intervention"
            ]
        );
    }

    #[test]
    fn holds_only_items_between_the_current_and_target_snapshots() {
        let items = parse(FEED).unwrap();
        let s = |d: &str| d.parse::<Snapshot>().unwrap();
        let h = holds(&items, s("2026-11-20"), s("2026-12-14"));
        assert_eq!(h.len(), 1);
        assert_eq!(
            h[0].link,
            "https://archlinux.org/news/examplefs-30-upgrade-requires-manual-intervention/"
        );
        assert!(holds(&items, s("2026-12-11"), s("2026-12-14")).is_empty());
        assert_eq!(holds(&items, s("2026-10-01"), s("2026-12-31")).len(), 2);
    }

    #[test]
    fn a_page_that_is_not_rss_is_an_error_not_an_empty_feed() {
        assert!(parse("<html><body>Sign in to the hotel wifi</body></html>").is_err());
        assert!(parse("not xml").is_err());
    }
}
