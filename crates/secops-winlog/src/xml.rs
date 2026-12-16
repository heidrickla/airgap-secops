//! The event XML `EvtRender(EvtRenderEventXml)` produces.

use std::collections::BTreeMap;

use roxmltree::{Document, Node};

use crate::{WinEvent, parse_time};

/// Largest event XML read; Windows caps an event at 64 KiB of data, the
/// XML around it adds a little.
pub const MAX_XML: usize = 1024 * 1024;

fn child<'a, 'i>(n: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    n.children()
        .find(|c| c.is_element() && c.tag_name().name() == name)
}

fn text(n: Option<Node<'_, '_>>) -> Option<String> {
    let t: String = n?
        .descendants()
        .filter(|d| d.is_text())
        .filter_map(|d| d.text())
        .collect();
    let t = t.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

/// Leaves of a `UserData` element, by local name; a repeated name gets `_2`, `_3`.
fn leaves(n: Node<'_, '_>, out: &mut BTreeMap<String, String>) {
    for c in n.children().filter(Node::is_element) {
        if c.children().any(|g| g.is_element()) {
            leaves(c, out);
            continue;
        }
        let name = c.tag_name().name().to_owned();
        let value = text(Some(c)).unwrap_or_default();
        let mut key = name.clone();
        let mut i = 2;
        while out.contains_key(&key) {
            key = format!("{name}_{i}");
            i += 1;
        }
        out.insert(key, value);
    }
}

/// Reads one rendered event.
pub fn parse_xml(xml: &str) -> Result<WinEvent, String> {
    if xml.len() > MAX_XML {
        return Err(format!("event XML is {} bytes, over the limit", xml.len()));
    }
    let doc = Document::parse(xml).map_err(|e| format!("event XML does not parse: {e}"))?;
    let root = doc.root_element();
    if root.tag_name().name() != "Event" {
        return Err(format!(
            "the root element is <{}>, not <Event>",
            root.tag_name().name()
        ));
    }
    let sys = child(root, "System").ok_or("the event has no <System>")?;
    let mut we = WinEvent::default();
    if let Some(p) = child(sys, "Provider") {
        we.provider = p
            .attribute("Name")
            .or_else(|| p.attribute("EventSourceName"))
            .unwrap_or_default()
            .to_owned();
    }
    we.event_id = text(child(sys, "EventID"))
        .and_then(|s| s.parse().ok())
        .ok_or("the event has no numeric <EventID>")?;
    we.version = text(child(sys, "Version"));
    we.level = text(child(sys, "Level")).and_then(|s| s.parse().ok());
    we.task = text(child(sys, "Task"));
    we.opcode = text(child(sys, "Opcode"));
    we.keywords = text(child(sys, "Keywords"));
    we.time = child(sys, "TimeCreated")
        .and_then(|t| t.attribute("SystemTime"))
        .and_then(parse_time);
    we.record_id = text(child(sys, "EventRecordID")).and_then(|s| s.parse().ok());
    if let Some(x) = child(sys, "Execution") {
        we.process_id = x.attribute("ProcessID").and_then(|s| s.parse().ok());
        we.thread_id = x.attribute("ThreadID").and_then(|s| s.parse().ok());
    }
    we.channel = text(child(sys, "Channel")).unwrap_or_default();
    we.computer = text(child(sys, "Computer")).unwrap_or_default();
    we.user_sid = child(sys, "Security")
        .and_then(|s| s.attribute("UserID"))
        .map(str::to_owned);

    if let Some(data) = child(root, "EventData") {
        let mut unnamed = 0;
        for d in data.children().filter(Node::is_element) {
            let value = text(Some(d)).unwrap_or_default();
            match (d.tag_name().name(), d.attribute("Name")) {
                ("Data", Some(name)) => {
                    we.data.insert(name.to_owned(), value);
                }
                ("Data", None) => {
                    unnamed += 1;
                    we.data.insert(format!("param{unnamed}"), value);
                }
                (other, _) => {
                    we.data.insert(other.to_owned(), value);
                }
            }
        }
    }
    if let Some(user) = child(root, "UserData") {
        leaves(user, &mut we.data);
    }
    we.message = child(root, "RenderingInfo").and_then(|r| text(child(r, "Message")));
    Ok(we)
}
