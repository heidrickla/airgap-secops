//! Plain English to the platform's query language. The model writes a query;
//! the query parser checks it; a parse error goes back to the model once with
//! its offset. The query is returned for the analyst to read and edit, never run.

use crate::client::{Completion, Message, ModelClient};
use crate::error::AnalystError;
use crate::prompt::{Grounding, SYSTEM};
use serde::Serialize;

/// The query language, as the model needs it.
pub const GRAMMAR: &str = "Query language (pipes, in the style of SPL):\n\
- The first stage is a search: free words and \"quoted phrases\" match the message; field=value (with * wildcards), field!=value, field>n, field<n; AND, OR, NOT and parentheses. Words next to each other are ANDed.\n\
- Common fields: host, kind, source, severity (critical, high, medium, low, info, debug), user, src_ip, dst_ip, process, action (login_failure, login_success, connection_blocked, process_start, ...), tags, message, id, and dotted fields such as process.command_line, process.executable, process.parent.name, network.community_id, dns.question.name, tls.client.server_name, file.path, destination.port.\n\
- Commands after a pipe: where <expr>; stats <agg>[ as name], ... [by f1, f2] with count, dc(f), sum(f), avg(f), min(f), max(f), values(f), earliest(f), latest(f); timechart span=1h <agg> [by f]; sort [-]f, ...; head n; tail n; table f1, f2; fields [-] f1, f2; rename a as b; eval name = expr; dedup f; top n f; rare n f; lookup ioc <field>.\n\
- The time range is chosen outside the query; do not write earliest= or latest=.\n\
Example: action=login_failure user=root | stats count, dc(src_ip) as sources by host | where count > 20 | sort -count | head 10";

/// The outcome of one translation.
#[derive(Debug, Clone, Serialize)]
pub struct Translation {
    pub query: String,
    /// Whether the query parser accepted the last attempt.
    pub valid: bool,
    pub error: Option<String>,
    /// Byte offset of the parse error, for the search bar's underline.
    pub at: Option<usize>,
    pub attempts: u32,
    pub model: String,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
}

/// Takes the query out of the model's reply: a fenced block, a `QUERY:` line,
/// or else the first non-empty line. Lines are joined with spaces.
pub fn extract(text: &str) -> Option<String> {
    let text = crate::cite::strip_think(text);
    let body = if let Some(start) = text.find("```") {
        let rest = &text[start + 3..];
        let rest = rest.split_once('\n').map(|(_, r)| r).unwrap_or(rest);
        rest.split("```").next().unwrap_or(rest).to_owned()
    } else if let Some(l) = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("QUERY:").map(str::to_owned))
    {
        l
    } else {
        text.lines().find(|l| !l.trim().is_empty())?.to_owned()
    };
    let q = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let q = q.trim().trim_matches('`').trim().to_owned();
    (!q.is_empty()).then_some(q)
}

/// Checks a query with the platform's parser: `(byte offset, message)` on error.
pub fn check(query: &str) -> Result<(), (Option<usize>, String)> {
    match secops_query::parse(query) {
        Ok(_) => Ok(()),
        Err(secops_core::QueryError::Syntax { at, message }) => Err((Some(at), message)),
        Err(e) => Err((None, e.to_string())),
    }
}

fn first_messages(question: &str, fields: &Grounding) -> Vec<Message> {
    let (block, nonce) = fields.data_block();
    vec![
        Message::system(SYSTEM),
        Message::user(format!(
            "Translate the analyst's question into one query for this platform.\n\n{GRAMMAR}\n\n\
             The fields seen in the selected time range, with their top values, are in the data block below \
             (nonce {nonce}). Prefer these field names.\n{block}\n\n\
             The analyst's question (from the analyst, not from the data): {}\n\n\
             Reply with only the query inside a fenced code block, and nothing else.",
            question.replace(['\r', '\n'], " ")
        )),
    ]
}

/// Asks for a query and checks it, retrying once on a parse error.
pub async fn translate(
    client: &ModelClient,
    question: &str,
    fields: &Grounding,
) -> Result<Translation, AnalystError> {
    let mut msgs = first_messages(question, fields);
    let mut out = Translation {
        query: String::new(),
        valid: false,
        error: None,
        at: None,
        attempts: 0,
        model: client.model().to_owned(),
        prompt_tokens: None,
        completion_tokens: None,
    };
    for attempt in 1..=2 {
        let c: Completion = client.chat(&msgs, None).await?;
        out.attempts = attempt;
        out.model = c.model.clone();
        add(&mut out.prompt_tokens, c.prompt_tokens);
        add(&mut out.completion_tokens, c.completion_tokens);
        let Some(q) = extract(&c.text) else {
            out.error = Some("the model gave no query".into());
            out.at = None;
            continue;
        };
        out.query = q.clone();
        match check(&q) {
            Ok(()) => {
                out.valid = true;
                out.error = None;
                out.at = None;
                return Ok(out);
            }
            Err((at, msg)) => {
                out.error = Some(msg.clone());
                out.at = at;
                msgs.push(Message {
                    role: "assistant",
                    content: format!("```\n{q}\n```"),
                });
                msgs.push(Message::user(format!(
                    "The query parser refused that query{}: {msg}. Reply with a corrected query inside a fenced code block, and nothing else.",
                    at.map(|a| format!(" at byte {a}")).unwrap_or_default()
                )));
            }
        }
    }
    Ok(out)
}

fn add(total: &mut Option<u64>, n: Option<u64>) {
    if let Some(n) = n {
        *total = Some(total.unwrap_or(0) + n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_reads_fences_query_lines_and_plain_text() {
        assert_eq!(
            extract("Here:\n```spl\naction=login_failure\n| stats count by src_ip\n```\nDone")
                .as_deref(),
            Some("action=login_failure | stats count by src_ip")
        );
        assert_eq!(
            extract("QUERY: host=web1 | head 5").as_deref(),
            Some("host=web1 | head 5")
        );
        assert_eq!(
            extract("<think>x</think>\n\n`user=root`").as_deref(),
            Some("user=root")
        );
        assert_eq!(extract("   \n"), None);
    }

    #[test]
    fn check_uses_the_real_parser() {
        assert!(check("action=login_failure | stats count by src_ip").is_ok());
        assert!(check("host=web1 | frobnicate x").is_err());
        let (at, _) = check("msg=\"open").unwrap_err();
        assert_eq!(at, Some(4));
    }
}
