//! Reading an answer back: the refs it cites, and its text without a
//! reasoning model's thinking block.

use regex::Regex;
use std::sync::LazyLock;

static CITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[\s*([A-Z]{2,3}\d{1,4}(?:\s*[,;]\s*[A-Z]{2,3}\d{1,4})*)\s*\]")
        .expect("static regex")
});
static THINK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<think>.*?(</think>|$)").expect("static regex"));

/// The refs an answer cites, in order of first use: those that name a record
/// it was given, and those that do not (the UI shows the latter as unverified).
pub fn citations(answer: &str, known: &[&str]) -> (Vec<String>, Vec<String>) {
    let mut cited = Vec::new();
    let mut unknown = Vec::new();
    for c in CITE.captures_iter(answer) {
        for r in c[1].split([',', ';']).map(str::trim) {
            let list = if known.contains(&r) {
                &mut cited
            } else {
                &mut unknown
            };
            if !list.iter().any(|x: &String| x == r) {
                list.push(r.to_owned());
            }
        }
    }
    (cited, unknown)
}

/// Removes `<think>...</think>` (Qwen3 and other reasoning models) and trims.
pub fn strip_think(text: &str) -> String {
    THINK.replace_all(text, "").trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn citations_split_lists_and_flag_unknown_refs() {
        let a = "Root logged in [AL2] after failures [AL1, EV3]; see [EV3] and [PB9]. T1110 [T1110] is not a ref.";
        let (c, u) = citations(a, &["AL1", "AL2", "EV3"]);
        assert_eq!(c, vec!["AL2", "AL1", "EV3"]);
        assert_eq!(u, vec!["PB9"]);
    }

    #[test]
    fn thinking_is_removed() {
        assert_eq!(
            strip_think("<think>hmm\nok</think>\nAnswer [AL1]"),
            "Answer [AL1]"
        );
        assert_eq!(strip_think("<think>never closed"), "");
        assert_eq!(strip_think("plain"), "plain");
    }
}
