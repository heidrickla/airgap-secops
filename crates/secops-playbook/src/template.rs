//! `{{path}}` placeholders over the run's variables.

use serde_json::Value;

/// Looks up `a.b.0.c` in a JSON value; numbers index arrays.
pub(crate) fn lookup<'a>(vars: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = vars;
    for part in path.split('.') {
        cur = match cur {
            Value::Object(m) => m.get(part)?,
            Value::Array(a) => a.get(part.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn text_of(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn render_with(tpl: &str, vars: &Value, escape: bool) -> String {
    let mut out = String::new();
    let mut rest = tpl;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let text = lookup(vars, after[..end].trim())
            .map(text_of)
            .unwrap_or_default();
        if escape {
            out.push_str(&text.replace('\\', "\\\\").replace('"', "\\\""));
        } else {
            out.push_str(&text);
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

/// Replaces placeholders; a missing path gives an empty string.
pub(crate) fn render(tpl: &str, vars: &Value) -> String {
    render_with(tpl, vars, false)
}

/// Like [`render`] but escapes backslashes and quotes, for values placed
/// inside a quoted query term.
pub(crate) fn render_query(tpl: &str, vars: &Value) -> String {
    render_with(tpl, vars, true)
}

/// Renders every string inside a JSON value.
pub(crate) fn render_value(v: &Value, vars: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(render(s, vars)),
        Value::Array(a) => Value::Array(a.iter().map(|x| render_value(x, vars)).collect()),
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| (k.clone(), render_value(x, vars)))
                .collect(),
        ),
        other => other.clone(),
    }
}
