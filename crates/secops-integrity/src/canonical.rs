//! Canonical JSON, the one byte form that chained records and checkpoints are
//! hashed and signed in. Two encoders that follow these rules agree byte for
//! byte, so a verifier in any language can recompute a hash (docs/INTEGRITY.md):
//!
//! - UTF-8, no whitespace anywhere outside strings;
//! - object keys sorted by their UTF-8 bytes, each key once;
//! - strings escape only `"` as `\"`, `\` as `\\`, and the control characters
//!   U+0000 to U+001F: `\b`, `\t`, `\n`, `\f`, `\r` by name, the rest as `\u00xx`
//!   with lowercase hex; every other character is written as itself;
//! - numbers are integers in shortest decimal form (no `+`, no leading zeros, no
//!   fraction or exponent); floating point numbers are refused;
//! - `true`, `false` and `null` as themselves; arrays keep their order.

use serde::Serialize;
use serde_json::Value;

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum CanonicalError {
    #[error("floating point number {0} has no canonical form; send it as a string")]
    Float(String),
}

/// The canonical bytes of a JSON value.
pub fn to_vec(v: &Value) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::with_capacity(128);
    write(v, &mut out)?;
    Ok(out)
}

/// The canonical bytes of anything serde can turn into JSON.
pub fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>, crate::IntegrityError> {
    Ok(to_vec(&serde_json::to_value(v)?)?)
}

fn write(v: &Value, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = n.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else {
                return Err(CanonicalError::Float(n.to_string()));
            }
        }
        Value::String(s) => write_str(s, out),
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            // Sorted here, whatever order the map keeps (serde_json's
            // preserve_order feature may be on elsewhere in the build).
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push(b'{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(k, out);
                out.push(b':');
                write(&map[k], out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for c in s.chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\u{0c}' => out.extend_from_slice(b"\\f"),
            '\r' => out.extend_from_slice(b"\\r"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    #[test]
    fn keys_sort_by_bytes_and_nothing_is_padded() {
        let v =
            json!({"b": 1, "a": [true, null, "x"], "B": {"z": -3, "y": 18446744073709551615u64}});
        assert_eq!(
            String::from_utf8(to_vec(&v).unwrap()).unwrap(),
            r#"{"B":{"y":18446744073709551615,"z":-3},"a":[true,null,"x"],"b":1}"#
        );
    }

    #[test]
    fn strings_escape_only_quotes_backslashes_and_controls() {
        let v = json!("a\"b\\c\n\t\u{1}\u{7f}é/<");
        assert_eq!(
            String::from_utf8(to_vec(&v).unwrap()).unwrap(),
            "\"a\\\"b\\\\c\\n\\t\\u0001\u{7f}é/<\""
        );
    }

    #[test]
    fn floats_are_refused() {
        assert!(matches!(
            to_vec(&json!({"x": 1.5})),
            Err(CanonicalError::Float(_))
        ));
    }

    fn arb_value() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            Just(Value::Null),
            any::<bool>().prop_map(Value::Bool),
            any::<i64>().prop_map(|i| json!(i)),
            any::<u64>().prop_map(|u| json!(u)),
            any::<String>().prop_map(Value::String),
        ];
        leaf.prop_recursive(4, 48, 6, |inner| {
            prop_oneof![
                prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                prop::collection::btree_map(any::<String>(), inner, 0..6)
                    .prop_map(|m| Value::Object(m.into_iter().collect())),
            ]
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig { failure_persistence: None, ..ProptestConfig::default() })]

        // Round trip: the bytes are valid JSON that parses back to the same value,
        // and encoding that value again gives the same bytes.
        #[test]
        fn round_trips_and_is_idempotent(v in arb_value()) {
            let bytes = to_vec(&v).unwrap();
            let back: Value = serde_json::from_slice(&bytes).unwrap();
            prop_assert_eq!(&back, &v);
            prop_assert_eq!(to_vec(&back).unwrap(), bytes);
        }

        // The order keys were inserted in never shows in the bytes.
        #[test]
        fn key_order_does_not_matter(pairs in prop::collection::vec((any::<String>(), any::<i64>()), 0..8)) {
            let mut fwd = serde_json::Map::new();
            for (k, v) in &pairs { fwd.insert(k.clone(), json!(v)); }
            let mut rev = serde_json::Map::new();
            for (k, _) in pairs.iter().rev() { rev.insert(k.clone(), fwd[k].clone()); }
            prop_assert_eq!(to_vec(&Value::Object(fwd)).unwrap(), to_vec(&Value::Object(rev)).unwrap());
        }
    }
}
