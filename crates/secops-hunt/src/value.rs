//! Cell values and rows.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// One cell. Hunts deal in whole numbers, text and switches; a missing
/// value is null and matches no comparison.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(untagged)]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    Text(String),
}

impl Value {
    pub fn is_null(&self) -> bool {
        matches!(self, Value::Null)
    }

    /// The value as text, for LIKE, GLOB, REGEX and CSV.
    pub fn text(&self) -> Option<String> {
        match self {
            Value::Null => None,
            Value::Bool(b) => Some(b.to_string()),
            Value::Int(i) => Some(i.to_string()),
            Value::Text(s) => Some(s.clone()),
        }
    }

    fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            Value::Bool(b) => Some(i64::from(*b)),
            Value::Text(s) => s.trim().parse().ok(),
            Value::Null => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            Value::Int(0) => Some(false),
            Value::Int(1) => Some(true),
            Value::Text(s) => match s.to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    /// SQL-style equality with numeric and boolean coercion; null equals nothing.
    pub fn equals(&self, other: &Value) -> bool {
        match (self, other) {
            (Value::Null, _) | (_, Value::Null) => false,
            (Value::Text(a), Value::Text(b)) => a == b,
            (Value::Bool(_), _) | (_, Value::Bool(_)) => {
                matches!((self.as_bool(), other.as_bool()), (Some(a), Some(b)) if a == b)
            }
            _ => matches!((self.as_int(), other.as_int()), (Some(a), Some(b)) if a == b),
        }
    }

    /// Ordering for `<` and `>`: numeric when both sides are numbers, else
    /// by text; null orders with nothing.
    pub fn compare(&self, other: &Value) -> Option<Ordering> {
        if self.is_null() || other.is_null() {
            return None;
        }
        match (self.as_int(), other.as_int()) {
            (Some(a), Some(b)) if !matches!((self, other), (Value::Text(_), Value::Text(_))) => {
                Some(a.cmp(&b))
            }
            _ => Some(self.text()?.cmp(&other.text()?)),
        }
    }
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::Text(s.to_owned())
    }
}

impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::Text(s)
    }
}

impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}

impl From<i64> for Value {
    fn from(i: i64) -> Self {
        Value::Int(i)
    }
}

impl From<u32> for Value {
    fn from(i: u32) -> Self {
        Value::Int(i64::from(i))
    }
}

impl From<u16> for Value {
    fn from(i: u16) -> Self {
        Value::Int(i64::from(i))
    }
}

impl From<u64> for Value {
    fn from(i: u64) -> Self {
        Value::Int(i64::try_from(i).unwrap_or(i64::MAX))
    }
}

impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(o: Option<T>) -> Self {
        o.map_or(Value::Null, Into::into)
    }
}

/// One row as a table produces it: column name to value.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Row(pub BTreeMap<&'static str, Value>);

impl Row {
    pub fn new() -> Row {
        Row::default()
    }

    pub fn set(&mut self, col: &'static str, v: impl Into<Value>) -> &mut Row {
        self.0.insert(col, v.into());
        self
    }

    pub fn with(mut self, col: &'static str, v: impl Into<Value>) -> Row {
        self.0.insert(col, v.into());
        self
    }

    pub fn get(&self, col: &str) -> &Value {
        static NULL: Value = Value::Null;
        self.0.get(col).unwrap_or(&NULL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comparisons_coerce_numbers_and_booleans_and_never_match_null() {
        assert!(Value::Int(22).equals(&Value::Text("22".into())));
        assert!(Value::Bool(true).equals(&Value::Int(1)));
        assert!(Value::Bool(false).equals(&Value::Text("false".into())));
        assert!(!Value::Null.equals(&Value::Null));
        assert!(!Value::Text("a".into()).equals(&Value::Int(0)));
        assert_eq!(
            Value::Int(9).compare(&Value::Int(10)),
            Some(Ordering::Less),
            "numeric, not text, order"
        );
        assert_eq!(
            Value::Text("9".into()).compare(&Value::Text("10".into())),
            Some(Ordering::Greater),
            "two texts compare as text"
        );
        assert_eq!(Value::Null.compare(&Value::Int(1)), None);
        let v: Value = serde_json::from_str("null").unwrap();
        assert!(v.is_null());
        let v: Value = serde_json::from_str("[1, \"x\", true]")
            .map(|a: Vec<Value>| a[0].clone())
            .unwrap();
        assert_eq!(v, Value::Int(1));
    }
}
