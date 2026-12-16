//! Values and expression evaluation. Rows hold JSON values; event fields are
//! strings, so arithmetic and comparisons read a string as a number when it
//! parses as one.

use crate::ast::{BinOp, Expr, Func};
use secops_core::Row;
use serde_json::Value;
use std::cmp::Ordering;
use std::net::IpAddr;
use std::sync::{Arc, PoisonError, RwLock};

/// Answers `geoip(ip, attribute)`; the server sets it from secops-geo. The
/// attribute defaults to `country`.
pub type GeoIpFn = Arc<dyn Fn(&str, &str) -> Option<String> + Send + Sync>;

static GEOIP: RwLock<Option<GeoIpFn>> = RwLock::new(None);

/// Sets the lookup `geoip()` uses, for the whole process; without one it gives null.
pub fn set_geoip(f: GeoIpFn) {
    *GEOIP.write().unwrap_or_else(PoisonError::into_inner) = Some(f);
}

/// A number as a JSON value: whole numbers become integers so `count` reads
/// `5`, not `5.0`. Not-a-number and infinities become null.
pub fn num_value(f: f64) -> Value {
    if f.is_finite() && f.fract() == 0.0 && f.abs() < 9.0e15 {
        Value::from(f as i64)
    } else {
        serde_json::Number::from_f64(f).map_or(Value::Null, Value::Number)
    }
}

pub fn num_of(v: &Value) -> Option<f64> {
    match v {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|f| f.is_finite()),
        _ => None,
    }
}

/// The value as text; `None` for null.
pub fn text_of(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(match n.as_f64() {
            Some(f) if f.fract() == 0.0 && f.abs() < 9.0e15 => format!("{}", f as i64),
            _ => n.to_string(),
        }),
        Value::Bool(b) => Some(b.to_string()),
        Value::Array(items) => Some(
            items
                .iter()
                .filter_map(text_of)
                .collect::<Vec<_>>()
                .join(","),
        ),
        Value::Object(_) => Some(v.to_string()),
    }
}

pub fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(_) => true,
    }
}

/// Numeric when both sides read as numbers, otherwise by text. `None` when
/// either side is null, so every comparison with null is false.
pub fn compare(a: &Value, b: &Value) -> Option<Ordering> {
    if a.is_null() || b.is_null() {
        return None;
    }
    match (num_of(a), num_of(b)) {
        (Some(x), Some(y)) => x.partial_cmp(&y),
        _ => Some(text_of(a)?.cmp(&text_of(b)?)),
    }
}

pub fn eval(expr: &Expr, row: &Row) -> Value {
    match expr {
        Expr::Lit(v) => v.clone(),
        Expr::Field(f) => row.get(f).cloned().unwrap_or(Value::Null),
        Expr::Neg(e) => num_of(&eval(e, row)).map_or(Value::Null, |f| num_value(-f)),
        Expr::Not(e) => Value::Bool(!truthy(&eval(e, row))),
        Expr::Bin(op, a, b) => binary(*op, a, b, row),
        Expr::Call(func, args) => call(*func, args, row),
        Expr::Match(subject, pattern) => match text_of(&eval(subject, row)) {
            Some(s) => Value::Bool(pattern.0.is_match(&s)),
            None => Value::Bool(false),
        },
    }
}

fn binary(op: BinOp, a: &Expr, b: &Expr, row: &Row) -> Value {
    // AND and OR short-circuit, so the right side may refer to missing fields.
    match op {
        BinOp::And => return Value::Bool(truthy(&eval(a, row)) && truthy(&eval(b, row))),
        BinOp::Or => return Value::Bool(truthy(&eval(a, row)) || truthy(&eval(b, row))),
        _ => {}
    }
    let (x, y) = (eval(a, row), eval(b, row));
    let ord = || compare(&x, &y);
    match op {
        BinOp::Eq => Value::Bool(ord() == Some(Ordering::Equal)),
        BinOp::Ne => Value::Bool(matches!(ord(), Some(o) if o != Ordering::Equal)),
        BinOp::Lt => Value::Bool(ord() == Some(Ordering::Less)),
        BinOp::Le => Value::Bool(matches!(ord(), Some(o) if o != Ordering::Greater)),
        BinOp::Gt => Value::Bool(ord() == Some(Ordering::Greater)),
        BinOp::Ge => Value::Bool(matches!(ord(), Some(o) if o != Ordering::Less)),
        BinOp::Concat => match (text_of(&x), text_of(&y)) {
            (Some(l), Some(r)) => Value::String(l + &r),
            _ => Value::Null,
        },
        BinOp::Add => match (num_of(&x), num_of(&y)) {
            (Some(l), Some(r)) => num_value(l + r),
            // As in SPL, + joins text when either side is not a number.
            _ => match (text_of(&x), text_of(&y)) {
                (Some(l), Some(r)) => Value::String(l + &r),
                _ => Value::Null,
            },
        },
        BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
            let (Some(l), Some(r)) = (num_of(&x), num_of(&y)) else {
                return Value::Null;
            };
            match op {
                BinOp::Sub => num_value(l - r),
                BinOp::Mul => num_value(l * r),
                _ if r == 0.0 => Value::Null,
                BinOp::Div => num_value(l / r),
                _ => num_value(l % r),
            }
        }
        BinOp::And | BinOp::Or => unreachable!("handled above"),
    }
}

fn call(func: Func, args: &[Expr], row: &Row) -> Value {
    let arg = |i: usize| args.get(i).map_or(Value::Null, |e| eval(e, row));
    let text = |i: usize| text_of(&arg(i));
    match func {
        Func::If => {
            if truthy(&arg(0)) {
                arg(1)
            } else {
                arg(2)
            }
        }
        Func::Lower => text(0).map_or(Value::Null, |s| Value::String(s.to_lowercase())),
        Func::Upper => text(0).map_or(Value::Null, |s| Value::String(s.to_uppercase())),
        Func::Len => text(0).map_or(Value::Null, |s| Value::from(s.chars().count())),
        Func::Substr => {
            let Some(s) = text(0) else {
                return Value::Null;
            };
            let chars: Vec<char> = s.chars().collect();
            let start = num_of(&arg(1)).unwrap_or(1.0) as i64;
            // 1-based like SPL; a negative start counts from the end.
            let from = match start {
                s if s > 0 => (s - 1) as usize,
                0 => 0,
                s => chars.len().saturating_sub(s.unsigned_abs() as usize),
            }
            .min(chars.len());
            let len = match args.get(2) {
                Some(_) => num_of(&arg(2)).map_or(0, |n| n.max(0.0) as usize),
                None => chars.len(),
            };
            Value::String(chars[from..].iter().take(len).collect())
        }
        Func::Coalesce => args
            .iter()
            .map(|e| eval(e, row))
            .find(|v| !v.is_null())
            .unwrap_or(Value::Null),
        Func::CidrMatch => match (text(0), text(1)) {
            (Some(cidr), Some(ip)) => Value::Bool(cidr_contains(&cidr, &ip)),
            _ => Value::Bool(false),
        },
        Func::Match => match (text(0), text(1)) {
            (Some(s), Some(p)) => {
                Value::Bool(regex::Regex::new(&p).is_ok_and(|re| re.is_match(&s)))
            }
            _ => Value::Bool(false),
        },
        Func::IsNull => Value::Bool(arg(0).is_null()),
        Func::IsNotNull => Value::Bool(!arg(0).is_null()),
        Func::ToNumber => num_of(&arg(0)).map_or(Value::Null, num_value),
        Func::ToString => text(0).map_or(Value::Null, Value::String),
        Func::Round => {
            let Some(x) = num_of(&arg(0)) else {
                return Value::Null;
            };
            let digits = num_of(&arg(1)).unwrap_or(0.0).clamp(0.0, 15.0) as i32;
            let scale = 10f64.powi(digits);
            num_value((x * scale).round() / scale)
        }
        Func::Abs => num_of(&arg(0)).map_or(Value::Null, |f| num_value(f.abs())),
        Func::GeoIp => {
            let (Some(ip), attr) = (text(0), text(1)) else {
                return Value::Null;
            };
            let f = GEOIP.read().unwrap_or_else(PoisonError::into_inner).clone();
            f.and_then(|f| f(&ip, attr.as_deref().unwrap_or("country")))
                .map_or(Value::Null, Value::String)
        }
    }
}

/// Whether `ip` lies in `cidr` (`10.0.0.0/8`, `fd00::/8`, or a bare address).
pub fn cidr_contains(cidr: &str, ip: &str) -> bool {
    let (net, bits) = match cidr.trim().split_once('/') {
        Some((n, b)) => match b.parse::<u32>() {
            Ok(b) => (n, Some(b)),
            Err(_) => return false,
        },
        None => (cidr.trim(), None),
    };
    let (Ok(net), Ok(ip)) = (net.parse::<IpAddr>(), ip.trim().parse::<IpAddr>()) else {
        return false;
    };
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(a)) => prefix_eq(
            u128::from(u32::from(n)) << 96,
            u128::from(u32::from(a)) << 96,
            bits.unwrap_or(32),
            32,
        ),
        (IpAddr::V6(n), IpAddr::V6(a)) => {
            prefix_eq(u128::from(n), u128::from(a), bits.unwrap_or(128), 128)
        }
        _ => false,
    }
}

fn prefix_eq(net: u128, addr: u128, bits: u32, width: u32) -> bool {
    if bits > width {
        return false;
    }
    if bits == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - bits);
    net & mask == addr & mask
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::Command;
    use crate::parse::parse;
    use serde_json::json;

    fn eval_str(expr: &str, row: &Row) -> Value {
        let q = parse(&format!("| eval out = {expr}")).unwrap();
        let Command::Eval(assignments) = &q.commands[0] else {
            panic!()
        };
        eval(&assignments[0].1, row)
    }

    fn row() -> Row {
        let mut r = Row::new();
        r.insert("host".into(), json!("Web1"));
        r.insert("status".into(), json!("503"));
        r.insert("bytes".into(), json!(1500));
        r.insert("ip".into(), json!("10.1.2.3"));
        r
    }

    #[test]
    fn arithmetic_reads_numeric_strings() {
        let r = row();
        assert_eq!(eval_str("status + 1", &r), json!(504));
        assert_eq!(eval_str("bytes / 1000", &r), json!(1.5));
        assert_eq!(eval_str("bytes % 7", &r), json!(2));
        assert_eq!(eval_str("bytes / 0", &r), Value::Null);
        assert_eq!(eval_str("-bytes", &r), json!(-1500));
        assert_eq!(eval_str("host + 1", &r), json!("Web11"));
        assert_eq!(eval_str("missing * 2", &r), Value::Null);
    }

    #[test]
    fn string_functions() {
        let r = row();
        assert_eq!(
            eval_str("lower(host) . \"-\" . upper(host)", &r),
            json!("web1-WEB1")
        );
        assert_eq!(eval_str("len(host)", &r), json!(4));
        assert_eq!(eval_str("substr(host, 2, 2)", &r), json!("eb"));
        assert_eq!(eval_str("substr(host, -2)", &r), json!("b1"));
        assert_eq!(eval_str("coalesce(nope, host)", &r), json!("Web1"));
        assert_eq!(eval_str("tostring(bytes) . \"\"", &r), json!("1500"));
        assert_eq!(eval_str("round(2.345, 2)", &r), json!(2.35));
        assert_eq!(eval_str("abs(-3)", &r), json!(3));
        assert_eq!(eval_str("tonumber(\"x\")", &r), Value::Null);
    }

    #[test]
    fn conditions_and_matching() {
        let r = row();
        assert_eq!(
            eval_str("if(status >= 500, \"error\", \"ok\")", &r),
            json!("error")
        );
        assert_eq!(eval_str("status = 503", &r), json!(true));
        assert_eq!(eval_str("host = \"web1\"", &r), json!(false));
        assert_eq!(eval_str("missing != 1", &r), json!(false));
        assert_eq!(
            eval_str("isnull(missing) AND isnotnull(host)", &r),
            json!(true)
        );
        assert_eq!(eval_str("match(host, \"^W.b\\\\d$\")", &r), json!(true));
        assert_eq!(eval_str("cidrmatch(\"10.1.0.0/16\", ip)", &r), json!(true));
        assert_eq!(eval_str("cidrmatch(\"10.2.0.0/16\", ip)", &r), json!(false));
    }

    #[test]
    fn cidr_handles_both_families_and_edges() {
        assert!(cidr_contains("0.0.0.0/0", "8.8.8.8"));
        assert!(cidr_contains("192.168.1.7", "192.168.1.7"));
        assert!(cidr_contains("fd00::/8", "fd12::1"));
        assert!(!cidr_contains("fd00::/8", "10.0.0.1"));
        assert!(!cidr_contains("10.0.0.0/33", "10.0.0.1"));
        assert!(!cidr_contains("nope/8", "10.0.0.1"));
    }

    #[test]
    fn geoip_asks_the_lookup_the_server_sets() {
        let r = row();
        set_geoip(Arc::new(|ip: &str, attr: &str| match (ip, attr) {
            ("10.1.2.3", "country") => Some("FR".into()),
            ("10.1.2.3", "city") => Some("Paris".into()),
            _ => None,
        }));
        assert_eq!(eval_str("geoip(ip)", &r), json!("FR"));
        assert_eq!(eval_str("geoip(ip, \"city\")", &r), json!("Paris"));
        assert_eq!(eval_str("geoip(ip, \"asn\")", &r), Value::Null);
        assert_eq!(eval_str("geoip(missing)", &r), Value::Null);
        assert!(parse("| eval x = geoip()").is_err());
    }
}
