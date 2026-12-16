//! The Rhai sandbox for `script` steps and `condition` expressions.
//!
//! Rhai has no file or network functions of its own; on top of that, modules
//! and `eval` are off, and an operation count, a wall-clock limit and size
//! caps stop runaway scripts.

use rhai::{Dynamic, Engine, Scope};
use serde_json::Value;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy)]
pub struct ScriptLimits {
    pub max_operations: u64,
    pub timeout: Duration,
}

impl Default for ScriptLimits {
    fn default() -> Self {
        ScriptLimits {
            max_operations: 200_000,
            timeout: Duration::from_secs(2),
        }
    }
}

fn engine(limits: ScriptLimits) -> Engine {
    let mut e = Engine::new();
    e.set_module_resolver(rhai::module_resolvers::DummyModuleResolver::new());
    e.disable_symbol("eval");
    e.set_max_operations(limits.max_operations);
    e.set_max_call_levels(32);
    e.set_max_expr_depths(64, 32);
    e.set_max_string_size(100_000);
    e.set_max_array_size(10_000);
    e.set_max_map_size(10_000);
    e.register_fn("internal_ip", internal_ip);
    e.on_print(|_| {});
    e.on_debug(|_, _, _| {});
    let start = Instant::now();
    let timeout = limits.timeout;
    e.on_progress(move |_| (start.elapsed() > timeout).then(|| "time limit reached".into()));
    e
}

/// `internal_ip(addr)` in scripts and conditions: true for a private
/// (RFC 1918), carrier-grade NAT, loopback, link-local or unique local
/// address, false for an outside address or anything that is not one.
pub fn internal_ip(s: &str) -> bool {
    match s.trim().parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => {
            let o = a.octets();
            a.is_private()
                || a.is_loopback()
                || a.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        Ok(std::net::IpAddr::V6(a)) => {
            let first = a.segments()[0];
            a.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

/// Variables become constants named after the top-level keys of `vars`.
fn scope(vars: &Value) -> Result<Scope<'static>, String> {
    let mut scope = Scope::new();
    if let Value::Object(m) = vars {
        for (k, v) in m {
            let valid = !k.is_empty()
                && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !k.starts_with(|c: char| c.is_ascii_digit());
            if valid {
                let d = rhai::serde::to_dynamic(v).map_err(|e| e.to_string())?;
                scope.push_constant_dynamic(k.as_str(), d);
            }
        }
    }
    Ok(scope)
}

fn eval(src: &str, vars: &Value, limits: ScriptLimits) -> Result<Dynamic, String> {
    let engine = engine(limits);
    let mut scope = scope(vars)?;
    engine
        .eval_with_scope::<Dynamic>(&mut scope, src)
        .map_err(|e| match *e {
            rhai::EvalAltResult::ErrorTerminated(why, _) => format!("script stopped: {why}"),
            other => other.to_string(),
        })
}

/// Runs a script and returns its last value as JSON.
pub fn run_script(src: &str, vars: &Value, limits: ScriptLimits) -> Result<Value, String> {
    let out = eval(src, vars, limits)?;
    rhai::serde::from_dynamic::<Value>(&out).map_err(|e| e.to_string())
}

/// Evaluates an expression that must give true or false.
pub fn eval_condition(expr: &str, vars: &Value, limits: ScriptLimits) -> Result<bool, String> {
    eval(expr, vars, limits)?
        .as_bool()
        .map_err(|t| format!("condition gave {t}, not true or false"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn conditions_can_ask_whether_an_address_is_internal() {
        let vars = json!({"entities": {"ip": ["10.0.20.50", "203.0.113.7"]}});
        let l = ScriptLimits::default();
        assert!(eval_condition("internal_ip(entities.ip[0])", &vars, l).unwrap());
        assert!(!eval_condition("internal_ip(entities.ip[1])", &vars, l).unwrap());
        for (ip, inside) in [
            ("172.16.0.1", true),
            ("100.64.0.9", true),
            ("fd12::1", true),
            ("fe80::1", true),
            ("127.0.0.1", true),
            ("172.32.0.1", false),
            ("2001:db8::1", false),
            ("not an address", false),
        ] {
            assert_eq!(internal_ip(ip), inside, "{ip}");
        }
    }
}
