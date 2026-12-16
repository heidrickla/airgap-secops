//! The Sigma logsource and field mapping: a data file built in (`deploy/secops/sigma-mapping.yaml`)
//! that an admin can extend with a file of the same shape.

use crate::model::LogSource;
use serde::Deserialize;
use serde_yaml_ng::Mapping;
use std::collections::BTreeMap;

/// The built-in mapping.
pub const BUILTIN: &str = include_str!("../../../deploy/secops/sigma-mapping.yaml");

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MappingFile {
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub logsources: Vec<LogsourceMap>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogsourceMap {
    pub name: String,
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    /// Event kinds the rules run on; empty means every event.
    #[serde(default)]
    pub kinds: Vec<String>,
    /// Extra field tests in the engine's selection form.
    #[serde(default, rename = "where")]
    pub conditions: Option<Mapping>,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub values: BTreeMap<String, BTreeMap<String, String>>,
    /// Where a Sigma field this entry does not name is read instead: the
    /// prefix the source keeps its raw record under, so `Hashes` becomes
    /// `winlog.event_data.Hashes`. Without it such a field is unmapped.
    #[serde(default)]
    pub fallback: Option<String>,
}

fn part_matches(want: &Option<String>, have: &Option<String>) -> bool {
    match (want.as_deref(), have.as_deref()) {
        (Some("*"), _) => true,
        (None, None) => true,
        (Some(w), Some(h)) => w.eq_ignore_ascii_case(h),
        _ => false,
    }
}

impl LogsourceMap {
    pub fn matches(&self, ls: &LogSource) -> bool {
        part_matches(&self.product, &ls.product)
            && part_matches(&self.category, &ls.category)
            && part_matches(&self.service, &ls.service)
    }

    /// The operating system the entry's `where` requires (`host.os.type`, one
    /// value), lowercase. The library indexes such rules apart, so events from
    /// other systems never reach them.
    pub fn os(&self) -> Option<String> {
        self.conditions
            .as_ref()?
            .get(OS_FIELD)?
            .as_str()
            .map(str::to_ascii_lowercase)
    }
}

/// The event field naming the host's operating system.
pub const OS_FIELD: &str = "host.os.type";

/// The mapping in force: the built-in file with an optional extension merged over it.
#[derive(Debug, Clone)]
pub struct FieldMapping {
    file: MappingFile,
}

impl FieldMapping {
    /// The built-in mapping alone.
    pub fn builtin() -> FieldMapping {
        FieldMapping {
            file: serde_yaml_ng::from_str(BUILTIN).expect("the built-in Sigma mapping parses"),
        }
    }

    /// The built-in mapping with `extra` (the same YAML shape) merged over it: its fields
    /// override, a logsource with a known name replaces that one, new ones are tried first.
    pub fn with_extension(extra: &str) -> Result<FieldMapping, String> {
        let ext: MappingFile = serde_yaml_ng::from_str(extra)
            .map_err(|e| format!("the Sigma mapping file does not parse: {e}"))?;
        let mut m = FieldMapping::builtin();
        m.file.fields.extend(ext.fields);
        let mut added = Vec::new();
        for ls in ext.logsources {
            match m.file.logsources.iter_mut().find(|l| l.name == ls.name) {
                Some(slot) => *slot = ls,
                None => added.push(ls),
            }
        }
        added.append(&mut m.file.logsources);
        m.file.logsources = added;
        Ok(m)
    }

    /// The first logsource entry that matches the rule's.
    pub fn logsource(&self, ls: &LogSource) -> Option<&LogsourceMap> {
        self.file.logsources.iter().find(|l| l.matches(ls))
    }

    pub fn logsources(&self) -> &[LogsourceMap] {
        &self.file.logsources
    }

    /// The event field for a Sigma field under a logsource entry, exact name first, then
    /// ignoring case.
    pub fn field<'a>(&'a self, ls: Option<&'a LogsourceMap>, name: &str) -> Option<&'a str> {
        let maps = ls.map(|l| &l.fields).into_iter().chain([&self.file.fields]);
        let maps: Vec<&BTreeMap<String, String>> = maps.collect();
        for m in &maps {
            if let Some(v) = m.get(name) {
                return Some(v);
            }
        }
        for m in &maps {
            if let Some((_, v)) = m.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
                return Some(v);
            }
        }
        None
    }

    /// The event field for a Sigma field: [`FieldMapping::field`], else the
    /// entry's fallback prefix with the Sigma name, for a plain field name.
    pub fn resolve(&self, ls: Option<&LogsourceMap>, name: &str) -> Option<String> {
        if let Some(f) = self.field(ls, name) {
            return Some(f.to_owned());
        }
        let prefix = ls?.fallback.as_deref()?;
        let plain = !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        plain.then(|| format!("{prefix}{name}"))
    }

    /// A Sigma value rewritten into the platform's vocabulary, when the entry says so.
    pub fn value<'a>(
        &'a self,
        ls: Option<&'a LogsourceMap>,
        field: &str,
        value: &str,
    ) -> Option<&'a str> {
        let vals = ls?
            .values
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(field))?
            .1;
        vals.iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(value))
            .map(|(_, v)| v.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ls(p: Option<&str>, c: Option<&str>, s: Option<&str>) -> LogSource {
        LogSource {
            product: p.map(String::from),
            category: c.map(String::from),
            service: s.map(String::from),
        }
    }

    #[test]
    fn builtin_parses_and_matches_exactly() {
        let m = FieldMapping::builtin();
        let pc = m
            .logsource(&ls(Some("linux"), Some("process_creation"), None))
            .unwrap();
        assert_eq!(pc.kinds, ["edr.process"]);
        assert_eq!(m.field(Some(pc), "Image"), Some("process.executable"));
        assert_eq!(m.field(Some(pc), "image"), Some("process.executable"));
        assert_eq!(m.field(Some(pc), "User"), Some("user"));
        assert_eq!(m.field(Some(pc), "ParentCommandLine"), None);
        // auditd is its own entry, not the generic linux one.
        assert_eq!(
            m.logsource(&ls(Some("linux"), None, Some("auditd")))
                .unwrap()
                .name,
            "linux auditd"
        );
        assert_eq!(
            m.logsource(&ls(Some("linux"), None, None)).unwrap().name,
            "linux generic"
        );
        // Windows entries read what they do not name from the raw record.
        let win = m
            .logsource(&ls(Some("windows"), Some("process_creation"), None))
            .unwrap();
        assert_eq!(
            m.field(Some(win), "ParentCommandLine"),
            Some("process.parent.command_line")
        );
        assert_eq!(m.field(Some(win), "User"), Some("user.qualified"));
        assert_eq!(
            m.resolve(Some(win), "Hashes").as_deref(),
            Some("winlog.event_data.Hashes")
        );
        assert_eq!(m.resolve(Some(win), "a.b"), None);
        assert_eq!(m.resolve(Some(pc), "Hashes"), None, "linux has no fallback");
        assert_eq!(win.os().as_deref(), Some("windows"));
        assert_eq!(pc.os(), None, "linux entries run on any system's events");
        let sec = m
            .logsource(&ls(Some("windows"), None, Some("security")))
            .unwrap();
        assert_eq!(m.field(Some(sec), "EventID"), Some("event.code"));
        assert!(
            m.logsource(&ls(Some("windows"), Some("no_such_category"), None))
                .is_none()
        );
        assert!(
            m.logsource(&ls(Some("linux"), None, Some("guacamole")))
                .is_none()
        );
        // "*" takes a product or none.
        assert!(m.logsource(&ls(None, Some("webserver"), None)).is_some());
        assert!(
            m.logsource(&ls(Some("apache"), Some("webserver"), None))
                .is_some()
        );
        let net = m
            .logsource(&ls(Some("linux"), Some("network_connection"), None))
            .unwrap();
        assert_eq!(m.value(Some(net), "Initiated", "True"), Some("outbound"));
    }

    #[test]
    fn an_extension_overrides_and_adds() {
        let m = FieldMapping::with_extension(
            "fields:\n  User: account\nlogsources:\n  - name: linux sshd\n    product: linux\n    service: sshd\n    kinds: [ssh]\n  - name: macos\n    product: macos\n    category: process_creation\n    kinds: [mac.proc]\n    fields: {Image: exe}\n",
        )
        .unwrap();
        let ssh = m.logsource(&ls(Some("linux"), None, Some("sshd"))).unwrap();
        assert_eq!(ssh.kinds, ["ssh"]);
        let mac = m
            .logsource(&ls(Some("macos"), Some("process_creation"), None))
            .unwrap();
        assert_eq!(m.field(Some(mac), "Image"), Some("exe"));
        assert_eq!(m.field(Some(mac), "User"), Some("account"));
        assert_eq!(m.logsources()[0].name, "macos");
        assert!(FieldMapping::with_extension("bogus: 1\n").is_err());
    }
}
