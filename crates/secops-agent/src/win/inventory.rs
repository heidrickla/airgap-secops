//! Software inventory on Windows: the Uninstall registry keys (machine,
//! 32-bit and each loaded user hive), the Windows build, and the installed
//! hotfixes from Component Based Servicing. It reports through the same
//! `inventory` result as the Linux agent (`manager`, `os`, `packages`), so
//! the server stores it as it stores a package list; the server has no
//! Windows vulnerability tracker yet, so it matches nothing against it.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use super::respond::Outcome;

/// Read access to the registry: `HKLM\...` and `HKU\...` paths.
pub trait Registry: Send + Sync {
    fn subkeys(&self, path: &str) -> Vec<String>;
    /// A value as text: strings as they are, numbers in decimal.
    fn value(&self, path: &str, name: &str) -> Option<String>;
    /// Every value of a key, as `(name, text)`.
    fn values(&self, path: &str) -> Vec<(String, String)>;
}

pub const UNINSTALL: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
pub const UNINSTALL_32: &str =
    "SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
pub const CURRENT_VERSION: &str = "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
pub const CBS_PACKAGES: &str =
    "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages";

/// One installed program.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Program {
    pub name: String,
    pub version: String,
    pub publisher: Option<String>,
}

/// The Uninstall entries a person would call installed programs: with a
/// display name, not a system component, not an update of another entry.
pub fn programs(reg: &dyn Registry) -> Vec<Program> {
    let mut roots = vec![
        format!("HKLM\\{UNINSTALL}"),
        format!("HKLM\\{UNINSTALL_32}"),
    ];
    for sid in reg.subkeys("HKU") {
        if sid.ends_with("_Classes") || sid == ".DEFAULT" {
            continue;
        }
        roots.push(format!("HKU\\{sid}\\{UNINSTALL}"));
    }
    let mut seen = BTreeSet::new();
    for root in roots {
        for key in reg.subkeys(&root) {
            let path = format!("{root}\\{key}");
            let Some(name) = reg
                .value(&path, "DisplayName")
                .filter(|n| !n.trim().is_empty())
            else {
                continue;
            };
            if reg.value(&path, "SystemComponent").as_deref() == Some("1")
                || reg.value(&path, "ParentKeyName").is_some()
            {
                continue;
            }
            seen.insert(Program {
                name: name.trim().to_owned(),
                version: reg
                    .value(&path, "DisplayVersion")
                    .unwrap_or_default()
                    .trim()
                    .to_owned(),
                publisher: reg.value(&path, "Publisher"),
            });
        }
    }
    seen.into_iter().collect()
}

/// The Windows edition, its display version and the build `10.0.22631.4602`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsInfo {
    pub name: String,
    pub display_version: Option<String>,
    pub build: String,
}

pub fn os_info(reg: &dyn Registry) -> OsInfo {
    let v = |n: &str| reg.value(CURRENT_VERSION, n);
    let major = v("CurrentMajorVersionNumber").unwrap_or_else(|| "10".into());
    let minor = v("CurrentMinorVersionNumber").unwrap_or_else(|| "0".into());
    let build_no = v("CurrentBuildNumber")
        .or(v("CurrentBuild"))
        .unwrap_or_default();
    let ubr = v("UBR").unwrap_or_else(|| "0".into());
    let mut name = v("ProductName").unwrap_or_else(|| "Windows".into());
    // Windows 11 still says "Windows 10" in ProductName; the build tells.
    if build_no.parse::<u32>().is_ok_and(|b| b >= 22000) && name.contains("Windows 10") {
        name = name.replace("Windows 10", "Windows 11");
    }
    OsInfo {
        name,
        display_version: v("DisplayVersion").or(v("ReleaseId")),
        build: format!("{major}.{minor}.{build_no}.{ubr}"),
    }
}

/// Installed hotfixes (`KB5031356`), from the servicing stack's package names.
pub fn hotfixes(reg: &dyn Registry) -> Vec<String> {
    let mut kbs = BTreeSet::new();
    for pkg in reg.subkeys(CBS_PACKAGES) {
        // Installed packages have CurrentState 112 (0x70).
        let state = reg.value(&format!("{CBS_PACKAGES}\\{pkg}"), "CurrentState");
        if state.as_deref().is_some_and(|s| s != "112") {
            continue;
        }
        let upper = pkg.to_ascii_uppercase();
        let mut rest = upper.as_str();
        while let Some(i) = rest.find("KB") {
            let digits: String = rest[i + 2..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if digits.len() >= 6 {
                kbs.insert(format!("KB{digits}"));
            }
            rest = &rest[i + 2..];
        }
    }
    kbs.into_iter().collect()
}

/// The `inventory` command's result.
pub fn collect(reg: &dyn Registry) -> Outcome {
    let os = os_info(reg);
    let progs = programs(reg);
    let kbs = hotfixes(reg);
    let mut packages: Vec<Value> = progs
        .iter()
        .map(|p| json!({"name": p.name, "version": p.version}))
        .collect();
    packages.push(json!({"name": os.name, "version": os.build}));
    packages.extend(kbs.iter().map(|k| json!({"name": k, "version": "hotfix"})));
    Outcome::done(json!({
        "manager": "windows",
        "os": match &os.display_version {
            Some(d) => format!("{} {d}", os.name),
            None => os.name.clone(),
        },
        "os_id": "windows",
        "os_version": os.build,
        "hotfixes": kbs,
        "count": packages.len(),
        "packages": packages,
        "publishers": progs.iter().filter_map(|p| p.publisher.clone()).collect::<BTreeSet<_>>(),
    }))
}

#[cfg(test)]
pub mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// Keys and values in memory: `path -> (subkeys, values)`.
    #[derive(Default)]
    pub struct FakeRegistry {
        pub keys: BTreeMap<String, (Vec<String>, BTreeMap<String, String>)>,
    }

    impl FakeRegistry {
        pub fn key(&mut self, path: &str, values: &[(&str, &str)]) {
            let (parent, name) = path.rsplit_once('\\').unwrap_or(("", path));
            if !parent.is_empty() {
                let e = self.keys.entry(parent.to_owned()).or_default();
                if !e.0.iter().any(|k| k == name) {
                    e.0.push(name.to_owned());
                }
                if parent.contains('\\') {
                    self.key(parent, &[]);
                }
            }
            let e = self.keys.entry(path.to_owned()).or_default();
            for (k, v) in values {
                e.1.insert((*k).to_owned(), (*v).to_owned());
            }
        }
    }

    impl Registry for FakeRegistry {
        fn subkeys(&self, path: &str) -> Vec<String> {
            self.keys.get(path).map(|k| k.0.clone()).unwrap_or_default()
        }
        fn value(&self, path: &str, name: &str) -> Option<String> {
            self.keys.get(path)?.1.get(name).cloned()
        }
        fn values(&self, path: &str) -> Vec<(String, String)> {
            self.keys
                .get(path)
                .map(|k| k.1.iter().map(|(a, b)| (a.clone(), b.clone())).collect())
                .unwrap_or_default()
        }
    }

    pub fn sample() -> FakeRegistry {
        let mut r = FakeRegistry::default();
        let m = format!("HKLM\\{UNINSTALL}");
        r.key(
            &format!("{m}\\7-Zip"),
            &[
                ("DisplayName", "7-Zip 24.08 (x64)"),
                ("DisplayVersion", "24.08"),
                ("Publisher", "Igor Pavlov"),
            ],
        );
        r.key(
            &format!("{m}\\{{90160000-008C-0000-1000-0000000FF1CE}}"),
            &[
                (
                    "DisplayName",
                    "Office 16 Click-to-Run Extensibility Component",
                ),
                ("SystemComponent", "1"),
            ],
        );
        r.key(
            &format!("{m}\\KB5000001"),
            &[
                ("DisplayName", "Update for 7-Zip"),
                ("ParentKeyName", "7-Zip"),
            ],
        );
        r.key(&format!("{m}\\Empty"), &[]);
        r.key(
            &format!("HKLM\\{UNINSTALL_32}\\Notepad++"),
            &[
                ("DisplayName", "Notepad++ (32-bit x86)"),
                ("DisplayVersion", "8.6.9"),
            ],
        );
        r.key("HKU\\S-1-5-21-1-2-3-1104\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Zoom", &[("DisplayName", "Zoom Workplace"), ("DisplayVersion", "6.2.11")]);
        r.key("HKU\\S-1-5-21-1-2-3-1104_Classes", &[]);
        r.key(
            CURRENT_VERSION,
            &[
                ("ProductName", "Windows 10 Pro"),
                ("DisplayVersion", "23H2"),
                ("CurrentMajorVersionNumber", "10"),
                ("CurrentMinorVersionNumber", "0"),
                ("CurrentBuildNumber", "22631"),
                ("UBR", "4602"),
            ],
        );
        r.key(
            &format!(
                "{CBS_PACKAGES}\\Package_for_KB5048685~31bf3856ad364e35~amd64~~22621.4602.1.6"
            ),
            &[("CurrentState", "112")],
        );
        r.key(
            &format!(
                "{CBS_PACKAGES}\\Package_for_RollupFix~31bf3856ad364e35~amd64~~22621.4602.1.6"
            ),
            &[("CurrentState", "112")],
        );
        r.key(
            &format!("{CBS_PACKAGES}\\Package_for_KB5012170~31bf3856ad364e35~amd64~~22621.1.1.0"),
            &[("CurrentState", "5")],
        );
        r.key(
            &format!(
                "{CBS_PACKAGES}\\Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.9290.1"
            ),
            &[("CurrentState", "112")],
        );
        r
    }

    #[test]
    fn programs_come_from_every_uninstall_key_without_components_or_updates() {
        let names: Vec<String> = programs(&sample())
            .into_iter()
            .map(|p| format!("{} {}", p.name, p.version))
            .collect();
        assert_eq!(
            names,
            [
                "7-Zip 24.08 (x64) 24.08",
                "Notepad++ (32-bit x86) 8.6.9",
                "Zoom Workplace 6.2.11"
            ]
        );
    }

    #[test]
    fn the_build_says_windows_11_and_hotfixes_are_installed_kbs() {
        let os = os_info(&sample());
        assert_eq!(os.name, "Windows 11 Pro");
        assert_eq!(os.build, "10.0.22631.4602");
        assert_eq!(hotfixes(&sample()), ["KB5048685"]);
        let o = collect(&sample());
        assert!(o.ok);
        assert_eq!(o.output["manager"], "windows");
        assert_eq!(o.output["os"], "Windows 11 Pro 23H2");
        let pk = o.output["packages"].as_array().unwrap();
        assert!(pk.contains(&json!({"name": "Windows 11 Pro", "version": "10.0.22631.4602"})));
        assert!(pk.contains(&json!({"name": "KB5048685", "version": "hotfix"})));
        assert_eq!(o.output["count"], 5);
    }
}
