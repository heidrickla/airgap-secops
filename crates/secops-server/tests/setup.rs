//! Exercise the same account commands as the installer, using a private test database.
use secops_server::{auth, db};
use std::io::Write;
use std::process::{Command, Output, Stdio};

struct Setup(tempfile::TempDir);

impl Setup {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let data = temp.path().join("data");
        std::fs::write(
            temp.path().join("config.toml"),
            format!("data_dir = '{}'\n", data.display()),
        )
        .unwrap();
        Setup(temp)
    }

    fn cli(&self, args: &[&str], password: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_airgap-secops"))
            .current_dir(self.0.path())
            .args(["--config", "config.toml"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if !password.is_empty() {
            writeln!(child.stdin.take().unwrap(), "{password}").unwrap();
        }
        let out = child.wait_with_output().unwrap();
        if !password.is_empty() {
            for stream in [&out.stdout, &out.stderr] {
                assert!(!String::from_utf8_lossy(stream).contains(password));
            }
        }
        out
    }

    fn add(&self, name: &str, role: &str, pass: &str) -> Output {
        self.cli(
            &[
                "user",
                "add",
                name,
                role,
                "--first-admin",
                "--password-file",
                "-",
            ],
            pass,
        )
    }

    fn admins(&self) -> String {
        let out = self.cli(&["user", "admins"], "");
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    }
}

#[test]
fn status_and_incompatible_modes_cannot_initialize_a_custom_install() {
    let s = Setup::new();
    assert_eq!(s.admins(), "");
    assert!(!s.cli(&["setup", "--check"], "").status.success());
    assert_eq!(
        s.cli(&["setup", "--check", "--https"], "").status.code(),
        Some(2)
    );
    assert_eq!(
        s.cli(&["setup", "--inputs", "--reset-password", "admin"], "")
            .status
            .code(),
        Some(2)
    );
    assert!(!s.0.path().join("data").exists());
}

#[test]
fn interrupted_setup_recovers_an_empty_db_but_never_reinitializes_missing_users() {
    let s = Setup::new();
    std::fs::create_dir(s.0.path().join("data")).unwrap();
    let db = db::open(&s.0.path().join("data/soc.db")).unwrap();
    assert_eq!(s.admins(), "");
    db.execute_batch("CREATE TABLE existing_data (id INTEGER);")
        .unwrap();
    let out = s.cli(&["user", "admins"], "");
    assert!(!out.status.success());
    assert!(!db.table_exists(None, "users").unwrap());
}

#[test]
fn only_one_first_admin_and_recovery_revokes_sessions() {
    let s = Setup::new();
    let first = uuid::Uuid::now_v7().to_string();
    let new = uuid::Uuid::now_v7().to_string();
    assert!(!s.add("alex", "viewer", &first).status.success());
    assert!(s.add("alex", "admin", &first).status.success());
    assert!(!s.add("bob", "admin", &new).status.success());
    assert_eq!(s.admins().trim(), "alex");
    let db = db::open(&s.0.path().join("data/soc.db")).unwrap();
    let (token, session) = auth::login(&db, "alex", &first, 1).unwrap().unwrap();
    assert_eq!(session.role, auth::Role::Admin);
    assert!(auth::session(&db, &token).unwrap().is_some());
    let reset = |user: &str| {
        s.cli(
            &[
                "user",
                "passwd",
                user,
                "--admin-only",
                "--password-file",
                "-",
            ],
            &new,
        )
    };
    auth::create_user(&db, "viewer", &first, auth::Role::Viewer).unwrap();
    assert!(!reset("viewer").status.success());
    assert!(reset("alex").status.success());
    assert!(auth::session(&db, &token).unwrap().is_none());
    assert!(auth::login(&db, "alex", &first, 1).unwrap().is_none());
    assert!(auth::login(&db, "alex", &new, 1).unwrap().is_some());
    assert_eq!(s.admins().trim(), "alex");
}
