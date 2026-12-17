use super::*;
use secops_core::deception::field;
use secops_core::{Event, Severity};
use time::macros::datetime;

const NOW: OffsetDateTime = datetime!(2026-12-15 12:00 UTC);

fn store(settings: Settings) -> Deception {
    Deception::new(Connection::open_in_memory().unwrap(), settings).unwrap()
}

fn full() -> Deception {
    store(Settings {
        dns_zone: Some("Canary.Example.".into()),
        url_base: Some("https://soc.example:8443/".into()),
    })
}

fn listener(agent: &str, protocol: Protocol) -> NewListener {
    NewListener {
        agent_id: agent.into(),
        protocol,
        port: None,
        bind: None,
        name: None,
        banner: None,
        hostname: None,
    }
}

fn token(kind: TokenKind, agent: Option<&str>) -> NewToken {
    NewToken {
        kind,
        label: format!("{} token", kind.as_str()),
        agent_id: agent.map(Into::into),
        path: None,
        format: None,
    }
}

fn agent_event(kind: &str, agent: &str, fields: &[(&str, &str)]) -> Event {
    let mut e = Event::new("agent", "web01", "touch");
    e.time = NOW;
    e.received = NOW;
    e.kind = kind.into();
    e.severity = Severity::High;
    e.src_ip = Some("10.0.0.66".into());
    e.fields.insert("agent.id".into(), agent.into());
    for (k, v) in fields {
        e.fields.insert((*k).into(), (*v).into());
    }
    e
}

#[test]
fn settings_are_normalised_and_checked() {
    let d = full();
    assert_eq!(d.settings().dns_zone.as_deref(), Some("canary.example"));
    assert_eq!(
        d.settings().url_base.as_deref(),
        Some("https://soc.example:8443")
    );
    let bad = Deception::new(
        Connection::open_in_memory().unwrap(),
        Settings {
            dns_zone: Some("not a zone".into()),
            url_base: None,
        },
    );
    assert!(matches!(bad, Err(DeceptionError::Invalid(_))));
    let bad = Deception::new(
        Connection::open_in_memory().unwrap(),
        Settings {
            dns_zone: None,
            url_base: Some("soc.example".into()),
        },
    );
    assert!(matches!(bad, Err(DeceptionError::Invalid(_))));
}

#[test]
fn listeners_reach_their_agents_policy_only_while_enabled() {
    let d = full();
    let ssh = d
        .add_listener(&listener("a1", Protocol::Ssh), "admin", NOW)
        .unwrap();
    assert_eq!(
        (ssh.port, ssh.bind.as_str(), ssh.name.as_str()),
        (22, "0.0.0.0", "ssh-22")
    );
    let mut redis = listener("a1", Protocol::Redis);
    redis.port = Some(16379);
    redis.banner = Some("x".into());
    let redis = d.add_listener(&redis, "admin", NOW).unwrap();
    d.add_listener(&listener("a2", Protocol::Http), "admin", NOW)
        .unwrap();

    // One port per address per agent.
    let again = d.add_listener(&listener("a1", Protocol::Ssh), "admin", NOW);
    assert!(matches!(again, Err(DeceptionError::Conflict(_))));
    // Banners are one printable line.
    let mut bad = listener("a1", Protocol::Tcp);
    bad.banner = Some("line\r\nInjected: yes".into());
    assert!(matches!(
        d.add_listener(&bad, "admin", NOW),
        Err(DeceptionError::Invalid(_))
    ));
    let mut bad = listener("a1", Protocol::Tcp);
    bad.bind = Some("all".into());
    assert!(matches!(
        d.add_listener(&bad, "admin", NOW),
        Err(DeceptionError::Invalid(_))
    ));

    let p = d.policy_for("a1").unwrap();
    assert!(p.enabled);
    assert_eq!(p.listeners.len(), 2);
    p.validate().unwrap();
    d.set_listener_enabled(&ssh.id, false).unwrap();
    let p = d.policy_for("a1").unwrap();
    assert_eq!(
        p.listeners.iter().map(|l| l.port).collect::<Vec<_>>(),
        vec![16379]
    );
    d.delete_listener(&redis.id).unwrap();
    let p = d.policy_for("a1").unwrap();
    assert!(!p.enabled && p.listeners.is_empty() && p.listener_key().is_empty());
    assert!(!d.policy_for("nobody").unwrap().enabled);
    assert!(matches!(
        d.listener(&redis.id),
        Err(DeceptionError::NotFound(_))
    ));
}

#[test]
fn every_token_kind_is_fake_and_shaped_like_the_real_thing() {
    let d = full();
    for kind in TokenKind::ALL {
        let t = d.create_token(&token(kind, None), "admin", NOW).unwrap();
        let body = d.token_content(&t.id).unwrap();
        let text = String::from_utf8_lossy(&body);
        match kind {
            TokenKind::Aws => {
                assert!(t.summary.starts_with("AKIA") && t.summary.len() == 20);
                assert!(text.contains("aws_secret_access_key = "));
            }
            TokenKind::Env => {
                let host = t.dns_name.clone().unwrap();
                assert!(host.starts_with("db-") && host.ends_with(".canary.example"));
                assert!(text.contains(&format!("@{host}:5432/")));
            }
            TokenKind::SshKey => {
                assert!(
                    text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEA")
                );
                assert!(text.ends_with("-----END OPENSSH PRIVATE KEY-----\n"));
                // Not a key: ssh-keygen, when present, refuses it.
                let dir = std::env::temp_dir().join(format!("dcp-key-{}", std::process::id()));
                std::fs::create_dir_all(&dir).unwrap();
                let p = dir.join("id");
                std::fs::write(&p, &body).unwrap();
                let mut perm = std::fs::metadata(&p).unwrap().permissions();
                std::os::unix::fs::PermissionsExt::set_mode(&mut perm, 0o600);
                std::fs::set_permissions(&p, perm).unwrap();
                let out = std::process::Command::new("ssh-keygen")
                    .args(["-y", "-P", "", "-f"])
                    .arg(&p)
                    .output();
                std::fs::remove_dir_all(&dir).unwrap();
                if let Ok(o) = out {
                    assert!(!o.status.success(), "ssh-keygen loaded the fake key");
                }
            }
            TokenKind::Kubeconfig => {
                assert!(t.dns_name.as_deref().unwrap().starts_with("k8s-api-"));
                assert!(text.contains("server: https://k8s-api-"));
            }
            TokenKind::Dns => {
                assert!(t.dns_name.as_deref().unwrap().ends_with(".canary.example"));
                assert!(t.file_name.is_none());
            }
            TokenKind::Url => {
                let url = t.url.clone().unwrap();
                assert!(url.starts_with("https://soc.example:8443/api/deception/t/"));
                assert_eq!(text.trim(), url);
            }
            TokenKind::Document => {
                assert!(text.contains(&format!("<img src=\"{}\"", t.url.clone().unwrap())));
                assert_eq!(t.file_name.as_deref(), Some("document-token.html"));
            }
        }
    }
    // Two tokens never share a secret.
    let a = d
        .create_token(&token(TokenKind::Aws, None), "admin", NOW)
        .unwrap();
    let b = d
        .create_token(&token(TokenKind::Aws, None), "admin", NOW)
        .unwrap();
    assert_ne!(a.summary, b.summary);
    let mut docx = token(TokenKind::Document, Some("a1"));
    docx.format = Some(DocFormat::Docx);
    let t = d.create_token(&docx, "admin", NOW).unwrap();
    assert_eq!(
        t.path.as_deref(),
        Some("/root/Documents/network-passwords.docx")
    );
    assert!(d.token_content(&t.id).unwrap().starts_with(b"PK\x03\x04"));
}

#[test]
fn tokens_that_need_settings_say_so_and_paths_are_checked() {
    let d = store(Settings::default());
    for kind in [TokenKind::Dns, TokenKind::Url, TokenKind::Document] {
        let e = d
            .create_token(&token(kind, None), "admin", NOW)
            .unwrap_err();
        assert!(e.to_string().contains("deception"), "{e}");
    }
    // Without a zone the fake hosts are plain names, not canaries.
    let t = d
        .create_token(&token(TokenKind::Env, None), "admin", NOW)
        .unwrap();
    assert!(t.dns_name.is_none());
    for path in ["relative/.env", "/a/../etc/shadow", "/dir/"] {
        let mut n = token(TokenKind::Env, Some("a1"));
        n.path = Some(path.into());
        assert!(matches!(
            d.create_token(&n, "admin", NOW),
            Err(DeceptionError::Invalid(_))
        ));
    }
    let e = d
        .create_token(&token(TokenKind::Dns, Some("a1")), "admin", NOW)
        .unwrap_err();
    assert!(matches!(e, DeceptionError::Invalid(_)));
    let mut n = token(TokenKind::Aws, None);
    n.format = Some(DocFormat::Docx);
    assert!(d.create_token(&n, "admin", NOW).is_err());
    d.create_token(&token(TokenKind::Aws, Some("a1")), "admin", NOW)
        .unwrap();
    let twice = d.create_token(&token(TokenKind::Aws, Some("a1")), "admin", NOW);
    assert!(matches!(twice, Err(DeceptionError::Conflict(_))));
}

#[test]
fn planted_files_reach_only_their_agent_and_leave_on_delete() {
    use base64::Engine;
    let d = full();
    let t = d
        .create_token(&token(TokenKind::Aws, Some("a1")), "admin", NOW)
        .unwrap();
    d.create_token(&token(TokenKind::Kubeconfig, None), "admin", NOW)
        .unwrap();
    assert_eq!(t.path.as_deref(), Some("/root/.aws/credentials"));
    let p = d.policy_for("a1").unwrap();
    assert!(p.enabled && p.listeners.is_empty());
    assert_eq!(p.files.len(), 1);
    let body = base64::engine::general_purpose::STANDARD
        .decode(&p.files[0].content_b64)
        .unwrap();
    assert_eq!(body, d.token_content(&t.id).unwrap());
    assert_eq!(p.files[0].mode, 0o600);
    assert!(d.policy_for("a2").unwrap().files.is_empty());
    d.delete_token(&t.id).unwrap();
    assert!(!d.policy_for("a1").unwrap().enabled);
}

#[test]
fn agent_reports_count_against_their_own_listeners_and_tokens() {
    let d = full();
    let l = d
        .add_listener(&listener("a1", Protocol::Ssh), "admin", NOW)
        .unwrap();
    let t = d
        .create_token(&token(TokenKind::Env, Some("a1")), "admin", NOW)
        .unwrap();
    let mut batch = vec![
        agent_event(
            "deception.ssh",
            "a1",
            &[
                (field::LISTENER_ID, &l.id),
                ("source.port", "50122"),
                ("destination.port", "22"),
                ("network.community_id", "1:abc"),
            ],
        ),
        agent_event("deception.file", "a1", &[(field::TOKEN_ID, &t.id)]),
        // Another agent naming a1's listener and token: kept, not counted.
        agent_event("deception.ssh", "a2", &[(field::LISTENER_ID, &l.id)]),
        agent_event("deception.file", "a2", &[(field::TOKEN_ID, &t.id)]),
        agent_event("edr.process", "a1", &[]),
    ];
    let touches = d.observe(&mut batch, NOW).unwrap();
    assert_eq!(touches.len(), 4);
    assert_eq!(batch.len(), 5, "nothing derived");
    assert_eq!(d.listener(&l.id).unwrap().touches, 1);
    assert_eq!(d.listener(&l.id).unwrap().last_touched, Some(NOW));
    assert_eq!(d.token(&t.id).unwrap().touches, 1);
    let tl = d.touches(&TouchFilter::default()).unwrap();
    assert_eq!(tl.len(), 4);
    let ssh = tl
        .iter()
        .find(|x| x.kind == "deception.ssh" && x.agent_id.as_deref() == Some("a1"))
        .unwrap();
    assert_eq!(ssh.target.as_deref(), Some("ssh-22"));
    assert_eq!((ssh.src_port, ssh.dst_port), (Some(50122), Some(22)));
    assert_eq!(ssh.community_id.as_deref(), Some("1:abc"));
    let by_token = d
        .touches(&TouchFilter {
            token: Some(t.id.clone()),
            ..TouchFilter::default()
        })
        .unwrap();
    assert_eq!(by_token.len(), 2);
    assert_eq!(by_token[0].target.as_deref(), Some("env token"));
    let s = d.summary(NOW).unwrap();
    assert_eq!(
        (s.touches_24h, s.sources_24h, s.listeners, s.tokens),
        (4, 1, 1, 1)
    );
    assert_eq!(d.prune(NOW + time::Duration::days(90), 90).unwrap(), 0);
    assert_eq!(d.prune(NOW + time::Duration::days(91), 90).unwrap(), 4);
}

#[test]
fn a_lookup_of_a_canary_name_or_a_fetch_of_a_canary_url_becomes_a_touch() {
    let d = full();
    let dns = d
        .create_token(&token(TokenKind::Dns, None), "admin", NOW)
        .unwrap();
    let url = d
        .create_token(&token(TokenKind::Url, None), "admin", NOW)
        .unwrap();
    let env = d
        .create_token(&token(TokenKind::Env, None), "admin", NOW)
        .unwrap();
    let name = dns.dns_name.clone().unwrap();
    let slug = url
        .url
        .clone()
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_owned();

    let mut lookup = Event::new("sensor", "sensor01", "dns");
    lookup.kind = "ndr.dns".into();
    lookup.src_ip = Some("10.0.0.66".into());
    lookup.dst_ip = Some("10.0.0.53".into());
    lookup
        .fields
        .insert("dns.question.name".into(), name.to_uppercase());
    lookup
        .fields
        .insert("network.community_id".into(), "1:dnsflow".into());
    let mut env_host = lookup.clone();
    env_host
        .fields
        .insert("dns.question.name".into(), env.dns_name.clone().unwrap());
    let mut fetch = Event::new("zeek", "sensor01", "http");
    fetch.kind = "zeek.http".into();
    fetch.src_ip = Some("10.0.0.67".into());
    fetch
        .fields
        .insert("url.path".into(), format!("/api/deception/t/{slug}"));
    let mut other = lookup.clone();
    other
        .fields
        .insert("dns.question.name".into(), "example.org".into());

    let mut batch = vec![lookup.clone(), env_host, fetch, other, lookup.clone()];
    let touches = d.observe(&mut batch, NOW).unwrap();
    // One for the name, one for the .env's host, one for the URL; the
    // repeated lookup within a minute is one touch.
    assert_eq!(touches.len(), 3, "{touches:#?}");
    let derived: Vec<_> = batch
        .iter()
        .filter(|e| e.kind.starts_with("deception."))
        .collect();
    let d0 = derived
        .iter()
        .find(|e| e.get(field::TOKEN_ID).as_deref() == Some(dns.id.as_str()))
        .unwrap();
    assert_eq!(d0.kind, "deception.dns");
    assert_eq!(d0.severity, Severity::High);
    assert_eq!(d0.src_ip.as_deref(), Some("10.0.0.66"));
    assert_eq!(d0.get("deception.observed_by").as_deref(), Some("ndr.dns"));
    assert_eq!(d0.get("network.community_id").as_deref(), Some("1:dnsflow"));
    assert!(d0.message.contains("dns token"));
    assert!(
        derived.iter().any(|e| e.kind == "deception.url"
            && e.get(field::TOKEN_ID).as_deref() == Some(url.id.as_str()))
    );
    assert_eq!(d.token(&env.id).unwrap().touches, 1);
    assert_eq!(d.token(&dns.id).unwrap().touches, 1);

    // The server's own canary URL answer, then the sensor seeing the same
    // fetch: one touch.
    let hit = d
        .url_hit(&slug, "10.0.0.99", Some("curl/8.5\r\n"), "soc", NOW)
        .unwrap();
    assert_eq!(hit.kind, "deception.url");
    assert_eq!(hit.get("user_agent.original").as_deref(), Some("curl/8.5"));
    let mut seen = Event::new("zeek", "sensor01", "http");
    seen.kind = "zeek.http".into();
    seen.src_ip = Some("10.0.0.99".into());
    seen.fields
        .insert("url.path".into(), format!("/api/deception/t/{slug}"));
    let mut batch = vec![hit, seen];
    assert_eq!(d.observe(&mut batch, NOW).unwrap().len(), 1);
    assert!(
        d.url_hit("unknown", "10.0.0.99", None, "soc", NOW)
            .is_none()
    );
    // A minute later it counts again.
    assert!(
        d.url_hit(
            &slug,
            "10.0.0.99",
            None,
            "soc",
            NOW + time::Duration::seconds(61)
        )
        .is_some()
    );

    // A deleted token no longer matches.
    d.delete_token(&dns.id).unwrap();
    let mut batch = vec![lookup];
    assert!(
        d.observe(&mut batch, NOW + time::Duration::hours(1))
            .unwrap()
            .is_empty()
    );
}
