use super::ParserRegistry;
use secops_core::{Event, Severity};

/// Runs the default registry over one message from `program`.
fn parse(program: &str, msg: &str) -> (Event, Option<&'static str>) {
    let mut ev = Event::new("syslog", "host1", msg);
    ev.process = (!program.is_empty()).then(|| program.to_owned());
    let picked = ParserRegistry::default().apply(&mut ev);
    (ev, picked)
}

fn field<'a>(ev: &'a Event, k: &str) -> &'a str {
    ev.fields.get(k).map(String::as_str).unwrap_or("")
}

#[test]
fn sshd_accepted_password() {
    let (ev, p) = parse(
        "sshd",
        "Accepted password for bob from 192.168.1.20 port 51234 ssh2",
    );
    assert_eq!(p, Some("sshd"));
    assert_eq!(ev.kind, "sshd");
    assert_eq!(ev.action.as_deref(), Some("login_success"));
    assert_eq!(ev.user.as_deref(), Some("bob"));
    assert_eq!(ev.src_ip.as_deref(), Some("192.168.1.20"));
    assert_eq!(field(&ev, "ssh.method"), "password");
    assert_eq!(field(&ev, "src_port"), "51234");
}

#[test]
fn sshd_accepted_publickey_keeps_fingerprint() {
    let (ev, _) = parse(
        "sshd",
        "Accepted publickey for root from 10.0.0.9 port 40022 ssh2: ED25519 SHA256:abc123XYZ",
    );
    assert_eq!(ev.action.as_deref(), Some("login_success"));
    assert_eq!(field(&ev, "ssh.method"), "publickey");
    assert_eq!(field(&ev, "ssh.key"), "ED25519 SHA256:abc123XYZ");
}

#[test]
fn sshd_failed_password_for_invalid_user() {
    let (ev, _) = parse(
        "sshd",
        "Failed password for invalid user admin from 203.0.113.7 port 52311 ssh2",
    );
    assert_eq!(ev.action.as_deref(), Some("login_failure"));
    assert_eq!(ev.user.as_deref(), Some("admin"));
    assert_eq!(ev.src_ip.as_deref(), Some("203.0.113.7"));
    assert_eq!(field(&ev, "ssh.invalid_user"), "true");
    assert!(ev.severity >= Severity::Low);
}

#[test]
fn sshd_failed_publickey_and_ipv6() {
    let (ev, _) = parse(
        "sshd",
        "Failed publickey for bob from 2001:db8::5 port 2222 ssh2: RSA SHA256:zzz",
    );
    assert_eq!(ev.action.as_deref(), Some("login_failure"));
    assert_eq!(ev.src_ip.as_deref(), Some("2001:db8::5"));
}

#[test]
fn sshd_invalid_user_line() {
    let (ev, _) = parse("sshd", "Invalid user oracle from 198.51.100.4 port 40110");
    assert_eq!(ev.action.as_deref(), Some("login_failure"));
    assert_eq!(ev.user.as_deref(), Some("oracle"));
    assert_eq!(ev.src_ip.as_deref(), Some("198.51.100.4"));
}

#[test]
fn sshd_disconnects_have_no_action() {
    let (ev, _) = parse("sshd", "Disconnected from user bob 192.168.1.20 port 51234");
    assert_eq!(ev.action, None);
    assert_eq!(ev.user.as_deref(), Some("bob"));
    assert_eq!(field(&ev, "ssh.event"), "disconnect");

    let (ev, _) = parse(
        "sshd",
        "Connection closed by authenticating user root 203.0.113.9 port 60001 [preauth]",
    );
    assert_eq!(ev.user.as_deref(), Some("root"));
    assert_eq!(ev.src_ip.as_deref(), Some("203.0.113.9"));
    assert_eq!(field(&ev, "ssh.preauth"), "true");

    let (ev, _) = parse(
        "sshd",
        "Received disconnect from 203.0.113.9 port 60001:11: Bye Bye [preauth]",
    );
    assert_eq!(ev.src_ip.as_deref(), Some("203.0.113.9"));
    assert_eq!(field(&ev, "ssh.event"), "disconnect");
}

#[test]
fn sshd_max_attempts_and_pam_failure() {
    let (ev, _) = parse(
        "sshd",
        "error: maximum authentication attempts exceeded for root from 203.0.113.9 port 60001 ssh2 [preauth]",
    );
    assert_eq!(ev.action.as_deref(), Some("login_failure"));
    assert!(ev.severity >= Severity::Medium);

    let (ev, _) = parse(
        "sshd",
        "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root",
    );
    assert_eq!(ev.action.as_deref(), Some("login_failure"));
    assert_eq!(ev.user.as_deref(), Some("root"));
    assert_eq!(ev.src_ip.as_deref(), Some("203.0.113.9"));
}

#[test]
fn sudo_command() {
    let (ev, p) = parse(
        "sudo",
        "bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/usr/bin/apt update",
    );
    assert_eq!(p, Some("sudo"));
    assert_eq!(ev.action.as_deref(), Some("privilege_escalation"));
    assert_eq!(ev.user.as_deref(), Some("bob"));
    assert_eq!(field(&ev, "sudo.target_user"), "root");
    assert_eq!(field(&ev, "sudo.command"), "/usr/bin/apt update");
    assert_eq!(field(&ev, "sudo.tty"), "pts/0");
    assert_eq!(field(&ev, "outcome"), "success");
}

#[test]
fn sudo_command_keeps_semicolons_in_the_command() {
    let (ev, _) = parse(
        "sudo",
        "bob : TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/sh -c 'id ; whoami'",
    );
    assert_eq!(field(&ev, "sudo.command"), "/bin/sh -c 'id ; whoami'");
}

#[test]
fn sudo_failures() {
    let (ev, _) = parse(
        "sudo",
        "alice : 3 incorrect password attempts ; TTY=pts/2 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash",
    );
    assert_eq!(ev.action.as_deref(), Some("login_failure"));
    assert_eq!(field(&ev, "outcome"), "failure");
    assert!(ev.severity >= Severity::Medium);

    let (ev, _) = parse(
        "sudo",
        "mallory : user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat /etc/shadow",
    );
    assert_eq!(ev.action.as_deref(), Some("privilege_escalation"));
    assert_eq!(field(&ev, "outcome"), "failure");
    assert_eq!(ev.user.as_deref(), Some("mallory"));
}

#[test]
fn sudo_pam_session_and_auth_failure() {
    let (ev, _) = parse(
        "sudo",
        "pam_unix(sudo:session): session opened for user root(uid=0) by bob(uid=1000)",
    );
    assert_eq!(ev.action.as_deref(), Some("privilege_escalation"));
    assert_eq!(ev.user.as_deref(), Some("bob"));
    assert_eq!(field(&ev, "sudo.target_user"), "root");

    let (ev, _) = parse(
        "sudo",
        "pam_unix(sudo:auth): authentication failure; logname=bob uid=1000 euid=0 tty=/dev/pts/0 ruser=bob rhost=  user=bob",
    );
    assert_eq!(ev.action.as_deref(), Some("login_failure"));
    assert_eq!(ev.user.as_deref(), Some("bob"));
}

#[test]
fn su_session() {
    let (ev, _) = parse(
        "su",
        "pam_unix(su:session): session opened for user root(uid=0) by bob(uid=1000)",
    );
    assert_eq!(ev.action.as_deref(), Some("privilege_escalation"));
    assert_eq!(field(&ev, "sudo.via"), "su");
}

#[test]
fn systemd_unit_started() {
    let (ev, p) = parse(
        "systemd",
        "Started nginx.service - A high performance web server.",
    );
    assert_eq!(p, Some("systemd"));
    assert_eq!(ev.action.as_deref(), Some("process_start"));
    assert_eq!(field(&ev, "systemd.unit"), "nginx.service");
}

#[test]
fn systemd_session_started_names_the_user() {
    let (ev, _) = parse("systemd", "Started Session 42 of User bob.");
    assert_eq!(ev.action.as_deref(), Some("process_start"));
    assert_eq!(ev.user.as_deref(), Some("bob"));
    assert_eq!(field(&ev, "systemd.session"), "42");
}

#[test]
fn systemd_failures_raise_severity() {
    let (ev, _) = parse("systemd", "nginx.service: Failed with result 'exit-code'.");
    assert_eq!(field(&ev, "systemd.unit"), "nginx.service");
    assert_eq!(field(&ev, "systemd.result"), "exit-code");
    assert!(ev.severity >= Severity::Medium);

    let (ev, _) = parse("systemd", "Failed to start Postfix Mail Transport Agent.");
    assert_eq!(field(&ev, "systemd.event"), "failed");

    let (ev, _) = parse(
        "systemd",
        "cron.service: Main process exited, code=exited, status=1/FAILURE",
    );
    assert_eq!(field(&ev, "systemd.exit_status"), "1/FAILURE");
}

#[test]
fn logind_new_session_is_a_login() {
    let (ev, _) = parse("systemd-logind", "New session 7 of user bob.");
    assert_eq!(ev.action.as_deref(), Some("login_success"));
    assert_eq!(ev.user.as_deref(), Some("bob"));
    assert_eq!(ev.kind, "systemd");
}

#[test]
fn systemd_listening_names_the_manager() {
    let parse_pid = |pid: &str, msg: &str| {
        let mut ev = Event::new("syslog", "host1", msg);
        ev.process = Some("systemd".into());
        if !pid.is_empty() {
            ev.fields.insert("process.pid".into(), pid.into());
        }
        ParserRegistry::default().apply(&mut ev);
        ev
    };
    let user = parse_pid(
        "2231",
        "Listening on GnuPG cryptographic agent and passphrase cache.",
    );
    assert_eq!(field(&user, "systemd.event"), "listening");
    assert_eq!(field(&user, "systemd.manager"), "user");
    assert_eq!(
        field(&user, "systemd.description"),
        "GnuPG cryptographic agent and passphrase cache"
    );
    assert_eq!(
        user.message,
        "Listening on GnuPG cryptographic agent and passphrase cache."
    );

    let system = parse_pid("1", "Listening on OpenBSD Secure Shell server socket.");
    assert_eq!(field(&system, "systemd.manager"), "system");

    let unknown = parse_pid(
        "",
        "Listening on dbus.socket - D-Bus System Message Bus Socket.",
    );
    assert_eq!(field(&unknown, "systemd.manager"), "");
    assert_eq!(field(&unknown, "systemd.unit"), "dbus.socket");

    // Journald through GELF carries the user unit instead of a syslog pid.
    let mut ev = Event::new(
        "gelf",
        "web1",
        "Listening on GnuPG network certificate management daemon.",
    );
    ev.process = Some("systemd".into());
    ev.fields
        .insert("SYSTEMD_USER_UNIT".into(), "dirmngr.socket".into());
    ParserRegistry::default().apply(&mut ev);
    assert_eq!(field(&ev, "systemd.manager"), "user");
    let mut ev = Event::new("gelf", "web1", "Listening on Docker Socket for the API.");
    ev.process = Some("systemd".into());
    ev.fields.insert("SYSTEMD_UNIT".into(), "init.scope".into());
    ParserRegistry::default().apply(&mut ev);
    assert_eq!(field(&ev, "systemd.manager"), "system");
}

#[test]
fn journald_gelf_unit_field() {
    let mut ev = Event::new("gelf", "web1", "Reloading configuration");
    ev.fields
        .insert("SYSTEMD_UNIT".into(), "caddy.service".into());
    let p = ParserRegistry::default().apply(&mut ev);
    assert_eq!(p, Some("systemd"));
    assert_eq!(ev.kind, "journald");
    assert_eq!(field(&ev, "systemd.unit"), "caddy.service");
}

#[test]
fn nftables_drop_line() {
    let (ev, p) = parse(
        "kernel",
        "[nft-drop] IN=eth0 OUT= MAC=aa:bb:cc:dd:ee:ff:11:22:33:44:55:66:08:00 SRC=203.0.113.50 DST=10.0.0.5 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=1234 DF PROTO=TCP SPT=44321 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0",
    );
    assert_eq!(p, Some("firewall"));
    assert_eq!(ev.kind, "nftables");
    assert_eq!(ev.action.as_deref(), Some("connection_blocked"));
    assert_eq!(ev.src_ip.as_deref(), Some("203.0.113.50"));
    assert_eq!(ev.dst_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(field(&ev, "dst_port"), "22");
    assert_eq!(field(&ev, "src_port"), "44321");
    assert_eq!(field(&ev, "network.protocol"), "tcp");
    assert_eq!(field(&ev, "iface.in"), "eth0");
    assert_eq!(field(&ev, "tcp.flags"), "SYN");
}

#[test]
fn iptables_drop_line_and_udp() {
    let (ev, _) = parse(
        "kernel",
        "IPTABLES-DROPPED: IN=eth1 OUT= MAC= SRC=198.51.100.23 DST=10.0.0.1 LEN=78 TOS=0x00 TTL=60 ID=0 PROTO=UDP SPT=5353 DPT=161 LEN=58",
    );
    assert_eq!(ev.kind, "iptables");
    assert_eq!(ev.action.as_deref(), Some("connection_blocked"));
    assert_eq!(field(&ev, "network.protocol"), "udp");
    assert_eq!(field(&ev, "firewall.prefix"), "IPTABLES-DROPPED:");
}

#[test]
fn firewall_accept_prefix_is_not_a_block() {
    let (ev, _) = parse(
        "kernel",
        "FW-ACCEPT IN=lo OUT= SRC=127.0.0.1 DST=127.0.0.1 LEN=40 PROTO=TCP SPT=1 DPT=2",
    );
    assert_eq!(ev.action, None);
}

#[test]
fn firewall_ipv6() {
    let (ev, _) = parse(
        "kernel",
        "[UFW BLOCK] IN=eth0 OUT= MAC= SRC=2001:0db8:0000:0000:0000:0000:0000:0001 DST=2001:0db8:0000:0000:0000:0000:0000:0002 LEN=60 PROTO=ICMPv6 TYPE=128 CODE=0",
    );
    assert_eq!(ev.action.as_deref(), Some("connection_blocked"));
    assert!(ev.src_ip.as_deref().unwrap().starts_with("2001:"));
}

#[test]
fn unifi_firewall_rule_drop() {
    let (ev, p) = parse(
        "",
        "[WAN_IN-4000-D] IN=eth8 OUT=br0 MAC=74:ac:b9:00:00:01:aa:bb:cc:dd:ee:ff:08:00 SRC=185.220.101.4 DST=192.168.1.50 LEN=44 TOS=0x00 TTL=237 ID=54321 PROTO=TCP SPT=40404 DPT=3389 WINDOW=1024 RES=0x00 SYN URGP=0",
    );
    assert_eq!(p, Some("unifi"));
    assert_eq!(ev.kind, "unifi");
    assert_eq!(ev.action.as_deref(), Some("connection_blocked"));
    assert_eq!(field(&ev, "unifi.ruleset"), "WAN_IN");
    assert_eq!(field(&ev, "unifi.rule"), "4000");
    assert_eq!(field(&ev, "unifi.verdict"), "drop");
    assert_eq!(field(&ev, "dst_port"), "3389");
}

#[test]
fn unifi_firewall_accept_has_no_block_action() {
    let (ev, _) = parse(
        "kernel",
        "[LAN_IN-2000-A] IN=br0 OUT=eth8 MAC= SRC=192.168.1.10 DST=1.1.1.1 LEN=60 PROTO=UDP SPT=5000 DPT=53",
    );
    assert_eq!(ev.kind, "unifi");
    assert_eq!(ev.action, None);
    assert_eq!(field(&ev, "unifi.verdict"), "accept");
}

#[test]
fn unifi_ips_text_alert() {
    let (ev, _) = parse(
        "",
        "IPS Alert 2: Attempted Administrator Privilege Gain. Signature: ET EXPLOIT Apache Log4j RCE Attempt (CVE-2021-44228). From: 185.220.101.4:45612, to: 192.168.1.50:8080, protocol: TCP",
    );
    assert_eq!(ev.kind, "unifi");
    assert_eq!(ev.action.as_deref(), Some("ids_alert"));
    assert_eq!(ev.src_ip.as_deref(), Some("185.220.101.4"));
    assert_eq!(ev.dst_ip.as_deref(), Some("192.168.1.50"));
    assert_eq!(field(&ev, "dst_port"), "8080");
    assert!(field(&ev, "ids.signature").starts_with("ET EXPLOIT Apache Log4j"));
    assert_eq!(ev.severity, Severity::High);
}

#[test]
fn unifi_ips_scan_is_low() {
    let (ev, _) = parse(
        "",
        "IPS Alert 1: Detection of a Network Scan. Signature: ET SCAN Potential SSH Scan. From: 203.0.113.9:50000, to: 192.168.1.1:22, protocol: TCP",
    );
    assert_eq!(ev.severity, Severity::Low);
}

#[test]
fn unifi_cef_threat_alert() {
    let (ev, _) = parse(
        "",
        "CEF:0|Ubiquiti|UniFi Network|8.1.113|544|Threat Detected and Blocked|8|UNIFIcategory=Security Detections src=203.0.113.9 spt=40000 dst=192.168.1.20 dpt=443 proto=TCP msg=ET MALWARE Cobalt Strike Beacon",
    );
    assert_eq!(ev.kind, "unifi");
    assert_eq!(ev.action.as_deref(), Some("ids_alert"));
    assert_eq!(ev.src_ip.as_deref(), Some("203.0.113.9"));
    assert_eq!(field(&ev, "dst_port"), "443");
    assert_eq!(
        field(&ev, "ids.signature"),
        "ET MALWARE Cobalt Strike Beacon"
    );
    assert_eq!(ev.severity, Severity::High);
}

#[test]
fn unifi_cef_non_security_event_is_not_an_alert() {
    let (ev, _) = parse(
        "",
        "CEF:0|Ubiquiti|UniFi Network|8.1.113|101|Admin Accessed UniFi Network|1|UNIFIcategory=System suser=admin src=192.168.1.5 msg=admin logged in",
    );
    assert_eq!(ev.kind, "unifi");
    assert_eq!(ev.action, None);
    assert_eq!(ev.user.as_deref(), Some("admin"));
}

#[test]
fn esxi_hostd_login() {
    let (ev, p) = parse("Hostd", "Accepted password for user root from 10.0.0.77");
    assert_eq!(p, Some("esxi"));
    assert_eq!(ev.kind, "esxi");
    assert_eq!(ev.action.as_deref(), Some("login_success"));
    assert_eq!(ev.user.as_deref(), Some("root"));
    assert_eq!(ev.src_ip.as_deref(), Some("10.0.0.77"));
    assert_eq!(field(&ev, "auth.privileged"), "true");
}

#[test]
fn esxi_failed_logins() {
    let (ev, _) = parse("Hostd", "Event 5821 : Cannot login root@203.0.113.9");
    assert_eq!(ev.action.as_deref(), Some("login_failure"));
    assert_eq!(ev.src_ip.as_deref(), Some("203.0.113.9"));

    let (ev, _) = parse("Hostd", "Rejected password for user admin from 203.0.113.9");
    assert_eq!(ev.action.as_deref(), Some("login_failure"));
    assert_eq!(ev.user.as_deref(), Some("admin"));

    let (ev, _) = parse(
        "Hostd",
        "Remote access for ESXi local user account 'root' has been locked for 900 seconds after 10 failed login attempts.",
    );
    assert_eq!(field(&ev, "esxi.event"), "account_locked");
    assert!(ev.severity >= Severity::Medium);
}

#[test]
fn esxi_vpxa_session_event() {
    let (ev, _) = parse(
        "Vpxa",
        "Event [4711] [1-1] [2026-12-14T10:12:11.123Z] [vim.event.UserLoginSessionEvent] [info] [root] [] [4711] [User root@10.0.0.5 logged in as pyvmomi]",
    );
    assert_eq!(ev.action.as_deref(), Some("login_success"));
    assert_eq!(ev.src_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(field(&ev, "esxi.client"), "pyvmomi");
}

#[test]
fn esxi_lockdown_and_services() {
    let (ev, _) = parse(
        "Hostd",
        "Lockdown mode has been disabled for host esx1.example",
    );
    assert_eq!(ev.action.as_deref(), Some("config_change"));
    assert_eq!(field(&ev, "esxi.lockdown"), "disabled");

    let (ev, _) = parse("Hostd", "Administrator access to the host has been enabled");
    assert_eq!(field(&ev, "esxi.lockdown"), "disabled");

    let (ev, _) = parse("Hostd", "SSH access has been enabled");
    assert_eq!(field(&ev, "esxi.service"), "ssh");
    assert_eq!(field(&ev, "esxi.state"), "enabled");
}

#[test]
fn esxi_ssh_login_uses_the_sshd_parser() {
    let (ev, p) = parse(
        "sshd",
        "Accepted keyboard-interactive/pam for root from 10.0.0.5 port 4567 ssh2",
    );
    assert_eq!(p, Some("sshd"));
    assert_eq!(ev.action.as_deref(), Some("login_success"));
    assert_eq!(field(&ev, "ssh.method"), "keyboard-interactive/pam");
}

#[test]
fn homeassistant_login_failure() {
    let (ev, p) = parse(
        "homeassistant",
        "2026-12-14 10:12:11.123 WARNING (MainThread) [homeassistant.components.http.ban] Login attempt or request with invalid authentication from 192.168.1.50 (192.168.1.50). Requested URL: '/auth/token'. (Mozilla/5.0 (X11; Linux x86_64))",
    );
    assert_eq!(p, Some("homeassistant"));
    assert_eq!(ev.kind, "homeassistant");
    assert_eq!(ev.action.as_deref(), Some("login_failure"));
    assert_eq!(ev.src_ip.as_deref(), Some("192.168.1.50"));
    assert_eq!(field(&ev, "http.url"), "/auth/token");
    assert!(field(&ev, "http.user_agent").starts_with("Mozilla/5.0"));
}

#[test]
fn homeassistant_login_failure_from_a_name_uses_the_address() {
    let (ev, _) = parse(
        "",
        "Login attempt or request with invalid authentication from phone.example (10.0.0.44). Requested URL: '/api/websocket'.",
    );
    assert_eq!(ev.src_ip.as_deref(), Some("10.0.0.44"));
}

#[test]
fn useradd_creates_an_account() {
    let (ev, _) = parse(
        "useradd",
        "new user: name=svc-backup, UID=1005, GID=1005, home=/home/svc-backup, shell=/bin/bash, from=/dev/pts/0",
    );
    assert_eq!(ev.action.as_deref(), Some("account_created"));
    assert_eq!(ev.user.as_deref(), Some("svc-backup"));
    assert_eq!(field(&ev, "account.uid"), "1005");
}

#[test]
fn adding_a_user_to_sudo_is_a_config_change() {
    let (ev, _) = parse("usermod", "add 'bob' to group 'sudo'");
    assert_eq!(ev.action.as_deref(), Some("config_change"));
    assert!(ev.severity >= Severity::Medium);
}

#[test]
fn key_value_fallback() {
    let (ev, p) = parse(
        "",
        r#"time=2026-12-14T10:00:00Z user=carol src=10.1.2.3 dst=10.9.9.9 action=login_failure level=warning app="vpn gateway" reason="bad password""#,
    );
    assert_eq!(p, Some("kv"));
    assert_eq!(ev.kind, "kv");
    assert_eq!(ev.user.as_deref(), Some("carol"));
    assert_eq!(ev.src_ip.as_deref(), Some("10.1.2.3"));
    assert_eq!(ev.dst_ip.as_deref(), Some("10.9.9.9"));
    assert_eq!(ev.action.as_deref(), Some("login_failure"));
    assert_eq!(ev.process.as_deref(), Some("vpn gateway"));
    assert_eq!(ev.severity, Severity::Medium);
    assert_eq!(field(&ev, "reason"), "bad password");
}

#[test]
fn key_value_keeps_unknown_actions_out_of_the_vocabulary_field() {
    let (ev, _) = parse("", "action=frobnicate user=x");
    assert_eq!(ev.action, None);
    assert_eq!(field(&ev, "action_raw"), "frobnicate");
}

#[test]
fn plain_text_matches_nothing() {
    let (ev, p) = parse("cron", "(root) CMD (run-parts /etc/cron.hourly)");
    assert_eq!(p, None);
    assert_eq!(ev.kind, "unknown");
    let (_, p) = parse("", "one stray a=b only");
    assert_eq!(p, None);
}

#[test]
fn program_match_wins_over_content_order() {
    // The sshd line also has key=value-looking text; the program decides.
    let (_, p) = parse(
        "sshd",
        "Accepted password for bob from 10.0.0.1 port 22 ssh2",
    );
    assert_eq!(p, Some("sshd"));
}
