//! Suricata eve.json and Zeek JSON log ingest: the mapper, HTTP ingest and syslog delivery.

use proptest::prelude::*;
use secops_core::{Event, Severity};
use secops_ingest::{ParserRegistry, engine_event, events_from_json};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::macros::datetime;

const NOW: OffsetDateTime = datetime!(2026-12-15 12:00:00 UTC);

fn map(line: &str) -> Event {
    let v: Value = serde_json::from_str(line).unwrap();
    engine_event(v.as_object().unwrap(), NOW).expect("recognized as an engine record")
}

fn f<'a>(ev: &'a Event, key: &str) -> &'a str {
    ev.fields.get(key).map_or("", String::as_str)
}

const SURICATA_ALERT: &str = r#"{"timestamp":"2026-12-15T10:00:00.123456+0000","flow_id":1234567890123456,"in_iface":"eth1","event_type":"alert","src_ip":"10.0.0.5","src_port":51234,"dest_ip":"10.0.0.9","dest_port":22,"proto":"TCP","community_id":"1:LQU9qZlK+B5F3KDmev6m5PMibrg=","alert":{"action":"allowed","gid":1,"signature_id":2010936,"rev":3,"signature":"ET SCAN Nmap","category":"Attempted Information Leak","severity":2},"app_proto":"ssh","host":"sensor1"}"#;

#[test]
fn suricata_alert() {
    let ev = map(SURICATA_ALERT);
    assert_eq!(ev.kind, "suricata.alert");
    assert_eq!(ev.source, "http");
    assert_eq!(ev.host, "sensor1");
    assert_eq!(ev.action.as_deref(), Some("ids_alert"));
    assert_eq!(ev.severity, Severity::Medium);
    assert_eq!(ev.src_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(ev.dst_ip.as_deref(), Some("10.0.0.9"));
    assert_eq!(f(&ev, "source.port"), "51234");
    assert_eq!(f(&ev, "destination.port"), "22");
    assert_eq!(f(&ev, "network.transport"), "tcp");
    assert_eq!(f(&ev, "network.protocol"), "ssh");
    assert_eq!(f(&ev, "conn.uid"), "1234567890123456");
    assert_eq!(
        f(&ev, "network.community_id"),
        "1:LQU9qZlK+B5F3KDmev6m5PMibrg="
    );
    assert_eq!(f(&ev, "ids.signature"), "ET SCAN Nmap");
    assert_eq!(f(&ev, "ids.signature_id"), "2010936");
    assert_eq!(f(&ev, "ids.category"), "Attempted Information Leak");
    assert_eq!(f(&ev, "ids.severity"), "2");
    assert_eq!(f(&ev, "ids.action"), "allowed");
    assert_eq!(ev.message, "alert ET SCAN Nmap 10.0.0.5 -> 10.0.0.9:22");
    assert_eq!(ev.time, datetime!(2026-12-15 10:00:00.123456 UTC));
    assert!(!ev.message.contains('{'));
}

#[test]
fn suricata_alert_severities() {
    for (sev, want) in [
        (1, Severity::High),
        (2, Severity::Medium),
        (3, Severity::Low),
        (4, Severity::Info),
    ] {
        let line = format!(
            r#"{{"timestamp":"2026-12-15T10:00:00.000000+0000","event_type":"alert","alert":{{"signature":"x","severity":{sev}}}}}"#
        );
        assert_eq!(map(&line).severity, want, "severity {sev}");
    }
}

#[test]
fn suricata_alert_carries_http_metadata() {
    let ev = map(
        r#"{"timestamp":"2026-12-15T10:00:00.000000+0000","event_type":"alert","src_ip":"1.1.1.1","dest_ip":"2.2.2.2","dest_port":80,"proto":"TCP","alert":{"signature":"ET WEB_SERVER SQL","severity":1},"http":{"hostname":"shop.example.com","url":"/a?id=1","http_method":"GET"}}"#,
    );
    assert_eq!(f(&ev, "url.domain"), "shop.example.com");
    assert_eq!(f(&ev, "url.path"), "/a");
    assert_eq!(f(&ev, "url.query"), "id=1");
    assert_eq!(f(&ev, "http.request.method"), "GET");
    assert_eq!(ev.host, "suricata");
}

#[test]
fn suricata_flow() {
    let ev = map(
        r#"{"timestamp":"2026-12-15T10:00:05.000000+0000","flow_id":42,"event_type":"flow","src_ip":"10.0.0.5","src_port":40000,"dest_ip":"93.184.216.34","dest_port":443,"proto":"TCP","app_proto":"tls","flow":{"pkts_toserver":10,"pkts_toclient":12,"bytes_toserver":1200,"bytes_toclient":9800,"start":"2026-12-15T10:00:00.250000+0000","end":"2026-12-15T10:00:03.750000+0000","age":3,"state":"closed","reason":"timeout","alerted":false}}"#,
    );
    assert_eq!(ev.kind, "suricata.flow");
    assert_eq!(f(&ev, "network.bytes_out"), "1200");
    assert_eq!(f(&ev, "network.bytes_in"), "9800");
    assert_eq!(f(&ev, "network.packets_out"), "10");
    assert_eq!(f(&ev, "network.packets_in"), "12");
    assert_eq!(f(&ev, "suricata.flow.state"), "closed");
    assert_eq!(f(&ev, "conn.duration_ms"), "3500");
    assert_eq!(f(&ev, "network.protocol"), "tls");
    assert_eq!(ev.severity, Severity::Info);
    assert_eq!(ev.action, None);
}

#[test]
fn suricata_dns_v2_query_and_answers() {
    let q = map(
        r#"{"timestamp":"2026-12-15T10:00:00.000000+0000","event_type":"dns","src_ip":"10.0.0.5","src_port":53211,"dest_ip":"10.0.0.1","dest_port":53,"proto":"UDP","dns":{"type":"query","id":4660,"rrname":"example.com","rrtype":"A","tx_id":0}}"#,
    );
    assert_eq!(q.kind, "suricata.dns");
    assert_eq!(f(&q, "dns.question.name"), "example.com");
    assert_eq!(f(&q, "dns.question.type"), "A");
    assert_eq!(q.message, "dns query example.com A");
    // v2 answer: one record per answer, rdata and ttl on the dns object.
    let a = map(
        r#"{"timestamp":"2026-12-15T10:00:00.010000+0000","event_type":"dns","src_ip":"10.0.0.1","src_port":53,"dest_ip":"10.0.0.5","dest_port":53211,"proto":"UDP","dns":{"type":"answer","id":4660,"rcode":"NOERROR","rrname":"example.com","rrtype":"A","ttl":300,"rdata":"93.184.216.34"}}"#,
    );
    assert_eq!(f(&a, "dns.response_code"), "NOERROR");
    assert_eq!(f(&a, "dns.answers"), "93.184.216.34");
    assert_eq!(f(&a, "dns.ttl"), "300");
    assert_eq!(a.message, "dns answer example.com A NOERROR");
    // v2 grouped: answers[] on one record.
    let g = map(
        r#"{"timestamp":"2026-12-15T10:00:00.010000+0000","event_type":"dns","dns":{"version":2,"type":"answer","id":1,"rrname":"a.example","rrtype":"A","rcode":"nxdomain","answers":[{"rrname":"a.example","rrtype":"A","ttl":60,"rdata":"1.2.3.4"},{"rrname":"a.example","rrtype":"A","ttl":30,"rdata":"1.2.3.5"}]}}"#,
    );
    assert_eq!(f(&g, "dns.response_code"), "NXDOMAIN");
    assert_eq!(f(&g, "dns.answers"), "1.2.3.4,1.2.3.5");
    assert_eq!(f(&g, "dns.ttl"), "30");
}

#[test]
fn suricata_dns_v3() {
    let ev = map(
        r#"{"timestamp":"2026-12-15T10:00:00.010000+0000","event_type":"dns","src_ip":"10.0.0.1","dest_ip":"10.0.0.5","proto":"UDP","dns":{"version":3,"type":"response","id":4660,"flags":"8180","qr":true,"rd":true,"ra":true,"opcode":0,"rcode":"NOERROR","queries":[{"rrname":"www.example.org","rrtype":"AAAA","tx_id":0,"opcode":0}],"answers":[{"rrname":"www.example.org","rrtype":"CNAME","ttl":600,"rdata":"edge.example.org"},{"rrname":"edge.example.org","rrtype":"AAAA","ttl":120,"rdata":"2001:db8::1"}]}}"#,
    );
    assert_eq!(f(&ev, "dns.question.name"), "www.example.org");
    assert_eq!(f(&ev, "dns.question.type"), "AAAA");
    assert_eq!(f(&ev, "dns.response_code"), "NOERROR");
    assert_eq!(f(&ev, "dns.answers"), "edge.example.org,2001:db8::1");
    assert_eq!(f(&ev, "dns.ttl"), "120");
}

#[test]
fn suricata_tls() {
    let ev = map(
        r#"{"timestamp":"2026-12-15T10:00:00.000000+0000","event_type":"tls","src_ip":"10.0.0.5","src_port":50000,"dest_ip":"203.0.113.9","dest_port":443,"proto":"TCP","tls":{"subject":"CN=bad.example","issuerdn":"CN=bad.example","serial":"01","fingerprint":"aa:bb:cc","sni":"bad.example","version":"TLS 1.2","notbefore":"2026-01-01T00:00:00","notafter":"2027-01-01T00:00:00","ja3":{"hash":"e7d705a3286e19ea42f587b344ee6865","string":"771,..."},"ja3s":{"hash":"b32309a26951912be7dba376398abc3b","string":"771,..."},"ja4":"t13d1516h2_8daaf6152771_b186095e22b6"}}"#,
    );
    assert_eq!(ev.kind, "suricata.tls");
    assert_eq!(f(&ev, "tls.client.server_name"), "bad.example");
    assert_eq!(f(&ev, "tls.version"), "1.2");
    assert_eq!(f(&ev, "tls.client.ja3"), "e7d705a3286e19ea42f587b344ee6865");
    assert_eq!(
        f(&ev, "tls.server.ja3s"),
        "b32309a26951912be7dba376398abc3b"
    );
    assert_eq!(
        f(&ev, "tls.client.ja4"),
        "t13d1516h2_8daaf6152771_b186095e22b6"
    );
    assert_eq!(f(&ev, "tls.server.x509.subject"), "CN=bad.example");
    assert_eq!(f(&ev, "tls.server.x509.issuer"), "CN=bad.example");
    assert_eq!(f(&ev, "tls.server.x509.not_before"), "2026-01-01T00:00:00Z");
    assert_eq!(f(&ev, "tls.server.x509.not_after"), "2027-01-01T00:00:00Z");
    assert_eq!(f(&ev, "tls.server.hash.sha1"), "aa:bb:cc");
    assert_eq!(f(&ev, "tls.server.self_signed"), "true");
}

#[test]
fn suricata_tls_versions_and_ca_signed() {
    let line = |version: &str| {
        format!(
            r#"{{"timestamp":"2026-12-15T10:00:00.000000+0000","event_type":"tls","tls":{{"version":"{version}","subject":"CN=a","issuerdn":"CN=CA"}}}}"#
        )
    };
    assert_eq!(f(&map(&line("TLSv1.3")), "tls.version"), "1.3");
    assert_eq!(f(&map(&line("SSLv3")), "tls.version"), "ssl3");
    let ev = map(&line("TLS 1.2"));
    assert_eq!(f(&ev, "tls.server.self_signed"), "");
}

#[test]
fn suricata_http() {
    let ev = map(
        r#"{"timestamp":"2026-12-15T10:00:00.000000+0000","event_type":"http","src_ip":"10.0.0.5","dest_ip":"198.51.100.4","dest_port":80,"proto":"TCP","app_proto":"http","http":{"hostname":"files.example.com","url":"/dl/a.exe?token=1&x=2","http_user_agent":"curl/8.4.0","http_content_type":"application/octet-stream","http_method":"GET","protocol":"HTTP/1.1","status":200,"length":4096}}"#,
    );
    assert_eq!(ev.kind, "suricata.http");
    assert_eq!(f(&ev, "url.domain"), "files.example.com");
    assert_eq!(f(&ev, "url.path"), "/dl/a.exe");
    assert_eq!(f(&ev, "url.query"), "token=1&x=2");
    assert_eq!(f(&ev, "http.request.method"), "GET");
    assert_eq!(f(&ev, "user_agent.original"), "curl/8.4.0");
    assert_eq!(f(&ev, "http.response.status_code"), "200");
    assert_eq!(f(&ev, "http.response.body.bytes"), "4096");
    assert_eq!(ev.message, "http GET files.example.com/dl/a.exe 200");
}

#[test]
fn suricata_ssh() {
    let ev = map(
        r#"{"timestamp":"2026-12-15T10:00:00.000000+0000","event_type":"ssh","src_ip":"10.0.0.5","dest_ip":"10.0.0.9","dest_port":22,"proto":"TCP","ssh":{"client":{"proto_version":"2.0","software_version":"OpenSSH_9.6","hassh":{"hash":"ae8bd7dd09970555aa4dc2d8d7e5a1b9","string":"curve25519-sha256"}},"server":{"proto_version":"2.0","software_version":"OpenSSH_8.9p1","hassh":{"hash":"b12d2871a1189eff20364cf5333619ee"}}}}"#,
    );
    assert_eq!(f(&ev, "ssh.client"), "SSH-2.0-OpenSSH_9.6");
    assert_eq!(f(&ev, "ssh.server"), "SSH-2.0-OpenSSH_8.9p1");
    assert_eq!(f(&ev, "ssh.hassh"), "ae8bd7dd09970555aa4dc2d8d7e5a1b9");
    assert_eq!(
        f(&ev, "ssh.hassh_server"),
        "b12d2871a1189eff20364cf5333619ee"
    );
}

#[test]
fn suricata_fileinfo() {
    let ev = map(
        r#"{"timestamp":"2026-12-15T10:00:00.000000+0000","event_type":"fileinfo","src_ip":"198.51.100.4","dest_ip":"10.0.0.5","proto":"TCP","http":{"hostname":"files.example.com","url":"/a.exe"},"fileinfo":{"filename":"/a.exe","magic":"PE32 executable","state":"CLOSED","md5":"d41d8cd98f00b204e9800998ecf8427e","sha1":"da39a3ee5e6b4b0d3255bfef95601890afd80709","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","stored":false,"size":4096,"tx_id":0}}"#,
    );
    assert_eq!(ev.kind, "suricata.fileinfo");
    assert_eq!(f(&ev, "file.name"), "/a.exe");
    assert_eq!(f(&ev, "file.md5"), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(
        f(&ev, "file.sha1"),
        "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    );
    assert_eq!(
        f(&ev, "file.sha256"),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(f(&ev, "file.size"), "4096");
    assert_eq!(f(&ev, "file.type"), "PE32 executable");
    assert_eq!(f(&ev, "url.domain"), "files.example.com");
}

#[test]
fn suricata_anomaly_and_unknown_types() {
    let ev = map(
        r#"{"timestamp":"2026-12-15T10:00:00.000000+0000","event_type":"anomaly","src_ip":"10.0.0.5","dest_ip":"10.0.0.9","proto":"TCP","anomaly":{"type":"applayer","event":"APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION","layer":"proto_detect"}}"#,
    );
    assert_eq!(ev.kind, "suricata.anomaly");
    assert_eq!(ev.severity, Severity::Low);
    assert_eq!(f(&ev, "anomaly.type"), "applayer");
    assert_eq!(
        f(&ev, "anomaly.event"),
        "APPLAYER_DETECT_PROTOCOL_ONLY_ONE_DIRECTION"
    );
    assert_eq!(f(&ev, "anomaly.layer"), "proto_detect");
    let smb = map(
        r#"{"timestamp":"2026-12-15T10:00:00.000000+0000","event_type":"smb","src_ip":"10.0.0.5","dest_ip":"10.0.0.9","dest_port":445,"proto":"TCP"}"#,
    );
    assert_eq!(smb.kind, "suricata.smb");
    assert_eq!(smb.src_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(f(&smb, "destination.port"), "445");
}

#[test]
fn zeek_conn_with_flat_id_keys() {
    let ev = map(
        r#"{"ts":1765792800.123456,"uid":"CYJz8k1Gz0aS3dHqW6","id.orig_h":"10.0.0.5","id.orig_p":51000,"id.resp_h":"93.184.216.34","id.resp_p":443,"proto":"tcp","service":"ssl","duration":1.5,"orig_bytes":517,"resp_bytes":4096,"conn_state":"SF","orig_l2_addr":"aa:bb:cc:00:11:22","resp_l2_addr":"dd:ee:ff:33:44:55","orig_pkts":9,"resp_pkts":8,"_system_name":"zeek-edge"}"#,
    );
    assert_eq!(ev.kind, "zeek.conn");
    assert_eq!(ev.host, "zeek-edge");
    assert_eq!(ev.src_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(ev.dst_ip.as_deref(), Some("93.184.216.34"));
    assert_eq!(f(&ev, "source.port"), "51000");
    assert_eq!(f(&ev, "destination.port"), "443");
    assert_eq!(f(&ev, "network.transport"), "tcp");
    assert_eq!(f(&ev, "network.protocol"), "ssl");
    assert_eq!(f(&ev, "conn.uid"), "CYJz8k1Gz0aS3dHqW6");
    assert_eq!(f(&ev, "conn.duration_ms"), "1500");
    assert_eq!(f(&ev, "network.bytes_out"), "517");
    assert_eq!(f(&ev, "network.bytes_in"), "4096");
    assert_eq!(f(&ev, "network.packets_out"), "9");
    assert_eq!(f(&ev, "network.packets_in"), "8");
    assert_eq!(f(&ev, "conn.state"), "SF");
    assert_eq!(f(&ev, "source.mac"), "aa:bb:cc:00:11:22");
    assert_eq!(f(&ev, "destination.mac"), "dd:ee:ff:33:44:55");
    assert_eq!(ev.time.unix_timestamp(), 1765792800);
}

#[test]
fn zeek_nested_id_and_path_and_iso_ts() {
    let ev = map(
        r#"{"_path":"conn","ts":"2026-12-15T10:00:00.500000Z","uid":"C1","id":{"orig_h":"10.0.0.5","orig_p":1234,"resp_h":"10.0.0.9","resp_p":22},"proto":"TCP","orig_bytes":0.0}"#,
    );
    assert_eq!(ev.kind, "zeek.conn");
    assert_eq!(ev.host, "zeek");
    assert_eq!(ev.src_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(f(&ev, "destination.port"), "22");
    assert_eq!(f(&ev, "network.transport"), "tcp");
    assert_eq!(f(&ev, "network.bytes_out"), "0");
    assert_eq!(ev.time, datetime!(2026-12-15 10:00:00.5 UTC));
}

#[test]
fn zeek_dns() {
    let ev = map(
        r#"{"ts":1765792800.0,"uid":"CD1","id.orig_h":"10.0.0.5","id.orig_p":53211,"id.resp_h":"10.0.0.1","id.resp_p":53,"proto":"udp","trans_id":4660,"query":"example.com","qclass_name":"C_INTERNET","qtype_name":"A","rcode_name":"NOERROR","answers":["93.184.216.34","93.184.216.35"],"TTLs":[300.0,60.0]}"#,
    );
    assert_eq!(ev.kind, "zeek.dns");
    assert_eq!(f(&ev, "dns.question.name"), "example.com");
    assert_eq!(f(&ev, "dns.question.type"), "A");
    assert_eq!(f(&ev, "dns.response_code"), "NOERROR");
    assert_eq!(f(&ev, "dns.answers"), "93.184.216.34,93.184.216.35");
    assert_eq!(f(&ev, "dns.ttl"), "60");
    assert_eq!(ev.message, "dns query example.com A NOERROR");
}

#[test]
fn zeek_http_never_keeps_the_password() {
    let ev = map(
        r#"{"ts":1765792800.0,"uid":"CH1","id.orig_h":"10.0.0.5","id.orig_p":40000,"id.resp_h":"198.51.100.4","id.resp_p":80,"method":"POST","host":"login.example.com","uri":"/session?next=%2F","user_agent":"Mozilla/5.0","request_body_len":42,"response_body_len":1024,"status_code":302,"username":"bob","password":"hunter2"}"#,
    );
    assert_eq!(ev.kind, "zeek.http");
    assert_eq!(f(&ev, "http.request.method"), "POST");
    assert_eq!(f(&ev, "url.domain"), "login.example.com");
    assert_eq!(f(&ev, "url.path"), "/session");
    assert_eq!(f(&ev, "url.query"), "next=%2F");
    assert_eq!(f(&ev, "user_agent.original"), "Mozilla/5.0");
    assert_eq!(f(&ev, "http.response.status_code"), "302");
    assert_eq!(f(&ev, "http.request.body.bytes"), "42");
    assert_eq!(f(&ev, "http.response.body.bytes"), "1024");
    assert_eq!(ev.user.as_deref(), Some("bob"));
    let all = format!("{ev:?}");
    assert!(!all.contains("hunter2"));
}

#[test]
fn zeek_ssl() {
    let ev = map(
        r#"{"ts":1765792800.0,"uid":"CS1","id.orig_h":"10.0.0.5","id.orig_p":50000,"id.resp_h":"203.0.113.9","id.resp_p":443,"version":"TLSv12","cipher":"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256","server_name":"bad.example","next_protocol":"h2","established":true,"ja3":"e7d705a3286e19ea42f587b344ee6865","ja3s":"b32309a26951912be7dba376398abc3b","ja4":"t12d1516h2_8daaf6152771_b186095e22b6","ja4s":"t120200_c030_4e8f3b2a1c0d","subject":"CN=bad.example","issuer":"CN=bad.example","validation_status":"self signed certificate"}"#,
    );
    assert_eq!(ev.kind, "zeek.ssl");
    assert_eq!(f(&ev, "tls.version"), "1.2");
    assert_eq!(f(&ev, "tls.client.server_name"), "bad.example");
    assert_eq!(f(&ev, "tls.client.ja3"), "e7d705a3286e19ea42f587b344ee6865");
    assert_eq!(
        f(&ev, "tls.server.ja3s"),
        "b32309a26951912be7dba376398abc3b"
    );
    assert_eq!(
        f(&ev, "tls.client.ja4"),
        "t12d1516h2_8daaf6152771_b186095e22b6"
    );
    assert_eq!(f(&ev, "tls.server.ja4s"), "t120200_c030_4e8f3b2a1c0d");
    assert_eq!(f(&ev, "tls.next_protocol"), "h2");
    assert_eq!(
        f(&ev, "tls.cipher"),
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
    );
    assert_eq!(f(&ev, "tls.server.x509.subject"), "CN=bad.example");
    assert_eq!(f(&ev, "tls.server.x509.issuer"), "CN=bad.example");
    assert_eq!(f(&ev, "tls.server.self_signed"), "true");
    let v13 = map(r#"{"ts":1.0,"uid":"C","version":"TLSv13","cipher":"TLS_AES_256_GCM_SHA384"}"#);
    assert_eq!(f(&v13, "tls.version"), "1.3");
    assert_eq!(f(&v13, "tls.server.self_signed"), "");
}

#[test]
fn zeek_x509_nested_certificate() {
    let ev = map(
        r#"{"ts":1765792800.0,"id":"FvZ4Qq3Pj7Yb0wXa9","certificate":{"version":3,"serial":"0A","subject":"CN=bad.example","issuer":"CN=bad.example","not_valid_before":1735689600.0,"not_valid_after":1767225600.0,"key_alg":"rsaEncryption","key_length":2048},"san":{"dns":["bad.example","www.bad.example"]},"basic_constraints":{"ca":false},"fingerprint":"0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"}"#,
    );
    assert_eq!(ev.kind, "zeek.x509");
    assert_eq!(f(&ev, "tls.server.x509.subject"), "CN=bad.example");
    assert_eq!(f(&ev, "tls.server.x509.issuer"), "CN=bad.example");
    assert_eq!(f(&ev, "tls.server.x509.not_before"), "2025-01-01T00:00:00Z");
    assert_eq!(f(&ev, "tls.server.x509.not_after"), "2026-01-01T00:00:00Z");
    assert_eq!(
        f(&ev, "tls.server.x509.alternative_names"),
        "bad.example,www.bad.example"
    );
    assert_eq!(
        f(&ev, "tls.server.x509.sha256"),
        "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"
    );
    assert_eq!(f(&ev, "tls.server.self_signed"), "true");
}

#[test]
fn zeek_ssh() {
    let ev = map(
        r#"{"ts":1765792800.0,"uid":"CSH1","id.orig_h":"10.0.0.5","id.orig_p":40000,"id.resp_h":"10.0.0.9","id.resp_p":22,"version":2,"auth_success":false,"auth_attempts":3,"direction":"INBOUND","client":"SSH-2.0-OpenSSH_9.6","server":"SSH-2.0-OpenSSH_8.9p1","hassh":"ae8bd7dd09970555aa4dc2d8d7e5a1b9","hasshServer":"x","hassh_server":"b12d2871a1189eff20364cf5333619ee"}"#,
    );
    assert_eq!(ev.kind, "zeek.ssh");
    assert_eq!(f(&ev, "ssh.client"), "SSH-2.0-OpenSSH_9.6");
    assert_eq!(f(&ev, "ssh.server"), "SSH-2.0-OpenSSH_8.9p1");
    assert_eq!(f(&ev, "ssh.hassh"), "ae8bd7dd09970555aa4dc2d8d7e5a1b9");
    assert_eq!(
        f(&ev, "ssh.hassh_server"),
        "b12d2871a1189eff20364cf5333619ee"
    );
    assert_eq!(f(&ev, "ssh.auth_success"), "false");
}

#[test]
fn zeek_dhcp_without_connection_ids() {
    let ev = map(
        r#"{"ts":1765792800.0,"uids":["CDH1"],"client_addr":"10.0.0.50","server_addr":"10.0.0.1","mac":"aa:bb:cc:00:11:22","host_name":"printer-7","client_fqdn":"printer-7.example","assigned_addr":"10.0.0.50","lease_time":86400.0,"msg_types":["DISCOVER","OFFER","REQUEST","ACK"]}"#,
    );
    assert_eq!(ev.kind, "zeek.dhcp");
    assert_eq!(f(&ev, "source.mac"), "aa:bb:cc:00:11:22");
    assert_eq!(f(&ev, "dhcp.hostname"), "printer-7");
    assert_eq!(f(&ev, "dhcp.assigned_ip"), "10.0.0.50");
    assert_eq!(ev.src_ip.as_deref(), Some("10.0.0.50"));
    assert_eq!(f(&ev, "conn.uid"), "CDH1");
}

#[test]
fn zeek_notice() {
    let ev = map(
        r#"{"ts":1765792800.0,"uid":"CN1","id.orig_h":"10.0.0.5","id.orig_p":4000,"id.resp_h":"10.0.0.9","id.resp_p":22,"note":"Scan::Port_Scan","msg":"10.0.0.5 scanned at least 15 unique ports of host 10.0.0.9 in 0m5s","sub":"remote","src":"10.0.0.5","dst":"10.0.0.9","p":22,"actions":["Notice::ACTION_LOG"]}"#,
    );
    assert_eq!(ev.kind, "zeek.notice");
    assert_eq!(ev.severity, Severity::Medium);
    assert_eq!(ev.action, None);
    assert_eq!(f(&ev, "notice.name"), "Scan::Port_Scan");
    assert_eq!(f(&ev, "notice.sub"), "remote");
    assert_eq!(ev.src_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(ev.dst_ip.as_deref(), Some("10.0.0.9"));
    assert_eq!(f(&ev, "destination.port"), "22");
    assert_eq!(
        ev.message,
        "10.0.0.5 scanned at least 15 unique ports of host 10.0.0.9 in 0m5s"
    );
}

#[test]
fn zeek_unknown_line_maps_with_common_fields() {
    let ev = map(
        r#"{"ts":1765792800.0,"uid":"CU1","id.orig_h":"10.0.0.5","id.resp_h":"10.0.0.9","something":"else"}"#,
    );
    assert_eq!(ev.kind, "zeek.unknown");
    assert_eq!(ev.src_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(f(&ev, "conn.uid"), "CU1");
    let weird = map(r#"{"_path":"weird","ts":1765792800.0,"name":"bad_HTTP_request"}"#);
    assert_eq!(weird.kind, "zeek.weird");
}

#[test]
fn other_json_is_not_an_engine_record() {
    for line in [
        r#"{"message":"hello","host":"web1"}"#,
        r#"{"timestamp":"2026-12-15T10:00:00Z","message":"no event type"}"#,
        r#"{"event_type":"alert"}"#,
        r#"{"ts":1.0,"message":"ts alone"}"#,
        r#"{"ts":1.0,"uid":null}"#,
        r#"{"timestamp":5,"event_type":"alert"}"#,
    ] {
        let v: Value = serde_json::from_str(line).unwrap();
        assert!(
            engine_event(v.as_object().unwrap(), NOW).is_none(),
            "{line}"
        );
    }
}

#[test]
fn values_and_lists_are_bounded() {
    let long = "a".repeat(5000);
    let answers: Vec<String> = (0..500)
        .map(|i| format!("10.0.{}.{}", i / 250, i % 250))
        .collect();
    let v =
        json!({"ts": 1.0, "uid": "C1", "query": long, "answers": answers, "TTLs": vec![5.0; 500]});
    let ev = engine_event(v.as_object().unwrap(), NOW).unwrap();
    assert_eq!(f(&ev, "dns.question.name").len(), 1024);
    assert!(ev.message.len() <= 1024);
    let kept = f(&ev, "dns.answers");
    assert!(kept.len() <= 1024);
    assert!(kept.split(',').count() <= 64);
    // A multibyte value is cut on a character boundary rather than panicking.
    let v = json!({"ts": 1.0, "uid": "C1", "query": "é".repeat(2000)});
    let ev = engine_event(v.as_object().unwrap(), NOW).unwrap();
    assert!(f(&ev, "dns.question.name").len() <= 1024);
}

#[test]
fn http_ingest_maps_an_eve_record_and_a_zeek_line() {
    let evs =
        events_from_json(&serde_json::from_str::<Value>(SURICATA_ALERT).unwrap(), NOW).unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].source, "http");
    assert_eq!(evs[0].kind, "suricata.alert");
    assert_eq!(evs[0].received, NOW);
    assert_eq!(f(&evs[0], "ids.signature"), "ET SCAN Nmap");
    assert!(!evs[0].message.starts_with('{'));

    let batch = json!([
        {"ts": 1765792800.0, "uid": "C1", "id.orig_h": "10.0.0.5", "id.resp_h": "10.0.0.9", "conn_state": "S0"},
        {"host": "web1", "message": "plain"},
    ]);
    let evs = events_from_json(&batch, NOW).unwrap();
    assert_eq!(evs[0].kind, "zeek.conn");
    assert_eq!(evs[0].received, NOW);
    assert_eq!(evs[1].kind, "unknown");
    assert_eq!(evs[1].message, "plain");
}

fn syslog_event(program: &str, host: &str, line: &str) -> (Event, Option<&'static str>) {
    let mut ev = Event::new("syslog", host, line);
    ev.process = Some(program.to_owned());
    let picked = ParserRegistry::default().apply(&mut ev);
    (ev, picked)
}

#[test]
fn syslog_delivery_maps_the_same_way() {
    let (ev, picked) = syslog_event("suricata", "gw1", SURICATA_ALERT);
    assert_eq!(picked, Some("engine"));
    assert_eq!(ev.kind, "suricata.alert");
    assert_eq!(ev.source, "syslog");
    assert_eq!(ev.host, "sensor1");
    assert_eq!(ev.action.as_deref(), Some("ids_alert"));
    assert_eq!(ev.severity, Severity::Medium);
    assert_eq!(ev.src_ip.as_deref(), Some("10.0.0.5"));
    assert_eq!(f(&ev, "ids.signature"), "ET SCAN Nmap");
    assert_eq!(ev.time, datetime!(2026-12-15 10:00:00.123456 UTC));
    assert_eq!(ev.message, "alert ET SCAN Nmap 10.0.0.5 -> 10.0.0.9:22");

    // The syslog host stays when the record names none; no program name is needed.
    let line = r#"  {"ts":1765792800.0,"uid":"C1","id.orig_h":"10.0.0.5","id.resp_h":"10.0.0.9","conn_state":"SF"}"#;
    let mut ev = Event::new("gelf", "zeek-box", line);
    assert_eq!(ParserRegistry::default().apply(&mut ev), Some("engine"));
    assert_eq!(ev.kind, "zeek.conn");
    assert_eq!(ev.host, "zeek-box");
    assert_eq!(ev.source, "gelf");
}

#[test]
fn suricata_program_with_unifi_text_still_reaches_unifi() {
    let (ev, picked) = syslog_event(
        "suricata",
        "gw",
        "IPS Alert 1: Potentially Bad Traffic. Signature: ET MALWARE Win32 CnC. From: 10.0.0.5:4000, to: 203.0.113.7:443, protocol: TCP",
    );
    assert_eq!(picked, Some("unifi"));
    assert_eq!(ev.kind, "unifi");
    // Valid JSON that is not an engine record falls through too.
    let (ev, picked) = syslog_event("suricata", "gw", r#"{"hello":"world"}"#);
    assert_ne!(picked, Some("engine"));
    assert_eq!(ev.kind, "unknown");
}

#[test]
fn structured_events_pass_the_registry_untouched() {
    for kind in ["ndr.http", "edr.process", "suricata.dns", "zeek.conn"] {
        let mut ev = Event::new("sensor", "s1", "a=1 b=2");
        ev.kind = kind.to_owned();
        ev.src_ip = Some("10.0.0.5".to_owned());
        let before = ev.clone();
        assert_eq!(ParserRegistry::default().apply(&mut ev), Some("structured"));
        assert_eq!(ev.kind, kind);
        assert_eq!(ev.message, "a=1 b=2");
        assert!(ev.fields.is_empty(), "{kind} gained fields {:?}", ev.fields);
        assert_eq!(ev.src_ip, before.src_ip);
    }
    // Other kinds still reach the key=value fallback.
    let mut ev = Event::new("syslog", "h", "a=1 b=2");
    assert_eq!(ParserRegistry::default().apply(&mut ev), Some("kv"));
}

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        any::<f64>().prop_map(|n| json!(n)),
        "\\PC{0,24}".prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            proptest::collection::btree_map("[a-z_.]{1,12}", inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect::<Map<_, _>>())),
        ]
    })
}

/// Objects that carry the keys the mapper reads, with arbitrary values.
fn engine_shaped() -> impl Strategy<Value = Value> {
    let keys = [
        "event_type",
        "timestamp",
        "ts",
        "uid",
        "id.orig_h",
        "id",
        "_path",
        "certificate",
        "dns",
        "alert",
        "flow",
        "tls",
        "http",
        "ssh",
        "fileinfo",
        "answers",
        "TTLs",
        "san",
        "query",
        "version",
        "cipher",
        "duration",
        "note",
        "host",
        "uids",
        "tls.version",
        "dns.answers",
    ];
    proptest::collection::btree_map(proptest::sample::select(keys.to_vec()), json_value(), 0..10)
        .prop_map(|m| Value::Object(m.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()))
}

proptest! {
    #[test]
    fn mapper_never_panics_on_random_objects(v in prop_oneof![json_value(), engine_shaped()]) {
        if let Value::Object(obj) = &v {
            let _ = engine_event(obj, NOW);
        }
        let _ = events_from_json(&v, NOW);
    }

    #[test]
    fn parser_never_panics_on_random_strings(s in "\\PC{0,300}", wrapped in any::<bool>()) {
        let text = if wrapped { format!("{{{s}}}") } else { s };
        let mut ev = Event::new("syslog", "h", &text);
        ev.process = Some("suricata".to_owned());
        let _ = ParserRegistry::default().apply(&mut ev);
    }

    #[test]
    fn parser_never_panics_on_random_json_text(v in prop_oneof![json_value(), engine_shaped()]) {
        let mut ev = Event::new("syslog", "h", &v.to_string());
        let _ = ParserRegistry::default().apply(&mut ev);
    }
}
