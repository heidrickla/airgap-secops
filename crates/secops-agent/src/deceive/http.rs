//! The HTTP decoy: a storage appliance's admin login page. It records the
//! request line, user agent and host, and the user name and password of a
//! form post or a Basic authorization (the password as a keyed hash). One
//! request per connection; every login fails.

use std::io;

use base64::Engine;

use super::serve::{Conn, Ctx, Interaction, printable};

const MAX_HEAD: usize = 8192;
const MAX_BODY: usize = 8192;
const USER_KEYS: &[&str] = &["username", "user", "login", "email", "name", "uname", "usr"];
const PASS_KEYS: &[&str] = &["password", "pass", "passwd", "pwd", "pw"];

/// `%xx` and `+` decoding of one form value.
pub fn form_decode(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < s.len() => {
                let hex = std::str::from_utf8(&s[i + 1..i + 3]).ok();
                match hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                    Some(b) => {
                        out.push(b);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    out
}

/// The pairs of an `application/x-www-form-urlencoded` body.
pub fn form_pairs(body: &[u8]) -> Vec<(String, Vec<u8>)> {
    body.split(|&b| b == b'&')
        .take(50)
        .filter_map(|kv| {
            let mut it = kv.splitn(2, |&b| b == b'=');
            let k = form_decode(it.next()?);
            let v = form_decode(it.next().unwrap_or_default());
            Some((String::from_utf8_lossy(&k).to_ascii_lowercase(), v))
        })
        .collect()
}

fn page(ctx: &Ctx, error: bool) -> String {
    let host = html_escape(&ctx.hostname);
    let msg = if error {
        r#"<p class="err">Invalid username or password.</p>"#
    } else {
        ""
    };
    format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>{host} - Storage Manager</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{{font-family:sans-serif;background:#eef1f4;margin:0}}.box{{width:320px;margin:12vh auto;background:#fff;padding:28px;border-radius:6px;box-shadow:0 2px 12px rgba(0,0,0,.15)}}h1{{font-size:18px;margin:0 0 18px}}input{{width:100%;box-sizing:border-box;margin:6px 0 14px;padding:8px}}button{{width:100%;padding:9px;background:#2b6cb0;color:#fff;border:0;border-radius:4px}}.err{{color:#c53030}}.f{{font-size:11px;color:#888;margin-top:18px}}</style></head>
<body><div class="box"><h1>{host} Storage Manager</h1>{msg}
<form method="post" action="/login"><label>Username<input name="username" autocomplete="username"></label>
<label>Password<input name="password" type="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button></form><p class="f">Firmware 4.2.7 build 20241011</p></div></body></html>
"#
    )
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn response(status: &str, server: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nServer: {server}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Frame-Options: SAMEORIGIN\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

pub async fn serve(conn: &mut Conn, ctx: &Ctx, it: &mut Interaction) -> io::Result<()> {
    let mut head = Vec::new();
    loop {
        match conn.byte().await? {
            None => return Ok(()),
            Some(b) => head.push(b),
        }
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            break;
        }
        if head.len() >= MAX_HEAD {
            it.set("http.error", "request head too long");
            return Ok(());
        }
    }
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.lines();
    let request = lines.next().unwrap_or_default();
    let mut parts = request.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        it.unparsed = true;
        return Ok(());
    };
    it.action = Some("request");
    it.set("http.request.method", printable(method.as_bytes(), 16));
    let path = target.split('?').next().unwrap_or(target);
    it.set("url.path", printable(path.as_bytes(), 512));
    if let Some(q) = target.split_once('?').map(|x| x.1) {
        it.set("url.query", printable(q.as_bytes(), 512));
    }
    let mut length = 0usize;
    let mut form = false;
    let server = ctx
        .listener
        .banner
        .clone()
        .unwrap_or_else(|| "lighttpd/1.4.69".to_owned());
    for line in lines.take(64) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let v = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "host" => it.set("url.domain", printable(v.as_bytes(), 255)),
            "user-agent" => it.set("user_agent.original", printable(v.as_bytes(), 512)),
            "content-length" => length = v.parse().unwrap_or(0),
            "content-type" => form = v.starts_with("application/x-www-form-urlencoded"),
            "authorization" => {
                if let Some(b64) = v
                    .strip_prefix("Basic ")
                    .or_else(|| v.strip_prefix("basic "))
                    && let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
                {
                    let (u, p) = match raw.iter().position(|&b| b == b':') {
                        Some(i) => (&raw[..i], &raw[i + 1..]),
                        None => (&raw[..], &[][..]),
                    };
                    it.credential(&ctx.secrets, u, Some(p));
                    it.set("http.request.auth", "basic");
                }
            }
            _ => {}
        }
    }
    let mut body = Vec::new();
    if length > 0 {
        let want = length.min(MAX_BODY);
        body = vec![0u8; want];
        if conn.read_exact(&mut body).await.is_err() {
            body.clear();
        }
        it.set("http.request.body.bytes", length.to_string());
    }
    if method.eq_ignore_ascii_case("POST") && (form || body.contains(&b'=')) {
        let pairs = form_pairs(&body);
        let get = |keys: &[&str]| {
            pairs
                .iter()
                .find(|(k, _)| keys.contains(&k.as_str()))
                .map(|(_, v)| v.clone())
        };
        let (user, pass) = (get(USER_KEYS), get(PASS_KEYS));
        if user.is_some() || pass.is_some() {
            it.credential(
                &ctx.secrets,
                user.as_deref().unwrap_or_default(),
                pass.as_deref(),
            );
        }
    }
    let lower = path.to_ascii_lowercase();
    let login_path = matches!(lower.as_str(), "/" | "/index.html" | "/index.php")
        || lower.starts_with("/login")
        || lower.starts_with("/admin")
        || lower.starts_with("/cgi-bin/");
    let reply = if method.eq_ignore_ascii_case("POST") {
        response("200 OK", &server, &page(ctx, true))
    } else if login_path && it.attempts == 0 {
        response("200 OK", &server, &page(ctx, false))
    } else if it.attempts > 0 {
        response("401 Unauthorized", &server, &page(ctx, true))
    } else {
        response(
            "404 Not Found",
            &server,
            "<!DOCTYPE html><html><body><h1>404 Not Found</h1></body></html>\n",
        )
    };
    it.set(
        "http.response.status_code",
        String::from_utf8_lossy(&reply[9..12]).into_owned(),
    );
    if it.attempts > 0 {
        it.action = Some("login_attempt");
    }
    conn.write(&reply).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deceive::serve::testing::{limits, next, start};
    use secops_core::deception::{Protocol, field};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn form_values_decode() {
        assert_eq!(form_decode(b"a+b%21%zz%4"), b"a b!%zz%4".to_vec());
        let p = form_pairs(b"Username=admin&password=p%40ss&x");
        assert_eq!(p[0], ("username".into(), b"admin".to_vec()));
        assert_eq!(p[1].1, b"p@ss".to_vec());
        assert_eq!(p[2], ("x".into(), Vec::new()));
    }

    async fn exchange(addr: std::net::SocketAddr, req: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[tokio::test]
    async fn the_login_page_is_served_and_a_form_post_is_recorded_hashed() {
        let (addr, mut rx) = start(Protocol::Http, None, limits()).await;
        let page = exchange(
            addr,
            "GET / HTTP/1.1\r\nHost: nas01\r\nUser-Agent: curl/8.11\r\n\r\n",
        )
        .await;
        assert!(page.starts_with("HTTP/1.1 200 OK\r\n"), "{page}");
        assert!(page.contains("nas01 Storage Manager") && page.contains("type=\"password\""));
        let e = next(&mut rx).await;
        assert_eq!(e.kind, "deception.http");
        assert_eq!(e.action.as_deref(), Some("request"));
        assert_eq!(e.get("user_agent.original").as_deref(), Some("curl/8.11"));
        assert_eq!(e.get("url.path").as_deref(), Some("/"));

        let body = "username=admin&password=s3cr3t%21";
        let post = exchange(
            addr,
            &format!(
                "POST /login HTTP/1.1\r\nHost: nas01\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(post.contains("Invalid username or password."));
        let e = next(&mut rx).await;
        assert_eq!(e.action.as_deref(), Some("login_attempt"));
        assert_eq!(e.user.as_deref(), Some("admin"));
        assert_eq!(e.get(field::PASSWORD_LENGTHS).as_deref(), Some("7"));
        assert!(!serde_json::to_string(&e).unwrap().contains("s3cr3t"));
    }

    #[tokio::test]
    async fn basic_authorization_counts_as_a_login() {
        let (addr, mut rx) = start(Protocol::Http, Some("mini_httpd/1.30"), limits()).await;
        let r = exchange(
            addr,
            "GET /admin HTTP/1.0\r\nAuthorization: Basic YWRtaW46YWRtaW4=\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 401") && r.contains("Server: mini_httpd/1.30"));
        let e = next(&mut rx).await;
        assert_eq!(e.get("http.request.auth").as_deref(), Some("basic"));
        assert_eq!(e.get(field::USERNAMES).as_deref(), Some("admin"));
    }
}
