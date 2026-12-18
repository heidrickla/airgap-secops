use super::https::{Address, Pair, Probe};
use anyhow::{Context, Result};
use secops_server::auth;
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::path::Path;
use zeroize::Zeroizing;

fn ask(label: &str, default: &str) -> Result<String> {
    loop {
        print!("{label}");
        if !default.is_empty() {
            print!(" [{default}]");
        }
        print!(": ");
        io::stdout().flush()?;
        let mut line = String::new();
        anyhow::ensure!(
            io::stdin().read_line(&mut line)? > 0,
            "Input ended. Setup cancelled."
        );
        let text = line.trim();
        if text.len() > 2048 || text.chars().any(char::is_control) {
            println!("Enter one short line.");
        } else if !text.is_empty() {
            return Ok(text.to_owned());
        } else if !default.is_empty() {
            return Ok(default.to_owned());
        }
    }
}

pub(super) fn confirm(label: &str) -> Result<bool> {
    loop {
        match ask(label, "y/N")?.to_ascii_lowercase().as_str() {
            "yes" | "y" => return Ok(true),
            "no" | "n" | "y/n" => return Ok(false),
            _ => println!("Enter yes or no."),
        }
    }
}

pub(super) fn admin() -> Result<String> {
    loop {
        let name = ask("Local administrator name", "admin")?;
        if auth::valid_username(&name) && name.as_bytes()[0].is_ascii_alphanumeric() {
            return Ok(name);
        }
        println!(
            "Use up to 64 letters, digits, dots, dashes or underscores. Start with a letter or digit, for example alex."
        );
    }
}

pub(super) fn password() -> Result<Zeroizing<String>> {
    println!("Choose a unique passphrase of at least 15 characters. Typing stays hidden.");
    loop {
        let pass = Zeroizing::new(rpassword::prompt_password("New password: ")?);
        if pass.trim().chars().count() < 15
            || pass.len() > 1024
            || pass.chars().any(char::is_control)
        {
            println!(
                "Use at least 15 visible characters, up to 1024 bytes. Spaces inside are fine."
            );
        } else if pass == Zeroizing::new(rpassword::prompt_password("Repeat password: ")?) {
            return Ok(pass);
        } else {
            println!("The passwords did not match. Try again.");
        }
    }
}

pub(super) fn retention() -> Result<u32> {
    println!("SecOps removes events older than this many days. More days use more disk space.");
    loop {
        let answer = ask("Days to keep events", "30")?;
        if let Ok(days @ 1..=3650) = answer.parse::<u32>() {
            return Ok(days);
        }
        println!("Enter a number from 1 to 3650, for example 30.");
    }
}

fn default_host() -> String {
    // Enumerate local addresses without making any network requests.
    let output = std::process::Command::new("ip")
        .args(["-4", "-o", "address", "show", "up", "scope", "global"])
        .output();
    if let Ok(out) = output
        && out.status.success()
        && let Some(ip) = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(|line| {
                line.split_whitespace()
                    .nth(3)?
                    .split('/')
                    .next()?
                    .parse::<IpAddr>()
                    .ok()
            })
            .find(|ip| ip.is_ipv4() && !ip.is_loopback() && !ip.is_unspecified())
    {
        return ip.to_string();
    }
    let host = crate::hostname();
    if Address::parse(&host, 443).is_ok() {
        host
    } else {
        "localhost".into()
    }
}

fn overlaps(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port() && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

pub(super) fn address(current: Option<&Address>) -> Result<Address> {
    println!(
        "Use the name or IP you will open in a browser, for example secops.example.org or 192.0.2.10."
    );
    println!("A name must resolve to this server. Use localhost for access only on this machine.");
    let suggested = current.map(|a| a.host.clone()).unwrap_or_else(default_host);
    loop {
        let host = ask("Server name or IP address", &suggested)?;
        let mut address = match Address::parse(&host, current.map_or(443, |a| a.listen.port())) {
            Ok(a) => a,
            Err(e) => {
                println!("{e}");
                continue;
            }
        };
        if current.is_none() && address.available().is_err() {
            println!("Port 443 is unavailable at this address. Trying 8443 instead.");
            address.listen.set_port(8443);
        }
        let answer = ask("HTTPS port", &address.listen.port().to_string())?;
        let Ok(port @ 1..=65535) = answer.parse::<u16>() else {
            println!("Enter a port from 1 to 65535.");
            continue;
        };
        address.listen.set_port(port);
        if let Some(old) = current
            && address.host == old.host
        {
            address.listen.set_ip(old.listen.ip());
        }
        // A running service owns its existing socket until we apply the change.
        if !current.is_some_and(|old| overlaps(address.listen, old.listen))
            && let Err(e) = address.available()
        {
            println!("{e:#}");
            continue;
        }
        println!(
            "Browser  {}   Listening on  {}",
            address.url(),
            address.listen
        );
        return Ok(address);
    }
}

pub(super) fn certificate(address: &Address) -> Result<(Pair, Probe, &'static str)> {
    println!(
        "SecOps can create an HTTPS certificate. Compare the fingerprint it prints with the one in your browser."
    );
    loop {
        let import = confirm("Use your own certificate and private key files instead?")?;
        let (pair, choice) = if import {
            let cert = ask(
                "PEM certificate chain, for example /etc/ssl/secops/fullchain.pem",
                "",
            )?;
            let key = ask("PEM private key, for example /etc/ssl/secops/key.pem", "")?;
            match read_pair(Path::new(&cert), Path::new(&key)) {
                Ok(pair) => (pair, "Copy my certificate and key"),
                Err(e) => {
                    println!("{e:#}");
                    continue;
                }
            }
        } else {
            (
                Pair::generate(&address.host)?,
                "Create a certificate for this address",
            )
        };
        match pair.inspect(address) {
            Ok(probe) => return Ok((pair, probe, choice)),
            Err(e) if import => println!("{e:#}"),
            Err(e) => return Err(e),
        }
    }
}

pub(super) fn read_pair(cert: &Path, key: &Path) -> Result<Pair> {
    for path in [cert, key] {
        anyhow::ensure!(
            path.is_absolute() && path.is_file() && path.metadata()?.len() <= 1024 * 1024,
            "Enter an absolute path to a regular PEM file up to 1 MiB."
        );
    }
    Ok(Pair {
        pem: std::fs::read_to_string(cert).context("Reading the certificate chain")?,
        key: Zeroizing::new(std::fs::read_to_string(key).context("Reading the private key")?),
    })
}

pub(super) type Inputs = Vec<(&'static str, Option<SocketAddr>)>;

const INPUTS: [(&str, u16); 4] = [
    ("syslog_tcp", 1514),
    ("syslog_udp", 514),
    ("gelf_tcp", 12201),
    ("gelf_udp", 12201),
];

pub(super) fn inputs(https: &Address) -> Result<Inputs> {
    println!(
        "Syslog and GELF receive log messages without authentication. Only allow other computers on a trusted network."
    );
    let remote =
        confirm("Receive logs from other computers on UDP 514, TCP 1514 and UDP/TCP 12201?")?;
    let host = if remote {
        std::net::Ipv4Addr::UNSPECIFIED
    } else {
        std::net::Ipv4Addr::LOCALHOST
    };
    let mut settings = Vec::new();
    for (name, port) in INPUTS {
        let addr = std::net::SocketAddr::from((host, port));
        let free = if name.ends_with("tcp") {
            port != https.listen.port() && TcpListener::bind(addr).is_ok()
        } else {
            UdpSocket::bind(addr).is_ok()
        };
        settings.push((name, free.then_some(addr)));
    }
    Ok(settings)
}

pub(super) fn change_inputs(cfg: &secops_server::Config) -> Result<Inputs> {
    println!(
        "These log inputs have no authentication. Use 127.0.0.1 for this server, 0.0.0.0 for all IPv4 interfaces, or off to disable one."
    );
    println!("Keep network access limited to trusted senders. Setup leaves the firewall alone.");
    let i = &cfg.ingest;
    let mut choices: Inputs = Vec::new();
    for ((name, port), current) in
        INPUTS
            .into_iter()
            .zip([i.syslog_tcp, i.syslog_udp, i.gelf_tcp, i.gelf_udp])
    {
        let default = current.map_or_else(|| "off".into(), |a| a.to_string());
        loop {
            let input = ask(&format!("{name}, for example 127.0.0.1:{port}"), &default)?;
            if input.eq_ignore_ascii_case("off") {
                choices.push((name, None));
                break;
            }
            if let Ok(addr) = input.parse::<SocketAddr>()
                && addr.port() != 0
            {
                let tcp = name.ends_with("tcp");
                if tcp && overlaps(addr, cfg.web.bind) {
                    println!(
                        "That port is already used by the console. Choose a different TCP port."
                    );
                    continue;
                }
                if let Some((other, _)) = choices.iter().find(|(other, value)| {
                    other.ends_with("tcp") == tcp && value.is_some_and(|v| overlaps(addr, v))
                }) {
                    println!("That address is already in use by {other}. Choose a different port.");
                    continue;
                }
                choices.push((name, Some(addr)));
                break;
            }
            println!("Use an IP and port, or off.");
        }
    }
    Ok(choices)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_conflicts_include_wildcards_but_allow_distinct_addresses_and_ports() {
        let bind: SocketAddr = "127.0.0.1:443".parse().unwrap();
        assert!(overlaps(bind, bind));
        assert!(overlaps(bind, "0.0.0.0:443".parse().unwrap()));
        assert!(!overlaps(bind, "127.0.0.2:443".parse().unwrap()));
        assert!(!overlaps(bind, "0.0.0.0:8443".parse().unwrap()));
    }
}
