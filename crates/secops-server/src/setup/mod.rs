//! Terminal-only first run. A restart never opens an unauthenticated setup page.
mod https;
mod prompt;
mod system;

use anyhow::{Context, Result, bail, ensure};
use https::{Address, Probe};
use secops_server::Config;
use std::fs::{self, File};
use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::Path;
use toml_edit::{DocumentMut, value};

const DIR: &str = "/etc/airgap-secops";
const CONFIG: &str = "/etc/airgap-secops/config.toml";
const HOME: &str = "/srv/airgap-secops";
const SERVICE: &str = "airgap-secops";
const SAMPLE: &str = include_str!("../../../../deploy/secops/config.toml");
const LOGS: &str = "Check sudo journalctl -u airgap-secops -n 30 --no-pager and run sudo airgap-secops setup again.";

#[derive(clap::Args)]
#[group(multiple = false)]
pub(crate) struct Options {
    /// Check the installed service, HTTPS, sign-in page and administrator without changes.
    #[arg(long)]
    check: bool,
    /// Change or renew HTTPS on a configured server. Keeps accounts and data.
    #[arg(long)]
    https: bool,
    /// Change the log addresses and ports without changing accounts or HTTPS.
    #[arg(long)]
    inputs: bool,
    /// Set a new password for a named local administrator and end their sessions.
    #[arg(long, value_name = "NAME")]
    reset_password: Option<String>,
}

fn config(prefix: &str, days: u32, inputs: &[(&str, Option<SocketAddr>)]) -> Result<DocumentMut> {
    let mut doc = format!(
        r#"# Airgap SecOps. Run sudo airgap-secops setup --check after changing settings.
data_dir = "{HOME}/data"
ui_dir = "{prefix}/share/airgap-secops/ui"
retention_days = {days}

[web]

[ingest]
# 127.0.0.1 receives logs from this server only. Use false to turn a listener off.

[detect]
rules_dir = "{prefix}/share/airgap-secops/rules"
playbooks_dir = "{prefix}/share/airgap-secops/playbooks"

[intel]
inbox = "{HOME}/intel/inbox"

[sigma]
inbox = "{HOME}/sigma/inbox"

[integrity]
enabled = true
key_file = "{DIR}/integrity.key"
public_key_file = "{DIR}/integrity.pub"
"#
    )
    .parse::<DocumentMut>()?;
    set_inputs(&mut doc, inputs);
    Ok(doc)
}

fn set_inputs(doc: &mut DocumentMut, inputs: &[(&str, Option<SocketAddr>)]) {
    for (name, addr) in inputs {
        doc["ingest"][name] = addr.map_or_else(|| value(false), |a| value(a.to_string()));
    }
}

fn show_inputs(inputs: &[(&str, Option<SocketAddr>)], off: &str) {
    for (name, addr) in inputs {
        let destination = addr.map_or_else(|| off.to_owned(), |a| a.to_string());
        let label = name.replace('_', " ").to_uppercase();
        println!("  {label:<16} {destination}");
    }
}

fn settings(mut doc: DocumentMut, address: &Address, dir: &Path) -> Result<String> {
    doc["web"]["bind"] = value(address.listen.to_string());
    doc["web"]["browser_host"] = value(&address.host);
    doc["web"]["cert"] = value(dir.join("cert.pem").to_string_lossy().as_ref());
    doc["web"]["key"] = value(dir.join("key.pem").to_string_lossy().as_ref());
    let text = doc.to_string();
    parse(&text)?;
    Ok(text)
}

fn parse(text: &str) -> Result<Config> {
    // Suppress parser excerpts, which can contain the operator's private settings.
    Config::parse(text).map_err(|_| {
        anyhow::anyhow!("Check {CONFIG} for invalid settings. Your files are unchanged.")
    })
}

fn first_admin(name: &str, pass: &str) -> Result<()> {
    system::user(
        &[
            "add",
            name,
            "admin",
            "--first-admin",
            "--password-file",
            "-",
        ],
        Some(pass),
    )?;
    println!("Created the local administrator {name}.");
    Ok(())
}

fn verify(probe: &Probe) -> Result<()> {
    ensure!(system::active()?, "The service is stopped. {LOGS}");
    probe.wait().context(LOGS)?;
    ensure!(
        system::active()? && system::enabled()?,
        "Check that the service is running and enabled at boot."
    );
    ensure!(
        !system::user(&["admins"], None)?.is_empty(),
        "No administrator yet. Run sudo airgap-secops setup."
    );
    println!("\nReady. HTTPS, sign-in page, administrator, database and event storage checked.");
    probe.describe();
    println!(
        "After signing in, open Sources to check your log inputs, or Endpoints to add a computer."
    );
    Ok(())
}

fn start(probe: &Probe) -> Result<()> {
    if !system::active()? {
        system::service("start").context(LOGS)?;
    }
    if !system::enabled()? {
        // Don't enable a broken installation on every boot.
        probe.wait().context(LOGS)?;
        system::service("enable")?;
    }
    verify(probe)
}

fn first_run(prefix: &str, sample: Option<&str>) -> Result<()> {
    ensure!(
        !system::active()?,
        "A configured service is already running. Restore its configuration first."
    );
    let data = Path::new("/srv/airgap-secops/data");
    ensure!(
        !data.try_exists()? || (!data.is_symlink() && data.read_dir()?.next().is_none()),
        "Found existing data under {HOME}/data. Restore its configuration and integrity key before continuing."
    );
    if sample.is_some() {
        println!(
            "Found the unchanged deployment example. Setup will save a copy and replace it with standalone settings."
        );
    }
    println!(
        "Press Enter to accept a suggestion. Review everything before saving.\n\n1. Choose how to open the console"
    );
    let address = prompt::address(None)?;
    let (pair, probe, choice) = prompt::certificate(&address)?;
    println!("\n2. Create your sign-in");
    let name = prompt::admin()?;
    let pass = prompt::password()?;
    println!("\n3. Collect and keep logs");
    let days = prompt::retention()?;
    let inputs = prompt::inputs(&address)?;
    let doc = config(prefix, days, &inputs)?;
    settings(doc.clone(), &address, Path::new(DIR))?;
    println!(
        "\nReview\n  Browser          {}\n  Certificate      {choice}\n  Administrator    {name}\n  Keep events      {days} days",
        address.url()
    );
    show_inputs(&inputs, "Off (port unavailable)");
    println!(
        "Setup creates a service account, stores data in {HOME}, and starts SecOps now and at boot."
    );
    if !prompt::confirm("Apply these settings?")? {
        println!("Cancelled. No changes made.");
        return Ok(());
    }
    system::prepare()?;
    let dir = system::store_pair(&pair)?;
    system::save(&settings(doc, &address, &dir)?, sample)?;
    first_admin(&name, &pass)?;
    drop(pass);
    start(&probe)
}

fn current_address(cfg: &Config) -> Result<Address> {
    let host = cfg
        .web
        .browser_host
        .clone()
        .or_else(|| cfg.web.cert.as_deref().and_then(https::certificate_host))
        .context("Cannot infer the browser address.")?;
    let mut address = Address::parse(&host, cfg.web.bind.port())?;
    address.listen = cfg.web.bind;
    Ok(address)
}

fn current_probe(cfg: &Config) -> Result<Probe> {
    let cert = cfg.web.cert.as_deref().context("Missing web.cert")?;
    let key = cfg.web.key.as_deref().context("Missing web.key")?;
    prompt::read_pair(cert, key)?.inspect(&current_address(cfg)?)
}

fn change_https(old: &str, cfg: &Config, needs_admin: bool) -> Result<()> {
    let current = current_address(cfg).ok();
    let address = prompt::address(current.as_ref())?;
    let (pair, probe, choice) = prompt::certificate(&address)?;
    let doc = editable(old)?;
    settings(doc.clone(), &address, Path::new(DIR))?;
    println!(
        "{choice}. Use {}. Setup saves the previous settings and briefly restarts SecOps.",
        address.url()
    );
    if needs_admin {
        println!("Create the first local administrator to finish setup.");
        let name = prompt::admin()?;
        let pass = prompt::password()?;
        if !prompt::confirm(&format!("Create {name}, then apply HTTPS changes?"))? {
            println!("Cancelled. No changes made.");
            return Ok(());
        }
        first_admin(&name, &pass)?;
    } else {
        println!(
            "Computers you added trust only the CA of the certificate you had, and a generated certificate has a new CA. Afterward, paste a new command from Endpoints on each of them."
        );
        if !prompt::confirm("Apply HTTPS changes?")? {
            println!("Cancelled. No changes made.");
            return Ok(());
        }
    }
    let dir = system::store_pair(&pair)?;
    update(old, &settings(doc, &address, &dir)?, &probe)
}

fn editable(old: &str) -> Result<DocumentMut> {
    old.parse()
        .map_err(|_| anyhow::anyhow!("Check {CONFIG} before continuing."))
}

fn update(old: &str, new: &str, probe: &Probe) -> Result<()> {
    parse(new)?;
    let active = system::active()?;
    let enabled = system::enabled()?;
    system::save(new, Some(old))?;
    let apply = if active {
        system::service("restart").and_then(|_| start(probe))
    } else {
        start(probe)
    };
    if let Err(err) = apply {
        system::rollback(old, new, active, enabled)
            .context("Automatic rollback failed. Check the saved settings and service log.")?;
        if active && let Ok(previous) = current_probe(&parse(old)?) {
            previous.wait().context(
                "Settings restored. Check the previous service and its HTTPS certificate.",
            )?;
        }
        bail!("Could not verify the change. Restored the previous configuration. {err:#}");
    }
    Ok(())
}

fn change_inputs(old: &str, cfg: &Config, probe: &Probe) -> Result<()> {
    let inputs = prompt::change_inputs(cfg)?;
    let i = &cfg.ingest;
    if inputs
        .iter()
        .map(|(_, addr)| *addr)
        .eq([i.syslog_tcp, i.syslog_udp, i.gelf_tcp, i.gelf_udp])
    {
        println!("No changes made.");
        return Ok(());
    }
    let mut doc = editable(old)?;
    set_inputs(&mut doc, &inputs);
    show_inputs(&inputs, "Off");
    println!("Setup saves the previous configuration, then starts SecOps now and at boot.");
    if !prompt::confirm("Apply these log inputs and restart SecOps?")? {
        println!("Cancelled. No changes made.");
        return Ok(());
    }
    update(old, &doc.to_string(), probe)
}

fn existing(text: &str, options: Options) -> Result<()> {
    let cfg = parse(text)?;
    system::check_installation()?;
    let names = system::user(&["admins"], None)?;
    if let Some(name) = options.reset_password {
        ensure!(
            names.lines().any(|n| n == name) && !name.starts_with('-'),
            "Choose an existing administrator."
        );
        let pass = prompt::password()?;
        if prompt::confirm(&format!(
            "Change the password and sign {name} out on all devices?"
        ))? {
            system::user(
                &["passwd", &name, "--admin-only", "--password-file", "-"],
                Some(&pass),
            )?;
            println!("Password changed. Sign in again as {name}.");
        } else {
            println!("Cancelled. No changes made.");
        }
        return Ok(());
    }
    if options.https {
        return change_https(text, &cfg, names.is_empty());
    }
    let probe = match current_probe(&cfg) {
        Ok(probe) => probe,
        Err(err) if names.is_empty() && !options.check && !options.inputs => {
            println!("Existing settings found. Finish HTTPS setup first. {err:#}");
            return change_https(text, &cfg, true);
        }
        Err(err) => {
            return Err(err).context(
                "Check the certificate and key, or run sudo airgap-secops setup --https.",
            );
        }
    };
    if options.inputs {
        ensure!(
            !names.is_empty(),
            "Create the first administrator with sudo airgap-secops setup."
        );
        return change_inputs(text, &cfg, &probe);
    }
    if options.check {
        return verify(&probe);
    }
    if names.is_empty() {
        println!("Existing settings found. Create the first local administrator to finish setup.");
        let name = prompt::admin()?;
        let pass = prompt::password()?;
        if !prompt::confirm(&format!("Create {name} and finish starting SecOps?"))? {
            println!("Cancelled. No changes made.");
            return Ok(());
        }
        first_admin(&name, &pass)?;
    } else if (!system::active()? || !system::enabled()?)
        && !prompt::confirm("Keep the settings and accounts and start SecOps now and at boot?")?
    {
        println!("Cancelled. No changes made.");
        return Ok(());
    }
    start(&probe)
}

pub(crate) fn run(path: &Path, options: Options) -> Result<()> {
    ensure!(path == Path::new(CONFIG), "Setup manages only {CONFIG}.");
    // SAFETY: geteuid takes no pointers or inputs.
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "Run sudo airgap-secops setup on the server."
    );
    if !options.check {
        ensure!(
            std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
            "Run setup in a terminal on the server, or connect with ssh -t."
        );
    }
    let prefix = system::prefix()?;
    let lock = File::open(std::env::current_exe()?)?;
    lock.try_lock().context("Setup is already running.")?;
    println!("Airgap SecOps setup\n");
    let mut sample = None;
    if path.try_exists()? {
        system::check_settings()?;
        let text = fs::read_to_string(path)?;
        if text.trim() != SAMPLE.trim() {
            return existing(&text, options);
        }
        sample = Some(text);
    }
    ensure!(
        !options.check && !options.https && !options.inputs && options.reset_password.is_none(),
        "Setup is incomplete. Run sudo airgap-secops setup first."
    );
    first_run(prefix, sample.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            rng_seed: proptest::test_runner::RngSeed::Fixed(20261217),
            ..ProptestConfig::default()
        })]
        #[test]
        fn listener_and_address_round_trip(port in 1u16..=u16::MAX, enabled in any::<[bool; 4]>(), days in 1u32..=3650) {
            let address = Address::parse("192.0.2.10", port).unwrap();
            let names = ["syslog_tcp", "syslog_udp", "gelf_tcp", "gelf_udp"];
            let inputs: Vec<_> = names.into_iter().zip(enabled).map(|(name,on)|
                (name, on.then_some(SocketAddr::from(([127,0,0,1], port))))).collect();
            let mut doc = config("/usr", days, &inputs).unwrap();
            let once = doc.to_string();
            set_inputs(&mut doc, &inputs);
            prop_assert_eq!(doc.to_string(), once);
            let text = settings(doc, &address, Path::new(DIR)).unwrap();
            let cfg = parse(&text).unwrap();
            prop_assert_eq!(cfg.retention_days, days);
            prop_assert_eq!(current_address(&cfg).unwrap().url(), address.url());
            let i = &cfg.ingest;
            prop_assert_eq!([i.syslog_tcp, i.syslog_udp, i.gelf_tcp, i.gelf_udp].map(|v| v.is_some()), enabled);
        }
    }

    #[test]
    fn existing_inline_settings_keep_their_custom_values() {
        let old = "web = {session_hours=3}\ningest = {syslog_tcp=false}\n";
        let mut doc = editable(old).unwrap();
        set_inputs(&mut doc, &[("gelf_udp", None)]);
        let address = Address::parse("localhost", 8443).unwrap();
        let cfg = parse(&settings(doc, &address, Path::new(DIR)).unwrap()).unwrap();
        assert_eq!(cfg.web.session_hours, 3);
        assert!(cfg.ingest.gelf_udp.is_none() && cfg.ingest.syslog_tcp.is_none());
        assert!(
            parse("private_example = 'hide-this'")
                .unwrap_err()
                .to_string()
                .find("hide-this")
                .is_none()
        );
        assert!(parse("[ingest]\nsyslog_tcp = true").is_err());
        assert!(parse("[ingest]\nsyslog_tcp = 'unknown-port'").is_err());
    }

    #[test]
    fn standalone_has_no_external_requirements_and_disables_busy_ports() {
        let address = Address::parse("secops.example.org", 443).unwrap();
        let inputs = [
            ("syslog_tcp", Some("127.0.0.1:1514".parse().unwrap())),
            ("syslog_udp", None),
            ("gelf_tcp", None),
            ("gelf_udp", None),
        ];
        for prefix in ["/usr", "/usr/local"] {
            let doc = config(prefix, 30, &inputs).unwrap();
            let text = settings(doc, &address, Path::new("/etc/airgap-secops/https-123")).unwrap();
            let cfg = parse(&text).unwrap();
            assert_eq!(cfg.web.browser_host.as_deref(), Some("secops.example.org"));
            assert_eq!(
                cfg.ui_dir,
                Path::new(&format!("{prefix}/share/airgap-secops/ui"))
            );
            assert!(cfg.graylog.is_none() && cfg.ingest.http_token_file.is_none());
            assert!(cfg.integrity.enabled);
            assert_eq!(cfg.ingest.syslog_tcp, inputs[0].1);
            assert!(
                cfg.ingest.syslog_udp.is_none()
                    && cfg.ingest.gelf_udp.is_none()
                    && cfg.ingest.gelf_tcp.is_none()
            );
            assert!(!text.contains("password"));
        }
    }
    #[test]
    fn renewing_preserves_custom_settings_and_comments() {
        let doc =
            "# keep\nretention_days = 123\n[web]\nsession_hours = 4\n[ingest]\ngelf_tcp = false\n"
                .parse()
                .unwrap();
        let address = Address::parse("192.0.2.12", 8443).unwrap();
        let text = settings(doc, &address, Path::new("/etc/airgap-secops/new")).unwrap();
        let cfg = parse(&text).unwrap();
        assert!(text.starts_with("# keep"));
        assert_eq!(cfg.retention_days, 123);
        assert_eq!(cfg.web.session_hours, 4);
        assert!(cfg.ingest.gelf_tcp.is_none());
        assert!(cfg.ingest.syslog_udp.is_some());
    }
}
