//! `airgap-sensor setup` and `uninstall`.

use crate::{FileConfig, load};
use anyhow::{Context, bail};
use guided_setup::ui::Question;
use guided_setup::{Real, System, Ui, check};
use secops_enroll::JoinArgs;
use secops_enroll::join::Earlier;
use secops_enroll::linux::{Guided, Service};
use std::path::{Path, PathBuf};

const NAME: &str = "airgap-sensor";
const CONFIG: &str = "/etc/airgap-sensor/config.toml";
const STATE: &str = "/srv/airgap-sensor";
const UNIT: &str = include_str!("../../../../../deploy/sensor/airgap-sensor.service");
const NEW: &str = "# Written by airgap-sensor setup. deploy/sensor/config.toml in the source describes every setting.
[sensor]
promiscuous = true

[soc]
";

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(flatten)]
    join: JoinArgs,
    /// The interface to listen on.
    #[arg(long)]
    interface: Option<String>,
    /// Your own networks, in CIDR form, separated by commas.
    #[arg(long, value_delimiter = ',')]
    home_nets: Option<Vec<ipnet::IpNet>>,
    /// Disk space for recent packets, in MB; 0 keeps none.
    #[arg(long)]
    ring_mb: Option<u64>,
}

/// One interface as the list shows it.
struct Nic {
    name: String,
    up: bool,
    about: String,
}

/// Every interface but the loopback, those that are up first and, among them, those without
/// an address: a port that only receives a mirror of other traffic has none.
fn interfaces(net: &Path, addresses: &str) -> Vec<Nic> {
    let mut found: Vec<(bool, bool, Nic)> = Vec::new();
    for e in std::fs::read_dir(net).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let read = |f: &str| {
            std::fs::read_to_string(e.path().join(f))
                .map(|s| s.trim().to_owned())
                .unwrap_or_default()
        };
        // 772 is ARPHRD_LOOPBACK.
        if read("type") == "772" || !e.path().join("type").exists() {
            continue;
        }
        let up = read("operstate") == "up";
        let has: Vec<&str> = addresses
            .lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>())
            // "eth0@if7  UP  10.0.0.5/24 fe80::1/64"
            .find(|w| w.first().and_then(|n| n.split('@').next()) == Some(name.as_str()))
            .map(|w| {
                w.into_iter()
                    .filter(|a| a.contains('/') && !a.starts_with("fe80:"))
                    .collect()
            })
            .unwrap_or_default();
        let mut about = vec![if up { "up" } else { "down" }.to_owned()];
        if let Some(speed) = read("speed").parse::<u32>().ok().filter(|s| *s > 0) {
            about.push(format!("{speed} Mb/s"));
        }
        about.push(if has.is_empty() {
            "no address".into()
        } else {
            has.join(" ")
        });
        found.push((
            !up,
            !has.is_empty(),
            Nic {
                about: about.join(", "),
                name,
                up,
            },
        ));
    }
    found.sort_by(|a, b| (a.0, a.1, &a.2.name).cmp(&(b.0, b.1, &b.2.name)));
    found.into_iter().map(|(_, _, n)| n).collect()
}

fn nets(text: &str) -> Result<Vec<ipnet::IpNet>, String> {
    text.split(',')
        .map(|n| {
            n.trim()
                .parse()
                .map_err(|_| format!("{} is not a network like 192.168.1.0/24.", n.trim()))
        })
        .collect()
}

pub fn setup(args: &Args) -> anyhow::Result<()> {
    let yes = args.join.yes;
    Guided::attended(yes)?;
    let mut guided = Guided::start(NAME, "setup")?;
    let (text, was) = if Path::new(CONFIG).exists() {
        (std::fs::read_to_string(CONFIG)?, load(Path::new(CONFIG))?)
    } else {
        (NEW.into(), FileConfig::default())
    };
    let earlier = (!was.soc.url.is_empty()).then(|| Earlier {
        url: was.soc.url.clone(),
        ca_file: was.soc.ca_file.clone(),
    });
    let state = was.soc.state_dir.clone().unwrap_or_else(|| STATE.into());
    let s = service(state.clone());
    let session = guided.join(&s, &args.join, earlier.as_ref())?;

    let addresses = Real.run(&["ip", "-br", "address"]).unwrap_or_default();
    let nics = interfaces(Path::new("/sys/class/net"), &addresses);
    let ui: &mut dyn Ui = &mut guided.ui;
    let interface = match &args.interface {
        Some(i) => i.clone(),
        None if nics.is_empty() => bail!("this computer has no network interface to listen on"),
        None if yes => was
            .sensor
            .interface
            .clone()
            .context("name the interface to listen on with --interface")?,
        None => {
            let options: Vec<String> = nics
                .iter()
                .map(|n| format!("{:<12} {}", n.name, n.about))
                .collect();
            let now = nics
                .iter()
                .position(|n| Some(&n.name) == was.sensor.interface.as_ref());
            let i = ui.choose(
                "Interface",
                "The interface the sensor listens on: the one connected to a mirror (SPAN) port of your switch. On any other interface it sees only this computer's own traffic.",
                &options,
                now.unwrap_or(0),
            )?;
            nics[i].name.clone()
        }
    };
    match nics.iter().find(|n| n.name == interface) {
        None => bail!(
            "there is no interface {interface} here; this computer has {}",
            nics.iter().map(|n| n.name.as_str()).collect::<Vec<_>>().join(", ")
        ),
        Some(n) if !n.up => ui.say(&format!(
            "{interface} is down now. The sensor turns it on when it starts, and sees traffic once a cable is connected."
        )),
        _ => {}
    }

    let home = match &args.home_nets {
        Some(n) => n.clone(),
        None if yes => was.sensor.home_nets.clone(),
        None => {
            let now: Vec<String> = was
                .sensor
                .home_nets
                .iter()
                .map(ToString::to_string)
                .collect();
            ui.ask(
                Question {
                    ask: "Your networks",
                    help: "The networks that are yours, so the sensor knows inside from outside. The default is every private network.",
                    default: &now.join(","),
                },
                nets,
            )?
        }
    };

    let ring_dir = was
        .sensor
        .ring_dir
        .clone()
        .unwrap_or_else(|| state.join("ring"));
    let mb = if text == NEW || was.sensor.ring_dir.is_some() {
        was.sensor.ring_total_mb
    } else {
        0
    };
    let mb = match args.ring_mb {
        Some(mb) => mb,
        None if yes => mb,
        None => ui.ask(
            Question {
                ask: "Disk space for packets, in MB",
                help: "Recent packets are kept on this computer so that you can download a connection from the console; the oldest go first. 0 keeps none.",
                default: &mb.to_string(),
            },
            |a| a.parse::<u64>().map_err(|_| "Enter a number of megabytes.".into()),
        )?,
    };
    if mb > 0 && !ring_dir.exists() {
        let mut checks = check::Checks::default();
        checks.add(check::space(&mut Real, Path::new("/srv"), mb << 20));
        checks.finish(ui)?;
    }

    let ca = session.joined.ca.is_some().then(|| s.ca());
    let config = config(
        &text,
        &interface,
        &home,
        (mb > 0).then_some((ring_dir.as_path(), mb)),
        session.url(),
        ca.as_deref(),
        &state,
    )?;
    let mut files = vec![s.file(CONFIG.into(), config, true)];
    if mb > 0 {
        files.push(s.data_dir(ring_dir));
    }
    guided.install(&s, session, &args.join, crate::soc::host(), files)
}

pub fn uninstall(purge: bool, yes: bool) -> anyhow::Result<()> {
    Guided::attended(yes)?;
    let guided = Guided::start(NAME, "uninstall")?;
    let state = load(Path::new(CONFIG))
        .ok()
        .and_then(|c| c.soc.state_dir)
        .unwrap_or_else(|| STATE.into());
    guided.uninstall(&service(state), purge, yes, Vec::new())
}

fn service(state: PathBuf) -> Service {
    Service {
        name: NAME,
        unit_text: UNIT,
        state,
        user: NAME,
    }
}

/// `text` with these answers, its other settings and comments kept.
fn config(
    text: &str,
    interface: &str,
    home: &[ipnet::IpNet],
    ring: Option<(&Path, u64)>,
    url: &str,
    ca: Option<&Path>,
    state: &Path,
) -> anyhow::Result<String> {
    use toml_edit::{Array, DocumentMut, table, value};
    let path = |p: &Path| value(p.to_string_lossy().as_ref());
    let mut doc: DocumentMut = text.parse()?;
    for name in ["sensor", "soc"] {
        if !doc.contains_table(name) {
            doc[name] = table();
        }
    }
    let sensor = &mut doc["sensor"];
    sensor["interface"] = value(interface);
    sensor["home_nets"] = value(home.iter().map(ToString::to_string).collect::<Array>());
    let without = |item: &mut toml_edit::Item, key: &str| {
        item.as_table_like_mut().map(|t| t.remove(key));
    };
    match ring {
        Some((dir, mb)) => {
            sensor["ring_dir"] = path(dir);
            sensor["ring_total_mb"] = value(i64::try_from(mb)?);
        }
        None => without(sensor, "ring_dir"),
    }
    without(sensor, "pcap_file");
    let soc = &mut doc["soc"];
    soc["url"] = value(url);
    match ca {
        Some(p) => soc["ca_file"] = path(p),
        None => without(soc, "ca_file"),
    }
    soc["state_dir"] = path(state);
    soc["status_file"] = path(&state.join("status.json"));
    // The shared ingest token has no use once the sensor has its own identity.
    without(soc, "token_file");
    let text = doc.to_string();
    let cfg: FileConfig = toml::from_str(&text)?;
    cfg.sensor.validate()?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mirror_port_is_offered_first_and_the_loopback_never() {
        let d = tempfile::tempdir().unwrap();
        for (name, kind, state, speed) in [
            ("lo", "772", "unknown", ""),
            ("eth0", "1", "up", "1000"),
            ("eth1", "1", "up", "-1"),
            ("eth2", "1", "down", ""),
        ] {
            let p = d.path().join(name);
            std::fs::create_dir(&p).unwrap();
            for (f, v) in [("type", kind), ("operstate", state), ("speed", speed)] {
                std::fs::write(p.join(f), v).unwrap();
            }
        }
        // Not an interface: bonding puts a plain file here.
        std::fs::write(d.path().join("bonding_masters"), "").unwrap();
        let ip = "lo UNKNOWN 127.0.0.1/8\neth0@if7 UP 10.0.0.5/24 metric 100 fe80::1/64\neth1 UP fe80::2/64\neth2 DOWN\n";
        let l = interfaces(d.path(), ip);
        let shown: Vec<String> = l
            .iter()
            .map(|n| format!("{} {}", n.name, n.about))
            .collect();
        assert_eq!(
            shown,
            [
                "eth1 up, no address",
                "eth0 up, 1000 Mb/s, 10.0.0.5/24",
                "eth2 down, no address"
            ]
        );
    }

    #[test]
    fn the_answers_go_into_a_new_or_an_existing_configuration() {
        let home = nets("10.0.0.0/8, fd00::/8").unwrap();
        assert!(nets("10.0.0.0/8,all").is_err());
        let state = Path::new(STATE);
        let ring = state.join("ring");
        let new = |text: &str, ring| {
            config(
                text,
                "eth1",
                &home,
                ring,
                "https://soc:8443",
                Some(Path::new("/etc/airgap-sensor/ca.pem")),
                state,
            )
            .unwrap()
        };
        let text = new(NEW, Some((ring.as_path(), 500)));
        let cfg: FileConfig = toml::from_str(&text).unwrap();
        assert_eq!(cfg.sensor.ring_total_mb, 500);
        assert_eq!(cfg.soc.state_dir.as_deref(), Some(state));
        // Running it again with the same answers changes nothing.
        assert_eq!(new(&text, Some((ring.as_path(), 500))), text);

        // The hand-written sample keeps its comments and loses the shared token.
        let sample = include_str!("../../../../../deploy/sensor/config.toml");
        let text = new(sample, None);
        assert!(text.contains("# Flow timeouts in seconds"), "{text}");
        assert!(!text.contains("token_file ="), "{text}");
        let cfg: FileConfig = toml::from_str(&text).unwrap();
        assert!(cfg.sensor.ring_dir.is_none());
        assert_eq!(cfg.sensor.max_flows, 262_144);
    }
}
