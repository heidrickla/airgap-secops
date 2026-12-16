//! secops-contain: network containment for devices that cannot run an agent
//! (phones, IoT, consoles), through the UniFi Network application.
//!
//! An analyst (or a playbook whose approval step an analyst approved) blocks a
//! client or moves it to a quarantine network for a set time; the server's
//! timer lifts it when the time is up. The gateway, switches, access points,
//! this server, the console and configured devices are protected and can never
//! be contained. Records live in the `contain_actions` table; every change is
//! audited and put on the incident's timeline. The HTTP side is in docs/API.md
//! ("Network containment").
//!
//! Outside addresses and domains are blackholed instead (`blackhole`): the
//! gateway drops traffic to and from them through one secops-managed address
//! list per IP family, with the same approval, expiry and audit.

pub mod blackhole;
pub mod join;
#[cfg(any(test, feature = "mock"))]
pub mod mock;
pub mod playbook;
pub mod protect;
pub mod service;
pub mod settings;
pub mod store;
pub mod unifi;

#[cfg(test)]
mod tests;

pub use blackhole::{Family, Guard, GuardEntry, Spec};
pub use join::{AssetRef, asset_for_client, client_for_asset};
pub use playbook::{UNIFI_ACTIONS, UnifiBackend};
pub use protect::{Protected, Target};
pub use service::{
    BlackholeCheck, Check, ContainError, ContainService, Journal, Outcome, Peers, Request,
    Resolver, TickReport, duration_text, system_resolver,
};
pub use settings::{MAX_MINUTES, Settings, read_secret_file};
pub use store::{Filter, Kind, Record, State};
pub use unifi::{
    BlackholeSync, Credentials, DeviceKind, Snapshot, UnifiApi, UnifiClient, UnifiConfig,
    UnifiDevice, UnifiError, UnifiHttp, UnifiNetwork, Uplink,
};

/// `aa:bb:cc:dd:ee:ff` from any common spelling (colons, dashes, dots or
/// none, either case), or none when it is not a MAC address.
pub fn normalize_mac(s: &str) -> Option<String> {
    let hex: String = s
        .trim()
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .collect();
    if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let lower = hex.to_ascii_lowercase();
    Some(
        lower
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap_or("00"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

#[cfg(test)]
mod mac_tests {
    use super::normalize_mac;

    #[test]
    fn macs_normalize_from_every_spelling() {
        for s in [
            "AA:BB:CC:00:11:22",
            "aa-bb-cc-00-11-22",
            "aabb.cc00.1122",
            "AABBCC001122",
            " aa:bb:cc:00:11:22 ",
        ] {
            assert_eq!(
                normalize_mac(s).as_deref(),
                Some("aa:bb:cc:00:11:22"),
                "{s}"
            );
        }
        for s in ["", "aa:bb:cc", "gg:bb:cc:00:11:22", "aa:bb:cc:00:11:22:33"] {
            assert_eq!(normalize_mac(s), None, "{s}");
        }
    }
}
