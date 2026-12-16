//! The asset link: the network sensor's asset inventory (MAC, address, vendor)
//! and UniFi's clients joined on MAC, so an asset page shows where the device
//! is connected. An asset the sensor knows only by address (routed traffic, no
//! ARP or DHCP seen) falls back to the address, and says so.

use crate::normalize_mac;
use crate::unifi::{Snapshot, UnifiClient};
use serde::Serialize;

/// The parts of an asset the join needs.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct AssetRef {
    pub id: String,
    pub mac: Option<String>,
    pub ip: Option<String>,
    pub ips: Vec<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
}

/// The UniFi client for an asset and how it matched: `mac`, or `ip` when the
/// asset has no MAC.
pub fn client_for_asset<'a>(
    asset: &AssetRef,
    snap: &'a Snapshot,
) -> Option<(&'a UnifiClient, &'static str)> {
    if let Some(mac) = asset.mac.as_deref().and_then(normalize_mac) {
        return snap.client(&mac).map(|c| (c, "mac"));
    }
    asset
        .ip
        .iter()
        .chain(asset.ips.iter())
        .find_map(|ip| snap.client_by_ip(ip))
        .map(|c| (c, "ip"))
}

/// The asset for a UniFi client, by MAC.
pub fn asset_for_client<'a>(client: &UnifiClient, assets: &'a [AssetRef]) -> Option<&'a AssetRef> {
    assets
        .iter()
        .find(|a| a.mac.as_deref().and_then(normalize_mac).as_deref() == Some(client.mac.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client(mac: &str, ip: &str) -> UnifiClient {
        UnifiClient {
            mac: mac.into(),
            ip: Some(ip.into()),
            hostname: None,
            name: None,
            oui: None,
            network: None,
            network_id: None,
            wired: false,
            uplink: None,
            last_seen: None,
            online: true,
            blocked: false,
            fixed_ip: None,
        }
    }

    #[test]
    fn assets_and_clients_join_on_mac_and_fall_back_to_the_address() {
        let snap = Snapshot {
            clients: vec![
                client("aa:bb:cc:00:00:01", "10.0.20.50"),
                client("aa:bb:cc:00:00:02", "10.0.20.51"),
            ],
            ..Snapshot::default()
        };
        let by_mac = AssetRef {
            id: "aa:bb:cc:00:00:01".into(),
            mac: Some("AA-BB-CC-00-00-01".into()),
            // A stale address must not win over the MAC.
            ip: Some("10.0.20.51".into()),
            ..AssetRef::default()
        };
        let (c, how) = client_for_asset(&by_mac, &snap).unwrap();
        assert_eq!((c.mac.as_str(), how), ("aa:bb:cc:00:00:01", "mac"));
        let by_ip = AssetRef {
            id: "ip:10.0.20.51".into(),
            ips: vec!["10.0.20.51".into()],
            ..AssetRef::default()
        };
        let (c, how) = client_for_asset(&by_ip, &snap).unwrap();
        assert_eq!((c.mac.as_str(), how), ("aa:bb:cc:00:00:02", "ip"));
        let unknown = AssetRef {
            mac: Some("aa:bb:cc:00:00:09".into()),
            ..AssetRef::default()
        };
        assert!(client_for_asset(&unknown, &snap).is_none());
        let assets = vec![by_ip.clone(), by_mac.clone()];
        assert_eq!(
            asset_for_client(&snap.clients[0], &assets).unwrap().id,
            by_mac.id
        );
        assert!(asset_for_client(&snap.clients[1], &assets).is_none());
    }
}
