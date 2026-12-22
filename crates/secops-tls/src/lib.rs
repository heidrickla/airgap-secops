//! One crypto provider for every TLS connection the workspace makes or accepts.
//! AWS-LC offers the X25519MLKEM768 hybrid first and keeps X25519, P-256, P-384
//! and TLS 1.2 for older peers. reqwest is built without a provider of its own,
//! so HTTP clients start from [`client()`] or `blocking_client`.

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use std::sync::Arc;

/// Makes AWS-LC the process default. Later calls change nothing.
pub fn install() {
    let _ = aws_lc_rs::default_provider().install_default();
}

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

pub fn client() -> reqwest::ClientBuilder {
    install();
    reqwest::Client::builder()
}

#[cfg(feature = "blocking")]
pub fn blocking_client() -> reqwest::blocking::ClientBuilder {
    install();
    reqwest::blocking::Client::builder()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::{PrivateKeyDer, ServerName};
    use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore};
    use rustls::{ServerConfig, ServerConnection, SupportedProtocolVersion, version};

    /// A server set up as the console is: from the process default provider.
    fn server(versions: &[&'static SupportedProtocolVersion]) -> (ServerConfig, RootCertStore) {
        install();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ck.cert.der().clone()).unwrap();
        let key = PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
        let config =
            ServerConfig::builder_with_provider(CryptoProvider::get_default().unwrap().clone())
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![ck.cert.der().clone()], key)
                .unwrap();
        (config, roots)
    }

    /// The group agreed between the console's settings and a client with only `groups`.
    fn negotiated(
        groups: Option<&[NamedGroup]>,
        versions: &[&'static SupportedProtocolVersion],
    ) -> NamedGroup {
        let (config, roots) = server(versions);
        let mut offered = aws_lc_rs::default_provider();
        if let Some(groups) = groups {
            offered.kx_groups.retain(|g| groups.contains(&g.name()));
        }
        let client = ClientConfig::builder_with_provider(Arc::new(offered))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(Arc::new(client), name).unwrap();
        let mut server = ServerConnection::new(Arc::new(config)).unwrap();
        while client.is_handshaking() || server.is_handshaking() {
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            let mut read = wire.as_slice();
            while !read.is_empty() {
                server.read_tls(&mut read).unwrap();
                server.process_new_packets().unwrap();
            }
            let mut wire = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            let mut read = wire.as_slice();
            while !read.is_empty() {
                client.read_tls(&mut read).unwrap();
                client.process_new_packets().unwrap();
            }
        }
        server.negotiated_key_exchange_group().unwrap().name()
    }

    #[test]
    fn the_default_provider_offers_the_hybrid_first_and_keeps_older_groups() {
        install();
        let default = CryptoProvider::get_default().unwrap();
        for groups in [&default.kx_groups, &provider().kx_groups] {
            let names: Vec<_> = groups.iter().map(|g| g.name()).collect();
            assert_eq!(names[0], NamedGroup::X25519MLKEM768);
            for older in [
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ] {
                assert!(names.contains(&older), "{older:?} is not offered");
            }
        }
    }

    #[test]
    fn current_peers_agree_on_the_hybrid_and_older_ones_still_connect() {
        let modern = rustls::ALL_VERSIONS;
        assert_eq!(negotiated(None, modern), NamedGroup::X25519MLKEM768);
        for older in [NamedGroup::X25519, NamedGroup::secp256r1] {
            assert_eq!(negotiated(Some(&[older]), modern), older);
            assert_eq!(negotiated(Some(&[older]), &[&version::TLS12]), older);
        }
    }
}
