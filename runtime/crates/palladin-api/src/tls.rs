use std::sync::Arc;

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::{ClientConfig, RootCertStore};

// The hybrid group is offered first so a post-quantum capable API negotiates it
// without a HelloRetryRequest. Classical groups remain only for servers without
// ML-KEM support; TLS 1.3 binds the offered groups into the authenticated
// transcript, so an active attacker cannot strip the hybrid group unnoticed.
const KEY_EXCHANGE_GROUPS: &[&dyn rustls::crypto::SupportedKxGroup] = &[
    aws_lc_rs::kx_group::X25519MLKEM768,
    aws_lc_rs::kx_group::X25519,
    aws_lc_rs::kx_group::SECP256R1,
    aws_lc_rs::kx_group::SECP384R1,
];

pub(crate) fn http_client_builder() -> Result<reqwest::ClientBuilder, rustls::Error> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    Ok(reqwest::Client::builder().use_preconfigured_tls(client_config(roots)?))
}

fn client_config(roots: RootCertStore) -> Result<ClientConfig, rustls::Error> {
    let provider = CryptoProvider {
        kx_groups: KEY_EXCHANGE_GROUPS.to_vec(),
        ..aws_lc_rs::default_provider()
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rustls::crypto::{CryptoProvider, SupportedKxGroup, aws_lc_rs};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::{
        ClientConnection, ConnectionCommon, NamedGroup, RootCertStore, ServerConfig,
        ServerConnection,
    };

    use super::client_config;

    const SERVER_NAME: &str = "api.palladin.test";

    #[test]
    fn hybrid_group_is_offered_first() {
        let config = client_config(RootCertStore::empty()).unwrap();
        let groups: Vec<NamedGroup> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
    }

    #[test]
    fn negotiates_hybrid_group_with_server_that_accepts_only_x25519mlkem768() {
        let (client, server) = handshake(&[aws_lc_rs::kx_group::X25519MLKEM768], true).unwrap();
        assert_eq!(
            negotiated(client.negotiated_key_exchange_group()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            negotiated(server.negotiated_key_exchange_group()),
            Some(NamedGroup::X25519MLKEM768)
        );
    }

    #[test]
    fn falls_back_to_x25519_for_server_without_ml_kem() {
        let (client, _) = handshake(&[aws_lc_rs::kx_group::X25519], true).unwrap();
        assert_eq!(
            negotiated(client.negotiated_key_exchange_group()),
            Some(NamedGroup::X25519)
        );
    }

    #[test]
    fn rejects_certificate_outside_trusted_roots() {
        let error = handshake(&[aws_lc_rs::kx_group::X25519MLKEM768], false).unwrap_err();
        assert!(matches!(error, rustls::Error::InvalidCertificate(_)));
    }

    fn negotiated(group: Option<&'static dyn SupportedKxGroup>) -> Option<NamedGroup> {
        group.map(|group| group.name())
    }

    fn handshake(
        server_groups: &[&'static dyn SupportedKxGroup],
        trust_server_certificate: bool,
    ) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
        let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()]).unwrap();
        let cert = certified.cert.der().clone();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));
        let mut roots = RootCertStore::empty();
        if trust_server_certificate {
            roots.add(cert.clone()).unwrap();
        }

        let server_provider = CryptoProvider {
            kx_groups: server_groups.to_vec(),
            ..aws_lc_rs::default_provider()
        };
        let server_config = ServerConfig::builder_with_provider(Arc::new(server_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();

        let mut client = ClientConnection::new(
            Arc::new(client_config(roots).unwrap()),
            ServerName::try_from(SERVER_NAME).unwrap(),
        )?;
        let mut server = ServerConnection::new(Arc::new(server_config))?;
        while client.is_handshaking() || server.is_handshaking() {
            transfer(&mut client, &mut server)?;
            transfer(&mut server, &mut client)?;
        }
        Ok((client, server))
    }

    fn transfer<A, B>(
        from: &mut ConnectionCommon<A>,
        to: &mut ConnectionCommon<B>,
    ) -> Result<(), rustls::Error> {
        let mut buffer = Vec::new();
        while from.wants_write() {
            from.write_tls(&mut buffer).unwrap();
        }
        let mut reader = buffer.as_slice();
        while !reader.is_empty() {
            to.read_tls(&mut reader).unwrap();
            to.process_new_packets()?;
        }
        Ok(())
    }
}
