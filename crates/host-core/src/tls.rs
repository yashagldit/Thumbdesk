//! The agent's own TLS client configuration (docs/pq-wire-contract.md §6).
//!
//! Every HTTPS and WSS connection the agent opens (backend API, control
//! WebSocket, self-update downloads, local dev-server forwarding) gets its
//! rustls config from here, so nothing drifts. rustls runs on the aws-lc-rs
//! provider with the hybrid post-quantum group `X25519MLKEM768` offered first;
//! a server without it picks classical X25519 from the same ClientHello (or
//! asks for it with a HelloRetryRequest), so nothing breaks against old
//! servers. Roots are the bundled Mozilla set (`webpki-roots`), as before.
//!
//! reqwest is built with its "no provider" feature, so a `reqwest::Client`
//! built without [`http_client_builder`] would panic. Build them all here.

use std::sync::{Arc, OnceLock};

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::CryptoProvider;
use rustls::ClientConfig;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::client::Response;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};

/// aws-lc-rs with the hybrid first. Spelled out rather than taken from the
/// provider's defaults so the order does not hang on a Cargo feature.
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    }
}

/// Make [`provider`] the process-wide rustls default. Call it before anything
/// can reach rustls: `main`, and the WebRTC peer builder.
///
/// Required, not tidiness: webrtc's `dtls` turns on rustls's `ring` feature
/// while we turn on `aws_lc_rs`, and with both on rustls cannot pick a default
/// itself, so `dtls` (which builds a `WebPkiServerVerifier` on the default for
/// every handshake config) would panic. Idempotent; a provider installed
/// earlier is only ever this one.
pub fn install_default_provider() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = provider().install_default();
    });
}

/// The shared client config: [`provider`], TLS 1.2 and 1.3, webpki roots, no
/// ALPN. Built once per process.
pub fn client_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            install_default_provider();
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let config = ClientConfig::builder_with_provider(Arc::new(provider()))
                .with_safe_default_protocol_versions()
                .expect("aws-lc-rs supports the default TLS versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

/// A `reqwest::ClientBuilder` on [`client_config`]. reqwest is HTTP/1.1 only
/// here, so ALPN offers just that, as reqwest's own config would.
pub fn http_client_builder() -> reqwest::ClientBuilder {
    let mut config = (*client_config()).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    reqwest::Client::builder().use_preconfigured_tls(config)
}

/// `tokio_tungstenite::connect_async` on [`client_config`] for `wss://`
/// (a `ws://` URL ignores the connector).
pub async fn connect_ws<R>(
    request: R,
) -> Result<
    (WebSocketStream<MaybeTlsStream<TcpStream>>, Response),
    tokio_tungstenite::tungstenite::Error,
>
where
    R: IntoClientRequest + Unpin,
{
    tokio_tungstenite::connect_async_tls_with_config(
        request,
        None,
        false,
        Some(Connector::Rustls(client_config())),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn hybrid_is_offered_first_then_classical() {
        let config = client_config();
        let groups: Vec<NamedGroup> = config
            .crypto_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(groups[0], NamedGroup::X25519MLKEM768);
        assert_eq!(groups[1], NamedGroup::X25519);
    }

    #[test]
    fn process_default_provider_is_ours() {
        install_default_provider();
        let default = CryptoProvider::get_default().expect("installed by client_config");
        assert_eq!(default.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn reqwest_clients_build() {
        http_client_builder()
            .build()
            .expect("reqwest client on the shared config");
    }
}
