//! Dialing QUIC connections for the DoH3 and DoQ clients.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::error::DohError;

/// How often an idle connection sends a keep-alive, below the usual 30 s
/// idle timeout so connections to a quiet upstream don't die between
/// queries. Go's `QUICKeepAlivePeriod`, used for both DoH3 and DoQ.
pub const QUIC_KEEP_ALIVE: Duration = Duration::from_secs(20);

/// Opens a QUIC connection to `addr` with `tls_config`, which sets the
/// ALPN, on a fresh client endpoint.
pub(crate) async fn dial(
    addr: SocketAddr,
    server_name: &str,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<quinn::Connection, DohError> {
    let mut endpoint = quinn::Endpoint::client(if addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    })
    .map_err(|e| DohError::Quic(e.to_string()))?;

    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(QUIC_KEEP_ALIVE));
    let mut client_config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from((*tls_config).clone())
            .map_err(|e| DohError::Quic(e.to_string()))?,
    ));
    client_config.transport_config(Arc::new(transport));
    endpoint.set_default_client_config(client_config);

    let connecting = endpoint
        .connect(addr, server_name)
        .map_err(|e| DohError::Quic(e.to_string()))?;

    Ok(connecting.await?)
}
