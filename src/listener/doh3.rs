//! An HTTP/3 listener for DoH (RFC 8484 over QUIC): accepts QUIC
//! connections, drives them with `h3::server`, and serves the same GET/POST
//! request forms as the HTTP/1.1-or-2 DoH listener, mirroring the HTTP/3
//! half of `proxy/serverhttp.go`.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{Buf, Bytes};
use h3::server::RequestStream;
use http::{Method, Request, Response, StatusCode};

use crate::client::wire::{decode_request, encode_response};
use crate::error::DohError;
use crate::listener::doh::find_dns_param;
use crate::listener::doh_auth::{Credentials, with_authenticated_user};
use crate::listener::doh_routes::DohRoutes;
use crate::listener::io::{Handler, bind_quic_server};
use crate::listener::rejections::{self, Listener, Rejection};

const MAX_MSG_SIZE: usize = 65535;

/// Runs a DoH3 listener on every address in `addrs`, dispatching every
/// decoded query to `handler`. Returns once every endpoint is bound; the
/// accept loops keep running in spawned tasks. `credentials`, if non-empty,
/// requires every request to present one of its configured `user:password`
/// pairs via HTTP Basic Auth. `routes`, if non-empty, limits the URL paths
/// served; any other path gets a 404.
pub async fn serve_all(
    addrs: &[SocketAddr],
    tls_config: Arc<tokio_rustls::rustls::ServerConfig>,
    handler: Handler,
    credentials: Arc<Credentials>,
    routes: Arc<DohRoutes>,
) -> Result<(), DohError> {
    for &addr in addrs {
        serve(
            addr,
            Arc::clone(&tls_config),
            Arc::clone(&handler),
            Arc::clone(&credentials),
            Arc::clone(&routes),
        )
        .await?;
    }
    Ok(())
}

/// Runs a DoH3 listener on `addr`, returning the address it actually bound
/// to (useful when `addr`'s port is `0`).
pub async fn serve(
    addr: SocketAddr,
    tls_config: Arc<tokio_rustls::rustls::ServerConfig>,
    handler: Handler,
    credentials: Arc<Credentials>,
    routes: Arc<DohRoutes>,
) -> Result<SocketAddr, DohError> {
    let quic_config = quinn::crypto::rustls::QuicServerConfig::try_from((*tls_config).clone())
        .map_err(|e| DohError::Quic(e.to_string()))?;
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_config));
    let endpoint = bind_quic_server(addr, server_config)?;
    let bound_addr = endpoint
        .local_addr()
        .map_err(|e| DohError::Quic(e.to_string()))?;

    tracing::info!(addr = %bound_addr, "listening for doh3 queries");

    crate::listener::spawn_accept_loop(async move {
        accept_loop(endpoint, handler, credentials, routes).await;
    });

    Ok(bound_addr)
}

async fn accept_loop(
    endpoint: quinn::Endpoint,
    handler: Handler,
    credentials: Arc<Credentials>,
    routes: Arc<DohRoutes>,
) {
    loop {
        let Some(incoming) = endpoint.accept().await else {
            return;
        };
        let handler = Arc::clone(&handler);
        let credentials = Arc::clone(&credentials);
        let routes = Arc::clone(&routes);
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => connection_loop(conn, handler, credentials, routes).await,
                Err(e) => tracing::warn!(error = %e, "doh3 handshake failed"),
            }
        });
    }
}

async fn connection_loop(
    conn: quinn::Connection,
    handler: Handler,
    credentials: Arc<Credentials>,
    routes: Arc<DohRoutes>,
) {
    let peer = conn.remote_address();
    let quinn_conn = h3_quinn::Connection::new(conn);
    let mut h3_conn = match h3::server::Connection::new(quinn_conn).await {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "doh3 connection setup failed");
            return;
        }
    };

    loop {
        let resolver = match h3_conn.accept().await {
            Ok(Some(r)) => r,
            Ok(None) => return,
            Err(e) => {
                tracing::debug!(error = %e, "doh3 connection closed");
                return;
            }
        };
        let handler = Arc::clone(&handler);
        let credentials = Arc::clone(&credentials);
        let routes = Arc::clone(&routes);
        tokio::spawn(async move {
            let (req, stream) = match resolver.resolve_request().await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!(error = %e, "doh3 request resolution failed");
                    return;
                }
            };
            if let Err(e) = handle_request(req, stream, peer, handler, credentials, routes).await {
                tracing::warn!(error = %e, "doh3 request failed");
            }
        });
    }
}

async fn handle_request(
    req: Request<()>,
    mut stream: RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    peer: SocketAddr,
    handler: Handler,
    credentials: Arc<Credentials>,
    routes: Arc<DohRoutes>,
) -> Result<(), DohError> {
    // Before auth, as Go's ServeMux does; see the DoH listener.
    if !routes.allows(req.uri().path()) {
        rejections::note(Listener::H3, Rejection::NotFound, peer);
        return send_response(&mut stream, StatusCode::NOT_FOUND, Bytes::new()).await;
    }

    let mut user = None;
    if !credentials.is_empty() {
        user = req
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| credentials.authenticate(Some(v)));
        if user.is_none() {
            rejections::note(Listener::H3, Rejection::Unauthorized, peer);
            return send_unauthorized(&mut stream).await;
        }
    }

    let dns_param = req.uri().query().and_then(find_dns_param);

    let body = match *req.method() {
        Method::GET => Vec::new(),
        Method::POST => {
            let mut body = Vec::new();
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .map_err(|e| DohError::Quic(e.to_string()))?
            {
                body.extend_from_slice(chunk.copy_to_bytes(chunk.remaining()).as_ref());
                if body.len() > MAX_MSG_SIZE {
                    return Err(DohError::Http("request body too large".into()));
                }
            }
            body
        }
        _ => {
            rejections::note(Listener::H3, Rejection::MethodNotAllowed, peer);
            return send_response(&mut stream, StatusCode::METHOD_NOT_ALLOWED, Bytes::new()).await;
        }
    };

    let query = match decode_request(dns_param.as_deref(), &body) {
        Ok(q) => q,
        Err(e) => {
            tracing::warn!(error = %e, "doh3 decoding request failed");
            return send_response(&mut stream, StatusCode::BAD_REQUEST, Bytes::new()).await;
        }
    };

    let resp = with_authenticated_user(user, handler(query)).await?;
    let bytes = encode_response(&resp)?;
    send_response(&mut stream, StatusCode::OK, Bytes::from(bytes)).await
}

/// Sends `status` with `body`. Only a non-empty body (a DNS message) gets
/// the `application/dns-message` content type; bare error statuses carry no
/// headers that would reveal a DoH endpoint, matching the DoH listener.
async fn send_response(
    stream: &mut RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    status: StatusCode,
    body: Bytes,
) -> Result<(), DohError> {
    let mut builder = Response::builder().status(status);
    if !body.is_empty() {
        builder = builder.header(http::header::CONTENT_TYPE, "application/dns-message");
    }
    let response = builder
        .body(())
        .map_err(|e| DohError::Http(format!("building response: {e}")))?;

    stream
        .send_response(response)
        .await
        .map_err(|e| DohError::Quic(e.to_string()))?;
    if !body.is_empty() {
        stream
            .send_data(body)
            .await
            .map_err(|e| DohError::Quic(e.to_string()))?;
    }
    stream
        .finish()
        .await
        .map_err(|e| DohError::Quic(e.to_string()))
}

async fn send_unauthorized(
    stream: &mut RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> Result<(), DohError> {
    let response = Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(http::header::WWW_AUTHENTICATE, "Basic")
        .body(())
        .map_err(|e| DohError::Http(format!("building response: {e}")))?;

    stream
        .send_response(response)
        .await
        .map_err(|e| DohError::Quic(e.to_string()))?;
    stream
        .finish()
        .await
        .map_err(|e| DohError::Quic(e.to_string()))
}

/// The ALPN protocol list DoH3 listeners should offer: `h3` alongside
/// `serverhttps::DOH_ALPN`'s `h2`/`http/1.1`, so a single cert can back both
/// a QUIC-based DoH3 listener and a separate TCP+TLS DoH listener.
pub const DOH3_ALPN: &[&[u8]] = &[b"h3"];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DohUpstream;
    use crate::listener::rejections::RejectionCounts;
    use crate::options::HttpVersion;
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};
    use std::str::FromStr;
    use std::time::Duration;

    fn make_query(id: u16, name: &str) -> Message {
        let mut msg = Message::new(id, MessageType::Query, OpCode::Query);
        msg.add_query(Query::query(Name::from_str(name).unwrap(), RecordType::A));
        msg
    }

    fn server_tls_config() -> tokio_rustls::rustls::ServerConfig {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = tokio_rustls::rustls::pki_types::PrivateKeyDer::Pkcs8(
            cert.signing_key.serialize_der().into(),
        );
        let mut config = tokio_rustls::rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        config.alpn_protocols = DOH3_ALPN.iter().map(|p| p.to_vec()).collect();
        config
    }

    fn echo_handler() -> Handler {
        Arc::new(|req: Message| {
            Box::pin(async move {
                let mut resp = req.clone();
                resp.metadata.message_type = MessageType::Response;
                Ok(resp)
            })
        })
    }

    fn no_credentials() -> Arc<Credentials> {
        Arc::new(Credentials::new([]))
    }

    fn any_path() -> Arc<DohRoutes> {
        Arc::new(DohRoutes::default())
    }

    fn secret_path() -> Arc<DohRoutes> {
        Arc::new(DohRoutes::new(["/s3cr3t/dns-query".to_owned()]))
    }

    /// A DoH client for `path` on the listener at `addr`.
    fn client_for(
        addr: SocketAddr,
        path: &str,
        basic_auth: Option<(String, String)>,
    ) -> DohUpstream {
        DohUpstream::new(
            "localhost",
            Some(addr.port()),
            path,
            crate::options::Options {
                bootstrap: Some(Arc::new(crate::client::bootstrap::StaticResolver(vec![
                    addr.ip(),
                ]))),
                http_versions: vec![HttpVersion::Http3],
                timeout: Some(Duration::from_secs(5)),
                insecure_skip_verify: true,
                basic_auth,
                ..Default::default()
            },
        )
    }

    /// A server config whose connections die after `idle` without traffic,
    /// standing in for a server with a short idle timeout.
    fn short_idle_server_config(
        tls_config: tokio_rustls::rustls::ServerConfig,
        idle: Duration,
    ) -> quinn::ServerConfig {
        let quic_config = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config).unwrap();
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_config));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(idle.try_into().unwrap()));
        server_config.transport_config(Arc::new(transport));
        server_config
    }

    #[tokio::test]
    async fn client_reconnects_after_the_server_idles_the_connection_out() {
        let config = short_idle_server_config(server_tls_config(), Duration::from_millis(300));
        let endpoint = bind_quic_server("127.0.0.1:0".parse().unwrap(), config).unwrap();
        let addr = endpoint.local_addr().unwrap();
        tokio::spawn(accept_loop(
            endpoint,
            echo_handler(),
            no_credentials(),
            any_path(),
        ));

        let upstream = client_for(addr, "/dns-query", None);
        upstream
            .exchange(&make_query(1, "example.com."))
            .await
            .unwrap();

        // The cached connection times out; the next exchange must retry on
        // a fresh one rather than fail.
        tokio::time::sleep(Duration::from_millis(800)).await;
        let resp = upstream
            .exchange(&make_query(2, "example.com."))
            .await
            .unwrap();
        assert_eq!(resp.metadata.id, 2);
    }

    #[tokio::test]
    async fn roundtrips_through_doh_upstream_client_over_http3() {
        let addr = serve(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(server_tls_config()),
            echo_handler(),
            no_credentials(),
            any_path(),
        )
        .await
        .unwrap();

        // Force HTTP/3-only so the DoH client's h3-vs-TLS race doesn't fall
        // back to a (nonexistent, for this test) TCP+TLS listener.
        let upstream = DohUpstream::new(
            "localhost",
            Some(addr.port()),
            "/dns-query",
            crate::options::Options {
                bootstrap: Some(Arc::new(crate::client::bootstrap::StaticResolver(vec![
                    addr.ip(),
                ]))),
                http_versions: vec![HttpVersion::Http3],
                timeout: Some(Duration::from_secs(5)),
                insecure_skip_verify: true,
                ..Default::default()
            },
        );

        let req = make_query(42, "example.com.");
        let resp = upstream.exchange(&req).await.unwrap();
        assert_eq!(resp.metadata.id, 42);
        assert_eq!(resp.metadata.message_type, MessageType::Response);
    }

    #[tokio::test]
    async fn rejects_request_missing_credentials() {
        let addr = serve(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(server_tls_config()),
            echo_handler(),
            Arc::new(Credentials::new([(
                "alice".to_owned(),
                "secret".to_owned(),
            )])),
            any_path(),
        )
        .await
        .unwrap();

        let upstream = DohUpstream::new(
            "localhost",
            Some(addr.port()),
            "/dns-query",
            crate::options::Options {
                bootstrap: Some(Arc::new(crate::client::bootstrap::StaticResolver(vec![
                    addr.ip(),
                ]))),
                http_versions: vec![HttpVersion::Http3],
                timeout: Some(Duration::from_secs(5)),
                insecure_skip_verify: true,
                ..Default::default()
            },
        );

        let before = RejectionCounts::now();
        let req = make_query(42, "example.com.");
        let result = upstream.exchange(&req).await;
        assert!(matches!(
            result,
            Err(DohError::UnexpectedStatus { status: 401, .. })
        ));
        // Other tests reject requests concurrently, so only a lower bound
        // holds.
        let delta = RejectionCounts::now().since(&before);
        assert!(delta.get(Listener::H3, Rejection::Unauthorized) >= 1);
    }

    #[tokio::test]
    async fn answers_servfail_with_http_200_when_handler_fails() {
        let failing: Handler = Arc::new(|_req: Message| {
            Box::pin(async move { Err(DohError::Bootstrap("all upstreams failed".into())) })
        });
        let addr = serve(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(server_tls_config()),
            crate::listener::io::with_servfail(failing),
            no_credentials(),
            any_path(),
        )
        .await
        .unwrap();

        let upstream = DohUpstream::new(
            "localhost",
            Some(addr.port()),
            "/dns-query",
            crate::options::Options {
                bootstrap: Some(Arc::new(crate::client::bootstrap::StaticResolver(vec![
                    addr.ip(),
                ]))),
                http_versions: vec![HttpVersion::Http3],
                timeout: Some(Duration::from_secs(5)),
                insecure_skip_verify: true,
                ..Default::default()
            },
        );

        // The client errors on any non-200 status, so `Ok` means HTTP 200.
        let req = make_query(42, "example.com.");
        let resp = upstream.exchange(&req).await.unwrap();
        assert_eq!(resp.metadata.id, 42);
        assert_eq!(
            resp.metadata.response_code,
            hickory_proto::op::ResponseCode::ServFail
        );
    }

    #[tokio::test]
    async fn binds_ipv4_and_ipv6_wildcards_on_the_same_port() {
        if std::net::UdpSocket::bind("[::]:0").is_err() {
            return; // no IPv6 on this host
        }
        let tls_config = Arc::new(server_tls_config());
        let v4 = serve(
            "0.0.0.0:0".parse().unwrap(),
            Arc::clone(&tls_config),
            echo_handler(),
            no_credentials(),
            any_path(),
        )
        .await
        .unwrap();
        let v6_addr = SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), v4.port());
        serve(
            v6_addr,
            tls_config,
            echo_handler(),
            no_credentials(),
            any_path(),
        )
        .await
        .expect("[::] bind must not collide with 0.0.0.0 on the same port");
    }

    #[tokio::test]
    async fn serves_only_the_configured_paths() {
        let addr = serve(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(server_tls_config()),
            echo_handler(),
            no_credentials(),
            secret_path(),
        )
        .await
        .unwrap();

        let req = make_query(42, "example.com.");
        let resp = client_for(addr, "/s3cr3t/dns-query", None)
            .exchange(&req)
            .await
            .unwrap();
        assert_eq!(resp.metadata.id, 42);

        for path in [
            "/dns-query",
            "/",
            "/s3cr3t/dns-query/x",
            "/s3cr3t/dns-query/",
        ] {
            let result = client_for(addr, path, None).exchange(&req).await;
            assert!(
                matches!(result, Err(DohError::UnexpectedStatus { status: 404, .. })),
                "{path:?}: {:?}",
                result.map(|_| ())
            );
        }
    }

    #[tokio::test]
    async fn checks_the_path_before_credentials() {
        let addr = serve(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(server_tls_config()),
            echo_handler(),
            Arc::new(Credentials::new([(
                "alice".to_owned(),
                "secret".to_owned(),
            )])),
            secret_path(),
        )
        .await
        .unwrap();
        let req = make_query(42, "example.com.");

        // Wrong path: 404, not 401, so the endpoint isn't revealed.
        let before = RejectionCounts::now();
        let result = client_for(addr, "/dns-query", None).exchange(&req).await;
        assert!(matches!(
            result,
            Err(DohError::UnexpectedStatus { status: 404, .. })
        ));
        let delta = RejectionCounts::now().since(&before);
        assert!(delta.get(Listener::H3, Rejection::NotFound) >= 1);

        // Right path, no credentials: 401.
        let before = RejectionCounts::now();
        let result = client_for(addr, "/s3cr3t/dns-query", None)
            .exchange(&req)
            .await;
        assert!(matches!(
            result,
            Err(DohError::UnexpectedStatus { status: 401, .. })
        ));
        let delta = RejectionCounts::now().since(&before);
        assert!(delta.get(Listener::H3, Rejection::Unauthorized) >= 1);

        // Right path and credentials: answered.
        let auth = Some(("alice".to_owned(), "secret".to_owned()));
        let resp = client_for(addr, "/s3cr3t/dns-query", auth)
            .exchange(&req)
            .await
            .unwrap();
        assert_eq!(resp.metadata.id, 42);
    }
}
