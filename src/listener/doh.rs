//! A DNS-over-HTTPS (RFC 8484) listener: accepts TCP+TLS connections and
//! serves GET (`?dns=<base64url>`) and POST (raw `application/dns-message`
//! body) requests over HTTP/1.1 or HTTP/2, mirroring `proxy/serverhttp.go`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use tokio_rustls::TlsAcceptor;

use crate::client::wire::{decode_request, encode_response};
use crate::error::DohError;
use crate::listener::doh_auth::{Credentials, with_authenticated_user};
use crate::listener::doh_routes::DohRoutes;
use crate::listener::io::{Handler, bind_tcp};
use crate::listener::rejections::{self, Listener, Rejection};

const MAX_MSG_SIZE: usize = 65535;
pub const DOH_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// Runs a DoH listener on every address in `addrs`, dispatching every
/// decoded query to `handler`. Returns once every listener is bound; the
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

/// Runs a DoH listener on `addr`, returning the address it actually bound to
/// (useful when `addr`'s port is `0`).
pub async fn serve(
    addr: SocketAddr,
    tls_config: Arc<tokio_rustls::rustls::ServerConfig>,
    handler: Handler,
    credentials: Arc<Credentials>,
    routes: Arc<DohRoutes>,
) -> Result<SocketAddr, DohError> {
    let listener = bind_tcp(addr)?;
    let bound_addr = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(tls_config);

    tracing::info!(addr = %bound_addr, "listening for doh queries");

    crate::listener::spawn_accept_loop(async move {
        accept_loop(listener, acceptor, handler, credentials, routes).await;
    });

    Ok(bound_addr)
}

async fn accept_loop(
    listener: tokio::net::TcpListener,
    acceptor: TlsAcceptor,
    handler: Handler,
    credentials: Arc<Credentials>,
    routes: Arc<DohRoutes>,
) {
    loop {
        let (tcp, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "doh accept failed");
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let handler = Arc::clone(&handler);
        let credentials = Arc::clone(&credentials);
        let routes = Arc::clone(&routes);
        tokio::spawn(async move {
            if let Err(e) =
                handle_connection(tcp, peer, acceptor, handler, credentials, routes).await
            {
                tracing::warn!(%peer, error = %e, "doh connection failed");
            }
        });
    }
}

async fn handle_connection(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    handler: Handler,
    credentials: Arc<Credentials>,
    routes: Arc<DohRoutes>,
) -> Result<(), DohError> {
    let tls = acceptor
        .accept(tcp)
        .await
        .map_err(|e| DohError::Http(format!("tls handshake failed: {e}")))?;

    let service = service_fn(move |req| {
        handle_request(
            req,
            peer,
            Arc::clone(&handler),
            Arc::clone(&credentials),
            Arc::clone(&routes),
        )
    });
    auto::Builder::new(TokioExecutor::new())
        .serve_connection(TokioIo::new(tls), service)
        .await
        .map_err(|e| DohError::Http(format!("serving connection: {e}")))
}

async fn handle_request(
    req: Request<Incoming>,
    peer: SocketAddr,
    handler: Handler,
    credentials: Arc<Credentials>,
    routes: Arc<DohRoutes>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    Ok(
        match handle_request_inner(req, peer, handler, credentials, routes).await {
            Ok(resp) => resp,
            Err(e) => {
                tracing::warn!(error = %e, "doh query failed");
                error_response(StatusCode::BAD_REQUEST)
            }
        },
    )
}

async fn handle_request_inner(
    req: Request<Incoming>,
    peer: SocketAddr,
    handler: Handler,
    credentials: Arc<Credentials>,
    routes: Arc<DohRoutes>,
) -> Result<Response<Full<Bytes>>, DohError> {
    // Before auth, as Go's ServeMux does, so a wrong path looks the same
    // whether or not Basic Auth is configured.
    if !routes.allows(req.uri().path()) {
        rejections::note(Listener::Https, Rejection::NotFound, peer);
        return Ok(error_response(StatusCode::NOT_FOUND));
    }

    let mut user = None;
    if !credentials.is_empty() {
        user = req
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| credentials.authenticate(Some(v)));
        if user.is_none() {
            rejections::note(Listener::Https, Rejection::Unauthorized, peer);
            return Ok(unauthorized_response());
        }
    }

    let dns_param = req.uri().query().and_then(find_dns_param);

    let body = match *req.method() {
        Method::GET => Vec::new(),
        Method::POST => {
            let body = req
                .into_body()
                .collect()
                .await
                .map_err(|e| DohError::Http(format!("reading body: {e}")))?
                .to_bytes();
            if body.len() > MAX_MSG_SIZE {
                return Err(DohError::Http("request body too large".into()));
            }
            body.to_vec()
        }
        _ => {
            rejections::note(Listener::Https, Rejection::MethodNotAllowed, peer);
            return Ok(error_response(StatusCode::METHOD_NOT_ALLOWED));
        }
    };

    let query = decode_request(dns_param.as_deref(), &body)?;
    let resp = with_authenticated_user(user, handler(query)).await?;
    let bytes = encode_response(&resp)?;

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/dns-message")
        .body(Full::new(Bytes::from(bytes)))
        .map_err(|e| DohError::Http(format!("building response: {e}")))
}

/// Finds the `dns` parameter in a URI's raw (still percent-encoded) query
/// string. The base64url alphabet RFC 8484 mandates for this parameter has
/// no characters that need percent-decoding, so no decoding step is needed.
/// Shared with the DoH3 listener, which parses the same query-string form.
pub(crate) fn find_dns_param(query: &str) -> Option<String> {
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("dns="))
        .map(str::to_owned)
}

fn error_response(status: StatusCode) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .expect("static response is valid")
}

fn unauthorized_response() -> Response<Full<Bytes>> {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(WWW_AUTHENTICATE, "Basic")
        .body(Full::new(Bytes::new()))
        .expect("static response is valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DohUpstream;
    use crate::listener::rejections::RejectionCounts;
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
        config.alpn_protocols = DOH_ALPN.iter().map(|p| p.to_vec()).collect();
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
                timeout: Some(Duration::from_secs(5)),
                insecure_skip_verify: true,
                basic_auth,
                ..Default::default()
            },
        )
    }

    #[tokio::test]
    async fn roundtrips_through_doh_upstream_client() {
        let addr = serve(
            "127.0.0.1:0".parse().unwrap(),
            Arc::new(server_tls_config()),
            echo_handler(),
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
        assert!(delta.get(Listener::Https, Rejection::Unauthorized) >= 1);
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
        assert!(delta.get(Listener::Https, Rejection::NotFound) >= 1);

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
        assert!(delta.get(Listener::Https, Rejection::Unauthorized) >= 1);

        // Right path and credentials: answered.
        let auth = Some(("alice".to_owned(), "secret".to_owned()));
        let resp = client_for(addr, "/s3cr3t/dns-query", auth)
            .exchange(&req)
            .await
            .unwrap();
        assert_eq!(resp.metadata.id, 42);
    }
}
