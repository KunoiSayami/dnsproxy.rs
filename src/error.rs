use thiserror::Error;

#[derive(Debug, Error)]
pub enum DohError {
    #[error("bootstrapping upstream: {0}")]
    Bootstrap(String),

    #[error("packing dns message: {0}")]
    Pack(#[from] hickory_proto::ProtoError),

    #[error("http request failed: {0}")]
    Http(String),

    #[error("unexpected status {status} from {addr}")]
    UnexpectedStatus { status: u16, addr: String },

    #[error("unexpected non-zero id in response: {0}")]
    NonZeroId(u16),

    #[error("validating response: {0}")]
    InvalidResponse(String),

    #[error("timeout exceeded: {0:?}")]
    Timeout(std::time::Duration),

    #[error("no http versions supported by this upstream")]
    NoSupportedVersions,

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[cfg(any(feature = "http3", feature = "doq"))]
    #[error("quic error: {0}")]
    Quic(String),

    /// A QUIC connection ended; `close` says how, for [`Self::should_retry`].
    #[cfg(any(feature = "http3", feature = "doq"))]
    #[error("quic error: {message}")]
    QuicClosed { close: QuicClose, message: String },

    #[cfg(feature = "dnscrypt")]
    #[error("dnscrypt: {0}")]
    DnsCrypt(String),
}

impl DohError {
    /// Mirrors `dnsOverHTTPS.shouldRetry`: timeouts, QUIC 0-RTT rejections,
    /// and a cached QUIC connection that has died (see
    /// [`QuicClose::is_retryable`]) are worth retrying with a freshly
    /// created client.
    pub fn should_retry(&self) -> bool {
        match self {
            DohError::Timeout(_) => true,
            #[cfg(any(feature = "http3", feature = "doq"))]
            DohError::Quic(msg) => msg.contains("0-RTT") || msg.contains("retry"),
            #[cfg(any(feature = "http3", feature = "doq"))]
            DohError::QuicClosed { close, .. } => close.is_retryable(),
            _ => false,
        }
    }
}

/// How a QUIC connection ended, as far as deciding whether to retry on a
/// fresh one.
#[cfg(any(feature = "http3", feature = "doq"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicClose {
    /// Nothing was received within the idle timeout.
    IdleTimeout,
    /// The peer sent a stateless reset: it no longer knows the connection,
    /// e.g. because it restarted.
    StatelessReset,
    /// The peer closed the connection without an error: QUIC `NO_ERROR`,
    /// application code 0, or `H3_NO_ERROR`.
    ClosedNoError,
    /// This side closed the connection.
    LocallyClosed,
    /// The HTTP/3 server sent GOAWAY and takes no new requests on it.
    GoingAway,
    /// Anything else, such as a protocol violation.
    Other,
}

#[cfg(any(feature = "http3", feature = "doq"))]
impl QuicClose {
    /// Whether the connection merely went away, so a fresh one is likely
    /// to work. Mirrors Go's `isQUICRetryError` (idle timeout, stateless
    /// reset, a close with code 0 or `H3_NO_ERROR`, a transport close with
    /// `NO_ERROR`), plus a local close and a GOAWAY, after which the
    /// connection can't carry a request either.
    pub fn is_retryable(self) -> bool {
        self != Self::Other
    }

    fn of_quinn(e: &quinn::ConnectionError) -> Self {
        use quinn::ConnectionError as E;
        match e {
            E::TimedOut => Self::IdleTimeout,
            E::Reset => Self::StatelessReset,
            E::LocallyClosed => Self::LocallyClosed,
            E::ApplicationClosed(close) if is_no_error_code(close.error_code.into_inner()) => {
                Self::ClosedNoError
            }
            E::ConnectionClosed(close)
                if close.error_code == quinn::TransportErrorCode::NO_ERROR =>
            {
                Self::ClosedNoError
            }
            _ => Self::Other,
        }
    }

    #[cfg(feature = "http3")]
    fn of_h3_connection(e: &h3::error::ConnectionError) -> Self {
        use h3::error::{Code, ConnectionError as C, LocalError};
        use h3::quic::ConnectionErrorIncoming as I;
        match e {
            C::Timeout { .. } => Self::IdleTimeout,
            C::Remote { 0: I::Timeout, .. } => Self::IdleTimeout,
            C::Remote {
                0: I::ApplicationClose { error_code },
                ..
            } if is_no_error_code(*error_code) => Self::ClosedNoError,
            // h3-quinn passes every other quinn error through as is.
            C::Remote {
                0: I::Undefined(inner),
                ..
            } => inner
                .downcast_ref::<quinn::ConnectionError>()
                .map_or(Self::Other, Self::of_quinn),
            C::Local {
                error: LocalError::Closing { .. },
                ..
            } => Self::LocallyClosed,
            C::Local {
                error: LocalError::Application { code, .. },
                ..
            } if *code == Code::H3_NO_ERROR => Self::LocallyClosed,
            _ => Self::Other,
        }
    }
}

/// HTTP/3's `H3_NO_ERROR`. Go treats it like code 0 for DoQ too.
#[cfg(any(feature = "http3", feature = "doq"))]
const H3_NO_ERROR: u64 = 0x100;

#[cfg(any(feature = "http3", feature = "doq"))]
fn is_no_error_code(code: u64) -> bool {
    code == 0 || code == H3_NO_ERROR
}

#[cfg(any(feature = "http3", feature = "doq"))]
impl From<quinn::ConnectionError> for DohError {
    fn from(e: quinn::ConnectionError) -> Self {
        Self::QuicClosed {
            close: QuicClose::of_quinn(&e),
            message: e.to_string(),
        }
    }
}

#[cfg(any(feature = "http3", feature = "doq"))]
impl From<quinn::WriteError> for DohError {
    fn from(e: quinn::WriteError) -> Self {
        match e {
            quinn::WriteError::ConnectionLost(e) => e.into(),
            e => Self::Quic(e.to_string()),
        }
    }
}

#[cfg(any(feature = "http3", feature = "doq"))]
impl From<quinn::ReadExactError> for DohError {
    fn from(e: quinn::ReadExactError) -> Self {
        match e {
            quinn::ReadExactError::ReadError(quinn::ReadError::ConnectionLost(e)) => e.into(),
            e => Self::Quic(e.to_string()),
        }
    }
}

#[cfg(feature = "http3")]
impl From<h3::error::ConnectionError> for DohError {
    fn from(e: h3::error::ConnectionError) -> Self {
        Self::QuicClosed {
            close: QuicClose::of_h3_connection(&e),
            message: e.to_string(),
        }
    }
}

#[cfg(feature = "http3")]
impl From<h3::error::StreamError> for DohError {
    fn from(e: h3::error::StreamError) -> Self {
        use h3::error::StreamError as S;
        let close = match &e {
            S::ConnectionError { 0: c, .. } => QuicClose::of_h3_connection(c),
            S::RemoteClosing { .. } => QuicClose::GoingAway,
            _ => return Self::Quic(e.to_string()),
        };
        Self::QuicClosed {
            close,
            message: e.to_string(),
        }
    }
}

#[cfg(all(test, any(feature = "http3", feature = "doq")))]
mod tests {
    use super::*;

    fn close_of(e: quinn::ConnectionError) -> QuicClose {
        match DohError::from(e) {
            DohError::QuicClosed { close, .. } => close,
            other => panic!("{other:?}"),
        }
    }

    fn app_close(code: u32) -> quinn::ConnectionError {
        quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: quinn::VarInt::from_u32(code),
            reason: Default::default(),
        })
    }

    #[test]
    fn classifies_quinn_errors_like_go() {
        use quinn::ConnectionError as E;
        assert_eq!(close_of(E::TimedOut), QuicClose::IdleTimeout);
        assert_eq!(close_of(E::Reset), QuicClose::StatelessReset);
        assert_eq!(close_of(E::LocallyClosed), QuicClose::LocallyClosed);
        assert_eq!(close_of(app_close(0)), QuicClose::ClosedNoError);
        assert_eq!(close_of(app_close(0x100)), QuicClose::ClosedNoError);
        assert_eq!(close_of(app_close(0x101)), QuicClose::Other);
        assert_eq!(close_of(E::VersionMismatch), QuicClose::Other);
        let no_error = quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::NO_ERROR,
            frame_type: None,
            reason: Default::default(),
        };
        assert_eq!(
            close_of(E::ConnectionClosed(no_error)),
            QuicClose::ClosedNoError
        );
        let protocol = quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::PROTOCOL_VIOLATION,
            frame_type: None,
            reason: Default::default(),
        };
        assert_eq!(close_of(E::ConnectionClosed(protocol)), QuicClose::Other);
    }

    #[test]
    fn retries_only_connections_that_went_away() {
        assert!(DohError::from(quinn::ConnectionError::TimedOut).should_retry());
        assert!(!DohError::from(app_close(0x101)).should_retry());
        // Stream-level errors aren't about the connection.
        assert!(
            !DohError::from(quinn::WriteError::Stopped(quinn::VarInt::from_u32(0))).should_retry()
        );
        let lost = quinn::WriteError::ConnectionLost(quinn::ConnectionError::Reset);
        assert!(DohError::from(lost).should_retry());
        // The message is what logs show, as before.
        let e = DohError::from(quinn::ConnectionError::TimedOut);
        assert_eq!(e.to_string(), "quic error: timed out");
    }
}
