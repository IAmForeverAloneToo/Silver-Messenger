//! The one way out: every connection the client makes, to the relay or to
//! the release host, is opened here.
//!
//! A route is chosen once, from the connection options, and every
//! connection follows it: straight to the host, through a proxy, or
//! through the built-in Tor client ([`crate::tor`]). Nothing falls back to
//! another route. A proxy that is down, or a Tor client that cannot reach
//! the Tor network, is a failed connection and a retry along the same
//! route, never a connection made some other way, because the way round it
//! is exactly what the route was chosen to keep the relay from seeing.
//!
//! The crate's `clippy.toml` refuses every other way of opening a socket,
//! so this file, and the proxy's own connection to the proxy, are the only
//! places one is opened.

use std::time::Duration;

use anyhow::bail;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::proxy::{Kind, Proxy};
use crate::tls::ConnectOptions;
use crate::tor::Tor;

/// A byte stream to a host: a TCP connection, a tunnel through a proxy, or
/// a stream over Tor.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// What [`Route::connect`] hands back.
pub type Stream = Box<dyn Io>;

/// Time to open a connection and finish the WebSocket handshake, straight
/// or through a proxy.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The same through Tor, which builds a circuit first.
const TOR_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// The same to an onion service, whose rendezvous takes longer still.
const ONION_CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// What an onion address needs, said when it is not there.
pub(crate) const ONION_NEEDS_TOR: &str = "an .onion relay is reached only through Tor: turn on \
     built-in Tor (--tor) or give a SOCKS5 proxy such as Tor's (--proxy socks5://127.0.0.1:9050)";

/// How connections leave this client.
#[derive(Clone, Debug)]
pub enum Route {
    /// Straight to the host.
    Direct,
    /// Through an HTTP CONNECT or SOCKS5 proxy.
    Proxy(Proxy),
    /// Through the built-in Tor client.
    Tor(Tor),
}

impl Route {
    /// The route the options ask for. Built-in Tor and a proxy are
    /// alternatives; asked for together, neither is taken.
    pub fn from_options(options: &ConnectOptions) -> anyhow::Result<Self> {
        match (&options.tor, options.proxy.as_deref()) {
            (Some(_), Some(_)) => {
                bail!("built-in Tor and a proxy cannot both be used: choose one")
            }
            (Some(tor), None) => Ok(Self::Tor(tor.clone())),
            (None, Some(url)) => Ok(Self::Proxy(Proxy::parse(url)?)),
            (None, None) => Ok(Self::Direct),
        }
    }

    /// Whether each connection along this route reaches the host from a
    /// network address of its own: through Tor, built in or by SOCKS5,
    /// each gets a circuit of its own.
    pub fn isolates_connections(&self) -> bool {
        match self {
            Self::Direct => false,
            Self::Proxy(proxy) => proxy.isolates_connections(),
            Self::Tor(_) => true,
        }
    }

    /// Wait until the route can carry a connection: for Tor, until the
    /// client has what it needs of the network directory. Returns an error
    /// when it cannot, and the caller retries later along the same route.
    pub async fn ready(&self) -> anyhow::Result<()> {
        match self {
            Self::Tor(tor) => tor.ready().await,
            Self::Direct | Self::Proxy(_) => Ok(()),
        }
    }

    /// How long a connection to `host`, with its WebSocket handshake, may
    /// take once the route is [ready](Self::ready).
    pub fn connect_timeout(&self, host: &str) -> Duration {
        match self {
            _ if is_onion(host) => ONION_CONNECT_TIMEOUT,
            Self::Tor(_) => TOR_CONNECT_TIMEOUT,
            Self::Proxy(proxy) if proxy.kind == Kind::Socks5 => TOR_CONNECT_TIMEOUT,
            Self::Direct | Self::Proxy(_) => CONNECT_TIMEOUT,
        }
    }

    /// Open a byte stream to `host:port` along this route.
    ///
    /// An onion address is refused before anything is looked up unless the
    /// route goes through Tor: handed to the system's resolver, or to an
    /// HTTP proxy's, the name would leave for a DNS server.
    pub async fn connect(&self, host: &str, port: u16) -> anyhow::Result<Stream> {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        match self {
            Self::Direct => {
                if is_onion(host) {
                    bail!("{ONION_NEEDS_TOR}");
                }
                #[allow(clippy::disallowed_methods)] // the one direct connection
                let stream = tokio::net::TcpStream::connect((host, port))
                    .await
                    .map_err(|e| anyhow::anyhow!("connecting to {host}:{port}: {e}"))?;
                Ok(Box::new(stream))
            }
            Self::Proxy(proxy) => {
                if is_onion(host) && proxy.kind != Kind::Socks5 {
                    bail!("{ONION_NEEDS_TOR}");
                }
                Ok(Box::new(proxy.connect(host, port).await?))
            }
            Self::Tor(tor) => tor.connect(host, port).await,
        }
    }
}

/// Whether `host` is an onion service's name (RFC 7686).
pub fn is_onion(host: &str) -> bool {
    host.trim_end_matches('.')
        .to_ascii_lowercase()
        .ends_with(".onion")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onion_names_are_recognised() {
        assert!(is_onion("abc.onion"));
        assert!(is_onion("ABC.ONION."));
        assert!(is_onion("www.abc.onion"));
        assert!(!is_onion("onion"));
        assert!(!is_onion("relay.example"));
        assert!(!is_onion("abc.onion.example"));
    }

    #[test]
    fn tor_and_a_proxy_are_not_both_taken() {
        let options = ConnectOptions {
            proxy: Some("socks5://127.0.0.1:9050".into()),
            tor: Some(Tor::missing()),
            ..Default::default()
        };
        let err = Route::from_options(&options).unwrap_err().to_string();
        assert!(err.contains("choose one"), "{err}");
    }

    #[tokio::test]
    async fn an_onion_name_is_refused_off_tor_before_any_lookup() {
        // Neither a direct route nor an HTTP proxy may hand the name on;
        // the proxy here does not exist, so reaching it would fail with a
        // different error.
        for route in [
            Route::Direct,
            Route::Proxy(Proxy::parse("http://127.0.0.1:9").unwrap()),
        ] {
            let err = match route.connect("abcdefghijklmnop.onion", 80).await {
                Ok(_) => panic!("{route:?} connected to an onion name"),
                Err(e) => e.to_string(),
            };
            assert!(err.contains("only through Tor"), "{route:?}: {err}");
        }
    }

    #[test]
    fn onion_and_tor_routes_get_longer_timeouts() {
        let socks = Route::Proxy(Proxy::parse("socks5://127.0.0.1:9050").unwrap());
        assert_eq!(
            Route::Direct.connect_timeout("relay.example"),
            CONNECT_TIMEOUT
        );
        assert_eq!(socks.connect_timeout("relay.example"), TOR_CONNECT_TIMEOUT);
        assert_eq!(socks.connect_timeout("x.onion"), ONION_CONNECT_TIMEOUT);
        assert_eq!(
            Route::Tor(Tor::missing()).connect_timeout("relay.example"),
            TOR_CONNECT_TIMEOUT
        );
    }
}
