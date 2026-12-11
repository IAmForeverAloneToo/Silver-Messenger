//! Built-in Tor: the Arti client, compiled in with the `tor` feature and
//! used only when the person turns it on.
//!
//! Nothing here runs unless [`Tor::start`] is called, which a front end
//! does only for a data directory whose settings ask for it. With it on,
//! every connection goes through Tor ([`crate::route`]), each on a circuit
//! of its own, so the relay cannot pair the logged-in connection with the
//! anonymous one by where they come from. Arti keeps its state and its
//! copy of the network directory in a folder of the data directory, so two
//! identities in two data directories share no guards and no state.
//!
//! In a build without the feature, [`Tor::start`] still succeeds, and the
//! handle it returns refuses every connection and says why: settings that
//! ask for Tor are never answered with a direct connection.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use futures_util::future::BoxFuture;
use serde::{Deserialize, Serialize};

use crate::route::Stream;

/// Said when settings ask for Tor and this build has none.
pub const NOT_BUILT_IN: &str = "this build of Silver Messenger has no built-in Tor, so it \
     connects to nothing: install a build that has it, give Tor's SOCKS port \
     (--proxy socks5://127.0.0.1:9050), or turn Tor off (--no-tor)";

/// How far the Tor client has got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorProgress {
    /// Fetching the network directory; the percentage done.
    Starting(u8),
    /// Ready to carry connections.
    Ready,
    /// Not getting anywhere, and why (no network, bridges unreachable).
    Stuck(String),
    /// This build has no built-in Tor.
    Missing,
}

impl std::fmt::Display for TorProgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Starting(percent) => write!(f, "Tor starting, {percent}%"),
            Self::Ready => f.write_str("Tor ready"),
            Self::Stuck(why) => write!(f, "Tor stuck: {why}"),
            Self::Missing => f.write_str("no built-in Tor in this build"),
        }
    }
}

/// What a Tor client does for the route. The built-in one is Arti; tests
/// put their own in its place to see what the client asks of it.
pub trait TorDial: Send + Sync + 'static {
    /// Resolve once the client can carry connections, or fail.
    fn ready(&self) -> BoxFuture<'_, anyhow::Result<()>>;
    /// A stream to `host:port`, on a circuit no other connection uses.
    fn connect<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, anyhow::Result<Stream>>;
    /// How far it has got.
    fn progress(&self) -> TorProgress;
}

/// Settings for the built-in Tor client, kept in `config.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TorSettings {
    /// Bridge lines, as the Tor Project hands them out
    /// (`obfs4 192.0.2.1:443 <fingerprint> cert=… iat-mode=0`, or a plain
    /// `192.0.2.1:443 <fingerprint>`). With any, Tor is reached only
    /// through them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridges: Vec<String>,
    /// A pluggable transport program the person installed (lyrebird for
    /// obfs4, snowflake-client, …), for bridges that name a transport.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<PathBuf>,
}

impl TorSettings {
    /// Whether nothing is set.
    pub fn is_empty(&self) -> bool {
        self.bridges.is_empty() && self.transport.is_none()
    }

    /// Check what can be checked without starting anything.
    pub fn validate(&self) -> anyhow::Result<()> {
        let transports = self
            .bridges
            .iter()
            .filter_map(|line| bridge_transport(line))
            .collect::<Vec<_>>();
        if !transports.is_empty() && self.transport.is_none() {
            anyhow::bail!(
                "the bridges use the {} transport, which needs its program: give its path \
                 (--tor-transport /path/to/lyrebird or snowflake-client)",
                transports[0]
            );
        }
        for line in &self.bridges {
            if line.trim().is_empty() || line.lines().count() > 1 {
                anyhow::bail!("a bridge is one line");
            }
        }
        Ok(())
    }
}

/// The transport a bridge line names, if it names one: the first word,
/// when it is not an address.
pub fn bridge_transport(line: &str) -> Option<&str> {
    let line = line.trim();
    let line = line.strip_prefix("Bridge ").unwrap_or(line);
    let first = line.split_whitespace().next()?;
    let is_address = first.contains(':') || first.parse::<std::net::IpAddr>().is_ok();
    (!is_address).then_some(first)
}

/// A Tor client the route can use. Cheap to clone: every clone is the same
/// client.
#[derive(Clone)]
pub struct Tor(Arc<dyn TorDial>);

impl std::fmt::Debug for Tor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Tor({})", self.0.progress())
    }
}

impl Tor {
    /// Whether this build has the built-in Tor client.
    pub const BUILT_IN: bool = cfg!(feature = "tor");

    /// Start the built-in Tor client, keeping its state under `dir` (made
    /// owner-only if it is not there). It starts fetching the network
    /// directory at once, in the background; connections wait for it.
    ///
    /// Must be called inside a Tokio runtime. In a build without the
    /// feature this returns a client that refuses every connection.
    pub fn start(dir: &Path, settings: &TorSettings) -> anyhow::Result<Self> {
        settings.validate()?;
        #[cfg(feature = "tor")]
        {
            Ok(Self(Arc::new(arti::Arti::start(dir, settings)?)))
        }
        #[cfg(not(feature = "tor"))]
        {
            let _ = dir;
            Ok(Self::missing())
        }
    }

    /// A Tor client of the caller's own, for tests.
    pub fn with_dialer(dialer: Arc<dyn TorDial>) -> Self {
        Self(dialer)
    }

    /// The client a build without the feature has: it refuses everything.
    pub fn missing() -> Self {
        Self(Arc::new(Missing))
    }

    /// How far the client has got.
    pub fn progress(&self) -> TorProgress {
        self.0.progress()
    }

    pub(crate) async fn ready(&self) -> anyhow::Result<()> {
        self.0.ready().await
    }

    pub(crate) async fn connect(&self, host: &str, port: u16) -> anyhow::Result<Stream> {
        self.0.connect(host, port).await
    }
}

/// Where a data directory keeps the built-in Tor client's state.
pub fn state_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("tor")
}

struct Missing;

impl TorDial for Missing {
    fn ready(&self) -> BoxFuture<'_, anyhow::Result<()>> {
        Box::pin(async { Err(anyhow::anyhow!("{NOT_BUILT_IN}")) })
    }

    fn connect<'a>(&'a self, _: &'a str, _: u16) -> BoxFuture<'a, anyhow::Result<Stream>> {
        Box::pin(async { Err(anyhow::anyhow!("{NOT_BUILT_IN}")) })
    }

    fn progress(&self) -> TorProgress {
        TorProgress::Missing
    }
}

#[cfg(feature = "tor")]
mod arti {
    //! The built-in client: Arti, on the Tokio runtime the client runs on.

    use std::path::Path;
    use std::sync::Arc;

    use anyhow::Context;
    use arti_client::config::{BoolOrAuto, BridgeConfigBuilder, CfgPath, TorClientConfigBuilder};
    use arti_client::{BootstrapBehavior, IsolationToken, StreamPrefs, TorClient};
    use futures_util::future::BoxFuture;
    use tor_rtcompat::PreferredRuntime;

    use super::{TorDial, TorProgress, TorSettings, bridge_transport};
    use crate::route::Stream;

    pub(super) struct Arti {
        client: Arc<TorClient<PreferredRuntime>>,
    }

    impl Arti {
        pub(super) fn start(dir: &Path, settings: &TorSettings) -> anyhow::Result<Self> {
            owner_only_dir(dir)?;
            let mut builder =
                TorClientConfigBuilder::from_directories(dir.join("state"), dir.join("cache"));
            if !settings.bridges.is_empty() {
                for line in &settings.bridges {
                    let line = line.trim();
                    let line = line.strip_prefix("Bridge ").unwrap_or(line);
                    let bridge: BridgeConfigBuilder = line
                        .parse()
                        .with_context(|| format!("the bridge line {line:?}"))?;
                    builder.bridges().bridges().push(bridge);
                }
                builder.bridges().enabled(BoolOrAuto::Explicit(true));
                if let Some(program) = &settings.transport {
                    let mut names = settings
                        .bridges
                        .iter()
                        .filter_map(|line| bridge_transport(line))
                        .map(|name| name.parse())
                        .collect::<Result<Vec<_>, _>>()
                        .context("a bridge's transport name")?;
                    names.sort_unstable_by_key(|n: &arti_client::config::PtTransportName| {
                        n.to_string()
                    });
                    names.dedup();
                    let mut transport = arti_client::config::pt::TransportConfigBuilder::default();
                    transport
                        .protocols(names)
                        .path(CfgPath::new_literal(program))
                        .run_on_startup(false);
                    builder.bridges().transports().push(transport);
                }
            }
            let config = builder.build().context("the Tor settings")?;
            let client = TorClient::builder()
                .config(config)
                .bootstrap_behavior(BootstrapBehavior::OnDemand)
                .create_unbootstrapped()
                .context("starting Tor")?;
            // Start fetching the directory now, so that the first
            // connection does not wait for all of it.
            let early = client.clone();
            tokio::spawn(async move {
                if let Err(e) = early.bootstrap().await {
                    tracing::debug!("Tor: {e}");
                }
            });
            Ok(Self { client })
        }
    }

    impl TorDial for Arti {
        fn ready(&self) -> BoxFuture<'_, anyhow::Result<()>> {
            Box::pin(async move {
                self.client
                    .bootstrap()
                    .await
                    .map_err(|e| anyhow::anyhow!("Tor could not reach the Tor network: {e}"))
            })
        }

        fn connect<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, anyhow::Result<Stream>> {
            Box::pin(async move {
                let mut prefs = StreamPrefs::new();
                // A circuit of its own: the same rule as the fresh SOCKS
                // login each connection makes through a Tor proxy.
                prefs.set_isolation(IsolationToken::new());
                prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
                let stream = self
                    .client
                    .connect_with_prefs((host, port), &prefs)
                    .await
                    .map_err(|e| anyhow::anyhow!("connecting to {host}:{port} through Tor: {e}"))?;
                Ok(Box::new(stream) as Stream)
            })
        }

        fn progress(&self) -> TorProgress {
            let status = self.client.bootstrap_status();
            if status.ready_for_traffic() {
                TorProgress::Ready
            } else if let Some(blocked) = status.blocked() {
                TorProgress::Stuck(blocked.to_string())
            } else {
                TorProgress::Starting((status.as_frac().clamp(0.0, 1.0) * 100.0) as u8)
            }
        }
    }

    /// Make `dir` if needed, owner-only, as Arti insists its state be.
    fn owner_only_dir(dir: &Path) -> anyhow::Result<()> {
        std::fs::create_dir_all(dir)
            .with_context(|| format!("making the Tor folder {}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("making {} owner-only", dir.display()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_lines_name_their_transport() {
        assert_eq!(
            bridge_transport(
                "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=x iat-mode=0"
            ),
            Some("obfs4")
        );
        assert_eq!(
            bridge_transport(
                "Bridge snowflake 192.0.2.3:80 0123456789ABCDEF0123456789ABCDEF01234567"
            ),
            Some("snowflake")
        );
        assert_eq!(
            bridge_transport("192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567"),
            None
        );
        assert_eq!(bridge_transport("[2001:db8::1]:443 0123"), None);
    }

    #[test]
    fn a_transport_bridge_needs_its_program() {
        let settings = TorSettings {
            bridges: vec![
                "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=x iat-mode=0"
                    .into(),
            ],
            transport: None,
        };
        let err = settings.validate().unwrap_err().to_string();
        assert!(err.contains("obfs4"), "{err}");
        let plain = TorSettings {
            bridges: vec!["192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567".into()],
            transport: None,
        };
        plain.validate().unwrap();
    }

    #[tokio::test]
    async fn a_build_without_tor_refuses_and_says_why() {
        let tor = Tor::missing();
        assert_eq!(tor.progress(), TorProgress::Missing);
        let err = tor.ready().await.unwrap_err().to_string();
        assert!(err.contains("no built-in Tor"), "{err}");
        let err = match tor.connect("relay.example", 443).await {
            Ok(_) => panic!("connected"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("no built-in Tor"), "{err}");
    }
}
