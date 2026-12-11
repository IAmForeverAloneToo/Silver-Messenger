//! Built-in Tor fails closed: with Tor on, a connection goes through Tor
//! or does not happen. Most of these put a Tor client of their own in
//! place of Arti, so they run in every build; the last ones start Arti
//! itself, in builds that have it.

// Test servers open their own sockets; the rule that every connection
// goes through the route is for the library.
#![allow(clippy::disallowed_methods)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::future::BoxFuture;
use silver_client::route::Stream;
use silver_client::tor::TorDial;
use silver_client::{Client, ClientEvent, ConnectOptions, Tor, TorProgress};
use silver_protocol::Identity;
use silver_relay::RelayState;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

async fn start_relay() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(silver_relay::serve(
        listener,
        RelayState::new(),
        std::future::pending(),
    ));
    format!("ws://{addr}/ws")
}

/// A listener that only counts the connections made to it.
async fn counting_listener() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = count.clone();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            seen.fetch_add(1, Ordering::SeqCst);
            drop(socket);
        }
    });
    (port, count)
}

/// A Tor client that never gets anywhere.
struct Unreachable;

impl TorDial for Unreachable {
    fn ready(&self) -> BoxFuture<'_, anyhow::Result<()>> {
        Box::pin(async { anyhow::bail!("Tor could not reach the Tor network: no network (test)") })
    }

    fn connect<'a>(&'a self, _: &'a str, _: u16) -> BoxFuture<'a, anyhow::Result<Stream>> {
        Box::pin(async { panic!("connect asked of a Tor client that is not ready") })
    }

    fn progress(&self) -> TorProgress {
        TorProgress::Stuck("no network (test)".into())
    }
}

/// A Tor client that reaches hosts on this computer and writes down what
/// it was asked for.
#[derive(Default)]
struct Recording {
    asked: Mutex<Vec<(String, u16, std::time::Instant)>>,
}

impl TorDial for Recording {
    fn ready(&self) -> BoxFuture<'_, anyhow::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn connect<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, anyhow::Result<Stream>> {
        Box::pin(async move {
            self.asked
                .lock()
                .unwrap()
                .push((host.to_owned(), port, std::time::Instant::now()));
            Ok(Box::new(TcpStream::connect((host, port)).await?) as Stream)
        })
    }

    fn progress(&self) -> TorProgress {
        TorProgress::Ready
    }
}

async fn wait_for(
    rx: &mut mpsc::Receiver<ClientEvent>,
    what: &str,
    mut pred: impl FnMut(&ClientEvent) -> bool,
) -> ClientEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let ev = tokio::time::timeout_at(deadline, rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"))
            .unwrap_or_else(|| panic!("client stopped while waiting for {what}"));
        if pred(&ev) {
            return ev;
        }
    }
}

/// Start a client along `tor` towards a listener that counts, let it try
/// for a while, and return what it said and how many connections arrived.
async fn try_through(tor: Tor) -> (String, usize) {
    let (port, count) = counting_listener().await;
    let options = ConnectOptions {
        tor: Some(tor),
        ..Default::default()
    };
    let (client, mut events) = Client::spawn(
        format!("ws://127.0.0.1:{port}/ws"),
        Arc::new(Identity::generate()),
        options,
    )
    .unwrap();
    let ev = wait_for(&mut events, "a failed connection", |e| {
        matches!(e, ClientEvent::Disconnected { .. })
    })
    .await;
    let ClientEvent::Disconnected { reason, .. } = ev else {
        unreachable!()
    };
    // Past the first retry, which is a second after the first attempt.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    client.shutdown().await;
    (reason, count.load(Ordering::SeqCst))
}

#[tokio::test]
async fn both_connections_go_through_tor() {
    let relay_url = start_relay().await;
    let recording = Arc::new(Recording::default());
    let options = ConnectOptions {
        tor: Some(Tor::with_dialer(recording.clone())),
        ..Default::default()
    };
    let alice = Arc::new(Identity::generate());
    let (client, mut events) = Client::spawn(relay_url.clone(), alice.clone(), options).unwrap();
    wait_for(&mut events, "connected", |e| {
        matches!(e, ClientEvent::Connected { .. })
    })
    .await;
    wait_for(&mut events, "anonymous submission", |e| {
        matches!(e, ClientEvent::AnonymousSubmission { on: true })
    })
    .await;
    assert!(client.lookup(alice.user_id()).await.unwrap().is_some());
    // The logged-in connection and the anonymous one: each asked of Tor
    // on its own, which Arti answers with a circuit of its own.
    // The anonymous one waits a random 2 to 20 seconds first, so that the
    // two do not reach the relay in the same instant.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let asked = loop {
        let asked = recording.asked.lock().unwrap().clone();
        if asked.len() >= 2 || tokio::time::Instant::now() >= deadline {
            break asked;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(
        asked[1].2 - asked[0].2 >= Duration::from_secs(2),
        "the anonymous connection followed at once"
    );
    let port = relay_url
        .trim_start_matches("ws://127.0.0.1:")
        .trim_end_matches("/ws")
        .parse::<u16>()
        .unwrap();
    let asked: Vec<_> = asked.into_iter().map(|(h, p, _)| (h, p)).collect();
    assert_eq!(
        asked,
        vec![
            ("127.0.0.1".to_owned(), port),
            ("127.0.0.1".to_owned(), port)
        ]
    );
    client.shutdown().await;
}

#[tokio::test]
async fn nothing_connects_when_tor_cannot_start() {
    let (reason, connections) = try_through(Tor::with_dialer(Arc::new(Unreachable))).await;
    assert!(reason.contains("Tor could not reach"), "{reason}");
    assert_eq!(connections, 0, "a connection was made around Tor");
}

#[tokio::test]
async fn a_build_without_tor_connects_to_nothing_and_says_why() {
    let (reason, connections) = try_through(Tor::missing()).await;
    assert!(reason.contains("no built-in Tor"), "{reason}");
    assert_eq!(connections, 0);
}

#[tokio::test]
async fn tor_and_a_proxy_together_are_refused_before_anything_starts() {
    let options = ConnectOptions {
        tor: Some(Tor::missing()),
        proxy: Some("socks5://127.0.0.1:9050".into()),
        ..Default::default()
    };
    let err = Client::spawn(
        "ws://127.0.0.1:9/ws".into(),
        Arc::new(Identity::generate()),
        options,
    )
    .err()
    .expect("a client with two routes");
    assert!(err.to_string().contains("choose one"), "{err}");
}

#[tokio::test]
async fn the_pin_check_and_the_release_check_wait_for_tor_too() {
    let (port, count) = counting_listener().await;
    let options = ConnectOptions {
        tor: Some(Tor::with_dialer(Arc::new(Unreachable))),
        ..Default::default()
    };
    let err = silver_client::observe_relay(&format!("wss://127.0.0.1:{port}/ws"), &options)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("Tor could not reach"), "{err}");
    let err = silver_client::update::latest_release(
        &format!("https://127.0.0.1:{port}/repos/a/b/releases/latest"),
        &options,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("Tor could not reach"), "{err}");
    assert_eq!(count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_onion_relay_is_refused_without_tor() {
    let options = ConnectOptions::default();
    let (client, mut events) = Client::spawn(
        "ws://abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvw.onion/ws".into(),
        Arc::new(Identity::generate()),
        options,
    )
    .unwrap();
    let ev = wait_for(&mut events, "the refusal", |e| {
        matches!(e, ClientEvent::Disconnected { .. })
    })
    .await;
    let ClientEvent::Disconnected { reason, .. } = ev else {
        unreachable!()
    };
    assert!(reason.contains("only through Tor"), "{reason}");
    client.shutdown().await;
}

/// Arti itself, told to reach the Tor network only through a bridge that
/// is a closed port on this computer: it never gets the directory, and
/// nothing reaches the relay meanwhile.
#[cfg(feature = "tor")]
#[tokio::test]
async fn arti_that_cannot_reach_the_network_connects_to_nothing() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let settings = silver_client::TorSettings {
        bridges: vec![format!(
            "127.0.0.1:{closed_port} 0123456789ABCDEF0123456789ABCDEF01234567"
        )],
        transport: None,
    };
    let tor = Tor::start(&dir.path().join("tor"), &settings).unwrap();
    assert!(
        !matches!(tor.progress(), TorProgress::Ready | TorProgress::Missing),
        "{:?}",
        tor.progress()
    );

    let (port, count) = counting_listener().await;
    let options = ConnectOptions {
        tor: Some(tor.clone()),
        ..Default::default()
    };
    let (client, _events) = Client::spawn(
        format!("ws://127.0.0.1:{port}/ws"),
        Arc::new(Identity::generate()),
        options,
    )
    .unwrap();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "a connection was made around Tor"
    );
    assert_ne!(tor.progress(), TorProgress::Ready);
    client.shutdown().await;
}

/// The real Tor network: bootstrap, the releases page over Tor, and an
/// onion service. Needs a network that reaches Tor; run by hand before a
/// release with `cargo test -p silver-client --features tor --test tor --
/// --ignored live_tor`.
#[cfg(feature = "tor")]
#[tokio::test]
#[ignore = "needs the Tor network"]
async fn live_tor() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let tor = Tor::start(&dir.path().join("tor"), &Default::default()).unwrap();
    let options = ConnectOptions {
        tor: Some(tor.clone()),
        ..Default::default()
    };
    match silver_client::update::latest_release(silver_client::update::RELEASES_API, &options).await
    {
        Ok(release) => assert!(!release.version().is_empty()),
        // GitHub limits its API per address, and a Tor exit is shared by
        // many: an answer that says so still came back over Tor.
        Err(e) if e.to_string().contains("rate limit") => {}
        Err(e) => panic!("the releases page over Tor: {e:#}"),
    }
    assert_eq!(tor.progress(), TorProgress::Ready);
    // The Tor Project's own onion service.
    let route = silver_client::Route::Tor(tor);
    route
        .connect(
            "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion",
            80,
        )
        .await
        .expect("an onion service over Tor");
}
