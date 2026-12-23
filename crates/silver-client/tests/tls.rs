//! The client speaks wss:// to a TLS-terminated relay and verifies its certificate.

use std::io::Write;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use silver_client::{Client, ClientEvent, ConnectOptions, Pin};
use silver_protocol::Identity;
use silver_relay::RelayState;
use tokio::sync::mpsc;

/// Start the relay behind TLS with a fresh self-signed certificate for
/// `localhost`. Returns the port, a PEM file holding the certificate, and
/// the pin of its key.
async fn start_tls_relay() -> (u16, tempfile::NamedTempFile, Pin) {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    let config = RustlsConfig::from_pem(cert_pem.clone().into_bytes(), key_pem.into_bytes())
        .await
        .unwrap();

    let handle = Handle::new();
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let router = silver_relay::router(RelayState::new());
    tokio::spawn(
        axum_server::bind_rustls(addr, config)
            .handle(handle.clone())
            .serve(router.into_make_service()),
    );
    let bound = handle.listening().await.expect("server bound");

    let mut ca = tempfile::NamedTempFile::new().unwrap();
    ca.write_all(cert_pem.as_bytes()).unwrap();
    let pin = Pin::of(certified.cert.der()).unwrap();
    (bound.port(), ca, pin)
}

async fn wait_for(
    rx: &mut mpsc::Receiver<ClientEvent>,
    what: &str,
    mut pred: impl FnMut(&ClientEvent) -> bool,
) -> ClientEvent {
    // Generous: the event comes within a second on an idle machine, but
    // a CI runner shares its cores among every test of this binary.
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

#[tokio::test]
async fn wss_with_a_trusted_ca_connects() {
    let (port, ca, _) = start_tls_relay().await;
    let alice = Arc::new(Identity::generate());
    let options = ConnectOptions {
        extra_ca_certs: vec![ca.path().to_path_buf()],
        ..Default::default()
    };
    let (client, mut events) =
        Client::spawn(format!("wss://localhost:{port}/ws"), alice.clone(), options).unwrap();
    wait_for(&mut events, "connected", |e| {
        matches!(e, ClientEvent::Connected { .. })
    })
    .await;
    assert!(client.lookup(alice.user_id()).await.unwrap().is_some());
    client.shutdown().await;
}

#[tokio::test]
async fn wss_with_an_unknown_ca_is_rejected() {
    let (port, _ca, _) = start_tls_relay().await;
    let alice = Arc::new(Identity::generate());
    let (client, mut events) = Client::spawn(
        format!("wss://localhost:{port}/ws"),
        alice,
        ConnectOptions::default(),
    )
    .unwrap();
    let ev = wait_for(&mut events, "rejection", |e| {
        matches!(e, ClientEvent::Disconnected { .. })
    })
    .await;
    let ClientEvent::Disconnected { reason, .. } = ev else {
        unreachable!()
    };
    assert!(
        reason.to_lowercase().contains("certificate"),
        "unexpected reason: {reason}"
    );
    client.shutdown().await;
}

/// The reason the first disconnection gives.
async fn first_rejection(port: u16, options: ConnectOptions) -> String {
    let alice = Arc::new(Identity::generate());
    let (client, mut events) =
        Client::spawn(format!("wss://localhost:{port}/ws"), alice, options).unwrap();
    let ev = wait_for(&mut events, "rejection", |e| {
        matches!(e, ClientEvent::Disconnected { .. })
    })
    .await;
    client.shutdown().await;
    let ClientEvent::Disconnected { reason, .. } = ev else {
        unreachable!()
    };
    reason
}

#[tokio::test]
async fn a_pinned_relay_must_present_the_pinned_key() {
    let (port, ca, pin) = start_tls_relay().await;
    let other = Pin::parse(&"77".repeat(32)).unwrap();

    // The right pin, with the chain trusted, connects; an extra unrelated
    // pin in the list does no harm.
    let alice = Arc::new(Identity::generate());
    let options = ConnectOptions {
        extra_ca_certs: vec![ca.path().to_path_buf()],
        pins: vec![other, pin],
        ..Default::default()
    };
    let (client, mut events) =
        Client::spawn(format!("wss://localhost:{port}/ws"), alice.clone(), options).unwrap();
    wait_for(&mut events, "connected", |e| {
        matches!(e, ClientEvent::Connected { .. })
    })
    .await;
    client.shutdown().await;

    // A wrong pin is refused even though the chain is trusted, and the
    // message says what key was seen.
    let reason = first_rejection(
        port,
        ConnectOptions {
            extra_ca_certs: vec![ca.path().to_path_buf()],
            pins: vec![other],
            ..Default::default()
        },
    )
    .await;
    assert!(reason.contains("pin mismatch"), "{reason}");
    assert!(reason.contains(&pin.to_hex()), "{reason}");

    // A pin does not replace chain validation: the right pin with an
    // untrusted chain is still refused.
    let reason = first_rejection(
        port,
        ConnectOptions {
            pins: vec![pin],
            ..Default::default()
        },
    )
    .await;
    assert!(reason.to_lowercase().contains("certificate"), "{reason}");
    assert!(!reason.contains("pin mismatch"), "{reason}");
}

/// The audit's SM-C-01: a pin names the certificate the relay proves it
/// holds the key for, not anything else the server sends after it. A
/// proxy that inspects TLS validates its own leaf through the root it
/// installed and can append the relay's real certificate, which is
/// public, so a pin matched anywhere in the chain would pass on exactly
/// the connection it is meant to refuse.
#[tokio::test]
async fn a_pin_is_not_matched_against_the_rest_of_the_chain() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    // What the relay's real certificate would be: public, and pinned.
    let real = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let pinned = Pin::of(real.cert.der()).unwrap();
    // What the proxy presents: its own leaf, trusted by this client
    // because we hand it the certificate, with the relay's appended.
    let proxy = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let chain = format!("{}{}", proxy.cert.pem(), real.cert.pem());
    let config = RustlsConfig::from_pem(
        chain.into_bytes(),
        proxy.signing_key.serialize_pem().into_bytes(),
    )
    .await
    .unwrap();
    let handle = Handle::new();
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let router = silver_relay::router(RelayState::new());
    tokio::spawn(
        axum_server::bind_rustls(addr, config)
            .handle(handle.clone())
            .serve(router.into_make_service()),
    );
    let port = handle.listening().await.expect("server bound").port();
    let mut ca = tempfile::NamedTempFile::new().unwrap();
    ca.write_all(proxy.cert.pem().as_bytes()).unwrap();

    let reason = first_rejection(
        port,
        ConnectOptions {
            extra_ca_certs: vec![ca.path().to_path_buf()],
            pins: vec![pinned],
            ..Default::default()
        },
    )
    .await;
    assert!(reason.contains("pin mismatch"), "{reason}");
    assert!(
        reason.contains(&Pin::of(proxy.cert.der()).unwrap().to_hex()),
        "the message names the key that answered: {reason}"
    );
}

#[tokio::test]
async fn observing_a_relay_reports_its_pin_and_trust() {
    let (port, ca, pin) = start_tls_relay().await;
    let url = format!("wss://localhost:{port}/ws");
    let seen = silver_client::observe_relay(&url, &ConnectOptions::default())
        .await
        .unwrap();
    assert_eq!(seen.pins, vec![pin]);
    assert!(seen.trusted.is_err(), "self-signed, not trusted by default");

    let seen = silver_client::observe_relay(
        &url,
        &ConnectOptions {
            extra_ca_certs: vec![ca.path().to_path_buf()],
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(seen.pins, vec![pin]);
    assert_eq!(seen.trusted, Ok(()));

    let err = silver_client::observe_relay(
        &format!("ws://localhost:{port}/ws"),
        &ConnectOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("wss://"), "{err}");
}

#[test]
fn unreadable_ca_file_is_an_error_up_front() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let _guard = rt.enter();
    let options = ConnectOptions {
        extra_ca_certs: vec!["/nonexistent/ca.pem".into()],
        ..Default::default()
    };
    let result = Client::spawn(
        "wss://localhost:1/ws".into(),
        Arc::new(Identity::generate()),
        options,
    );
    assert!(result.is_err());
}

/// A certificate for `localhost` as PEM files in `dir`, and its pin.
fn write_certificate(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf, Pin) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    // The key first, so a watcher that wakes between the two writes sees
    // a mismatched pair (kept out) rather than half a certificate.
    std::fs::write(&key, certified.signing_key.serialize_pem()).unwrap();
    std::fs::write(&cert, certified.cert.pem()).unwrap();
    (cert, key, Pin::of(certified.cert.der()).unwrap())
}

#[tokio::test]
async fn the_relay_serves_tls_from_files_and_picks_up_a_renewal() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = tempfile::tempdir().unwrap();
    let (cert, key, first_pin) = write_certificate(dir.path());

    let store = silver_relay::tls::CertStore::new();
    store.set_current(silver_relay::tls::load_pem(&cert, &key).unwrap());
    tokio::spawn(silver_relay::tls::watch_files(
        store.clone(),
        cert.clone(),
        key.clone(),
        Duration::from_millis(50),
    ));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(silver_relay::tls::serve_tls(
        listener,
        silver_relay::tls::server_config(store).unwrap(),
        RelayState::new(),
        std::future::pending(),
    ));
    let url = format!("wss://localhost:{port}/ws");
    let trusting = |path: &std::path::Path| ConnectOptions {
        extra_ca_certs: vec![path.to_path_buf()],
        ..Default::default()
    };

    // The certificate from the files, trusted when its own file is the CA.
    let seen = silver_client::observe_relay(&url, &trusting(&cert))
        .await
        .unwrap();
    assert!(seen.trusted.is_ok(), "{:?}", seen.trusted);
    assert_eq!(seen.pins, vec![first_pin]);

    // A renewal written in place is served without a restart; the old
    // certificate file no longer vouches for it.
    let old_cert = dir.path().join("old.pem");
    std::fs::copy(&cert, &old_cert).unwrap();
    let (_, _, second_pin) = write_certificate(dir.path());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let renewed = loop {
        let seen = silver_client::observe_relay(&url, &trusting(&cert))
            .await
            .unwrap();
        if seen.pins == vec![second_pin] {
            break seen;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "still serving the old certificate"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(renewed.trusted.is_ok());
    let stale = silver_client::observe_relay(&url, &trusting(&old_cert))
        .await
        .unwrap();
    assert!(stale.trusted.is_err());
    assert_eq!(stale.pins, vec![second_pin]);
}

/// The client offers the post-quantum key exchange, and settles for a
/// classical one with a relay that knows no other (any up to 1.2.0 on its
/// built-in TLS).
#[tokio::test]
async fn the_client_offers_post_quantum_and_accepts_a_classical_relay() {
    use rustls::NamedGroup;
    use rustls::crypto::aws_lc_rs;

    let mut classical = aws_lc_rs::default_provider();
    classical.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    for (provider, expected) in [
        (aws_lc_rs::default_provider(), NamedGroup::X25519MLKEM768),
        (classical, NamedGroup::X25519),
    ] {
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let mut ca = tempfile::NamedTempFile::new().unwrap();
        ca.write_all(certified.cert.pem().as_bytes()).unwrap();
        let key =
            rustls::pki_types::PrivateKeyDer::Pkcs8(certified.signing_key.serialize_der().into());
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certified.cert.der().clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let options = ConnectOptions {
            extra_ca_certs: vec![ca.path().to_path_buf()],
            ..Default::default()
        };
        // Only the handshake is looked at; nothing answers past it.
        let _client = Client::spawn(
            format!("wss://localhost:{port}/ws"),
            Arc::new(Identity::generate()),
            options,
        )
        .unwrap();
        let handshake = async {
            let (tcp, _) = listener.accept().await.unwrap();
            acceptor.accept(tcp).await.unwrap()
        };
        let tls = tokio::time::timeout(Duration::from_secs(20), handshake)
            .await
            .expect("the client connects");
        let group = tls.get_ref().1.negotiated_key_exchange_group().unwrap();
        assert_eq!(group.name(), expected);
    }
}
