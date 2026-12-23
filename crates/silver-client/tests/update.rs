//! `--check-release` asks a releases page over TLS and reads the answer.

// The ring provider, deprecated in rustls for its lack of post-quantum key
// exchange; the code under test uses it too (src/tls.rs says why).
#![allow(deprecated)]

use std::io::Write;
use std::net::SocketAddr;

use axum::Router;
use axum::routing::get;
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use silver_client::ConnectOptions;
use silver_client::update::latest_release;

/// A stand-in for the releases API behind TLS with a self-signed
/// certificate for `localhost`; returns the port and the certificate.
async fn start_releases_page(answer: &'static str) -> (u16, tempfile::NamedTempFile) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert_pem = certified.cert.pem();
    let key_pem = certified.signing_key.serialize_pem();
    let config = RustlsConfig::from_pem(cert_pem.clone().into_bytes(), key_pem.into_bytes())
        .await
        .unwrap();
    let router = Router::new()
        .route(
            "/repos/a/b/releases/latest",
            get(move || async move { answer }),
        )
        .route(
            "/gone",
            get(|| async { (axum::http::StatusCode::NOT_FOUND, "{}") }),
        );
    let handle = Handle::new();
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    tokio::spawn(
        axum_server::bind_rustls(addr, config)
            .handle(handle.clone())
            .serve(router.into_make_service()),
    );
    let bound = handle.listening().await.expect("server bound");
    let mut ca = tempfile::NamedTempFile::new().unwrap();
    ca.write_all(cert_pem.as_bytes()).unwrap();
    (bound.port(), ca)
}

#[tokio::test]
async fn the_newest_release_is_read_over_verified_tls() {
    let (port, ca) =
        start_releases_page(r#"{"tag_name":"v9.9.9","html_url":"https://example/r/v9.9.9"}"#).await;
    let trusted = ConnectOptions {
        extra_ca_certs: vec![ca.path().to_path_buf()],
        ..Default::default()
    };
    let url = format!("https://localhost:{port}/repos/a/b/releases/latest");
    let release = latest_release(&url, &trusted).await.unwrap();
    assert_eq!(release.tag, "v9.9.9");
    assert_eq!(release.version(), "9.9.9");
    assert_eq!(release.url, "https://example/r/v9.9.9");

    // An untrusted certificate is refused before any request is sent.
    let err = latest_release(&url, &ConnectOptions::default())
        .await
        .unwrap_err();
    assert!(
        format!("{err:#}").to_lowercase().contains("certificate"),
        "{err:#}"
    );

    // A pin meant for the relay does not get in the way here.
    let pinned = ConnectOptions {
        pins: vec![silver_client::Pin::parse(&"11".repeat(32)).unwrap()],
        ..trusted.clone()
    };
    assert_eq!(latest_release(&url, &pinned).await.unwrap().tag, "v9.9.9");

    // A page that is not there is an error that says so.
    let err = latest_release(&format!("https://localhost:{port}/gone"), &trusted)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("404"), "{err}");
}

/// A stream that, like a Tor stream from Arti, holds what is written until
/// it is flushed: a request that is written and never flushed is never
/// sent.
struct HeldUntilFlushed {
    inner: tokio::net::TcpStream,
    held: Vec<u8>,
}

impl tokio::io::AsyncRead for HeldUntilFlushed {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for HeldUntilFlushed {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.held.extend_from_slice(buf);
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        while !this.held.is_empty() {
            let n =
                std::task::ready!(std::pin::Pin::new(&mut this.inner).poll_write(cx, &this.held))?;
            this.held.drain(..n);
        }
        std::pin::Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::ready!(self.as_mut().poll_flush(cx))?;
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// A Tor client whose streams hold their writes until flushed.
struct Holding;

impl silver_client::tor::TorDial for Holding {
    fn ready(&self) -> futures_util::future::BoxFuture<'_, anyhow::Result<()>> {
        Box::pin(async { Ok(()) })
    }

    // The stand-in for Tor opens its socket here, as Arti would.
    #[allow(clippy::disallowed_methods)]
    fn connect<'a>(
        &'a self,
        _: &'a str,
        port: u16,
    ) -> futures_util::future::BoxFuture<'a, anyhow::Result<silver_client::route::Stream>> {
        Box::pin(async move {
            let inner = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
            Ok(Box::new(HeldUntilFlushed {
                inner,
                held: Vec::new(),
            }) as silver_client::route::Stream)
        })
    }

    fn progress(&self) -> silver_client::TorProgress {
        silver_client::TorProgress::Ready
    }
}

#[tokio::test]
async fn the_request_is_flushed_over_a_stream_that_holds_writes() {
    let (port, ca) =
        start_releases_page(r#"{"tag_name":"v9.9.9","html_url":"https://example/r/v9.9.9"}"#).await;
    let options = ConnectOptions {
        extra_ca_certs: vec![ca.path().to_path_buf()],
        tor: Some(silver_client::Tor::with_dialer(std::sync::Arc::new(
            Holding,
        ))),
        ..Default::default()
    };
    let url = format!("https://localhost:{port}/repos/a/b/releases/latest");
    let release = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        latest_release(&url, &options),
    )
    .await
    .expect("the request was never sent")
    .unwrap();
    assert_eq!(release.tag, "v9.9.9");
}
