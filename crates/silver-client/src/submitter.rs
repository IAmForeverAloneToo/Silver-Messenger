//! The anonymous submission connection.
//!
//! A relay that advertises anonymous submission accepts `Send` frames, and
//! file chunks, on a connection that never authenticates. Submitting on
//! such a connection instead of the authenticated one means the relay
//! cannot pair an envelope or a file with the identity that sent or fetched
//! it; it still sees the address the connection came from and when it was
//! used (see docs/THREAT_MODEL.md).
//!
//! The submitter is a background task with its own reconnect loop. The
//! main connection hands it frames and gets back the relay's answers, plus
//! `Ready`/`Down` so it knows when to hand more over.
//!
//! It is also where this device's mailbox addresses are made, read and
//! deleted (`docs/PROTOCOL.md` section 7.6): a connection that never says
//! who it is asks the relay for the mail at each address, proving it holds
//! the address's fetch key for this connection's challenge, which `Ready`
//! carries for the main connection to sign with.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use silver_protocol::Envelope;
use silver_protocol::wire::{ClientFrame, ErrorCode, ServerFrame};
use tokio::sync::mpsc;
use tokio_tungstenite::Connector;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tracing::{debug, warn};

use crate::connection::{open_relay, read_frame};
use crate::route::Route;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE: Duration = Duration::from_secs(30);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// Through Tor, the anonymous connection waits a random time in this
/// range, in milliseconds, before each connection it makes, so that it
/// does not reach the relay at the same moment as the logged-in one. On a
/// separate circuit it has a network address of its own; arriving in the
/// same instant would pair the two anyway.
const TOR_JITTER_MS: std::ops::RangeInclusive<u64> = 2_000..=20_000;

pub(crate) enum SubmitEvent {
    /// Connected; frames handed over now will be submitted. `nonce` is
    /// this connection's challenge, which address proofs sign.
    Ready {
        nonce: [u8; 32],
    },
    /// Mail at one of this device's addresses; acknowledged on this
    /// connection (`Ack`), as on the main one.
    Deliver(Box<Envelope>),
    /// An answer about an address: `AddrOk`, `AddrRejected` or
    /// `Subscribed`.
    Address(Box<ServerFrame>),
    Sent {
        id: String,
    },
    Rejected {
        id: String,
        code: ErrorCode,
        message: String,
    },
    /// A file chunk answer: `BlobAck`, `BlobRejected` or `BlobChunk`.
    Blob(Box<ServerFrame>),
    /// A group frame: the sequencer's answer (`GroupState` or
    /// `GroupRejected`), a post's (`GroupPosted`, `GroupPostRejected`), or
    /// a group mailbox's items (`GroupItems`, `GroupFetchRejected`).
    Group(Box<ServerFrame>),
    /// The connection dropped; frames handed over since `Ready` and not
    /// answered must be resent after the next `Ready`.
    Down {
        reason: String,
    },
    /// The relay refused anonymous submission after all; the main
    /// connection should submit itself from now on.
    Refused,
}

pub(crate) struct Submitter {
    tx: mpsc::Sender<ClientFrame>,
    events: mpsc::Receiver<SubmitEvent>,
    pub(crate) ready: bool,
}

impl Submitter {
    pub(crate) fn spawn(relay_url: String, connector: Connector, route: Route) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let (ev_tx, ev_rx) = mpsc::channel(64);
        tokio::spawn(run(relay_url, connector, route, rx, ev_tx));
        Self {
            tx,
            events: ev_rx,
            ready: false,
        }
    }

    /// Hand a frame over. `false` if the task has stopped.
    pub(crate) async fn submit(&self, frame: ClientFrame) -> bool {
        self.tx.send(frame).await.is_ok()
    }

    pub(crate) async fn next_event(&mut self) -> Option<SubmitEvent> {
        self.events.recv().await
    }
}

async fn run(
    relay_url: String,
    connector: Connector,
    route: Route,
    mut rx: mpsc::Receiver<ClientFrame>,
    events: mpsc::Sender<SubmitEvent>,
) {
    let mut backoff = Duration::from_secs(1);
    loop {
        if route.isolates_connections() {
            let wait = Duration::from_millis(rand::random_range(TOR_JITTER_MS));
            debug!("anonymous submission connection in {wait:?}");
            let sleep = tokio::time::sleep(wait);
            tokio::pin!(sleep);
            tokio::select! {
                _ = &mut sleep => {}
                _ = closed(&mut rx) => return,
            }
        }
        let reason = match session(&relay_url, connector.clone(), &route, &mut rx, &events).await {
            Ok(Exit::Closed) => return,
            Ok(Exit::Refused) => {
                let _ = events.send(SubmitEvent::Refused).await;
                return;
            }
            Ok(Exit::Dropped(reason)) => reason,
            Err(e) => e.to_string(),
        };
        debug!("anonymous submission connection down: {reason}; retrying in {backoff:?}");
        if events.send(SubmitEvent::Down { reason }).await.is_err() {
            return;
        }
        // Wait out the backoff, but stop at once if the owner is gone.
        let sleep = tokio::time::sleep(backoff);
        tokio::pin!(sleep);
        tokio::select! {
            _ = &mut sleep => {}
            _ = closed(&mut rx) => return,
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

/// Resolves when the sender side of the channel is dropped. Frames that
/// arrive meanwhile are left in the channel for the next session.
async fn closed(rx: &mut mpsc::Receiver<ClientFrame>) {
    loop {
        if rx.is_closed() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

enum Exit {
    Closed,
    Refused,
    Dropped(String),
}

async fn session(
    relay_url: &str,
    connector: Connector,
    route: &Route,
    rx: &mut mpsc::Receiver<ClientFrame>,
    events: &mpsc::Sender<SubmitEvent>,
) -> anyhow::Result<Exit> {
    let ws = open_relay(relay_url, connector, route).await?;
    let (mut sink, mut stream) = ws.split();
    let nonce = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(&mut stream)).await {
        Ok(Ok(ServerFrame::Challenge { nonce, .. })) => nonce,
        Ok(Ok(other)) => anyhow::bail!("expected challenge, got {other:?}"),
        Ok(Err(e)) => return Err(e),
        Err(_) => anyhow::bail!("handshake timed out"),
    };
    debug!("anonymous submission connection ready");
    if events.send(SubmitEvent::Ready { nonce }).await.is_err() {
        return Ok(Exit::Closed);
    }
    let mut keepalive = tokio::time::interval(KEEPALIVE);
    keepalive.tick().await;

    loop {
        tokio::select! {
            frame = rx.recv() => match frame {
                None => {
                    let _ = sink.close().await;
                    return Ok(Exit::Closed);
                }
                Some(frame) => {
                    if sink.send(WsMessage::Text(frame.encode().into())).await.is_err() {
                        return Ok(Exit::Dropped("send failed".into()));
                    }
                }
            },
            _ = keepalive.tick() => {
                if sink.send(WsMessage::Text(ClientFrame::Ping.encode().into())).await.is_err() {
                    return Ok(Exit::Dropped("keepalive failed".into()));
                }
            }
            frame = read_frame(&mut stream) => {
                let event = match frame {
                    Ok(ServerFrame::Sent { id }) => SubmitEvent::Sent { id },
                    Ok(ServerFrame::Rejected { id, code, message }) => {
                        SubmitEvent::Rejected { id, code, message }
                    }
                    Ok(frame @ (ServerFrame::BlobAck { .. }
                        | ServerFrame::BlobRejected { .. }
                        | ServerFrame::BlobChunk { .. })) => SubmitEvent::Blob(Box::new(frame)),
                    Ok(frame @ (ServerFrame::GroupState { .. }
                        | ServerFrame::GroupRejected { .. }
                        | ServerFrame::GroupPosted { .. }
                        | ServerFrame::GroupPostRejected { .. }
                        | ServerFrame::GroupItems { .. }
                        | ServerFrame::GroupFetchRejected { .. })) => {
                        SubmitEvent::Group(Box::new(frame))
                    }
                    Ok(ServerFrame::Deliver { envelope }) => SubmitEvent::Deliver(Box::new(envelope)),
                    Ok(frame @ (ServerFrame::AddrOk { .. }
                        | ServerFrame::AddrRejected { .. }
                        | ServerFrame::Subscribed { .. })) => SubmitEvent::Address(Box::new(frame)),
                    Ok(ServerFrame::Error { code: ErrorCode::Unauthenticated, message }) => {
                        warn!("relay refused anonymous submission: {message}");
                        return Ok(Exit::Refused);
                    }
                    Ok(ServerFrame::Error { code, message }) => {
                        warn!("relay error on anonymous submission: {message} ({code:?})");
                        continue;
                    }
                    Ok(_) => continue,
                    Err(e) => return Ok(Exit::Dropped(e.to_string())),
                };
                if events.send(event).await.is_err() {
                    return Ok(Exit::Closed);
                }
            }
        }
    }
}
