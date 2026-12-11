//! Pairing by short code, the client's side (`docs/PROTOCOL.md` section
//! 7.7, `docs/design/pairing.md`).
//!
//! Each pairing runs on a connection of its own that never logs in, so the
//! relay cannot tie it to an identity by the connection. The order of the
//! messages, after the relay has put the two sides together:
//!
//! 1. the joiner sends its point;
//! 2. the opener answers with its point and its confirmation;
//! 3. the joiner sends its confirmation and, if the opener's checked out,
//!    its offer;
//! 4. the opener checks those, and sends its offer.
//!
//! Neither side sends its offer before it has seen the other's
//! confirmation, so a wrong guess at the code gets nothing but a failure,
//! which both people see.

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use silver_protocol::Identity;
use silver_protocol::pairing::{
    Agreed, Code, Exchange, MAX_PAIR_MESSAGES, Offer, PairError, PairMessage, Role,
};
use silver_protocol::wire::{ClientFrame, ErrorCode, ServerFrame, url_host};
use tokio::sync::mpsc;
use tokio_tungstenite::Connector;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tracing::debug;

use crate::connection::{Ws, WsStream, open_websocket, read_frame};
use crate::proxy::Proxy;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE: Duration = Duration::from_secs(30);
/// How long a pairing may take in all; the relay's own limit is the same.
const LIFETIME: Duration = Duration::from_secs(silver_protocol::pairing::PAIRING_LIFETIME_SECS);

/// How a pairing connection reaches the relay: as the anonymous
/// submission connection does, without TLS session resumption.
#[derive(Clone)]
pub(crate) struct Route {
    pub(crate) relay_url: String,
    pub(crate) connector: Connector,
    pub(crate) proxy: Option<Proxy>,
}

/// Which side to take.
#[derive(Clone, Debug)]
pub enum PairStart {
    /// Ask the relay for a nameplate and show a code.
    Open,
    /// Join with the code the other person gave.
    Join(Code),
}

/// What a pairing reports, in order: the code (opener only), then one
/// offer or one failure, after which the pairing is over.
#[derive(Debug)]
pub enum PairEvent {
    /// The code to show the other person.
    Code(Code),
    /// The other side's offer, its signature checked.
    Offer(Box<Offer>),
    /// The pairing ended without an offer; the text is for people.
    Failed(String),
}

/// What the person is told when the two codes were not the same.
pub const MISMATCH: &str = "The code did not match. If it was typed right, someone else may have tried it first: make a new code and try again.";

pub(crate) fn spawn(
    route: Route,
    identity: Arc<Identity>,
    start: PairStart,
    offer: Offer,
) -> mpsc::Receiver<PairEvent> {
    let (tx, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        let outcome = tokio::select! {
            outcome = tokio::time::timeout(LIFETIME, run(&route, &identity, start, offer, &tx)) => {
                match outcome {
                    Ok(outcome) => outcome,
                    Err(_) => Err("The pairing ran out of time; make a new code.".into()),
                }
            }
            // The person gave up on it.
            () = tx.closed() => return,
        };
        let event = match outcome {
            Ok(offer) => PairEvent::Offer(Box::new(offer)),
            Err(why) => PairEvent::Failed(why),
        };
        let _ = tx.send(event).await;
    });
    rx
}

type Sink = futures_util::stream::SplitSink<Ws, WsMessage>;

async fn run(
    route: &Route,
    identity: &Identity,
    start: PairStart,
    offer: Offer,
    events: &mpsc::Sender<PairEvent>,
) -> Result<Offer, String> {
    let host = url_host(&route.relay_url)
        .ok_or_else(|| "The relay URL has no host name to pair under.".to_owned())?;
    let ws = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        open_websocket(
            &route.relay_url,
            route.connector.clone(),
            route.proxy.as_ref(),
        ),
    )
    .await
    .map_err(|_| "Could not reach the relay in time.".to_owned())?
    .map_err(|e| format!("Could not reach the relay: {e}"))?;
    let (mut sink, mut stream) = ws.split();
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_frame(&mut stream)).await {
        Ok(Ok(ServerFrame::Challenge { .. })) => {}
        _ => return Err("The relay did not answer as expected.".into()),
    }

    let (role, first, code) = match start {
        PairStart::Open => (Role::Opener, ClientFrame::PairOpen, None),
        PairStart::Join(code) => (
            Role::Joiner,
            ClientFrame::PairJoin {
                nameplate: code.nameplate,
            },
            Some(code),
        ),
    };
    send(&mut sink, &first).await?;
    let (nameplate, session) = match next(&mut sink, &mut stream).await? {
        ServerFrame::PairOpened { nameplate, session } => (nameplate, session),
        other => return Err(unexpected(other)),
    };
    let code = match code {
        Some(code) => code,
        None => {
            let code = Code::new(nameplate);
            if events.send(PairEvent::Code(code.clone())).await.is_err() {
                return Err("cancelled".into());
            }
            code
        }
    };
    debug!(?role, "pairing joined");
    let exchange = Exchange::start(role, &code, &session, &host);

    let mut sent = 0;
    let mut say = async |sink: &mut Sink, message: PairMessage| -> Result<(), String> {
        sent += 1;
        debug_assert!(sent <= MAX_PAIR_MESSAGES);
        send(
            sink,
            &ClientFrame::PairMsg {
                data: message.encode(),
            },
        )
        .await
    };

    let theirs = match role {
        Role::Joiner => {
            say(&mut sink, PairMessage::Point(exchange.message())).await?;
            let PairMessage::Point(theirs) = message(&mut sink, &mut stream).await? else {
                return Err(out_of_order());
            };
            let agreed = exchange.finish(&theirs).map_err(failure)?;
            let PairMessage::Confirm(tag) = message(&mut sink, &mut stream).await? else {
                return Err(out_of_order());
            };
            // This side's confirmation goes either way, so that on a
            // mismatch the opener sees it fail too rather than only that
            // the joiner left.
            let checked = agreed.check_confirmation(&tag);
            say(&mut sink, PairMessage::Confirm(agreed.confirmation())).await?;
            checked.map_err(failure)?;
            say(
                &mut sink,
                PairMessage::Offer(seal(&agreed, identity, offer)?),
            )
            .await?;
            let PairMessage::Offer(sealed) = message(&mut sink, &mut stream).await? else {
                return Err(out_of_order());
            };
            agreed.open_offer(&sealed).map_err(failure)?
        }
        Role::Opener => {
            let PairMessage::Point(theirs) = message(&mut sink, &mut stream).await? else {
                return Err(out_of_order());
            };
            let own = exchange.message();
            let agreed = exchange.finish(&theirs).map_err(failure)?;
            say(&mut sink, PairMessage::Point(own)).await?;
            say(&mut sink, PairMessage::Confirm(agreed.confirmation())).await?;
            let PairMessage::Confirm(tag) = message(&mut sink, &mut stream).await? else {
                return Err(out_of_order());
            };
            agreed.check_confirmation(&tag).map_err(failure)?;
            let PairMessage::Offer(sealed) = message(&mut sink, &mut stream).await? else {
                return Err(out_of_order());
            };
            let theirs = agreed.open_offer(&sealed).map_err(failure)?;
            say(
                &mut sink,
                PairMessage::Offer(seal(&agreed, identity, offer)?),
            )
            .await?;
            theirs
        }
    };
    let _ = sink.close().await;
    Ok(theirs)
}

fn seal(agreed: &Agreed, identity: &Identity, offer: Offer) -> Result<Vec<u8>, String> {
    agreed
        .seal_offer(identity, offer)
        .map_err(|e| format!("Could not seal this side's details: {e}"))
}

fn failure(error: PairError) -> String {
    match error {
        PairError::Mismatch => MISMATCH.into(),
        PairError::BadPoint => {
            "The other side sent something invalid; make a new code and try again.".into()
        }
        PairError::BadSignature => {
            "The other side's details are not signed by the id they name, so they were not added."
                .into()
        }
        other => format!("The other side's details could not be read ({other})."),
    }
}

fn out_of_order() -> String {
    "The other side sent the pairing messages out of order; make a new code and try again.".into()
}

fn unexpected(frame: ServerFrame) -> String {
    match frame {
        ServerFrame::Error { code, message } => match code {
            ErrorCode::NotFound
            | ErrorCode::Exists
            | ErrorCode::RateLimited
            | ErrorCode::StorageFull => {
                let mut text = message;
                if let Some(first) = text.get(..1) {
                    text.replace_range(..1, &first.to_uppercase());
                }
                if !text.ends_with('.') {
                    text.push('.');
                }
                text
            }
            other => format!("The relay refused the pairing ({message}, {other:?})."),
        },
        _ => "The relay answered something unexpected.".into(),
    }
}

async fn send(sink: &mut Sink, frame: &ClientFrame) -> Result<(), String> {
    sink.send(WsMessage::Text(frame.encode().into()))
        .await
        .map_err(|_| "The connection to the relay dropped.".to_owned())
}

/// The next frame that is not a pong, pinging the relay while waiting so
/// the connection is not closed as idle.
async fn next(sink: &mut Sink, stream: &mut WsStream) -> Result<ServerFrame, String> {
    let mut keepalive = tokio::time::interval(KEEPALIVE);
    keepalive.tick().await;
    loop {
        tokio::select! {
            _ = keepalive.tick() => send(sink, &ClientFrame::Ping).await?,
            frame = read_frame(stream) => match frame {
                Ok(ServerFrame::Pong) => {}
                Ok(frame) => return Ok(frame),
                Err(_) => return Err("The connection to the relay dropped.".into()),
            },
        }
    }
}

/// The next message from the other side.
async fn message(sink: &mut Sink, stream: &mut WsStream) -> Result<PairMessage, String> {
    match next(sink, stream).await? {
        ServerFrame::PairData { data } => PairMessage::decode(&data).map_err(failure),
        other => Err(unexpected(other)),
    }
}
