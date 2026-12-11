//! Pairing by short code (`docs/PROTOCOL.md` section 7.7).
//!
//! The relay hands out nameplates, small numbers, lets one other
//! connection join each, and passes a few short messages between the two.
//! It reads none of them: the two sides run a password-authenticated
//! exchange on the code, which the relay never sees. Everything lives in
//! memory, for ten minutes at most: no rows, no log lines naming a
//! nameplate, nothing in a backup. A restart drops pairings in progress,
//! which costs their people a new code.
//!
//! What keeps it from being abused is that each join is one guess at a
//! code and takes the nameplate whether or not it was right: so a guesser
//! gets one try per nameplate, the people pairing see it fail, and the
//! per-address budget (`--pairings-per-hour`) and the cap on open
//! nameplates (`--max-pairings`) bound how many tries and squatters
//! there are.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rand::Rng;
use silver_protocol::pairing::{
    MAX_PAIR_MESSAGE_BYTES, MAX_PAIR_MESSAGES, PAIRING_LIFETIME_SECS, SESSION_BYTES,
};
use silver_protocol::rng::OsRng;
use silver_protocol::wire::{ClientFrame, ErrorCode, ServerFrame};
use tokio::sync::mpsc;
use tracing::debug;

use super::{RelayState, Sink, Stream, next_frame, send, write};

/// How long a nameplate lives, from when it was handed out.
const LIFETIME: Duration = Duration::from_secs(PAIRING_LIFETIME_SECS);

/// The pairings open now, by nameplate.
#[derive(Default)]
pub(crate) struct Pairings {
    open: BTreeMap<u32, Pairing>,
    next_id: u64,
}

struct Pairing {
    /// Tells this pairing from a later one that took the same nameplate.
    id: u64,
    session: [u8; SESSION_BYTES],
    opener: mpsc::Sender<ServerFrame>,
    joiner: Option<mpsc::Sender<ServerFrame>>,
}

/// Why an open or a join was refused.
enum Refusal {
    Full,
    Unknown,
    Taken,
}

impl Pairings {
    pub(crate) fn open(&self) -> usize {
        self.open.len()
    }

    /// Hand out the smallest free nameplate, so codes stay short.
    fn create(
        &mut self,
        max: usize,
        opener: mpsc::Sender<ServerFrame>,
    ) -> Result<(u32, u64, [u8; SESSION_BYTES]), Refusal> {
        if self.open.len() >= max {
            return Err(Refusal::Full);
        }
        let mut nameplate = 1;
        for &taken in self.open.keys() {
            if taken != nameplate {
                break;
            }
            nameplate += 1;
        }
        let mut session = [0u8; SESSION_BYTES];
        OsRng.fill_bytes(&mut session);
        self.next_id += 1;
        let id = self.next_id;
        self.open.insert(
            nameplate,
            Pairing {
                id,
                session,
                opener,
                joiner: None,
            },
        );
        Ok((nameplate, id, session))
    }

    fn join(
        &mut self,
        nameplate: u32,
        joiner: mpsc::Sender<ServerFrame>,
    ) -> Result<(u64, [u8; SESSION_BYTES]), Refusal> {
        let pairing = self.open.get_mut(&nameplate).ok_or(Refusal::Unknown)?;
        if pairing.joiner.is_some() {
            return Err(Refusal::Taken);
        }
        pairing.joiner = Some(joiner);
        Ok((pairing.id, pairing.session))
    }

    /// The other side's queue, for the side that is `opener` or not.
    fn peer(&self, nameplate: u32, id: u64, opener: bool) -> Option<mpsc::Sender<ServerFrame>> {
        let pairing = self.open.get(&nameplate).filter(|p| p.id == id)?;
        if opener {
            pairing.joiner.clone()
        } else {
            Some(pairing.opener.clone())
        }
    }

    /// Forget the pairing, if it is still this one. Dropping its queues
    /// ends the other side's session too.
    fn close(&mut self, nameplate: u32, id: u64) {
        if self.open.get(&nameplate).is_some_and(|p| p.id == id) {
            self.open.remove(&nameplate);
        }
    }
}

/// One side of a pairing, on a connection that never logs in and carries
/// nothing else. `first` is `PairOpen` or `PairJoin`.
pub(crate) async fn session(
    mut sink: Sink,
    mut stream: Stream,
    state: &Arc<RelayState>,
    first: ClientFrame,
    addr: IpAddr,
) {
    let refuse = |code: ErrorCode, message: &str| {
        state
            .counters
            .refused_pairings
            .fetch_add(1, Ordering::Relaxed);
        ServerFrame::error(code, message)
    };
    if !state.pairing_allowed(addr) {
        let reply = refuse(
            ErrorCode::RateLimited,
            "too many pairings from this address; try again later",
        );
        let _ = send(&mut sink, &reply).await;
        return;
    }
    let (tx, mut rx) = mpsc::channel::<ServerFrame>(MAX_PAIR_MESSAGES + 2);
    let opener = matches!(first, ClientFrame::PairOpen);
    let taken = match first {
        ClientFrame::PairOpen => state
            .pairings()
            .create(state.policy.max_pairings as usize, tx),
        ClientFrame::PairJoin { nameplate } => state
            .pairings()
            .join(nameplate, tx)
            .map(|(id, session)| (nameplate, id, session)),
        _ => unreachable!("only opens and joins start a pairing"),
    };
    let (nameplate, id, session) = match taken {
        Ok(taken) => taken,
        Err(why) => {
            let reply = match why {
                Refusal::Full => refuse(
                    ErrorCode::StorageFull,
                    "too many pairings are open on this relay; try again in a few minutes",
                ),
                Refusal::Unknown => refuse(
                    ErrorCode::NotFound,
                    "no pairing with that number: check the code, or ask for a new one",
                ),
                Refusal::Taken => refuse(
                    ErrorCode::Exists,
                    "this code was already used: someone else may have tried it, so make a new one",
                ),
            };
            let _ = send(&mut sink, &reply).await;
            return;
        }
    };
    let counter = if opener {
        &state.counters.pairings_opened
    } else {
        &state.counters.pairings_joined
    };
    counter.fetch_add(1, Ordering::Relaxed);
    debug!(opener, "pairing session opened");

    run(
        &mut sink,
        &mut stream,
        state,
        &mut rx,
        nameplate,
        id,
        session,
        opener,
    )
    .await;

    state.pairings().close(nameplate, id);
    debug!(opener, "pairing session closed");
}

#[allow(clippy::too_many_arguments)]
async fn run(
    sink: &mut Sink,
    stream: &mut Stream,
    state: &Arc<RelayState>,
    rx: &mut mpsc::Receiver<ServerFrame>,
    nameplate: u32,
    id: u64,
    session: [u8; SESSION_BYTES],
    opener: bool,
) {
    if write(sink, &ServerFrame::PairOpened { nameplate, session }, state)
        .await
        .is_err()
    {
        return;
    }
    let deadline = tokio::time::sleep(LIFETIME);
    tokio::pin!(deadline);
    let mut sent = 0usize;
    loop {
        tokio::select! {
            () = &mut deadline => {
                let _ = send(sink, &ServerFrame::error(
                    ErrorCode::NotFound,
                    "the pairing ran out of time; make a new code",
                )).await;
                return;
            }
            from_peer = rx.recv() => match from_peer {
                Some(frame) => {
                    if write(sink, &frame, state).await.is_err() {
                        return;
                    }
                }
                // The other side is gone, and with it the pairing.
                None => {
                    let _ = send(sink, &ServerFrame::error(
                        ErrorCode::NotFound,
                        "the other side left the pairing",
                    )).await;
                    return;
                }
            },
            inbound = tokio::time::timeout(state.policy.idle_timeout, next_frame(stream)) => {
                let reply = match inbound {
                    Ok(Some(Ok(ClientFrame::PairMsg { data }))) => {
                        if data.len() > MAX_PAIR_MESSAGE_BYTES {
                            Some(ServerFrame::error(ErrorCode::TooLarge, "pairing message too large"))
                        } else if sent >= MAX_PAIR_MESSAGES {
                            Some(ServerFrame::error(
                                ErrorCode::RateLimited,
                                "no more messages in this pairing",
                            ))
                        } else {
                            let peer = state.pairings().peer(nameplate, id, opener);
                            match peer {
                                None => Some(ServerFrame::error(
                                    ErrorCode::NotFound,
                                    "nobody has joined this pairing yet",
                                )),
                                Some(peer) => {
                                    sent += 1;
                                    // The queue holds every message a side
                                    // may send, so a full one is a side
                                    // that broke the count, and an ended
                                    // one a side that left.
                                    let _ = peer.try_send(ServerFrame::PairData { data });
                                    None
                                }
                            }
                        }
                    }
                    Ok(Some(Ok(ClientFrame::Ping))) => Some(ServerFrame::Pong),
                    Ok(Some(Ok(_))) => Some(ServerFrame::error(
                        ErrorCode::Malformed,
                        "a pairing connection carries pairing messages and pings only",
                    )),
                    Ok(Some(Err(e))) => Some(ServerFrame::error(ErrorCode::Malformed, e)),
                    Ok(None) | Err(_) => return,
                };
                if let Some(reply) = reply
                    && write(sink, &reply, state).await.is_err()
                {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nameplates_are_the_smallest_free_and_joined_once() {
        let mut pairings = Pairings::default();
        let queue = || mpsc::channel::<ServerFrame>(1).0;
        let (one, id_one, _) = pairings.create(3, queue()).ok().unwrap();
        let (two, _, _) = pairings.create(3, queue()).ok().unwrap();
        assert_eq!((one, two), (1, 2));
        pairings.close(one, id_one);
        let (again, id_again, _) = pairings.create(3, queue()).ok().unwrap();
        assert_eq!(again, 1, "a freed nameplate is handed out again");
        assert_ne!(id_again, id_one);
        // Closing under the old id leaves the new pairing alone.
        pairings.close(one, id_one);
        assert_eq!(pairings.open(), 2);

        assert!(pairings.join(1, queue()).is_ok());
        assert!(matches!(pairings.join(1, queue()), Err(Refusal::Taken)));
        assert!(matches!(pairings.join(9, queue()), Err(Refusal::Unknown)));
        pairings.create(3, queue()).ok().unwrap();
        assert!(matches!(pairings.create(3, queue()), Err(Refusal::Full)));
    }
}
