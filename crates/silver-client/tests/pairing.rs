//! Pairing by short code (`docs/PROTOCOL.md` section 7.7), end to end:
//! two clients pair through an in-process relay, and the relay's side is
//! driven with raw connections for what a client never does.

// Test servers and raw relay clients open their own sockets; the rule
// that every connection goes through the route is for the library.
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use silver_client::pairing::{MISMATCH, PairEvent, PairStart};
use silver_client::{Client, ClientEvent, ConnectOptions};
use silver_protocol::Identity;
use silver_protocol::pairing::{Code, Offer, PairMessage};
use silver_protocol::wire::{ClientFrame, ErrorCode, ServerFrame};
use silver_relay::{Limits, Policy, RelayState, Store};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn start(policy: Policy) -> (String, Arc<RelayState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state =
        RelayState::with_store_and_policy(Store::in_memory().unwrap(), Limits::default(), policy);
    tokio::spawn(silver_relay::serve(
        listener,
        state.clone(),
        std::future::pending(),
    ));
    (format!("ws://{addr}/ws"), state)
}

async fn client(url: &str) -> (Client, Arc<Identity>, mpsc::Receiver<ClientEvent>) {
    let identity = Arc::new(Identity::generate());
    let (client, mut events) =
        Client::spawn(url.to_owned(), identity.clone(), ConnectOptions::default()).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let event = tokio::time::timeout_at(deadline, events.recv())
            .await
            .expect("connected in time")
            .expect("client running");
        if matches!(event, ClientEvent::Connected { .. }) {
            break;
        }
    }
    (client, identity, events)
}

async fn next_event(rx: &mut mpsc::Receiver<PairEvent>) -> PairEvent {
    tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("a pairing event in time")
        .expect("the pairing reports before it ends")
}

fn offer_of(identity: &Identity, url: &str, name: &str) -> Offer {
    Offer::new(identity.user_id(), url.to_owned(), Some(name.to_owned()))
}

#[tokio::test]
async fn two_clients_pair_with_a_code_and_learn_each_others_id() {
    let (url, state) = start(Policy::default()).await;
    let (alice, alice_id, _a) = client(&url).await;
    let (bob, bob_id, _b) = client(&url).await;
    assert!(alice.can_pair() && bob.can_pair());

    let mut opened = alice.pair(PairStart::Open, offer_of(&alice_id, &url, "Alice"));
    let PairEvent::Code(code) = next_event(&mut opened).await else {
        panic!("the opener is shown a code first");
    };
    assert_eq!(state.counters().open_pairings, 1);
    // Typed the way a person might.
    let typed: Code = code
        .to_string()
        .replace('-', " ")
        .to_uppercase()
        .parse()
        .unwrap();
    let mut joined = bob.pair(PairStart::Join(typed), offer_of(&bob_id, &url, "Bob"));

    let PairEvent::Offer(from_bob) = next_event(&mut opened).await else {
        panic!("Alice gets Bob's offer");
    };
    let PairEvent::Offer(from_alice) = next_event(&mut joined).await else {
        panic!("Bob gets Alice's offer");
    };
    assert_eq!(from_bob.account, bob_id.user_id());
    assert_eq!(from_bob.name.as_deref(), Some("Bob"));
    assert_eq!(from_alice.account, alice_id.user_id());
    assert_eq!(from_alice.relay, url);

    // The nameplate is let go once both are done.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while state.counters().open_pairings != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "nameplate not freed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let counters = state.counters();
    assert_eq!((counters.pairings_opened, counters.pairings_joined), (1, 1));
}

#[tokio::test]
async fn a_wrong_code_fails_on_both_sides_and_burns_the_nameplate() {
    let (url, _state) = start(Policy::default()).await;
    let (alice, alice_id, _a) = client(&url).await;
    let (mallory, mallory_id, _m) = client(&url).await;
    let (bob, bob_id, _b) = client(&url).await;

    let mut opened = alice.pair(PairStart::Open, offer_of(&alice_id, &url, "Alice"));
    let PairEvent::Code(code) = next_event(&mut opened).await else {
        panic!("a code first");
    };
    // Mallory knows the nameplate and guesses the words.
    let guess: Code = format!("{}-abandon-ability", code.nameplate)
        .parse()
        .unwrap();
    let guess = if guess == code {
        format!("{}-ability-able", code.nameplate).parse().unwrap()
    } else {
        guess
    };
    let mut guessed = mallory.pair(PairStart::Join(guess), offer_of(&mallory_id, &url, "M"));
    let PairEvent::Failed(why) = next_event(&mut guessed).await else {
        panic!("a wrong guess gets no offer");
    };
    assert_eq!(why, MISMATCH);
    let PairEvent::Failed(why) = next_event(&mut opened).await else {
        panic!("Alice is told, and gets no offer");
    };
    assert_eq!(why, MISMATCH);

    // Bob, with the right code, comes too late: the nameplate went with
    // the failed try.
    let mut late = bob.pair(PairStart::Join(code), offer_of(&bob_id, &url, "Bob"));
    let PairEvent::Failed(why) = next_event(&mut late).await else {
        panic!("the code is spent");
    };
    let why = why.to_lowercase();
    assert!(
        why.contains("no pairing") || why.contains("already used"),
        "{why}"
    );
}

async fn raw(url: &str) -> Ws {
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    assert!(matches!(
        next(&mut ws).await,
        Some(ServerFrame::Challenge { .. })
    ));
    ws
}

async fn next(ws: &mut Ws) -> Option<ServerFrame> {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                return Some(ServerFrame::decode(text.as_str()).unwrap());
            }
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => return None,
            Ok(Some(Ok(_))) => continue,
            Err(_) => panic!("no frame within 5 s"),
        }
    }
}

async fn send(ws: &mut Ws, frame: &ClientFrame) {
    ws.send(Message::Text(frame.encode().into())).await.unwrap();
}

fn refused(frame: &Option<ServerFrame>, code: ErrorCode) -> bool {
    matches!(frame, Some(ServerFrame::Error { code: c, .. }) if *c == code)
}

#[tokio::test]
async fn the_relay_joins_once_caps_messages_and_rates_guesses() {
    let (url, state) = start(Policy {
        pairings_per_hour: 4,
        ..Policy::default()
    })
    .await;

    let mut opener = raw(&url).await;
    send(&mut opener, &ClientFrame::PairOpen).await;
    let Some(ServerFrame::PairOpened { nameplate, session }) = next(&mut opener).await else {
        panic!("a nameplate");
    };
    assert_eq!(nameplate, 1);
    // Nothing to pass on before someone joins.
    send(&mut opener, &ClientFrame::PairMsg { data: vec![1; 33] }).await;
    assert!(refused(&next(&mut opener).await, ErrorCode::NotFound));

    let mut joiner = raw(&url).await;
    send(&mut joiner, &ClientFrame::PairJoin { nameplate }).await;
    let Some(ServerFrame::PairOpened {
        nameplate: n,
        session: s,
    }) = next(&mut joiner).await
    else {
        panic!("joined");
    };
    assert_eq!((n, s), (nameplate, session));

    // A second join, with any code, is refused: one guess per nameplate.
    let mut second = raw(&url).await;
    send(&mut second, &ClientFrame::PairJoin { nameplate }).await;
    assert!(refused(&next(&mut second).await, ErrorCode::Exists));
    let mut unknown = raw(&url).await;
    send(&mut unknown, &ClientFrame::PairJoin { nameplate: 77 }).await;
    assert!(refused(&next(&mut unknown).await, ErrorCode::NotFound));

    // Messages pass as they were sent, up to the cap and the size.
    let point = PairMessage::Point([5; 32]).encode();
    send(
        &mut joiner,
        &ClientFrame::PairMsg {
            data: point.clone(),
        },
    )
    .await;
    assert_eq!(
        next(&mut opener).await,
        Some(ServerFrame::PairData { data: point })
    );
    send(
        &mut joiner,
        &ClientFrame::PairMsg {
            data: vec![0; silver_protocol::pairing::MAX_PAIR_MESSAGE_BYTES + 1],
        },
    )
    .await;
    assert!(refused(&next(&mut joiner).await, ErrorCode::TooLarge));
    for _ in 1..silver_protocol::pairing::MAX_PAIR_MESSAGES {
        send(&mut joiner, &ClientFrame::PairMsg { data: vec![2] }).await;
        assert!(next(&mut opener).await.is_some());
    }
    send(&mut joiner, &ClientFrame::PairMsg { data: vec![2] }).await;
    assert!(refused(&next(&mut joiner).await, ErrorCode::RateLimited));
    // Nothing but pairing on this connection.
    send(
        &mut joiner,
        &ClientFrame::Lookup {
            user_id: Identity::generate().user_id(),
        },
    )
    .await;
    assert!(refused(&next(&mut joiner).await, ErrorCode::Malformed));

    // One side leaving ends the other's.
    drop(joiner);
    assert!(refused(&next(&mut opener).await, ErrorCode::NotFound));
    assert_eq!(next(&mut opener).await, None);

    // Four opens and joins an hour from this address, and the fifth is
    // refused before it touches a nameplate.
    let mut fifth = raw(&url).await;
    send(&mut fifth, &ClientFrame::PairOpen).await;
    assert!(refused(&next(&mut fifth).await, ErrorCode::RateLimited));
    assert!(state.counters().refused_pairings >= 3);
}

#[tokio::test]
async fn a_relay_without_pairing_says_so_and_refuses_it() {
    let (url, _state) = start(Policy {
        pairings_per_hour: 0,
        ..Policy::default()
    })
    .await;
    let (client, _id, _events) = client(&url).await;
    assert!(!client.can_pair());
    let mut ws = raw(&url).await;
    send(&mut ws, &ClientFrame::PairOpen).await;
    assert!(refused(&next(&mut ws).await, ErrorCode::Unauthenticated));
}
