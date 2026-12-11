//! The relay's side of private mailbox addresses (`docs/PROTOCOL.md`
//! section 7.6), driven with raw WebSocket connections: who may read an
//! address, what it holds, what it may not take the place of, and the
//! limits on making and filling them.

// Test servers and raw relay clients open their own sockets; the rule
// that every connection goes through the route is for the library.
#![allow(clippy::disallowed_methods)]

use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use silver_protocol::address::{AddressSeed, FetchKey, new_address};
use silver_protocol::wire::{AddressProof, ClientFrame, ErrorCode, ServerFrame, feature};
use silver_protocol::{Envelope, Identity, UserId, seal_bytes_at};
use silver_relay::{Limits, Policy, RelayState, Store};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

const HOST: &str = "127.0.0.1";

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

/// The next frame, or `None` once the relay has closed the connection.
async fn next(ws: &mut Ws) -> Option<ServerFrame> {
    loop {
        match tokio::time::timeout(Duration::from_secs(5), ws.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                return Some(ServerFrame::decode(text.as_str()).unwrap());
            }
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)))) => continue,
            Ok(Some(Ok(Message::Binary(_)))) => continue,
            Ok(Some(Ok(Message::Close(_)))) | Ok(None) | Ok(Some(Err(_))) => return None,
            Err(_) => panic!("no frame within 5 s"),
        }
    }
}

async fn send(ws: &mut Ws, frame: &ClientFrame) {
    ws.send(Message::Text(frame.encode().into())).await.unwrap();
}

async fn ask(ws: &mut Ws, frame: &ClientFrame) -> Option<ServerFrame> {
    send(ws, frame).await;
    next(ws).await
}

/// A connection that never logs in, and its challenge.
async fn anonymous(url: &str) -> (Ws, [u8; 32]) {
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let Some(ServerFrame::Challenge { nonce, .. }) = next(&mut ws).await else {
        panic!("no challenge");
    };
    (ws, nonce)
}

/// An address and its fetch key.
fn address(seed: &AddressSeed, index: u32) -> (UserId, FetchKey) {
    (new_address(), seed.fetch_key(index))
}

fn create(addr: UserId, key: &FetchKey) -> ClientFrame {
    ClientFrame::AddrCreate {
        addr,
        key: key.public(),
    }
}

fn subscribe(addr: UserId, sig: [u8; 64]) -> ClientFrame {
    ClientFrame::Subscribe {
        host: HOST.into(),
        addrs: vec![AddressProof { addr, sig }],
    }
}

/// Mail for whoever reads `at`, sealed to a stranger's key.
fn mail(at: UserId) -> Envelope {
    let (sender, recipient) = (Identity::generate(), Identity::generate());
    seal_bytes_at(&sender, &recipient.key_bundle(), at, b"opaque", true).unwrap()
}

fn rejected(frame: &Option<ServerFrame>, addr: UserId, code: ErrorCode) -> bool {
    matches!(frame, Some(ServerFrame::AddrRejected { addr: a, code: c, .. }) if *a == addr && *c == code)
}

#[tokio::test]
async fn an_address_is_read_only_with_its_key_and_holds_its_mail_apart() {
    let (url, state) = start(Policy::default()).await;
    assert!(state.features().iter().any(|f| f == feature::ADDRESSES));
    let seed = AddressSeed::generate();
    let (addr, key) = address(&seed, 0);
    let (mut reader, nonce) = anonymous(&url).await;
    assert_eq!(
        ask(&mut reader, &create(addr, &key)).await,
        Some(ServerFrame::AddrOk { addr })
    );
    // Repeated, as a client whose answer was lost does: the same answer.
    assert_eq!(
        ask(&mut reader, &create(addr, &key)).await,
        Some(ServerFrame::AddrOk { addr })
    );
    // Someone else's key for the same value is refused.
    let other = seed.fetch_key(1);
    assert!(rejected(
        &ask(&mut reader, &create(addr, &other)).await,
        addr,
        ErrorCode::Exists
    ));

    // Mail at the address is kept apart from any identity's.
    let (mut sender, _) = anonymous(&url).await;
    let first = mail(addr);
    assert_eq!(
        ask(
            &mut sender,
            &ClientFrame::Send {
                envelope: first.clone()
            }
        )
        .await,
        Some(ServerFrame::Sent {
            id: first.id.clone()
        })
    );
    assert_eq!(state.queued_for(&addr), 0);
    assert_eq!(
        state.store().queued_at_address(&addr, 0, 10).unwrap().len(),
        1
    );

    // Proofs that do not hold for this connection read nothing.
    let other_nonce = [7u8; 32];
    for sig in [
        key.subscribe(HOST, &other_nonce, &addr),
        key.delete(HOST, &nonce, &addr),
        other.subscribe(HOST, &nonce, &addr),
    ] {
        assert!(rejected(
            &ask(&mut reader, &subscribe(addr, sig)).await,
            addr,
            ErrorCode::BadSignature
        ));
        assert_eq!(
            next(&mut reader).await,
            Some(ServerFrame::Subscribed { count: 0 })
        );
    }
    let elsewhere = ClientFrame::Subscribe {
        host: "relay.example".into(),
        addrs: vec![AddressProof {
            addr,
            sig: key.subscribe("relay.example", &nonce, &addr),
        }],
    };
    assert!(matches!(
        ask(&mut reader, &elsewhere).await,
        Some(ServerFrame::Error {
            code: ErrorCode::BadSignature,
            ..
        })
    ));
    let unknown = new_address();
    assert!(rejected(
        &ask(
            &mut reader,
            &subscribe(unknown, key.subscribe(HOST, &nonce, &unknown))
        )
        .await,
        unknown,
        ErrorCode::NotFound
    ));
    assert_eq!(
        next(&mut reader).await,
        Some(ServerFrame::Subscribed { count: 0 })
    );

    // The proof that holds: what waits comes, and goes once acknowledged.
    assert_eq!(
        ask(
            &mut reader,
            &subscribe(addr, key.subscribe(HOST, &nonce, &addr))
        )
        .await,
        Some(ServerFrame::Subscribed { count: 1 })
    );
    assert_eq!(
        next(&mut reader).await,
        Some(ServerFrame::Deliver {
            envelope: first.clone()
        })
    );
    send(
        &mut reader,
        &ClientFrame::Ack {
            id: first.id.clone(),
        },
    )
    .await;
    let second = mail(addr);
    send(
        &mut sender,
        &ClientFrame::Send {
            envelope: second.clone(),
        },
    )
    .await;
    assert_eq!(
        next(&mut reader).await,
        Some(ServerFrame::Deliver {
            envelope: second.clone()
        })
    );
    assert_eq!(
        next(&mut sender).await,
        Some(ServerFrame::Sent {
            id: second.id.clone()
        })
    );
    send(
        &mut reader,
        &ClientFrame::Ack {
            id: second.id.clone(),
        },
    )
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        state
            .store()
            .queued_at_address(&addr, 0, 10)
            .unwrap()
            .is_empty()
    );

    // Deleting takes the delete proof, not the subscribe one; after it,
    // mail for the address is refused.
    let wrong = ClientFrame::AddrDelete {
        host: HOST.into(),
        addr,
        sig: key.subscribe(HOST, &nonce, &addr),
    };
    assert!(rejected(
        &ask(&mut reader, &wrong).await,
        addr,
        ErrorCode::BadSignature
    ));
    let delete = ClientFrame::AddrDelete {
        host: HOST.into(),
        addr,
        sig: key.delete(HOST, &nonce, &addr),
    };
    assert_eq!(
        ask(&mut reader, &delete).await,
        Some(ServerFrame::AddrOk { addr })
    );
    let late = mail(addr);
    assert!(matches!(
        ask(&mut sender, &ClientFrame::Send { envelope: late }).await,
        Some(ServerFrame::Rejected {
            code: ErrorCode::NotFound,
            ..
        })
    ));
    assert_eq!(state.stats().addresses, 0);
}

#[tokio::test]
async fn an_address_cannot_take_an_identitys_place_nor_an_identity_an_addresss() {
    let (url, state) = start(Policy::default()).await;
    let seed = AddressSeed::generate();
    let key = seed.fetch_key(0);

    // An identity that published: its id is not an address to be had.
    let alice = Identity::generate();
    state.store().put_bundle(&alice.key_bundle()).unwrap();
    let (mut ws, _) = anonymous(&url).await;
    assert!(rejected(
        &ask(&mut ws, &create(alice.user_id(), &key)).await,
        alice.user_id(),
        ErrorCode::Exists
    ));

    // An address made first: no identity publishes under it.
    let bob = Identity::generate();
    assert_eq!(
        ask(&mut ws, &create(bob.user_id(), &key)).await,
        Some(ServerFrame::AddrOk {
            addr: bob.user_id()
        })
    );
    let (mut login, _) = tokio_tungstenite::connect_async(url.as_str())
        .await
        .unwrap();
    let Some(ServerFrame::Challenge { nonce, .. }) = next(&mut login).await else {
        panic!("no challenge");
    };
    send(
        &mut login,
        &ClientFrame::Auth {
            user_id: bob.user_id(),
            signature: silver_protocol::wire::auth_signature_bound(&bob, HOST, &nonce),
            host: Some(HOST.into()),
        },
    )
    .await;
    assert!(matches!(
        next(&mut login).await,
        Some(ServerFrame::AuthOk { .. })
    ));
    // Nor are addresses made or read on a connection that says who it is.
    assert!(matches!(
        ask(&mut login, &create(new_address(), &key)).await,
        Some(ServerFrame::Error {
            code: ErrorCode::Forbidden,
            ..
        })
    ));
    assert!(matches!(
        ask(
            &mut login,
            &ClientFrame::Publish {
                bundle: bob.key_bundle(),
                invite: None
            }
        )
        .await,
        Some(ServerFrame::Error {
            code: ErrorCode::Exists,
            ..
        })
    ));
    assert!(state.bundle(&bob.user_id()).is_none());
}

#[tokio::test]
async fn addresses_made_and_mail_held_are_capped() {
    let (url, _state) = start(Policy {
        address_creations_per_hour: 2,
        address_mailbox_messages: 2,
        ..Default::default()
    })
    .await;
    let seed = AddressSeed::generate();
    let (mut ws, _) = anonymous(&url).await;
    let mut made = Vec::new();
    for index in 0..2 {
        let (addr, key) = address(&seed, index);
        assert_eq!(
            ask(&mut ws, &create(addr, &key)).await,
            Some(ServerFrame::AddrOk { addr })
        );
        made.push((addr, key));
    }
    // A repeat is not a new one, and is not charged.
    let (addr, key) = &made[0];
    assert_eq!(
        ask(&mut ws, &create(*addr, key)).await,
        Some(ServerFrame::AddrOk { addr: *addr })
    );
    let (third, key) = address(&seed, 2);
    assert!(rejected(
        &ask(&mut ws, &create(third, &key)).await,
        third,
        ErrorCode::RateLimited
    ));

    let at = made[0].0;
    for _ in 0..2 {
        let envelope = mail(at);
        assert!(matches!(
            ask(&mut ws, &ClientFrame::Send { envelope }).await,
            Some(ServerFrame::Sent { .. })
        ));
    }
    assert!(matches!(
        ask(&mut ws, &ClientFrame::Send { envelope: mail(at) }).await,
        Some(ServerFrame::Rejected {
            code: ErrorCode::MailboxFull,
            ..
        })
    ));
}

#[tokio::test]
async fn a_relay_can_keep_no_addresses() {
    let (url, state) = start(Policy {
        address_creations_per_hour: 0,
        ..Default::default()
    })
    .await;
    assert!(!state.features().iter().any(|f| f == feature::ADDRESSES));
    let seed = AddressSeed::generate();
    let (addr, key) = address(&seed, 0);
    let (mut ws, nonce) = anonymous(&url).await;
    assert!(rejected(
        &ask(&mut ws, &create(addr, &key)).await,
        addr,
        ErrorCode::Forbidden
    ));
    assert!(matches!(
        ask(
            &mut ws,
            &subscribe(addr, key.subscribe(HOST, &nonce, &addr))
        )
        .await,
        Some(ServerFrame::Error {
            code: ErrorCode::Forbidden,
            ..
        })
    ));
}
