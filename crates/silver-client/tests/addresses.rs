//! Private mailbox addresses end to end (`docs/PROTOCOL.md` section 7.6):
//! two contacts give each other addresses, their mail is stored under the
//! addresses and read on the anonymous connection, a gone address falls
//! back to the device, and a block deletes what was given.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use silver_client::addresses::State;
use silver_client::connection::SharedContactKeys;
use silver_client::{
    AddressBook, Client, ClientEvent, ConnectOptions, SessionStore, SharedAddresses, SharedSessions,
};
use silver_protocol::{Content, Identity, Sequence, UserId};
use silver_relay::RelayState;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

struct Person {
    identity: Arc<Identity>,
    sessions: SharedSessions,
    book: SharedAddresses,
    contacts: SharedContactKeys,
}

impl Person {
    fn new() -> Self {
        let identity = Arc::new(Identity::generate());
        Self {
            sessions: SessionStore::ephemeral(identity.user_id()).shared(),
            identity,
            book: AddressBook::in_memory().shared(),
            contacts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn id(&self) -> UserId {
        self.identity.user_id()
    }

    fn knows(&self, other: &Person) {
        self.contacts
            .lock()
            .unwrap()
            .insert(other.id(), other.identity.dh_public());
    }

    fn options(&self) -> ConnectOptions {
        ConnectOptions {
            sessions: Some(self.sessions.clone()),
            contact_keys: Some(self.contacts.clone()),
            addresses: Some(self.book.clone()),
            ..Default::default()
        }
    }

    async fn connect(&self, url: &str) -> (Client, mpsc::Receiver<ClientEvent>) {
        let (client, mut events) =
            Client::spawn(url.to_owned(), self.identity.clone(), self.options()).unwrap();
        wait_for(&mut events, "connected", |e| {
            matches!(e, ClientEvent::Connected { .. })
        })
        .await;
        (client, events)
    }

    fn theirs(&self, device: &UserId) -> Option<UserId> {
        self.book.lock().unwrap().theirs(device)
    }

    fn live_for(&self, device: &UserId) -> Option<UserId> {
        self.book
            .lock()
            .unwrap()
            .mine_for(device)
            .filter(|m| m.state == State::Live)
            .map(|m| m.addr)
    }
}

async fn start_relay() -> (String, Arc<RelayState>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = RelayState::new();
    tokio::spawn(silver_relay::serve(
        listener,
        state.clone(),
        std::future::pending(),
    ));
    (format!("ws://{addr}/ws"), state)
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

/// Poll `check` until it holds, for at most 20 s.
async fn until(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while !check() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn text_of(ev: &ClientEvent) -> Option<(UserId, UserId, &str)> {
    match ev {
        ClientEvent::Message(m) => match &m.content {
            Content::Text { body, .. } => Some((m.from, m.to, body.as_str())),
            _ => None,
        },
        _ => None,
    }
}

async fn say(
    from: &Client,
    events: &mut mpsc::Receiver<ClientEvent>,
    to: UserId,
    text: &str,
) -> String {
    let sent = from
        .send_message(to, None, text.into(), Sequence::default())
        .await
        .unwrap();
    let id = sent.envelope.id.clone();
    wait_for(
        events,
        "the relay to take it",
        |e| matches!(e, ClientEvent::Sent { id: s } if *s == id),
    )
    .await;
    id
}

async fn hears(events: &mut mpsc::Receiver<ClientEvent>, from: UserId, text: &str) -> UserId {
    let got = wait_for(events, text, |e| {
        text_of(e).is_some_and(|(f, _, t)| f == from && t == text)
    })
    .await;
    text_of(&got).unwrap().1
}

/// Alice and Bob, contacts, trade addresses with the first message.
async fn introduced(
    url: &str,
) -> (
    Person,
    Person,
    (Client, mpsc::Receiver<ClientEvent>),
    (Client, mpsc::Receiver<ClientEvent>),
) {
    let (alice, bob) = (Person::new(), Person::new());
    alice.knows(&bob);
    bob.knows(&alice);
    let (alice_c, mut alice_ev) = alice.connect(url).await;
    let (bob_c, mut bob_ev) = bob.connect(url).await;
    say(&alice_c, &mut alice_ev, bob.id(), "hello bob").await;
    hears(&mut bob_ev, alice.id(), "hello bob").await;
    // Bob made an address for Alice's device and asked for hers.
    until("both sides to hold the other's address", || {
        alice.theirs(&bob.id()).is_some()
            && bob.theirs(&alice.id()).is_some()
            && alice.live_for(&bob.id()).is_some()
            && bob.live_for(&alice.id()).is_some()
    })
    .await;
    assert_eq!(alice.theirs(&bob.id()), bob.live_for(&alice.id()));
    assert_eq!(bob.theirs(&alice.id()), alice.live_for(&bob.id()));
    (alice, bob, (alice_c, alice_ev), (bob_c, bob_ev))
}

#[tokio::test]
async fn contacts_trade_addresses_and_the_relay_stores_mail_under_them() {
    let (url, state) = start_relay().await;
    let (alice, bob, (alice_c, mut alice_ev), (bob_c, bob_ev)) = introduced(&url).await;
    assert!(alice_c.capabilities().contains(&"addresses"));
    let at_bob = alice.theirs(&bob.id()).unwrap();
    assert_eq!(state.stats().addresses, 2);

    // Bob goes away; what Alice sends waits at his address, not under
    // his id.
    bob_c.shutdown().await;
    drop(bob_ev);
    tokio::time::sleep(Duration::from_millis(200)).await;
    say(&alice_c, &mut alice_ev, bob.id(), "while you were out").await;
    assert_eq!(state.queued_for(&bob.id()), 0);
    let waiting = state.store().queued_at_address(&at_bob, 0, 10).unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].1.to, at_bob);
    let wire = serde_json::to_string(&waiting[0].1).unwrap();
    assert!(!wire.contains(&bob.id().to_string()));
    assert!(!wire.contains(&alice.id().to_string()));

    // Back, he reads it on the anonymous connection, reported as to him.
    let (_bob_c, mut bob_ev) = bob.connect(&url).await;
    let to = hears(&mut bob_ev, alice.id(), "while you were out").await;
    assert_eq!(to, bob.id());
    until("the relay to drop it once read", || {
        state
            .store()
            .queued_at_address(&at_bob, 0, 10)
            .unwrap()
            .is_empty()
    })
    .await;

    // And the other way.
    let at_alice = bob.theirs(&alice.id()).unwrap();
    say(&_bob_c, &mut bob_ev, alice.id(), "hi alice").await;
    assert_eq!(hears(&mut alice_ev, bob.id(), "hi alice").await, alice.id());
    assert_eq!(state.queued_for(&alice.id()), 0);
    assert!(state.store().address(&at_alice).unwrap().is_some());
}

#[tokio::test]
async fn mail_to_a_gone_address_goes_to_the_device_instead() {
    let (url, state) = start_relay().await;
    let (alice, bob, (alice_c, mut alice_ev), (bob_c, bob_ev)) = introduced(&url).await;
    let at_bob = alice.theirs(&bob.id()).unwrap();
    bob_c.shutdown().await;
    drop(bob_ev);
    // The relay loses it.
    state.store().delete_address(&at_bob).unwrap();
    let id = say(&alice_c, &mut alice_ev, bob.id(), "still there?").await;
    assert!(!alice_c.pending_ids().contains(&id));
    // Refused at the address, it went to Bob's id instead.
    assert_eq!(state.queued_for(&bob.id()), 1);

    // Bob finds his address gone when he next reads it, makes another
    // and gives it to Alice, and reads her message at his id meanwhile.
    // (Mail at his id comes before the connection is reported up.)
    let (_bob_c, mut bob_ev) =
        Client::spawn(url.clone(), bob.identity.clone(), bob.options()).unwrap();
    assert_eq!(
        hears(&mut bob_ev, alice.id(), "still there?").await,
        bob.id()
    );
    until("a new address in place of the gone one", || {
        bob.live_for(&alice.id()).is_some_and(|a| a != at_bob)
            && alice.theirs(&bob.id()) == bob.live_for(&alice.id())
    })
    .await;
    assert!(!bob.book.lock().unwrap().owns(&at_bob));
}

#[tokio::test]
async fn a_block_deletes_the_address_given_and_forgets_the_one_held() {
    let (url, state) = start_relay().await;
    let (alice, bob, (alice_c, mut alice_ev), (bob_c, mut bob_ev)) = introduced(&url).await;
    let at_bob = alice.theirs(&bob.id()).unwrap();
    bob_c.drop_addresses_for(&alice.id());
    assert!(bob.theirs(&alice.id()).is_none());
    until("the relay to delete Bob's address for Alice", || {
        state.store().address(&at_bob).unwrap().is_none()
    })
    .await;
    until("Bob to forget it", || {
        !bob.book.lock().unwrap().owns(&at_bob)
    })
    .await;
    assert_eq!(state.stats().addresses, 1);
    // Alice's next message is refused at the address and goes to Bob's
    // id, where his front end drops it as from someone blocked.
    say(&alice_c, &mut alice_ev, bob.id(), "are you there").await;
    assert_eq!(
        hears(&mut bob_ev, alice.id(), "are you there").await,
        bob.id()
    );
}

#[tokio::test]
async fn strangers_get_no_address_and_nothing_is_made_without_a_book() {
    let (url, state) = start_relay().await;
    let (alice, bob) = (Person::new(), Person::new());
    // Bob does not know Alice.
    alice.knows(&bob);
    let (alice_c, mut alice_ev) = alice.connect(&url).await;
    let (_bob_c, mut bob_ev) = bob.connect(&url).await;
    say(&alice_c, &mut alice_ev, bob.id(), "it's me").await;
    hears(&mut bob_ev, alice.id(), "it's me").await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(state.stats().addresses, 0);
    assert!(bob.book.lock().unwrap().mine().is_empty());

    // A client with no book advertises nothing and reads its id only.
    let carol = Arc::new(Identity::generate());
    let (carol_c, mut carol_ev) = Client::spawn(
        url.clone(),
        carol.clone(),
        ConnectOptions {
            sessions: Some(SessionStore::ephemeral(carol.user_id()).shared()),
            ..Default::default()
        },
    )
    .unwrap();
    wait_for(&mut carol_ev, "carol connected", |e| {
        matches!(e, ClientEvent::Connected { .. })
    })
    .await;
    assert!(!carol_c.capabilities().contains(&"addresses"));
}
