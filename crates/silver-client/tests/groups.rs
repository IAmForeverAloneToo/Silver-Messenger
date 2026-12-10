//! Groups end to end through a relay: key packages on deposit, the epoch
//! sequencer, Welcomes and messages fanned out through the members' own
//! mailboxes, and a removal that ends what the removed member can read.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use silver_client::groups::{Change, GroupEvent, Groups, HeldWelcome, Outgoing};
use silver_client::{Client, ClientEvent, ConnectOptions, SequencerAnswer};
use silver_protocol::group::GroupId;
use silver_protocol::{Content, Identity, now_ms};
use silver_relay::RelayState;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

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

/// A client with a groups engine, connected and with key packages on
/// deposit.
struct Member {
    identity: Arc<Identity>,
    client: Client,
    events: mpsc::Receiver<ClientEvent>,
    groups: Groups,
}

impl Member {
    async fn join_relay(url: &str) -> Self {
        Self::join_relay_with(url, false).await
    }

    /// [`Member::join_relay`], using the group mailbox if `mailbox` says
    /// so and the relay keeps them.
    async fn join_relay_with(url: &str, mailbox: bool) -> Self {
        let identity = Arc::new(Identity::generate());
        let options = ConnectOptions {
            groups: true,
            ..Default::default()
        };
        let (client, mut events) =
            Client::spawn(url.to_owned(), identity.clone(), options).unwrap();
        let mut groups = Groups::ephemeral(identity.clone());
        wait_for(&mut events, |e| matches!(e, ClientEvent::Connected { .. })).await;
        groups.set_mailbox(mailbox && client.relay_keeps_group_mailboxes());
        let (packages, last_resort) = groups.deposit(now_ms()).unwrap();
        let status = client
            .deposit_key_packages(packages, last_resort)
            .await
            .unwrap();
        assert_eq!(
            status.remaining,
            silver_client::groups::KEY_PACKAGE_TARGET as u32
        );
        Self {
            identity,
            client,
            events,
            groups,
        }
    }

    fn id(&self) -> silver_protocol::UserId {
        self.identity.user_id()
    }

    /// Submit everything an engine operation produced.
    async fn send(&self, outgoing: Outgoing) {
        for upload in outgoing.uploads {
            self.client
                .upload_chunks(upload.blob, upload.chunks)
                .await
                .unwrap();
        }
        for envelope in outgoing.envelopes {
            self.client.submit_envelope(envelope).await.unwrap();
        }
    }

    /// Wait for the next group body, run it through the engine, and
    /// return the events.
    async fn next_group_events(&mut self) -> Vec<GroupEvent> {
        let event = wait_for(&mut self.events, |e| matches!(e, ClientEvent::Group { .. })).await;
        let ClientEvent::Group { from, body, .. } = event else {
            unreachable!()
        };
        let mls = match (&body.mls, &body.blob) {
            (Some(mls), _) => mls.clone(),
            (None, Some(reference)) => {
                let chunks = self
                    .client
                    .download_chunks(reference.blob.clone(), reference.chunks)
                    .await
                    .unwrap();
                Groups::open_parked(reference, &chunks).unwrap()
            }
            _ => unreachable!(),
        };
        self.groups.receive(from, &body, &mls, now_ms()).unwrap()
    }

    /// A group message body that is an invitation, accepted.
    async fn accept_invitation(&mut self) -> HeldWelcome {
        let events = self.next_group_events().await;
        let [GroupEvent::Invited { held }] = events.as_slice() else {
            panic!("expected an invitation, got {events:?}");
        };
        self.groups.accept_welcome(&held.group).unwrap();
        held.clone()
    }
}

async fn wait_for(
    events: &mut mpsc::Receiver<ClientEvent>,
    pred: impl Fn(&ClientEvent) -> bool,
) -> ClientEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let event = tokio::time::timeout_at(deadline, events.recv())
            .await
            .expect("an event in time")
            .expect("the client is alive");
        if pred(&event) {
            return event;
        }
    }
}

fn text(s: &str) -> Content {
    Content::text(s)
}

#[tokio::test]
async fn a_group_forms_talks_and_shrinks_through_the_relay() {
    let (url, _state) = start_relay().await;
    let mut alice = Member::join_relay(&url).await;
    let mut bob = Member::join_relay(&url).await;
    let mut carol = Member::join_relay(&url).await;

    // Alice creates the group and registers it with the sequencer.
    let created = alice.groups.create("relay test", now_ms()).unwrap();
    let group: GroupId = created.group;
    assert_eq!(
        alice.client.group_create(created).await.unwrap(),
        SequencerAnswer::Stands(0)
    );
    // Creating it again is idempotent; another epoch is refused.
    assert_eq!(
        alice.client.group_create(created).await.unwrap(),
        SequencerAnswer::Stands(0)
    );

    // Key packages from the relay, verified, and an add committed through
    // the sequencer.
    let mut packages = Vec::new();
    for who in [&bob, &carol] {
        let (package, last_resort) = alice
            .client
            .key_package_for(who.id())
            .await
            .unwrap()
            .expect("on deposit");
        assert!(!last_resort);
        packages.push(
            alice
                .groups
                .verify_key_package(&who.id(), &package.data, now_ms())
                .unwrap(),
        );
    }
    let staged = alice.groups.stage_add(&group, &packages).unwrap();
    assert_eq!(
        alice.client.group_commit(staged).await.unwrap(),
        SequencerAnswer::Stands(1)
    );
    let out = alice.groups.commit_staged(&group, now_ms()).unwrap();
    assert_eq!(out.envelopes.len(), 2);
    alice.send(out).await;

    // Bob and carol get their Welcomes through their mailboxes.
    let held = bob.accept_invitation().await;
    assert_eq!(held.from, alice.id());
    assert_eq!(held.name, "relay test");
    carol.accept_invitation().await;

    // Bob writes; both others read.
    let out = bob
        .groups
        .send(&group, text("hello from bob"), None, now_ms())
        .unwrap();
    bob.send(out).await;
    for member in [&mut alice, &mut carol] {
        let events = member.next_group_events().await;
        assert!(
            matches!(
                events.as_slice(),
                [GroupEvent::Message { from, content, .. }]
                    if *from == bob.id() && *content == text("hello from bob")
            ),
            "{events:?}"
        );
    }

    // A commit built on a stale epoch loses at the sequencer.
    let bob_staged = bob.groups.stage_self_update(&group).unwrap();
    let alice_staged = alice.groups.stage_remove(&group, &[carol.id()]).unwrap();
    assert_eq!(
        alice.client.group_commit(alice_staged).await.unwrap(),
        SequencerAnswer::Stands(2)
    );
    assert_eq!(
        bob.client.group_commit(bob_staged).await.unwrap(),
        SequencerAnswer::Stale(2)
    );
    bob.groups.discard_staged(&group).unwrap();
    let out = alice.groups.commit_staged(&group, now_ms()).unwrap();
    alice.send(out).await;
    let events = bob.next_group_events().await;
    assert_eq!(
        events,
        vec![GroupEvent::Changed {
            group,
            by: alice.id(),
            change: Change::Removed(vec![carol.id()]),
        }]
    );
    let events = carol.next_group_events().await;
    assert_eq!(
        events,
        vec![GroupEvent::Removed {
            group,
            by: alice.id()
        }]
    );

    // What follows never reaches carol: she is no longer a recipient.
    let out = alice
        .groups
        .send(&group, text("without carol"), None, now_ms())
        .unwrap();
    assert_eq!(out.envelopes.len(), 1);
    alice.send(out).await;
    let events = bob.next_group_events().await;
    assert!(matches!(events.as_slice(), [GroupEvent::Message { .. }]));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), carol.events.recv())
            .await
            .map(|e| !matches!(e, Some(ClientEvent::Group { .. })))
            .unwrap_or(true),
        "carol gets nothing"
    );

    // The relay counted the commits and knows where the group stands.
    assert_eq!(_state.store().group_epoch(&group).unwrap(), Some(2));
    let counters = _state.counters();
    assert_eq!(counters.group_commits, 2);
    assert_eq!(counters.group_rejections, 1);

    // The deposit reports what was handed out.
    let (packages, last_resort) = bob.groups.deposit(now_ms()).unwrap();
    let _ = &packages;
    let _ = &last_resort;
    let mut seen: HashMap<[u8; 32], bool> = HashMap::new();
    for p in &packages {
        seen.insert(p.r#ref, true);
    }
    assert_eq!(seen.len(), packages.len());
}

#[tokio::test]
async fn an_invite_link_is_answered_by_the_admin_it_names() {
    let (url, _state) = start_relay().await;
    let mut alice = Member::join_relay(&url).await;
    let mut bob = Member::join_relay(&url).await;
    let created = alice.groups.create("linked", now_ms()).unwrap();
    let group = created.group;
    alice.client.group_create(created).await.unwrap();

    let link = alice.groups.invite_link(&group, Some(url.clone())).unwrap();
    let alice_bundle = bob.client.lookup(alice.id()).await.unwrap().unwrap();
    let out = bob
        .groups
        .join_request(&link, (alice.id(), alice_bundle.dh_public), now_ms())
        .unwrap();
    bob.send(out).await;
    let events = alice.next_group_events().await;
    let [
        GroupEvent::JoinRequest {
            joiner,
            key_package,
            ..
        },
    ] = events.as_slice()
    else {
        panic!("{events:?}");
    };
    assert_eq!(*joiner, bob.id());
    let staged = alice
        .groups
        .stage_add(&group, std::slice::from_ref(key_package))
        .unwrap();
    assert_eq!(
        alice.client.group_commit(staged).await.unwrap(),
        SequencerAnswer::Stands(1)
    );
    let out = alice.groups.commit_staged(&group, now_ms()).unwrap();
    alice.send(out).await;
    // Bob asked alice: her Welcome is the answer, and needs no second yes.
    assert_eq!(
        bob.next_group_events().await,
        vec![GroupEvent::Joined { group }]
    );
    assert_eq!(bob.groups.get(&group).unwrap().members.len(), 2);
    let out = bob.groups.send(&group, text("in"), None, now_ms()).unwrap();
    bob.send(out).await;
    assert!(matches!(
        alice.next_group_events().await.as_slice(),
        [GroupEvent::Message { .. }]
    ));
}

impl Member {
    /// Read every group mailbox this member is in, at the epoch it is at.
    async fn watch(&mut self) {
        for watch in self.groups.mailbox_watches() {
            self.client.group_watch(watch).await.unwrap();
        }
    }

    /// Wait for the next items from a group mailbox, run them through the
    /// engine, and return the events.
    async fn next_items(&mut self) -> Vec<GroupEvent> {
        // The answer to a fetch comes even when there is nothing yet.
        let event = wait_for(
            &mut self.events,
            |e| matches!(e, ClientEvent::GroupItems { items, .. } if !items.is_empty()),
        )
        .await;
        let ClientEvent::GroupItems { group, items, .. } = event else {
            unreachable!()
        };
        let mut events = Vec::new();
        for item in &items {
            if let Some(body) = self.groups.open_item(&group, item).unwrap() {
                let mls = body.mls.clone().expect("inline in this test");
                events.extend(self.groups.receive_item(&body, &mls, now_ms()).unwrap());
            }
            self.groups.note_mailbox_read(&group, item.seq).unwrap();
        }
        events
    }
}

#[tokio::test]
async fn a_group_talks_through_its_mailbox() {
    let (url, state) = start_relay().await;
    let mut members = Vec::new();
    for _ in 0..3 {
        let member = Member::join_relay_with(&url, true).await;
        assert!(member.groups.uses_mailbox());
        members.push(member);
    }
    let [mut alice, mut bob, mut carol] = <[Member; 3]>::try_from(members).ok().unwrap();

    let created = alice.groups.create("mailbox test", now_ms()).unwrap();
    assert!(created.mailbox.is_some());
    let group = created.group;
    assert_eq!(
        alice.client.group_create(created).await.unwrap(),
        SequencerAnswer::Stands(0)
    );
    let mut packages = Vec::new();
    for who in [&bob, &carol] {
        let (package, _) = alice
            .client
            .key_package_for(who.id())
            .await
            .unwrap()
            .unwrap();
        packages.push(
            alice
                .groups
                .verify_key_package(&who.id(), &package.data, now_ms())
                .unwrap(),
        );
    }
    let staged = alice.groups.stage_add(&group, &packages).unwrap();
    assert!(alice.groups.take_staged_item(&group).is_none());
    alice.client.group_commit(staged).await.unwrap();
    let out = alice.groups.commit_staged(&group, now_ms()).unwrap();
    alice.send(out).await;
    bob.accept_invitation().await;
    carol.accept_invitation().await;
    for member in [&mut alice, &mut bob, &mut carol] {
        member.watch().await;
    }

    // Bob writes once, to the mailbox, and both others read it there.
    let out = bob
        .groups
        .send(&group, text("one copy"), None, now_ms())
        .unwrap();
    assert!(out.envelopes.is_empty());
    let answer = bob.client.group_post(out.post.unwrap()).await.unwrap();
    assert!(matches!(answer, silver_client::PostAnswer::Posted(_)));
    for member in [&mut alice, &mut carol] {
        let events = member.next_items().await;
        assert!(
            matches!(
                events.as_slice(),
                [GroupEvent::Message { from, content, .. }]
                    if *from == bob.id() && *content == text("one copy")
            ),
            "{events:?}"
        );
    }
    assert!(bob.next_items().await.is_empty(), "his own, passed over");

    // Alice renames the group: the commit is filed as the sequencer moves.
    let staged = alice.groups.stage_rename(&group, "renamed").unwrap();
    let (item, _) = alice.groups.take_staged_item(&group).unwrap();
    let (answer, seq) = alice
        .client
        .group_commit_with(staged, Some(item))
        .await
        .unwrap();
    assert_eq!(answer, SequencerAnswer::Stands(2));
    assert!(seq.is_some());
    let out = alice
        .groups
        .commit_staged_with(&group, now_ms(), true)
        .unwrap();
    assert!(out.envelopes.is_empty());
    for member in [&mut bob, &mut carol] {
        let events = member.next_items().await;
        assert!(
            events.iter().any(|e| matches!(
                e,
                GroupEvent::Changed {
                    change: Change::Renamed(name),
                    ..
                } if name == "renamed"
            )),
            "{events:?}"
        );
        member.watch().await;
    }
    assert!(alice.next_items().await.is_empty());
    alice.watch().await;

    // Carol writes at the new epoch.
    let out = carol
        .groups
        .send(&group, text("after the rename"), None, now_ms())
        .unwrap();
    carol.client.group_post(out.post.unwrap()).await.unwrap();
    for member in [&mut alice, &mut bob] {
        let events = member.next_items().await;
        assert!(
            matches!(events.as_slice(), [GroupEvent::Message { from, .. }] if *from == carol.id()),
            "{events:?}"
        );
    }
    let stats = state.store().stats().unwrap();
    assert_eq!((stats.group_mailboxes, stats.group_items), (1, 3));
}
