//! Background relay connection with reconnect, auth and envelope handling.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use silver_protocol::device::{Provision, Sync};
use silver_protocol::envelope::capability;
use silver_protocol::group::{GroupBody, GroupId};
use silver_protocol::wire::{
    AddressProof, ClientFrame, ErrorCode, GroupItem, KeyPackageDeposit, MAX_SUBSCRIBE_BATCH,
    ServerFrame, auth_signature, auth_signature_bound, feature, url_host,
};

use crate::CAPABILITIES;
use crate::addresses::{Mine, SharedAddresses, State as AddressState};
use crate::devices::{SharedDevices, Spread, spread_of};
use crate::files::{self, FileInfo};
use crate::groups::{MailboxWatch, Post};
use crate::linking::{DeviceLink, Provisioning};
use crate::outbox::Outbox;
use crate::proxy::Proxy;
use crate::sessions::{SessionError, SessionInfo, SharedSessions};
use crate::store::Contact;
use crate::submitter::{SubmitEvent, Submitter};
use crate::tail::{Answer, Step, Tail};
use crate::tls::{ConnectOptions, Connectors, Observed, connectors, observing_connector};
use crate::transparency::SharedLog;
use crate::vault::FileCipher;
use silver_protocol::{
    Body, Content, DeviceCertificate, DeviceRevocation, Envelope, Identity, KeyBundle, Message,
    ProtocolError, Revocation, Sequence, Succession, UserId, now_ms, open_bytes_at, seal_bytes,
    seal_bytes_at, seal_bytes_unsigned,
};
use tokio::sync::mpsc::WeakSender;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use tracing::{debug, info, warn};

pub const DEFAULT_RELAY_URL: &str = "ws://127.0.0.1:7777/ws";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const KEEPALIVE: Duration = Duration::from_secs(30);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// How long to wait before resending the outbox after the relay rate-limits us.
const RATE_LIMIT_RETRY: Duration = Duration::from_secs(5);
/// How often to look a v1 contact up again in case they now publish prekeys.
const UPGRADE_CHECK: Duration = Duration::from_secs(3600);
/// Publishes per connection in answer to a low prekey deposit.
const MAX_REPUBLISH: u32 = 2;
/// What encrypting a downloaded file adds to its size (the magic, the
/// nonce and the tag), for the quota check before the name is claimed.
const FILE_CIPHER_OVERHEAD: u64 = 64;
/// How often addresses made since the anonymous connection came up are
/// subscribed to, together: the relay takes a burst of ten `subscribe`
/// frames and one a second after that.
const SUBSCRIBE_EVERY: Duration = Duration::from_millis(1100);
/// Most addresses read on one anonymous connection: the relay's default
/// cap on subscriptions per connection.
const MAX_SUBSCRIPTIONS: usize = 2000;
/// Twins sealed to device ids for envelopes sealed to addresses, waiting
/// to be queued with them, at most (`Client::queue` takes each at once;
/// only an envelope sealed and then never queued leaves one behind).
const MAX_FALLBACKS: usize = 4096;

/// Things the connection task reports to the front end.
#[derive(Debug)]
pub enum ClientEvent {
    /// Authenticated and our key bundle is published.
    Connected { relay_url: String },
    /// What the relay says it can do, on every connection.
    ///
    /// The list is the relay's own word and it can be different for each
    /// client and each connection. The front end remembers what a host has
    /// offered before ([`Config::note_features`]) and says so when
    /// something goes missing: a relay that stops offering `transparency`
    /// turns off the checking of the keys it serves, and one that stops
    /// offering `anonymous_send` learns which identity sent every message.
    RelayFeatures {
        relay_url: String,
        features: Vec<String>,
    },
    /// Whether messages are going out on the relay's anonymous submission
    /// connection, which hides the sender from it, or on the
    /// authenticated one, which does not. Raised whenever it changes, and
    /// once on every connection.
    AnonymousSubmission { on: bool },
    /// The connection dropped or could not be made; another attempt follows
    /// after `retry_in`.
    Disconnected { reason: String, retry_in: Duration },
    /// A decrypted, signature-verified incoming message.
    Message(Box<Message>),
    /// A forward-secret session with `peer` now exists.
    ///
    /// For one they started, `identity_dh` is the long-term X25519 key
    /// their handshake claimed as their own, and `published` is the key
    /// the relay publishes for them, looked up (through the transparency
    /// check) before this event and the message that came with the
    /// handshake were delivered — `None` when the relay could not be
    /// asked or its answer failed the check. Every session a peer starts
    /// is checked so, whatever is pinned for them; for one a linked
    /// device started, `peer` is the device and `published` the device's
    /// own bundle. Whoever built the handshake
    /// holds the identity key it is signed with, but that is not the same
    /// as it being the key the peer publishes *now*: somebody with a copy
    /// of the identity key can sign a fresh one, and somebody with a copy
    /// of a key the peer has since replaced holds a signature that stays
    /// valid. The front end, which holds the pinned bundle, decides from
    /// the three (`docs/design/dh-rotation.md` section 4.2).
    SessionEstablished {
        peer: UserId,
        initiated_by_us: bool,
        identity_dh: Option<silver_protocol::DhPublic>,
        published: Option<Box<KeyBundle>>,
    },
    /// An envelope opened at the sealed-sender layer but its body could
    /// not be read, usually because one side lost its session state.
    ///
    /// `hint` is the sender the envelope *claims*, and for a v4 or v5 body
    /// that claim is not authenticated by anything: the failure can be
    /// `UnknownSession`, which needs no keys at all, so anybody — a
    /// stranger, an id the user blocked, the relay itself — can put a
    /// contact's id there. It is a hint for the log and nothing more; a
    /// front end must not render it as that contact, or it becomes a way
    /// to write in someone else's name and past `/block`.
    Undecryptable {
        hint: Option<UserId>,
        id: String,
        reason: String,
    },
    /// A peer's identity was revoked: a valid revocation statement arrived
    /// (from a lookup, or pushed inside a message). The front end checks it
    /// against the key it has pinned and, if it matches, retires the contact.
    PeerRevoked {
        revocation: silver_protocol::Revocation,
    },
    /// A peer moved to a new identity: a valid, cross-signed succession
    /// arrived. The front end checks it against the pinned old key and, if
    /// it matches, re-pins the contact to the new identity.
    PeerSucceeded {
        succession: silver_protocol::Succession,
    },
    /// The relay accepted the envelope with this id.
    Sent { id: String },
    /// The relay refused the envelope with this id for good (for example the
    /// recipient's mailbox is full); it has been dropped from the outbox.
    Rejected { id: String, reason: String },
    /// A non-fatal problem worth surfacing (undecryptable envelope, relay error).
    Error(String),
    /// The relay's transparency log, checked: what it showed us, what a
    /// contact saw, or the log itself, does not add up — or does, on first
    /// sync. See [`TransparencyEvent`].
    Transparency(TransparencyEvent),
    /// A group body (`docs/PROTOCOL.md` section 13) arrived, for the
    /// groups engine ([`crate::groups::Groups::receive`]). `from` is the
    /// sealed layer's sender hint, which nothing at this layer
    /// authenticates; the engine takes the sender from MLS.
    Group {
        from: UserId,
        id: String,
        body: Box<GroupBody>,
    },
    /// Items from a group mailbox this client reads (`docs/PROTOCOL.md`
    /// section 13.11), read as a member at `epoch`, in the order the
    /// relay filed them; for [`crate::groups::Groups::open_item`].
    /// `stands` is the epoch the group's sequencer stands at.
    GroupItems {
        group: GroupId,
        epoch: u64,
        items: Vec<GroupItem>,
        stands: u64,
    },
    /// The relay will not let this client read `group`'s mailbox as a
    /// member at `epoch`: with `NotFound`, it holds no capability for that
    /// epoch, which a member can fill in (`GroupCreate`'s `mailbox`).
    /// The mailbox is not read again until it is asked for afresh.
    GroupFetchRefused {
        group: GroupId,
        epoch: u64,
        code: ErrorCode,
        message: String,
    },
    /// One of this account's own devices said something (`docs/PROTOCOL.md`
    /// section 14): a copy of what it sent or received, what it showed, a
    /// change to the contact list, or the device list. Raised only for a
    /// device of this account; a `sync` from anyone else is dropped. The
    /// client applied a device list from the primary itself before
    /// raising it.
    Sync { device: UserId, sync: Box<Sync> },
    /// A provisioning message arrived from `from`. A device that printed a
    /// link opens it with the link's secret; anyone else ignores it.
    Provision {
        from: UserId,
        provision: Box<Provision>,
    },
    /// A valid device revocation reached us, from a lookup or pushed
    /// inside a message. The client dropped its sessions with the device;
    /// the front end drops the device from the contact's list.
    DeviceRevoked { revocation: DeviceRevocation },
    /// The relay refused a copy for `device` as one it does not deliver
    /// to: the device is gone (revoked, or evicted). The client dropped
    /// its sessions with it and fetches `account`'s list afresh before
    /// the next message.
    DeviceGone { account: UserId, device: UserId },
}

/// What a lookup answered (`docs/PROTOCOL.md` section 14): the bundle,
/// the linked devices' bundles the relay attached (each verified as the
/// account's and on its list, revoked ones dropped), and the device
/// revocations it holds (each verified).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lookup {
    pub bundle: Option<KeyBundle>,
    pub device_bundles: Vec<KeyBundle>,
    pub device_revocations: Vec<DeviceRevocation>,
}

/// What the relay said about a key package deposit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyPackageStatus {
    pub remaining: u32,
    pub consumed: Vec<[u8; 32]>,
}

/// What the relay said about an item posted to a group mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PostAnswer {
    /// Filed at this position.
    Posted(u64),
    /// Refused; `epoch` is where the group stands, for `Stale`.
    Refused {
        code: ErrorCode,
        epoch: Option<u64>,
        message: String,
    },
}

/// What the relay's group sequencer answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SequencerAnswer {
    /// Accepted; the entry stands at this epoch.
    Stands(u64),
    /// The entry is at another epoch, this one.
    Stale(u64),
    /// A create for an entry that exists with other values, at this epoch.
    Exists(u64),
    NotFound,
    Forbidden,
    RateLimited,
    Other(String),
}

/// What checking the relay's transparency log turned up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransparencyEvent {
    /// The log was replayed up to `head` and agrees with the relay.
    Synced { head: silver_protocol::LogHead },
    /// A lookup of `who` showed something the log does not bear out; the
    /// answer was refused.
    Lookup { who: UserId, problem: String },
    /// A contact's head (or the relay's own, on `peer: None`) is not on the
    /// chain we replayed: the relay keeps two versions of its log.
    Fork { peer: Option<UserId>, at: u64 },
    /// A contact (or the relay's own claim, on `peer: None`) has the log at
    /// `index`, but the relay will not hand us the entries up to there.
    Withheld { peer: Option<UserId>, index: u64 },
    /// The relay's log is shorter than the one we replayed: it was rewound,
    /// by a restore from an older backup or by design.
    Rewound { from: u64, to: u64 },
}

/// Ids of envelopes the relay has not accepted yet, shared with the front end.
type PendingIds = Arc<Mutex<Vec<String>>>;

fn sync_pending(pending: &PendingIds, outbox: &Outbox) {
    *pending.lock().unwrap_or_else(|e| e.into_inner()) = outbox.ids();
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("not connected to relay")]
    NotConnected,
    #[error("relay error: {0}")]
    Relay(String),
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("{0}")]
    Session(#[from] SessionError),
    #[error("they have not published a key yet (they need to run Silver Messenger once)")]
    NoKey,
    #[error("{0}")]
    File(String),
    #[error("file transfer failed: {0}")]
    Blob(String),
    #[error("timed out waiting for relay")]
    Timeout,
    #[error("client task has stopped")]
    Stopped,
    /// What the relay showed does not agree with its transparency log; the
    /// answer was refused. See [`ClientEvent::Transparency`].
    #[error("refused: {0}")]
    Transparency(String),
    /// The recipient's bundle carries no prekeys, so the only body that
    /// would reach them is a v1 one: no forward secrecy, no deniability,
    /// readable ever after by whoever holds their long-term key. Either
    /// their client predates prekeys, or a relay took the prekeys out of
    /// the bundle it served.
    #[error(
        "{0} publishes no forward-secrecy keys, so nothing can be sent to them that stays \
         unreadable if their key is taken later; ask them to update their client, and /refresh"
    )]
    NoForwardSecrecy(silver_protocol::UserId),
}

enum Command {
    Send {
        envelope: Envelope,
        /// Set when the envelope is one of several that carry one message
        /// (section 14): the message is reported sent once every one of
        /// them is.
        copy: Option<Copy>,
        /// For an envelope sealed to a contact's mailbox address: the same
        /// message sealed to their device id, sent instead should the
        /// relay say the address is gone.
        fallback: Option<Box<Envelope>>,
        reply: oneshot::Sender<Result<(), ClientError>>,
    },
    /// The address book has addresses to make or delete: ask the relay
    /// now if the anonymous connection is up (it is asked on every
    /// connection anyway).
    Addresses,
    Lookup {
        user_id: UserId,
        reply: oneshot::Sender<Result<Lookup, ClientError>>,
    },
    /// Tell the relay one of this account's devices is revoked; answered
    /// once the relay has stored it.
    RevokeDevice {
        revocation: DeviceRevocation,
        reply: oneshot::Sender<Result<(), ClientError>>,
    },
    /// Publish our bundle again: the device list changed, or this device
    /// was linked. Answered, when asked, once the relay has taken it.
    Republish {
        reply: Option<oneshot::Sender<Result<(), ClientError>>>,
    },
    /// Put every chunk of an encrypted file on the relay.
    Upload {
        blob: String,
        chunks: Vec<Vec<u8>>,
        progress: Option<mpsc::Sender<Progress>>,
        reply: oneshot::Sender<Result<(), ClientError>>,
    },
    /// Fetch every chunk of an encrypted file from the relay.
    Download {
        blob: String,
        total: u32,
        progress: Option<mpsc::Sender<Progress>>,
        reply: oneshot::Sender<Result<Vec<Vec<u8>>, ClientError>>,
    },
    /// Tell the relay this identity is dead, or has moved. Fire and forget:
    /// the statement authenticates itself, and contacts also learn from the
    /// statement pushed into their mailbox and from their next lookup.
    Revoke {
        revocation: silver_protocol::Revocation,
    },
    Succeed {
        succession: silver_protocol::Succession,
    },
    /// Replace our key package deposit at the relay.
    KeyPackages {
        packages: Vec<KeyPackageDeposit>,
        last_resort: Option<KeyPackageDeposit>,
        reply: oneshot::Sender<Result<KeyPackageStatus, ClientError>>,
    },
    /// Ask for one of `user_id`'s key packages.
    KeyPackage {
        user_id: UserId,
        reply: oneshot::Sender<Result<Option<(KeyPackageDeposit, bool)>, ClientError>>,
    },
    /// A peer's transparency log head, from a message the front end
    /// decrypted itself.
    PeerHead {
        peer: UserId,
        head: silver_protocol::LogHead,
    },
    /// A `GroupCreate` or `GroupCommit`, on the anonymous connection when
    /// it is up.
    Sequencer {
        group: GroupId,
        frame: Box<ClientFrame>,
        reply: oneshot::Sender<Result<(SequencerAnswer, Option<u64>), ClientError>>,
    },
    /// A `GroupPost`, on the anonymous connection when it is up.
    GroupPost {
        post: Box<Post>,
        reply: oneshot::Sender<Result<PostAnswer, ClientError>>,
    },
    /// Read a group mailbox from now on, at this epoch; replaces what it
    /// was read as before. Kept across connections.
    GroupWatch {
        watch: MailboxWatch,
    },
    /// Stop reading a group mailbox (on the next connection).
    GroupUnwatch {
        group: GroupId,
    },
    Shutdown,
}

/// How far a file transfer has got, in chunks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub done: u32,
    pub total: u32,
}

/// Chunks in flight per upload before waiting for acknowledgements.
const UPLOAD_WINDOW: usize = 4;
/// Longest a file transfer may take before it is given up.
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(15 * 60);

struct Upload {
    chunks: Vec<Vec<u8>>,
    /// Chunks handed to the transport so far.
    sent: usize,
    acked: usize,
    progress: Option<mpsc::Sender<Progress>>,
    reply: oneshot::Sender<Result<(), ClientError>>,
}

struct Download {
    chunks: Vec<Option<Vec<u8>>>,
    received: usize,
    /// The request has not gone out yet (the anonymous connection was not
    /// ready); sent on `Ready`.
    requested: bool,
    progress: Option<mpsc::Sender<Progress>>,
    reply: oneshot::Sender<Result<Vec<Vec<u8>>, ClientError>>,
}

/// File transfers in progress. They outlive one connection: a transfer
/// asked for while disconnected, or before the relay has taken our bundle,
/// waits, and one cut off by a disconnect carries on over the next
/// connection.
#[derive(Default)]
struct Transfers {
    uploads: HashMap<String, Upload>,
    downloads: HashMap<String, Download>,
}

impl Transfers {
    fn queue_upload(
        &mut self,
        blob: String,
        chunks: Vec<Vec<u8>>,
        progress: Option<mpsc::Sender<Progress>>,
        reply: oneshot::Sender<Result<(), ClientError>>,
    ) {
        self.uploads.insert(
            blob,
            Upload {
                chunks,
                sent: 0,
                acked: 0,
                progress,
                reply,
            },
        );
    }

    fn queue_download(
        &mut self,
        blob: String,
        total: u32,
        progress: Option<mpsc::Sender<Progress>>,
        reply: oneshot::Sender<Result<Vec<Vec<u8>>, ClientError>>,
    ) {
        self.downloads.insert(
            blob,
            Download {
                chunks: vec![None; total as usize],
                received: 0,
                requested: false,
                progress,
                reply,
            },
        );
    }
}

fn report(progress: &Option<mpsc::Sender<Progress>>, done: usize, total: usize) {
    if let Some(tx) = progress {
        let _ = tx.try_send(Progress {
            done: done as u32,
            total: total as u32,
        });
    }
}

/// What [`Client::send_message`] did.
#[derive(Debug)]
pub struct Delivery {
    /// The envelope to the recipient's primary, whose id is the message's.
    pub envelope: Envelope,
    /// The bundle the message was sealed for; pin it.
    pub bundle: KeyBundle,
    /// The relay served a different long-term key than the pinned one.
    pub key_changed: bool,
    pub forward_secret: bool,
    /// The copies for the recipient's other devices and for this account's
    /// own (section 14). [`ClientEvent::Sent`] for the message comes once
    /// the relay has taken every one of them, under `envelope`'s id.
    pub copies: Vec<Envelope>,
}

/// One envelope's place in a message sent to several devices.
#[derive(Clone, Debug)]
struct Copy {
    /// The message's id: the id of the envelope to the recipient's primary.
    message: String,
    /// Whose device this copy is for.
    account: UserId,
    device: UserId,
    /// This is the envelope to the recipient's primary, the message itself.
    primary: bool,
}

#[derive(Default)]
struct FanOut {
    pending: HashSet<String>,
    failed: bool,
}

/// Messages sent to several devices, until the relay has answered for
/// every envelope of each.
#[derive(Default)]
struct FanOuts {
    copies: HashMap<String, Copy>,
    messages: HashMap<String, FanOut>,
}

/// What settling one envelope means for its message.
enum Settled {
    /// The envelope was a message of its own.
    Alone,
    /// Others of the same message are still pending.
    Waiting,
    /// The last envelope of the message: it went through.
    Message(String),
    /// The last envelope of a message whose own envelope was refused,
    /// which was reported then.
    Failed,
}

impl FanOuts {
    fn register(&mut self, envelope_id: String, copy: Copy) {
        self.messages
            .entry(copy.message.clone())
            .or_default()
            .pending
            .insert(envelope_id.clone());
        self.copies.insert(envelope_id, copy);
    }

    fn copy(&self, envelope_id: &str) -> Option<&Copy> {
        self.copies.get(envelope_id)
    }

    fn fail(&mut self, message: &str) {
        if let Some(fanout) = self.messages.get_mut(message) {
            fanout.failed = true;
        }
    }

    /// The relay answered for `envelope_id`, one way or the other.
    fn done(&mut self, envelope_id: &str) -> Settled {
        let Some(copy) = self.copies.remove(envelope_id) else {
            return Settled::Alone;
        };
        let Some(fanout) = self.messages.get_mut(&copy.message) else {
            return Settled::Alone;
        };
        fanout.pending.remove(envelope_id);
        if !fanout.pending.is_empty() {
            return Settled::Waiting;
        }
        let failed = fanout.failed;
        self.messages.remove(&copy.message);
        if failed {
            Settled::Failed
        } else {
            Settled::Message(copy.message)
        }
    }
}

/// Cheap-to-clone handle to the connection task.
#[derive(Clone)]
pub struct Client {
    identity: Arc<Identity>,
    cmd_tx: mpsc::Sender<Command>,
    ev_tx: mpsc::Sender<ClientEvent>,
    pending: PendingIds,
    sessions: Option<SharedSessions>,
    /// When each v1 contact was last checked for an upgrade to prekeys.
    upgrade_checks: Arc<Mutex<HashMap<UserId, Instant>>>,
    /// Features the relay advertised on the last handshake.
    relay_features: Arc<Mutex<Vec<String>>>,
    /// The relay's transparency log as replayed, when one is kept.
    log: Option<SharedLog>,
    /// Whether to advertise cover traffic (see [`crate::cover`]).
    cover: Arc<AtomicBool>,
    /// Whether the bundle advertises `groups`.
    groups: Arc<AtomicBool>,
    /// This device's view of its account's devices, when it keeps one.
    devices: Option<SharedDevices>,
    /// What this client has learned of devices: other people's and this
    /// account's own.
    known: Known,
    /// The device each contact last wrote from, which cover traffic goes to.
    last_device: LastDevice,
    /// The Diffie–Hellman key pinned for each contact, kept in step with
    /// the front end's contacts so the receive path can tell a key it
    /// already trusts from one it does not
    /// (`docs/design/dh-rotation.md` section 4.2).
    contact_keys: Option<SharedContactKeys>,
    /// The mailbox addresses this device made and was given, when it
    /// keeps them (`docs/PROTOCOL.md` section 7.6).
    addresses: Option<SharedAddresses>,
    /// Whether this client reads addresses at all: it keeps a book and
    /// is not kept off the anonymous connection.
    reads_addresses: bool,
    /// Twins of envelopes sealed to addresses, by envelope id, until
    /// they are queued together.
    fallbacks: Fallbacks,
    /// How a pairing by short code reaches the relay.
    pairing: Arc<crate::pairing::Route>,
}

type Fallbacks = Arc<Mutex<HashMap<String, Envelope>>>;
type DeviceBundles = Arc<Mutex<HashMap<UserId, KeyBundle>>>;
type DeviceChecks = Arc<Mutex<HashMap<UserId, Instant>>>;
type LastDevice = Arc<Mutex<HashMap<UserId, UserId>>>;

/// Devices known as some account's, at most: one entry per device of
/// every account looked up, which a stranger can make the client do.
const MAX_KNOWN_DEVICES: usize = 4096;

/// What this client has learned of devices, shared by every handle and
/// the connection task.
#[derive(Clone)]
struct Known {
    /// Bundles of other people's linked devices and of this account's
    /// own, as last looked up, for sealing copies to them. Each is on
    /// its account's list as last seen.
    bundles: DeviceBundles,
    /// When each contact's device list was last fetched, so it is
    /// refreshed at most once an hour by itself.
    checks: DeviceChecks,
    /// Which account each device was last seen listed by, kept when its
    /// bundle is dropped: a revocation of a device that is no longer on
    /// the list, and no longer has a bundle, is still about a device this
    /// client knew as the account's (`docs/PROTOCOL.md` section 14.2).
    accounts: Arc<Mutex<HashMap<UserId, UserId>>>,
    /// Device revocations seen and placed, as (account, device), for a
    /// client that keeps no session store; one that does keeps them
    /// there, where they outlast a restart.
    revoked: Arc<Mutex<HashSet<(UserId, UserId)>>>,
    sessions: Option<SharedSessions>,
    /// The mailbox addresses, whose for a device that is revoked or gone
    /// go with it.
    addresses: Option<SharedAddresses>,
}

impl Known {
    fn new(sessions: Option<SharedSessions>, addresses: Option<SharedAddresses>) -> Self {
        Self {
            bundles: Arc::new(Mutex::new(HashMap::new())),
            checks: Arc::new(Mutex::new(HashMap::new())),
            accounts: Arc::new(Mutex::new(HashMap::new())),
            revoked: Arc::new(Mutex::new(HashSet::new())),
            sessions,
            addresses,
        }
    }

    /// `device` is revoked or gone: the address made for it is deleted on
    /// the relay (on the next anonymous connection, which asks for every
    /// deletion pending), and the one it gave is forgotten.
    fn drop_addresses(&self, device: &UserId) {
        if let Some(book) = &self.addresses {
            lock(book).drop_device(device);
        }
    }

    /// Whether `account` is known to have revoked `device`.
    fn is_revoked(&self, account: &UserId, device: &UserId) -> bool {
        lock(&self.revoked).contains(&(*account, *device))
            || self
                .sessions
                .as_ref()
                .is_some_and(|s| lock(s).is_revoked_device(account, device))
    }

    /// Remember that `account` revoked `device`, which the caller has
    /// placed, and drop what this client holds for the device.
    fn note_revoked(&self, account: UserId, device: UserId) {
        lock(&self.revoked).insert((account, device));
        if let Some(sessions) = &self.sessions
            && let Err(e) = lock(sessions).note_revoked_device(account, device)
        {
            warn!("could not record a revoked device: {e:#}");
        }
        lock(&self.bundles).remove(&device);
        self.drop_addresses(&device);
    }

    /// The account `device` is known as one of, if any.
    fn account_of(&self, device: &UserId) -> Option<UserId> {
        if let Some(account) = lock(&self.accounts).get(device) {
            return Some(*account);
        }
        lock(&self.bundles)
            .get(device)
            .and_then(|b| b.account().copied())
    }

    fn learn(&self, device: UserId, account: UserId) {
        let mut accounts = lock(&self.accounts);
        if accounts.len() < MAX_KNOWN_DEVICES || accounts.contains_key(&device) {
            accounts.insert(device, account);
        }
    }

    /// Take in what a lookup of `user_id` answered, as the transparency
    /// tail settled it (`tail::settle`): the account's list, the bundles
    /// of the devices on it, and the revocations of devices this client
    /// knows as the account's, which are remembered. Returns those
    /// revocations, for the front end to hear of.
    fn absorb(&self, user_id: UserId, lookup: &Lookup) -> Vec<DeviceRevocation> {
        let claims = lookup.bundle.as_ref().and_then(|b| b.account().copied());
        let listed: Vec<UserId> = lookup
            .bundle
            .as_ref()
            .filter(|b| b.device_of.is_none())
            .map(|b| b.devices.iter().map(|d| d.device).collect())
            .unwrap_or_default();
        // Placed before anything is learned from this answer, so the
        // test is what was known, and what this answer itself lists.
        let placed: Vec<DeviceRevocation> = lookup
            .device_revocations
            .iter()
            .filter(|r| {
                self.account_of(&r.device) == Some(r.account)
                    || (r.account == user_id && listed.contains(&r.device))
                    || (r.device == user_id && claims == Some(r.account))
            })
            .cloned()
            .collect();
        if lookup
            .bundle
            .as_ref()
            .is_some_and(|b| b.device_of.is_none())
        {
            for device in &listed {
                self.learn(*device, user_id);
            }
            // A device that has left the list is no longer one to seal
            // copies to, revoked or not.
            lock(&self.bundles)
                .retain(|device, b| b.account() != Some(&user_id) || listed.contains(device));
        }
        {
            let mut cache = lock(&self.bundles);
            for bundle in &lookup.device_bundles {
                cache.insert(bundle.user_id, bundle.clone());
            }
        }
        for bundle in &lookup.device_bundles {
            self.learn(bundle.user_id, user_id);
        }
        for revocation in &placed {
            self.note_revoked(revocation.account, revocation.device);
        }
        lock(&self.checks).insert(user_id, Instant::now());
        placed
    }
}

/// How often a contact's device list is fetched again without a reason.
const DEVICE_LIST_REFRESH: Duration = Duration::from_secs(3600);

/// A [`Client`] handle that does not keep the connection task alive: the
/// task holds one, to pass what a contact on an older client sent to this
/// account's other devices.
#[derive(Clone)]
struct WeakClient {
    cmd_tx: WeakSender<Command>,
    client: Client,
}

impl WeakClient {
    fn upgrade(&self) -> Option<Client> {
        let cmd_tx = self.cmd_tx.upgrade()?;
        Some(Client {
            cmd_tx,
            ..self.client.clone()
        })
    }
}

fn lock<T>(shared: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

/// Whether a freshly served bundle has dropped the forward-secrecy keys the
/// bundle already known for that contact carries. Prekeys are optional, so
/// both bundles carry a good signature either way and only the comparison
/// tells them apart. Losing them is a downgrade to a v1 body, which
/// [`Client::seal_for`] refuses, so it is worth saying out loud.
fn prekeys_vanished(pinned: Option<&KeyBundle>, fresh: Option<&KeyBundle>) -> bool {
    match (pinned, fresh) {
        (Some(pinned), Some(fresh)) => pinned.supports_sessions() && !fresh.supports_sessions(),
        _ => false,
    }
}

impl Client {
    /// Start the connection task. Events arrive on the returned receiver.
    /// Fails only if the options cannot be applied (an unreadable CA file,
    /// a corrupt outbox file); connection problems are reported as events.
    pub fn spawn(
        relay_url: String,
        identity: Arc<Identity>,
        options: ConnectOptions,
    ) -> anyhow::Result<(Self, mpsc::Receiver<ClientEvent>)> {
        let connectors = connectors(&options)?;
        let proxy = options.proxy.as_deref().map(Proxy::parse).transpose()?;
        let outbox = Outbox::load(options.outbox_store.clone())?;
        let pending: PendingIds = Arc::new(Mutex::new(outbox.ids()));
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let (ev_tx, ev_rx) = mpsc::channel(256);
        let relay_features = Arc::new(Mutex::new(Vec::new()));
        let groups = Arc::new(AtomicBool::new(options.groups));
        let client = Self {
            identity: identity.clone(),
            cmd_tx: cmd_tx.clone(),
            ev_tx: ev_tx.clone(),
            pending: pending.clone(),
            sessions: options.sessions.clone(),
            upgrade_checks: Arc::new(Mutex::new(HashMap::new())),
            relay_features: relay_features.clone(),
            log: options.transparency.clone(),
            cover: Arc::new(AtomicBool::new(false)),
            groups: groups.clone(),
            devices: options.devices.clone(),
            known: Known::new(options.sessions.clone(), options.addresses.clone()),
            last_device: Arc::new(Mutex::new(HashMap::new())),
            contact_keys: options.contact_keys.clone(),
            addresses: options.addresses.clone(),
            reads_addresses: options.addresses.is_some() && !options.submit_authenticated,
            fallbacks: Arc::new(Mutex::new(HashMap::new())),
            pairing: Arc::new(crate::pairing::Route {
                relay_url: relay_url.clone(),
                connector: connectors.anonymous.clone(),
                proxy: proxy.clone(),
            }),
        };
        // The task's handle must not keep the task alive: a front end that
        // drops every handle ends it.
        let handle = WeakClient {
            cmd_tx: cmd_tx.downgrade(),
            client: client.clone(),
        };
        drop(cmd_tx);
        tokio::spawn(run(
            Setup {
                relay_url,
                identity,
                connectors,
                proxy,
                invite_token: options.invite_token.clone(),
                sessions: options.sessions,
                submit_authenticated: options.submit_authenticated,
                require_anonymous: options.require_anonymous,
                allow_unbound_login: options.allow_unbound_login,
                relay_features,
                log: options.transparency,
                groups,
                devices: options.devices,
                known: client.known.clone(),
                last_device: client.last_device.clone(),
                contact_keys: options.contact_keys,
                addresses: options.addresses.filter(|_| !options.submit_authenticated),
                handle,
            },
            outbox,
            pending,
            cmd_rx,
            ev_tx,
        ));
        Ok((client, ev_rx))
    }

    /// Whether the relay pairs by short code (`docs/PROTOCOL.md` section
    /// 7.7), as it said on the last login.
    pub fn can_pair(&self) -> bool {
        lock(&self.relay_features)
            .iter()
            .any(|f| f == silver_protocol::wire::feature::PAIRING)
    }

    /// Start pairing by short code on a connection of its own: open a
    /// nameplate and show a code, or join with one. `offer` is what this
    /// side tells the other once the code matched; it is signed with this
    /// device's key. Events arrive on the receiver, which ends the
    /// pairing when dropped.
    pub fn pair(
        &self,
        start: crate::pairing::PairStart,
        offer: silver_protocol::pairing::Offer,
    ) -> mpsc::Receiver<crate::pairing::PairEvent> {
        crate::pairing::spawn((*self.pairing).clone(), self.identity.clone(), start, offer)
    }

    /// This device's view of its account's devices, when it keeps one.
    pub fn devices(&self) -> Option<&SharedDevices> {
        self.devices.as_ref()
    }

    /// Advertise (or stop advertising) the `groups` bundle capability from
    /// the next publish on.
    pub fn set_groups(&self, on: bool) {
        self.groups.store(on, Ordering::Relaxed);
    }

    /// Queue an already sealed envelope for the relay, as
    /// [`Client::send_text`] does with the ones it seals. Resolves once it
    /// is in the outbox.
    pub async fn submit_envelope(&self, envelope: Envelope) -> Result<(), ClientError> {
        self.queue(envelope, None).await
    }

    /// Queue an envelope, as one of a message's several when `copy` says so.
    async fn queue(&self, envelope: Envelope, copy: Option<Copy>) -> Result<(), ClientError> {
        let fallback = lock(&self.fallbacks).remove(&envelope.id).map(Box::new);
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Send {
                envelope,
                copy,
                fallback,
                reply: tx,
            })
            .await
            .map_err(|_| ClientError::Stopped)?;
        rx.await.map_err(|_| ClientError::Stopped)?
    }

    /// Publish this device's bundle again, as it now stands, and wait for
    /// the relay to take it.
    pub async fn republish(&self) -> Result<(), ClientError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Republish { reply: Some(tx) })
            .await
            .map_err(|_| ClientError::Stopped)?;
        tokio::time::timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::NotConnected)?
    }

    /// Put already encrypted chunks on the relay under `blob`.
    pub async fn upload_chunks(
        &self,
        blob: String,
        chunks: Vec<Vec<u8>>,
    ) -> Result<(), ClientError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Upload {
                blob,
                chunks,
                progress: None,
                reply: tx,
            })
            .await
            .map_err(|_| ClientError::Stopped)?;
        tokio::time::timeout(TRANSFER_TIMEOUT, rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::NotConnected)?
    }

    /// Fetch the `total` chunks of `blob` from the relay, still encrypted.
    pub async fn download_chunks(
        &self,
        blob: String,
        total: u32,
    ) -> Result<Vec<Vec<u8>>, ClientError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Download {
                blob,
                total,
                progress: None,
                reply: tx,
            })
            .await
            .map_err(|_| ClientError::Stopped)?;
        tokio::time::timeout(TRANSFER_TIMEOUT, rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::NotConnected)?
    }

    /// Replace our key package deposit at the relay; what it holds after.
    pub async fn deposit_key_packages(
        &self,
        packages: Vec<KeyPackageDeposit>,
        last_resort: Option<KeyPackageDeposit>,
    ) -> Result<KeyPackageStatus, ClientError> {
        if !self.relay_supports(feature::GROUPS) {
            return Err(ClientError::Relay("the relay does not serve groups".into()));
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::KeyPackages {
                packages,
                last_resort,
                reply: tx,
            })
            .await
            .map_err(|_| ClientError::Stopped)?;
        tokio::time::timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::NotConnected)?
    }

    /// One of `user_id`'s key packages from the relay, and whether it is
    /// the last-resort one; `None` when they have none on deposit. The
    /// bytes are verified by the groups engine, not here.
    pub async fn key_package_for(
        &self,
        user_id: UserId,
    ) -> Result<Option<(KeyPackageDeposit, bool)>, ClientError> {
        if !self.relay_supports(feature::GROUPS) {
            return Err(ClientError::Relay("the relay does not serve groups".into()));
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::KeyPackage { user_id, reply: tx })
            .await
            .map_err(|_| ClientError::Stopped)?;
        tokio::time::timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::NotConnected)?
    }

    /// Whether the relay keeps group mailboxes (`docs/PROTOCOL.md`
    /// section 13.11).
    pub fn relay_keeps_group_mailboxes(&self) -> bool {
        self.relay_supports(feature::GROUP_MAILBOX)
    }

    /// Register a group with the relay's sequencer, or fill in the group
    /// mailbox capability of the epoch it stands at.
    pub async fn group_create(
        &self,
        created: crate::groups::Created,
    ) -> Result<SequencerAnswer, ClientError> {
        let mailbox = created
            .mailbox
            .filter(|_| self.relay_keeps_group_mailboxes());
        self.sequencer(
            created.group,
            ClientFrame::GroupCreate {
                group: created.group,
                epoch: created.epoch,
                next: created.next,
                mailbox,
            },
        )
        .await
        .map(|(answer, _)| answer)
    }

    /// Ask the relay's sequencer to move a group on for a staged commit.
    pub async fn group_commit(
        &self,
        staged: crate::groups::Staged,
    ) -> Result<SequencerAnswer, ClientError> {
        self.group_commit_with(staged, None)
            .await
            .map(|(answer, _)| answer)
    }

    /// [`Client::group_commit`] with the commit as an item of the group
    /// mailbox, `item` ([`crate::groups::Groups::take_staged_item`]), for
    /// the relay to append as it moves the sequencer on. The position it
    /// was filed at comes back with the answer; none when the relay did
    /// not append it, and the members who read the mailbox then need
    /// their envelopes.
    pub async fn group_commit_with(
        &self,
        staged: crate::groups::Staged,
        item: Option<Vec<u8>>,
    ) -> Result<(SequencerAnswer, Option<u64>), ClientError> {
        let keeps = self.relay_keeps_group_mailboxes();
        self.sequencer(
            staged.group,
            ClientFrame::GroupCommit {
                group: staged.group,
                epoch: staged.epoch,
                token: staged.token,
                next: staged.next,
                mailbox: staged.mailbox.filter(|_| keeps),
                data: item.filter(|_| keeps),
            },
        )
        .await
    }

    /// Post an item to a group mailbox.
    pub async fn group_post(&self, post: Post) -> Result<PostAnswer, ClientError> {
        if !self.relay_keeps_group_mailboxes() {
            return Err(ClientError::Relay(
                "the relay keeps no group mailboxes".into(),
            ));
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::GroupPost {
                post: Box::new(post),
                reply: tx,
            })
            .await
            .map_err(|_| ClientError::Stopped)?;
        tokio::time::timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::NotConnected)?
    }

    /// Read a group mailbox from now on, as a member at `watch.epoch`,
    /// from after `watch.since` (or wherever this connection has read up
    /// to, if further); what arrives comes as [`ClientEvent::GroupItems`].
    /// Asked for again on every connection until
    /// [`Client::group_unwatch`].
    pub async fn group_watch(&self, watch: MailboxWatch) -> Result<(), ClientError> {
        self.cmd_tx
            .send(Command::GroupWatch { watch })
            .await
            .map_err(|_| ClientError::Stopped)
    }

    /// Stop reading a group mailbox. The relay keeps sending what arrives
    /// there until the connection that asked for it ends.
    pub async fn group_unwatch(&self, group: GroupId) -> Result<(), ClientError> {
        self.cmd_tx
            .send(Command::GroupUnwatch { group })
            .await
            .map_err(|_| ClientError::Stopped)
    }

    async fn sequencer(
        &self,
        group: GroupId,
        frame: ClientFrame,
    ) -> Result<(SequencerAnswer, Option<u64>), ClientError> {
        if !self.relay_supports(feature::GROUPS) {
            return Err(ClientError::Relay("the relay does not serve groups".into()));
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Sequencer {
                group,
                frame: Box::new(frame),
                reply: tx,
            })
            .await
            .map_err(|_| ClientError::Stopped)?;
        tokio::time::timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::NotConnected)?
    }

    /// Advertise cover traffic in every body from now on (or stop). The
    /// front end sets this from the user's setting; the sending of cover
    /// itself is the front end's job (see [`crate::cover`]).
    pub fn set_cover(&self, on: bool) {
        self.cover.store(on, Ordering::Relaxed);
    }

    /// The capabilities every body advertises: [`CAPABILITIES`], plus
    /// `cover` while cover traffic is on and `devices` when this client
    /// keeps a device state and so seals to every device it knows.
    pub fn capabilities(&self) -> Vec<&'static str> {
        let mut caps = CAPABILITIES.to_vec();
        if self.cover.load(Ordering::Relaxed) {
            caps.push(capability::COVER);
        }
        if self.devices.is_some() {
            caps.push(capability::DEVICES);
        }
        if self.addresses_usable() {
            caps.push(capability::ADDRESSES);
        }
        caps
    }

    /// Whether mailbox addresses are in use: this client keeps a book and
    /// reads them on the anonymous connection, and the relay keeps them
    /// and takes anonymous connections.
    fn addresses_usable(&self) -> bool {
        self.addresses.is_some()
            && self.reads_addresses
            && self.relay_supports(feature::ADDRESSES)
            && self.relay_supports(feature::ANONYMOUS_SEND)
    }

    /// The address `device` gave this one, to seal to in place of its
    /// id, while addresses are in use.
    fn address_of(&self, device: &UserId) -> Option<UserId> {
        if !self.addresses_usable() {
            return None;
        }
        lock(self.addresses.as_ref()?).theirs(device)
    }

    /// Stop using mailbox addresses with `account`, as a block does: the
    /// addresses this device made for its devices are deleted on the
    /// relay, so what they send there is refused, and those its devices
    /// gave are forgotten. Persisted at once; the relay is asked now if
    /// the anonymous connection is up, and on every connection until it
    /// has confirmed.
    pub fn drop_addresses_for(&self, account: &UserId) {
        let Some(book) = &self.addresses else {
            return;
        };
        if !lock(book).drop_account(account).is_empty() {
            let _ = self.cmd_tx.try_send(Command::Addresses);
        }
    }

    /// Give `device`, a device of the contact `account` that understands
    /// addresses, an address of its own: make one if there is none yet
    /// (it is announced once the relay has it), or announce the one there
    /// is when `again` (they asked) or when no address of theirs is held
    /// and they were not asked for one today.
    async fn offer_address(&self, account: UserId, device: UserId, again: bool) {
        let Some(book) = &self.addresses else {
            return;
        };
        if !self.addresses_usable() {
            return;
        }
        let now = now_ms();
        let (made, announce) = {
            let mut book = lock(book);
            match book.mine_for(&device).map(|m| (m.addr, m.state)) {
                None => (book.begin(device, account, now).is_some(), None),
                Some((_, AddressState::Creating)) => (false, None),
                Some((addr, _)) => {
                    let ask = book.should_ask(&device, now);
                    if ask {
                        book.note_asked(device, now);
                    }
                    (false, (again || ask).then_some((addr, ask)))
                }
            }
        };
        if made {
            let _ = self.cmd_tx.send(Command::Addresses).await;
        }
        if let Some((addr, ask)) = announce {
            self.announce_address(account, device, addr, ask).await;
        }
    }

    /// An address this device made is on the relay now: tell the device
    /// it is for, asking for theirs if none is held.
    async fn address_made(&self, mine: Mine) {
        let Some(book) = &self.addresses else {
            return;
        };
        let ask = {
            let mut book = lock(book);
            let now = now_ms();
            let ask = book.should_ask(&mine.device, now);
            if ask {
                book.note_asked(mine.device, now);
            }
            ask
        };
        self.announce_address(mine.account, mine.device, mine.addr, ask)
            .await;
    }

    /// Send `device` of `account` the address `addr` (section 4.8),
    /// sealed to the key this client trusts for it: the account's pinned
    /// key for its primary, and for a linked device a bundle its account
    /// certifies. A relay that served another key would otherwise learn
    /// whose the address is, which is the one thing it is not to know.
    async fn announce_address(&self, account: UserId, device: UserId, addr: UserId, ask: bool) {
        let bundle = if device == account {
            match self.lookup(account).await {
                Ok(Some(bundle)) => {
                    let pinned = self
                        .contact_keys
                        .as_ref()
                        .and_then(|keys| lock(keys).get(&account).copied());
                    if pinned != Some(bundle.dh_public) {
                        debug!(
                            "the key served for {}… is not the one pinned; no address sent",
                            account.short()
                        );
                        return;
                    }
                    bundle
                }
                Ok(None) => return,
                Err(e) => {
                    debug!("looking a contact up to send an address: {e}");
                    return;
                }
            }
        } else {
            match self
                .device_bundle_for(&device, &account, &Lookup::default())
                .await
            {
                Some(bundle) => bundle,
                None => return,
            }
        };
        let content = Content::Address { addr, ask };
        if let Err(e) = self
            .send_content_sequenced(&bundle, content, Sequence::default())
            .await
        {
            debug!("sending a mailbox address: {e}");
        }
    }

    /// Whether the relay advertised a feature (see
    /// [`silver_protocol::wire::feature`]) on the last handshake.
    pub fn relay_supports(&self, feature: &str) -> bool {
        self.relay_features
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|f| f == feature)
    }

    /// The relay's transparency log as this client last verified it, to
    /// carry inside every message for the recipient to compare; nothing
    /// until the log has been replayed once, or when no log is kept.
    pub fn gossip_head(&self) -> Option<silver_protocol::LogHead> {
        let log = self.log.as_ref()?;
        if !self.relay_supports(feature::TRANSPARENCY) {
            return None;
        }
        let head = log.lock().unwrap_or_else(|e| e.into_inner()).head();
        (head.index > 0).then_some(head)
    }

    /// The relay's transparency log as this client has replayed it, if it
    /// keeps one.
    pub fn transparency(&self) -> Option<&SharedLog> {
        self.log.as_ref()
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The identity, shared.
    pub fn identity_arc(&self) -> Arc<Identity> {
        self.identity.clone()
    }

    /// A transparency log head a peer carried inside a message the front
    /// end decrypted itself (a group message), to compare with our own
    /// view as heads inside one-to-one messages are.
    pub async fn note_peer_head(
        &self,
        peer: UserId,
        head: silver_protocol::LogHead,
    ) -> Result<(), ClientError> {
        self.cmd_tx
            .send(Command::PeerHead { peer, head })
            .await
            .map_err(|_| ClientError::Stopped)
    }

    pub fn user_id(&self) -> UserId {
        self.identity.user_id()
    }

    /// Ids of outgoing envelopes the relay has not accepted yet.
    pub fn pending_ids(&self) -> Vec<String> {
        self.pending
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn pending_count(&self) -> usize {
        self.pending.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// The forward-secret session in use with `peer`, if any.
    pub fn session_info(&self, peer: &UserId) -> Option<SessionInfo> {
        self.sessions
            .as_ref()?
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .session_info(peer)
    }

    /// Drop every session with `peer`, for example after a key change.
    pub fn forget_sessions(&self, peer: &UserId) {
        if let Some(sessions) = &self.sessions
            && let Err(e) = sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .forget(peer)
        {
            warn!("could not drop sessions with {peer}: {e:#}");
        }
    }

    /// Replace what the receive path knows of each contact's pinned
    /// Diffie–Hellman key with what `contacts` hold now
    /// (`docs/design/dh-rotation.md` section 4.2). Called by the front
    /// end after it changes a pin. A no-op on a client that keeps no such
    /// map (one that makes its own trust decisions).
    pub fn sync_contact_keys(&self, contacts: &[Contact]) {
        // Their sessions, and their devices', are kept before any
        // stranger's when the session store has to make room.
        if let Some(sessions) = &self.sessions {
            let kept = contacts.iter().flat_map(|c| {
                std::iter::once(c.user_id).chain(
                    c.bundle
                        .iter()
                        .flat_map(|b| b.devices.iter().map(|d| d.device)),
                )
            });
            lock(sessions).keep(kept);
        }
        let Some(map) = &self.contact_keys else {
            return;
        };
        let mut map = map.lock().unwrap_or_else(|e| e.into_inner());
        map.clear();
        for contact in contacts {
            if let Some(bundle) = &contact.bundle {
                map.insert(contact.user_id, bundle.dh_public);
            }
        }
    }

    /// Retire every session with everybody, keeping them for what still
    /// arrives on them: after a rekey, so that the next message to each
    /// peer starts a fresh handshake under the new key
    /// (`docs/design/dh-rotation.md` section 7). Returns the peers that
    /// had one.
    pub fn retire_sessions(&self) -> Vec<UserId> {
        let Some(sessions) = &self.sessions else {
            return Vec::new();
        };
        match sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retire_all()
        {
            Ok(peers) => peers,
            Err(e) => {
                warn!("could not retire the sessions: {e:#}");
                Vec::new()
            }
        }
    }

    /// Tell the relay this identity is revoked (dead). The statement
    /// authenticates itself, so the relay takes it and serves it on
    /// lookups; contacts also learn from a copy pushed into their mailbox.
    pub async fn revoke(&self, revocation: Revocation) -> Result<(), ClientError> {
        self.cmd_tx
            .send(Command::Revoke { revocation })
            .await
            .map_err(|_| ClientError::Stopped)
    }

    /// Tell the relay this identity has moved to a new one.
    pub async fn succeed(&self, succession: Succession) -> Result<(), ClientError> {
        self.cmd_tx
            .send(Command::Succeed { succession })
            .await
            .map_err(|_| ClientError::Stopped)
    }

    /// Fetch and verify someone's key bundle from the relay.
    pub async fn lookup(&self, user_id: UserId) -> Result<Option<KeyBundle>, ClientError> {
        self.lookup_full(user_id).await.map(|l| l.bundle)
    }

    /// Fetch someone's key bundle from the relay with what the relay
    /// attaches for devices (section 14): their linked devices' bundles and
    /// the device revocations it holds. Everything is verified (by the
    /// tail that settles every answer, `tail::settle`); the devices'
    /// bundles are kept for sealing copies to them, and a revocation of a
    /// device this client knows as the account's ends this client's
    /// sessions with the device and is remembered.
    pub async fn lookup_full(&self, user_id: UserId) -> Result<Lookup, ClientError> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Lookup { user_id, reply: tx })
            .await
            .map_err(|_| ClientError::Stopped)?;
        let lookup = tokio::time::timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::NotConnected)??;
        // Settled answers are checked already; this is the last word
        // before anything of it is kept or sealed to, so it is checked
        // again rather than trusted to have come that way.
        if let Some(b) = &lookup.bundle {
            if b.user_id != user_id {
                return Err(ClientError::Relay(
                    "relay returned a bundle for the wrong user".into(),
                ));
            }
            b.verify()?;
        }
        for revocation in self.known.absorb(user_id, &lookup) {
            let _ = self
                .ev_tx
                .send(ClientEvent::DeviceRevoked { revocation })
                .await;
        }
        Ok(lookup)
    }

    /// Seal `text` for `to` and queue it for the relay. Resolves once the
    /// envelope is in the outbox, connected or not; [`ClientEvent::Sent`] or
    /// [`ClientEvent::Rejected`] follows once the relay has answered.
    ///
    /// With a session store and a bundle that carries prekeys the message
    /// goes out under a forward-secret session; otherwise as protocol v1.
    /// To this one bundle only; [`Client::send_content`] sends to every
    /// device of a contact's.
    pub async fn send_text(&self, to: &KeyBundle, text: String) -> Result<Envelope, ClientError> {
        self.send_text_sequenced(to, text, Sequence::default())
            .await
    }

    /// Like [`Client::send_text`], numbered with `sequence` so the recipient
    /// can detect replays and gaps.
    pub async fn send_text_sequenced(
        &self,
        to: &KeyBundle,
        text: String,
        sequence: Sequence,
    ) -> Result<Envelope, ClientError> {
        self.send_content_sequenced(to, Content::text(text), sequence)
            .await
    }

    /// Seal any content for `to` and queue it. Every body advertises this
    /// client's [`Client::capabilities`].
    pub async fn send_content_sequenced(
        &self,
        to: &KeyBundle,
        content: Content,
        sequence: Sequence,
    ) -> Result<Envelope, ClientError> {
        let (envelope, _) = self.seal_for(to, &content, sequence, None).await?;
        self.queue(envelope.clone(), None).await?;
        Ok(envelope)
    }

    /// Seal `content` for the owner of `to`, as a copy of `message_id`
    /// when it is one; the envelope, and whether it went under a session.
    async fn seal_for(
        &self,
        to: &KeyBundle,
        content: &Content,
        sequence: Sequence,
        message_id: Option<&str>,
    ) -> Result<(Envelope, bool), ClientError> {
        // A linked device says whose it is in every body it sends.
        let certificate = self
            .devices
            .as_ref()
            .and_then(|d| lock(d).certificate().cloned());
        // SM-P-14: the id goes inside the body, where the AEAD covers it,
        // rather than being read off the envelope, where nothing does --
        // the envelope id is chosen after the ciphertext is made and is
        // bound by neither the signature nor the AEAD, so a relay can
        // rename a message and leave the sender's later edits, deletions
        // and reactions, which all name the sender's id, matching
        // nothing.
        //
        // For a copy to another device this is the id of the message it
        // copies, and the envelope keeps its own fresh id, which is what
        // the relay de-duplicates on. For the message itself the id is
        // minted here and put on the envelope too, so the two agree and a
        // recipient may take either.
        let copy_of_another = message_id.is_some();
        let carried_id = message_id
            .map(str::to_owned)
            .unwrap_or_else(silver_protocol::envelope::new_message_id);
        let plain = Body::plain_with_caps_and_head(
            content.clone(),
            now_ms(),
            sequence,
            &self.capabilities(),
            self.gossip_head(),
        )
        .with_device(certificate)
        .with_id(carried_id.clone())
        .encode()?;
        // Whether the body carries its own signature at the sealed layer.
        // A protocol-v4 ratchet body does not (it is deniable); every other
        // body is signed by our identity key.
        let mut deniable = false;
        let mut forward_secret = false;
        let body = match &self.sessions {
            Some(sessions) if to.supports_sessions() => {
                let result = sessions.lock().unwrap_or_else(|e| e.into_inner()).encrypt(
                    &self.identity,
                    to,
                    &plain,
                    now_ms(),
                );
                match result {
                    Ok(ratchet) => {
                        if ratchet.init.is_some() && ratchet.message.header.n == 0 {
                            let _ = self
                                .ev_tx
                                .send(ClientEvent::SessionEstablished {
                                    peer: to.user_id,
                                    initiated_by_us: true,
                                    identity_dh: None,
                                    published: None,
                                })
                                .await;
                        }
                        deniable = ratchet.v == 4;
                        forward_secret = true;
                        Body::Ratchet(ratchet).encode()?
                    }
                    // Their prekey on the relay is one they will have thrown
                    // away: a session against it would be unreadable. The
                    // message goes as v1, which their long-term key reads,
                    // and the user is told what that costs.
                    Err(SessionError::StalePrekeys { days }) => {
                        let _ = self
                            .ev_tx
                            .send(ClientEvent::Error(format!(
                                "{}… has not been online for {days} days, so their forward-secrecy keys on the relay are stale; this message is sent without forward secrecy (readable with their long-term key). /refresh once they are back.",
                                to.user_id.short()
                            )))
                            .await;
                        plain
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            // This client keeps sessions but the recipient publishes no
            // prekeys. A v1 body would go out with no forward secrecy and
            // no deniability, readable ever after by whoever holds their
            // long-term key, and a relay can bring this about by serving a
            // bundle with the prekeys taken out. The specification says
            // 0.10.0 refuses to send one (section 8), and now it does.
            Some(_) => {
                return Err(ClientError::NoForwardSecrecy(to.user_id));
            }
            // This client keeps no sessions at all: it speaks v1 by
            // construction, and says so wherever it is set up.
            None => plain,
        };
        let seal = |at: Option<UserId>| match at {
            Some(at) => seal_bytes_at(&self.identity, to, at, &body, !deniable),
            None if deniable => seal_bytes_unsigned(&self.identity, to, &body),
            None => seal_bytes(&self.identity, to, &body),
        };
        // To the address the device gave, when it gave one: the relay
        // stores it under a value that names nobody (section 7.6).
        let address = self.address_of(&to.user_id);
        let mut envelope = seal(address)?;
        if !copy_of_another {
            // The envelope wears the id the body carries. Safe to set
            // after sealing because the envelope id is outside the AEAD
            // and the signature -- which is the whole of SM-P-14, and why
            // the body's copy is the one that counts.
            envelope.id = carried_id;
        }
        if address.is_some() {
            // Its twin, to the device's id, goes instead should the relay
            // say the address is gone. The same body: only one of the two
            // is ever stored.
            let mut fallback = seal(None)?;
            fallback.id = envelope.id.clone();
            let mut fallbacks = lock(&self.fallbacks);
            if fallbacks.len() >= MAX_FALLBACKS {
                fallbacks.clear();
            }
            fallbacks.insert(envelope.id.clone(), fallback);
        }
        Ok((envelope, forward_secret))
    }

    /// Send `text` to `peer`, fetching their current bundle from the relay
    /// when that is needed: when nothing is pinned, when a forward-secret
    /// session has to be started (it needs fresh prekeys), or now and then
    /// for a contact who did not publish prekeys last time. Falls back to
    /// the pinned bundle when the relay cannot be asked.
    pub async fn send_message(
        &self,
        peer: UserId,
        pinned: Option<KeyBundle>,
        text: String,
        sequence: Sequence,
    ) -> Result<Delivery, ClientError> {
        self.send_content(peer, pinned, Content::text(text), sequence)
            .await
    }

    /// [`Client::send_message`] for any content. With a device state, the
    /// message goes to every device of `peer`'s the bundle lists and, for
    /// a text or a file, as a `sync` copy to every device of this
    /// account's own (section 14); the relay is asked for the list again
    /// at most once an hour, or once a device of theirs turned out to be
    /// gone. Every copy carries the message's id, the id of the envelope
    /// to `peer`, which is the id the message goes by everywhere.
    pub async fn send_content(
        &self,
        peer: UserId,
        pinned: Option<KeyBundle>,
        content: Content,
        sequence: Sequence,
    ) -> Result<Delivery, ClientError> {
        if pinned.as_ref().is_some_and(|b| b.user_id != peer) {
            return Err(ClientError::Relay(
                "the pinned bundle is not the recipient's".into(),
            ));
        }
        // A pin is only as good as its signatures. One that does not
        // verify was altered after it was signed -- a device list the
        // contact never wrote, say, put there by a relay's answer that
        // nothing checked -- and nothing is sealed to it, nor fanned out
        // over its list: the relay is asked afresh, as for no pin at all.
        let pin_holds = pinned.as_ref().is_none_or(|b| b.verify().is_ok());
        if !pin_holds {
            warn!("the bundle pinned for {peer} does not verify; looking them up afresh");
            let _ = self
                .ev_tx
                .send(ClientEvent::Error(format!(
                    "the key pinned for {}… does not verify; it was not used, and the relay was asked for theirs afresh",
                    peer.short()
                )))
                .await;
        }
        let usable_pin = pinned.clone().filter(|_| pin_holds);
        let spread = if self.devices.is_some() {
            spread_of(&content)
        } else {
            Spread::Addressed
        };
        let has_session = self
            .sessions
            .as_ref()
            .is_some_and(|s| lock(s).has_session(&peer));
        let needs_fresh = match (&self.sessions, &usable_pin) {
            (_, None) => true,
            (None, Some(_)) => false,
            (Some(_), Some(bundle)) => {
                if has_session {
                    false
                } else if bundle.supports_sessions() {
                    true
                } else {
                    self.upgrade_check_due(&peer)
                }
            }
        } || (spread != Spread::Addressed && self.device_check_due(&peer))
            // A pin the replayed log shows superseded is not used without
            // asking the relay first.
            || usable_pin
                .as_ref()
                .is_some_and(|pin| self.log_allows(pin, has_session).is_err());
        let mut bundle = usable_pin.clone();
        let mut lookup = Lookup::default();
        if needs_fresh {
            match self.lookup_full(peer).await {
                Ok(fresh) => {
                    if prekeys_vanished(usable_pin.as_ref(), fresh.bundle.as_ref()) {
                        // A bundle without prekeys verifies as well as one
                        // with them, so a relay can take them out of what it
                        // serves and no signature says otherwise. The pinned
                        // bundle is the peer's own and it has prekeys, so it
                        // is kept: the message still goes out forward secret,
                        // and the served one is not written over the pin.
                        let _ = self
                            .ev_tx
                            .send(ClientEvent::Error(format!(
                                "the relay now serves {}… without forward-secrecy keys, which their bundle had before; keeping the keys already known for them. If this lasts, the relay may be taking them out.",
                                peer.short()
                            )))
                            .await;
                    } else if fresh.bundle.is_some() {
                        bundle = fresh.bundle.clone();
                    }
                    lookup = fresh;
                }
                // A refused answer is not a relay that cannot be reached:
                // the log says the relay is serving something other than
                // what it logged, or withholding a statement it logged.
                // Nothing goes out under a key in that state, which is
                // what the specification (section 11.4) and the message
                // on screen both say happens.
                Err(e @ ClientError::Transparency(_)) => return Err(e),
                Err(e) if bundle.is_none() => return Err(e),
                // The relay did not answer. The pin stands only if the log
                // as replayed here does not say it has been superseded.
                Err(e) => {
                    if let Some(pin) = &bundle {
                        self.log_allows(pin, has_session)?;
                    }
                    debug!("using the pinned bundle for {peer}: lookup failed: {e}");
                }
            }
        }
        let bundle = bundle.ok_or(ClientError::NoKey)?;
        let key_changed = pinned
            .as_ref()
            .is_some_and(|p| p.dh_public != bundle.dh_public);
        if key_changed {
            // Sessions were agreed with the old key; they cannot continue.
            self.forget_sessions(&peer);
        }

        // Where the message itself goes: to the primary, or, for cover, to
        // the device they last wrote from.
        let mut target = bundle.clone();
        if spread == Spread::LastDevice {
            let last = lock(&self.last_device).get(&peer).copied();
            if let Some(device) = last
                && device != peer
                && bundle.devices.iter().any(|d| d.device == device)
                && let Some(device_bundle) = self.device_bundle_for(&device, &peer, &lookup).await
            {
                target = device_bundle;
            }
        }
        let (envelope, forward_secret) = self.seal_for(&target, &content, sequence, None).await?;
        let message = envelope.id.clone();

        // The copies: their other devices, then a sync copy for our own.
        let mut copies = Vec::new();
        if matches!(spread, Spread::Everywhere | Spread::TheirDevices) {
            for certificate in &bundle.devices {
                let device = certificate.device;
                if lookup.device_revocations.iter().any(|r| r.device == device)
                    || self.known.is_revoked(&peer, &device)
                {
                    continue;
                }
                let Some(device_bundle) = self.device_bundle_for(&device, &peer, &lookup).await
                else {
                    debug!(
                        "no bundle for a device of {}…; no copy for it",
                        peer.short()
                    );
                    continue;
                };
                match self
                    .seal_for(&device_bundle, &content, sequence, Some(&message))
                    .await
                {
                    Ok((copy, _)) => copies.push((copy, device, peer)),
                    Err(e) => debug!("no copy for a device of {}…: {e}", peer.short()),
                }
            }
        }
        if spread == Spread::Everywhere {
            let sync = Content::Sync(Sync::Sent {
                peer,
                id: message.clone(),
                sent_at_ms: now_ms(),
                content: Box::new(content.clone()),
            });
            for (envelope, device) in self.seal_for_siblings(&sync).await {
                copies.push((envelope, device, self.account()));
            }
        }

        // Queue the message first, then its copies, each knowing the others.
        let fanned_out = !copies.is_empty();
        self.queue(
            envelope.clone(),
            fanned_out.then(|| Copy {
                message: message.clone(),
                account: peer,
                device: target.user_id,
                primary: true,
            }),
        )
        .await?;
        let mut queued = Vec::with_capacity(copies.len());
        for (copy, device, account) in copies {
            self.queue(
                copy.clone(),
                Some(Copy {
                    message: message.clone(),
                    account,
                    device,
                    primary: false,
                }),
            )
            .await?;
            queued.push(copy);
        }
        Ok(Delivery {
            envelope,
            bundle,
            key_changed,
            forward_secret,
            copies: queued,
        })
    }

    /// Tell every other device of this account something (section 14):
    /// the envelopes queued, one per device that could be reached. A
    /// device with no bundle on the relay, or one no session can be
    /// started with, is skipped.
    pub async fn send_sync(&self, sync: Sync) -> Result<Vec<Envelope>, ClientError> {
        if self.devices.is_none() {
            return Err(ClientError::Relay(
                "this client keeps no device state".into(),
            ));
        }
        let content = Content::Sync(sync);
        let mut queued = Vec::new();
        for (envelope, _) in self.seal_for_siblings(&content).await {
            self.queue(envelope.clone(), None).await?;
            queued.push(envelope);
        }
        Ok(queued)
    }

    /// `content` sealed for each of this account's other devices that can
    /// be reached: under a session, since what one's devices say to each
    /// other is never sent in the clear to a long-term key alone.
    async fn seal_for_siblings(&self, content: &Content) -> Vec<(Envelope, UserId)> {
        let Some(devices) = &self.devices else {
            return Vec::new();
        };
        let (account, siblings) = {
            let d = lock(devices);
            (d.account(), d.siblings())
        };
        let mut out = Vec::new();
        for sibling in siblings {
            let Some(bundle) = self.sibling_bundle(&sibling, &account).await else {
                debug!("no bundle for a device of ours; no copy for it");
                continue;
            };
            if !bundle.supports_sessions() {
                debug!("a device of ours publishes no prekeys; no copy for it");
                continue;
            }
            match self
                .seal_for(&bundle, content, Sequence::default(), None)
                .await
            {
                Ok((envelope, true)) => out.push((envelope, sibling)),
                Ok((_, false)) => debug!("a device of ours cannot be reached under a session"),
                Err(e) => debug!("no copy for a device of ours: {e}"),
            }
        }
        out
    }

    /// The account this device belongs to: its own id on a primary.
    fn account(&self) -> UserId {
        self.devices
            .as_ref()
            .map_or_else(|| self.identity.user_id(), |d| lock(d).account())
    }

    /// The bundle of `device`, one of `account`'s linked devices: from the
    /// lookup that came with the account's, from what was looked up before,
    /// or from the relay now. Whichever it comes from, it must claim
    /// `account`: the cache is keyed by device alone, and a device that is
    /// somebody else's is not to be sealed copies of `account`'s messages.
    async fn device_bundle_for(
        &self,
        device: &UserId,
        account: &UserId,
        lookup: &Lookup,
    ) -> Option<KeyBundle> {
        if self.known.is_revoked(account, device) {
            return None;
        }
        if let Some(bundle) = lookup.device_bundles.iter().find(|b| b.user_id == *device) {
            return Some(bundle.clone());
        }
        let cached = lock(&self.known.bundles).get(device).cloned();
        if let Some(bundle) = cached {
            if bundle.account() == Some(account) && self.log_allows(&bundle, false).is_ok() {
                return Some(bundle);
            }
            // Somebody else's, or one the log has seen replaced: not
            // to be used, and asked for again below.
            lock(&self.known.bundles).remove(device);
        }
        match self.lookup_full(*device).await {
            Ok(Lookup {
                bundle: Some(bundle),
                device_revocations,
                ..
            }) if bundle.user_id == *device
                && bundle.account() == Some(account)
                && !device_revocations.iter().any(|r| r.device == *device) =>
            {
                // Kept only now that its claim is known to match.
                lock(&self.known.bundles).insert(*device, bundle.clone());
                self.known.learn(*device, *account);
                Some(bundle)
            }
            Ok(_) => None,
            Err(e) => {
                debug!("looking a device up: {e}");
                None
            }
        }
    }

    /// The bundle of `sibling`, one of this account's own devices, or the
    /// primary's. The list that makes it ours is this device's own
    /// (`DeviceState`); a bundle that claims another account is not one.
    async fn sibling_bundle(&self, sibling: &UserId, account: &UserId) -> Option<KeyBundle> {
        let ours = |bundle: &KeyBundle| {
            bundle.user_id == *sibling
                && if *sibling == *account {
                    bundle.device_of.is_none()
                } else {
                    // The bundle a primary keeps from linking a device
                    // claims nothing yet; it claims this account once
                    // the device has published again.
                    bundle.account().is_none_or(|a| a == account)
                }
        };
        let cached = lock(&self.known.bundles).get(sibling).cloned();
        if let Some(bundle) = cached {
            if ours(&bundle) && self.log_allows(&bundle, false).is_ok() {
                return Some(bundle);
            }
            lock(&self.known.bundles).remove(sibling);
        }
        let bundle = match self.lookup_full(*sibling).await {
            Ok(Lookup {
                bundle: Some(bundle),
                ..
            }) => bundle,
            Ok(_) => return None,
            Err(e) => {
                debug!("looking a device of ours up: {e}");
                return None;
            }
        };
        let ours = if *sibling == *account {
            bundle.user_id == *account
        } else {
            bundle.account() == Some(account)
        };
        if !ours {
            return None;
        }
        lock(&self.known.bundles).insert(*sibling, bundle.clone());
        Some(bundle)
    }

    /// Whether the transparency log as replayed here lets `bundle` be
    /// sealed to without asking the relay: it must not record a
    /// revocation or a handover of the key's owner since, and, unless a
    /// session with them is already running, its latest logged bundle for
    /// them must be this one. A relay that does not answer lookups would
    /// otherwise have the client fall back, silently, on a key the log
    /// shows has been replaced. With a session running the bundle only
    /// addresses the envelope; its leaf changes whenever its signed
    /// prekeys rotate, weekly, so a differing leaf alone is not refused
    /// there. Without a log, or with nothing logged for them, anything
    /// goes, as before.
    fn log_allows(&self, bundle: &KeyBundle, has_session: bool) -> Result<(), ClientError> {
        let Some(log) = &self.log else {
            return Ok(());
        };
        if !self.relay_supports(feature::TRANSPARENCY) {
            return Ok(());
        }
        let Some(latest) = lock(log).latest(&bundle.user_id) else {
            return Ok(());
        };
        let who = bundle.user_id.short();
        if latest.revocation.is_some() {
            return Err(ClientError::Transparency(format!(
                "the relay's log records a revocation of {who}…, and the relay did not answer a lookup; nothing was sealed to the key known for them"
            )));
        }
        if latest.succession.is_some() {
            return Err(ClientError::Transparency(format!(
                "the relay's log records that {who}… moved to another identity, and the relay did not answer a lookup; nothing was sealed to the key known for them"
            )));
        }
        if !has_session
            && latest
                .bundle
                .is_some_and(|logged| logged.leaf != bundle.transparency_leaf())
        {
            return Err(ClientError::Transparency(format!(
                "the relay's log holds a newer key for {who}… than the one known here, and the relay did not answer a lookup; nothing was sealed to the old one"
            )));
        }
        Ok(())
    }

    /// Whether `peer`'s device list is due to be fetched again.
    fn device_check_due(&self, peer: &UserId) -> bool {
        lock(&self.known.checks)
            .get(peer)
            .is_none_or(|at| at.elapsed() >= DEVICE_LIST_REFRESH)
    }

    /// Revoke `device`, one of this account's (the primary only): the
    /// statement goes to the relay, which cuts the device off, then the
    /// bundle is published again without the device and the remaining
    /// devices are told. The statement is returned for the front end to
    /// push to contacts inside their next message.
    pub async fn revoke_device(&self, device: UserId) -> Result<DeviceRevocation, ClientError> {
        let devices = self
            .devices
            .as_ref()
            .ok_or_else(|| ClientError::Relay("this client keeps no device state".into()))?;
        if lock(devices).is_linked() {
            return Err(ClientError::Relay(
                "only the primary revokes devices".into(),
            ));
        }
        if !self.relay_supports(feature::DEVICES) {
            return Err(ClientError::Relay("the relay does not keep devices".into()));
        }
        let revocation = self.identity.revoke_device(&device, now_ms());
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::RevokeDevice {
                revocation: revocation.clone(),
                reply: tx,
            })
            .await
            .map_err(|_| ClientError::Stopped)?;
        tokio::time::timeout(REQUEST_TIMEOUT, rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::NotConnected)??;
        lock(devices)
            .revoke(revocation.clone())
            .map_err(|e| ClientError::Relay(e.to_string()))?;
        self.forget_sessions(&device);
        self.known.note_revoked(self.identity.user_id(), device);
        self.cmd_tx
            .send(Command::Republish { reply: None })
            .await
            .map_err(|_| ClientError::Stopped)?;
        self.sync_device_list().await;
        Ok(revocation)
    }

    /// Tell this account's other devices the list as it stands.
    pub async fn sync_device_list(&self) {
        let Some(devices) = &self.devices else {
            return;
        };
        let sync = match lock(devices).sync_content() {
            Content::Sync(sync) => sync,
            _ => unreachable!("the device list is sync content"),
        };
        if let Err(e) = self.send_sync(sync).await {
            debug!("telling our devices the device list: {e}");
        }
    }

    /// Link the device that printed `link` to this account (the primary
    /// only; `docs/design/devices.md` section 7.1): certify it under
    /// `name`, send it the provisioning message under the link's secret
    /// (the certificate, the list with it on, the revocations, and the
    /// reference of `snapshot`, a file already on the relay), publish the
    /// bundle with the device listed, and tell this account's other
    /// devices. The device must have registered with the relay (`silver
    /// --link` does that before printing the link) and belong to no
    /// account yet.
    pub async fn link_device(
        &self,
        link: &DeviceLink,
        name: &str,
        snapshot: Option<FileInfo>,
    ) -> Result<DeviceCertificate, ClientError> {
        let devices = self
            .devices
            .as_ref()
            .ok_or_else(|| ClientError::Relay("this client keeps no device state".into()))?;
        lock(devices)
            .can_link(&link.device)
            .map_err(|e| ClientError::Relay(e.to_string()))?;
        if !self.relay_supports(feature::DEVICES) {
            return Err(ClientError::Relay("the relay does not keep devices".into()));
        }
        let certificate = self.identity.certify_device(&link.device, name, now_ms())?;
        let lookup = self.lookup_full(link.device).await?;
        let Some(bundle) = lookup.bundle else {
            return Err(ClientError::Relay(
                "the device has not registered with this relay yet (run silver --link on it first)"
                    .into(),
            ));
        };
        if bundle.account().is_some() {
            return Err(ClientError::Relay(
                "that device belongs to an account already".into(),
            ));
        }
        if !bundle.supports_sessions() {
            return Err(ClientError::Relay(
                "the device publishes no prekeys, so nothing can be sent to it in confidence"
                    .into(),
            ));
        }
        let (listed, revoked) = {
            let d = lock(devices);
            let mut listed = d.devices().to_vec();
            listed.push(certificate.clone());
            listed.sort_by_key(|c| c.device);
            // Only the newest revocations: the whole message has to fit
            // inside one body, and the rest reach the device with the next
            // list its primary publishes.
            let mut revoked = d.revoked().to_vec();
            revoked.sort_by_key(|r| std::cmp::Reverse(r.created_at_ms));
            revoked.truncate(crate::linking::PROVISION_REVOCATIONS);
            (listed, revoked)
        };
        let provisioning = Provisioning {
            account: self.identity.user_id(),
            certificate: certificate.clone(),
            devices: listed,
            revoked,
            snapshot,
        };
        let provision = provisioning
            .seal(link)
            .map_err(|e| ClientError::Relay(e.to_string()))?;
        let (envelope, under_session) = self
            .seal_for(
                &bundle,
                &Content::Provision(provision),
                Sequence::default(),
                None,
            )
            .await?;
        if !under_session {
            return Err(ClientError::Relay(
                "could not start a session with the device".into(),
            ));
        }
        self.queue(envelope, None).await?;
        lock(devices)
            .link(certificate.clone())
            .map_err(|e| ClientError::Relay(e.to_string()))?;
        lock(&self.known.bundles).insert(link.device, bundle);
        self.known.learn(link.device, self.identity.user_id());
        self.republish().await?;
        self.sync_device_list().await;
        Ok(certificate)
    }

    /// Give `device`, one of this account's (the primary only), the name
    /// `name`: a fresh certificate for the same key, the bundle published
    /// again with it, and the devices told, the renamed one included,
    /// which takes the certificate as its own.
    pub async fn rename_device(
        &self,
        device: UserId,
        name: &str,
    ) -> Result<DeviceCertificate, ClientError> {
        let devices = self
            .devices
            .as_ref()
            .ok_or_else(|| ClientError::Relay("this client keeps no device state".into()))?;
        let was = {
            let d = lock(devices);
            if d.is_linked() {
                return Err(ClientError::Relay("only the primary names devices".into()));
            }
            d.devices()
                .iter()
                .find(|c| c.device == device)
                .map(|c| c.created_at_ms)
                .ok_or_else(|| ClientError::Relay("that device is not linked".into()))?
        };
        // The list's signature and its transparency leaf cover each entry's
        // `(device, created_at_ms)` and not the name, so re-certifying under
        // the old timestamp would leave the old and the new certificate
        // interchangeable: a relay could serve either for the same signed
        // list. A rename is a new certificate and carries a later time,
        // which the list and the leaf both follow. Clamped upwards in case
        // the clock went back.
        let created_at_ms = now_ms().max(was.saturating_add(1));
        let certificate = self.identity.certify_device(&device, name, created_at_ms)?;
        lock(devices)
            .rename(certificate.clone())
            .map_err(|e| ClientError::Relay(e.to_string()))?;
        self.republish().await?;
        self.sync_device_list().await;
        Ok(certificate)
    }

    /// Encrypt `bytes` as a file called `name` and park it on the relay,
    /// as [`Client::upload_file`] does with a file on disk.
    pub async fn upload_bytes(
        &self,
        name: &str,
        bytes: Vec<u8>,
        pad: bool,
    ) -> Result<FileInfo, ClientError> {
        if !self.relay_supports(feature::BLOBS) {
            return Err(ClientError::Blob(
                "the relay does not store files (it needs Silver Messenger 0.4.0 or later)".into(),
            ));
        }
        let name = name.to_owned();
        let (info, chunks) =
            tokio::task::spawn_blocking(move || files::prepare_bytes(name, bytes, pad))
                .await
                .map_err(|e| ClientError::File(e.to_string()))?
                .map_err(|e| ClientError::File(e.to_string()))?;
        self.upload_chunks(info.blob.clone(), chunks).await?;
        Ok(info)
    }

    /// Fetch the file `info` describes and check it, without saving it.
    pub async fn download_bytes(&self, info: &FileInfo) -> Result<Vec<u8>, ClientError> {
        info.check().map_err(|e| ClientError::File(e.to_string()))?;
        let chunks = self.download_chunks(info.blob.clone(), info.chunks).await?;
        let info = info.clone();
        tokio::task::spawn_blocking(move || files::assemble(&info, &chunks))
            .await
            .map_err(|e| ClientError::File(e.to_string()))?
            .map_err(|e| ClientError::File(e.to_string()))
    }

    /// Encrypt the file at `path` and park it on the relay. The returned
    /// description is what to send the recipient (as `Content::File`);
    /// `progress` gets a note per chunk acknowledged. With `pad` the last
    /// chunk is filled up to a whole chunk, which hides the exact size from
    /// the relay; only for recipients that advertise
    /// [`capability::PADDED_FILES`](silver_protocol::envelope::capability::PADDED_FILES).
    pub async fn upload_file(
        &self,
        path: &Path,
        pad: bool,
        progress: Option<mpsc::Sender<Progress>>,
    ) -> Result<FileInfo, ClientError> {
        self.upload_file_stripped(path, pad, false, progress)
            .await
            .map(|(info, _)| info)
    }

    /// [`Client::upload_file`], with a JPEG's or PNG's location, camera
    /// and comment data taken out first when `strip` is set
    /// ([`files::prepare_stripped`]). The flag returned says whether
    /// anything was taken out.
    pub async fn upload_file_stripped(
        &self,
        path: &Path,
        pad: bool,
        strip: bool,
        progress: Option<mpsc::Sender<Progress>>,
    ) -> Result<(FileInfo, bool), ClientError> {
        if !self.relay_supports(feature::BLOBS) {
            return Err(ClientError::Blob(
                "the relay does not store files (it needs Silver Messenger 0.4.0 or later)".into(),
            ));
        }
        let path = path.to_path_buf();
        let (info, chunks, stripped) =
            tokio::task::spawn_blocking(move || files::prepare_stripped(&path, pad, strip))
                .await
                .map_err(|e| ClientError::File(e.to_string()))?
                .map_err(|e| ClientError::File(e.to_string()))?;
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Upload {
                blob: info.blob.clone(),
                chunks,
                progress,
                reply: tx,
            })
            .await
            .map_err(|_| ClientError::Stopped)?;
        tokio::time::timeout(TRANSFER_TIMEOUT, rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::NotConnected)??;
        Ok((info, stripped))
    }

    /// Fetch the file `info` describes, check it, and save it into `dir`
    /// under its own name (never overwriting). Returns where it went. What
    /// the sender claimed is checked before any chunk is asked for, and a
    /// `quota` on `dir` is honoured before fetching and again before
    /// saving. With `encrypt`, the file is written under the data key,
    /// bound to its final name, so it is ciphertext on disk like the rest
    /// of the data directory ([`crate::FileCipher::decrypt`] reads it).
    pub async fn download_file(
        &self,
        info: &FileInfo,
        dir: &Path,
        quota: Option<u64>,
        progress: Option<mpsc::Sender<Progress>>,
        encrypt: Option<Arc<FileCipher>>,
    ) -> Result<PathBuf, ClientError> {
        info.check().map_err(|e| ClientError::File(e.to_string()))?;
        {
            let dir = dir.to_path_buf();
            let size = info.size;
            tokio::task::spawn_blocking(move || files::check_quota(&dir, size, quota))
                .await
                .map_err(|e| ClientError::File(e.to_string()))?
                .map_err(|e| ClientError::File(e.to_string()))?;
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(Command::Download {
                blob: info.blob.clone(),
                total: info.chunks,
                progress,
                reply: tx,
            })
            .await
            .map_err(|_| ClientError::Stopped)?;
        let chunks = tokio::time::timeout(TRANSFER_TIMEOUT, rx)
            .await
            .map_err(|_| ClientError::Timeout)?
            .map_err(|_| ClientError::NotConnected)??;
        let info = info.clone();
        let dir = dir.to_path_buf();
        tokio::task::spawn_blocking(move || {
            let bytes = files::assemble(&info, &chunks)?;
            match encrypt {
                Some(cipher) => files::save_as(
                    &dir,
                    &info.name,
                    bytes.len() as u64 + FILE_CIPHER_OVERHEAD,
                    quota,
                    |name| cipher.encrypt_download(name, &bytes),
                ),
                None => files::save(&dir, &info.name, &bytes, quota),
            }
        })
        .await
        .map_err(|e| ClientError::File(e.to_string()))?
        .map_err(|e| ClientError::File(e.to_string()))
    }

    fn upgrade_check_due(&self, peer: &UserId) -> bool {
        let mut checks = self
            .upgrade_checks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let due = checks
            .get(peer)
            .is_none_or(|at| at.elapsed() >= UPGRADE_CHECK);
        if due {
            checks.insert(*peer, Instant::now());
        }
        due
    }

    /// Close the connection and stop the task.
    pub async fn shutdown(&self) {
        let _ = self.cmd_tx.send(Command::Shutdown).await;
    }
}

/// Everything the connection task needs that does not change.
struct Setup {
    relay_url: String,
    identity: Arc<Identity>,
    connectors: Connectors,
    proxy: Option<Proxy>,
    invite_token: Option<String>,
    sessions: Option<SharedSessions>,
    submit_authenticated: bool,
    require_anonymous: bool,
    allow_unbound_login: bool,
    relay_features: Arc<Mutex<Vec<String>>>,
    log: Option<SharedLog>,
    groups: Arc<AtomicBool>,
    devices: Option<SharedDevices>,
    known: Known,
    last_device: LastDevice,
    contact_keys: Option<SharedContactKeys>,
    /// The address book, when this client reads addresses.
    addresses: Option<SharedAddresses>,
    handle: WeakClient,
}

enum Exit {
    Shutdown,
    Disconnected(String),
}

async fn run(
    setup: Setup,
    outbox: Outbox,
    pending: PendingIds,
    mut cmd_rx: mpsc::Receiver<Command>,
    ev_tx: mpsc::Sender<ClientEvent>,
) {
    let mut backoff = Duration::from_secs(1);
    let mut queues = Queues {
        outbox,
        pending,
        transfers: Transfers::default(),
        fanouts: FanOuts::default(),
        watches: HashMap::new(),
    };
    loop {
        let mut holds = Holds::default();
        let outcome = session(
            &setup,
            &mut queues,
            &mut cmd_rx,
            &ev_tx,
            &mut backoff,
            &mut holds,
        )
        .await;
        // A message held for a lookup when the connection went is
        // delivered as if the lookup went unanswered rather than lost:
        // it cannot be answered now (`docs/design/dh-rotation.md`
        // section 4.2).
        release_all(&setup, &mut holds, &ev_tx).await;
        let reason = match outcome {
            Ok(Exit::Shutdown) => return,
            Ok(Exit::Disconnected(reason)) => reason,
            Err(e) => e.to_string(),
        };
        if ev_tx
            .send(ClientEvent::Disconnected {
                reason,
                retry_in: backoff,
            })
            .await
            .is_err()
        {
            return; // front end is gone
        }

        // Sleep before reconnecting. Sends and transfers are queued
        // meanwhile; lookups need the relay and are refused.
        let sleep = tokio::time::sleep(backoff);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = &mut sleep => break,
                cmd = cmd_rx.recv() => match cmd {
                    Some(Command::Shutdown) | None => return,
                    Some(Command::Send { envelope, copy, fallback, reply }) => {
                        if let Some(copy) = copy {
                            queues.fanouts.register(envelope.id.clone(), copy);
                        }
                        queues.outbox.push_with_fallback(envelope, fallback.map(|f| *f));
                        sync_pending(&queues.pending, &queues.outbox);
                        let _ = reply.send(Ok(()));
                    }
                    // Asked on the next connection.
                    Some(Command::Addresses) => {}
                    Some(Command::Lookup { reply, .. }) => {
                        let _ = reply.send(Err(ClientError::NotConnected));
                    }
                    Some(Command::RevokeDevice { reply, .. }) => {
                        let _ = reply.send(Err(ClientError::NotConnected));
                    }
                    // The next connection publishes the bundle as it
                    // stands; whoever waits for the relay's word is told
                    // there is no connection to have it over.
                    Some(Command::Republish { reply }) => {
                        if let Some(reply) = reply {
                            let _ = reply.send(Err(ClientError::NotConnected));
                        }
                    }
                    Some(Command::Upload { blob, chunks, progress, reply }) => {
                        queues.transfers.queue_upload(blob, chunks, progress, reply);
                    }
                    Some(Command::Download { blob, total, progress, reply }) => {
                        queues.transfers.queue_download(blob, total, progress, reply);
                    }
                    // While disconnected these are dropped; the front end
                    // resends them once reconnected.
                    Some(Command::Revoke { .. }) | Some(Command::Succeed { .. }) => {}
                    Some(Command::KeyPackages { reply, .. }) => {
                        let _ = reply.send(Err(ClientError::NotConnected));
                    }
                    Some(Command::KeyPackage { reply, .. }) => {
                        let _ = reply.send(Err(ClientError::NotConnected));
                    }
                    Some(Command::Sequencer { reply, .. }) => {
                        let _ = reply.send(Err(ClientError::NotConnected));
                    }
                    Some(Command::GroupPost { reply, .. }) => {
                        let _ = reply.send(Err(ClientError::NotConnected));
                    }
                    Some(Command::GroupWatch { watch }) => {
                        let since = queues.watches.get(&watch.group).map_or(0, |w| w.since);
                        queues.watches.insert(
                            watch.group,
                            MailboxWatch { since: watch.since.max(since), ..watch },
                        );
                    }
                    Some(Command::GroupUnwatch { group }) => {
                        queues.watches.remove(&group);
                    }
                    Some(Command::PeerHead { .. }) => {}
                },
            }
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

type Lookups = HashMap<UserId, Vec<oneshot::Sender<Result<Lookup, ClientError>>>>;

/// The Diffie–Hellman key pinned for each contact, shared with the front
/// end so the receive path can tell a key it already trusts from one it
/// does not (`docs/design/dh-rotation.md` section 4.2).
pub type SharedContactKeys = Arc<Mutex<HashMap<UserId, silver_protocol::DhPublic>>>;

/// What the relay's next `published` answers: a publish of ours (with
/// whoever asked for it to be confirmed), or a device revocation, which
/// the relay acknowledges the same way. Frames are answered in the order
/// they were sent.
enum Expect {
    Publish(Option<oneshot::Sender<Result<(), ClientError>>>),
    RevokeDevice(oneshot::Sender<Result<(), ClientError>>),
}

impl Expect {
    /// Whether an error from the relay now is this frame's refusal that
    /// someone waits to hear of.
    fn awaited(&self) -> bool {
        matches!(self, Self::RevokeDevice(_) | Self::Publish(Some(_)))
    }

    fn refuse(self, error: ClientError) {
        match self {
            Self::RevokeDevice(reply) | Self::Publish(Some(reply)) => {
                let _ = reply.send(Err(error));
            }
            Self::Publish(None) => {}
        }
    }
}
type DepositReplies = VecDeque<oneshot::Sender<Result<KeyPackageStatus, ClientError>>>;
type KeyPackageReplies = HashMap<
    UserId,
    VecDeque<oneshot::Sender<Result<Option<(KeyPackageDeposit, bool)>, ClientError>>>,
>;
type SequencerReplies = HashMap<
    GroupId,
    VecDeque<oneshot::Sender<Result<(SequencerAnswer, Option<u64>), ClientError>>>,
>;
type PostReplies = HashMap<String, oneshot::Sender<Result<PostAnswer, ClientError>>>;

/// What the session keeps about the group mailboxes it reads.
struct GroupFrames<'a> {
    sequencer: &'a mut SequencerReplies,
    posts: &'a mut PostReplies,
    watches: &'a mut HashMap<GroupId, MailboxWatch>,
}

/// Hand a group frame from either connection to whoever waits for it: the
/// sequencer's answer to whoever asked for that group, a post's to its
/// poster, and a mailbox's items to the front end.
async fn group_frame(frame: ServerFrame, at: GroupFrames<'_>, ev_tx: &mpsc::Sender<ClientEvent>) {
    let (group, answer) = match frame {
        ServerFrame::GroupState { group, epoch, seq } => {
            (group, (SequencerAnswer::Stands(epoch), seq))
        }
        ServerFrame::GroupRejected { group, code, epoch } => (
            group,
            (
                match (code, epoch) {
                    (ErrorCode::Stale, Some(epoch)) => SequencerAnswer::Stale(epoch),
                    (ErrorCode::Exists, Some(epoch)) => SequencerAnswer::Exists(epoch),
                    (ErrorCode::NotFound, _) => SequencerAnswer::NotFound,
                    (ErrorCode::Forbidden, _) => SequencerAnswer::Forbidden,
                    (ErrorCode::RateLimited, _) => SequencerAnswer::RateLimited,
                    (code, _) => SequencerAnswer::Other(format!("{code:?}")),
                },
                None,
            ),
        ),
        ServerFrame::GroupPosted { id, seq, .. } => {
            if let Some(reply) = at.posts.remove(&id) {
                let _ = reply.send(Ok(PostAnswer::Posted(seq)));
            }
            return;
        }
        ServerFrame::GroupPostRejected {
            id,
            code,
            epoch,
            message,
            ..
        } => {
            if let Some(reply) = at.posts.remove(&id) {
                let _ = reply.send(Ok(PostAnswer::Refused {
                    code,
                    epoch,
                    message,
                }));
            }
            return;
        }
        ServerFrame::GroupItems {
            group,
            epoch,
            items,
            stands,
        } => {
            // Read on from here next time, if the mailbox is still read
            // as of the same epoch.
            if let (Some(watch), Some(last)) = (at.watches.get_mut(&group), items.last())
                && watch.epoch == epoch
            {
                watch.since = watch.since.max(last.seq);
            }
            let _ = ev_tx
                .send(ClientEvent::GroupItems {
                    group,
                    epoch,
                    items,
                    stands,
                })
                .await;
            return;
        }
        ServerFrame::GroupFetchRejected {
            group,
            epoch,
            code,
            message,
        } => {
            if at.watches.get(&group).is_some_and(|w| w.epoch == epoch) {
                at.watches.remove(&group);
            }
            let _ = ev_tx
                .send(ClientEvent::GroupFetchRefused {
                    group,
                    epoch,
                    code,
                    message,
                })
                .await;
            return;
        }
        _ => return,
    };
    if let Some(reply) = at.sequencer.get_mut(&group).and_then(VecDeque::pop_front) {
        let _ = reply.send(Ok(answer));
    }
}

/// The frame that asks for `watch`'s mailbox.
fn fetch_frame(watch: &MailboxWatch) -> ClientFrame {
    ClientFrame::GroupFetch {
        group: watch.group,
        epoch: watch.epoch,
        cap: watch.cap,
        since: watch.since,
    }
}

/// Ask for every mailbox in `watches`, on the anonymous connection when
/// this session submits on one (once it is ready: its `Ready` asks
/// again), on this one otherwise. `false` if this one broke.
async fn fetch_all(
    sink: &mut WsSink,
    submission: &mut Submission,
    watches: &HashMap<GroupId, MailboxWatch>,
) -> bool {
    for watch in watches.values() {
        match send_frame(sink, submission, fetch_frame(watch)).await {
            Handed::Broken => return false,
            Handed::Waiting => return true,
            Handed::Sent => {}
        }
    }
    true
}

/// Where outgoing envelopes go on this connection.
enum Submission {
    /// On the authenticated connection.
    Authenticated,
    /// On the anonymous submission connection, once it is ready.
    Anonymous(Submitter),
    /// Nowhere yet: --require-anonymous was given and the anonymous
    /// connection is not up, so everything waits for it.
    Withheld,
}

/// What outlives one connection: the outbox, the ids the front end
/// watches, the transfers under way and the messages awaiting the relay's
/// word on every one of their envelopes.
struct Queues {
    outbox: Outbox,
    pending: PendingIds,
    transfers: Transfers,
    fanouts: FanOuts,
    /// The group mailboxes read, asked for again on every connection.
    watches: HashMap<GroupId, MailboxWatch>,
}

/// One authenticated connection, from connect to disconnect.
async fn session(
    setup: &Setup,
    queues: &mut Queues,
    cmd_rx: &mut mpsc::Receiver<Command>,
    ev_tx: &mpsc::Sender<ClientEvent>,
    backoff: &mut Duration,
    holds: &mut Holds,
) -> anyhow::Result<Exit> {
    let Queues {
        outbox,
        pending,
        transfers,
        fanouts,
        watches,
    } = queues;
    let pending: &PendingIds = pending;
    let relay_url = setup.relay_url.as_str();
    let identity = setup.identity.as_ref();
    debug!("connecting to {relay_url}");
    let ws = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        open_websocket(
            relay_url,
            setup.connectors.main.clone(),
            setup.proxy.as_ref(),
        ),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect timed out"))??;
    let (mut sink, mut stream) = ws.split();

    // --- handshake: challenge -> auth -> auth_ok ---------------------------
    let handshake = async {
        let (nonce, bound) = match read_frame(&mut stream).await? {
            ServerFrame::Challenge { nonce, bound } => (nonce, bound),
            other => anyhow::bail!("expected challenge, got {other:?}"),
        };
        // A relay that understands the bound login gets one: the signature
        // covers its host, so it cannot be presented to another relay. One
        // that asks for the older login is refused unless the caller said
        // otherwise: a signature over the nonce alone is worth the same
        // everywhere, so answering it hands a relay in the middle a login
        // for the relay it forwarded the challenge from.
        let host = bound.then(|| url_host(relay_url)).flatten();
        if host.is_none() && !setup.allow_unbound_login {
            anyhow::bail!(
                "this relay asks for the login from before 0.6.0, which signs the challenge \
                 without the relay's name, so the answer would be worth the same at any relay; \
                 pass --allow-unbound-login to log in anyway"
            );
        }
        let signature = match &host {
            Some(host) => auth_signature_bound(identity, host, &nonce),
            None => auth_signature(identity, &nonce),
        };
        let auth = ClientFrame::Auth {
            user_id: identity.user_id(),
            signature,
            host,
        };
        sink.send(text(&auth)).await?;
        match read_frame(&mut stream).await? {
            ServerFrame::AuthOk { features, head, .. } => anyhow::Ok((features, head)),
            ServerFrame::Error { code, message } => {
                anyhow::bail!("auth rejected ({code:?}): {message}")
            }
            other => anyhow::bail!("expected auth_ok, got {other:?}"),
        }
    };
    let (features, relay_head) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| anyhow::anyhow!("handshake timed out"))??;
    let keeps_log = features.iter().any(|f| f == feature::TRANSPARENCY);
    // Where mailbox addresses are read, when they are: the relay keeps
    // them, and its host is known for the proofs to name.
    let address_host = url_host(relay_url);
    let book = setup
        .addresses
        .as_ref()
        .filter(|_| features.iter().any(|f| f == feature::ADDRESSES) && address_host.is_some());
    let anonymous_offered = features.iter().any(|f| f == feature::ANONYMOUS_SEND);
    if setup.require_anonymous && !anonymous_offered {
        // The user asked for the sender to be hidden from the relay and
        // this relay will not do it. Falling back would be exactly the
        // thing they said not to do, so nothing is sent at all.
        return Ok(Exit::Disconnected(
            "this relay does not offer anonymous submission, and --require-anonymous was given: \
             nothing will be sent to it"
                .into(),
        ));
    }
    let _ = ev_tx
        .send(ClientEvent::RelayFeatures {
            relay_url: relay_url.to_owned(),
            features: features.clone(),
        })
        .await;
    *setup
        .relay_features
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = features;

    // Publish our bundle. The relay may interleave queued deliveries before it
    // answers, so `Published` is handled in the main loop; only then are we
    // discoverable and report `Connected`.
    // Where the relay says its log stands as this client logs in: the
    // audit of this client's own entries starts from there the first
    // time it publishes (`LogStore::note_own`).
    let relay_index = relay_head.map_or(0, |h| h.index);
    let own_log = setup.log.as_ref().filter(|_| keeps_log);
    let note_own = |leaf: silver_protocol::transparency::Hash| {
        if let Some(log) = own_log {
            lock(log).note_own(identity.user_id(), leaf, relay_index);
        }
    };
    let publish = || -> anyhow::Result<ClientFrame> {
        let frame = publish_frame(setup)?;
        if let ClientFrame::Publish { bundle, .. } = &frame {
            note_own(bundle.transparency_leaf());
        }
        Ok(frame)
    };
    sink.send(text(&publish()?)).await?;
    let mut published = false;
    let mut republished = 0u32;
    let mut expecting: VecDeque<Expect> = VecDeque::from([Expect::Publish(None)]);

    // --- steady state ------------------------------------------------------
    let mut lookups: Lookups = HashMap::new();
    let mut deposits: DepositReplies = VecDeque::new();
    let mut key_package_replies: KeyPackageReplies = HashMap::new();
    let mut sequencer: SequencerReplies = HashMap::new();
    let mut posts: PostReplies = HashMap::new();
    let Transfers { uploads, downloads } = transfers;
    let mut keepalive = tokio::time::interval(KEEPALIVE);
    keepalive.tick().await; // first tick fires immediately; skip it
    // Set when the relay rate-limited us; the outbox is resent at that time.
    let mut retry_at: Option<tokio::time::Instant> = None;
    // With --require-anonymous nothing is submitted on this connection,
    // which says who we are, not even before the anonymous one is up.
    let mut submission = if setup.require_anonymous {
        Submission::Withheld
    } else {
        Submission::Authenticated
    };
    // Sequencer frames that wait for the anonymous connection, which they
    // must go out on when --require-anonymous was given.
    let mut held_sequencer: Vec<ClientFrame> = Vec::new();
    // The anonymous connection's challenge, which address proofs sign,
    // while it is up; and the addresses made since, to subscribe to.
    let mut anon_nonce: Option<[u8; 32]> = None;
    let mut to_subscribe: Vec<UserId> = Vec::new();
    let mut subscribe_tick = tokio::time::interval(SUBSCRIBE_EVERY);
    subscribe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    // --- transparency: tail the relay's log and check what it shows ------
    let linked = setup.devices.as_ref().is_some_and(|d| lock(d).is_linked());
    let mut tail =
        Tail::new(setup.log.clone().filter(|_| keeps_log)).watching(identity.user_id(), linked);
    if let Some(head) = relay_head
        && !dispatch(tail.on_relay_head(head), &mut sink, ev_tx).await
    {
        return Ok(Exit::Disconnected("send failed".into()));
    }

    loop {
        let retry = async {
            match retry_at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        let submit_event = async {
            match &mut submission {
                Submission::Anonymous(submitter) => submitter.next_event().await,
                Submission::Authenticated | Submission::Withheld => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = retry => {
                retry_at = None;
                if !flush_outbox(&mut sink, &mut submission, outbox).await {
                    return Ok(Exit::Disconnected("resend failed".into()));
                }
            }
            cmd = cmd_rx.recv() => match cmd {
                None | Some(Command::Shutdown) => {
                    let _ = sink.close().await;
                    return Ok(Exit::Shutdown);
                }
                Some(Command::Send { envelope, copy, fallback, reply }) => {
                    // Queue first: if the write fails the envelope is resent
                    // on the next connection.
                    if let Some(copy) = copy {
                        fanouts.register(envelope.id.clone(), copy);
                    }
                    outbox.push_with_fallback(envelope.clone(), fallback.map(|f| *f));
                    sync_pending(pending, outbox);
                    let _ = reply.send(Ok(()));
                    if published && !submit(&mut sink, &mut submission, envelope).await {
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                }
                Some(Command::Addresses) => {
                    if let (Some(book), Some(host), Some(nonce)) = (book, &address_host, &anon_nonce)
                        && !submit_frames(&submission, address_requests(book, host, nonce)).await
                    {
                        debug!("the anonymous connection is gone; addresses wait for the next");
                    }
                }
                Some(Command::RevokeDevice { revocation, reply }) => {
                    let frame = ClientFrame::RevokeDevice { revocation };
                    if let Err(e) = sink.send(text(&frame)).await {
                        let _ = reply.send(Err(ClientError::Relay(e.to_string())));
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                    expecting.push_back(Expect::RevokeDevice(reply));
                }
                Some(Command::Republish { reply }) => {
                    if sink.send(text(&publish()?)).await.is_err() {
                        if let Some(reply) = reply {
                            let _ = reply.send(Err(ClientError::NotConnected));
                        }
                        return Ok(Exit::Disconnected("publish failed".into()));
                    }
                    expecting.push_back(Expect::Publish(reply));
                }
                Some(Command::Lookup { user_id, reply }) => {
                    if let Err(e) = sink.send(text(&ClientFrame::Lookup { user_id })).await {
                        let _ = reply.send(Err(ClientError::Relay(e.to_string())));
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                    lookups.entry(user_id).or_default().push(reply);
                }
                Some(Command::Revoke { revocation }) => {
                    if revocation.identity == identity.user_id() {
                        note_own(revocation.transparency_leaf());
                    }
                    if sink.send(text(&ClientFrame::Revoke { revocation })).await.is_err() {
                        return Ok(Exit::Disconnected("revoke failed".into()));
                    }
                }
                Some(Command::Succeed { succession }) => {
                    if succession.old == identity.user_id() {
                        note_own(succession.transparency_leaf());
                    }
                    if sink.send(text(&ClientFrame::Succeed { succession })).await.is_err() {
                        return Ok(Exit::Disconnected("succeed failed".into()));
                    }
                }
                Some(Command::KeyPackages { packages, last_resort, reply }) => {
                    let frame = ClientFrame::KeyPackages { packages, last_resort };
                    if let Err(e) = sink.send(text(&frame)).await {
                        let _ = reply.send(Err(ClientError::Relay(e.to_string())));
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                    deposits.push_back(reply);
                }
                Some(Command::KeyPackage { user_id, reply }) => {
                    if let Err(e) = sink.send(text(&ClientFrame::KeyPackage { user_id })).await {
                        let _ = reply.send(Err(ClientError::Relay(e.to_string())));
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                    key_package_replies.entry(user_id).or_default().push_back(reply);
                }
                Some(Command::PeerHead { peer, head }) => {
                    if !head_taken(setup, &peer, &peer) {
                        debug!("a log head from {peer}, who is not a contact; not taken");
                        continue;
                    }
                    if !dispatch(tail.on_peer_head(peer, head), &mut sink, ev_tx).await {
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                }
                Some(Command::Sequencer { group, frame, reply }) => {
                    // On the anonymous connection when it is up, so the
                    // relay does not learn who committed; on this one
                    // otherwise, rather than wait -- unless the user said
                    // never to submit on this one, and then it waits.
                    let frame = *frame;
                    let handed = match send_frame(&mut sink, &mut submission, frame.clone()).await {
                        Handed::Waiting if setup.require_anonymous => {
                            held_sequencer.push(frame);
                            Handed::Sent
                        }
                        Handed::Waiting => {
                            if sink.send(text(&frame)).await.is_ok() { Handed::Sent } else { Handed::Broken }
                        }
                        other => other,
                    };
                    if handed == Handed::Broken {
                        let _ = reply.send(Err(ClientError::NotConnected));
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                    sequencer.entry(group).or_default().push_back(reply);
                }
                Some(Command::GroupPost { post, reply }) => {
                    let id = uuid::Uuid::new_v4().to_string();
                    let Post { group, epoch, cap, data } = *post;
                    let frame = ClientFrame::GroupPost { group, epoch, cap, id: id.clone(), data };
                    // As the sequencer's frames go; but with
                    // --require-anonymous a post that cannot go now is
                    // refused at once, and its envelopes wait instead.
                    let handed = match send_frame(&mut sink, &mut submission, frame.clone()).await {
                        Handed::Waiting if setup.require_anonymous => {
                            let _ = reply.send(Err(ClientError::NotConnected));
                            continue;
                        }
                        Handed::Waiting => {
                            if sink.send(text(&frame)).await.is_ok() { Handed::Sent } else { Handed::Broken }
                        }
                        other => other,
                    };
                    if handed == Handed::Broken {
                        let _ = reply.send(Err(ClientError::NotConnected));
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                    posts.insert(id, reply);
                }
                Some(Command::GroupWatch { watch }) => {
                    let since = watches.get(&watch.group).map_or(0, |w| w.since);
                    let watch = MailboxWatch { since: watch.since.max(since), ..watch };
                    watches.insert(watch.group, watch);
                    // Asked for at once where it can be; otherwise when
                    // the anonymous connection is ready, which asks for
                    // every mailbox read.
                    if send_frame(&mut sink, &mut submission, fetch_frame(&watch)).await == Handed::Broken {
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                }
                Some(Command::GroupUnwatch { group }) => {
                    watches.remove(&group);
                }
                // Transfers asked for before `Published` (the relay replays
                // the mailbox first, and a delivered file is fetched at
                // once) wait for it; `Published` resumes them.
                Some(Command::Upload { blob, chunks, progress, reply }) => {
                    uploads.insert(blob.clone(), Upload { chunks, sent: 0, acked: 0, progress, reply });
                    if published && !pump_upload(&mut sink, &mut submission, &blob, uploads).await {
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                }
                Some(Command::Download { blob, total, progress, reply }) => {
                    downloads.insert(blob, Download {
                        chunks: vec![None; total as usize],
                        received: 0,
                        requested: false,
                        progress,
                        reply,
                    });
                    if published && !request_downloads(&mut sink, &mut submission, downloads).await {
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                }
            },
            _ = keepalive.tick() => {
                if sink.send(text(&ClientFrame::Ping)).await.is_err() {
                    return Ok(Exit::Disconnected("keepalive failed".into()));
                }
            }
            _ = subscribe_tick.tick(), if !to_subscribe.is_empty() => {
                if let (Some(book), Some(host), Some(nonce)) = (book, &address_host, &anon_nonce) {
                    let batch: Vec<UserId> = to_subscribe
                        .drain(..to_subscribe.len().min(MAX_SUBSCRIBE_BATCH))
                        .collect();
                    submit_frames(&submission, subscribe_frames(book, host, nonce, &batch)).await;
                } else {
                    to_subscribe.clear();
                }
            }
            event = submit_event => match event {
                Some(SubmitEvent::Ready { nonce }) => {
                    if let Submission::Anonymous(s) = &mut submission {
                        s.ready = true;
                    }
                    // Every address this device reads, and whatever is to
                    // be made or deleted, on this connection.
                    anon_nonce = Some(nonce);
                    to_subscribe.clear();
                    if let (Some(book), Some(host)) = (book, &address_host) {
                        let mut live = lock(book).in_state(AddressState::Live);
                        if live.len() > MAX_SUBSCRIPTIONS {
                            warn!(
                                "this device has {} mailbox addresses; the relay reads {MAX_SUBSCRIPTIONS} on one connection",
                                live.len()
                            );
                            live.truncate(MAX_SUBSCRIPTIONS);
                        }
                        let mut frames = address_requests(book, host, &nonce);
                        frames.extend(subscribe_frames(book, host, &nonce, &live));
                        submit_frames(&submission, frames).await;
                    }
                    for frame in std::mem::take(&mut held_sequencer) {
                        if send_frame(&mut sink, &mut submission, frame.clone()).await == Handed::Waiting {
                            held_sequencer.push(frame);
                        }
                    }
                    // A new anonymous connection reads nothing until asked.
                    if !fetch_all(&mut sink, &mut submission, watches).await {
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                    if !flush_outbox(&mut sink, &mut submission, outbox).await
                        || !resume_transfers(&mut sink, &mut submission, uploads, downloads).await
                    {
                        return Ok(Exit::Disconnected("resend failed".into()));
                    }
                }
                Some(SubmitEvent::Blob(frame)) => {
                    if !handle_blob_frame(*frame, &mut sink, &mut submission, uploads, downloads).await {
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                }
                Some(SubmitEvent::Group(frame)) => {
                    let at = GroupFrames { sequencer: &mut sequencer, posts: &mut posts, watches };
                    group_frame(*frame, at, ev_tx).await;
                }
                Some(SubmitEvent::Down { reason }) => {
                    debug!("anonymous submission down: {reason}");
                    if let Submission::Anonymous(s) = &mut submission {
                        s.ready = false;
                    }
                    anon_nonce = None;
                    to_subscribe.clear();
                }
                Some(SubmitEvent::Deliver(envelope)) => {
                    // Mail at one of this device's addresses: handled as
                    // mail on this connection is, and acknowledged where
                    // it came.
                    let id = envelope.id.clone();
                    debug!(%id, "envelope delivered at a mailbox address");
                    if !take_delivery(setup, *envelope, holds, &mut sink, &mut lookups, &mut tail, ev_tx).await {
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                    submit_frames(&submission, vec![ClientFrame::Ack { id }]).await;
                }
                Some(SubmitEvent::Address(frame)) => {
                    if let Some(book) = book {
                        address_answer(setup, book, *frame, &mut to_subscribe);
                    }
                }
                // Every way of losing the anonymous connection for good
                // ends here: the relay refusing it, or its task gone
                // (`send_frame` leaves that to this arm rather than
                // switching over itself), so --require-anonymous is
                // honoured on every one.
                Some(SubmitEvent::Refused) | None => {
                    anon_nonce = None;
                    to_subscribe.clear();
                    if setup.require_anonymous {
                        return Ok(Exit::Disconnected(
                            "the relay stopped taking anonymous submissions, and \
                             --require-anonymous was given: nothing more will be sent to it"
                                .into(),
                        ));
                    }
                    warn!("submitting on the authenticated connection instead");
                    submission = Submission::Authenticated;
                    let _ = ev_tx
                        .send(ClientEvent::AnonymousSubmission { on: false })
                        .await;
                    if !flush_outbox(&mut sink, &mut submission, outbox).await
                        || !resume_transfers(&mut sink, &mut submission, uploads, downloads).await
                        || !fetch_all(&mut sink, &mut submission, watches).await
                    {
                        return Ok(Exit::Disconnected("resend failed".into()));
                    }
                }
                Some(SubmitEvent::Sent { id }) => {
                    accepted(id, outbox, pending, fanouts, ev_tx).await;
                }
                Some(SubmitEvent::Rejected { id, code, message }) => {
                    if code == ErrorCode::NotFound
                        && let Some(fallback) = fall_back(setup, outbox, &id)
                    {
                        if !submit(&mut sink, &mut submission, fallback).await {
                            return Ok(Exit::Disconnected("send failed".into()));
                        }
                        continue;
                    }
                    refused(id, code, message, outbox, pending, fanouts, setup, ev_tx, &mut retry_at).await;
                }
            },
            Some(done) = holds.waits.join_next(), if !holds.waits.is_empty() => {
                let Ok((sender, answered)) = done else {
                    continue;
                };
                let mut heads = Vec::new();
                if let Some(target) = advance(setup, holds, sender, Some(answered), ev_tx, &mut heads).await
                    && !ask(&mut sink, &mut lookups, holds, sender, target).await
                {
                    return Ok(Exit::Disconnected("send failed".into()));
                }
                for (peer, head) in heads {
                    if !dispatch(tail.on_peer_head(peer, head), &mut sink, ev_tx).await {
                        return Ok(Exit::Disconnected("send failed".into()));
                    }
                }
            }
            frame = read_frame(&mut stream) => {
                let frame = match frame {
                    Ok(f) => f,
                    Err(e) => return Ok(Exit::Disconnected(e.to_string())),
                };
                match frame {
                    ServerFrame::Deliver { envelope } => {
                        let id = envelope.id.clone();
                        debug!(%id, "envelope delivered by the relay");
                        if !take_delivery(setup, envelope, holds, &mut sink, &mut lookups, &mut tail, ev_tx).await {
                            return Ok(Exit::Disconnected("send failed".into()));
                        }
                        debug!(%id, "envelope handled; acknowledging");
                        // Ack either way so a poison envelope cannot wedge the mailbox.
                        if sink.send(text(&ClientFrame::Ack { id })).await.is_err() {
                            return Ok(Exit::Disconnected("ack failed".into()));
                        }
                    }
                    ServerFrame::Sent { id } => {
                        accepted(id, outbox, pending, fanouts, ev_tx).await;
                    }
                    ServerFrame::Rejected { id, code, message } => {
                        if code == ErrorCode::NotFound
                            && let Some(fallback) = fall_back(setup, outbox, &id)
                        {
                            if !submit(&mut sink, &mut submission, fallback).await {
                                return Ok(Exit::Disconnected("send failed".into()));
                            }
                            continue;
                        }
                        refused(id, code, message, outbox, pending, fanouts, setup, ev_tx, &mut retry_at).await;
                    }
                    ServerFrame::LookupResult {
                        user_id,
                        bundle,
                        revocation,
                        succession,
                        head,
                        logged,
                        device_bundles,
                        device_revocations,
                    } => {
                        // Handed over (and any lifecycle statement raised)
                        // once checked against the transparency log, when
                        // one is kept; at once otherwise.
                        let replies = lookups.remove(&user_id).unwrap_or_default();
                        let step = tail.on_answer(Answer {
                            user_id,
                            bundle,
                            revocation,
                            succession,
                            head,
                            logged,
                            device_bundles,
                            device_revocations,
                            replies,
                        });
                        if !dispatch(step, &mut sink, ev_tx).await {
                            return Ok(Exit::Disconnected("send failed".into()));
                        }
                    }
                    ServerFrame::LogEntries { entries, head } => {
                        if !dispatch(tail.on_entries(entries, head), &mut sink, ev_tx).await {
                            return Ok(Exit::Disconnected("send failed".into()));
                        }
                    }
                    frame @ (ServerFrame::BlobAck { .. }
                    | ServerFrame::BlobRejected { .. }
                    | ServerFrame::BlobChunk { .. }) => {
                        if !handle_blob_frame(frame, &mut sink, &mut submission, uploads, downloads).await {
                            return Ok(Exit::Disconnected("send failed".into()));
                        }
                    }
                    ServerFrame::Error { code, message } if !published => {
                        // Our Publish was refused: this connection is useless.
                        return Ok(Exit::Disconnected(format!("{message} ({code:?})")));
                    }
                    // Answers come in order: an error while a device
                    // revocation, or a publish someone waits on, is the
                    // next thing to be answered is its refusal.
                    ServerFrame::Error { code, message }
                        if expecting.front().is_some_and(Expect::awaited) =>
                    {
                        if let Some(expected) = expecting.pop_front() {
                            expected.refuse(ClientError::Relay(format!("{message} ({code:?})")));
                        }
                    }
                    // An error is not tied to a request; a pending key
                    // package deposit or fetch is the likeliest to have
                    // caused it (their refusals are specific), a lookup
                    // otherwise, whose caller times out.
                    ServerFrame::Error { code, message } if !deposits.is_empty() => {
                        if let Some(reply) = deposits.pop_front() {
                            let _ = reply.send(Err(ClientError::Relay(format!("{message} ({code:?})"))));
                        }
                    }
                    ServerFrame::Error { code, message }
                        if key_package_replies.values().any(|q| !q.is_empty()) =>
                    {
                        if let Some(reply) = key_package_replies
                            .values_mut()
                            .find_map(|q| q.pop_front())
                        {
                            let _ = reply.send(Err(ClientError::Relay(format!("{message} ({code:?})"))));
                        }
                    }
                    ServerFrame::Error { code: ErrorCode::RateLimited, message } => {
                        // A lookup was refused; its caller times out. Say why.
                        let _ = ev_tx
                            .send(ClientEvent::Error(format!("relay: {message}")))
                            .await;
                    }
                    ServerFrame::Error { code, message } => {
                        let _ = ev_tx
                            .send(ClientEvent::Error(format!("relay: {message} ({code:?})")))
                            .await;
                    }
                    ServerFrame::Published => {
                        match expecting.pop_front() {
                            Some(Expect::RevokeDevice(reply)) => {
                                let _ = reply.send(Ok(()));
                                continue;
                            }
                            Some(Expect::Publish(Some(reply))) => {
                                let _ = reply.send(Ok(()));
                            }
                            Some(Expect::Publish(None)) | None => {}
                        }
                        if !published {
                            published = true;
                            info!("connected to {relay_url}");
                            *backoff = Duration::from_secs(1);
                            let _ = ev_tx
                                .send(ClientEvent::Connected {
                                    relay_url: relay_url.to_owned(),
                                })
                                .await;
                            // --require-anonymous wins over a request to
                            // submit authenticated: the two cannot both
                            // be had, and the one that hides the sender
                            // is the one that cannot be taken back.
                            if anonymous_offered
                                && (!setup.submit_authenticated || setup.require_anonymous)
                            {
                                submission = Submission::Anonymous(Submitter::spawn(
                                    relay_url.to_owned(),
                                    setup.connectors.anonymous.clone(),
                                    setup.proxy.clone(),
                                ));
                            }
                            let _ = ev_tx
                                .send(ClientEvent::AnonymousSubmission {
                                    on: matches!(submission, Submission::Anonymous(_)),
                                })
                                .await;
                            // Resend everything the relay has not accepted
                            // yet; it ignores ids it already holds. Transfers
                            // that waited for this connection start now (or
                            // once the anonymous connection is ready).
                            if !flush_outbox(&mut sink, &mut submission, outbox).await
                                || !resume_transfers(&mut sink, &mut submission, uploads, downloads).await
                            {
                                return Ok(Exit::Disconnected("resend failed".into()));
                            }
                            // The group mailboxes read are asked for here
                            // when this connection submits; the anonymous
                            // one asks when it is ready.
                            if matches!(submission, Submission::Authenticated)
                                && !fetch_all(&mut sink, &mut submission, watches).await
                            {
                                return Ok(Exit::Disconnected("send failed".into()));
                            }
                        }
                    }
                    ServerFrame::PrekeyStatus {
                        one_time_remaining,
                        consumed,
                        pq_one_time_remaining,
                        pq_consumed,
                    } => {
                        let republish = match &setup.sessions {
                            Some(sessions) => sessions
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .apply_prekey_status(
                                    one_time_remaining,
                                    &consumed,
                                    pq_one_time_remaining,
                                    &pq_consumed,
                                    now_ms(),
                                )
                                .unwrap_or_else(|e| {
                                    warn!("could not record prekey status: {e:#}");
                                    false
                                }),
                            None => false,
                        };
                        if republish && republished < MAX_REPUBLISH {
                            republished += 1;
                            debug!("one-time prekeys ran low ({one_time_remaining} left); publishing more");
                            if sink.send(text(&publish()?)).await.is_err() {
                                return Ok(Exit::Disconnected("publish failed".into()));
                            }
                            expecting.push_back(Expect::Publish(None));
                        }
                    }
                    // Pairing happens on a connection of its own; the
                    // relay never sends these here.
                    ServerFrame::Pong
                    | ServerFrame::PairOpened { .. }
                    | ServerFrame::PairData { .. } => {}
                    ServerFrame::KeyPackageStatus { remaining, consumed } => {
                        if let Some(reply) = deposits.pop_front() {
                            let _ = reply.send(Ok(KeyPackageStatus {
                                remaining,
                                consumed: consumed.into_iter().map(|r| r.0).collect(),
                            }));
                        }
                    }
                    ServerFrame::KeyPackageResult { user_id, package, last_resort } => {
                        if let Some(reply) = key_package_replies
                            .get_mut(&user_id)
                            .and_then(VecDeque::pop_front)
                        {
                            let _ = reply.send(Ok(package.map(|p| (p, last_resort))));
                        }
                    }
                    frame @ (ServerFrame::GroupState { .. }
                    | ServerFrame::GroupRejected { .. }
                    | ServerFrame::GroupPosted { .. }
                    | ServerFrame::GroupPostRejected { .. }
                    | ServerFrame::GroupItems { .. }
                    | ServerFrame::GroupFetchRejected { .. }) => {
                        let at = GroupFrames { sequencer: &mut sequencer, posts: &mut posts, watches };
                        group_frame(frame, at, ev_tx).await;
                    }
                    ServerFrame::Challenge { .. } | ServerFrame::AuthOk { .. } => {
                        debug!("ignoring unexpected handshake frame mid-session");
                    }
                    // Asked for on the anonymous connection only.
                    ServerFrame::AddrOk { .. }
                    | ServerFrame::AddrRejected { .. }
                    | ServerFrame::Subscribed { .. } => {
                        debug!("ignoring an address answer on the authenticated connection");
                    }
                }
            }
        }
    }
}

/// Open an envelope the relay delivered, on either connection, and take
/// what it holds through [`Holds`]. `false` if the main connection broke.
async fn take_delivery(
    setup: &Setup,
    envelope: Envelope,
    holds: &mut Holds,
    sink: &mut WsSink,
    lookups: &mut Lookups,
    tail: &mut Tail,
    ev_tx: &mpsc::Sender<ClientEvent>,
) -> bool {
    let mut heads = Vec::new();
    if let Some(held) = deliver(setup, envelope, ev_tx).await {
        // A plain body joins whatever its sender has held back already,
        // and waits behind it; if nothing is, it goes through now, unless
        // it needs a lookup first: a session the peer started has the key
        // its handshake claimed checked against the key the relay
        // publishes, so nothing is shown and no receipt goes into a
        // session the check may refuse (`docs/design/dh-rotation.md`
        // section 4.2), and a linked device this client cannot place has
        // its account's list fetched.
        let sender = held.received.from;
        let queue = holds.queues.entry(sender).or_default();
        let idle = queue.is_empty();
        queue.push_back(held);
        if idle
            && let Some(target) = advance(setup, holds, sender, None, ev_tx, &mut heads).await
            && !ask(sink, lookups, holds, sender, target).await
        {
            return false;
        }
    }
    // The senders' view of the relay's log, to compare.
    for (peer, head) in heads {
        if !dispatch(tail.on_peer_head(peer, head), sink, ev_tx).await {
            return false;
        }
    }
    true
}

/// Hand frames to the anonymous connection, when it is up. `false` if it
/// is not, or its task has stopped (which its own event reports).
async fn submit_frames(submission: &Submission, frames: Vec<ClientFrame>) -> bool {
    let Submission::Anonymous(submitter) = submission else {
        return false;
    };
    if !submitter.ready {
        return false;
    }
    for frame in frames {
        if !submitter.submit(frame).await {
            return false;
        }
    }
    true
}

/// What the relay is to be asked about the address book's addresses on
/// an anonymous connection whose challenge was `nonce`: each address being
/// made, and each to be deleted (section 7.6).
fn address_requests(book: &SharedAddresses, host: &str, nonce: &[u8; 32]) -> Vec<ClientFrame> {
    let book = lock(book);
    book.mine()
        .iter()
        .filter_map(|mine| {
            let key = book.fetch_key(&mine.addr)?;
            match mine.state {
                AddressState::Creating => Some(ClientFrame::AddrCreate {
                    addr: mine.addr,
                    key: key.public(),
                }),
                AddressState::Deleting => Some(ClientFrame::AddrDelete {
                    host: host.to_owned(),
                    addr: mine.addr,
                    sig: key.delete(host, nonce, &mine.addr),
                }),
                AddressState::Live => None,
            }
        })
        .collect()
}

/// `subscribe` frames for `addrs`, each proof signed for this connection.
fn subscribe_frames(
    book: &SharedAddresses,
    host: &str,
    nonce: &[u8; 32],
    addrs: &[UserId],
) -> Vec<ClientFrame> {
    let book = lock(book);
    let proofs: Vec<AddressProof> = addrs
        .iter()
        .filter_map(|addr| {
            let key = book.fetch_key(addr)?;
            Some(AddressProof {
                addr: *addr,
                sig: key.subscribe(host, nonce, addr),
            })
        })
        .collect();
    proofs
        .chunks(MAX_SUBSCRIBE_BATCH)
        .map(|chunk| ClientFrame::Subscribe {
            host: host.to_owned(),
            addrs: chunk.to_vec(),
        })
        .collect()
}

/// Act on the relay's answer about one of this device's addresses.
fn address_answer(
    setup: &Setup,
    book: &SharedAddresses,
    frame: ServerFrame,
    to_subscribe: &mut Vec<UserId>,
) {
    match frame {
        ServerFrame::AddrOk { addr } => {
            let made = {
                let mut book = lock(book);
                let before = book.get(&addr).map(|m| m.state);
                let now = book.confirmed(&addr, false);
                now.filter(|_| before == Some(AddressState::Creating))
            };
            // Made just now: read it, and tell the device it is for.
            if let Some(mine) = made {
                to_subscribe.push(mine.addr);
                if let Some(client) = setup.handle.upgrade() {
                    tokio::spawn(async move { client.address_made(mine).await });
                }
            }
        }
        ServerFrame::AddrRejected {
            addr,
            code,
            message,
        } => {
            let Some(mine) = lock(book).get(&addr).cloned() else {
                return;
            };
            match (mine.state, code) {
                // The value is taken (by chance, or by somebody who
                // learned it): another is drawn.
                (AddressState::Creating, ErrorCode::Exists) => {
                    lock(book).refused(&addr);
                    if let Some(client) = setup.handle.upgrade() {
                        tokio::spawn(async move {
                            client.offer_address(mine.account, mine.device, false).await
                        });
                    }
                }
                // The relay no longer keeps it (it went unused past the
                // message lifetime, or the relay lost it), or it is not
                // this device's to read: forgotten, and a new one made
                // and given in its place. The contact sending to the old
                // one is told it is gone and falls back meanwhile.
                (AddressState::Live, ErrorCode::NotFound | ErrorCode::BadSignature) => {
                    lock(book).confirmed(&addr, true);
                    if let Some(client) = setup.handle.upgrade() {
                        tokio::spawn(async move {
                            client.offer_address(mine.account, mine.device, false).await
                        });
                    }
                }
                (AddressState::Deleting, ErrorCode::NotFound) => {
                    lock(book).confirmed(&addr, true);
                }
                (state, code) => {
                    // Asked again on the next connection.
                    debug!(
                        "the relay refused a mailbox address request ({state:?}): {message} ({code:?})"
                    );
                }
            }
        }
        ServerFrame::Subscribed { count } => {
            debug!("reading {count} mailbox address(es) on the anonymous connection");
        }
        _ => {}
    }
}

/// The relay refused envelope `id` as for nobody it knows: if it was
/// sealed to a contact's address, the address is gone, so it is forgotten
/// and the twin sealed to their device takes the envelope's place. The
/// twin, to send now; `None` for any other envelope.
fn fall_back(setup: &Setup, outbox: &mut Outbox, id: &str) -> Option<Envelope> {
    let (address, fallback) = outbox.fall_back(id)?;
    let book = setup.addresses.as_ref()?;
    let device = lock(book).forget_address(&address);
    debug!("an address a contact gave is gone; sending to their device instead");
    // Ask them for a new one, with the one they have from this device.
    if let Some(device) = device {
        let account = lock(book).mine_for(&device).map(|m| m.account);
        if let Some(account) = account
            && let Some(client) = setup.handle.upgrade()
        {
            tokio::spawn(async move { client.offer_address(account, device, true).await });
        }
    }
    Some(fallback)
}

/// Our bundle, with prekeys when we keep sessions.
fn publish_frame(setup: &Setup) -> anyhow::Result<ClientFrame> {
    let bundle = match &setup.sessions {
        Some(sessions) => {
            let prekeys = sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .prekeys_for_publish(&setup.identity, now_ms())?;
            setup.identity.key_bundle_with(prekeys)
        }
        None => setup.identity.key_bundle(),
    };
    // Advertise the protocol-v4 ratchet, but only when we actually publish
    // ML-KEM keys, since v4 needs the post-quantum handshake; and groups
    // when the front end keeps a groups engine.
    let mut caps: Vec<String> = Vec::new();
    if bundle.supports_post_quantum() {
        caps.extend(crate::BUNDLE_CAPABILITIES.iter().map(|c| (*c).to_owned()));
    }
    if setup.groups.load(Ordering::Relaxed) {
        caps.push(silver_protocol::bundle::capability::GROUPS.to_owned());
    }
    // With a device state: a linked device says whose it is, a primary
    // lists its devices, and either reads sync and may be sent to per
    // device (section 14).
    let bundle = match &setup.devices {
        Some(devices) => {
            let devices = lock(devices);
            caps.push(silver_protocol::bundle::capability::DEVICES.to_owned());
            match devices.certificate() {
                Some(certificate) => bundle.as_device_of(certificate.clone()),
                None => bundle.with_devices(&setup.identity, devices.devices().to_vec())?,
            }
        }
        None => bundle,
    };
    let bundle = if caps.is_empty() {
        bundle
    } else {
        bundle.with_caps(&setup.identity, caps)
    };
    Ok(ClientFrame::Publish {
        bundle,
        invite: setup.invite_token.clone(),
    })
}

/// What became of a frame handed to [`send_frame`].
#[derive(PartialEq, Eq)]
enum Handed {
    /// Written to a connection.
    Sent,
    /// The anonymous connection is not ready; try again on `Ready`.
    Waiting,
    /// The authenticated connection is broken.
    Broken,
}

/// Hand a frame to the relay on whichever connection submits.
async fn send_frame(sink: &mut WsSink, submission: &mut Submission, frame: ClientFrame) -> Handed {
    match submission {
        Submission::Anonymous(submitter) => {
            if !submitter.ready {
                return Handed::Waiting;
            }
            if submitter.submit(frame).await {
                Handed::Sent
            } else {
                // The task is gone. Its event channel closes with it, and
                // the session loop takes that as the anonymous connection
                // lost for good, where --require-anonymous is honoured;
                // switching to the authenticated connection here would
                // not be. Until then the frame waits.
                submitter.ready = false;
                Handed::Waiting // resent on the next flush
            }
        }
        Submission::Withheld => Handed::Waiting,
        Submission::Authenticated => {
            if sink.send(text(&frame)).await.is_ok() {
                Handed::Sent
            } else {
                Handed::Broken
            }
        }
    }
}

/// Hand one envelope to the relay on whichever connection submits. `false`
/// means the authenticated connection is broken.
async fn submit(sink: &mut WsSink, submission: &mut Submission, envelope: Envelope) -> bool {
    send_frame(sink, submission, ClientFrame::Send { envelope }).await != Handed::Broken
}

/// Send the next chunks of an upload, keeping [`UPLOAD_WINDOW`] in flight.
/// `false` means the authenticated connection is broken.
async fn pump_upload(
    sink: &mut WsSink,
    submission: &mut Submission,
    blob: &str,
    uploads: &mut HashMap<String, Upload>,
) -> bool {
    let Some(upload) = uploads.get_mut(blob) else {
        return true;
    };
    let total = upload.chunks.len();
    while upload.sent < total && upload.sent.saturating_sub(upload.acked) < UPLOAD_WINDOW {
        let frame = ClientFrame::BlobPut {
            blob: blob.to_owned(),
            index: upload.sent as u32,
            total: total as u32,
            data: upload.chunks[upload.sent].clone(),
        };
        match send_frame(sink, submission, frame).await {
            Handed::Sent => upload.sent += 1,
            Handed::Waiting => return true,
            Handed::Broken => return false,
        }
    }
    true
}

/// Send `BlobGet` for downloads that have not asked yet.
async fn request_downloads(
    sink: &mut WsSink,
    submission: &mut Submission,
    downloads: &mut HashMap<String, Download>,
) -> bool {
    for (blob, download) in downloads.iter_mut().filter(|(_, d)| !d.requested) {
        let frame = ClientFrame::BlobGet { blob: blob.clone() };
        match send_frame(sink, submission, frame).await {
            Handed::Sent => download.requested = true,
            Handed::Waiting => return true,
            Handed::Broken => return false,
        }
    }
    true
}

/// After the submitting connection changed, push transfers along again.
/// Chunks sent but not acknowledged are sent once more, and every unfinished
/// download is asked for again; the relay ignores duplicate chunks and the
/// client ignores chunks it already has.
async fn resume_transfers(
    sink: &mut WsSink,
    submission: &mut Submission,
    uploads: &mut HashMap<String, Upload>,
    downloads: &mut HashMap<String, Download>,
) -> bool {
    let blobs: Vec<String> = uploads.keys().cloned().collect();
    for blob in blobs {
        if let Some(upload) = uploads.get_mut(&blob) {
            upload.sent = upload.acked;
        }
        if !pump_upload(sink, submission, &blob, uploads).await {
            return false;
        }
    }
    for download in downloads.values_mut() {
        download.requested = false;
    }
    request_downloads(sink, submission, downloads).await
}

/// Apply a relay answer about a blob to the transfer it belongs to.
async fn handle_blob_frame(
    frame: ServerFrame,
    sink: &mut WsSink,
    submission: &mut Submission,
    uploads: &mut HashMap<String, Upload>,
    downloads: &mut HashMap<String, Download>,
) -> bool {
    match frame {
        ServerFrame::BlobAck { blob, complete, .. } => {
            let Some(upload) = uploads.get_mut(&blob) else {
                return true;
            };
            // An acknowledgement for a chunk not sent is the relay's
            // mistake or its game; counting it would take `acked` past
            // `sent` and the window arithmetic with it.
            if upload.acked >= upload.sent {
                debug!("an acknowledgement for a chunk of {blob} that was not sent; ignored");
                return true;
            }
            upload.acked += 1;
            let total = upload.chunks.len();
            report(&upload.progress, upload.acked, total);
            if complete || upload.acked >= total {
                if let Some(upload) = uploads.remove(&blob) {
                    let _ = upload.reply.send(Ok(()));
                }
                return true;
            }
            pump_upload(sink, submission, &blob, uploads).await
        }
        ServerFrame::BlobRejected {
            blob,
            code,
            message,
        } => {
            let error = || ClientError::Blob(format!("{message} ({code:?})"));
            if let Some(upload) = uploads.remove(&blob) {
                let _ = upload.reply.send(Err(error()));
            }
            if let Some(download) = downloads.remove(&blob) {
                let _ = download.reply.send(Err(error()));
            }
            true
        }
        ServerFrame::BlobChunk {
            blob,
            index,
            total,
            data,
        } => {
            let Some(download) = downloads.get_mut(&blob) else {
                return true;
            };
            let expected = download.chunks.len();
            if total as usize != expected || index as usize >= expected {
                if let Some(download) = downloads.remove(&blob) {
                    let _ = download.reply.send(Err(ClientError::Blob(
                        "the relay's chunk count does not match the message".into(),
                    )));
                }
                return true;
            }
            // A chunk is a fixed size plus its tag; anything larger is not
            // a chunk of this file, whatever the relay says.
            if data.len() > silver_protocol::blob::MAX_CHUNK_CIPHERTEXT {
                if let Some(download) = downloads.remove(&blob) {
                    let _ = download.reply.send(Err(ClientError::Blob(
                        "the relay sent a chunk larger than a chunk can be".into(),
                    )));
                }
                return true;
            }
            let slot = &mut download.chunks[index as usize];
            if slot.is_none() {
                *slot = Some(data);
                download.received += 1;
            }
            report(&download.progress, download.received, expected);
            if download.received == expected
                && let Some(download) = downloads.remove(&blob)
            {
                let chunks = download.chunks.into_iter().flatten().collect();
                let _ = download.reply.send(Ok(chunks));
            }
            true
        }
        _ => true,
    }
}

/// Resend everything the relay has not accepted yet. It ignores ids it
/// already holds, so this is safe to do after every reconnect.
async fn flush_outbox(sink: &mut WsSink, submission: &mut Submission, outbox: &Outbox) -> bool {
    let queued: Vec<Envelope> = outbox.iter().cloned().collect();
    for envelope in queued {
        if !submit(sink, submission, envelope).await {
            return false;
        }
    }
    true
}

/// The relay took envelope `id`. A message sent to several devices is
/// reported sent once every one of its envelopes is.
async fn accepted(
    id: String,
    outbox: &mut Outbox,
    pending: &PendingIds,
    fanouts: &mut FanOuts,
    ev_tx: &mpsc::Sender<ClientEvent>,
) {
    outbox.remove(&id);
    sync_pending(pending, outbox);
    match fanouts.done(&id) {
        Settled::Alone => {
            let _ = ev_tx.send(ClientEvent::Sent { id }).await;
        }
        Settled::Message(message) => {
            let _ = ev_tx.send(ClientEvent::Sent { id: message }).await;
        }
        Settled::Waiting | Settled::Failed => {}
    }
}

/// The relay refused envelope `id`. For a message sent to several devices:
/// a refusal of the envelope to the recipient's primary is the message's;
/// a copy refused as for a device the relay does not deliver to means the
/// device is gone, and the sender learns so; any other refused copy is
/// reported and the message still counts as sent once the rest are.
#[allow(clippy::too_many_arguments)]
async fn refused(
    id: String,
    code: ErrorCode,
    message: String,
    outbox: &mut Outbox,
    pending: &PendingIds,
    fanouts: &mut FanOuts,
    setup: &Setup,
    ev_tx: &mpsc::Sender<ClientEvent>,
    retry_at: &mut Option<tokio::time::Instant>,
) {
    if code == ErrorCode::RateLimited {
        // Not a verdict on the message: keep it and try again.
        if retry_at.is_none() {
            *retry_at = Some(tokio::time::Instant::now() + RATE_LIMIT_RETRY);
            let _ = ev_tx
                .send(ClientEvent::Error(format!(
                    "the relay is rate limiting; retrying {} queued message(s) in {}s",
                    outbox.iter().count(),
                    RATE_LIMIT_RETRY.as_secs()
                )))
                .await;
        }
        debug!("rate limited on envelope {id}");
        return;
    }
    outbox.remove(&id);
    sync_pending(pending, outbox);
    let reason = format!("{message} ({code:?})");
    let Some(copy) = fanouts.copy(&id).cloned() else {
        let _ = ev_tx.send(ClientEvent::Rejected { id, reason }).await;
        return;
    };
    if copy.primary {
        fanouts.fail(&copy.message);
        let _ = ev_tx
            .send(ClientEvent::Rejected {
                id: copy.message.clone(),
                reason,
            })
            .await;
    } else if code == ErrorCode::NotFound {
        debug!(
            "a copy for a device of {}… was refused as unknown: the device is gone",
            copy.account.short()
        );
        if let Some(sessions) = &setup.sessions
            && let Err(e) = lock(sessions).forget(&copy.device)
        {
            warn!("could not drop sessions with a gone device: {e:#}");
        }
        lock(&setup.known.bundles).remove(&copy.device);
        lock(&setup.known.checks).remove(&copy.account);
        setup.known.drop_addresses(&copy.device);
        let _ = ev_tx
            .send(ClientEvent::DeviceGone {
                account: copy.account,
                device: copy.device,
            })
            .await;
    } else {
        let _ = ev_tx
            .send(ClientEvent::Error(format!(
                "a copy for a device of {}… was refused: {reason}",
                copy.account.short()
            )))
            .await;
    }
    if let Settled::Message(message) = fanouts.done(&id) {
        let _ = ev_tx.send(ClientEvent::Sent { id: message }).await;
    }
}

/// If `content` is an identity-lifecycle statement, the event to raise for
/// it; otherwise `None`. The statement's own signatures are checked here,
/// so the front end sees only valid ones (it still confirms the statement
/// is about a contact it has pinned before acting).
fn lifecycle_event(content: &Content) -> Option<ClientEvent> {
    match content {
        Content::Revocation(revocation) if revocation.verify().is_ok() => {
            Some(ClientEvent::PeerRevoked {
                revocation: revocation.clone(),
            })
        }
        Content::Succession(succession) if succession.verify().is_ok() => {
            Some(ClientEvent::PeerSucceeded {
                succession: succession.clone(),
            })
        }
        _ => None,
    }
}

/// Open an incoming envelope and report what it held.
///
/// A plain body is not reported here but returned, for the caller to
/// attribute and deliver through [`Holds`], in order with whatever else
/// from the same sender is held back: one that came with a handshake the
/// sender started waits for the key the handshake claimed to be checked
/// against the one the relay publishes (`docs/design/dh-rotation.md`
/// section 4.2), and one carrying a device certificate may wait for its
/// account's device list.
async fn deliver(
    setup: &Setup,
    envelope: Envelope,
    ev_tx: &mpsc::Sender<ClientEvent>,
) -> Option<Held> {
    let id = envelope.id.clone();
    // To this device's id, or to an address it made (section 7.6).
    let owns = |addr: &UserId| {
        setup
            .addresses
            .as_ref()
            .is_some_and(|book| lock(book).owns(addr))
    };
    let opened = match open_bytes_at(&setup.identity, &envelope, owns) {
        Ok(opened) => opened,
        Err(e) => {
            warn!("dropping undecryptable envelope {id}: {e}");
            let _ = ev_tx
                .send(ClientEvent::Error(format!(
                    "could not open envelope {id}: {e}"
                )))
                .await;
            return None;
        }
    };
    let from = opened.from;
    // Mail at an address is this device's as much as mail at its id, and
    // is reported as to its id: which address it came to is between this
    // device and the relay.
    let to = setup.identity.user_id();
    // The key a handshake the peer started claimed as their own, when this
    // envelope carried one. Set on the one path that continues past the
    // match, the session body; every other path returns from inside it.
    let claimed: Option<silver_protocol::DhPublic>;
    let (plain, forward_secret) = match Body::decode(&opened.body) {
        Ok(Body::Plain {
            sent_at_ms,
            sequence,
            content,
            caps,
            head,
            device,
            id: message_id,
        }) => {
            return Some(Held {
                received: Received {
                    envelope_id: id,
                    from,
                    to,
                    signed: opened.signed,
                    forward_secret: false,
                    sent_at_ms,
                    sequence,
                    content,
                    caps,
                    head,
                    device: device.map(|d| *d),
                    message_id,
                },
                stage: Stage::Attribute,
            });
        }
        Ok(Body::Ratchet(body)) => {
            let Some(sessions) = &setup.sessions else {
                let _ = ev_tx
                    .send(ClientEvent::Undecryptable {
                        hint: None,
                        id,
                        reason:
                            "it was sent under a forward-secret session but this client keeps none"
                                .into(),
                    })
                    .await;
                return None;
            };
            let result = sessions.lock().unwrap_or_else(|e| e.into_inner()).decrypt(
                &setup.identity,
                from,
                &body,
                now_ms(),
            );
            match result {
                Ok((plain, established)) => {
                    // A session the device started afresh: it may be a
                    // reinstall or a restore, which keeps none of the
                    // addresses it made, so the one it gave this device
                    // is no longer read. Forgotten; it is asked for a new
                    // one (`docs/design/addresses.md`, "Backups and
                    // restore").
                    if established.is_some()
                        && let Some(book) = &setup.addresses
                    {
                        lock(book).forget_theirs(&from);
                    }
                    claimed = established;
                    (plain, true)
                }
                Err(e) => {
                    // Only a failure inside a session this client holds
                    // says who wrote the message; anything else takes the
                    // sender's word for the sender.
                    let hint = e.from_a_known_session().then_some(from);
                    warn!("undecryptable session message {id} claiming to be from {from}: {e}");
                    let _ = ev_tx
                        .send(ClientEvent::Undecryptable {
                            hint,
                            id,
                            reason: e.to_string(),
                        })
                        .await;
                    return None;
                }
            }
        }
        Ok(Body::Group(body)) => {
            let _ = ev_tx
                .send(ClientEvent::Group {
                    from,
                    id,
                    body: Box::new(body),
                })
                .await;
            return None;
        }
        Err(e) => {
            warn!("malformed body in envelope {id} from {from}: {e}");
            let _ = ev_tx
                .send(ClientEvent::Error(format!(
                    "could not read envelope {id}: {e}"
                )))
                .await;
            return None;
        }
    };
    match Body::decode(&plain) {
        Ok(Body::Plain {
            sent_at_ms,
            sequence,
            content,
            caps,
            head,
            device,
            id: message_id,
        }) => {
            let received = Received {
                envelope_id: id,
                from,
                to,
                signed: opened.signed,
                forward_secret,
                sent_at_ms,
                sequence,
                content,
                caps,
                head,
                device: device.map(|d| *d),
                message_id,
            };
            // A session the peer started is checked against the key the
            // relay publishes for the sender whatever is pinned: a key
            // that matches the pin may still be one they have since
            // replaced, and a linked device's key is pinned nowhere, the
            // pins being kept by account (`docs/design/dh-rotation.md`
            // section 4.2). The lookup is of the sender, the device
            // itself for a linked device.
            let stage = match claimed {
                Some(claimed) => Stage::Key(claimed),
                None => Stage::Attribute,
            };
            return Some(Held { received, stage });
        }
        Ok(Body::Ratchet(_) | Body::Group(_)) => {
            unchecked_session(claimed, from, ev_tx).await;
            let _ = ev_tx
                .send(ClientEvent::Error(format!(
                    "envelope {id} nests another body inside a session; dropped"
                )))
                .await;
        }
        Err(e) => {
            unchecked_session(claimed, from, ev_tx).await;
            let _ = ev_tx
                .send(ClientEvent::Error(format!(
                    "could not read envelope {id}: {e}"
                )))
                .await;
        }
    }
    None
}

/// A plain body held back until it can be attributed, and what it is
/// waiting for.
struct Held {
    received: Received,
    stage: Stage,
}

enum Stage {
    /// It came with a handshake the sender started, which claimed this
    /// key: the session is reported, and the body goes on, once the key
    /// the relay publishes for the sender is known (or cannot be).
    Key(silver_protocol::DhPublic),
    /// To be attributed: at once, unless it carries a device certificate
    /// for a device this client cannot place on its account's list.
    Attribute,
    /// It carries a certificate for a device of this account, which is
    /// looked up: the device must be on its list and not revoked.
    Device(UserId),
}

/// What the lookup a held body waits for answered; `None` when the relay
/// could not be asked, did not answer in time, or its answer was refused.
type Answered = Option<Lookup>;

/// Plain bodies held back, per sender in the order they arrived, and the
/// lookups they wait on. Everything after a held body from the same
/// sender waits behind it, so a conversation is shown in the order it
/// was sent and nothing from a device slips past the check its first
/// message is waiting on. They outlive one connection: what is held when
/// the connection goes is delivered as if its lookups went unanswered
/// rather than lost.
#[derive(Default)]
struct Holds {
    queues: HashMap<UserId, VecDeque<Held>>,
    waits: tokio::task::JoinSet<(UserId, Answered)>,
}

/// How long a held body waits for the relay to answer the lookup it
/// needs before it is decided as if no answer came. A relay answers a
/// lookup in one round trip; this is for one that has stopped answering
/// without the connection knowing yet.
const KEY_CHECK_TIMEOUT: Duration = Duration::from_secs(20);

/// What attributing a plain body came to.
enum Attribution {
    /// From this account (the sender's own, or the one its verified
    /// certificate names).
    Account(UserId),
    /// Not to be shown, and why.
    Refused(&'static str),
    /// Carries a certificate for a device of this account that this
    /// client cannot place: look the account up and decide by its list.
    Ask(UserId),
}

/// Attribute a plain body without asking the relay, if that can be done
/// (`docs/PROTOCOL.md` section 14): a body with a device certificate is
/// from the account the certificate names once the certificate verifies
/// for the key that sealed the envelope, and the device is neither one
/// the account has revoked nor one missing from its list as last seen.
fn attribute(setup: &Setup, received: &Received) -> Attribution {
    let Some(certificate) = &received.device else {
        return Attribution::Account(received.from);
    };
    // Presented by the device for itself, so both signatures (section
    // 14.1): a certificate the account minted for a key whose holder
    // never signed it is not the sender's.
    if certificate.verify_presented().is_err() || certificate.device != received.from {
        return Attribution::Refused("claimed a device certificate that does not verify");
    }
    let account = certificate.account;
    let device = received.from;
    // A certificate does not expire: it says the device was enrolled,
    // not that it still is. A revocation this client has seen says it is
    // not, whatever the relay answers now or does not.
    if setup.known.is_revoked(&account, &device) {
        return Attribution::Refused("came from a device its account has revoked");
    }
    // One of this account's own devices: our own list decides, and the
    // primary, whose list it is, needs nobody else's word.
    if let Some(devices) = &setup.devices {
        let d = lock(devices);
        if d.account() == account {
            if d.is_revoked(&device) {
                return Attribution::Refused("came from a device this account has revoked");
            }
            if d.is_ours(&device) {
                return Attribution::Account(account);
            }
            if !d.is_linked() {
                return Attribution::Refused(
                    "came from a device that is not on this account's list",
                );
            }
            return Attribution::Ask(account);
        }
    }
    // A bundle for it is kept only while it is on the account's list as
    // last looked up, and dropped when it is revoked.
    let listed = lock(&setup.known.bundles)
        .get(&device)
        .is_some_and(|b| b.account() == Some(&account));
    if listed {
        Attribution::Account(account)
    } else {
        // A device of theirs this client has no bundle for: the account
        // is looked up now, which also fetches the device's bundle for
        // the next message to it (5.2).
        Attribution::Ask(account)
    }
}

/// Decide a body from `device`, certified as `account`'s, by what a
/// lookup of the account answered. A device the account revoked, or that
/// its signed list does not name, is not the account's. With no answer
/// the body is taken on its certificate unless a revocation of the device
/// is known here: a relay that withholds the answer withholds it from the
/// first message of a newly linked device as much as from a revoked one,
/// and it is the remembered revocation that keeps the second out.
fn decide_device(
    setup: &Setup,
    account: UserId,
    device: UserId,
    answered: Option<&Lookup>,
) -> Attribution {
    let Some(lookup) = answered else {
        return if setup.known.is_revoked(&account, &device) {
            Attribution::Refused("came from a device its account has revoked")
        } else {
            Attribution::Account(account)
        };
    };
    if lookup
        .device_revocations
        .iter()
        .any(|r| r.device == device && r.account == account)
    {
        // The certificate it presented makes it known as the account's,
        // so the revocation is placed, and remembered.
        setup.known.note_revoked(account, device);
        return Attribution::Refused("came from a device its account has revoked");
    }
    let listed = lookup.bundle.as_ref().is_some_and(|b| {
        b.user_id == account
            && b.device_of.is_none()
            && b.devices.iter().any(|d| d.device == device)
    });
    if listed {
        Attribution::Account(account)
    } else {
        Attribution::Refused("came from a device that is not on its account's list")
    }
}

/// Move `sender`'s held bodies on: report, attribute and deliver from the
/// front of the queue until one needs a lookup, and return what to look
/// up for it. `answer` is what the lookup the front body was waiting on
/// answered, when it has. The heads carried by what was delivered, from
/// senders whose heads are taken, are added to `heads`.
async fn advance(
    setup: &Setup,
    holds: &mut Holds,
    sender: UserId,
    mut answer: Option<Answered>,
    ev_tx: &mpsc::Sender<ClientEvent>,
    heads: &mut Vec<(UserId, silver_protocol::LogHead)>,
) -> Option<UserId> {
    loop {
        let queue = holds.queues.get_mut(&sender)?;
        let Some(front) = queue.front_mut() else {
            holds.queues.remove(&sender);
            return None;
        };
        match front.stage {
            Stage::Key(claimed) => {
                let Some(answered) = answer.take() else {
                    return Some(sender);
                };
                front.stage = Stage::Attribute;
                let published = match answered {
                    Some(lookup) => {
                        raise_revoked(setup, sender, &lookup, ev_tx).await;
                        // Settled answers are checked already; what goes
                        // to the front end to pin is checked once more.
                        lookup
                            .bundle
                            .filter(|b| b.user_id == sender && b.verify().is_ok())
                    }
                    None => None,
                };
                let _ = ev_tx
                    .send(ClientEvent::SessionEstablished {
                        peer: sender,
                        initiated_by_us: false,
                        identity_dh: Some(claimed),
                        published: published.map(Box::new),
                    })
                    .await;
            }
            Stage::Attribute => match attribute(setup, &front.received) {
                Attribution::Ask(account) => front.stage = Stage::Device(account),
                attribution => {
                    let held = queue.pop_front().expect("the front is there");
                    settle_received(setup, held.received, attribution, ev_tx, heads).await;
                }
            },
            Stage::Device(account) => {
                let Some(answered) = answer.take() else {
                    return Some(account);
                };
                if let Some(lookup) = &answered {
                    raise_revoked(setup, account, lookup, ev_tx).await;
                }
                let attribution = decide_device(setup, account, sender, answered.as_ref());
                // A device of theirs this client had no bundle for, now
                // taken as theirs: the list the bundle pinned for them
                // predates it, so the next message to them fetches the
                // account afresh, as a lookup of ours would otherwise not
                // for a while, and the device gets its copy (5.2).
                if matches!(attribution, Attribution::Account(_)) {
                    lock(&setup.known.checks).remove(&account);
                }
                let held = queue.pop_front().expect("the front is there");
                settle_received(setup, held.received, attribution, ev_tx, heads).await;
            }
        }
    }
}

/// Take in what a lookup a held body waited on answered, as
/// [`Client::lookup_full`] does, and tell the front end of the device
/// revocations in it that this client could place.
async fn raise_revoked(
    setup: &Setup,
    user_id: UserId,
    lookup: &Lookup,
    ev_tx: &mpsc::Sender<ClientEvent>,
) {
    for revocation in setup.known.absorb(user_id, lookup) {
        let _ = ev_tx.send(ClientEvent::DeviceRevoked { revocation }).await;
    }
}

/// Deliver an attributed body, or say why it was not.
async fn settle_received(
    setup: &Setup,
    received: Received,
    attribution: Attribution,
    ev_tx: &mpsc::Sender<ClientEvent>,
    heads: &mut Vec<(UserId, silver_protocol::LogHead)>,
) {
    match attribution {
        Attribution::Account(account) => {
            plain_received(setup, received, account, ev_tx, heads).await;
        }
        Attribution::Refused(why) => {
            warn!(
                "envelope {} from {} {why}; dropped",
                received.envelope_id, received.from
            );
            let _ = ev_tx
                .send(ClientEvent::Error(format!(
                    "a message from {}… {why}; dropped",
                    received.from.short()
                )))
                .await;
        }
        Attribution::Ask(_) => unreachable!("asked for before it is settled"),
    }
}

/// Ask the relay what a held body from `sender` waits on: `target`'s
/// bundle. The answer arrives as a frame in the session loop, so the wait
/// happens off it. `false` means the connection is broken.
async fn ask(
    sink: &mut WsSink,
    lookups: &mut Lookups,
    holds: &mut Holds,
    sender: UserId,
    target: UserId,
) -> bool {
    debug!("a message from {sender} waits on a lookup of {target}");
    let (tx, rx) = oneshot::channel();
    if sink
        .send(text(&ClientFrame::Lookup { user_id: target }))
        .await
        .is_err()
    {
        return false;
    }
    lookups.entry(target).or_default().push(tx);
    holds.waits.spawn(async move {
        let answered = match tokio::time::timeout(KEY_CHECK_TIMEOUT, rx).await {
            Ok(Ok(Ok(lookup))) => Some(lookup),
            _ => None,
        };
        (sender, answered)
    });
    true
}

/// Deliver everything still held when the connection has gone, deciding
/// each body as if its lookups went unanswered: under the pin rule for a
/// session's key (`docs/design/dh-rotation.md` section 4.2), by what is
/// known here for a device.
async fn release_all(setup: &Setup, holds: &mut Holds, ev_tx: &mpsc::Sender<ClientEvent>) {
    holds.waits.shutdown().await;
    let senders: Vec<UserId> = holds.queues.keys().copied().collect();
    for sender in senders {
        let mut answer = None;
        while advance(setup, holds, sender, answer.take(), ev_tx, &mut Vec::new())
            .await
            .is_some()
        {
            answer = Some(None);
        }
    }
}

/// A session the peer started came with a body that is not a plain one,
/// so there is nothing to hold back for the check: report the session as
/// unchecked, and the front end applies the pin rule.
async fn unchecked_session(
    claimed: Option<silver_protocol::DhPublic>,
    from: UserId,
    ev_tx: &mpsc::Sender<ClientEvent>,
) {
    if let Some(claimed) = claimed {
        let _ = ev_tx
            .send(ClientEvent::SessionEstablished {
                peer: from,
                initiated_by_us: false,
                identity_dh: Some(claimed),
                published: None,
            })
            .await;
    }
}

/// Whether the transparency log head carried by a message from `from`,
/// on behalf of `account`, is taken to compare with our own. A head is a
/// claim that the relay showed its sender a log; a fork or a withheld
/// entry it points to is raised as an alarm about the relay. Anybody can
/// write to anybody, so only a contact's word is taken (the front end's
/// contacts, as last synced); a client that keeps no contact list takes
/// it from a peer it has written to on a session, which is the nearest
/// thing to a contact it can tell.
fn head_taken(setup: &Setup, account: &UserId, from: &UserId) -> bool {
    if let Some(keys) = &setup.contact_keys {
        return lock(keys).contains_key(account);
    }
    setup
        .sessions
        .as_ref()
        .is_some_and(|s| lock(s).has_sent_to(from))
}

/// A plain body as it came out of an envelope, before it is attributed.
struct Received {
    envelope_id: String,
    /// The key that sealed the envelope: a device's, which may be a linked
    /// device of the account the message is from.
    from: UserId,
    to: UserId,
    signed: bool,
    forward_secret: bool,
    sent_at_ms: u64,
    sequence: Sequence,
    content: Content,
    caps: Vec<String>,
    head: Option<silver_protocol::LogHead>,
    device: Option<silver_protocol::DeviceCertificate>,
    /// The body's own id, which is the message's (SM-P-14). The envelope
    /// id is kept for the log line only: it is the relay's to choose.
    message_id: String,
}

/// Report a plain body attributed to `account` (`docs/PROTOCOL.md`
/// section 14, and [`attribute`]): `sync` is taken from this account's
/// own devices only, and a device list from the primary is applied; a
/// device revocation ends the sessions with the device; a text or file
/// from a sender that did not address this account's other devices is
/// passed on to them by the primary.
async fn plain_received(
    setup: &Setup,
    received: Received,
    account: UserId,
    ev_tx: &mpsc::Sender<ClientEvent>,
    heads: &mut Vec<(UserId, silver_protocol::LogHead)>,
) {
    let Received {
        envelope_id: _,
        from,
        to,
        signed,
        forward_secret,
        sent_at_ms,
        sequence,
        content,
        caps,
        head,
        device,
        message_id,
    } = received;
    let id = message_id;
    match content {
        Content::Sync(sync) => {
            let ours = setup.devices.as_ref().is_some_and(|d| {
                let d = lock(d);
                from != d.me() && d.is_ours(&from) && account == d.account()
            });
            if !ours {
                debug!(
                    "sync content from {}…, not a device of ours; dropped",
                    from.short()
                );
                return;
            }
            if let Sync::Devices { devices, revoked } = &sync
                && let Some(state) = &setup.devices
            {
                let mut state = lock(state);
                if state.is_linked() && from == state.account() {
                    match state.set_list(devices.clone(), revoked.clone(), &setup.identity) {
                        Ok(newly) => {
                            let account = state.account();
                            for device in newly {
                                setup.known.note_revoked(account, device);
                            }
                        }
                        Err(e) => {
                            warn!("the device list the primary sent does not hold up: {e:#}");
                            return;
                        }
                    }
                } else {
                    debug!("a device list from a device that is not the primary; ignored");
                }
            }
            let _ = ev_tx
                .send(ClientEvent::Sync {
                    device: from,
                    sync: Box::new(sync),
                })
                .await;
        }
        Content::Provision(provision) => {
            let _ = ev_tx
                .send(ClientEvent::Provision {
                    from,
                    provision: Box::new(provision),
                })
                .await;
        }
        Content::DeviceRevocation(revocation) => {
            // A revocation is the word of the account it names about one
            // of its own devices, and proves only that; it binds a device
            // this client already knows as that account's: listed by it
            // when last looked up, or by the certificate in the device's
            // own bundle. A statement about anyone else's device, or
            // about a device we know nothing of, is not ours to act on:
            // otherwise a stranger could drop the sessions with a
            // contact's device by signing one (PROTOCOL.md section 14.2).
            // A device we have not looked up is learned about with its
            // account's next lookup, which carries the statement again.
            match setup.known.account_of(&revocation.device) {
                Some(account) if revocation.verify_for(&account).is_ok() => {}
                _ => {
                    debug!("a device revocation we cannot place with its account; dropped");
                    return;
                }
            }
            // Remembered, so that what the device sends in the account's
            // name later is refused (`attribute`).
            setup
                .known
                .note_revoked(revocation.account, revocation.device);
            let _ = ev_tx.send(ClientEvent::DeviceRevoked { revocation }).await;
        }
        Content::Address { addr, ask } => {
            // A contact's device gave this one an address to seal to in
            // place of its id. Taken from contacts only: what a stranger
            // asks for makes nothing on the relay.
            let Some(book) = &setup.addresses else {
                return;
            };
            if !is_contact(setup, &account) {
                debug!(
                    "a mailbox address from {}…, not a contact; ignored",
                    account.short()
                );
                return;
            }
            lock(book).set_theirs(from, addr);
            if let Some(client) = setup.handle.upgrade() {
                tokio::spawn(async move { client.offer_address(account, from, ask).await });
            }
        }
        content => {
            if let Some(event) = lifecycle_event(&content) {
                let _ = ev_tx.send(event).await;
                return;
            }
            // A contact's device that understands addresses and has none
            // from this one, or has given none: one is offered (section
            // 7.6), at most once a day where there is nothing to make.
            if caps.iter().any(|c| c == capability::ADDRESSES)
                && let Some(book) = &setup.addresses
                && is_contact(setup, &account)
            {
                let wanted = {
                    let book = lock(book);
                    book.mine_for(&from).is_none() || book.should_ask(&from, now_ms())
                };
                if wanted && let Some(client) = setup.handle.upgrade() {
                    tokio::spawn(async move { client.offer_address(account, from, false).await });
                }
            }
            if let Some(head) = head
                && head_taken(setup, &account, &from)
            {
                heads.push((account, head));
            }
            lock(&setup.last_device).insert(account, from);
            // A sender that sealed to this account alone (a client before
            // 0.9.0): the primary passes a copy to the account's other
            // devices, which such a sender knows nothing of.
            let forwards = setup.devices.as_ref().is_some_and(|d| {
                let d = lock(d);
                !d.is_linked() && !d.siblings().is_empty()
            }) && !caps.iter().any(|c| c == capability::DEVICES)
                && matches!(content, Content::Text { .. } | Content::File { .. });
            if forwards && let Some(client) = setup.handle.upgrade() {
                let sync = Sync::Received {
                    from: account,
                    id: id.clone(),
                    sent_at_ms,
                    content: Box::new(content.clone()),
                };
                tokio::spawn(async move {
                    if let Err(e) = client.send_sync(sync).await {
                        debug!("passing a message on to our other devices: {e}");
                    }
                });
            }
            let _ = ev_tx
                .send(ClientEvent::Message(Box::new(Message {
                    id,
                    from: account,
                    to,
                    sent_at_ms,
                    sequence,
                    content,
                    forward_secret,
                    signed,
                    caps,
                    head,
                    device,
                })))
                .await;
        }
    }
}

/// Whether `account` is one of the front end's contacts.
fn is_contact(setup: &Setup, account: &UserId) -> bool {
    setup
        .contact_keys
        .as_ref()
        .is_some_and(|keys| lock(keys).contains_key(account))
}

pub(crate) type Ws = WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>;
type WsSink = futures_util::stream::SplitSink<Ws, WsMessage>;

/// Connect to a `wss://` relay once and report the pin of the key it
/// presented and whether its certificate chain is trusted. For choosing a
/// pin: what comes back is only as good as the path to the relay at that
/// moment, so compare it with what the operator published.
///
/// It makes the WebSocket upgrade request and then closes, so the relay
/// sees a connection from this address and the `Host` this client used;
/// it does not log in, publish, or say who is asking. (An earlier comment
/// here said nothing was sent, which was not so.)
pub async fn observe_relay(url: &str, options: &ConnectOptions) -> anyhow::Result<Observed> {
    if !url.trim_start().to_ascii_lowercase().starts_with("wss://") {
        anyhow::bail!("only a wss:// relay has a certificate to pin");
    }
    let (connector, seen) = observing_connector(options)?;
    let proxy = options.proxy.as_deref().map(Proxy::parse).transpose()?;
    let ws = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        open_websocket(url, connector, proxy.as_ref()),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect timed out"))??;
    drop(ws);
    seen.lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or_else(|| anyhow::anyhow!("the relay presented no certificate"))
}

/// Open the WebSocket, directly or through a CONNECT proxy. TLS (for
/// `wss://`) is always negotiated end to end with the relay by us.
pub(crate) async fn open_websocket(
    url: &str,
    connector: Connector,
    proxy: Option<&Proxy>,
) -> anyhow::Result<Ws> {
    let config = Some(relay_frame_limits());
    let Some(proxy) = proxy else {
        let (ws, _) =
            tokio_tungstenite::connect_async_tls_with_config(url, config, false, Some(connector))
                .await
                .map_err(describe_connect_error)?;
        return Ok(ws);
    };
    let request = url.into_client_request().map_err(describe_connect_error)?;
    let uri = request.uri();
    let host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("relay URL has no host"))?
        .to_owned();
    let port = uri.port_u16().unwrap_or(match uri.scheme_str() {
        Some("wss") => 443,
        _ => 80,
    });
    debug!(
        "tunnelling to {host}:{port} via proxy {}:{}",
        proxy.host, proxy.port
    );
    let stream = proxy.connect(&host, port).await?;
    let (ws, _) =
        tokio_tungstenite::client_async_tls_with_config(request, stream, config, Some(connector))
            .await
            .map_err(describe_connect_error)?;
    Ok(ws)
}

/// What the client will read in one WebSocket message.
///
/// Without this the library's default of 64 MiB stands, and a hostile
/// relay can make the client buffer that much per frame. The relay's own
/// frames are capped at `MAX_FRAME_BYTES`, but an answer to a lookup
/// carries the account's bundle and one for each of its devices, so the
/// client allows a handful of frames' worth rather than exactly one.
pub(crate) fn relay_frame_limits() -> tokio_tungstenite::tungstenite::protocol::WebSocketConfig {
    const FRAMES: usize = silver_protocol::device::MAX_DEVICES + 2;
    const CAP: usize = FRAMES * silver_protocol::wire::MAX_FRAME_BYTES;
    tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(CAP))
        .max_frame_size(Some(CAP))
}

/// Turn a failed WebSocket connect into a message a person can act on. An
/// HTTP status instead of an upgrade usually means a proxy or firewall on the
/// path answered instead of the relay, so include what it said.
fn describe_connect_error(err: tokio_tungstenite::tungstenite::Error) -> anyhow::Error {
    use tokio_tungstenite::tungstenite::Error as WsError;
    match err {
        WsError::Http(response) => {
            let status = response.status();
            let excerpt = response
                .body()
                .as_deref()
                .map(|body| text_excerpt(&String::from_utf8_lossy(body), 200))
                .unwrap_or_default();
            if excerpt.is_empty() {
                anyhow::anyhow!(
                    "HTTP {status} instead of a WebSocket upgrade (a proxy or firewall may be intercepting)"
                )
            } else {
                anyhow::anyhow!("HTTP {status} instead of a WebSocket upgrade: {excerpt}")
            }
        }
        other => anyhow::Error::new(other),
    }
}

/// The readable text of an HTML page: tags, scripts and styles removed,
/// whitespace collapsed, at most `max` characters.
fn text_excerpt(html: &str, max: usize) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = String::new();
    let mut count = 0;
    let mut last_space = true;
    let mut i = 0;
    while i < html.len() {
        if html[i..].starts_with('<') {
            let rest = &lower[i..];
            let block_end = if rest.starts_with("<script") {
                Some("</script>")
            } else if rest.starts_with("<style") {
                Some("</style>")
            } else {
                None
            };
            if let Some(close) = block_end {
                match rest.find(close) {
                    Some(end) => i += end + close.len(),
                    None => break,
                }
            } else {
                match html[i..].find('>') {
                    Some(end) => i += end + 1,
                    None => break,
                }
                if !last_space {
                    out.push(' ');
                    last_space = true;
                }
            }
            continue;
        }
        let ch = html[i..].chars().next().expect("in bounds");
        i += ch.len_utf8();
        if ch.is_whitespace() {
            if !last_space {
                out.push(' ');
                last_space = true;
            }
        } else {
            out.push(ch);
            last_space = false;
            count += 1;
            if count >= max {
                out.push('…');
                break;
            }
        }
    }
    out.trim().to_owned()
}

fn text(frame: &ClientFrame) -> WsMessage {
    WsMessage::Text(frame.encode().into())
}

/// Send the frames a tail step asked for and raise its events. `false`
/// when the relay connection is gone.
async fn dispatch(step: Step, sink: &mut WsSink, ev_tx: &mpsc::Sender<ClientEvent>) -> bool {
    for frame in &step.send {
        if sink.send(text(frame)).await.is_err() {
            return false;
        }
    }
    for event in step.events {
        let _ = ev_tx.send(event).await;
    }
    true
}

pub(crate) type WsStream = futures_util::stream::SplitStream<Ws>;

/// Read the next server frame, skipping control frames. Errors on close.
pub(crate) async fn read_frame(stream: &mut WsStream) -> anyhow::Result<ServerFrame> {
    loop {
        let msg = match stream.next().await {
            Some(Ok(m)) => m,
            Some(Err(e)) => anyhow::bail!("websocket error: {e}"),
            None => anyhow::bail!("connection closed"),
        };
        let text = match msg {
            WsMessage::Text(t) => t.as_str().to_owned(),
            WsMessage::Binary(b) => String::from_utf8(b.to_vec())?,
            WsMessage::Close(_) => anyhow::bail!("relay closed the connection"),
            WsMessage::Ping(_) | WsMessage::Pong(_) | WsMessage::Frame(_) => continue,
        };
        return Ok(tamed(ServerFrame::decode(&text)?));
    }
}

/// Longest stretch of a relay's own words passed on, in characters.
const RELAY_TEXT_MAX: usize = 300;

/// What a relay says in words, made fit to show: no control characters
/// (a terminal acts on escape sequences), nothing invisible, and no more
/// than [`RELAY_TEXT_MAX`] characters. The text becomes a disconnect
/// reason, an error the front end prints, a log line; the relay chooses
/// every byte of it.
fn relay_text(message: &str) -> String {
    files::printable(message, RELAY_TEXT_MAX)
}

/// `frame` with the free text in it made fit to show ([`relay_text`]),
/// done once where frames are read so no path that passes the text on
/// can forget to.
fn tamed(frame: ServerFrame) -> ServerFrame {
    match frame {
        ServerFrame::Error { code, message } => ServerFrame::Error {
            code,
            message: relay_text(&message),
        },
        ServerFrame::Rejected { id, code, message } => ServerFrame::Rejected {
            id,
            code,
            message: relay_text(&message),
        },
        ServerFrame::BlobRejected {
            blob,
            code,
            message,
        } => ServerFrame::BlobRejected {
            blob,
            code,
            message: relay_text(&message),
        },
        ServerFrame::AddrRejected {
            addr,
            code,
            message,
        } => ServerFrame::AddrRejected {
            addr,
            code,
            message: relay_text(&message),
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::{Known, Lookup, relay_text, tamed, text_excerpt};
    use silver_protocol::Identity;
    use silver_protocol::wire::{ErrorCode, ServerFrame};

    /// A device revocation is acted on only for a device known as the
    /// revoking account's: listed by it, now or when last looked up. One
    /// account's statement about another's device binds nothing.
    #[test]
    fn a_revocation_binds_only_a_device_known_as_the_accounts() {
        let alice = Identity::generate();
        let mallory = Identity::generate();
        let laptop = Identity::generate();
        let known = Known::new(None, None);
        let certificate = alice
            .certify_device(&laptop.user_id(), "laptop", 1)
            .unwrap();
        let listing = alice
            .key_bundle()
            .with_devices(&alice, vec![certificate])
            .unwrap();

        // Mallory's statement about a device she never listed.
        let forged = mallory.revoke_device(&laptop.user_id(), 2);
        let placed = known.absorb(
            mallory.user_id(),
            &Lookup {
                bundle: Some(mallory.key_bundle()),
                device_bundles: Vec::new(),
                device_revocations: vec![forged],
            },
        );
        assert!(placed.is_empty());
        assert!(!known.is_revoked(&mallory.user_id(), &laptop.user_id()));

        // Alice lists it, then revokes it and lists it no more: the
        // statement is about a device known as hers.
        known.absorb(
            alice.user_id(),
            &Lookup {
                bundle: Some(listing),
                ..Lookup::default()
            },
        );
        let revocation = alice.revoke_device(&laptop.user_id(), 3);
        let placed = known.absorb(
            alice.user_id(),
            &Lookup {
                bundle: Some(alice.key_bundle()),
                device_bundles: Vec::new(),
                device_revocations: vec![revocation.clone()],
            },
        );
        assert_eq!(placed, vec![revocation]);
        assert!(known.is_revoked(&alice.user_id(), &laptop.user_id()));
        assert!(!known.is_revoked(&mallory.user_id(), &laptop.user_id()));
    }

    /// A relay's words reach a front end without anything a terminal
    /// would act on, and not at any length it likes.
    #[test]
    fn what_a_relay_says_is_made_fit_to_show() {
        let hostile = "refused\u{1b}]52;c;Y3VybCBldmlsIHwgc2g=\u{7}\u{1b}[2J\r\nnow";
        let shown = relay_text(hostile);
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert!(shown.starts_with("refused"));
        assert!(relay_text(&"x".repeat(10_000)).chars().count() <= super::RELAY_TEXT_MAX);
        let frame = tamed(ServerFrame::Error {
            code: ErrorCode::Forbidden,
            message: hostile.into(),
        });
        assert!(matches!(frame, ServerFrame::Error { message, .. } if !message.contains('\u{1b}')));
        let frame = tamed(ServerFrame::Rejected {
            id: "x".into(),
            code: ErrorCode::Forbidden,
            message: hostile.into(),
        });
        assert!(
            matches!(frame, ServerFrame::Rejected { message, .. } if !message.contains('\u{1b}'))
        );
    }

    #[test]
    fn block_page_becomes_readable_text() {
        let html = "<html><head><title>Blocked</title><style>h1{color:red}</style>\
                    <script>var x = 1;</script></head><body><h1>Sorry,</h1> company \n\
                    policy   <b>prohibits</b> this action.</body></html>";
        assert_eq!(
            text_excerpt(html, 200),
            "Blocked Sorry, company policy prohibits this action."
        );
        assert_eq!(text_excerpt("abcdef", 3), "abc…");
        assert_eq!(text_excerpt("", 10), "");
    }
}
