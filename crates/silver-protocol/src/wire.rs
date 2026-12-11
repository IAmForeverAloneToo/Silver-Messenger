//! Frames exchanged between a client and a relay over a WebSocket.
//!
//! Frames are JSON text messages tagged with a `type` field. The relay never
//! needs to understand [`Envelope`] contents; it only routes on `to`.

use serde::{Deserialize, Serialize};

use crate::ProtocolError;
use crate::bundle::KeyBundle;
use crate::device::DeviceRevocation;
use crate::encoding::{b64, b64_array};
use crate::envelope::Envelope;
use crate::group::GroupId;
use crate::identity::{Identity, UserId};
use crate::lifecycle::{Revocation, Succession};

/// Domain of the v1 relay login: a signature over the challenge nonce
/// alone, which a hostile relay could collect and present elsewhere.
pub const AUTH_DOMAIN: &[u8] = b"silver-messenger/v1/relay-auth";
/// Domain of the v2 relay login: the signature also covers the host the
/// client connected to, so an answer meant for one relay is useless at
/// another.
pub const AUTH_BOUND_DOMAIN: &[u8] = b"silver-messenger/v2/relay-auth";

/// Largest WebSocket frame either side will accept.
pub const MAX_FRAME_BYTES: usize = 128 * 1024;

/// Default WebSocket path served by the relay.
pub const WS_PATH: &str = "/ws";

use crate::transparency::{LogEntry, LogHead, LogPosition};

/// Relay feature names advertised in [`ServerFrame::AuthOk`].
pub mod feature {
    /// The relay stores prekeys, hands out one-time prekeys on lookup and
    /// reports their status.
    pub const PREKEYS: &str = "prekeys";
    /// The relay accepts `Send` frames on connections that never
    /// authenticated, so a sender need not reveal itself to submit.
    pub const ANONYMOUS_SEND: &str = "anonymous_send";
    /// The relay stores encrypted file chunks (`BlobPut`/`BlobGet`), on
    /// anonymous connections too.
    pub const BLOBS: &str = "blobs";
    /// The relay keeps the ML-KEM keys of the post-quantum handshake
    /// (protocol v3) and hands out one-time ones. A relay without this
    /// drops them from bundles, and sessions through it stay classical.
    pub const PQ_PREKEYS: &str = "pq_prekeys";
    /// The relay accepts and serves identity revocations and successions
    /// (`Revoke`/`Succeed`), so a lost or rotated key reaches contacts on
    /// their next lookup. A relay without this drops them; contacts still
    /// learn from statements pushed inside messages.
    pub const LIFECYCLE: &str = "lifecycle";
    /// The relay keeps a hash-chained log of every bundle and lifecycle
    /// statement it serves (`docs/PROTOCOL.md` section 11), tells its head
    /// on login and lookup, and hands out entries on `LogSince`, so clients
    /// can check what they were shown and gossip the head to each other.
    pub const TRANSPARENCY: &str = "transparency";
    /// The relay keeps key packages on deposit and hands them out
    /// (`KeyPackages`, `KeyPackage`) and runs the group epoch sequencer
    /// (`GroupCreate`, `GroupCommit`); `docs/PROTOCOL.md` section 13.
    /// Without it, clients show groups as unavailable on this relay.
    pub const GROUPS: &str = "groups";
    /// The relay keeps the device list and the device certificate in
    /// bundles, answers `RevokeDevice`, and attaches the linked devices'
    /// bundles to an account's `LookupResult` (`docs/PROTOCOL.md` section
    /// 14). Without it, clients link no devices.
    pub const DEVICES: &str = "devices";
    /// The relay keeps private mailbox addresses (`AddrCreate`,
    /// `Subscribe`, `AddrDelete`) on the anonymous connection and routes
    /// an envelope whose `to` is one of them to its mailbox
    /// (`docs/PROTOCOL.md` section 7.6). Without it, clients send to
    /// device ids only.
    pub const ADDRESSES: &str = "addresses";
    /// The relay keeps one mailbox per group (`GroupPost`, `GroupFetch`,
    /// and the `mailbox` and `data` fields of the sequencer frames),
    /// opened per epoch by a capability only members can compute
    /// (`docs/PROTOCOL.md` section 13.11). Without it, clients seal every
    /// group message to every member, as before.
    pub const GROUP_MAILBOX: &str = "group_mailbox";
    /// The relay hands out nameplates for pairing by short code and
    /// passes the exchange between the two sides (`PairOpen`, `PairJoin`,
    /// `PairMsg`; `docs/PROTOCOL.md` section 7.7), in memory only. Without
    /// it, clients add people by id or invite link.
    pub const PAIRING: &str = "pairing";
}

/// Most items one `GroupItems` frame carries, and most bytes of item data;
/// an item larger than that goes alone.
pub const MAX_ITEMS_PER_FRAME: usize = 64;
pub const MAX_ITEM_BYTES_PER_FRAME: usize = 64 * 1024;

/// One item of a group mailbox, as the relay hands it out: where it sits
/// in the mailbox, the epoch it was posted under, and the sealed bytes
/// ([`crate::group::seal_item`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupItem {
    pub seq: u64,
    pub epoch: u64,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

/// Most addresses one `Subscribe` frame may name; a client with more
/// sends several frames.
pub const MAX_SUBSCRIBE_BATCH: usize = 256;

/// One entry of a `Subscribe` frame: an address and the signature by its
/// fetch key over the relay's host, the connection's challenge nonce and
/// the address ([`crate::address::FetchKey::subscribe`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressProof {
    pub addr: UserId,
    #[serde(with = "b64_array")]
    pub sig: [u8; 64],
}

/// One key package on deposit, as the relay stores it: opaque bytes with
/// the reference and the lifetime the owner states. The relay never parses
/// MLS; the fetcher verifies what it gets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyPackageDeposit {
    /// The MLS `KeyPackageRef` (32 bytes for the one ciphersuite).
    #[serde(with = "b64_array")]
    pub r#ref: [u8; 32],
    /// When the package's lifetime ends; the relay drops it then.
    pub expires_at_ms: u64,
    /// The TLS-serialised `KeyPackage`, at most
    /// [`crate::group::MAX_KEY_PACKAGE_BYTES`].
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
// A bundle with ML-KEM keys is a few hundred bytes larger than any other
// frame; frames are few and short-lived, so boxing it would buy nothing.
#[allow(clippy::large_enum_variant)]
pub enum ClientFrame {
    /// Prove ownership of `user_id` by signing the server's challenge nonce.
    /// With `host` (the relay's host name as the client connected to it,
    /// normalised by [`normalize_host`]) the signature is the v2 kind and
    /// covers the host too; without it, the v1 kind over the nonce alone.
    Auth {
        user_id: UserId,
        #[serde(with = "b64_array")]
        signature: [u8; 64],
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host: Option<String>,
    },
    /// Publish (or refresh) our signed key bundle. A relay may require an
    /// invite token the first time an identity registers.
    Publish {
        bundle: KeyBundle,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invite: Option<String>,
    },
    /// Ask for someone's key bundle.
    Lookup {
        user_id: UserId,
    },
    /// Ask for the transparency log entries after `index` (section 11),
    /// answered with `LogEntries`; a page at a time, so the client asks
    /// again from the last index it got until it reaches the head.
    LogSince {
        index: u64,
    },
    /// Declare an identity dead. The revocation is self-signed, so the
    /// relay accepts it without the connection authenticating as that
    /// identity — the key may be lost. The relay stores it, serves it on
    /// lookups, and refuses to let the identity publish again.
    Revoke {
        revocation: Revocation,
    },
    /// Announce that an identity has moved to a new one. Cross-signed by
    /// both keys, so the relay accepts it without authentication and serves
    /// it on lookups of the old identity.
    Succeed {
        succession: Succession,
    },
    /// Revoke one of the account's devices (section 14). On the account's
    /// authenticated connection; the relay stores and logs the statement,
    /// serves it on lookups of the device and the account, and cuts the
    /// device off.
    RevokeDevice {
        revocation: DeviceRevocation,
    },
    /// Hand an encrypted envelope to the relay for delivery. Accepted on an
    /// authenticated connection, or (on relays advertising
    /// [`feature::ANONYMOUS_SEND`]) as the first frame after the challenge
    /// on a connection that never authenticates.
    Send {
        envelope: Envelope,
    },
    /// Confirm an envelope was received and persisted; the relay may drop it.
    Ack {
        id: String,
    },
    /// Store chunk `index` of `total` of an encrypted file under `blob`
    /// (a client-chosen random id). Accepted on anonymous connections.
    BlobPut {
        blob: String,
        index: u32,
        total: u32,
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    /// Ask for every chunk of `blob`, answered with `BlobChunk` frames.
    BlobGet {
        blob: String,
    },
    /// Replace our key package deposit (section 13): whatever is not
    /// listed is forgotten, as for prekeys. At most
    /// [`crate::group::MAX_KEY_PACKAGES`] plus the last-resort one, which is
    /// handed out again and again once the others are gone. Authenticated
    /// connections only; answered with `KeyPackageStatus`.
    KeyPackages {
        packages: Vec<KeyPackageDeposit>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_resort: Option<KeyPackageDeposit>,
    },
    /// Ask for one of `user_id`'s key packages, to add them to a group.
    /// Only for connections that deposited their own; answered with
    /// `KeyPackageResult`.
    KeyPackage {
        user_id: UserId,
    },
    /// Create the sequencer entry for `group` at `epoch`, with the hash of
    /// the token that moves it on. Idempotent for the same three values;
    /// `exists` otherwise. On any connection.
    GroupCreate {
        group: GroupId,
        epoch: u64,
        #[serde(with = "b64_array")]
        next: [u8; 32],
        /// On a relay advertising [`feature::GROUP_MAILBOX`]: the hash of
        /// the mailbox capability of `epoch`, kept when the entry stands at
        /// exactly `epoch` and `next` and holds none for it yet.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::encoding::b64_array_opt"
        )]
        mailbox: Option<[u8; 32]>,
    },
    /// Move `group` from `epoch` to `epoch + 1`: `token` must hash to what
    /// the entry holds, and `next` is the hash of the token for the epoch
    /// after. The first committer wins; the second gets `stale`. On any
    /// connection.
    GroupCommit {
        group: GroupId,
        epoch: u64,
        #[serde(with = "b64_array")]
        token: [u8; 32],
        #[serde(with = "b64_array")]
        next: [u8; 32],
        /// On a relay advertising [`feature::GROUP_MAILBOX`]: the hash of
        /// the mailbox capability of `epoch + 1`, kept with the new epoch.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::encoding::b64_array_opt"
        )]
        mailbox: Option<[u8; 32]>,
        /// The commit as a sealed item, appended to the group mailbox
        /// under `epoch` in the same step that moves the entry, so every
        /// reader finds the commits in epoch order.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "crate::encoding::b64_opt"
        )]
        data: Option<Vec<u8>>,
    },
    /// Append a sealed item to `group`'s mailbox under `epoch`, shown with
    /// that epoch's capability. `id` is the client's, 1 to 64 printable
    /// ASCII characters, echoed in the answer. On any connection, on
    /// relays advertising [`feature::GROUP_MAILBOX`].
    GroupPost {
        group: GroupId,
        epoch: u64,
        #[serde(with = "b64_array")]
        cap: [u8; 32],
        id: String,
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    /// Read `group`'s mailbox as a member of `epoch`, from after item
    /// `since`: answered with `GroupItems`, and then sent what arrives on
    /// this connection as it arrives, until another `GroupFetch` for the
    /// group replaces this one. On any connection, on relays advertising
    /// [`feature::GROUP_MAILBOX`].
    GroupFetch {
        group: GroupId,
        epoch: u64,
        #[serde(with = "b64_array")]
        cap: [u8; 32],
        since: u64,
    },
    /// Register the mailbox address `addr`, read only by whoever holds the
    /// secret half of the fetch key `key` (section 7.6). Anonymous
    /// connections only, on relays advertising [`feature::ADDRESSES`].
    AddrCreate {
        addr: UserId,
        key: UserId,
    },
    /// Have the relay deliver what is queued at these addresses on this
    /// connection, as it delivers an identity's mail on its own: `host` is
    /// the relay's host name as the client reached it, normalised, and
    /// each proof signs it with the challenge nonce of this connection.
    /// At most [`MAX_SUBSCRIBE_BATCH`] entries. Anonymous connections only.
    Subscribe {
        host: String,
        addrs: Vec<AddressProof>,
    },
    /// Delete the address `addr` and everything queued at it; `sig` is
    /// its fetch key's delete signature over `host`, this connection's
    /// nonce and the address. Anonymous connections only.
    AddrDelete {
        host: String,
        addr: UserId,
        #[serde(with = "b64_array")]
        sig: [u8; 64],
    },
    /// Ask for a nameplate to pair by short code (section 7.7), answered
    /// with `PairOpened`. Only as the first frame of a connection that
    /// never authenticates, on relays advertising [`feature::PAIRING`];
    /// the connection then carries this pairing and nothing else.
    PairOpen,
    /// Join the pairing at `nameplate`, answered with `PairOpened`. The
    /// first join takes the nameplate; any later one is refused with
    /// `exists`. First frame only, as for `PairOpen`.
    PairJoin {
        nameplate: u32,
    },
    /// A message for the other side of this connection's pairing, at most
    /// [`crate::pairing::MAX_PAIR_MESSAGE_BYTES`] and
    /// [`crate::pairing::MAX_PAIR_MESSAGES`] of them per side; the relay
    /// passes it on as `PairData` and reads nothing in it.
    PairMsg {
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    Ping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unauthenticated,
    BadSignature,
    Malformed,
    TooLarge,
    Forbidden,
    MailboxFull,
    /// Too many requests from this connection; try again shortly.
    RateLimited,
    /// This relay only registers identities that present an invite token.
    InviteRequired,
    /// No such blob, or it was never completed.
    NotFound,
    /// The relay has no room for more file chunks.
    StorageFull,
    /// A `GroupCommit` named an epoch the sequencer is not at; the answer
    /// says where it stands.
    Stale,
    /// A `GroupCreate` for an entry that exists with other values.
    Exists,
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)] // as for ClientFrame
pub enum ServerFrame {
    Challenge {
        #[serde(with = "b64_array")]
        nonce: [u8; 32],
        /// The relay understands the v2 login; a client that sees this
        /// answers with `host` set. Older relays omit it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        bound: bool,
    },
    AuthOk {
        user_id: UserId,
        /// What this relay can do beyond v1; see [`feature`]. Older relays
        /// omit the field.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        features: Vec<String>,
        /// The head of the relay's transparency log right now; absent on
        /// relays without [`feature::TRANSPARENCY`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        head: Option<LogHead>,
    },
    Published,
    /// Sent after `Published` to clients that publish prekeys: how many
    /// one-time prekeys the relay still holds, and which ids it has handed
    /// out since they were published.
    PrekeyStatus {
        one_time_remaining: u32,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        consumed: Vec<u32>,
        /// The same for one-time ML-KEM keys; a relay from before 0.6.0
        /// says nothing about them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pq_one_time_remaining: Option<u32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        pq_consumed: Vec<u32>,
    },
    LookupResult {
        user_id: UserId,
        bundle: Option<KeyBundle>,
        /// A revocation the relay holds for this identity (it is dead).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        revocation: Option<Revocation>,
        /// A succession the relay holds for this identity (it moved).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        succession: Option<Succession>,
        /// The head of the transparency log at the time of the answer, and
        /// where this identity last appears in it; both absent on relays
        /// without [`feature::TRANSPARENCY`], `logged` also when nothing
        /// has been logged for the identity.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        head: Option<LogHead>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        logged: Option<LogPosition>,
        /// For an account with linked devices (section 14): their bundles
        /// as the relay would serve them on their own lookups, one-time
        /// prekeys popped under the same rules. Absent on relays without
        /// [`feature::DEVICES`] and for accounts without devices.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        device_bundles: Vec<KeyBundle>,
        /// Device revocations the relay holds: for an account, every one it
        /// issued; for a device, its own.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        device_revocations: Vec<DeviceRevocation>,
    },
    /// Transparency log entries in answer to `LogSince`, in order, and the
    /// head the relay stands at; `entries` is empty when `index` was the
    /// head already.
    LogEntries {
        entries: Vec<LogEntry>,
        head: LogHead,
    },
    /// The relay accepted the envelope with this id for delivery.
    Sent {
        id: String,
    },
    /// The relay refused to queue the envelope with this id; the sender
    /// should not retry it.
    Rejected {
        id: String,
        code: ErrorCode,
        message: String,
    },
    Deliver {
        envelope: Envelope,
    },
    /// A chunk was stored; `complete` once the blob has all of them.
    BlobAck {
        blob: String,
        index: u32,
        complete: bool,
    },
    /// A `BlobPut` or `BlobGet` for this blob failed.
    BlobRejected {
        blob: String,
        code: ErrorCode,
        message: String,
    },
    /// One chunk in answer to `BlobGet`; `total` says how many to expect.
    BlobChunk {
        blob: String,
        index: u32,
        total: u32,
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    /// After `KeyPackages`: how many packages are on deposit and which
    /// refs were handed out since the last deposit.
    KeyPackageStatus {
        remaining: u32,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        consumed: Vec<KeyPackageRef>,
    },
    /// One of `user_id`'s key packages, or `null` when they have none on
    /// deposit; `last_resort` says whether it is the one that is handed
    /// out again and again.
    KeyPackageResult {
        user_id: UserId,
        package: Option<KeyPackageDeposit>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        last_resort: bool,
    },
    /// The sequencer entry for `group` now stands at `epoch`. `seq` is
    /// where the commit's item went in the group mailbox, when the
    /// `GroupCommit` carried one and it was appended.
    GroupState {
        group: GroupId,
        epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seq: Option<u64>,
    },
    /// A `GroupCreate` or `GroupCommit` was refused; on `stale`, `epoch` is
    /// where the entry stands.
    GroupRejected {
        group: GroupId,
        code: ErrorCode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch: Option<u64>,
    },
    /// `AddrCreate` or `AddrDelete` for `addr` succeeded.
    AddrOk {
        addr: UserId,
    },
    /// An `AddrCreate`, `AddrDelete` or one entry of a `Subscribe` was
    /// refused: `exists`, `not_found`, `bad_signature`, `rate_limited`,
    /// `storage_full`, `forbidden` or `malformed`.
    AddrRejected {
        addr: UserId,
        code: ErrorCode,
        message: String,
    },
    /// Answers `Subscribe`, after an `AddrRejected` for each entry that
    /// was refused: how many of its addresses this connection now reads.
    Subscribed {
        count: u32,
    },
    /// The `GroupPost` named `id` is in the mailbox at `seq`.
    GroupPosted {
        group: GroupId,
        id: String,
        seq: u64,
    },
    /// The `GroupPost` named `id` was refused: `not_found` (no entry, or
    /// no capability held for that epoch), `forbidden` (the capability
    /// does not match), `stale` (the epoch is not one a post is taken
    /// for; `epoch` is where the entry stands), `too_large`,
    /// `storage_full`, `rate_limited`, `malformed`.
    GroupPostRejected {
        group: GroupId,
        id: String,
        code: ErrorCode,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        epoch: Option<u64>,
        message: String,
    },
    /// Items of `group`'s mailbox for the reader of `epoch` that asked
    /// with `GroupFetch`, in mailbox order: the answer to it (possibly
    /// empty), and then what arrives. `stands` is the epoch the
    /// sequencer entry stands at. Items from an epoch later than `epoch`
    /// are held back, and so is everything after the first of them,
    /// until the reader asks again as a member of a later epoch.
    GroupItems {
        group: GroupId,
        epoch: u64,
        items: Vec<GroupItem>,
        stands: u64,
    },
    /// The `GroupFetch` for `epoch` was refused: `not_found` (no entry, or
    /// no capability held for that epoch), `forbidden`, `rate_limited`.
    GroupFetchRejected {
        group: GroupId,
        epoch: u64,
        code: ErrorCode,
        message: String,
    },
    /// Answers `PairOpen` with the nameplate handed out, and `PairJoin`
    /// once the join took: the nameplate and the session id both sides
    /// bind into the exchange.
    PairOpened {
        nameplate: u32,
        #[serde(with = "b64_array")]
        session: [u8; crate::pairing::SESSION_BYTES],
    },
    /// A `PairMsg` from the other side of the pairing, as it was sent.
    PairData {
        #[serde(with = "b64")]
        data: Vec<u8>,
    },
    Pong,
    Error {
        code: ErrorCode,
        message: String,
    },
}

/// A key package reference, as it appears in `KeyPackageStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct KeyPackageRef(#[serde(with = "b64_array")] pub [u8; 32]);

impl ClientFrame {
    pub fn encode(&self) -> String {
        serde_json::to_string(self).expect("frames are always serializable")
    }

    pub fn decode(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }
}

impl ServerFrame {
    pub fn encode(&self) -> String {
        serde_json::to_string(self).expect("frames are always serializable")
    }

    pub fn decode(text: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(text)
    }

    pub fn error(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Error {
            code,
            message: message.into(),
        }
    }
}

/// Sign a relay challenge nonce (the v1 login).
pub fn auth_signature(identity: &Identity, nonce: &[u8; 32]) -> [u8; 64] {
    identity.sign(AUTH_DOMAIN, nonce)
}

/// Verify a client's v1 answer to a challenge.
pub fn verify_auth(
    user_id: &UserId,
    nonce: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), ProtocolError> {
    user_id.verify(AUTH_DOMAIN, nonce, signature)
}

/// What a v2 login signs: the host, then the nonce. The nonce has a fixed
/// length, so the two cannot be confused for each other.
fn bound_message(host: &str, nonce: &[u8; 32]) -> Vec<u8> {
    let mut message = normalize_host(host).into_bytes();
    message.extend_from_slice(nonce);
    message
}

/// Sign a relay challenge for the relay at `host` (the v2 login).
pub fn auth_signature_bound(identity: &Identity, host: &str, nonce: &[u8; 32]) -> [u8; 64] {
    identity.sign(AUTH_BOUND_DOMAIN, &bound_message(host, nonce))
}

/// Verify a client's v2 answer to a challenge, given the host the relay
/// was reached as.
pub fn verify_auth_bound(
    user_id: &UserId,
    host: &str,
    nonce: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), ProtocolError> {
    user_id.verify(AUTH_BOUND_DOMAIN, &bound_message(host, nonce), signature)
}

/// A host name as it goes into a v2 login: lower case, no port, no IPv6
/// brackets, no trailing dot. Both sides normalise, so `Relay.Example:443`
/// in a URL and `relay.example:443` in a `Host` header agree.
pub fn normalize_host(host: &str) -> String {
    let host = host.trim();
    let host = match host.strip_prefix('[') {
        // [::1]:7777 or [::1]
        Some(rest) => rest.split(']').next().unwrap_or(rest),
        None => match host.rsplit_once(':') {
            // one colon: a port; more: a bare IPv6 address
            Some((name, port))
                if !name.contains(':') && port.chars().all(|c| c.is_ascii_digit()) =>
            {
                name
            }
            _ => host,
        },
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// The host part of a relay URL (`wss://user@relay.example:443/ws` gives
/// `relay.example`), normalised; `None` when the URL has none.
pub fn url_host(url: &str) -> Option<String> {
    let rest = url.split("://").nth(1)?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?;
    let host = normalize_host(host);
    (!host.is_empty()).then_some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip_as_tagged_json() {
        let id = Identity::generate();
        let frame = ClientFrame::Lookup {
            user_id: id.user_id(),
        };
        let json = frame.encode();
        assert!(json.contains("\"type\":\"lookup\""));
        assert_eq!(ClientFrame::decode(&json).unwrap(), frame);

        let pong = ServerFrame::Pong.encode();
        assert_eq!(pong, "{\"type\":\"pong\"}");
        assert_eq!(ServerFrame::decode(&pong).unwrap(), ServerFrame::Pong);
    }

    #[test]
    fn a_v1_client_still_reads_frames_with_new_fields() {
        // The shapes clients before protocol v2 deserialize.
        #[derive(Deserialize, Debug)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum OldServerFrame {
            AuthOk { user_id: UserId },
            Published,
            Pong,
        }
        let id = Identity::generate().user_id();
        let auth_ok = ServerFrame::AuthOk {
            user_id: id,
            features: vec![feature::PREKEYS.into(), feature::ANONYMOUS_SEND.into()],
            head: Some(LogHead {
                index: 3,
                hash: [7; 32],
            }),
        }
        .encode();
        assert!(auth_ok.contains("\"features\"") && auth_ok.contains("\"head\""));
        assert!(matches!(
            serde_json::from_str(&auth_ok).unwrap(),
            OldServerFrame::AuthOk { user_id } if user_id == id
        ));
        assert!(matches!(
            serde_json::from_str(&ServerFrame::Published.encode()).unwrap(),
            OldServerFrame::Published
        ));
        // And a relay without the new field is read by new clients.
        let bare = format!("{{\"type\":\"auth_ok\",\"user_id\":\"{id}\"}}");
        assert_eq!(
            ServerFrame::decode(&bare).unwrap(),
            ServerFrame::AuthOk {
                user_id: id,
                features: Vec::new(),
                head: None,
            }
        );
        let status = ServerFrame::PrekeyStatus {
            one_time_remaining: 3,
            consumed: vec![7, 9],
            pq_one_time_remaining: Some(1),
            pq_consumed: vec![11],
        };
        assert_eq!(ServerFrame::decode(&status.encode()).unwrap(), status);
        // A relay from before 0.6.0 says nothing about ML-KEM keys.
        let old = r#"{"type":"prekey_status","one_time_remaining":3,"consumed":[7,9]}"#;
        assert_eq!(
            ServerFrame::decode(old).unwrap(),
            ServerFrame::PrekeyStatus {
                one_time_remaining: 3,
                consumed: vec![7, 9],
                pq_one_time_remaining: None,
                pq_consumed: Vec::new(),
            }
        );
    }

    #[test]
    fn the_readers_protocol_section_15_relies_on() {
        // What a 1.x release may add rests on what this version does with
        // what it does not know (docs/PROTOCOL.md section 15.1). An unknown
        // field and an unknown feature string are ignored, both ways.
        assert_eq!(
            ClientFrame::decode(r#"{"type":"ping","added_in_1_x":[1]}"#).unwrap(),
            ClientFrame::Ping
        );
        assert_eq!(
            ServerFrame::decode(r#"{"type":"pong","added_in_1_x":{"a":1}}"#).unwrap(),
            ServerFrame::Pong
        );
        let id = Identity::generate().user_id();
        let auth_ok = format!(
            r#"{{"type":"auth_ok","user_id":"{id}","features":["prekeys","added_in_1_x"]}}"#
        );
        assert_eq!(
            ServerFrame::decode(&auth_ok).unwrap(),
            ServerFrame::AuthOk {
                user_id: id,
                features: vec![feature::PREKEYS.into(), "added_in_1_x".into()],
                head: None,
            }
        );
        // An unknown frame type does not decode on either side: the relay
        // answers it `malformed`, and a client ends the connection, which
        // is why a relay sends a new frame or code only in answer.
        assert!(ClientFrame::decode(r#"{"type":"added_in_1_x"}"#).is_err());
        assert!(ServerFrame::decode(r#"{"type":"added_in_1_x"}"#).is_err());
        assert!(
            ServerFrame::decode(r#"{"type":"error","code":"added_in_1_x","message":""}"#).is_err()
        );
    }

    #[test]
    fn group_frames_round_trip() {
        let group = GroupId([3; 32]);
        let deposit = KeyPackageDeposit {
            r#ref: [1; 32],
            expires_at_ms: 5,
            data: vec![9; 40],
        };
        for frame in [
            ClientFrame::KeyPackages {
                packages: vec![deposit.clone()],
                last_resort: Some(deposit.clone()),
            },
            ClientFrame::KeyPackages {
                packages: Vec::new(),
                last_resort: None,
            },
            ClientFrame::KeyPackage {
                user_id: Identity::generate().user_id(),
            },
            ClientFrame::GroupCreate {
                group,
                epoch: 0,
                next: [2; 32],
                mailbox: None,
            },
            ClientFrame::GroupCreate {
                group,
                epoch: 0,
                next: [2; 32],
                mailbox: Some([6; 32]),
            },
            ClientFrame::GroupCommit {
                group,
                epoch: 7,
                token: [4; 32],
                next: [5; 32],
                mailbox: None,
                data: None,
            },
            ClientFrame::GroupCommit {
                group,
                epoch: 7,
                token: [4; 32],
                next: [5; 32],
                mailbox: Some([6; 32]),
                data: Some(vec![8; 100]),
            },
            ClientFrame::GroupPost {
                group,
                epoch: 7,
                cap: [6; 32],
                id: "p1".into(),
                data: vec![1; 200],
            },
            ClientFrame::GroupFetch {
                group,
                epoch: 7,
                cap: [6; 32],
                since: 12,
            },
        ] {
            let json = frame.encode();
            assert_eq!(ClientFrame::decode(&json).unwrap(), frame, "{json}");
        }
        let none = ClientFrame::KeyPackages {
            packages: Vec::new(),
            last_resort: None,
        }
        .encode();
        assert!(!none.contains("last_resort"));
        for frame in [
            ServerFrame::KeyPackageStatus {
                remaining: 3,
                consumed: vec![KeyPackageRef([1; 32])],
            },
            ServerFrame::KeyPackageResult {
                user_id: Identity::generate().user_id(),
                package: Some(deposit),
                last_resort: true,
            },
            ServerFrame::KeyPackageResult {
                user_id: Identity::generate().user_id(),
                package: None,
                last_resort: false,
            },
            ServerFrame::GroupState {
                group,
                epoch: 8,
                seq: None,
            },
            ServerFrame::GroupState {
                group,
                epoch: 8,
                seq: Some(40),
            },
            ServerFrame::GroupRejected {
                group,
                code: ErrorCode::Stale,
                epoch: Some(9),
            },
            ServerFrame::GroupRejected {
                group,
                code: ErrorCode::NotFound,
                epoch: None,
            },
            ServerFrame::GroupPosted {
                group,
                id: "p1".into(),
                seq: 41,
            },
            ServerFrame::GroupPostRejected {
                group,
                id: "p1".into(),
                code: ErrorCode::Stale,
                epoch: Some(12),
                message: "old".into(),
            },
            ServerFrame::GroupItems {
                group,
                epoch: 8,
                items: vec![GroupItem {
                    seq: 41,
                    epoch: 8,
                    data: vec![3; 64],
                }],
                stands: 9,
            },
            ServerFrame::GroupFetchRejected {
                group,
                epoch: 8,
                code: ErrorCode::Forbidden,
                message: "no".into(),
            },
        ] {
            let json = frame.encode();
            assert_eq!(ServerFrame::decode(&json).unwrap(), frame, "{json}");
        }
        let rejected = ServerFrame::GroupRejected {
            group,
            code: ErrorCode::Stale,
            epoch: Some(9),
        }
        .encode();
        assert!(rejected.contains("\"code\":\"stale\""));
    }

    /// The sequencer frames gained optional fields in 1.1.0: what a 1.0
    /// client writes still reads, and what a 1.1 relay answers to it is
    /// what a 1.0 client reads (docs/PROTOCOL.md section 15.1).
    #[test]
    fn the_sequencer_frames_read_as_they_did_without_the_mailbox() {
        let group = GroupId([3; 32]);
        let old = ClientFrame::GroupCommit {
            group,
            epoch: 7,
            token: [4; 32],
            next: [5; 32],
            mailbox: None,
            data: None,
        }
        .encode();
        assert!(!old.contains("mailbox") && !old.contains("data"), "{old}");
        let state = ServerFrame::GroupState {
            group,
            epoch: 8,
            seq: None,
        }
        .encode();
        assert!(!state.contains("seq"), "{state}");
        let create = ClientFrame::GroupCreate {
            group,
            epoch: 0,
            next: [2; 32],
            mailbox: None,
        }
        .encode();
        assert!(!create.contains("mailbox"), "{create}");
    }

    #[test]
    fn auth_challenge_signature_verifies() {
        let id = Identity::generate();
        let nonce = [7u8; 32];
        let sig = auth_signature(&id, &nonce);
        assert!(verify_auth(&id.user_id(), &nonce, &sig).is_ok());
        assert!(verify_auth(&id.user_id(), &[8u8; 32], &sig).is_err());
        assert!(verify_auth(&Identity::generate().user_id(), &nonce, &sig).is_err());
    }

    #[test]
    fn a_bound_login_holds_only_at_its_relay() {
        let id = Identity::generate();
        let nonce = [7u8; 32];
        let sig = auth_signature_bound(&id, "Relay.Example:443", &nonce);
        assert!(verify_auth_bound(&id.user_id(), "relay.example", &nonce, &sig).is_ok());
        assert!(verify_auth_bound(&id.user_id(), "relay.example:8443", &nonce, &sig).is_ok());
        assert!(verify_auth_bound(&id.user_id(), "other.example", &nonce, &sig).is_err());
        assert!(verify_auth_bound(&id.user_id(), "relay.example", &[8u8; 32], &sig).is_err());
        // Neither kind of signature passes as the other.
        assert!(verify_auth(&id.user_id(), &nonce, &sig).is_err());
        let v1 = auth_signature(&id, &nonce);
        assert!(verify_auth_bound(&id.user_id(), "relay.example", &nonce, &v1).is_err());
    }

    #[test]
    fn hosts_normalise_the_same_from_urls_and_headers() {
        assert_eq!(normalize_host("Relay.Example.ORG:443"), "relay.example.org");
        assert_eq!(normalize_host("relay.example.org."), "relay.example.org");
        assert_eq!(normalize_host("127.0.0.1:7777"), "127.0.0.1");
        assert_eq!(normalize_host("[::1]:7777"), "::1");
        assert_eq!(normalize_host("[fe80::1]"), "fe80::1");
        assert_eq!(normalize_host("fe80::1"), "fe80::1");
        assert_eq!(normalize_host(" relay "), "relay");
        assert_eq!(
            url_host("wss://Relay.Example.org:443/ws").as_deref(),
            Some("relay.example.org")
        );
        assert_eq!(
            url_host("ws://127.0.0.1:7777/ws").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(url_host("ws://[::1]:7777/ws?x=1").as_deref(), Some("::1"));
        assert_eq!(url_host("ws://me@relay/ws").as_deref(), Some("relay"));
        assert_eq!(url_host("relay/ws"), None);
        assert_eq!(url_host("ws:///ws"), None);
        // An old relay's challenge has no `bound`; a new one's says so.
        let old = r#"{"type":"challenge","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}"#;
        assert!(matches!(
            ServerFrame::decode(old).unwrap(),
            ServerFrame::Challenge { bound: false, .. }
        ));
        let new = ServerFrame::Challenge {
            nonce: [0; 32],
            bound: true,
        }
        .encode();
        assert!(new.contains("\"bound\":true"));
        let auth = ClientFrame::Auth {
            user_id: Identity::generate().user_id(),
            signature: [0; 64],
            host: None,
        }
        .encode();
        assert!(!auth.contains("host"));
    }
}
