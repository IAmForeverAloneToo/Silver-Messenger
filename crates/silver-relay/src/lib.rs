#![forbid(unsafe_code)]
//! The Silver Messenger relay.
//!
//! The relay is deliberately dumb: it authenticates clients by challenge
//! signature, stores signed public-key bundles and one-time prekeys, and
//! queues opaque [`Envelope`]s per recipient until the recipient acknowledges
//! them. It never sees plaintext, and envelopes carry no sender field. A
//! sender may also submit envelopes on a connection that never
//! authenticates, so the relay cannot pair an envelope with an identity;
//! what it can still infer from connections and timing is described in
//! docs/THREAT_MODEL.md.
//!
//! Bundles, prekeys and mailboxes live in an embedded database ([`store`]),
//! so restarts lose nothing; only the set of connected sessions is in memory.
//!
//! The relay can terminate TLS itself ([`tls`]), with a certificate from
//! files or one it obtains and renews from an ACME certificate authority
//! ([`acme`]); a TLS front such as Caddy remains an option.

pub mod acme;
pub mod admin;
pub mod backup;
pub mod metrics;
mod pairing;
pub mod store;
pub mod tls;

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use axum::Router;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, State};
use axum::http::HeaderMap;
use axum::response::IntoResponse;
use axum::routing::get;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use rand::Rng;
use silver_protocol::blob::{MAX_CHUNK_CIPHERTEXT, MAX_CHUNKS, is_valid_blob_id};
use silver_protocol::rng::OsRng;
use silver_protocol::wire::{
    ClientFrame, ErrorCode, MAX_FRAME_BYTES, ServerFrame, feature, normalize_host, verify_auth,
    verify_auth_bound,
};
use silver_protocol::{
    DeviceRevocation, Envelope, KeyBundle, LogEntry, LogHead, LogPosition, MAX_CIPHERTEXT_BYTES,
    Revocation, Succession, UserId, now_ms,
};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

pub use store::{
    Ban, BlobLimits, BlobMeta, BlobPut, Enqueue, GroupSweep, Limits, Removed, SCHEMA_VERSION,
    SchemaTooNew, Sequenced, Stats, Store,
};

/// The admin setting that holds an invite token changed at runtime; an
/// empty value means "no token needed", chosen over the command line.
const INVITE_SETTING: &str = "invite_token";

/// Who may not connect or log in, as the administrator decided.
#[derive(Default)]
struct Bans {
    addresses: HashSet<IpAddr>,
    users: HashSet<UserId>,
}

impl Bans {
    fn load(store: &Store) -> Self {
        let mut bans = Self::default();
        match store.bans() {
            Ok(list) => {
                for (key, _) in list {
                    match BanTarget::from_key(&key) {
                        Some(BanTarget::Address(addr)) => {
                            bans.addresses.insert(canonical_address(addr));
                        }
                        Some(BanTarget::Identity(user)) => {
                            bans.users.insert(user);
                        }
                        None => warn!("ignoring an unreadable ban entry {key}"),
                    }
                }
            }
            Err(e) => error!("reading the bans: {e:#}"),
        }
        bans
    }
}

/// What a ban applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BanTarget {
    Address(IpAddr),
    Identity(UserId),
}

impl BanTarget {
    /// The store key: `address:<ip>` or `identity:<id>`.
    pub fn key(&self) -> String {
        match self {
            // As the bans are checked, so a ban given as `::ffff:a.b.c.d`
            // is lifted by `a.b.c.d` and stays lifted across a restart.
            Self::Address(addr) => format!("address:{}", canonical_address(*addr)),
            Self::Identity(user) => format!("identity:{user}"),
        }
    }

    fn from_key(key: &str) -> Option<Self> {
        let (kind, value) = key.split_once(':')?;
        match kind {
            "address" => value.parse().ok().map(Self::Address),
            "identity" => value.parse().ok().map(Self::Identity),
            _ => None,
        }
    }
}

/// One identity as the administrator sees it: by its log pseudonym unless
/// `--log-ids` is set, never by anything the relay cannot see anyway.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IdentityRow {
    pub who: String,
    pub online: bool,
    pub banned: bool,
    pub messages: u64,
    pub bytes: u64,
    pub one_time_prekeys: u32,
    pub pq_one_time_prekeys: u32,
    pub signed_prekey_at_ms: Option<u64>,
    pub post_quantum: bool,
}

/// A ban as listed to the administrator.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BanRow {
    /// `address:<ip>`, or `identity:<pseudonym>` as in the log.
    pub target: String,
    pub since_ms: u64,
    pub note: String,
}

pub const DEFAULT_LISTEN: &str = "0.0.0.0:7777";

/// Served at `/`; the AGPL asks network services to point users at their source.
pub const SOURCE_NOTICE: &str = concat!(
    "Silver Messenger relay ",
    env!("CARGO_PKG_VERSION"),
    ". Source code (AGPL-3.0): ",
    env!("CARGO_PKG_REPOSITORY"),
    "\n"
);
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// Default time an unacknowledged envelope is kept.
pub const DEFAULT_MESSAGE_TTL: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// One-time prekeys a client may have on deposit at once.
pub const MAX_ONE_TIME_PREKEYS: usize = 200;
/// One-time ML-KEM keys a client may have on deposit at once; fewer, as
/// each is 1.2 KB and a publish has to fit in one frame.
pub const MAX_PQ_ONE_TIME_PREKEYS: usize = 50;
/// A group's sequencer entry that no commit has moved for this long is
/// dropped; a live group refreshes its entry with every commit, and a
/// member of a dropped one re-creates it (`docs/PROTOCOL.md` section 13).
pub const GROUP_IDLE_TTL: Duration = Duration::from_secs(180 * 24 * 60 * 60);
/// How long a retired sequencer entry is kept as a headstone: the epoch
/// and token hash it died at, and nothing else. Only a member of the group
/// at that epoch can raise it, so an id that has been used cannot be taken
/// over by a stranger — or by somebody the group removed — for this long
/// after the group stops. Once it is up the headstone goes and the id is
/// free, as an id nobody has ever used is (`docs/PROTOCOL.md` section 13.5).
pub const GROUP_HEADSTONE_TTL: Duration = Duration::from_secs(180 * 24 * 60 * 60);
/// Key package deposits one connection may make per minute: one, since a
/// deposit replaces the whole list and a client has no reason to repeat
/// it.
const KEY_PACKAGE_DEPOSITS_PER_MINUTE: u32 = 1;
/// Capabilities a bundle may carry, and how long each name may be. A
/// client today signs a handful of short names; the rest of a frame is not
/// for parking bytes in the store and the transparency log.
const MAX_CAPS: usize = 32;
const MAX_CAP_BYTES: usize = 32;
/// The most a bundle may take in the store once its one-time prekeys are
/// taken out. The largest a client writes (both signed prekeys and eight
/// devices) is under a quarter of this; the log keeps every bundle that
/// changes, for good.
const MAX_STORED_BUNDLE_BYTES: usize = 16 * 1024;
/// Device revocations one account may have issued: many times the
/// devices it may have at once, so that an account can go through devices
/// for years, and few enough that a lookup of it stays one frame.
const MAX_DEVICE_REVOCATIONS_PER_ACCOUNT: usize = 256;
/// Bundle publishes one connection may make per minute. A client
/// publishes once on connecting, and twice more when it links or renames
/// a device; six leaves room for that and for a reconnect.
const PUBLISHES_PER_MINUTE: u32 = 6;
/// Acknowledgements one connection may make per minute. A client draining
/// a full mailbox acknowledges as fast as it reads, so this is well above
/// the per-recipient message cap.
const ACKS_PER_MINUTE: u32 = 4000;
/// What a blob chunk is charged at least, against an address's upload
/// budget and the store's caps alike, whatever it holds.
const CHUNK_OVERHEAD_BYTES: usize = store::CHUNK_OVERHEAD_BYTES as usize;
/// Envelopes the relay will have delivered to one connection and not yet
/// seen acknowledged. A client acknowledges every envelope it is handed,
/// so a mailbox drains a page at a time at the speed the client reads it;
/// what the window buys is that the relay never holds more than this much
/// of a mailbox in memory, however much is waiting and however many
/// connections are open at once.
const DELIVERY_WINDOW: usize = 16;
/// Frames one connection's outbound queue holds. Only deliveries and the
/// close notice go through it, and deliveries are already held to
/// [`DELIVERY_WINDOW`], so the margin is for the close notice to have
/// somewhere to sit.
const OUTBOUND_QUEUE: usize = DELIVERY_WINDOW + 16;
/// How long one frame may take to reach the client before the relay gives
/// up on the connection. Without it a peer that opens a socket and then
/// stops reading holds a task, a queue and the memory in it for as long as
/// it likes: the idle timeout does not fire, because the connection is not
/// idle from the relay's side, it is blocked.
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Most bytes one connection may have waiting to be written: a few of the
/// largest frames the relay sends.
const MAX_WRITE_BUFFER: usize = 4 * MAX_FRAME_BYTES + 64 * 1024;

/// How long closing a connection may take. A client that does not read
/// keeps the close handshake from finishing, which held the task, its
/// buffers and its connection slot for good.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Abuse controls applied per connection, plus the registration policy.
#[derive(Clone, Debug)]
pub struct Policy {
    /// Envelopes one authenticated connection may submit per minute (burst
    /// of the same size).
    pub sends_per_minute: u32,
    /// Key lookups one connection may make per minute.
    pub lookups_per_minute: u32,
    /// When set, an identity not yet known to the relay must present this
    /// token with its first `Publish`.
    pub invite_token: Option<String>,
    /// Envelopes a connection that never authenticates may submit per
    /// minute. Zero refuses such connections altogether.
    pub anonymous_sends_per_minute: u32,
    /// Largest encrypted file the relay stores, in MiB. Zero turns file
    /// storage off.
    pub max_blob_mib: u32,
    /// Encrypted file bytes the relay keeps in total, in MiB.
    pub blob_storage_mib: u32,
    /// File chunks (64 KiB each) one connection may put or get per minute.
    pub blob_chunks_per_minute: u32,
    /// Open connections one client address may hold at once.
    pub connections_per_address: u32,
    /// Open connections in total.
    pub max_connections: u32,
    /// A connection that sends nothing for this long is closed. Clients
    /// ping every 30 seconds.
    pub idle_timeout: Duration,
    /// New identities one address may register per hour.
    pub registrations_per_hour: u32,
    /// Identities the relay keeps at most; 0 for no cap.
    pub max_identities: u64,
    /// File bytes one address may upload per hour, in MiB.
    pub blob_mib_per_address_per_hour: u32,
    /// Addresses of TLS fronts (Caddy, nginx) whose `X-Forwarded-For`
    /// header names the real client. Empty means none: every connection
    /// counts under the address it came from. The installer names the
    /// loopback addresses when it puts Caddy in front.
    pub trusted_proxies: Vec<IpAddr>,
    /// Write user ids into the log as they are. Off, the log shows a
    /// pseudonym that holds for this run of the relay only, so the log
    /// still tells one client from another without being a record of who
    /// used the relay.
    pub log_ids: bool,
    /// Refuse the v1 login (a signature over the nonce alone), which a
    /// hostile relay could collect and replay here. Off, both kinds are
    /// accepted so clients from before 0.6.0 can still connect.
    ///
    /// On by default from 0.16.0. It was off for nine releases while
    /// clients caught up, which is long enough: the cost of leaving it
    /// off is that any relay a user also talks to can take a login from
    /// them and use it here, and the cost of turning it on is that a
    /// client older than 0.6.0 cannot connect.
    pub require_bound_auth: bool,
    /// The names this relay answers to, normalised as `normalize_host`
    /// leaves them: its ACME domains, the names in its certificate, and
    /// whatever `--host` adds. A bound login (7.1) is accepted only for a
    /// name in this list.
    ///
    /// Empty means the relay has no idea what it is called, and falls back
    /// to comparing the signed host with the `Host` header of the upgrade
    /// request. Whoever connects chooses that header, so the fallback does
    /// not stop a relay in the middle from collecting a login under its own
    /// name and presenting it here; the relay says so at start.
    pub hosts: Vec<String>,
    /// One-time prekeys handed out for one user per hour, at most; lookups
    /// beyond that get the bundle without one, so nobody can drain a
    /// deposit by looking someone up in a loop. Key packages share the
    /// budget: past it, the last-resort one is handed out.
    pub one_time_prekeys_per_user_per_hour: u32,
    /// Group sequencer entries the relay keeps at most; 0 for no cap.
    pub max_groups: u64,
    /// Bundle changes one identity may write into the transparency log
    /// per hour; 0 for no cap.
    ///
    /// The log is append-only and hash-chained, which is what lets a
    /// client prove the relay served everyone the same keys — so its
    /// growth cannot be answered by removing entries, only by refusing to
    /// add them. A client publishes on connecting (no entry: the bundle
    /// is unchanged) and again when it links or renames a device or
    /// rotates its weekly signed prekey, so a handful an hour is far more
    /// than honest use and still bounds an identity to a few thousand
    /// entries a year rather than the ~5,700 an hour that publishing a
    /// fresh prekey on every reconnect allowed.
    pub log_entries_per_user_per_hour: u32,
    /// Private mailbox addresses one client address may create per hour
    /// (`docs/PROTOCOL.md` section 7.6). Zero turns addresses off: the
    /// relay stops advertising them and refuses their frames.
    pub address_creations_per_hour: u32,
    /// Addresses the relay keeps at most; 0 for no cap.
    pub max_addresses: u64,
    /// Envelopes one address holds at most; 0 for no cap.
    pub address_mailbox_messages: u64,
    /// Bytes one address holds at most, in MiB; 0 for no cap.
    pub address_mailbox_mib: u64,
    /// Addresses one connection may read at once.
    pub subscriptions_per_connection: u32,
    /// Keep one mailbox per group (`docs/PROTOCOL.md` section 13.11). Off,
    /// the relay stops advertising it and refuses its frames, and clients
    /// seal every group message to every member as before.
    pub group_mailbox: bool,
    /// Items one group mailbox holds at most, the oldest dropped to make
    /// room; 0 for no cap.
    pub group_mailbox_items: u64,
    /// Bytes one group mailbox holds at most, in MiB, the oldest items
    /// dropped to make room; 0 for no cap.
    pub group_mailbox_mib: u64,
    /// Group mailboxes one connection may read at once.
    pub group_reads_per_connection: u32,
    /// Pairings one client address may open or join per hour, together
    /// (`docs/PROTOCOL.md` section 7.7). Each join is one guess at a
    /// code, so this is also how many guesses an address gets. Zero turns
    /// pairing off: the relay stops advertising it and refuses its
    /// frames.
    pub pairings_per_hour: u32,
    /// Nameplates open at once, at most; past it `PairOpen` is refused
    /// with `storage_full`.
    pub max_pairings: u32,
    /// A file of client addresses that many people share, one to a line:
    /// Tor exits, or `127.0.0.1` behind an onion service. The operator
    /// fills it (from the Tor Project's exit list by a cron job, say); the
    /// relay reads it at start and again whenever it changes, and fetches
    /// nothing itself. None means no address is shared.
    pub shared_addresses: Option<PathBuf>,
    /// Open connections one shared address may hold at once. A shared
    /// address otherwise counts as this many ordinary ones put together:
    /// its upload, mailbox address and pairing budgets grow in step.
    pub connections_per_shared_address: u32,
    /// New identities all shared addresses together may register per
    /// hour. One budget for all of them, so that moving to another exit
    /// does not buy a fresh one; an operator who wants a hard gate uses
    /// the invite token.
    pub shared_registrations_per_hour: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            sends_per_minute: 60,
            lookups_per_minute: 30,
            invite_token: None,
            anonymous_sends_per_minute: 30,
            max_blob_mib: 16,
            blob_storage_mib: 1024,
            blob_chunks_per_minute: 600,
            connections_per_address: 16,
            max_connections: 4096,
            idle_timeout: Duration::from_secs(120),
            registrations_per_hour: 20,
            max_identities: 100_000,
            blob_mib_per_address_per_hour: 256,
            trusted_proxies: Vec::new(),
            log_ids: false,
            require_bound_auth: true,
            hosts: Vec::new(),
            one_time_prekeys_per_user_per_hour: 30,
            max_groups: 100_000,
            log_entries_per_user_per_hour: 12,
            address_creations_per_hour: 200,
            max_addresses: 1_000_000,
            address_mailbox_messages: 500,
            address_mailbox_mib: 8,
            subscriptions_per_connection: 2000,
            group_mailbox: true,
            group_mailbox_items: 10_000,
            group_mailbox_mib: 64,
            group_reads_per_connection: 1024,
            pairings_per_hour: 30,
            max_pairings: 1000,
            shared_addresses: None,
            connections_per_shared_address: 256,
            shared_registrations_per_hour: 20,
        }
    }
}

impl Policy {
    /// Whether the relay keeps mailbox addresses: they live on the
    /// anonymous connection, so not without it.
    pub fn addresses(&self) -> bool {
        self.anonymous_sends_per_minute > 0 && self.address_creations_per_hour > 0
    }

    /// Whether the relay pairs by short code: it happens on a connection
    /// that never authenticates, so not without those.
    pub fn pairing(&self) -> bool {
        self.anonymous_sends_per_minute > 0 && self.pairings_per_hour > 0 && self.max_pairings > 0
    }

    /// The quota of one address's mailbox, with the relay's total.
    fn address_limits(&self, limits: Limits) -> Limits {
        Limits {
            max_messages: self.address_mailbox_messages,
            max_bytes: self.address_mailbox_mib.saturating_mul(1024 * 1024),
            max_total_bytes: limits.max_total_bytes,
        }
    }

    /// The cap on one group's mailbox, with the relay's total.
    fn group_limits(&self, limits: Limits) -> Limits {
        Limits {
            max_messages: self.group_mailbox_items,
            max_bytes: self.group_mailbox_mib.saturating_mul(1024 * 1024),
            max_total_bytes: limits.max_total_bytes,
        }
    }

    fn blob_limits(&self) -> BlobLimits {
        BlobLimits {
            // Each chunk carries a 16-byte authentication tag, and a short
            // last chunk is charged as a whole row.
            max_blob_bytes: u64::from(self.max_blob_mib) * 1024 * 1024
                + u64::from(MAX_CHUNKS) * 16
                + store::CHUNK_OVERHEAD_BYTES,
            max_total_bytes: u64::from(self.blob_storage_mib) * 1024 * 1024,
        }
    }
}

/// One address, written one way. A dual-stack listener hands an IPv4 peer
/// over as `::ffff:a.b.c.d`, which is the same client as `a.b.c.d` and
/// must count, be banned and be trusted as one: otherwise a loopback front
/// is not recognised (so every client behind it collapses to one address
/// and shares the per-address connection cap), and a ban on the IPv4 form
/// does not match the mapped one.
pub fn canonical_address(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// What the per-address limits count by: an IPv4 address as it is, an
/// IPv6 address by its /64. A single IPv6 host is normally given a whole
/// /64 and may use any address in it, so counting each /128 on its own
/// gave one host an endless supply of fresh addresses: no connection cap,
/// no registration rate, no upload budget. Bans stay on the exact
/// address the operator named.
pub fn limit_key(addr: IpAddr) -> IpAddr {
    match canonical_address(addr) {
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(std::net::Ipv6Addr::from(octets))
        }
        v4 => v4,
    }
}

/// A token bucket: `burst` tokens, refilled at `per_minute / 60` per second.
///
/// A rate of zero turns the thing off: it refuses everything, rather than
/// allowing a trickle. That is the convention across this relay's limits
/// -- `--lookups-per-minute 0` stops lookups, `--max-blob-mib 0` stops
/// file transfer, `--anonymous-sends-per-minute 0` stops anonymous
/// submission -- and `max_identities`, which is a cap rather than a rate,
/// is the documented exception at zero meaning no cap.
///
/// `per_hour` did not follow it. It clamped its rate up to 1.0, so a zero
/// became one an hour: an operator who closed registration with
/// `--registrations-per-hour 0` got a relay that still let an address
/// register an identity every hour, which is the footgun pointing the
/// wrong way -- registration looked closed and was not. Steady traffic at
/// exactly the refill rate walks through such a bucket indefinitely.
struct Bucket {
    tokens: f64,
    burst: f64,
    per_second: f64,
    last: Instant,
    /// When a refusal was last written to the log, and how many have been
    /// refused since. See [`Bucket::should_warn`].
    warned_at: Option<Instant>,
    suppressed: u64,
}

impl Bucket {
    fn new(burst: f64, per_second: f64) -> Self {
        Self {
            tokens: burst,
            burst,
            per_second,
            last: Instant::now(),
            warned_at: None,
            suppressed: 0,
        }
    }

    fn per_minute(per_minute: u32) -> Self {
        // Zero means none: an operator who sets a limit to zero is turning
        // the thing off, not asking for one an hour.
        let burst = f64::from(per_minute);
        Self::new(burst, burst / 60.0)
    }

    /// `per_hour` units an hour, all of them available at once. Zero is
    /// none, as everywhere else; it used to become one an hour.
    fn per_hour(per_hour: f64) -> Self {
        let burst = per_hour.max(0.0);
        Self::new(burst, burst / 3600.0)
    }

    fn try_take(&mut self) -> bool {
        self.try_take_n(1.0)
    }

    /// Whether this refusal should be written to the log, and how many
    /// went unwritten since the last one that was.
    ///
    /// A refusal is the cheapest frame a client can send: it costs the
    /// relay a bucket check and costs the sender nothing, and every one
    /// of them used to write a line. So the way to fill an operator's
    /// disk -- or their journald ring, or the bill for a log service --
    /// was to sit on a rate limit and keep going, which is exactly what
    /// the limit is supposed to make cheap to ignore. The first refusal
    /// of a run is logged and the rest are counted, until the run goes
    /// quiet for `WARN_EVERY` or a summary is due.
    fn should_warn(&mut self) -> Option<u64> {
        const WARN_EVERY: Duration = Duration::from_secs(60);
        let now = Instant::now();
        match self.warned_at {
            Some(at) if now.duration_since(at) < WARN_EVERY => {
                self.suppressed += 1;
                None
            }
            _ => {
                self.warned_at = Some(now);
                Some(std::mem::take(&mut self.suppressed))
            }
        }
    }

    fn try_take_n(&mut self, amount: f64) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.per_second).min(self.burst);
        if self.tokens >= amount {
            self.tokens -= amount;
            true
        } else {
            false
        }
    }
}

/// The rate limits a connection works under.
///
/// They are per connection, so that one busy client does not starve
/// another behind the same address, but they are not *new* per
/// connection: a closed connection hands its buckets back to its address,
/// and the next connection from there picks them up as they were. Started
/// full every time, they reset on every reconnect, and a client that
/// reconnected after each burst had no limit at all.
struct Budget {
    sends: Bucket,
    anonymous_sends: Bucket,
    lookups: Bucket,
    blobs: Bucket,
    deposits: Bucket,
    /// Bundle publishes. A publish verifies a bundle's worth of
    /// signatures, writes three durable transactions and, when the bundle
    /// differs from the last, appends a transparency-log entry that is
    /// never pruned; a fresh signed prekey makes it differ every time.
    /// Sized for what a client legitimately does: one on connecting, and
    /// two more when it links or renames a device.
    publishes: Bucket,
    /// Acknowledgements, which are durable writes. Sized well above a
    /// full mailbox drain, so an honest client never meets it.
    acks: Bucket,
}

impl Budget {
    fn new(policy: &Policy) -> Self {
        Self {
            sends: Bucket::per_minute(policy.sends_per_minute),
            anonymous_sends: Bucket::per_minute(policy.anonymous_sends_per_minute),
            lookups: Bucket::per_minute(policy.lookups_per_minute),
            blobs: Bucket::per_minute(policy.blob_chunks_per_minute),
            deposits: Bucket::per_minute(KEY_PACKAGE_DEPOSITS_PER_MINUTE),
            publishes: Bucket::per_minute(PUBLISHES_PER_MINUTE),
            acks: Bucket::per_minute(ACKS_PER_MINUTE),
        }
    }
}

/// A [`Budget`] on loan to one connection; it goes back to its address
/// when the connection ends, whichever way it ends.
struct BudgetLease {
    state: Arc<RelayState>,
    key: IpAddr,
    budget: Option<Budget>,
}

impl std::ops::Deref for BudgetLease {
    type Target = Budget;
    fn deref(&self) -> &Budget {
        self.budget.as_ref().expect("held until drop")
    }
}

impl std::ops::DerefMut for BudgetLease {
    fn deref_mut(&mut self) -> &mut Budget {
        self.budget.as_mut().expect("held until drop")
    }
}

impl Drop for BudgetLease {
    fn drop(&mut self) {
        if let Some(budget) = self.budget.take() {
            self.state.return_budget(self.key, budget);
        }
    }
}

/// Per-connection state for an authenticated client.
struct Conn {
    addr: IpAddr,
    budget: BudgetLease,
    /// The client published prekeys, so it speaks protocol v2: it gets
    /// prekey status reports and one-time prekeys with its lookups.
    prekeys: bool,
    /// The client deposited key packages, so it may ask for others'.
    key_packages: bool,
    /// The client's bundle advertises the `devices` capability, so it
    /// seals per device: its lookups get the linked devices' bundles, one
    /// prekey popped from each. A client that does not would waste them.
    devices: bool,
    /// The key has a bundle here: it published one on this connection, or
    /// had one when it was last asked.
    registered: bool,
    /// The group mailboxes this connection reads.
    group_reader: Arc<GroupReader>,
    /// `GroupFetch` frames, at a burst and then a few a second.
    group_fetches: Bucket,
}

impl Conn {
    fn new(state: &Arc<RelayState>, addr: IpAddr, id: u64) -> Self {
        Self {
            addr,
            budget: state.lease_budget(addr),
            prekeys: false,
            key_packages: false,
            devices: false,
            registered: false,
            group_reader: GroupReader::new(id),
            group_fetches: Bucket::new(GROUP_FETCH_BURST, GROUP_FETCHES_PER_SECOND),
        }
    }

    /// Whether this connection may read the directory and the log. On a
    /// relay that takes new identities only with an invite, a key that
    /// has not registered is somebody without one: logging in proves only
    /// that it holds a key, which anyone can make, and what the relay
    /// holds is for the people it was opened to.
    fn may_read(&mut self, state: &RelayState, me: &UserId) -> bool {
        if self.registered || state.invite_token().is_none() {
            return true;
        }
        self.registered = state.bundle(me).is_some();
        self.registered
    }
}

/// What one client address is doing, for the limits that go by address
/// rather than by connection.
struct AddressState {
    connections: u32,
    registrations: Bucket,
    /// Mailbox addresses created (section 7.6), on their own budget: one
    /// person makes one per contact device.
    address_creations: Bucket,
    /// Pairings opened and joined (section 7.7).
    pairings: Bucket,
    blob_bytes: Bucket,
    last_seen: Instant,
    /// Budgets handed back by connections that ended, for the next ones
    /// to pick up; at most one per connection the address may hold.
    spare: Vec<Budget>,
}

impl AddressState {
    fn new(policy: &Policy, shared: bool) -> Self {
        let mut state = Self {
            connections: 0,
            registrations: Bucket::per_hour(0.0),
            address_creations: Bucket::per_hour(0.0),
            pairings: Bucket::per_hour(0.0),
            blob_bytes: Bucket::per_hour(0.0),
            last_seen: Instant::now(),
            spare: Vec::new(),
        };
        state.set_budgets(policy, shared);
        state
    }

    /// Full hourly budgets for an ordinary address, or for a shared one,
    /// which counts as as many ordinary addresses as its connection cap
    /// allows for. A shared address registers on the relay-wide budget
    /// instead (see [`RelayState::registration_allowed`]), so its own
    /// stays empty.
    fn set_budgets(&mut self, policy: &Policy, shared: bool) {
        let scale = if shared {
            (f64::from(policy.connections_per_shared_address)
                / f64::from(policy.connections_per_address.max(1)))
            .max(1.0)
        } else {
            1.0
        };
        self.registrations = Bucket::per_hour(if shared {
            0.0
        } else {
            f64::from(policy.registrations_per_hour)
        });
        self.address_creations =
            Bucket::per_hour(f64::from(policy.address_creations_per_hour) * scale);
        self.pairings = Bucket::per_hour(f64::from(policy.pairings_per_hour) * scale);
        self.blob_bytes = Bucket::per_hour(
            f64::from(policy.blob_mib_per_address_per_hour) * 1024.0 * 1024.0 * scale,
        );
    }
}

/// The addresses in [`Policy::shared_addresses`], by [`limit_key`], and
/// the file's modification time when they were read.
#[derive(Default)]
struct SharedAddresses {
    keys: HashSet<IpAddr>,
    modified: Option<SystemTime>,
    /// The modification time of a version that failed to parse, so it is
    /// reported once rather than every minute until it is fixed.
    rejected: Option<SystemTime>,
}

/// Read a shared-address file: one address to a line, `#` starting a
/// comment, blank lines skipped. Any line that is not an address fails
/// the whole file, so a typo is reported rather than silently dropped.
pub fn parse_shared_addresses(text: &str) -> anyhow::Result<HashSet<IpAddr>> {
    let mut keys = HashSet::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if line.is_empty() {
            continue;
        }
        let addr: IpAddr = line
            .parse()
            .map_err(|_| anyhow::anyhow!("line {}: {line:?} is not an IP address", n + 1))?;
        keys.insert(limit_key(addr));
    }
    Ok(keys)
}

/// How often the limits said no; for the hourly summary and for tests.
#[derive(Default)]
struct Counters {
    refused_connections: AtomicU64,
    refused_registrations: AtomicU64,
    refused_uploads: AtomicU64,
    idle_closed: AtomicU64,
    slow_closed: AtomicU64,
    group_commits: AtomicU64,
    group_rejections: AtomicU64,
    refused_mailbox_addresses: AtomicU64,
    group_posts: AtomicU64,
    refused_group_posts: AtomicU64,
    pairings_opened: AtomicU64,
    pairings_joined: AtomicU64,
    refused_pairings: AtomicU64,
    refused_shared_connections: AtomicU64,
    refused_shared_registrations: AtomicU64,
}

/// A copy of the counters plus what is open right now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CounterSnapshot {
    pub open_connections: u32,
    pub addresses: usize,
    pub refused_connections: u64,
    pub refused_registrations: u64,
    pub refused_uploads: u64,
    pub idle_closed: u64,
    /// Connections closed because the client stopped reading and a frame
    /// could not be written within the write timeout.
    #[serde(default)]
    pub slow_closed: u64,
    /// Commits the group sequencer accepted, and ones it refused.
    #[serde(default)]
    pub group_commits: u64,
    #[serde(default)]
    pub group_rejections: u64,
    /// Mailbox addresses refused for the creation rate or the cap.
    #[serde(default)]
    pub refused_mailbox_addresses: u64,
    /// Items posted to group mailboxes, commits included, and posts
    /// refused.
    #[serde(default)]
    pub group_posts: u64,
    #[serde(default)]
    pub refused_group_posts: u64,
    /// Nameplates handed out, joins that took one, and opens or joins
    /// refused (a rate, the cap, an unknown or a used nameplate).
    #[serde(default)]
    pub pairings_opened: u64,
    #[serde(default)]
    pub pairings_joined: u64,
    #[serde(default)]
    pub refused_pairings: u64,
    /// Nameplates open right now.
    #[serde(default)]
    pub open_pairings: usize,
    /// Addresses on the shared list now, and what was refused to them:
    /// connections past their own cap, and registrations past the
    /// relay-wide budget they share. Both are in the totals above too.
    #[serde(default)]
    pub shared_addresses: usize,
    #[serde(default)]
    pub refused_shared_connections: u64,
    #[serde(default)]
    pub refused_shared_registrations: u64,
}

/// What one sweep of the expiry loop deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Expired {
    pub messages: usize,
    /// Mailbox addresses unused for the message lifetime, deleted with
    /// what they held.
    pub addresses: usize,
    pub blobs: usize,
    pub key_packages: usize,
    /// Group sequencer entries retired for sitting still, and headstones
    /// dropped after their grace period.
    pub groups: GroupSweep,
    /// Group mailbox items past the message lifetime, or left by a group
    /// whose sequencer entry is gone.
    pub group_items: usize,
}

/// Holds one connection's place in the counts; dropping it gives the
/// place back.
struct ConnectionGuard {
    state: Arc<RelayState>,
    addr: IpAddr,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.state.connections.fetch_sub(1, Ordering::Relaxed);
        let mut addresses = self.state.addresses();
        if let Some(entry) = addresses.get_mut(&self.addr) {
            entry.connections = entry.connections.saturating_sub(1);
            entry.last_seen = Instant::now();
        }
    }
}

/// Everything the relay knows. Shared between connections.
pub struct RelayState {
    store: Store,
    limits: Limits,
    policy: Policy,
    online: Mutex<HashMap<UserId, Session>>,
    /// Who reads which mailbox address now (section 7.6).
    readers: Mutex<Readers>,
    /// Which connections read which group mailbox now (section 13.11).
    group_readers: Mutex<HashMap<silver_protocol::GroupId, HashMap<u64, Arc<GroupReader>>>>,
    addresses: Mutex<HashMap<IpAddr, AddressState>>,
    /// Addresses many people share (Tor exits), with caps of their own.
    shared: RwLock<SharedAddresses>,
    /// New identities all shared addresses together may still register
    /// this hour.
    shared_registrations: Mutex<Bucket>,
    /// How many one-time prekeys each user has had handed out lately.
    handouts: Mutex<HashMap<UserId, Bucket>>,
    /// Bundle changes each identity may have written into the
    /// transparency log per hour. See [`RelayState::log_entry_allowed`].
    log_entries: Mutex<HashMap<UserId, Bucket>>,
    connections: AtomicU32,
    counters: Counters,
    next_session: AtomicU64,
    anonymous_submissions: AtomicU64,
    auth_failures: metrics::AuthFailures,
    started: Instant,
    /// Addresses and identities the operator has banned; read on every
    /// connection and every login, so kept in memory next to the store.
    bans: RwLock<Bans>,
    /// The invite token in force: the one set at runtime if any, else the
    /// command line's.
    invite: RwLock<Option<String>>,
    /// Salt for the pseudonyms in the log; new every run.
    log_salt: [u8; 16],
    /// Pairings by short code in progress (section 7.7); in memory only.
    pairings: Mutex<pairing::Pairings>,
}

/// A logged-in connection, as the rest of the relay sees it.
///
/// The registry owns the only sender: the connection's own task keeps just
/// the receiver. So taking a session out of the registry drops the sender,
/// the queue ends, and the task winds up — an eviction cannot be lost
/// behind a queue that a client has stopped reading.
struct Session {
    id: u64,
    tx: mpsc::Sender<Outbound>,
    /// The next mailbox position to deliver from. Everything below it has
    /// been handed to this connection already.
    next: u64,
    /// Envelope ids delivered to this connection and not yet acknowledged,
    /// at most [`DELIVERY_WINDOW`] of them.
    in_flight: HashSet<String>,
}

/// `Subscribe` frames one connection may send at once before it is held
/// to one a second.
const SUBSCRIBE_BURST: f64 = 10.0;

/// Most envelopes one anonymous connection holds delivered and not yet
/// acknowledged, over all the addresses it reads; each address has
/// [`DELIVERY_WINDOW`] of its own within it.
const READER_WINDOW: usize = 64;

/// The anonymous connections reading mailbox addresses, and which reads
/// which. An address is read by one connection at a time: the latest to
/// subscribe to it.
#[derive(Default)]
struct Readers {
    by_address: HashMap<UserId, Subscription>,
    connections: HashMap<u64, Reader>,
}

/// One address's place on the connection reading it, as a [`Session`]
/// keeps an identity's.
struct Subscription {
    reader: u64,
    next: u64,
    in_flight: HashSet<String>,
}

/// One anonymous connection that reads addresses.
struct Reader {
    tx: mpsc::Sender<Outbound>,
    addresses: HashSet<UserId>,
    in_flight: usize,
    /// Addresses with mail that did not fit in the window, served as
    /// acknowledgements make room.
    waiting: VecDeque<UserId>,
}

/// `GroupFetch` frames one connection may send at once, and then a second:
/// a client asks once for every group it is in when it connects, and again
/// for a group whenever its epoch moves.
const GROUP_FETCH_BURST: f64 = 256.0;
const GROUP_FETCHES_PER_SECOND: f64 = 4.0;
/// Pages of one group's mailbox written in one go before the others a
/// connection reads get their turn.
const GROUP_PAGES_PER_TURN: usize = 8;

/// The group mailboxes one connection reads (`docs/PROTOCOL.md` section
/// 13.11), and how far each has been sent. The registry holds it under
/// every group it reads, and marks a group pending when an item arrives
/// there; the connection's own task wakes, reads what is new from the
/// store and writes it, so a reader that does not keep up holds back only
/// its own socket.
struct GroupReader {
    id: u64,
    state: Mutex<GroupReading>,
    wake: tokio::sync::Notify,
}

#[derive(Default)]
struct GroupReading {
    /// What each group is read as: the reader's epoch, and the last
    /// position sent or passed over.
    watches: HashMap<silver_protocol::GroupId, GroupWatch>,
    /// Groups with something new to look at.
    pending: HashSet<silver_protocol::GroupId>,
}

#[derive(Clone, Copy)]
struct GroupWatch {
    epoch: u64,
    through: u64,
}

impl GroupReader {
    fn new(id: u64) -> Arc<Self> {
        Arc::new(Self {
            id,
            state: Mutex::new(GroupReading::default()),
            wake: tokio::sync::Notify::new(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, GroupReading> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn mark(&self, group: silver_protocol::GroupId) {
        self.lock().pending.insert(group);
        self.wake.notify_one();
    }
}

enum Outbound {
    Frame(Box<ServerFrame>),
    /// The relay ends this session, and says why for the log: a newer
    /// session for the same user replaced it, or the administrator evicted
    /// or banned the identity. Whoever sent this took the session's place
    /// in the registry already.
    Close(&'static str),
}

/// Why the relay refused a client frame.
type Rejection = (ErrorCode, &'static str);

/// What the relay has to say back to one client frame.
enum Answer {
    /// Frames already in hand, written in order.
    Frames(Vec<ServerFrame>),
    /// A stored file, read out of the store and written a chunk at a
    /// time. The checks and the rate limit are already done
    /// ([`RelayState::open_blob`]); what is left is the reading.
    Blob { blob: String, total: u32 },
}

impl From<ServerFrame> for Answer {
    fn from(frame: ServerFrame) -> Self {
        Self::Frames(vec![frame])
    }
}

impl From<Vec<ServerFrame>> for Answer {
    fn from(frames: Vec<ServerFrame>) -> Self {
        Self::Frames(frames)
    }
}

/// What a client that published prekeys is told afterwards.
#[derive(Debug)]
struct PrekeyReport {
    one_time_remaining: u32,
    consumed: Vec<u32>,
    pq_one_time_remaining: u32,
    pq_consumed: Vec<u32>,
}

impl RelayState {
    /// State kept only in memory; for tests and `--ephemeral`.
    pub fn new() -> Arc<Self> {
        Self::with_store(
            Store::in_memory().expect("in-memory store"),
            Limits::default(),
        )
    }

    /// State persisted in the database file at `path`.
    pub fn open(path: &Path, limits: Limits) -> anyhow::Result<Arc<Self>> {
        Ok(Self::with_store(Store::open(path)?, limits))
    }

    pub fn open_with(path: &Path, limits: Limits, policy: Policy) -> anyhow::Result<Arc<Self>> {
        Ok(Self::with_store_and_policy(
            Store::open(path)?,
            limits,
            policy,
        ))
    }

    pub fn with_store(store: Store, limits: Limits) -> Arc<Self> {
        Self::with_store_and_policy(store, limits, Policy::default())
    }

    pub fn with_store_and_policy(store: Store, limits: Limits, policy: Policy) -> Arc<Self> {
        let bans = Bans::load(&store);
        let invite = match store.admin_setting(INVITE_SETTING) {
            Ok(Some(token)) => (!token.is_empty()).then_some(token),
            Ok(None) => policy.invite_token.clone(),
            Err(e) => {
                error!("reading the admin settings: {e:#}");
                policy.invite_token.clone()
            }
        };
        let shared_registrations =
            Bucket::per_hour(f64::from(policy.shared_registrations_per_hour));
        Arc::new(Self {
            store,
            limits,
            policy,
            online: Mutex::new(HashMap::new()),
            readers: Mutex::new(Readers::default()),
            group_readers: Mutex::new(HashMap::new()),
            addresses: Mutex::new(HashMap::new()),
            shared: RwLock::new(SharedAddresses::default()),
            shared_registrations: Mutex::new(shared_registrations),
            handouts: Mutex::new(HashMap::new()),
            log_entries: Mutex::new(HashMap::new()),
            connections: AtomicU32::new(0),
            counters: Counters::default(),
            next_session: AtomicU64::new(0),
            anonymous_submissions: AtomicU64::new(0),
            auth_failures: metrics::AuthFailures::default(),
            started: Instant::now(),
            bans: RwLock::new(bans),
            invite: RwLock::new(invite),
            log_salt: {
                let mut salt = [0u8; 16];
                OsRng.fill_bytes(&mut salt);
                salt
            },
            pairings: Mutex::new(pairing::Pairings::default()),
        })
    }

    pub fn online_count(&self) -> usize {
        self.online().len()
    }

    /// How a user is named in the log: the id itself with `log_ids`, else
    /// twelve hex digits of a salted hash that mean nothing after this run.
    pub fn who(&self, user: &UserId) -> String {
        if self.policy.log_ids {
            return user.to_string();
        }
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(self.log_salt);
        hasher.update(user.to_string().as_bytes());
        let digest = hasher.finalize();
        digest[..6].iter().map(|b| format!("{b:02x}")).collect()
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The store itself. Public for tests that make the relay misbehave
    /// (a key served but never logged); not part of the operator surface.
    #[doc(hidden)]
    pub fn store(&self) -> &Store {
        &self.store
    }

    fn pairings(&self) -> std::sync::MutexGuard<'_, pairing::Pairings> {
        self.pairings.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `addr` may open or join one more pairing this hour.
    fn pairing_allowed(&self, addr: IpAddr) -> bool {
        let key = limit_key(addr);
        let shared = self.is_shared(key);
        let mut addresses = self.addresses();
        let entry = addresses
            .entry(key)
            .or_insert_with(|| AddressState::new(&self.policy, shared));
        entry.last_seen = Instant::now();
        entry.pairings.try_take()
    }

    fn addresses(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, AddressState>> {
        self.addresses.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The address a connection counts under: what the socket says, or
    /// what a trusted front says the client was. Canonical, so that one
    /// client is one address however it reached the socket.
    pub fn client_address(&self, peer: Option<IpAddr>, headers: &HeaderMap) -> IpAddr {
        let peer = canonical_address(peer.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        // Only the fronts the operator named. Loopback used to be trusted by
        // default, and anything that reaches the relay from this host
        // without rewriting the header -- Tor for an onion service, a
        // stream proxy, a local user -- then chose the address it was
        // counted, limited and banned under.
        let trusted = self
            .policy
            .trusted_proxies
            .iter()
            .any(|p| canonical_address(*p) == peer);
        if trusted {
            // The front appends the client to whatever it was handed, so the
            // last entry of the last line is the one it saw itself; a front
            // that adds a line of its own leaves the client's line first.
            let forwarded = headers
                .get_all("x-forwarded-for")
                .iter()
                .next_back()
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.rsplit(',').next())
                .and_then(|v| v.trim().parse::<IpAddr>().ok());
            if let Some(forwarded) = forwarded {
                return canonical_address(forwarded);
            }
        }
        peer
    }

    /// Take a place for a connection from `addr`, or say why not.
    fn connect(self: &Arc<Self>, addr: IpAddr) -> Result<ConnectionGuard, &'static str> {
        if self.address_banned(addr) {
            self.counters
                .refused_connections
                .fetch_add(1, Ordering::Relaxed);
            return Err("this address is banned from this relay");
        }
        if self.connections.load(Ordering::Relaxed) >= self.policy.max_connections {
            self.counters
                .refused_connections
                .fetch_add(1, Ordering::Relaxed);
            return Err("the relay has as many connections as it takes; try again shortly");
        }
        let key = limit_key(addr);
        let shared = self.is_shared(key);
        let mut addresses = self.addresses();
        let entry = addresses
            .entry(key)
            .or_insert_with(|| AddressState::new(&self.policy, shared));
        if entry.connections >= self.connection_cap(shared) {
            self.counters
                .refused_connections
                .fetch_add(1, Ordering::Relaxed);
            if shared {
                self.counters
                    .refused_shared_connections
                    .fetch_add(1, Ordering::Relaxed);
            }
            return Err("too many connections from this address");
        }
        entry.connections += 1;
        entry.last_seen = Instant::now();
        drop(addresses);
        self.connections.fetch_add(1, Ordering::Relaxed);
        Ok(ConnectionGuard {
            state: self.clone(),
            addr: key,
        })
    }

    /// The rate-limit budget for a new connection from `addr`: one an
    /// earlier connection from there handed back, as it left it, or a
    /// full one if there is none.
    fn lease_budget(self: &Arc<Self>, addr: IpAddr) -> BudgetLease {
        let key = limit_key(addr);
        let budget = self
            .addresses()
            .get_mut(&key)
            .and_then(|a| a.spare.pop())
            .unwrap_or_else(|| Budget::new(&self.policy));
        BudgetLease {
            state: self.clone(),
            key,
            budget: Some(budget),
        }
    }

    fn return_budget(&self, key: IpAddr, budget: Budget) {
        let shared = self.is_shared(key);
        let cap = self.connection_cap(shared).max(1) as usize;
        let mut addresses = self.addresses();
        let entry = addresses
            .entry(key)
            .or_insert_with(|| AddressState::new(&self.policy, shared));
        entry.last_seen = Instant::now();
        if entry.spare.len() < cap {
            entry.spare.push(budget);
        }
    }

    /// Whether `addr` may register one more new identity this hour. A
    /// shared address spends the relay-wide budget for shared addresses:
    /// per address, everyone behind an exit would share twenty an hour
    /// and one person could spend them all, and moving to another exit
    /// would buy a fresh twenty.
    fn registration_allowed(&self, addr: IpAddr) -> bool {
        let key = limit_key(addr);
        let shared = self.is_shared(key);
        let mut addresses = self.addresses();
        let entry = addresses
            .entry(key)
            .or_insert_with(|| AddressState::new(&self.policy, shared));
        entry.last_seen = Instant::now();
        if !shared {
            return entry.registrations.try_take();
        }
        drop(addresses);
        let allowed = self
            .shared_registrations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .try_take();
        if !allowed {
            self.counters
                .refused_shared_registrations
                .fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    /// Whether `addr` may upload `bytes` more this hour.
    fn upload_allowed(&self, addr: IpAddr, bytes: usize) -> bool {
        let key = limit_key(addr);
        let shared = self.is_shared(key);
        let mut addresses = self.addresses();
        let entry = addresses
            .entry(key)
            .or_insert_with(|| AddressState::new(&self.policy, shared));
        entry.last_seen = Instant::now();
        entry.blob_bytes.try_take_n(bytes as f64)
    }

    fn shared(&self) -> std::sync::RwLockReadGuard<'_, SharedAddresses> {
        self.shared.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `key` (a [`limit_key`]) is on the shared-address list.
    fn is_shared(&self, key: IpAddr) -> bool {
        self.shared().keys.contains(&key)
    }

    /// Open connections one address may hold.
    fn connection_cap(&self, shared: bool) -> u32 {
        if shared {
            self.policy.connections_per_shared_address
        } else {
            self.policy.connections_per_address
        }
    }

    /// Read [`Policy::shared_addresses`] again if it changed since the
    /// last read. Returns how many addresses it now holds when it was
    /// read, and None when there is no file or it has not changed. On an
    /// error the list in force stays as it was.
    ///
    /// An address that joins or leaves the list starts on full budgets
    /// of its new kind; its open connections stay open.
    pub fn reload_shared_addresses(&self) -> anyhow::Result<Option<usize>> {
        let Some(path) = &self.policy.shared_addresses else {
            return Ok(None);
        };
        let modified = std::fs::metadata(path)
            .and_then(|m| m.modified())
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        {
            let shared = self.shared();
            if shared.modified == Some(modified) || shared.rejected == Some(modified) {
                return Ok(None);
            }
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("reading {}: {e}", path.display()))?;
        let mut shared = self.shared.write().unwrap_or_else(|e| e.into_inner());
        let keys = match parse_shared_addresses(&text) {
            Ok(keys) => keys,
            Err(e) => {
                shared.rejected = Some(modified);
                anyhow::bail!("{}: {e}", path.display());
            }
        };
        let mut addresses = self.addresses();
        for (key, entry) in addresses.iter_mut() {
            let now = keys.contains(key);
            if now != shared.keys.contains(key) {
                entry.set_budgets(&self.policy, now);
                entry
                    .spare
                    .truncate(self.connection_cap(now).max(1) as usize);
            }
        }
        drop(addresses);
        let count = keys.len();
        *shared = SharedAddresses {
            keys,
            modified: Some(modified),
            rejected: None,
        };
        Ok(Some(count))
    }

    /// Forget addresses with nothing open that have been quiet for an hour
    /// (their buckets are full again by then), and hand-out buckets that
    /// are full again.
    pub fn sweep_addresses(&self) {
        let cutoff = Duration::from_secs(3600);
        self.addresses()
            .retain(|_, a| a.connections > 0 || a.last_seen.elapsed() < cutoff);
        self.handouts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, b| b.last.elapsed() < cutoff);
        self.log_entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, b| b.last.elapsed() < cutoff);
    }

    /// Whether `user` may add one more entry to the transparency log now.
    ///
    /// Only asked when the publish would actually add one, so a client
    /// republishing an unchanged bundle is never refused.
    fn log_entry_allowed(&self, user: &UserId) -> bool {
        let mut entries = self.log_entries.lock().unwrap_or_else(|e| e.into_inner());
        entries
            .entry(*user)
            .or_insert_with(|| {
                Bucket::per_hour(f64::from(self.policy.log_entries_per_user_per_hour))
            })
            .try_take()
    }

    /// Whether one more one-time prekey of `user`'s may be handed out now.
    fn handout_allowed(&self, user: &UserId) -> bool {
        let mut handouts = self.handouts.lock().unwrap_or_else(|e| e.into_inner());
        handouts
            .entry(*user)
            .or_insert_with(|| {
                Bucket::per_hour(f64::from(self.policy.one_time_prekeys_per_user_per_hour))
            })
            .try_take()
    }

    pub fn counters(&self) -> CounterSnapshot {
        CounterSnapshot {
            open_connections: self.connections.load(Ordering::Relaxed),
            addresses: self.addresses().len(),
            refused_connections: self.counters.refused_connections.load(Ordering::Relaxed),
            refused_registrations: self.counters.refused_registrations.load(Ordering::Relaxed),
            refused_uploads: self.counters.refused_uploads.load(Ordering::Relaxed),
            idle_closed: self.counters.idle_closed.load(Ordering::Relaxed),
            slow_closed: self.counters.slow_closed.load(Ordering::Relaxed),
            group_commits: self.counters.group_commits.load(Ordering::Relaxed),
            group_rejections: self.counters.group_rejections.load(Ordering::Relaxed),
            refused_mailbox_addresses: self
                .counters
                .refused_mailbox_addresses
                .load(Ordering::Relaxed),
            group_posts: self.counters.group_posts.load(Ordering::Relaxed),
            refused_group_posts: self.counters.refused_group_posts.load(Ordering::Relaxed),
            pairings_opened: self.counters.pairings_opened.load(Ordering::Relaxed),
            pairings_joined: self.counters.pairings_joined.load(Ordering::Relaxed),
            refused_pairings: self.counters.refused_pairings.load(Ordering::Relaxed),
            open_pairings: self.pairings().open(),
            shared_addresses: self.shared().keys.len(),
            refused_shared_connections: self
                .counters
                .refused_shared_connections
                .load(Ordering::Relaxed),
            refused_shared_registrations: self
                .counters
                .refused_shared_registrations
                .load(Ordering::Relaxed),
        }
    }

    /// Envelopes submitted on connections that never authenticated.
    pub fn anonymous_submission_count(&self) -> u64 {
        self.anonymous_submissions.load(Ordering::Relaxed)
    }

    /// Failed logins, for the metrics.
    pub fn auth_failures(&self) -> &metrics::AuthFailures {
        &self.auth_failures
    }

    // --- administration --------------------------------------------------------

    /// The invite token new identities must present, if any.
    pub fn invite_token(&self) -> Option<String> {
        self.invite
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Change the invite token while the relay runs. `Some(token)` requires
    /// it from now on; `None` requires none. Both are remembered in the
    /// store and win over `--invite-token` at later starts, until
    /// [`forget_invite_token`](Self::forget_invite_token).
    pub fn set_invite_token(&self, token: Option<String>) -> anyhow::Result<()> {
        self.store
            .set_admin_setting(INVITE_SETTING, Some(token.as_deref().unwrap_or("")))?;
        *self.invite.write().unwrap_or_else(|e| e.into_inner()) = token;
        Ok(())
    }

    /// Drop the runtime choice: the command line's token applies again,
    /// now and at later starts.
    pub fn forget_invite_token(&self) -> anyhow::Result<()> {
        self.store.set_admin_setting(INVITE_SETTING, None)?;
        *self.invite.write().unwrap_or_else(|e| e.into_inner()) = self.policy.invite_token.clone();
        Ok(())
    }

    pub fn address_banned(&self, addr: IpAddr) -> bool {
        self.bans
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .addresses
            .contains(&canonical_address(addr))
    }

    pub fn user_banned(&self, user: &UserId) -> bool {
        self.bans
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .users
            .contains(user)
    }

    /// Refuse `target` from now on, across restarts; a banned identity
    /// that is online is disconnected.
    pub fn ban(&self, target: &BanTarget, note: &str) -> anyhow::Result<()> {
        self.store.set_ban(
            &target.key(),
            &Ban {
                since_ms: now_ms(),
                note: note.to_owned(),
            },
        )?;
        {
            let mut bans = self.bans.write().unwrap_or_else(|e| e.into_inner());
            match target {
                BanTarget::Address(addr) => {
                    bans.addresses.insert(canonical_address(*addr));
                }
                BanTarget::Identity(user) => {
                    bans.users.insert(*user);
                }
            }
        }
        if let BanTarget::Identity(user) = target {
            self.disconnect(user, "banned by the administrator");
        }
        Ok(())
    }

    /// Whether there was a ban to lift.
    pub fn unban(&self, target: &BanTarget) -> anyhow::Result<bool> {
        let was = self.store.remove_ban(&target.key())?;
        let mut bans = self.bans.write().unwrap_or_else(|e| e.into_inner());
        match target {
            BanTarget::Address(addr) => {
                bans.addresses.remove(&canonical_address(*addr));
            }
            BanTarget::Identity(user) => {
                bans.users.remove(user);
            }
        }
        Ok(was)
    }

    pub fn bans(&self) -> anyhow::Result<Vec<BanRow>> {
        let mut rows: Vec<BanRow> = self
            .store
            .bans()?
            .into_iter()
            .map(|(key, ban)| BanRow {
                target: match BanTarget::from_key(&key) {
                    Some(BanTarget::Identity(user)) => format!("identity:{}", self.who(&user)),
                    _ => key,
                },
                since_ms: ban.since_ms,
                note: ban.note,
            })
            .collect();
        rows.sort_by(|a, b| a.target.cmp(&b.target));
        Ok(rows)
    }

    /// The identity `who` names: a full id, or the pseudonym the log and
    /// the admin listings use for it.
    pub fn resolve(&self, who: &str) -> anyhow::Result<Option<UserId>> {
        if let Ok(user) = who.parse::<UserId>() {
            return Ok(Some(user));
        }
        let banned: Vec<UserId> = self
            .bans
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .users
            .iter()
            .copied()
            .collect();
        Ok(self
            .store
            .users()?
            .into_iter()
            .chain(banned)
            .find(|user| self.who(user) == who))
    }

    /// Every identity with a bundle, largest mailbox first.
    pub fn identities(&self) -> anyhow::Result<Vec<IdentityRow>> {
        let mut rows = Vec::new();
        for user in self.store.users()? {
            let (messages, bytes) = self.store.usage(&user)?;
            let (one_time_prekeys, _) = self.store.one_time_status(&user)?;
            let (pq_one_time_prekeys, _) = self.store.pq_one_time_status(&user)?;
            let prekeys = self.store.bundle(&user)?.and_then(|b| b.prekeys);
            rows.push(IdentityRow {
                who: self.who(&user),
                online: self.online().contains_key(&user),
                banned: self.user_banned(&user),
                messages,
                bytes,
                one_time_prekeys,
                pq_one_time_prekeys,
                signed_prekey_at_ms: prekeys.as_ref().map(|p| p.signed.created_at_ms),
                post_quantum: prekeys.as_ref().is_some_and(|p| p.supports_post_quantum()),
            });
        }
        rows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.who.cmp(&b.who)));
        Ok(rows)
    }

    /// Delete everything kept for `user` and disconnect them. Their
    /// identity is not banned: they can register again unless it is.
    pub fn evict(&self, user: &UserId) -> anyhow::Result<Removed> {
        self.disconnect(user, "evicted by the administrator");
        self.store.remove_user(user)
    }

    /// Take `user`'s session out of the registry and tell it to close.
    ///
    /// The notice is a courtesy: it says why in the log and closes the
    /// socket politely. Taking the session out of the registry is what
    /// actually ends it, so a client that has stopped reading — and whose
    /// queue is therefore full — goes just the same.
    fn disconnect(&self, user: &UserId, why: &'static str) {
        if let Some(session) = self.online().remove(user) {
            let _ = session.tx.try_send(Outbound::Close(why));
        }
    }

    /// [`disconnect`](Self::disconnect), with `why` sent to the client
    /// first, so a device learns from its relay that it is no longer one.
    fn close_with(&self, user: &UserId, why: &'static str) {
        if let Some(session) = self.online().remove(user) {
            let _ = session
                .tx
                .try_send(Outbound::Frame(Box::new(ServerFrame::error(
                    ErrorCode::Forbidden,
                    why,
                ))));
            let _ = session.tx.try_send(Outbound::Close(why));
        }
    }

    pub fn uptime(&self) -> Duration {
        self.started.elapsed()
    }

    /// A login from `addr` was refused. The address is named in the log
    /// once its failures in an hour reach the warning level, so an
    /// operator alerting on the journal sees the address; the metrics
    /// carry only the counts.
    pub fn note_auth_failure(&self, addr: IpAddr) {
        if let Some(count) = self.auth_failures.note(addr, Instant::now()) {
            warn!(%addr, "{count} failed logins from one address within an hour");
        }
    }

    pub fn queued_for(&self, user: &UserId) -> usize {
        self.store.queued_count(user).unwrap_or(0) as usize
    }

    /// The stored bundle: the signed prekey included, one-time keys not.
    pub fn bundle(&self, user: &UserId) -> Option<KeyBundle> {
        self.store.bundle(user).unwrap_or_else(|e| {
            error!("reading bundle: {e:#}");
            None
        })
    }

    /// One-time prekeys on deposit for `user`.
    pub fn one_time_prekeys_left(&self, user: &UserId) -> u32 {
        self.store
            .one_time_status(user)
            .map(|(remaining, _)| remaining)
            .unwrap_or(0)
    }

    pub fn stats(&self) -> Stats {
        self.store.stats().unwrap_or_default()
    }

    /// What this relay can do beyond protocol v1.
    pub fn features(&self) -> Vec<String> {
        let mut features = vec![
            feature::PREKEYS.to_owned(),
            feature::PQ_PREKEYS.to_owned(),
            feature::LIFECYCLE.to_owned(),
            feature::TRANSPARENCY.to_owned(),
        ];
        if self.policy.anonymous_sends_per_minute > 0 {
            features.push(feature::ANONYMOUS_SEND.to_owned());
        }
        if self.policy.max_blob_mib > 0 {
            features.push(feature::BLOBS.to_owned());
        }
        features.push(feature::GROUPS.to_owned());
        features.push(feature::DEVICES.to_owned());
        if self.policy.addresses() {
            features.push(feature::ADDRESSES.to_owned());
        }
        if self.policy.group_mailbox {
            features.push(feature::GROUP_MAILBOX.to_owned());
        }
        if self.policy.pairing() {
            features.push(feature::PAIRING.to_owned());
        }
        features
    }

    /// A group id for the log: hashed with the run's salt, as identities
    /// are, so the log does not list groups.
    fn group_label(&self, group: &silver_protocol::GroupId) -> String {
        use sha2::Digest;
        let mut hasher = sha2::Sha256::new();
        hasher.update(self.log_salt);
        hasher.update(group.as_bytes());
        let digest = hasher.finalize();
        digest[..6].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Store `me`'s key package deposit (`docs/PROTOCOL.md` section 13);
    /// the reply.
    fn deposit_key_packages(
        &self,
        me: &UserId,
        packages: Vec<silver_protocol::wire::KeyPackageDeposit>,
        last_resort: Option<silver_protocol::wire::KeyPackageDeposit>,
        conn: &mut Conn,
    ) -> ServerFrame {
        use silver_protocol::group::{MAX_KEY_PACKAGE_BYTES, MAX_KEY_PACKAGES};
        if !conn.budget.deposits.try_take() {
            return ServerFrame::error(
                ErrorCode::RateLimited,
                "key packages were deposited a moment ago; wait a minute",
            );
        }
        if packages.len() > MAX_KEY_PACKAGES {
            return ServerFrame::error(ErrorCode::TooLarge, "too many key packages");
        }
        let now = now_ms();
        for package in packages.iter().chain(last_resort.iter()) {
            if package.data.is_empty() || package.data.len() > MAX_KEY_PACKAGE_BYTES {
                return ServerFrame::error(ErrorCode::TooLarge, "a key package is too large");
            }
            if package.expires_at_ms <= now {
                return ServerFrame::error(
                    ErrorCode::Malformed,
                    "a key package has expired already",
                );
            }
        }
        if self.bundle(me).is_none() {
            return ServerFrame::error(ErrorCode::Forbidden, "publish a bundle first");
        }
        let stored = self
            .store
            .set_key_packages(me, &packages, last_resort.as_ref())
            .and_then(|()| self.store.key_package_status(me));
        match stored {
            Ok((remaining, consumed)) => {
                conn.key_packages = true;
                ServerFrame::KeyPackageStatus {
                    remaining,
                    consumed: consumed
                        .into_iter()
                        .map(silver_protocol::wire::KeyPackageRef)
                        .collect(),
                }
            }
            Err(e) => {
                error!("storing key packages: {e:#}");
                ServerFrame::error(ErrorCode::Internal, "storage error")
            }
        }
    }

    /// One of `user`'s key packages for a client that deposited its own:
    /// from the deposit while the handout budget lasts, the last-resort
    /// one after; `null` when the identity has none.
    fn key_package_for(&self, user: UserId, conn: &mut Conn) -> ServerFrame {
        if !conn.key_packages {
            return ServerFrame::error(
                ErrorCode::Forbidden,
                "deposit your own key packages before asking for others'",
            );
        }
        if !conn.budget.lookups.try_take() {
            return ServerFrame::error(ErrorCode::RateLimited, "too many lookups; slow down");
        }
        let none = ServerFrame::KeyPackageResult {
            user_id: user,
            package: None,
            last_resort: false,
        };
        // Asked first, so that lookups of made-up identities neither grow
        // the hand-out buckets nor cost a write transaction each.
        match self.store.holds_key_packages(&user) {
            Ok(true) => {}
            Ok(false) => return none,
            Err(e) => {
                error!("looking for key packages: {e:#}");
                return ServerFrame::error(ErrorCode::Internal, "storage error");
            }
        }
        let now = now_ms();
        let handed = if self.handout_allowed(&user) {
            self.store.take_key_package(&user, now)
        } else {
            debug!(
                "key packages for one user are being asked for quickly; serving the last resort"
            );
            self.store
                .last_resort_key_package(&user, now)
                .map(|p| p.map(|p| (p, true)))
        };
        match handed {
            Ok(Some((package, last_resort))) => ServerFrame::KeyPackageResult {
                user_id: user,
                package: Some(package),
                last_resort,
            },
            Ok(None) => none,
            Err(e) => {
                error!("taking a key package: {e:#}");
                ServerFrame::error(ErrorCode::Internal, "storage error")
            }
        }
    }

    /// Create a group's sequencer entry; on any kind of connection, against
    /// its `send` budget and, when it makes a new entry, the address's
    /// registration budget. `mailbox` is kept as the epoch's capability
    /// hash when the relay keeps group mailboxes (section 13.11).
    fn group_create(
        &self,
        group: silver_protocol::GroupId,
        epoch: u64,
        next: [u8; 32],
        mailbox: Option<[u8; 32]>,
        sends: &mut Bucket,
        addr: IpAddr,
    ) -> ServerFrame {
        let refuse =
            |code: ErrorCode, epoch: Option<u64>| ServerFrame::GroupRejected { group, code, epoch };
        // The cap is on new entries; an existing one is still answered, so
        // a member re-creating a group after a restore gets its answer, and
        // one filling in a mailbox capability is not charged a
        // registration for a group that exists.
        let exists = self.store.group_epoch(&group).unwrap_or(None).is_some();
        if !sends.try_take() || (!exists && !self.registration_allowed(addr)) {
            return refuse(ErrorCode::RateLimited, None);
        }
        if !exists
            && self.policy.max_groups > 0
            // Counted without reading every entry, and failing closed: an
            // error that let creation through would let the cap through.
            && self.store.group_rows().unwrap_or(u64::MAX) >= self.policy.max_groups
        {
            return refuse(ErrorCode::Forbidden, None);
        }
        let mailbox = mailbox.filter(|_| self.policy.group_mailbox);
        match self
            .store
            .group_create(&group, epoch, next, mailbox, now_ms())
        {
            Ok(Sequenced::Stands(epoch)) => {
                debug!(group = %self.group_label(&group), epoch, "group sequencer entry created");
                ServerFrame::GroupState {
                    group,
                    epoch,
                    seq: None,
                }
            }
            Ok(Sequenced::Exists(epoch)) => refuse(ErrorCode::Exists, Some(epoch)),
            Ok(other) => {
                error!("group create answered {other:?}");
                refuse(ErrorCode::Internal, None)
            }
            Err(e) => {
                error!("creating a group entry: {e:#}");
                refuse(ErrorCode::Internal, None)
            }
        }
    }

    /// Move a group's sequencer entry on; on any kind of connection,
    /// against its `send` budget. With the group mailbox (section 13.11)
    /// the new epoch's capability hash is kept and the commit's item
    /// appended in the same step; a relay that keeps no group mailboxes
    /// ignores both, as one from before them would.
    #[allow(clippy::too_many_arguments)]
    fn group_commit(
        &self,
        group: silver_protocol::GroupId,
        epoch: u64,
        token: [u8; 32],
        next: [u8; 32],
        mailbox: Option<[u8; 32]>,
        data: Option<Vec<u8>>,
        sends: &mut Bucket,
    ) -> ServerFrame {
        let refuse =
            |code: ErrorCode, epoch: Option<u64>| ServerFrame::GroupRejected { group, code, epoch };
        if !sends.try_take() {
            return refuse(ErrorCode::RateLimited, None);
        }
        let (mailbox, data) = if self.policy.group_mailbox {
            (mailbox, data)
        } else {
            (None, None)
        };
        if let Some(data) = &data
            && !item_size_ok(data)
        {
            return refuse(ErrorCode::TooLarge, None);
        }
        let limits = self.policy.group_limits(self.limits);
        let outcome = self.store.group_commit_with(
            &group,
            epoch,
            &token,
            next,
            mailbox,
            data.as_deref().map(|d| (d, limits)),
            now_ms(),
        );
        match outcome {
            Ok((Sequenced::Stands(epoch), seq)) => {
                self.counters.group_commits.fetch_add(1, Ordering::Relaxed);
                debug!(group = %self.group_label(&group), epoch, "group moved on");
                if seq.is_some() {
                    self.counters.group_posts.fetch_add(1, Ordering::Relaxed);
                    self.wake_group_readers(&group);
                }
                ServerFrame::GroupState { group, epoch, seq }
            }
            Ok((rejected, _)) => {
                self.counters
                    .group_rejections
                    .fetch_add(1, Ordering::Relaxed);
                debug!(group = %self.group_label(&group), ?rejected, "group commit refused");
                match rejected {
                    Sequenced::Stale(epoch) => refuse(ErrorCode::Stale, Some(epoch)),
                    Sequenced::NotFound => refuse(ErrorCode::NotFound, None),
                    Sequenced::Forbidden => refuse(ErrorCode::Forbidden, None),
                    Sequenced::Exists(epoch) => refuse(ErrorCode::Exists, Some(epoch)),
                    Sequenced::Stands(_) => unreachable!("handled above"),
                }
            }
            Err(e) => {
                error!("moving a group entry: {e:#}");
                refuse(ErrorCode::Internal, None)
            }
        }
    }

    /// Append an item to a group's mailbox; on any kind of connection,
    /// against its `send` budget (section 13.11).
    #[allow(clippy::too_many_arguments)]
    fn group_post(
        &self,
        group: silver_protocol::GroupId,
        epoch: u64,
        cap: [u8; 32],
        id: String,
        data: Vec<u8>,
        sends: &mut Bucket,
    ) -> ServerFrame {
        let refuse = |code: ErrorCode, epoch: Option<u64>, message: &str| {
            self.counters
                .refused_group_posts
                .fetch_add(1, Ordering::Relaxed);
            ServerFrame::GroupPostRejected {
                group,
                id: id.clone(),
                code,
                epoch,
                message: message.to_owned(),
            }
        };
        // The id is echoed back, so it is held to what a message id may be
        // before anything else looks at the frame.
        if !silver_protocol::envelope::is_valid_message_id(&id) {
            return ServerFrame::error(
                ErrorCode::Malformed,
                "a post id must be 1 to 64 printable ASCII characters",
            );
        }
        if !self.policy.group_mailbox {
            return refuse(
                ErrorCode::Forbidden,
                None,
                "this relay keeps no group mailboxes",
            );
        }
        if !sends.try_take() {
            return refuse(ErrorCode::RateLimited, None, "too many posts; slow down");
        }
        if !item_size_ok(&data) {
            return refuse(ErrorCode::TooLarge, None, "an item is at most one body");
        }
        let limits = self.policy.group_limits(self.limits);
        match self
            .store
            .group_post(&group, epoch, &cap, &data, now_ms(), limits)
        {
            Ok(store::Posted::Stored(seq)) => {
                self.counters.group_posts.fetch_add(1, Ordering::Relaxed);
                self.wake_group_readers(&group);
                ServerFrame::GroupPosted { group, id, seq }
            }
            Ok(store::Posted::NoEntry) => {
                refuse(ErrorCode::NotFound, None, "no such group on this relay")
            }
            Ok(store::Posted::NoCap) => refuse(
                ErrorCode::NotFound,
                None,
                "no mailbox capability is held for that epoch",
            ),
            Ok(store::Posted::Forbidden) => refuse(
                ErrorCode::Forbidden,
                None,
                "that is not the epoch's capability",
            ),
            Ok(store::Posted::Stale(stands)) => refuse(
                ErrorCode::Stale,
                Some(stands),
                "posts are taken for the current epoch and the three before it",
            ),
            Ok(store::Posted::StorageFull) => {
                refuse(ErrorCode::StorageFull, None, "the relay is out of room")
            }
            Err(e) => {
                error!("posting to a group mailbox: {e:#}");
                refuse(ErrorCode::Internal, None, "storage error")
            }
        }
    }

    /// Start `reader` reading a group's mailbox as a member of `epoch`
    /// from after `since`, replacing what it read the group as before:
    /// the answer, which is the first page (empty when there is nothing
    /// yet). The rest follows as [`RelayState::push_group_items`] finds it.
    fn group_fetch(
        &self,
        reader: &Arc<GroupReader>,
        group: silver_protocol::GroupId,
        epoch: u64,
        cap: [u8; 32],
        since: u64,
        fetches: &mut Bucket,
    ) -> Vec<ServerFrame> {
        let refuse = |code: ErrorCode, message: &str| {
            vec![ServerFrame::GroupFetchRejected {
                group,
                epoch,
                code,
                message: message.to_owned(),
            }]
        };
        if !self.policy.group_mailbox {
            return refuse(ErrorCode::Forbidden, "this relay keeps no group mailboxes");
        }
        if !fetches.try_take() {
            return refuse(ErrorCode::RateLimited, "too many fetches; slow down");
        }
        match self.store.group_cap_check(&group, epoch, &cap) {
            Ok(store::CapCheck::Opens(_)) => {}
            Ok(store::CapCheck::NoEntry) => {
                return refuse(ErrorCode::NotFound, "no such group on this relay");
            }
            Ok(store::CapCheck::NoCap) => {
                return refuse(
                    ErrorCode::NotFound,
                    "no mailbox capability is held for that epoch",
                );
            }
            Ok(store::CapCheck::Forbidden) => {
                return refuse(ErrorCode::Forbidden, "that is not the epoch's capability");
            }
            Err(e) => {
                error!("checking a group capability: {e:#}");
                return refuse(ErrorCode::Internal, "storage error");
            }
        }
        {
            let mut reading = reader.lock();
            if !reading.watches.contains_key(&group)
                && reading.watches.len() >= self.policy.group_reads_per_connection as usize
            {
                return refuse(
                    ErrorCode::RateLimited,
                    "this connection reads as many group mailboxes as it may",
                );
            }
            reading.watches.insert(
                group,
                GroupWatch {
                    epoch,
                    through: since,
                },
            );
            reading.pending.remove(&group);
        }
        self.group_readers()
            .entry(group)
            .or_default()
            .insert(reader.id, reader.clone());
        let (frame, more) = self.group_page(reader, group, true);
        if more {
            reader.mark(group);
        }
        frame.into_iter().collect()
    }

    fn group_readers(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<silver_protocol::GroupId, HashMap<u64, Arc<GroupReader>>>>
    {
        self.group_readers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Something arrived in `group`'s mailbox: every connection reading it
    /// looks.
    fn wake_group_readers(&self, group: &silver_protocol::GroupId) {
        let readers: Vec<Arc<GroupReader>> = self
            .group_readers()
            .get(group)
            .map(|r| r.values().cloned().collect())
            .unwrap_or_default();
        for reader in readers {
            reader.mark(*group);
        }
    }

    /// The next page of `group` for `reader`, and whether there is more
    /// after it. `answer` says the page answers a fetch, which is written
    /// even when empty; a page pushed later carries at least one item.
    fn group_page(
        &self,
        reader: &GroupReader,
        group: silver_protocol::GroupId,
        answer: bool,
    ) -> (Option<ServerFrame>, bool) {
        let Some(watch) = reader.lock().watches.get(&group).copied() else {
            return (None, false);
        };
        let page = match self.store.group_items(
            &group,
            watch.epoch,
            watch.through,
            silver_protocol::wire::MAX_ITEMS_PER_FRAME,
            silver_protocol::wire::MAX_ITEM_BYTES_PER_FRAME,
        ) {
            Ok(page) => page,
            Err(e) => {
                error!("reading a group mailbox: {e:#}");
                return (None, false);
            }
        };
        if let Some(through) = page.through {
            let mut reading = reader.lock();
            // Only if nothing replaced the watch meanwhile.
            if let Some(current) = reading.watches.get_mut(&group)
                && current.epoch == watch.epoch
                && current.through == watch.through
            {
                current.through = through;
            } else {
                return (None, false);
            }
        }
        if page.items.is_empty() && !answer {
            return (None, false);
        }
        let stands = self.store.group_epoch(&group).ok().flatten().unwrap_or(0);
        let frame = ServerFrame::GroupItems {
            group,
            epoch: watch.epoch,
            items: page
                .items
                .into_iter()
                .map(|(seq, epoch, data)| silver_protocol::wire::GroupItem { seq, epoch, data })
                .collect(),
            stands,
        };
        (Some(frame), page.full)
    }

    /// The pages `reader` has waiting, a few per group in turn; groups
    /// with more left are marked again, so the caller comes back after
    /// writing these.
    fn push_group_items(&self, reader: &GroupReader) -> Vec<ServerFrame> {
        let pending: Vec<silver_protocol::GroupId> = reader.lock().pending.drain().collect();
        let mut frames = Vec::new();
        for group in pending {
            let mut more = false;
            for _ in 0..GROUP_PAGES_PER_TURN {
                let (frame, next) = self.group_page(reader, group, false);
                frames.extend(frame);
                more = next;
                if !next {
                    break;
                }
            }
            if more {
                reader.mark(group);
            }
        }
        frames
    }

    /// The connection `reader` ended: it reads nothing more.
    fn drop_group_reader(&self, reader: &GroupReader) {
        let groups: Vec<silver_protocol::GroupId> =
            reader.lock().watches.drain().map(|(g, _)| g).collect();
        let mut registry = self.group_readers();
        for group in groups {
            if let Some(readers) = registry.get_mut(&group) {
                readers.remove(&reader.id);
                if readers.is_empty() {
                    registry.remove(&group);
                }
            }
        }
    }

    /// How many group mailboxes are read right now, over all connections;
    /// for the metrics.
    pub fn group_mailboxes_read(&self) -> usize {
        self.group_readers().len()
    }

    /// Store a self-signed revocation for its identity: the identity is
    /// dead. Verified by its own signature, so no connection auth is needed
    /// (the key may be lost). A revoked identity that is online is
    /// disconnected and cannot publish again, and so are its linked
    /// devices, whose certificates name a dead account.
    ///
    /// Only an identity registered here can be revoked here, so the store
    /// holds at most one statement per identity it already knows and nobody
    /// can fill it with revocations of throwaway keys; and each statement
    /// costs `addr` one of its hourly registrations, since a statement that
    /// authenticates itself is otherwise free to send.
    pub fn apply_revocation(&self, revocation: Revocation, addr: IpAddr) -> Result<(), Rejection> {
        if !self.registration_allowed(addr) {
            return Err((
                ErrorCode::RateLimited,
                "this address has made its share of identity changes for the hour",
            ));
        }
        if revocation.verify().is_err() {
            return Err((ErrorCode::BadSignature, "revocation signature is invalid"));
        }
        let Some(bundle) = self.bundle(&revocation.identity) else {
            return Err((ErrorCode::Forbidden, "no such identity on this relay"));
        };
        // The first statement stands. A revocation is served to anyone who
        // looks the identity up, so anyone can send it again; each copy
        // taken would be another entry in the log, for good.
        let new = self.store.set_revocation(&revocation).map_err(|e| {
            error!("storing revocation: {e:#}");
            (ErrorCode::Internal, "storage error")
        })?;
        if !new {
            return Ok(());
        }
        self.disconnect(&revocation.identity, "revoked by its owner");
        // Only the devices that really are this account's: a list may name
        // any key, and its owner's revocation is no reason to close a
        // stranger's connection.
        for device in &bundle.devices {
            if self.device_account(&device.device) == Some(revocation.identity) {
                self.close_with(&device.device, "this device's account has been revoked");
            }
        }
        Ok(())
    }

    /// Store an account's revocation of one of its devices
    /// (`docs/PROTOCOL.md` section 14), sent by `me`, the account, on its
    /// own connection: the device is cut off (disconnected, its mailbox
    /// and deposits dropped, its later logins and publishes refused), the
    /// statement is logged and served on lookups of the device and of the
    /// account. A device already revoked is left as it was and the frame
    /// still answered, so a client that lost the reply may repeat itself.
    ///
    /// Only a device the relay knows as this account's can be revoked: one
    /// on the account's published list, or one whose own bundle carries
    /// the account's certificate. Otherwise any account could cut off any
    /// identity by calling it a device of its own. Each statement costs
    /// `addr` one of its hourly registrations.
    pub fn apply_device_revocation(
        &self,
        me: &UserId,
        revocation: DeviceRevocation,
        addr: IpAddr,
    ) -> Result<(), Rejection> {
        if !self.registration_allowed(addr) {
            return Err((
                ErrorCode::RateLimited,
                "this address has made its share of identity changes for the hour",
            ));
        }
        if revocation.account != *me {
            return Err((
                ErrorCode::Forbidden,
                "a device is revoked by its own account",
            ));
        }
        if revocation.verify().is_err() {
            return Err((
                ErrorCode::BadSignature,
                "device revocation signature is invalid",
            ));
        }
        let Some(mine) = self.bundle(me) else {
            return Err((ErrorCode::Forbidden, "publish a bundle first"));
        };
        let listed = mine.devices.iter().any(|d| d.device == revocation.device);
        let published = self.bundle(&revocation.device);
        let claims_me = published.as_ref().is_some_and(|b| b.account() == Some(me));
        // A key that published a bundle of its own that does not claim this
        // account is an identity in its own right, and no list of this
        // account's makes it otherwise: taking the statement would cut a
        // stranger off for good. A listed key that has published nothing
        // here is still this account's to cancel; it is the state a device
        // is in between registering and claiming (section 14.6), and the
        // statement binds nothing until a bundle claims this account.
        if !claims_me && !(listed && published.is_none()) {
            return Err((
                ErrorCode::Forbidden,
                "that is not a device of this account on this relay",
            ));
        }
        // A device holds one statement. The account its bundle claims may
        // put its own in place of another account's: that one binds
        // nothing, and if it could stand, any account that listed the key
        // while it had published nothing, and revoked it first, would make
        // the device one its real account can never revoke.
        let stored = self
            .store
            .set_device_revocation(&revocation, claims_me, MAX_DEVICE_REVOCATIONS_PER_ACCOUNT)
            .map_err(|e| {
                error!("storing device revocation: {e:#}");
                (ErrorCode::Internal, "storage error")
            })?;
        let new = match stored {
            store::DeviceRevocationStored::New => true,
            store::DeviceRevocationStored::Held => false,
            store::DeviceRevocationStored::Taken => {
                return Err((
                    ErrorCode::Forbidden,
                    "another account's revocation of that key is held; revoke it once it claims this account",
                ));
            }
            store::DeviceRevocationStored::Full => {
                return Err((
                    ErrorCode::TooLarge,
                    "this account has revoked as many devices as a relay keeps",
                ));
            }
        };
        // Only a device that claims this account is cut off: for one that
        // published nothing there is nothing to drop, and the id may yet
        // belong to somebody who is nobody's device.
        if claims_me {
            if new {
                match self.store.cut_off(&revocation.device) {
                    Ok(removed) => info!(
                        device = %self.who(&revocation.device),
                        "device revoked by its account; {} queued envelopes and {} prekeys dropped",
                        removed.messages,
                        removed.prekeys
                    ),
                    Err(e) => error!("dropping a revoked device's mailbox: {e:#}"),
                }
            }
            self.close_with(
                &revocation.device,
                "this device has been revoked by its account",
            );
        }
        Ok(())
    }

    /// Undo a device revocation: the statement is dropped, so the id is
    /// refused nothing on its strength and may publish, log in and receive
    /// again. The log entry stays, as everything in an append-only log
    /// does; a client reads it against the statement the relay serves, and
    /// there is none once this returns. For an operator putting right a
    /// revocation that should not have been taken.
    pub fn unrevoke_device(&self, device: &UserId) -> anyhow::Result<bool> {
        self.store.remove_device_revocation(device)
    }

    /// Whether `host`, as the client signed it, is a name this relay
    /// answers to.
    ///
    /// The point of the bound login (`docs/PROTOCOL.md` section 7.1) is
    /// that a relay in the middle cannot forward this relay's challenge
    /// under its own name and use the answer here. So the name must be
    /// checked against what this relay *is*, from its configuration, and
    /// not against the `Host` header of the upgrade request, which
    /// whoever connects writes: with the header alone the attacker's own
    /// name matches on both sides and the login travels. With no names
    /// configured there is nothing else to compare with, so the header
    /// stands in and the relay says at start that logins are not really
    /// bound.
    fn host_is_ours(&self, host: &str, reached_as: Option<&str>) -> bool {
        if self.policy.hosts.is_empty() {
            return reached_as == Some(host);
        }
        self.policy.hosts.iter().any(|ours| ours == host)
    }

    /// The account whose device `user` is here: the certificate in the
    /// bundle it published, which the account signed and which was checked
    /// on publish. An identity that published no claim is nobody's device,
    /// whatever anyone else's list says about it.
    fn device_account(&self, user: &UserId) -> Option<UserId> {
        self.bundle(user)?.account().copied()
    }

    /// Whether the relay holds `account`'s revocation of `device`.
    fn revoked_by(&self, account: &UserId, device: &UserId) -> bool {
        match self.store.device_revocation(device) {
            Ok(held) => held.is_some_and(|r| r.account == *account),
            Err(e) => {
                error!("reading device revocation: {e:#}");
                false
            }
        }
    }

    /// Whether `user` is cut off as a revoked device: the relay holds a
    /// revocation for it from the very account its own bundle claims.
    ///
    /// A statement about an id that claims nobody, or that claims someone
    /// else, binds nothing here; otherwise any account could cut any
    /// identity off by naming it a device of its own and revoking it, and
    /// the victim would never register, publish or receive again.
    fn is_revoked_device(&self, user: &UserId) -> bool {
        match self.device_account(user) {
            Some(account) => self.revoked_by(&account, user),
            None => false,
        }
    }

    /// Why `user` may not log in, if it may not: it is revoked, its
    /// account revoked it, or its account is dead. `None` for anyone else.
    ///
    /// A revoked identity is dead everywhere else — it cannot publish, and
    /// its contacts drop it — so it does not go on reading and
    /// acknowledging the mailbox either. Whoever holds a key that was
    /// revoked because it was compromised is exactly who this refuses.
    pub fn login_refusal(&self, user: &UserId) -> Option<&'static str> {
        if self.is_revoked(user) {
            return Some("this identity has been revoked");
        }
        if self.is_revoked_device(user) {
            return Some("this device has been revoked by its account");
        }
        let account = self.bundle(user)?.account().copied()?;
        self.is_revoked(&account)
            .then_some("this device's account has been revoked")
    }

    /// The linked devices' bundles to attach to a lookup of `account`
    /// whose bundle is `bundle`: every device on the list that has a
    /// bundle claiming the account and is not revoked, a one-time prekey
    /// popped from each as on its own lookup.
    fn device_bundles(&self, account: &UserId, bundle: Option<&KeyBundle>) -> Vec<KeyBundle> {
        let Some(bundle) = bundle else {
            return Vec::new();
        };
        bundle
            .devices
            .iter()
            .filter(|device| !self.revoked_by(account, &device.device))
            .filter_map(|device| {
                let mut bundle = self.bundle(&device.device)?;
                if bundle.account() != Some(account) {
                    return None;
                }
                self.pop_one_time_prekeys(&mut bundle);
                Some(bundle)
            })
            .collect()
    }

    /// The device revocations to attach to a lookup of `user`: every one
    /// it issued as an account, and its own if it is a revoked device.
    fn device_revocations(&self, user: &UserId) -> Vec<DeviceRevocation> {
        let mut out = self.store.device_revocations_by(user).unwrap_or_else(|e| {
            error!("reading device revocations: {e:#}");
            Vec::new()
        });
        match self.store.device_revocation(user) {
            Ok(Some(own)) => out.push(own),
            Ok(None) => {}
            Err(e) => error!("reading device revocation: {e:#}"),
        }
        out
    }

    /// Store a cross-signed succession, keyed by the old identity. The old
    /// identity must be registered here and not revoked: a dead key cannot
    /// hand over, so a succession cannot undo a revocation. The successor
    /// must not be a revoked key either.
    pub fn apply_succession(&self, succession: Succession, addr: IpAddr) -> Result<(), Rejection> {
        if !self.registration_allowed(addr) {
            return Err((
                ErrorCode::RateLimited,
                "this address has made its share of identity changes for the hour",
            ));
        }
        if succession.verify().is_err() {
            return Err((ErrorCode::BadSignature, "succession signature is invalid"));
        }
        if self.bundle(&succession.old).is_none() {
            return Err((ErrorCode::Forbidden, "no such identity on this relay"));
        }
        if self.is_revoked(&succession.old) {
            return Err((
                ErrorCode::Forbidden,
                "that identity has been revoked and cannot hand over",
            ));
        }
        if self.is_revoked(&succession.new) {
            return Err((ErrorCode::Forbidden, "the successor has been revoked"));
        }
        let stored = self.store.set_succession(&succession).map_err(|e| {
            error!("storing succession: {e:#}");
            (ErrorCode::Internal, "storage error")
        })?;
        match stored {
            store::SuccessionStored::New | store::SuccessionStored::Held => Ok(()),
            // An older handover sent again, by anyone who was served it,
            // would otherwise take a later one back.
            store::SuccessionStored::Older => Err((
                ErrorCode::Stale,
                "a later succession for that identity is held",
            )),
        }
    }

    fn is_revoked(&self, user: &UserId) -> bool {
        self.store.is_revoked(user).unwrap_or_else(|e| {
            error!("reading revocation: {e:#}");
            false
        })
    }

    /// Where the transparency log stands.
    pub fn log_head(&self) -> LogHead {
        self.store.log_head().unwrap_or_else(|e| {
            error!("reading the log head: {e:#}");
            LogHead::EMPTY
        })
    }

    /// The log head and where `user` last appears in the log, for a
    /// lookup result.
    pub fn log_view(&self, user: &UserId) -> (Option<LogHead>, Option<LogPosition>) {
        let logged = self.store.log_latest(user).unwrap_or_else(|e| {
            error!("reading the log: {e:#}");
            None
        });
        (Some(self.log_head()), logged)
    }

    /// A page of log entries after `index`, and the head.
    pub fn log_since(&self, index: u64) -> (Vec<LogEntry>, LogHead) {
        let entries = self
            .store
            .log_since(index, silver_protocol::transparency::LOG_PAGE)
            .unwrap_or_else(|e| {
                error!("reading the log: {e:#}");
                Vec::new()
            });
        (entries, self.log_head())
    }

    /// The lifecycle statements the relay holds for `user`, to attach to a
    /// lookup result. A revocation is final: once one is held, no succession
    /// is served for the identity, whichever came first.
    pub fn lifecycle(&self, user: &UserId) -> (Option<Revocation>, Option<Succession>) {
        let revocation = self.store.revocation(user).unwrap_or_else(|e| {
            error!("reading revocation: {e:#}");
            None
        });
        if revocation.is_some() {
            return (revocation, None);
        }
        let succession = self.store.succession(user).unwrap_or_else(|e| {
            error!("reading succession: {e:#}");
            None
        });
        (revocation, succession)
    }

    /// Delete unacknowledged envelopes and file blobs older than `ttl` and
    /// key packages past their lifetime; retire group sequencer entries
    /// idle for [`GROUP_IDLE_TTL`] and drop headstones older than
    /// [`GROUP_HEADSTONE_TTL`]. Returns how many of each.
    pub fn expire(&self, ttl: Duration) -> Expired {
        let now = now_ms();
        let cutoff = now.saturating_sub(ttl.as_millis() as u64);
        let messages = self.store.expire(cutoff).unwrap_or_else(|e| {
            error!("expiring messages: {e:#}");
            0
        });
        let blobs = self.store.expire_blobs(cutoff).unwrap_or_else(|e| {
            error!("expiring blobs: {e:#}");
            0
        });
        let key_packages = self.store.expire_key_packages(now).unwrap_or_else(|e| {
            error!("expiring key packages: {e:#}");
            0
        });
        let addresses = self.store.expire_addresses(cutoff).unwrap_or_else(|e| {
            error!("expiring mailbox addresses: {e:#}");
            0
        });
        let idle_cutoff = now.saturating_sub(GROUP_IDLE_TTL.as_millis() as u64);
        let grace_cutoff = now.saturating_sub(GROUP_HEADSTONE_TTL.as_millis() as u64);
        let groups = self
            .store
            .expire_groups(now, idle_cutoff, grace_cutoff)
            .unwrap_or_else(|e| {
                error!("expiring group entries: {e:#}");
                GroupSweep::default()
            });
        let group_items = self.store.expire_group_items(cutoff).unwrap_or_else(|e| {
            error!("expiring group mailbox items: {e:#}");
            0
        });
        Expired {
            messages,
            addresses,
            blobs,
            key_packages,
            groups,
            group_items,
        }
    }

    /// Store one chunk of an encrypted file; the reply for the uploader.
    fn put_blob(
        &self,
        blob: String,
        index: u32,
        total: u32,
        data: &[u8],
        bucket: &mut Bucket,
        addr: IpAddr,
    ) -> ServerFrame {
        if self.policy.max_blob_mib == 0 {
            return blob_rejected(
                &blob,
                ErrorCode::Forbidden,
                "this relay does not store files",
            );
        }
        if !is_valid_blob_id(&blob) {
            return blob_rejected(
                &blob,
                ErrorCode::Malformed,
                "blob id must be 32 hex characters",
            );
        }
        if total == 0 || total > MAX_CHUNKS || data.len() > MAX_CHUNK_CIPHERTEXT {
            return blob_rejected(&blob, ErrorCode::TooLarge, "chunk or file too large");
        }
        // A chunk costs a database entry whatever it holds, so a tiny one
        // is charged for the entry: otherwise a client fills the store
        // with zero-byte chunks that no byte budget ever notices.
        let charge = data.len().max(CHUNK_OVERHEAD_BYTES);
        if !bucket.try_take() {
            return blob_rejected(&blob, ErrorCode::RateLimited, "too many chunks; slow down");
        }
        if !self.upload_allowed(addr, charge) {
            self.counters
                .refused_uploads
                .fetch_add(1, Ordering::Relaxed);
            return blob_rejected(
                &blob,
                ErrorCode::RateLimited,
                "this address has uploaded its share of files for the hour",
            );
        }
        match self.store.put_blob_chunk(
            &blob,
            index,
            total,
            data,
            now_ms(),
            self.policy.blob_limits(),
        ) {
            Ok(BlobPut::Stored { complete }) => ServerFrame::BlobAck {
                blob,
                index,
                complete,
            },
            Ok(BlobPut::Duplicate) => {
                let complete = self
                    .store
                    .blob_meta(&blob)
                    .ok()
                    .flatten()
                    .is_some_and(|m| m.is_complete());
                ServerFrame::BlobAck {
                    blob,
                    index,
                    complete,
                }
            }
            Ok(BlobPut::Mismatch) => blob_rejected(
                &blob,
                ErrorCode::Malformed,
                "chunk does not fit the file as first announced",
            ),
            Ok(BlobPut::TooLarge) => blob_rejected(
                &blob,
                ErrorCode::TooLarge,
                "the file is larger than this relay allows",
            ),
            Ok(BlobPut::StorageFull) => blob_rejected(
                &blob,
                ErrorCode::StorageFull,
                "the relay has no room for more files right now",
            ),
            Err(e) => {
                error!("storing blob chunk: {e:#}");
                blob_rejected(&blob, ErrorCode::Internal, "storage error")
            }
        }
    }

    /// Every chunk of a complete blob, or one rejection.
    /// Answer a `blob_get`: the checks and the whole request's cost, then
    /// the file's chunks left in the store for the connection to stream.
    ///
    /// A file is up to 16 MiB and the relay serves whoever asks; reading
    /// one into a reply in one go would mean holding a copy per reader,
    /// which is the same mistake as pushing a whole mailbox into a queue.
    fn open_blob(&self, blob: &str, bucket: &mut Bucket) -> Answer {
        let reject = |code, message| Answer::from(blob_rejected(blob, code, message));
        if !is_valid_blob_id(blob) {
            return reject(ErrorCode::Malformed, "blob id must be 32 hex characters");
        }
        let meta = match self.store.blob_meta(blob) {
            Ok(Some(meta)) if meta.is_complete() => meta,
            Ok(_) => {
                return reject(
                    ErrorCode::NotFound,
                    "no such file on this relay (it may have expired)",
                );
            }
            Err(e) => {
                error!("reading blob: {e:#}");
                return reject(ErrorCode::Internal, "storage error");
            }
        };
        // The whole file's worth of budget, taken before a byte is read:
        // a download either goes out entire or is refused, as before.
        if !bucket.try_take_n(f64::from(meta.total)) {
            return reject(ErrorCode::RateLimited, "too many chunks; slow down");
        }
        Answer::Blob {
            blob: blob.to_owned(),
            total: meta.total,
        }
    }

    /// One chunk of a stored file, for [`Answer::Blob`] to stream.
    fn blob_chunk(&self, blob: &str, index: u32, total: u32) -> ServerFrame {
        match self.store.blob_chunk(blob, index) {
            Ok(Some(data)) => ServerFrame::BlobChunk {
                blob: blob.to_owned(),
                index,
                total,
                data,
            },
            // Expiry can take a file out from under a download; the
            // reader is told rather than left waiting for the rest.
            Ok(None) => blob_rejected(blob, ErrorCode::NotFound, "file is incomplete"),
            Err(e) => {
                error!("reading blob chunk: {e:#}");
                blob_rejected(blob, ErrorCode::Internal, "storage error")
            }
        }
    }

    fn online(&self) -> std::sync::MutexGuard<'_, HashMap<UserId, Session>> {
        self.online.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Register a freshly authenticated session, replacing any older one
    /// for the same user, and start replaying its unacknowledged mail.
    fn register(&self, user: UserId, tx: mpsc::Sender<Outbound>) -> u64 {
        let id = self.next_session.fetch_add(1, Ordering::Relaxed);
        {
            let mut online = self.online();
            let session = Session {
                id,
                tx,
                next: 0,
                in_flight: HashSet::new(),
            };
            if let Some(old) = online.insert(user, session) {
                let _ = old
                    .tx
                    .try_send(Outbound::Close("replaced by a newer session"));
            }
        }
        self.deliver_more(&user);
        id
    }

    /// Fill `user`'s connection back up to the delivery window from their
    /// mailbox: the only path an envelope takes to a client.
    ///
    /// Everything is read from the store in mailbox order and the session
    /// remembers where it got to, so a client is never handed the same
    /// envelope twice within a session, whether the envelope arrived while
    /// it was connected or was waiting when it logged in.
    fn deliver_more(&self, user: &UserId) {
        // What to read, decided under the lock and then let go of: the
        // store is not touched with the registry held, so one slow read
        // cannot hold up every other connection.
        let (session_id, from, want) = {
            let online = self.online();
            let Some(session) = online.get(user) else {
                return;
            };
            let want = DELIVERY_WINDOW.saturating_sub(session.in_flight.len());
            if want == 0 {
                return;
            }
            (session.id, session.next, want)
        };
        let page = match self.store.queued_from(user, from, want) {
            Ok(page) => page,
            Err(e) => {
                error!("reading mailbox: {e:#}");
                return;
            }
        };
        if page.is_empty() {
            return;
        }
        let mut online = self.online();
        let Some(session) = online.get_mut(user) else {
            return;
        };
        // Another delivery got there first: it read the same page and sent
        // it, so this one is stale and sending it would repeat envelopes.
        if session.id != session_id || session.next != from {
            return;
        }
        for (at, envelope) in page {
            let id = envelope.id.clone();
            if session
                .tx
                .try_send(Outbound::Frame(Box::new(ServerFrame::Deliver { envelope })))
                .is_err()
            {
                // The queue is full or the connection has gone. Either way
                // the position is not advanced, so whatever is left goes
                // out on the next acknowledgement or the next login.
                break;
            }
            session.next = at + 1;
            session.in_flight.insert(id);
        }
    }

    fn unregister(&self, user: &UserId, session_id: u64) {
        let mut online = self.online();
        if online.get(user).is_some_and(|s| s.id == session_id) {
            online.remove(user);
        }
    }

    /// Store a bundle. With prekeys, the one-time keys go to their own
    /// table and the report says how the deposit stands.
    fn publish(
        &self,
        me: &UserId,
        mut bundle: KeyBundle,
        invite: Option<&str>,
        addr: IpAddr,
    ) -> Result<Option<PrekeyReport>, Rejection> {
        if bundle.user_id != *me {
            return Err((
                ErrorCode::Forbidden,
                "bundle user_id does not match authenticated user",
            ));
        }
        if bundle.verify().is_err() {
            return Err((ErrorCode::BadSignature, "bundle signature is invalid"));
        }
        if bundle.caps.len() > MAX_CAPS || bundle.caps.iter().any(|c| c.len() > MAX_CAP_BYTES) {
            return Err((ErrorCode::TooLarge, "too many capabilities"));
        }
        // A revoked identity is dead: it cannot be published again. Nor can
        // a revoked device, under the claim it makes now or the one it
        // made before; a revocation by an account this key never claimed
        // is somebody else's statement and binds nothing.
        if self.is_revoked(me) {
            return Err((ErrorCode::Forbidden, "this identity has been revoked"));
        }
        let claims_now = bundle.device_of.as_ref().map(|c| c.account);
        if claims_now.is_some_and(|account| self.revoked_by(&account, me))
            || self.is_revoked_device(me)
        {
            return Err((
                ErrorCode::Forbidden,
                "this device has been revoked by its account",
            ));
        }
        // A device's claim to an account is checked here as a courtesy to
        // clients, which check it again: the certificate verified above,
        // and the account must be one this relay knows and still serves.
        if let Some(certificate) = &bundle.device_of {
            if self.bundle(&certificate.account).is_none() {
                return Err((
                    ErrorCode::Forbidden,
                    "the account this device claims is not on this relay",
                ));
            }
            if self.is_revoked(&certificate.account) {
                return Err((
                    ErrorCode::Forbidden,
                    "the account this device claims has been revoked",
                ));
            }
        }
        // The list verified as signed and within its cap; a device this
        // account revoked cannot be listed back in. Another account's
        // revocation is not this list's business.
        if bundle
            .devices
            .iter()
            .any(|device| self.revoked_by(me, &device.device))
        {
            return Err((
                ErrorCode::Forbidden,
                "the device list names a device that has been revoked",
            ));
        }
        // Nor may a list name an identity that is already another
        // account's device here. A key that has published nothing, or a
        // plain bundle of its own, is still listable: that is the state a
        // device is in between registering and claiming the account
        // (section 14.6), so the list is published before the claim.
        if bundle.devices.iter().any(|device| {
            self.device_account(&device.device)
                .is_some_and(|a| a != *me)
        }) {
            return Err((
                ErrorCode::Forbidden,
                "the device list names another account's device",
            ));
        }
        // A new identity: the invite token, the registration rate for the
        // address, and the room left all have a say.
        if self.bundle(me).is_none() {
            // An id that is a mailbox address here already stays one: the
            // address's mail is not the new identity's to read. Nobody
            // learns an id before its owner publishes it, so only a key
            // made to match an address someone gave out can meet this.
            if self.store.address(me).ok().flatten().is_some() {
                return Err((ErrorCode::Exists, "that id is taken on this relay"));
            }
            if let Some(token) = self.invite_token() {
                let given = invite.unwrap_or_default();
                let matches: bool = token.as_bytes().ct_eq(given.as_bytes()).into();
                if !matches {
                    // Each wrong guess costs the address a registration,
                    // so the token cannot be guessed at frame speed.
                    if !self.registration_allowed(addr) {
                        self.counters
                            .refused_registrations
                            .fetch_add(1, Ordering::Relaxed);
                        return Err((
                            ErrorCode::RateLimited,
                            "too many new identities from this address; try again later",
                        ));
                    }
                    return Err((
                        ErrorCode::InviteRequired,
                        "this relay requires an invite token to register a new identity",
                    ));
                }
            }
            // Counted without reading the tables: `stats` reads every group
            // entry, and any key may ask for this. Failing closed.
            if self.policy.max_identities > 0
                && self.store.bundle_count().unwrap_or(u64::MAX) >= self.policy.max_identities
            {
                self.counters
                    .refused_registrations
                    .fetch_add(1, Ordering::Relaxed);
                return Err((
                    ErrorCode::Forbidden,
                    "this relay has all the identities it takes",
                ));
            }
            if !self.registration_allowed(addr) {
                self.counters
                    .refused_registrations
                    .fetch_add(1, Ordering::Relaxed);
                return Err((
                    ErrorCode::RateLimited,
                    "too many new identities from this address; try again later",
                ));
            }
        }
        let one_time = bundle
            .prekeys
            .as_mut()
            .map(|p| std::mem::take(&mut p.one_time));
        if one_time
            .as_ref()
            .is_some_and(|k| k.len() > MAX_ONE_TIME_PREKEYS)
        {
            return Err((ErrorCode::TooLarge, "too many one-time prekeys"));
        }
        let pq_one_time = bundle
            .prekeys
            .as_mut()
            .map(|p| std::mem::take(&mut p.pq_one_time));
        if pq_one_time
            .as_ref()
            .is_some_and(|k| k.len() > MAX_PQ_ONE_TIME_PREKEYS)
        {
            return Err((ErrorCode::TooLarge, "too many one-time ML-KEM prekeys"));
        }
        if serde_json::to_vec(&bundle).map_or(true, |b| b.len() > MAX_STORED_BUNDLE_BYTES) {
            return Err((ErrorCode::TooLarge, "the bundle is too large"));
        }
        let storage = |e: anyhow::Error| {
            error!("storing bundle: {e:#}");
            (ErrorCode::Internal, "storage error")
        };
        // Before the write: an entry in the transparency log is there
        // for good, so this is the only moment the growth can be
        // answered. Asked only when the bundle actually differs from the
        // last logged one, so republishing the same bundle -- what every
        // client does on connecting -- costs nothing and is never
        // refused.
        if self.policy.log_entries_per_user_per_hour > 0
            && self.store.bundle_would_log(&bundle).map_err(storage)?
            && !self.log_entry_allowed(me)
        {
            return Err((
                ErrorCode::RateLimited,
                "too many key changes this hour; the transparency log keeps every one for good",
            ));
        }
        self.store.put_bundle(&bundle).map_err(storage)?;
        let (Some(keys), Some(pq_keys)) = (one_time, pq_one_time) else {
            return Ok(None);
        };
        self.store
            .set_one_time_prekeys(me, &keys)
            .map_err(storage)?;
        // An empty list here is a client that publishes no ML-KEM keys
        // (or stopped): whatever it deposited before is dropped with it.
        self.store
            .set_pq_one_time_prekeys(me, &pq_keys)
            .map_err(storage)?;
        let (one_time_remaining, consumed) = self.store.one_time_status(me).map_err(storage)?;
        let (pq_one_time_remaining, pq_consumed) =
            self.store.pq_one_time_status(me).map_err(storage)?;
        Ok(Some(PrekeyReport {
            one_time_remaining,
            consumed,
            pq_one_time_remaining,
            pq_consumed,
        }))
    }

    /// A bundle for a lookup by a v2 client: one one-time prekey attached,
    /// if the owner has any left and they are not being handed out faster
    /// than the policy allows.
    fn bundle_with_one_time_prekey(&self, user: &UserId) -> Option<KeyBundle> {
        let mut bundle = self.bundle(user)?;
        self.pop_one_time_prekeys(&mut bundle);
        Some(bundle)
    }

    /// Put one one-time prekey of each kind into `bundle`, from its owner's
    /// deposit, if the owner has any left and they are not being handed out
    /// faster than the policy allows.
    fn pop_one_time_prekeys(&self, bundle: &mut KeyBundle) {
        let user = bundle.user_id;
        if let Some(prekeys) = bundle.prekeys.as_mut() {
            if !self.handout_allowed(&user) {
                debug!("one-time prekeys for one user are being asked for quickly; serving none");
                return;
            }
            match self.store.take_one_time_prekey(&user) {
                Ok(taken) => prekeys.one_time = taken.into_iter().collect(),
                Err(e) => error!("taking one-time prekey: {e:#}"),
            }
            match self.store.take_pq_one_time_prekey(&user) {
                Ok(taken) => prekeys.pq_one_time = taken.into_iter().collect(),
                Err(e) => error!("taking one-time ML-KEM prekey: {e:#}"),
            }
        }
    }

    /// Queue an envelope for its recipient and push it if they are online.
    fn route(&self, envelope: Envelope) -> Result<(), Rejection> {
        if envelope.ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err((ErrorCode::TooLarge, "ciphertext too large"));
        }
        // A mailbox address first (section 7.6). An address never shares
        // its value with an identity here (`create_address` and `publish`
        // see to that), so the order only saves a lookup.
        if self.policy.addresses() {
            match self.store.address(&envelope.to) {
                Ok(Some(_)) => return self.route_to_address(envelope),
                Ok(None) => {}
                Err(e) => {
                    error!("reading an address: {e:#}");
                    return Err((ErrorCode::Internal, "storage error"));
                }
            }
        }
        // A revoked device is gone: the refusal tells a sender that its
        // copy of the recipient's device list is stale.
        if self.is_revoked_device(&envelope.to) {
            return Err((
                ErrorCode::NotFound,
                "the recipient device has been revoked by its account",
            ));
        }
        // Somebody who has published nothing here has no mailbox here.
        // Everyone a client legitimately seals to has a bundle: a contact,
        // a device of theirs, a member of a group. Without this a stranger
        // could fill the disk with envelopes for keys nobody holds, which
        // nobody is there to acknowledge and which only go when the
        // message lifetime runs out.
        if self.bundle(&envelope.to).is_none() {
            return Err((ErrorCode::NotFound, "no such recipient on this relay"));
        }
        let outcome = self
            .store
            .enqueue(&envelope, now_ms(), self.limits)
            .map_err(|e| {
                error!("storing envelope: {e:#}");
                (ErrorCode::Internal, "storage error")
            })?;
        match outcome {
            Enqueue::Stored => {
                if self.online().contains_key(&envelope.to) {
                    debug!(id = %envelope.id, "queued and pushed to the recipient's connection");
                    // From the store, not from here: the recipient may
                    // have a backlog in front of this one, and everything
                    // reaches a client in mailbox order or not at all.
                    self.deliver_more(&envelope.to);
                } else {
                    debug!(id = %envelope.id, "queued; recipient offline");
                }
                Ok(())
            }
            // A resend of something already queued: nothing to do, the
            // recipient will get (or has got) the original.
            Enqueue::Duplicate => Ok(()),
            Enqueue::MailboxFull => Err((ErrorCode::MailboxFull, "recipient mailbox is full")),
            Enqueue::StorageFull => Err((
                ErrorCode::StorageFull,
                "this relay is holding as much queued mail as it will",
            )),
            Enqueue::NoAddress => unreachable!("an identity's mailbox is not an address"),
        }
    }

    /// Queue an envelope at the mailbox address it names and push it to
    /// the connection reading the address, if one does.
    fn route_to_address(&self, envelope: Envelope) -> Result<(), Rejection> {
        let address = envelope.to;
        let outcome = self
            .store
            .enqueue_at_address(&envelope, now_ms(), self.policy.address_limits(self.limits))
            .map_err(|e| {
                error!("storing envelope: {e:#}");
                (ErrorCode::Internal, "storage error")
            })?;
        match outcome {
            Enqueue::Stored => {
                self.deliver_address(&address);
                Ok(())
            }
            Enqueue::Duplicate => Ok(()),
            Enqueue::MailboxFull => Err((ErrorCode::MailboxFull, "recipient mailbox is full")),
            Enqueue::StorageFull => Err((
                ErrorCode::StorageFull,
                "this relay is holding as much queued mail as it will",
            )),
            Enqueue::NoAddress => Err((ErrorCode::NotFound, "no such recipient on this relay")),
        }
    }

    fn readers(&self) -> std::sync::MutexGuard<'_, Readers> {
        self.readers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Create a mailbox address for whoever asks; the reply.
    fn create_address(&self, address: UserId, key: UserId, addr: IpAddr) -> ServerFrame {
        let rejected = |code, message: &str| ServerFrame::AddrRejected {
            addr: address,
            code,
            message: message.to_owned(),
        };
        if !self.policy.addresses() {
            return rejected(
                ErrorCode::Forbidden,
                "this relay keeps no mailbox addresses",
            );
        }
        // Repeating a create costs nothing, so a client whose answer was
        // lost is not charged twice; anything else spends the address's
        // hourly budget before it touches the store.
        let repeat = self
            .store
            .address(&address)
            .ok()
            .flatten()
            .is_some_and(|entry| entry.key == key);
        if !repeat && !self.address_creation_allowed(addr) {
            self.counters
                .refused_mailbox_addresses
                .fetch_add(1, Ordering::Relaxed);
            return rejected(
                ErrorCode::RateLimited,
                "too many new addresses from this address; try again later",
            );
        }
        match self
            .store
            .create_address(&address, &key, now_ms(), self.policy.max_addresses)
        {
            Ok(store::AddressCreated::Created) => ServerFrame::AddrOk { addr: address },
            Ok(store::AddressCreated::Exists) => {
                rejected(ErrorCode::Exists, "that address is taken")
            }
            Ok(store::AddressCreated::Full) => {
                self.counters
                    .refused_mailbox_addresses
                    .fetch_add(1, Ordering::Relaxed);
                rejected(
                    ErrorCode::StorageFull,
                    "this relay keeps as many addresses as it will",
                )
            }
            Err(e) => {
                error!("creating an address: {e:#}");
                rejected(ErrorCode::Internal, "storage error")
            }
        }
    }

    /// Whether `addr` may create one more mailbox address this hour.
    fn address_creation_allowed(&self, addr: IpAddr) -> bool {
        let key = limit_key(addr);
        let shared = self.is_shared(key);
        let mut addresses = self.addresses();
        let entry = addresses
            .entry(key)
            .or_insert_with(|| AddressState::new(&self.policy, shared));
        entry.last_seen = Instant::now();
        entry.address_creations.try_take()
    }

    /// Check one address's proof of ownership for this connection.
    fn check_proof(
        &self,
        address: &UserId,
        host: &str,
        nonce: &[u8; 32],
        sig: &[u8; 64],
        delete: bool,
    ) -> Result<(), Rejection> {
        let entry = match self.store.address(address) {
            Ok(Some(entry)) => entry,
            Ok(None) => return Err((ErrorCode::NotFound, "no such address on this relay")),
            Err(e) => {
                error!("reading an address: {e:#}");
                return Err((ErrorCode::Internal, "storage error"));
            }
        };
        let checked = if delete {
            silver_protocol::address::verify_delete(&entry.key, host, nonce, address, sig)
        } else {
            silver_protocol::address::verify_subscribe(&entry.key, host, nonce, address, sig)
        };
        checked.map_err(|_| {
            (
                ErrorCode::BadSignature,
                "the address's key did not sign that",
            )
        })
    }

    /// Delete an address its owner proved it holds; the reply.
    fn delete_address(
        &self,
        address: UserId,
        host: &str,
        nonce: &[u8; 32],
        sig: &[u8; 64],
    ) -> ServerFrame {
        if let Err((code, message)) = self.check_proof(&address, host, nonce, sig, true) {
            return ServerFrame::AddrRejected {
                addr: address,
                code,
                message: message.into(),
            };
        }
        if let Err(e) = self.store.delete_address(&address) {
            error!("deleting an address: {e:#}");
            return ServerFrame::AddrRejected {
                addr: address,
                code: ErrorCode::Internal,
                message: "storage error".into(),
            };
        }
        let mut readers = self.readers();
        if let Some(sub) = readers.by_address.remove(&address)
            && let Some(reader) = readers.connections.get_mut(&sub.reader)
        {
            reader.addresses.remove(&address);
            reader.in_flight = reader.in_flight.saturating_sub(sub.in_flight.len());
        }
        ServerFrame::AddrOk { addr: address }
    }

    /// Subscribe connection `reader` to the addresses whose proofs hold:
    /// the replies, and the addresses taken, whose mail the caller starts
    /// with [`RelayState::deliver_address`] once the replies are written.
    /// `reader` is registered with `tx` the first time.
    fn subscribe(
        &self,
        reader: u64,
        tx: &mpsc::Sender<Outbound>,
        host: &str,
        nonce: &[u8; 32],
        proofs: Vec<silver_protocol::wire::AddressProof>,
    ) -> (Vec<ServerFrame>, Vec<UserId>) {
        let mut replies = Vec::new();
        let mut taken = Vec::new();
        for proof in proofs {
            if let Err((code, message)) =
                self.check_proof(&proof.addr, host, nonce, &proof.sig, false)
            {
                replies.push(ServerFrame::AddrRejected {
                    addr: proof.addr,
                    code,
                    message: message.into(),
                });
                continue;
            }
            taken.push(proof.addr);
        }
        let cap = self.policy.subscriptions_per_connection as usize;
        let mut accepted = Vec::new();
        {
            let mut readers = self.readers();
            let Readers {
                by_address,
                connections,
            } = &mut *readers;
            connections.entry(reader).or_insert_with(|| Reader {
                tx: tx.clone(),
                addresses: HashSet::new(),
                in_flight: 0,
                waiting: VecDeque::new(),
            });
            for address in taken {
                let held = connections
                    .get(&reader)
                    .map_or(0, |mine| mine.addresses.len());
                if connections
                    .get(&reader)
                    .is_some_and(|mine| mine.addresses.contains(&address))
                {
                    accepted.push(address);
                    continue;
                }
                if held >= cap {
                    replies.push(ServerFrame::AddrRejected {
                        addr: address,
                        code: ErrorCode::RateLimited,
                        message: "this connection reads as many addresses as it may".into(),
                    });
                    continue;
                }
                // The latest connection to prove it holds the key reads
                // the address; the one before simply stops being sent it.
                if let Some(old) = by_address.insert(
                    address,
                    Subscription {
                        reader,
                        next: 0,
                        in_flight: HashSet::new(),
                    },
                ) && old.reader != reader
                    && let Some(other) = connections.get_mut(&old.reader)
                {
                    other.addresses.remove(&address);
                    other.in_flight = other.in_flight.saturating_sub(old.in_flight.len());
                }
                if let Some(mine) = connections.get_mut(&reader) {
                    mine.addresses.insert(address);
                }
                accepted.push(address);
            }
        }
        if let Err(e) = self.store.touch_addresses(&accepted, now_ms()) {
            error!("noting addresses as used: {e:#}");
        }
        replies.push(ServerFrame::Subscribed {
            count: accepted.len() as u32,
        });
        (replies, accepted)
    }

    /// Fill the connection reading `address` back up from its mailbox, in
    /// mailbox order, within the address's window and the connection's.
    fn deliver_address(&self, address: &UserId) {
        let (reader, from, want) = {
            let mut readers = self.readers();
            let Readers {
                by_address,
                connections,
            } = &mut *readers;
            let Some(sub) = by_address.get(address) else {
                return;
            };
            let Some(conn) = connections.get_mut(&sub.reader) else {
                return;
            };
            let room = READER_WINDOW.saturating_sub(conn.in_flight);
            let want = DELIVERY_WINDOW
                .saturating_sub(sub.in_flight.len())
                .min(room);
            if want == 0 {
                if room == 0 && !conn.waiting.contains(address) {
                    conn.waiting.push_back(*address);
                }
                return;
            }
            (sub.reader, sub.next, want)
        };
        let page = match self.store.queued_at_address(address, from, want) {
            Ok(page) => page,
            Err(e) => {
                error!("reading an address's mailbox: {e:#}");
                return;
            }
        };
        if page.is_empty() {
            return;
        }
        let mut readers = self.readers();
        let Readers {
            by_address,
            connections,
        } = &mut *readers;
        let Some(sub) = by_address.get_mut(address) else {
            return;
        };
        if sub.reader != reader || sub.next != from {
            return;
        }
        let Some(conn) = connections.get_mut(&reader) else {
            return;
        };
        for (at, envelope) in page {
            let id = envelope.id.clone();
            if conn
                .tx
                .try_send(Outbound::Frame(Box::new(ServerFrame::Deliver { envelope })))
                .is_err()
            {
                if !conn.waiting.contains(address) {
                    conn.waiting.push_back(*address);
                }
                break;
            }
            sub.next = at + 1;
            sub.in_flight.insert(id);
            conn.in_flight += 1;
        }
    }

    /// An envelope delivered at an address on connection `reader` was
    /// received: it leaves the mailbox, and the room it made is filled.
    fn ack_address(&self, reader: u64, id: &str) {
        let address = {
            let mut readers = self.readers();
            let Readers {
                by_address,
                connections,
            } = &mut *readers;
            let Some(conn) = connections.get_mut(&reader) else {
                return;
            };
            let found = conn.addresses.iter().copied().find(|a| {
                by_address
                    .get(a)
                    .is_some_and(|sub| sub.reader == reader && sub.in_flight.contains(id))
            });
            let Some(address) = found else {
                return;
            };
            if let Some(sub) = by_address.get_mut(&address) {
                sub.in_flight.remove(id);
            }
            conn.in_flight = conn.in_flight.saturating_sub(1);
            address
        };
        if let Err(e) = self.store.ack_at_address(&address, id) {
            error!("acknowledging envelope: {e:#}");
        }
        self.deliver_address(&address);
        // Whatever waited for room in the connection's window.
        loop {
            let next = {
                let mut readers = self.readers();
                let Some(conn) = readers.connections.get_mut(&reader) else {
                    return;
                };
                if conn.in_flight >= READER_WINDOW {
                    return;
                }
                conn.waiting.pop_front()
            };
            match next {
                Some(waiting) => self.deliver_address(&waiting),
                None => return,
            }
        }
    }

    /// Connection `reader` ended: nothing more goes to it, and what it
    /// had not acknowledged is handed out again on the next subscription.
    fn drop_reader(&self, reader: u64) {
        let mut readers = self.readers();
        let Some(conn) = readers.connections.remove(&reader) else {
            return;
        };
        for address in conn.addresses {
            if readers
                .by_address
                .get(&address)
                .is_some_and(|sub| sub.reader == reader)
            {
                readers.by_address.remove(&address);
            }
        }
    }

    /// How many addresses are read right now; for the metrics.
    pub fn subscribed_addresses(&self) -> usize {
        self.readers().by_address.len()
    }

    /// Rate-limit and route a submitted envelope; the reply for the sender.
    fn submit(&self, envelope: Envelope, bucket: &mut Bucket, who: Option<&UserId>) -> ServerFrame {
        let id = envelope.id.clone();
        // The id becomes a key in the store and reaches the recipient's
        // client and its log, so it follows the rule every message id
        // follows (protocol section 4) rather than being whatever the
        // sender put there: empty, enormous, or full of control
        // characters.
        if !silver_protocol::envelope::is_valid_message_id(&id) {
            return ServerFrame::Rejected {
                id: String::new(),
                code: ErrorCode::Malformed,
                message: "envelope id must be 1 to 64 printable ASCII characters".into(),
            };
        }
        if !bucket.try_take() {
            if let Some(quiet) = bucket.should_warn() {
                match who {
                    Some(me) => warn!(who = %self.who(me), quiet, "send rate limit hit"),
                    None => warn!(quiet, "send rate limit hit on an anonymous connection"),
                }
            }
            return ServerFrame::Rejected {
                id,
                code: ErrorCode::RateLimited,
                message: "too many messages; slow down".into(),
            };
        }
        match self.route(envelope) {
            Ok(()) => ServerFrame::Sent { id },
            Err((code, message)) => ServerFrame::Rejected {
                id,
                code,
                message: message.into(),
            },
        }
    }

    /// An envelope the client says it has. It leaves the mailbox, its
    /// place in the delivery window is freed, and the next page — if the
    /// window was full and mail is still waiting — goes out.
    fn ack(&self, me: &UserId, id: &str) {
        if let Err(e) = self.store.ack(me, id) {
            error!("acknowledging envelope: {e:#}");
        }
        let freed = self
            .online()
            .get_mut(me)
            .is_some_and(|session| session.in_flight.remove(id));
        if freed {
            self.deliver_more(me);
        }
    }
}

/// Whether `data` is the size an item of a group mailbox can be: a nonce,
/// a padded body of at least one step and at most the body cap, and a tag.
fn item_size_ok(data: &[u8]) -> bool {
    use silver_protocol::group::{ITEM_NONCE_BYTES, MAX_ITEM_BYTES};
    data.len() > ITEM_NONCE_BYTES + 16 && data.len() <= MAX_ITEM_BYTES
}

fn blob_rejected(blob: &str, code: ErrorCode, message: &str) -> ServerFrame {
    ServerFrame::BlobRejected {
        blob: blob.to_owned(),
        code,
        message: message.to_owned(),
    }
}

/// Periodically delete envelopes and blobs older than `ttl`, forever, and
/// say how the limits have been doing.
pub async fn expire_periodically(state: Arc<RelayState>, ttl: Duration, every: Duration) {
    loop {
        let expired = state.expire(ttl);
        if expired != Expired::default() {
            info!(
                "expired {} unacknowledged envelopes, {} mailbox addresses unused, {} group mailbox items and {} files older than {ttl:?} and {} key packages past their lifetime; retired {} group entries idle for {GROUP_IDLE_TTL:?} and dropped {} retired for {GROUP_HEADSTONE_TTL:?}",
                expired.messages,
                expired.addresses,
                expired.group_items,
                expired.blobs,
                expired.key_packages,
                expired.groups.retired,
                expired.groups.dropped
            );
        }
        state.sweep_addresses();
        let c = state.counters();
        info!(
            "{} connections open from {} addresses; refused so far: {} connections, {} registrations, {} uploads, {} logins; {} closed idle, {} closed for not reading",
            c.open_connections,
            c.addresses,
            c.refused_connections,
            c.refused_registrations,
            c.refused_uploads,
            state.auth_failures().total(),
            c.idle_closed,
            c.slow_closed
        );
        tokio::time::sleep(every).await;
    }
}

/// Read the shared-address file again whenever it changes, forever. A
/// file that cannot be read or has a bad line is reported and the list in
/// force kept, so a cron job caught halfway through a write does not lift
/// the caps on every address it named.
pub async fn watch_shared_addresses(state: Arc<RelayState>, every: Duration) {
    loop {
        tokio::time::sleep(every).await;
        match state.reload_shared_addresses() {
            Ok(Some(count)) => info!("shared addresses reloaded: {count}"),
            Ok(None) => {}
            Err(e) => warn!("keeping the shared addresses in force: {e:#}"),
        }
    }
}

/// Build the HTTP router: `GET /healthz` and the WebSocket endpoint at `/ws`.
pub fn router(state: Arc<RelayState>) -> Router {
    Router::new()
        // AGPL section 13: people who use the relay over the network can get
        // its source from here.
        .route("/", get(|| async { SOURCE_NOTICE }))
        .route("/healthz", get(|| async { "ok" }))
        .route(silver_protocol::wire::WS_PATH, get(ws_handler))
        .with_state(state)
}

/// Serve until `shutdown` resolves.
pub async fn serve(
    listener: TcpListener,
    state: Arc<RelayState>,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let handle = axum_server::Handle::new();
    let stop = handle.clone();
    tokio::spawn(async move {
        shutdown.await;
        stop.graceful_shutdown(Some(Duration::from_secs(5)));
    });
    let mut server = axum_server::from_tcp(listener.into_std()?)?
        .acceptor(FirstBytes::new(axum_server::accept::DefaultAcceptor::new()));
    set_http_timeouts(server.http_builder());
    server
        .handle(handle)
        .serve(router(state).into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}

/// How long a connection may take to send its first bytes, after any TLS
/// handshake.
const FIRST_BYTES_TIMEOUT: Duration = Duration::from_secs(10);

/// Connections that have not yet shown a request, at most. Past this a new
/// one is closed at once: a host that opens connections and says nothing
/// fills this and not the process's file descriptors.
const MAX_PENDING_CONNECTIONS: usize = 1024;

/// The bytes an HTTP/2 connection starts with.
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Accepts a connection only once it has sent its first bytes, within
/// [`FIRST_BYTES_TIMEOUT`], and only if they are not HTTP/2.
///
/// The HTTP server first waits, with no timer, for enough bytes to tell
/// HTTP/1 from HTTP/2, and its header timeout starts only after that. So a
/// connection that sent nothing (or `PRI`, or an HTTP/2 preface and then
/// nothing) was held for ever, below every limit the relay counts, which
/// start at the WebSocket upgrade; enough of them used up the process's
/// file descriptors. The relay is a WebSocket over HTTP/1.1 and has no use
/// for HTTP/2.
#[derive(Clone)]
pub(crate) struct FirstBytes<A> {
    inner: A,
    pending: Arc<std::sync::atomic::AtomicUsize>,
}

impl<A> FirstBytes<A> {
    pub(crate) fn new(inner: A) -> Self {
        Self {
            inner,
            pending: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }
}

/// Gives a pending place back when the first bytes are in, or the
/// connection is dropped.
struct PendingPlace(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for PendingPlace {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

impl<A, I, S> axum_server::accept::Accept<I, S> for FirstBytes<A>
where
    A: axum_server::accept::Accept<I, S>,
    A::Stream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    A::Service: Send + 'static,
    A::Future: Send + 'static,
{
    type Stream = Prefixed<A::Stream>;
    type Service = A::Service;
    type Future = std::pin::Pin<
        Box<dyn Future<Output = std::io::Result<(Self::Stream, Self::Service)>> + Send>,
    >;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let pending = self.pending.clone();
        let place = if pending.fetch_add(1, Ordering::Relaxed) >= MAX_PENDING_CONNECTIONS {
            pending.fetch_sub(1, Ordering::Relaxed);
            None
        } else {
            Some(PendingPlace(pending))
        };
        let accepted = self.inner.accept(stream, service);
        Box::pin(async move {
            let Some(_place) = place else {
                return Err(std::io::Error::other(
                    "too many connections waiting to say anything",
                ));
            };
            let (mut stream, service) = accepted.await?;
            let prefix = tokio::time::timeout(FIRST_BYTES_TIMEOUT, async {
                use tokio::io::AsyncReadExt;
                let mut prefix = Vec::with_capacity(H2_PREFACE.len());
                // As many bytes as it takes to tell HTTP/1 from HTTP/2: up
                // to the preface's length, or fewer once they stop matching it.
                while prefix.len() < H2_PREFACE.len() && H2_PREFACE.starts_with(&prefix) {
                    let mut chunk = [0u8; 24];
                    let n = stream
                        .read(&mut chunk[..H2_PREFACE.len() - prefix.len()])
                        .await?;
                    if n == 0 {
                        return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
                    }
                    prefix.extend_from_slice(&chunk[..n]);
                }
                Ok(prefix)
            })
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "no request"))??;
            if prefix.as_slice() == H2_PREFACE.as_slice() {
                return Err(std::io::Error::other("HTTP/2 is not served"));
            }
            Ok((
                Prefixed {
                    prefix,
                    at: 0,
                    inner: stream,
                },
                service,
            ))
        })
    }
}

/// A stream with bytes already read off it put back in front.
pub(crate) struct Prefixed<S> {
    prefix: Vec<u8>,
    at: usize,
    inner: S,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.at < self.prefix.len() {
            let n = (self.prefix.len() - self.at).min(buf.remaining());
            let at = self.at;
            buf.put_slice(&self.prefix[at..at + n]);
            self.at += n;
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// How long a connection may take to send its request line and headers.
///
/// A WebSocket connection is counted, timed and rate-limited from the
/// upgrade on; before that it is an HTTP request like any other. Hyper has
/// a default for this but discards it when no timer is installed, which is
/// what the server builders do by default, so without this a connection
/// that says nothing holds a socket and a task until the process runs out
/// of file descriptors, below every limit the relay counts.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn set_http_timeouts(
    builder: &mut hyper_util::server::conn::auto::Builder<hyper_util::rt::TokioExecutor>,
) {
    // The first bytes are [`FirstBytes`]'s to time; from there on this.
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
}

async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayState>>,
    // Absent when the router is served without connection info, as the
    // TLS tests do; every connection then counts under one address.
    peer: Result<ConnectInfo<SocketAddr>, axum::extract::rejection::ExtensionRejection>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let addr = state.client_address(peer.ok().map(|p| p.0.ip()), &headers);
    // What the client connected to, for the bound login; a TLS front
    // passes the header through.
    let host = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(normalize_host)
        .filter(|h| !h.is_empty());
    ws.max_message_size(MAX_FRAME_BYTES)
        .max_frame_size(MAX_FRAME_BYTES)
        // What may wait to be written. The library answers every ping with
        // a pong whether or not the client reads, and by default kept them
        // all: a client that sent pings and read nothing made the relay
        // hold about a byte for every byte it sent, until the process ran
        // out of memory. Past this the connection fails and is closed.
        .max_write_buffer_size(MAX_WRITE_BUFFER)
        .on_upgrade(move |socket| handle_socket(socket, state, addr, host))
}

type Sink = SplitSink<WebSocket, Message>;
type Stream = SplitStream<WebSocket>;

async fn handle_socket(
    socket: WebSocket,
    state: Arc<RelayState>,
    addr: IpAddr,
    our_host: Option<String>,
) {
    let (mut sink, mut stream) = socket.split();

    // --- a place among the connections ----------------------------------
    let _place = match state.connect(addr) {
        Ok(guard) => guard,
        Err(why) => {
            debug!(%addr, "connection refused: {why}");
            let _ = send(&mut sink, &ServerFrame::error(ErrorCode::RateLimited, why)).await;
            let _ = tokio::time::timeout(CLOSE_TIMEOUT, sink.close()).await;
            return;
        }
    };

    // --- challenge / response -------------------------------------------
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    if send(&mut sink, &ServerFrame::Challenge { nonce, bound: true })
        .await
        .is_err()
    {
        return;
    }

    let first = tokio::time::timeout(AUTH_TIMEOUT, next_frame(&mut stream)).await;
    let user = match first {
        Ok(Some(Ok(ClientFrame::Auth {
            user_id,
            signature,
            host,
        }))) => {
            let verdict = match host {
                // The bound login: the signature must cover the host the
                // client reached us as, and that host must be ours.
                Some(host) => {
                    let host = normalize_host(&host);
                    if !state.host_is_ours(&host, our_host.as_deref()) {
                        Err((
                            ErrorCode::BadSignature,
                            "the login names a host this relay does not answer to",
                        ))
                    } else {
                        verify_auth_bound(&user_id, &host, &nonce, &signature)
                            .map_err(|_| (ErrorCode::BadSignature, "challenge signature invalid"))
                    }
                }
                None if state.policy.require_bound_auth => Err((
                    ErrorCode::Unauthenticated,
                    "this relay requires the bound login (a client from 0.6.0 on)",
                )),
                None => verify_auth(&user_id, &nonce, &signature)
                    .map_err(|_| (ErrorCode::BadSignature, "challenge signature invalid")),
            };
            if let Err((code, message)) = verdict {
                state.note_auth_failure(addr);
                let _ = send(&mut sink, &ServerFrame::error(code, message)).await;
                return;
            }
            if state.user_banned(&user_id) {
                let _ = send(
                    &mut sink,
                    &ServerFrame::error(
                        ErrorCode::Forbidden,
                        "this identity is banned from this relay",
                    ),
                )
                .await;
                return;
            }
            // A revoked identity, a device its account revoked, or one
            // whose account is dead: told so, and given no session. The
            // mailbox is not theirs to read.
            if let Some(why) = state.login_refusal(&user_id) {
                let _ = send(&mut sink, &ServerFrame::error(ErrorCode::Forbidden, why)).await;
                return;
            }
            user_id
        }
        // A revocation or a succession authenticates itself, so the relay
        // takes it without a login: a revoked key may be lost and unable to
        // log in. It is a one-shot; the connection then closes.
        Ok(Some(Ok(ClientFrame::Revoke { revocation }))) => {
            let reply = match state.apply_revocation(revocation, addr) {
                Ok(()) => ServerFrame::Published,
                Err((code, message)) => ServerFrame::error(code, message),
            };
            let _ = send(&mut sink, &reply).await;
            return;
        }
        Ok(Some(Ok(ClientFrame::Succeed { succession }))) => {
            let reply = match state.apply_succession(succession, addr) {
                Ok(()) => ServerFrame::Published,
                Err((code, message)) => ServerFrame::error(code, message),
            };
            let _ = send(&mut sink, &reply).await;
            return;
        }
        Ok(Some(Ok(
            frame @ (ClientFrame::Send { .. }
            | ClientFrame::BlobPut { .. }
            | ClientFrame::BlobGet { .. }
            | ClientFrame::GroupCreate { .. }
            | ClientFrame::GroupCommit { .. }
            | ClientFrame::GroupPost { .. }
            | ClientFrame::GroupFetch { .. }
            | ClientFrame::AddrCreate { .. }
            | ClientFrame::Subscribe { .. }
            | ClientFrame::AddrDelete { .. }),
        ))) if state.policy.anonymous_sends_per_minute > 0 => {
            anonymous_session(sink, stream, &state, frame, addr, nonce, our_host).await;
            return;
        }
        // A pairing has a connection to itself, which says nothing of who
        // is on it (section 7.7).
        Ok(Some(Ok(frame @ (ClientFrame::PairOpen | ClientFrame::PairJoin { .. }))))
            if state.policy.pairing() =>
        {
            pairing::session(sink, stream, &state, frame, addr).await;
            return;
        }
        Ok(Some(Ok(_))) => {
            let _ = send(
                &mut sink,
                &ServerFrame::error(ErrorCode::Unauthenticated, "expected auth frame"),
            )
            .await;
            return;
        }
        Ok(Some(Err(e))) => {
            let _ = send(&mut sink, &ServerFrame::error(ErrorCode::Malformed, e)).await;
            return;
        }
        Ok(None) => return,
        Err(_) => {
            debug!("client did not authenticate within {AUTH_TIMEOUT:?}");
            return;
        }
    };

    let (tx, mut rx) = mpsc::channel(OUTBOUND_QUEUE);
    // The sender goes to the registry and is not kept here: the queue
    // ending is how this task learns its session was replaced or evicted.
    let session_id = state.register(user, tx);
    let mut conn = Conn::new(&state, addr, session_id);
    let group_reader = conn.group_reader.clone();
    let who = state.who(&user);
    info!(%who, session_id, "client authenticated");
    let auth_ok = ServerFrame::AuthOk {
        user_id: user,
        features: state.features(),
        head: Some(state.log_head()),
    };
    if send(&mut sink, &auth_ok).await.is_err() {
        state.unregister(&user, session_id);
        return;
    }

    // --- main loop --------------------------------------------------------
    'session: loop {
        tokio::select! {
            () = group_reader.wake.notified() => {
                for frame in state.push_group_items(&group_reader) {
                    if let Err(e) = write(&mut sink, &frame, &state).await {
                        debug!(%who, session_id, "write failed ({e}); closing");
                        break 'session;
                    }
                }
            }
            outbound = rx.recv() => match outbound {
                Some(Outbound::Frame(frame)) => {
                    if let Err(e) = write(&mut sink, &frame, &state).await {
                        debug!(%who, session_id, "write failed ({e}); closing");
                        break;
                    }
                }
                Some(Outbound::Close(why)) => {
                    debug!(%who, session_id, "closing: {why}");
                    let _ = tokio::time::timeout(CLOSE_TIMEOUT, sink.close()).await;
                    state.drop_group_reader(&group_reader);
                    return; // whoever sent this owns the registry entry now
                }
                // The registry let go of this session: it was replaced by
                // a newer one, or the administrator took it away.
                None => break,
            },
            inbound = tokio::time::timeout(state.policy.idle_timeout, next_frame(&mut stream)) => match inbound {
                Ok(Some(Ok(frame))) => {
                    // Replies go straight to the socket rather than round
                    // the queue: the queue is for what the relay pushes,
                    // and an answer must not sit behind a mailbox drain.
                    let replies = handle_frame(&state, &user, frame, &mut conn);
                    if let Err(e) = answer(&mut sink, &state, replies).await {
                        debug!(%who, session_id, "write failed ({e}); closing");
                        break;
                    }
                }
                Ok(Some(Err(e))) => {
                    let reply = ServerFrame::error(ErrorCode::Malformed, e);
                    if write(&mut sink, &reply, &state).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => {
                    debug!(%who, session_id, "closing an idle connection");
                    state.counters.idle_closed.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            },
        }
    }

    state.drop_group_reader(&group_reader);
    state.unregister(&user, session_id);
    info!(%who, session_id, "client disconnected");
}

/// A connection that only submits envelopes, moves file chunks, sequences
/// groups and reads mailbox addresses, and never says who it is. It gets
/// its own, stricter rate limits and nothing else: no identity's mailbox,
/// no lookups, no bundle.
///
/// `nonce` is the challenge this connection was sent and `reached_as` the
/// host it was reached as, which an address's proof of ownership must
/// sign (section 7.6), as a login does.
async fn anonymous_session(
    mut sink: Sink,
    mut stream: Stream,
    state: &Arc<RelayState>,
    first: ClientFrame,
    addr: IpAddr,
    nonce: [u8; 32],
    reached_as: Option<String>,
) {
    debug!("anonymous submission session opened");
    let reader = state.next_session.fetch_add(1, Ordering::Relaxed);
    // What the relay pushes to this connection: mail at the addresses it
    // reads. The registry of readers holds the only other sender.
    let (tx, mut rx) = mpsc::channel(OUTBOUND_QUEUE.max(READER_WINDOW + 16));
    let mut budget = state.lease_budget(addr);
    let Budget {
        anonymous_sends: bucket,
        blobs,
        acks,
        ..
    } = &mut *budget;
    // Subscribing verifies a signature per address; a burst of a few
    // frames lets a client with many addresses name them all at once.
    let mut subscribes = Bucket::new(SUBSCRIBE_BURST, 1.0);
    let group_reader = GroupReader::new(reader);
    let mut group_fetches = Bucket::new(GROUP_FETCH_BURST, GROUP_FETCHES_PER_SECOND);
    let mut next = Some(first);
    'session: loop {
        let frame = match next.take() {
            Some(frame) => frame,
            None => {
                tokio::select! {
                    () = group_reader.wake.notified() => {
                        for frame in state.push_group_items(&group_reader) {
                            if write(&mut sink, &frame, state).await.is_err() {
                                break 'session;
                            }
                        }
                        continue;
                    }
                    outbound = rx.recv() => {
                        match outbound {
                            Some(Outbound::Frame(frame)) => {
                                if write(&mut sink, &frame, state).await.is_err() {
                                    break;
                                }
                            }
                            Some(Outbound::Close(_)) | None => break,
                        }
                        continue;
                    }
                    inbound = tokio::time::timeout(state.policy.idle_timeout, next_frame(&mut stream)) => match inbound {
                        Ok(Some(Ok(frame))) => frame,
                        Ok(Some(Err(e))) => {
                            if send(&mut sink, &ServerFrame::error(ErrorCode::Malformed, e))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            continue;
                        }
                        Ok(None) => break,
                        Err(_) => {
                            debug!("closing an idle anonymous connection");
                            state.counters.idle_closed.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    },
                }
            }
        };
        let mut start = Vec::new();
        let replies: Vec<ServerFrame> = match frame {
            ClientFrame::Send { envelope } => {
                state.anonymous_submissions.fetch_add(1, Ordering::Relaxed);
                vec![state.submit(envelope, bucket, None)]
            }
            ClientFrame::BlobPut {
                blob,
                index,
                total,
                data,
            } => vec![state.put_blob(blob, index, total, &data, blobs, addr)],
            ClientFrame::BlobGet { blob } => {
                if answer(&mut sink, state, state.open_blob(&blob, blobs))
                    .await
                    .is_err()
                {
                    break;
                }
                continue;
            }
            ClientFrame::GroupCreate {
                group,
                epoch,
                next,
                mailbox,
            } => vec![state.group_create(group, epoch, next, mailbox, bucket, addr)],
            ClientFrame::GroupCommit {
                group,
                epoch,
                token,
                next,
                mailbox,
                data,
            } => vec![state.group_commit(group, epoch, token, next, mailbox, data, bucket)],
            ClientFrame::GroupPost {
                group,
                epoch,
                cap,
                id,
                data,
            } => vec![state.group_post(group, epoch, cap, id, data, bucket)],
            ClientFrame::GroupFetch {
                group,
                epoch,
                cap,
                since,
            } => state.group_fetch(&group_reader, group, epoch, cap, since, &mut group_fetches),
            ClientFrame::AddrCreate { addr: address, key } => {
                vec![state.create_address(address, key, addr)]
            }
            ClientFrame::Subscribe { host, addrs } => {
                if !state.policy.addresses() {
                    vec![ServerFrame::error(
                        ErrorCode::Forbidden,
                        "this relay keeps no mailbox addresses",
                    )]
                } else if addrs.len() > silver_protocol::wire::MAX_SUBSCRIBE_BATCH {
                    vec![ServerFrame::error(
                        ErrorCode::TooLarge,
                        "too many addresses in one subscribe frame",
                    )]
                } else if !subscribes.try_take() {
                    vec![ServerFrame::error(
                        ErrorCode::RateLimited,
                        "too many subscribe frames; slow down",
                    )]
                } else {
                    let host = normalize_host(&host);
                    if !state.host_is_ours(&host, reached_as.as_deref()) {
                        vec![ServerFrame::error(
                            ErrorCode::BadSignature,
                            "the subscription names a host this relay does not answer to",
                        )]
                    } else {
                        let (replies, taken) = state.subscribe(reader, &tx, &host, &nonce, addrs);
                        start = taken;
                        replies
                    }
                }
            }
            ClientFrame::AddrDelete {
                host,
                addr: address,
                sig,
            } => {
                let host = normalize_host(&host);
                if !state.policy.addresses() {
                    vec![ServerFrame::error(
                        ErrorCode::Forbidden,
                        "this relay keeps no mailbox addresses",
                    )]
                } else if !bucket.try_take() {
                    vec![ServerFrame::AddrRejected {
                        addr: address,
                        code: ErrorCode::RateLimited,
                        message: "too many requests; slow down".into(),
                    }]
                } else if !state.host_is_ours(&host, reached_as.as_deref()) {
                    vec![ServerFrame::AddrRejected {
                        addr: address,
                        code: ErrorCode::BadSignature,
                        message: "the deletion names a host this relay does not answer to".into(),
                    }]
                } else {
                    vec![state.delete_address(address, &host, &nonce, &sig)]
                }
            }
            ClientFrame::Ack { id } => {
                if !silver_protocol::envelope::is_valid_message_id(&id) {
                    vec![ServerFrame::error(
                        ErrorCode::Malformed,
                        "envelope id must be 1 to 64 printable ASCII characters",
                    )]
                } else if !acks.try_take() {
                    vec![ServerFrame::error(
                        ErrorCode::RateLimited,
                        "too many acknowledgements; slow down",
                    )]
                } else {
                    state.ack_address(reader, &id);
                    Vec::new()
                }
            }
            ClientFrame::Ping => vec![ServerFrame::Pong],
            _ => vec![ServerFrame::error(
                ErrorCode::Unauthenticated,
                "this connection only accepts send, file chunks, groups, mailbox addresses and ping",
            )],
        };
        let mut broken = false;
        for reply in &replies {
            if write(&mut sink, reply, state).await.is_err() {
                broken = true;
                break;
            }
        }
        if broken {
            break;
        }
        // The mail at the addresses just taken goes out behind the answer.
        for address in &start {
            state.deliver_address(address);
        }
    }
    state.drop_reader(reader);
    state.drop_group_reader(&group_reader);
    debug!("anonymous submission session closed");
}

fn handle_frame(state: &RelayState, me: &UserId, frame: ClientFrame, conn: &mut Conn) -> Answer {
    if matches!(
        frame,
        ClientFrame::Lookup { .. } | ClientFrame::LogSince { .. } | ClientFrame::KeyPackage { .. }
    ) && !conn.may_read(state, me)
    {
        return Answer::from(ServerFrame::error(
            ErrorCode::InviteRequired,
            "this relay serves its directory to registered identities; publish with an invite first",
        ));
    }
    let replies: Vec<ServerFrame> = match frame {
        ClientFrame::Auth { .. } => vec![ServerFrame::error(
            ErrorCode::Malformed,
            "already authenticated",
        )],
        ClientFrame::Publish { bundle, invite } => {
            // Before the signatures are verified and the writes made: a
            // publish is the most expensive frame there is, and the only
            // one that leaves something behind for good (a transparency
            // entry, which a fresh signed prekey makes different every
            // time).
            if !conn.budget.publishes.try_take() {
                if let Some(quiet) = conn.budget.publishes.should_warn() {
                    warn!(who = %state.who(me), quiet, "publish rate limit hit");
                }
                return Answer::from(ServerFrame::error(
                    ErrorCode::RateLimited,
                    "too many bundle publishes; slow down",
                ));
            }
            let devices = bundle
                .caps
                .iter()
                .any(|c| c == silver_protocol::bundle::capability::DEVICES);
            match state.publish(me, bundle, invite.as_deref(), conn.addr) {
                Ok(report) => {
                    conn.devices = devices;
                    conn.registered = true;
                    let mut replies = vec![ServerFrame::Published];
                    if let Some(report) = report {
                        conn.prekeys = true;
                        replies.push(ServerFrame::PrekeyStatus {
                            one_time_remaining: report.one_time_remaining,
                            consumed: report.consumed,
                            pq_one_time_remaining: Some(report.pq_one_time_remaining),
                            pq_consumed: report.pq_consumed,
                        });
                    }
                    replies
                }
                Err((code, message)) => vec![ServerFrame::error(code, message)],
            }
        }
        ClientFrame::LogSince { index } => {
            if !conn.budget.lookups.try_take() {
                if let Some(quiet) = conn.budget.lookups.should_warn() {
                    warn!(who = %state.who(me), quiet, "lookup rate limit hit");
                }
                return Answer::from(ServerFrame::error(
                    ErrorCode::RateLimited,
                    "too many lookups; slow down",
                ));
            }
            let (entries, head) = state.log_since(index);
            vec![ServerFrame::LogEntries { entries, head }]
        }
        ClientFrame::Lookup { user_id } => {
            if !conn.budget.lookups.try_take() {
                if let Some(quiet) = conn.budget.lookups.should_warn() {
                    warn!(who = %state.who(me), quiet, "lookup rate limit hit");
                }
                return Answer::from(ServerFrame::error(
                    ErrorCode::RateLimited,
                    "too many lookups; slow down",
                ));
            }
            // Only a client that can use a one-time prekey gets one.
            let bundle = if conn.prekeys {
                state.bundle_with_one_time_prekey(&user_id)
            } else {
                state.bundle(&user_id)
            };
            let (revocation, succession) = state.lifecycle(&user_id);
            let (head, logged) = state.log_view(&user_id);
            // Only a client that seals per device gets the devices' bundles
            // (and costs them a prekey each); the revocations are cheap and
            // go to everyone.
            let device_bundles = if conn.devices {
                state.device_bundles(&user_id, bundle.as_ref())
            } else {
                Vec::new()
            };
            let device_revocations = state.device_revocations(&user_id);
            vec![ServerFrame::LookupResult {
                user_id,
                bundle,
                revocation,
                succession,
                head,
                logged,
                device_bundles,
                device_revocations,
            }]
        }
        ClientFrame::Revoke { revocation } => match state.apply_revocation(revocation, conn.addr) {
            Ok(()) => vec![ServerFrame::Published],
            Err((code, message)) => vec![ServerFrame::error(code, message)],
        },
        ClientFrame::Succeed { succession } => {
            match state.apply_succession(succession, conn.addr) {
                Ok(()) => vec![ServerFrame::Published],
                Err((code, message)) => vec![ServerFrame::error(code, message)],
            }
        }
        ClientFrame::RevokeDevice { revocation } => {
            match state.apply_device_revocation(me, revocation, conn.addr) {
                Ok(()) => vec![ServerFrame::Published],
                Err((code, message)) => vec![ServerFrame::error(code, message)],
            }
        }
        ClientFrame::Send { envelope } => {
            vec![state.submit(envelope, &mut conn.budget.sends, Some(me))]
        }
        // An address is read and kept on the anonymous connection only: on
        // this one the relay would learn whose it is.
        ClientFrame::AddrCreate { .. }
        | ClientFrame::Subscribe { .. }
        | ClientFrame::AddrDelete { .. } => vec![ServerFrame::error(
            ErrorCode::Forbidden,
            "mailbox addresses are kept on the anonymous connection only",
        )],
        ClientFrame::Ack { id } => {
            if !silver_protocol::envelope::is_valid_message_id(&id) {
                return Answer::from(ServerFrame::error(
                    ErrorCode::Malformed,
                    "envelope id must be 1 to 64 printable ASCII characters",
                ));
            }
            if !conn.budget.acks.try_take() {
                if let Some(quiet) = conn.budget.acks.should_warn() {
                    warn!(who = %state.who(me), quiet, "ack rate limit hit");
                }
                return Answer::from(ServerFrame::error(
                    ErrorCode::RateLimited,
                    "too many acknowledgements; slow down",
                ));
            }
            state.ack(me, &id);
            Vec::new()
        }
        ClientFrame::BlobPut {
            blob,
            index,
            total,
            data,
        } => vec![state.put_blob(blob, index, total, &data, &mut conn.budget.blobs, conn.addr)],
        ClientFrame::BlobGet { blob } => return state.open_blob(&blob, &mut conn.budget.blobs),
        ClientFrame::KeyPackages {
            packages,
            last_resort,
        } => vec![state.deposit_key_packages(me, packages, last_resort, conn)],
        ClientFrame::KeyPackage { user_id } => vec![state.key_package_for(user_id, conn)],
        ClientFrame::GroupCreate {
            group,
            epoch,
            next,
            mailbox,
        } => vec![state.group_create(
            group,
            epoch,
            next,
            mailbox,
            &mut conn.budget.sends,
            conn.addr,
        )],
        ClientFrame::GroupCommit {
            group,
            epoch,
            token,
            next,
            mailbox,
            data,
        } => vec![state.group_commit(
            group,
            epoch,
            token,
            next,
            mailbox,
            data,
            &mut conn.budget.sends,
        )],
        ClientFrame::GroupPost {
            group,
            epoch,
            cap,
            id,
            data,
        } => vec![state.group_post(group, epoch, cap, id, data, &mut conn.budget.sends)],
        ClientFrame::GroupFetch {
            group,
            epoch,
            cap,
            since,
        } => {
            let reader = conn.group_reader.clone();
            state.group_fetch(&reader, group, epoch, cap, since, &mut conn.group_fetches)
        }
        ClientFrame::PairOpen | ClientFrame::PairJoin { .. } | ClientFrame::PairMsg { .. } => {
            vec![ServerFrame::error(
                ErrorCode::Malformed,
                "pairing happens on a connection of its own that never logs in",
            )]
        }
        ClientFrame::Ping => vec![ServerFrame::Pong],
    };
    Answer::Frames(replies)
}

/// Why a frame did not reach the client.
enum SendError {
    Socket(axum::Error),
    /// The client stopped reading: the write did not go in
    /// [`WRITE_TIMEOUT`], so the connection is given up on.
    TooSlow,
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socket(e) => write!(f, "{e}"),
            Self::TooSlow => write!(f, "the client did not read for {WRITE_TIMEOUT:?}"),
        }
    }
}

/// Write one frame to the client, giving up after [`WRITE_TIMEOUT`].
async fn send(sink: &mut Sink, frame: &ServerFrame) -> Result<(), SendError> {
    let write = sink.send(Message::Text(frame.encode().into()));
    match tokio::time::timeout(WRITE_TIMEOUT, write).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(SendError::Socket(e)),
        Err(_) => Err(SendError::TooSlow),
    }
}

/// [`send`], counting a client that stopped reading so an operator sees
/// how often it happens.
async fn write(sink: &mut Sink, frame: &ServerFrame, state: &RelayState) -> Result<(), SendError> {
    let out = send(sink, frame).await;
    if matches!(out, Err(SendError::TooSlow)) {
        state.counters.slow_closed.fetch_add(1, Ordering::Relaxed);
    }
    out
}

/// Write everything one client frame is answered with. A file's chunks
/// are read from the store one at a time, so the relay holds a chunk per
/// reader rather than a file.
async fn answer(sink: &mut Sink, state: &RelayState, answer: Answer) -> Result<(), SendError> {
    match answer {
        Answer::Frames(frames) => {
            for frame in &frames {
                write(sink, frame, state).await?;
            }
        }
        Answer::Blob { blob, total } => {
            for index in 0..total {
                let frame = state.blob_chunk(&blob, index, total);
                let done = !matches!(frame, ServerFrame::BlobChunk { .. });
                write(sink, &frame, state).await?;
                if done {
                    break;
                }
            }
        }
    }
    Ok(())
}

/// Read the next JSON frame. `None` means the socket closed.
async fn next_frame(stream: &mut Stream) -> Option<Result<ClientFrame, String>> {
    loop {
        let msg = match stream.next().await {
            Some(Ok(msg)) => msg,
            Some(Err(e)) => {
                debug!("websocket error: {e}");
                return None;
            }
            None => return None,
        };
        let text = match &msg {
            Message::Text(t) => t.as_str().to_owned(),
            Message::Binary(b) => match std::str::from_utf8(b) {
                Ok(s) => s.to_owned(),
                Err(_) => return Some(Err("binary frame is not UTF-8".into())),
            },
            Message::Close(_) => return None,
            Message::Ping(_) | Message::Pong(_) => continue,
        };
        return Some(ClientFrame::decode(&text).map_err(|e| {
            // Serde's message quotes the input that failed, with the JSON
            // escapes already decoded, so logging it lets anyone who can
            // open a socket write a line of their choosing into the log --
            // a forged line in a text-format log, before authenticating.
            // The kind of error and where it was are what a reader needs.
            debug!(
                "malformed client frame: {:?} at line {} column {}",
                e.classify(),
                e.line(),
                e.column()
            );
            // The client gets the detail: it is their own input.
            format!("malformed frame: {e}")
        }));
    }
}

#[cfg(test)]
mod lifecycle_tests {
    /// `docs/design/dh-rotation.md` section 5: a client keeps a replaced
    /// Diffie–Hellman key exactly as long as a relay keeps an undelivered
    /// message, so nothing sealed to the old key can still arrive once
    /// the key is gone. The two are one number in two crates; this is
    /// what keeps them so.
    #[test]
    fn the_rekey_grace_is_the_mailbox_retention() {
        assert_eq!(
            DEFAULT_MESSAGE_TTL.as_millis() as u64,
            silver_protocol::DH_ROTATION_GRACE_MS
        );
    }

    use super::*;
    use silver_protocol::Identity;

    fn addr(n: u8) -> IpAddr {
        IpAddr::from([203, 0, 113, n])
    }

    #[test]
    fn lifecycle_statements_are_kept_for_registered_identities_only() {
        let state = RelayState::new();
        let alice = Identity::generate();
        let here = addr(1);
        // Nobody the relay knows: refused, and nothing is stored, so the
        // store cannot be filled with statements about throwaway keys.
        let (code, _) = state
            .apply_revocation(alice.revocation(1), here)
            .unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        assert!(state.lifecycle(&alice.user_id()).0.is_none());
        let successor = Identity::generate();
        let (code, _) = state
            .apply_succession(alice.succeed_to(&successor, 1), here)
            .unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        assert!(state.lifecycle(&alice.user_id()).1.is_none());

        // Once registered, both are taken.
        state.store.put_bundle(&alice.key_bundle()).unwrap();
        state
            .apply_succession(alice.succeed_to(&successor, 2), here)
            .unwrap();
        assert!(state.lifecycle(&alice.user_id()).1.is_some());
        state.apply_revocation(alice.revocation(3), here).unwrap();
        assert!(state.lifecycle(&alice.user_id()).0.is_some());
        // A bad signature is refused whoever the identity is.
        let mut forged = alice.revocation(4);
        forged.identity = Identity::generate().user_id();
        let (code, _) = state.apply_revocation(forged, here).unwrap_err();
        assert!(matches!(code, ErrorCode::BadSignature));
    }

    #[test]
    fn a_revocation_is_final_on_the_relay() {
        let state = RelayState::new();
        let old = Identity::generate();
        let new = Identity::generate();
        let here = addr(2);
        state.store.put_bundle(&old.key_bundle()).unwrap();

        // Succession first, then revocation: the succession is no longer
        // served, whichever came first.
        state
            .apply_succession(old.succeed_to(&new, 1), here)
            .unwrap();
        assert!(state.lifecycle(&old.user_id()).1.is_some());
        state.apply_revocation(old.revocation(2), here).unwrap();
        let (revocation, succession) = state.lifecycle(&old.user_id());
        assert!(revocation.is_some());
        assert!(
            succession.is_none(),
            "a dead key's succession is not served"
        );

        // A dead key cannot hand over, so a compromised key that was
        // revoked cannot name its holder's own successor afterwards.
        let (code, _) = state
            .apply_succession(old.succeed_to(&Identity::generate(), 3), here)
            .unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        // Nor can anyone hand over *to* a revoked key.
        let other = Identity::generate();
        state.store.put_bundle(&other.key_bundle()).unwrap();
        let (code, _) = state
            .apply_succession(other.succeed_to(&old, 4), here)
            .unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        assert!(state.lifecycle(&other.user_id()).1.is_none());
    }

    #[test]
    fn one_client_is_one_address_however_it_arrives() {
        use std::net::Ipv6Addr;
        // A dual-stack listener hands an IPv4 peer over mapped into IPv6.
        // It is the same client: it counts as one address, a ban on either
        // form matches it, and a loopback front is recognised as trusted.
        let mapped: IpAddr = IpAddr::V6("::ffff:1.2.3.4".parse::<Ipv6Addr>().unwrap());
        let plain: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(canonical_address(mapped), plain);
        assert_eq!(canonical_address(plain), plain);
        let six: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(canonical_address(six), six, "a real IPv6 address is left");

        let state = RelayState::new();
        state.ban(&BanTarget::Address(plain), "test").expect("ban");
        assert!(state.address_banned(plain));
        assert!(
            state.address_banned(mapped),
            "the mapped form is the same client"
        );

        // Nobody's X-Forwarded-For is believed unless the operator named
        // the front: loopback used to be by default, and Tor, a stream
        // proxy or a local user then chose the address they were counted
        // under.
        let loopback: IpAddr = IpAddr::V6("::ffff:127.0.0.1".parse::<Ipv6Addr>().unwrap());
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "9.9.9.9".parse().unwrap());
        assert_eq!(
            state.client_address(Some(loopback), &headers),
            "127.0.0.1".parse::<IpAddr>().unwrap(),
            "an unnamed front is not believed"
        );

        // Named, the mapped loopback is the same front, and of several
        // header lines the last one's last entry is the one it wrote.
        let trusting = RelayState::with_store_and_policy(
            Store::in_memory().expect("store"),
            Limits::default(),
            Policy {
                trusted_proxies: vec!["127.0.0.1".parse().unwrap()],
                ..Policy::default()
            },
        );
        assert_eq!(
            trusting.client_address(Some(loopback), &headers),
            "9.9.9.9".parse::<IpAddr>().unwrap(),
        );
        headers.append("x-forwarded-for", "8.8.8.8, 7.7.7.7".parse().unwrap());
        assert_eq!(
            trusting.client_address(Some(loopback), &headers),
            "7.7.7.7".parse::<IpAddr>().unwrap(),
            "the line a front appends comes last"
        );
    }

    /// Per-address limits count an IPv6 client by its /64, which one host
    /// is normally given whole; bans stay exact.
    #[test]
    fn an_ipv6_host_is_one_address_for_the_limits() {
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(limit_key(a), limit_key(b));
        assert_ne!(limit_key(a), limit_key(other));
        let four: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(limit_key(four), four);
        let state = RelayState::with_store_and_policy(
            Store::in_memory().expect("store"),
            Limits::default(),
            Policy {
                connections_per_address: 2,
                ..Policy::default()
            },
        );
        let _one = state.connect(a).expect("first");
        let _two = state
            .connect(b)
            .expect("second, another /128 of the same /64");
        assert!(state.connect("2001:db8:1:2::99".parse().unwrap()).is_err());
        assert!(
            state.connect(other).is_ok(),
            "the next /64 is somebody else"
        );
    }

    /// A shared-address file as an operator writes it: comments, blank
    /// lines, IPv6 by its /64; a bad line fails the whole file.
    #[test]
    fn shared_address_files_are_read_strictly() {
        let keys = parse_shared_addresses(
            "# Tor exits, from the bulk list\n\n185.220.101.1\n  2001:db8:1:2::5  # one exit\n127.0.0.1\n",
        )
        .expect("parses");
        assert_eq!(keys.len(), 3);
        assert!(keys.contains(&"185.220.101.1".parse::<IpAddr>().unwrap()));
        assert!(keys.contains(&limit_key("2001:db8:1:2::77".parse().unwrap())));
        let err = parse_shared_addresses("1.2.3.4\n1.2.3\n").unwrap_err();
        assert!(err.to_string().contains("line 2"), "{err}");
        assert!(parse_shared_addresses("10.0.0.0/8\n").is_err());
    }

    fn shared_state(dir: &Path, list: &str, policy: Policy) -> Arc<RelayState> {
        let file = dir.join("shared.txt");
        std::fs::write(&file, list).unwrap();
        let state = RelayState::with_store_and_policy(
            Store::in_memory().expect("store"),
            Limits::default(),
            Policy {
                shared_addresses: Some(file),
                ..policy
            },
        );
        assert!(state.reload_shared_addresses().unwrap().is_some());
        state
    }

    /// A Tor exit on the list holds its own, larger number of
    /// connections; an ordinary address keeps the usual cap.
    #[test]
    fn a_shared_address_gets_its_own_connection_cap() {
        let dir = tempfile::tempdir().unwrap();
        let state = shared_state(
            dir.path(),
            "198.51.100.7\n",
            Policy {
                connections_per_address: 2,
                connections_per_shared_address: 5,
                ..Policy::default()
            },
        );
        let exit: IpAddr = "198.51.100.7".parse().unwrap();
        let home: IpAddr = "198.51.100.8".parse().unwrap();
        let held: Vec<_> = (0..5)
            .map(|_| state.connect(exit).expect("within the shared cap"))
            .collect();
        assert!(state.connect(exit).is_err(), "past the shared cap");
        let _a = state.connect(home).unwrap();
        let _b = state.connect(home).unwrap();
        assert!(
            state.connect(home).is_err(),
            "an ordinary address keeps its cap"
        );
        let c = state.counters();
        assert_eq!(c.shared_addresses, 1);
        assert_eq!(c.refused_connections, 2);
        assert_eq!(c.refused_shared_connections, 1);
        drop(held);
        assert!(state.connect(exit).is_ok(), "places come back");
    }

    /// Registrations from every shared address come out of one relay-wide
    /// budget, so hopping to another exit buys nothing, and an ordinary
    /// address is untouched by it.
    #[test]
    fn shared_addresses_register_on_one_relay_wide_budget() {
        let dir = tempfile::tempdir().unwrap();
        let state = shared_state(
            dir.path(),
            "198.51.100.7\n198.51.100.9\n",
            Policy {
                registrations_per_hour: 2,
                shared_registrations_per_hour: 3,
                ..Policy::default()
            },
        );
        let one: IpAddr = "198.51.100.7".parse().unwrap();
        let two: IpAddr = "198.51.100.9".parse().unwrap();
        assert!(state.registration_allowed(one));
        assert!(state.registration_allowed(one));
        assert!(state.registration_allowed(two));
        assert!(
            !state.registration_allowed(two),
            "the other exit shares the budget"
        );
        assert!(!state.registration_allowed(one));
        assert_eq!(state.counters().refused_shared_registrations, 2);
        let home: IpAddr = "203.0.113.5".parse().unwrap();
        assert!(state.registration_allowed(home));
        assert!(state.registration_allowed(home));
        assert!(!state.registration_allowed(home));
        assert_eq!(state.counters().refused_shared_registrations, 2);
    }

    /// A shared address counts as many ordinary ones for uploads and
    /// mailbox addresses, in step with its connection cap.
    #[test]
    fn a_shared_address_has_budgets_in_step_with_its_cap() {
        let dir = tempfile::tempdir().unwrap();
        let state = shared_state(
            dir.path(),
            "198.51.100.7\n",
            Policy {
                connections_per_address: 2,
                connections_per_shared_address: 6,
                address_creations_per_hour: 2,
                blob_mib_per_address_per_hour: 1,
                ..Policy::default()
            },
        );
        let exit: IpAddr = "198.51.100.7".parse().unwrap();
        for _ in 0..6 {
            assert!(state.address_creation_allowed(exit));
        }
        assert!(!state.address_creation_allowed(exit));
        assert!(state.upload_allowed(exit, 3 * 1024 * 1024));
        assert!(!state.upload_allowed(exit, 1));
    }

    /// The list is read again when it changes; an address that leaves it
    /// is back on the ordinary cap, and a broken file keeps the old list.
    #[test]
    fn the_shared_list_reloads_and_a_bad_one_keeps_the_old() {
        let dir = tempfile::tempdir().unwrap();
        let state = shared_state(
            dir.path(),
            "198.51.100.7\n",
            Policy {
                connections_per_address: 1,
                connections_per_shared_address: 3,
                ..Policy::default()
            },
        );
        assert!(
            state.reload_shared_addresses().unwrap().is_none(),
            "unchanged"
        );
        let exit: IpAddr = "198.51.100.7".parse().unwrap();
        let file = dir.path().join("shared.txt");
        let touch = |text: &str, secs: u64| {
            std::fs::write(&file, text).unwrap();
            let f = std::fs::File::options().write(true).open(&file).unwrap();
            f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
                .unwrap();
        };
        touch("198.51.100.7\nnot an address\n", 1_000);
        assert!(state.reload_shared_addresses().is_err());
        assert!(
            state.reload_shared_addresses().unwrap().is_none(),
            "reported once"
        );
        assert_eq!(state.counters().shared_addresses, 1, "kept");
        touch("198.51.100.8\n", 2_000);
        assert_eq!(state.reload_shared_addresses().unwrap(), Some(1));
        let _one = state.connect(exit).unwrap();
        assert!(
            state.connect(exit).is_err(),
            "off the list, the ordinary cap"
        );
        std::fs::remove_file(&file).unwrap();
        assert!(state.reload_shared_addresses().is_err());
        assert_eq!(
            state.counters().shared_addresses,
            1,
            "a missing file keeps the list"
        );
    }

    /// The rate limits a connection works under go back to its address
    /// when it ends, so reconnecting does not start them full again.
    #[test]
    fn reconnecting_does_not_refill_the_rate_limits() {
        let state = RelayState::with_store_and_policy(
            Store::in_memory().expect("store"),
            Limits::default(),
            Policy {
                sends_per_minute: 3,
                ..Policy::default()
            },
        );
        let addr: IpAddr = "203.0.113.9".parse().unwrap();
        for _ in 0..3 {
            let mut lease = state.lease_budget(addr);
            assert!(lease.sends.try_take());
        }
        let mut lease = state.lease_budget(addr);
        let mut taken = 0;
        while lease.sends.try_take() {
            taken += 1;
            assert!(taken < 3, "a fourth connection started with a full budget");
        }
        drop(lease);
        // Another address is untouched.
        let mut elsewhere = state.lease_budget("203.0.113.10".parse().unwrap());
        assert!(elsewhere.sends.try_take());
    }

    /// A rate of zero turns the thing off, for hourly limits as well as
    /// per-minute ones.
    ///
    /// `per_hour` clamped its rate up to one, so zero became one an hour.
    /// An operator closing registration with `--registrations-per-hour 0`
    /// got a relay that still let each address register an identity every
    /// hour: the limit read as closed and was not, which is the direction
    /// a limit must never be wrong in. The per-minute constructor already
    /// did this correctly, and its comment says why.
    /// A client sitting on a rate limit must not write a log line per
    /// refusal.
    ///
    /// A refused frame costs the sender nothing and the relay a bucket
    /// check, and every one of them used to write a `warn!`. So the
    /// cheapest way to fill an operator's disk, or their journald ring,
    /// or the bill for a log service, was to exceed a limit and keep
    /// going -- which is the one thing a rate limit is meant to make safe
    /// to ignore. The refusals still all happen; only the writing about
    /// them is bounded.
    #[test]
    fn a_client_sitting_on_a_rate_limit_does_not_fill_the_log() {
        let mut bucket = Bucket::per_minute(1);
        assert!(bucket.try_take(), "the first goes through");

        // The first refusal is worth a line, with nothing yet suppressed.
        assert!(!bucket.try_take());
        assert_eq!(bucket.should_warn(), Some(0));

        // Ten thousand more in the same window are counted, not written.
        for _ in 0..10_000 {
            assert!(!bucket.try_take());
            assert_eq!(bucket.should_warn(), None);
        }

        // A minute on, one line says how many went unwritten, and the
        // count starts again.
        bucket.warned_at = Some(Instant::now() - Duration::from_secs(61));
        assert_eq!(bucket.should_warn(), Some(10_000));
        assert!(!bucket.try_take());
        assert_eq!(bucket.should_warn(), None, "and it goes quiet again");
    }

    #[test]
    fn a_rate_of_zero_turns_the_limit_off_by_the_hour_too() {
        let mut hourly = Bucket::per_hour(0.0);
        assert!(!hourly.try_take(), "zero an hour let one through");
        // And it does not refill into one, however long is waited: the
        // rate is zero, so the bucket never fills.
        hourly.last = Instant::now() - std::time::Duration::from_secs(4 * 3600);
        assert!(!hourly.try_take(), "zero an hour refilled to one an hour");

        // The per-minute side has always been this, and stays it.
        let mut minutely = Bucket::per_minute(0);
        assert!(!minutely.try_take(), "zero a minute let one through");

        // A real hourly limit still works, and still refills.
        let mut two = Bucket::per_hour(2.0);
        assert!(two.try_take());
        assert!(two.try_take());
        assert!(!two.try_take(), "a limit of two an hour is two");
        two.last = Instant::now() - std::time::Duration::from_secs(3600);
        assert!(two.try_take(), "and an hour later there are more");
    }

    #[test]
    fn an_envelope_id_is_one_a_message_id_may_be() {
        let state = RelayState::new();
        let alice = Identity::generate();
        let bob = Identity::generate();
        state.store.put_bundle(&bob.key_bundle()).unwrap();
        let mut bucket = Bucket::per_minute(60);
        let good = silver_protocol::seal(
            &alice,
            &bob.key_bundle(),
            silver_protocol::Content::text("hi"),
            0,
        )
        .unwrap();
        assert!(matches!(
            state.submit(good.clone(), &mut bucket, None),
            ServerFrame::Sent { .. }
        ));
        // The id becomes a key in the store and reaches the recipient's
        // client and log, so it is not whatever the sender put there.
        for bad in ["", "with space", "line\nbreak", &"x".repeat(65)] {
            let mut envelope = good.clone();
            envelope.id = bad.to_owned();
            assert!(
                matches!(
                    state.submit(envelope, &mut bucket, None),
                    ServerFrame::Rejected {
                        code: ErrorCode::Malformed,
                        ..
                    }
                ),
                "{bad:?} is not an envelope id"
            );
        }
    }

    #[test]
    fn the_sequencer_stops_at_the_last_epoch_rather_than_panicking() {
        let state = RelayState::new();
        let group = silver_protocol::GroupId::generate();
        let token = [7u8; 32];
        let next = silver_protocol::group::token_hash(&token);
        // An anonymous connection may create an entry at any epoch. The
        // last one has no successor: the commit is refused, and the
        // increment that would panic under overflow checks never runs.
        assert!(matches!(
            state
                .store
                .group_create(&group, u64::MAX, next, None, 1)
                .unwrap(),
            Sequenced::Stands(_)
        ));
        assert!(matches!(
            state
                .store
                .group_commit(&group, u64::MAX, &token, [9; 32], 2)
                .unwrap(),
            Sequenced::Stale(e) if e == u64::MAX
        ));
    }

    #[test]
    fn a_revoked_identity_does_not_log_in() {
        let state = RelayState::new();
        let here = addr(9);
        let alice = Identity::generate();
        let me = alice.user_id();
        assert!(state.publish(&me, alice.key_bundle(), None, here).is_ok());
        assert_eq!(state.login_refusal(&me), None);
        state.apply_revocation(alice.revocation(1), here).unwrap();
        // The key is dead: it does not publish, and it does not read the
        // mailbox it used to own either.
        assert!(state.publish(&me, alice.key_bundle(), None, here).is_err());
        assert_eq!(
            state.login_refusal(&me),
            Some("this identity has been revoked")
        );
    }

    /// A mailbox reaches a connection a page at a time, and the page moves
    /// as the client acknowledges: the relay never holds more of it than
    /// the delivery window, whatever is waiting, and nothing is skipped or
    /// repeated on the way.
    #[test]
    fn a_mailbox_is_delivered_a_page_at_a_time() {
        use silver_protocol::{Content, seal};
        let state = RelayState::new();
        let here = addr(10);
        let alice = Identity::generate();
        let bob = Identity::generate();
        state
            .publish(&alice.user_id(), alice.key_bundle(), None, here)
            .unwrap();
        state
            .publish(&bob.user_id(), bob.key_bundle(), None, here)
            .unwrap();
        // More waiting than a window holds, queued before bob connects.
        let waiting = DELIVERY_WINDOW * 2 + 3;
        let mut ids = Vec::new();
        for n in 0..waiting {
            let envelope = seal(
                &alice,
                &bob.key_bundle(),
                Content::text(format!("message {n}")),
                n as u64,
            )
            .unwrap();
            ids.push(envelope.id.clone());
            state.route(envelope).unwrap();
        }
        let (tx, mut rx) = mpsc::channel(OUTBOUND_QUEUE);
        state.register(bob.user_id(), tx);
        let delivered = |rx: &mut mpsc::Receiver<Outbound>| match rx.try_recv() {
            Ok(Outbound::Frame(frame)) => match *frame {
                ServerFrame::Deliver { envelope } => Some(envelope.id),
                other => panic!("expected a delivery, got {other:?}"),
            },
            _ => None,
        };
        // One window's worth on logging in, in mailbox order, and no more.
        for id in ids.iter().take(DELIVERY_WINDOW) {
            assert_eq!(delivered(&mut rx).as_ref(), Some(id));
        }
        assert_eq!(delivered(&mut rx), None);
        // Each acknowledgement lets exactly one more through, in order,
        // until the mailbox is empty.
        for (n, id) in ids.iter().enumerate() {
            state.ack(&bob.user_id(), id);
            assert_eq!(delivered(&mut rx).as_ref(), ids.get(n + DELIVERY_WINDOW));
        }
        assert_eq!(state.queued_for(&bob.user_id()), 0);
        // And mail that arrives while the client is caught up goes out at
        // once, still from the mailbox and still in order.
        let last = seal(&alice, &bob.key_bundle(), Content::text("after"), 99).unwrap();
        let id = last.id.clone();
        state.route(last).unwrap();
        assert_eq!(delivered(&mut rx), Some(id));
    }

    /// A stored file is answered as chunks left in the store, read one at
    /// a time, and the whole download is charged before the first is read.
    #[test]
    fn a_file_is_answered_a_chunk_at_a_time() {
        let state = RelayState::new();
        let here = addr(12);
        let id = "a".repeat(32);
        let mut puts = Bucket::per_minute(60);
        for index in 0..3u32 {
            let reply = state.put_blob(id.clone(), index, 3, &[index as u8; 8], &mut puts, here);
            assert!(matches!(reply, ServerFrame::BlobAck { .. }));
        }
        // Nothing of the file is in the answer: only what to read next.
        let mut gets = Bucket::per_minute(60);
        let Answer::Blob { blob, total } = state.open_blob(&id, &mut gets) else {
            panic!("expected a file to stream");
        };
        assert_eq!((blob.as_str(), total), (id.as_str(), 3));
        for index in 0..3u32 {
            match state.blob_chunk(&id, index, 3) {
                ServerFrame::BlobChunk { data, .. } => assert_eq!(data, vec![index as u8; 8]),
                other => panic!("expected chunk {index}, got {other:?}"),
            }
        }
        // A file that went while it was being read stops the reader.
        assert!(matches!(
            state.blob_chunk(&id, 3, 3),
            ServerFrame::BlobRejected {
                code: ErrorCode::NotFound,
                ..
            }
        ));
        // The budget is for the whole file, taken before anything is read.
        let mut small = Bucket::per_minute(2);
        assert!(matches!(
            state.open_blob(&id, &mut small),
            Answer::Frames(frames) if matches!(
                frames.as_slice(),
                [ServerFrame::BlobRejected { code: ErrorCode::RateLimited, .. }]
            )
        ));
    }

    /// A client that stops reading cannot keep its session: the relay holds
    /// the only sender, so taking the session out of the registry ends the
    /// connection whether or not the notice fits in the queue.
    #[tokio::test]
    async fn a_session_ends_even_when_the_client_has_stopped_reading() {
        use silver_protocol::{Content, seal};
        let state = RelayState::new();
        let here = addr(11);
        let alice = Identity::generate();
        let bob = Identity::generate();
        state
            .publish(&alice.user_id(), alice.key_bundle(), None, here)
            .unwrap();
        state
            .publish(&bob.user_id(), bob.key_bundle(), None, here)
            .unwrap();
        let (tx, mut rx) = mpsc::channel(1);
        state.register(bob.user_id(), tx);
        // Bob reads nothing, so his queue fills at the first envelope and
        // the window stops the rest reaching it.
        for n in 0..DELIVERY_WINDOW * 4 {
            let envelope = seal(
                &alice,
                &bob.key_bundle(),
                Content::text(format!("message {n}")),
                n as u64,
            )
            .unwrap();
            state.route(envelope).unwrap();
        }
        state.evict(&bob.user_id()).unwrap();
        // The queue ends after what was already in it: no notice fitted,
        // and the connection winds up all the same.
        let mut frames = 0;
        while let Some(outbound) = rx.recv().await {
            assert!(matches!(outbound, Outbound::Frame(_)));
            frames += 1;
        }
        assert_eq!(frames, 1);
    }

    #[test]
    fn an_invite_only_relay_serves_its_directory_to_registered_keys_only() {
        let state = RelayState::new();
        state.set_invite_token(Some("sesame".into())).unwrap();
        let alice = Identity::generate();
        let outsider = Identity::generate();
        state.store.put_bundle(&alice.key_bundle()).unwrap();
        let first = |answer: Answer| match answer {
            Answer::Frames(frames) => frames.into_iter().next(),
            Answer::Blob { .. } => None,
        };
        let refused = |frame: Option<ServerFrame>| {
            matches!(
                frame,
                Some(ServerFrame::Error {
                    code: ErrorCode::InviteRequired,
                    ..
                })
            )
        };
        let mut conn = Conn::new(&state, addr(9), 0);
        let me = outsider.user_id();
        for frame in [
            ClientFrame::Lookup {
                user_id: alice.user_id(),
            },
            ClientFrame::LogSince { index: 0 },
            ClientFrame::KeyPackage {
                user_id: alice.user_id(),
            },
        ] {
            assert!(refused(first(handle_frame(&state, &me, frame, &mut conn))));
        }
        // Wrong invites cost the address its registrations, and run out.
        let mut limited = false;
        for _ in 0..1000 {
            match state.publish(&me, outsider.key_bundle(), Some("guess"), addr(9)) {
                Err((ErrorCode::InviteRequired, _)) => {}
                Err((ErrorCode::RateLimited, _)) => {
                    limited = true;
                    break;
                }
                other => panic!("{other:?}"),
            }
        }
        assert!(limited);
        // With the invite, from elsewhere, the key registers and may read.
        state
            .publish(&me, outsider.key_bundle(), Some("sesame"), addr(10))
            .unwrap();
        let answer = handle_frame(
            &state,
            &me,
            ClientFrame::Lookup {
                user_id: alice.user_id(),
            },
            &mut conn,
        );
        assert!(matches!(
            first(answer),
            Some(ServerFrame::LookupResult { .. })
        ));
        // A registered key is let read on any connection.
        let mut alice_conn = Conn::new(&state, addr(11), 1);
        let answer = handle_frame(
            &state,
            &alice.user_id(),
            ClientFrame::LogSince { index: 0 },
            &mut alice_conn,
        );
        assert!(!refused(first(answer)));
    }

    #[test]
    fn lifecycle_statements_sent_again_add_nothing_and_cannot_roll_back() {
        let state = RelayState::new();
        let alice = Identity::generate();
        let bob = Identity::generate();
        let first = Identity::generate();
        let second = Identity::generate();
        state.store.put_bundle(&alice.key_bundle()).unwrap();
        state.store.put_bundle(&bob.key_bundle()).unwrap();
        // A succession, then a later one; the earlier one sent again is
        // refused, and the same one again adds nothing to the log.
        let earlier = alice.succeed_to(&first, 10);
        let later = alice.succeed_to(&second, 20);
        state.apply_succession(earlier.clone(), addr(1)).unwrap();
        state.apply_succession(later.clone(), addr(2)).unwrap();
        let head = state.log_head().index;
        let (code, _) = state.apply_succession(earlier, addr(3)).unwrap_err();
        assert!(matches!(code, ErrorCode::Stale));
        state.apply_succession(later.clone(), addr(4)).unwrap();
        assert_eq!(state.log_head().index, head);
        assert_eq!(
            state.store.succession(&alice.user_id()).unwrap(),
            Some(later)
        );
        // A revocation sent again is answered and adds nothing either; the
        // first one stands.
        let revocation = bob.revocation(30);
        state.apply_revocation(revocation.clone(), addr(5)).unwrap();
        let head = state.log_head().index;
        state.apply_revocation(revocation.clone(), addr(6)).unwrap();
        state.apply_revocation(bob.revocation(40), addr(7)).unwrap();
        assert_eq!(state.log_head().index, head);
        assert_eq!(
            state.store.revocation(&bob.user_id()).unwrap(),
            Some(revocation)
        );
    }

    #[test]
    fn a_stranger_cannot_make_a_device_unrevocable_by_revoking_it_first() {
        let state = RelayState::new();
        let alice = Identity::generate();
        let mallory = Identity::generate();
        let laptop = Identity::generate();
        state.store.put_bundle(&alice.key_bundle()).unwrap();
        state.store.put_bundle(&mallory.key_bundle()).unwrap();
        let list = |owner: &Identity| {
            owner
                .key_bundle()
                .with_devices(
                    owner,
                    vec![
                        owner
                            .certify_device(&laptop.user_id(), "laptop", 1)
                            .unwrap(),
                    ],
                )
                .unwrap()
        };
        // Alice lists the laptop before it claims her (section 14.6), and
        // mallory, reading her list, lists it too and revokes it while it
        // has published nothing.
        state
            .publish(&alice.user_id(), list(&alice), None, addr(1))
            .unwrap();
        state
            .publish(&mallory.user_id(), list(&mallory), None, addr(2))
            .unwrap();
        state
            .apply_device_revocation(
                &mallory.user_id(),
                mallory.revoke_device(&laptop.user_id(), 5),
                addr(2),
            )
            .unwrap();
        // Alice's own cancellation now is refused, and says so, rather
        // than answered as though it were held.
        let (code, _) = state
            .apply_device_revocation(
                &alice.user_id(),
                alice.revoke_device(&laptop.user_id(), 6),
                addr(3),
            )
            .unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        // Mallory's statement binds nothing: the laptop claims alice.
        let certificate = alice
            .certify_device(&laptop.user_id(), "laptop", 1)
            .unwrap();
        state
            .publish(
                &laptop.user_id(),
                laptop
                    .key_bundle()
                    .as_device_of(laptop.countersign_device(&certificate).unwrap()),
                None,
                addr(4),
            )
            .unwrap();
        assert_eq!(state.login_refusal(&laptop.user_id()), None);
        // And alice can still revoke it: hers takes the place of mallory's.
        state
            .apply_device_revocation(
                &alice.user_id(),
                alice.revoke_device(&laptop.user_id(), 7),
                addr(5),
            )
            .unwrap();
        assert!(state.login_refusal(&laptop.user_id()).is_some());
        assert_eq!(state.device_revocations(&mallory.user_id()).len(), 0);
        assert_eq!(
            state.device_revocations(&laptop.user_id())[0].account,
            alice.user_id()
        );
    }

    #[test]
    fn a_device_revocation_takes_only_a_device_of_the_account() {
        let state = RelayState::new();
        let here = addr(5);
        let alice = Identity::generate();
        let laptop = Identity::generate();
        let stranger = Identity::generate();
        let revoke = |by: &Identity, device: &Identity, at| {
            state.apply_device_revocation(
                &by.user_id(),
                by.revoke_device(&device.user_id(), at),
                here,
            )
        };
        // An account with no bundle here has no devices here.
        let (code, _) = revoke(&alice, &laptop, 1).unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        state.store.put_bundle(&alice.key_bundle()).unwrap();
        state.store.put_bundle(&stranger.key_bundle()).unwrap();
        // A device the relay does not know as alice's: refused, so that no
        // account can cut an identity off by calling it a device of its own.
        let (code, _) = revoke(&alice, &laptop, 1).unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        assert!(!state.store.is_device_revoked(&laptop.user_id()).unwrap());
        // Nor by listing a registered identity as one of its devices. The
        // list is taken: a device is listed while it still has a bundle of
        // its own, between registering and claiming the account (section
        // 14.6), and the relay cannot tell that apart from this. The
        // statement is what is refused, so the stranger keeps its account:
        // nothing is refused it on the strength of somebody else's list.
        let listing = alice
            .key_bundle()
            .with_devices(
                &alice,
                vec![
                    alice
                        .certify_device(&stranger.user_id(), "not mine", 1)
                        .unwrap(),
                ],
            )
            .unwrap();
        state
            .publish(&alice.user_id(), listing, None, here)
            .unwrap();
        let (code, _) = revoke(&alice, &stranger, 1).unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        assert!(!state.store.is_device_revoked(&stranger.user_id()).unwrap());
        assert_eq!(state.login_refusal(&stranger.user_id()), None);
        assert!(
            state
                .route(
                    silver_protocol::seal(
                        &alice,
                        &stranger.key_bundle(),
                        silver_protocol::Content::text("still here"),
                        0,
                    )
                    .unwrap()
                )
                .is_ok()
        );
        state.store.put_bundle(&alice.key_bundle()).unwrap();
        // The laptop claims alice. Alice's statement on someone else's
        // connection, someone else's statement, and a forged one are all
        // refused.
        let certificate = alice
            .certify_device(&laptop.user_id(), "laptop", 1)
            .unwrap();
        state
            .store
            .put_bundle(&laptop.key_bundle().as_device_of(certificate))
            .unwrap();
        let (code, _) = state
            .apply_device_revocation(
                &stranger.user_id(),
                alice.revoke_device(&laptop.user_id(), 2),
                here,
            )
            .unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        let (code, _) = revoke(&stranger, &laptop, 2).unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        let mut forged = alice.revoke_device(&laptop.user_id(), 2);
        forged.created_at_ms += 1;
        let (code, _) = state
            .apply_device_revocation(&alice.user_id(), forged, here)
            .unwrap_err();
        assert!(matches!(code, ErrorCode::BadSignature));
        assert!(!state.store.is_device_revoked(&laptop.user_id()).unwrap());
        // Alice's own is taken, and served for the account and the device.
        revoke(&alice, &laptop, 2).unwrap();
        assert!(state.is_revoked_device(&laptop.user_id()));
        assert_eq!(state.device_revocations(&alice.user_id()).len(), 1);
        assert_eq!(state.device_revocations(&laptop.user_id()).len(), 1);
        assert_eq!(state.device_revocations(&stranger.user_id()).len(), 0);
        // Said again: answered, and nothing doubled.
        let logged = state.store.log_len().unwrap();
        revoke(&alice, &laptop, 3).unwrap();
        assert_eq!(state.device_revocations(&alice.user_id()).len(), 1);
        assert_eq!(state.store.log_len().unwrap(), logged);
        // A device on the published list that never published a bundle of
        // its own (a link that did not finish) is alice's to revoke too.
        let phone = Identity::generate();
        let certificate = alice.certify_device(&phone.user_id(), "phone", 4).unwrap();
        state
            .store
            .put_bundle(
                &alice
                    .key_bundle()
                    .with_devices(&alice, vec![certificate.clone()])
                    .unwrap(),
            )
            .unwrap();
        revoke(&alice, &phone, 5).unwrap();
        assert!(state.store.is_device_revoked(&phone.user_id()).unwrap());
        assert_eq!(state.device_revocations(&alice.user_id()).len(), 2);
        // It binds nothing while the key claims nobody: whoever holds it
        // is refused neither a login nor a bundle of its own. It bites the
        // moment that bundle claims alice.
        assert!(!state.is_revoked_device(&phone.user_id()));
        assert_eq!(state.login_refusal(&phone.user_id()), None);
        // Presented properly, with the phone's own signature, so what
        // refuses it is the revocation and nothing else.
        let (code, _) = state
            .publish(
                &phone.user_id(),
                phone
                    .key_bundle()
                    .as_device_of(phone.countersign_device(&certificate).unwrap()),
                None,
                here,
            )
            .unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        state
            .publish(&phone.user_id(), phone.key_bundle(), None, here)
            .unwrap();
        // The operator can put a revocation right; the id is then refused
        // nothing, and can claim the account again.
        assert!(state.unrevoke_device(&laptop.user_id()).unwrap());
        assert!(!state.unrevoke_device(&laptop.user_id()).unwrap());
        assert_eq!(state.login_refusal(&laptop.user_id()), None);
        assert_eq!(state.device_revocations(&laptop.user_id()).len(), 0);
        assert_eq!(state.device_revocations(&alice.user_id()).len(), 1);
    }

    #[test]
    fn a_revoked_device_is_cut_off_for_good() {
        use silver_protocol::{Content, seal};
        let state = RelayState::new();
        let here = addr(6);
        let alice = Identity::generate();
        let laptop = Identity::generate();
        let certificate = alice
            .certify_device(&laptop.user_id(), "laptop", 1)
            .unwrap();
        state.store.put_bundle(&alice.key_bundle()).unwrap();
        state
            .publish(
                &laptop.user_id(),
                laptop
                    .key_bundle()
                    .as_device_of(laptop.countersign_device(&certificate).unwrap()),
                None,
                here,
            )
            .unwrap();
        assert_eq!(state.stats().devices, 1);
        let to_laptop =
            |text: &str| seal(&alice, &laptop.key_bundle(), Content::text(text), 0).unwrap();
        // Online, with mail waiting.
        let (tx, mut rx) = mpsc::channel(OUTBOUND_QUEUE);
        state.register(laptop.user_id(), tx);
        state.route(to_laptop("one")).unwrap();
        assert_eq!(state.queued_for(&laptop.user_id()), 1);
        assert!(matches!(
            rx.try_recv(),
            Ok(Outbound::Frame(frame)) if matches!(*frame, ServerFrame::Deliver { .. })
        ));

        state
            .apply_device_revocation(
                &alice.user_id(),
                alice.revoke_device(&laptop.user_id(), 2),
                here,
            )
            .unwrap();
        // Told why, then closed; the mailbox is gone.
        assert!(matches!(
            rx.try_recv(),
            Ok(Outbound::Frame(frame)) if matches!(*frame, ServerFrame::Error { code: ErrorCode::Forbidden, .. })
        ));
        assert!(matches!(rx.try_recv(), Ok(Outbound::Close(_))));
        assert!(state.online().get(&laptop.user_id()).is_none());
        assert_eq!(state.queued_for(&laptop.user_id()), 0);
        // No login, no publish, no mail, and not back on the list.
        assert_eq!(
            state.login_refusal(&laptop.user_id()),
            Some("this device has been revoked by its account")
        );
        let (code, _) = state
            .publish(&laptop.user_id(), laptop.key_bundle(), None, here)
            .unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        let (code, _) = state.route(to_laptop("two")).unwrap_err();
        assert!(matches!(code, ErrorCode::NotFound));
        let (code, _) = state
            .publish(
                &alice.user_id(),
                alice
                    .key_bundle()
                    .with_devices(&alice, vec![certificate])
                    .unwrap(),
                None,
                here,
            )
            .unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        // The bundle the log covers is still served, with the statement.
        assert!(state.bundle(&laptop.user_id()).is_some());
        assert_eq!(state.device_revocations(&laptop.user_id()).len(), 1);
        assert_eq!(state.stats().devices, 1);
        assert_eq!(state.stats().device_revocations, 1);
    }

    #[test]
    fn a_device_claim_needs_a_live_account_here() {
        let state = RelayState::new();
        let here = addr(7);
        let alice = Identity::generate();
        let laptop = Identity::generate();
        let certificate = alice
            .certify_device(&laptop.user_id(), "laptop", 1)
            .unwrap();
        let presented = laptop.countersign_device(&certificate).unwrap();
        let claim = || laptop.key_bundle().as_device_of(presented.clone());
        // An account the relay does not know.
        let (code, _) = state
            .publish(&laptop.user_id(), claim(), None, here)
            .unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        state.store.put_bundle(&alice.key_bundle()).unwrap();
        state
            .publish(&laptop.user_id(), claim(), None, here)
            .unwrap();
        assert_eq!(state.login_refusal(&laptop.user_id()), None);
        // The account dies: the device is told, and refused from then on.
        let (tx, mut rx) = mpsc::channel(OUTBOUND_QUEUE);
        state.register(laptop.user_id(), tx);
        state
            .store
            .put_bundle(
                &alice
                    .key_bundle()
                    .with_devices(&alice, vec![certificate.clone()])
                    .unwrap(),
            )
            .unwrap();
        state.apply_revocation(alice.revocation(2), here).unwrap();
        assert!(matches!(rx.try_recv(), Ok(Outbound::Frame(_))));
        assert!(matches!(rx.try_recv(), Ok(Outbound::Close(_))));
        assert_eq!(
            state.login_refusal(&laptop.user_id()),
            Some("this device's account has been revoked")
        );
        let (code, _) = state
            .publish(&laptop.user_id(), claim(), None, here)
            .unwrap_err();
        assert!(matches!(code, ErrorCode::Forbidden));
        // An identity that is no device is refused nothing.
        assert_eq!(state.login_refusal(&Identity::generate().user_id()), None);
    }

    #[test]
    fn device_bundles_ride_along_with_the_account() {
        use silver_protocol::{PrekeySecret, Prekeys};
        let state = RelayState::new();
        let alice = Identity::generate();
        let laptop = Identity::generate();
        let phone = Identity::generate();
        let ghost = Identity::generate();
        let certificates: Vec<_> = [&laptop, &phone, &ghost]
            .iter()
            .map(|d| alice.certify_device(&d.user_id(), "", 1).unwrap())
            .collect();
        // The laptop is linked and has a prekey on deposit; the phone
        // registered but never claimed the account; the ghost never came.
        let signed = PrekeySecret::generate(1, 0).signed_by(&laptop);
        let one_time = PrekeySecret::generate(2, 0).one_time();
        state
            .store
            .put_bundle(
                &laptop
                    .key_bundle_with(Prekeys::classical(signed, Vec::new()))
                    .as_device_of(certificates[0].clone()),
            )
            .unwrap();
        state
            .store
            .set_one_time_prekeys(&laptop.user_id(), &[one_time])
            .unwrap();
        state.store.put_bundle(&phone.key_bundle()).unwrap();
        let account = alice
            .key_bundle()
            .with_devices(&alice, certificates)
            .unwrap();
        state.store.put_bundle(&account).unwrap();

        let served = state.device_bundles(&alice.user_id(), Some(&account));
        assert_eq!(served.len(), 1, "the laptop alone");
        assert_eq!(served[0].user_id, laptop.user_id());
        assert_eq!(
            served[0].prekeys.as_ref().unwrap().one_time.len(),
            1,
            "a prekey popped as on its own lookup"
        );
        assert_eq!(state.one_time_prekeys_left(&laptop.user_id()), 0);
        assert!(state.device_bundles(&alice.user_id(), None).is_empty());
        // Revoked: no longer along.
        state
            .apply_device_revocation(
                &alice.user_id(),
                alice.revoke_device(&laptop.user_id(), 3),
                addr(8),
            )
            .unwrap();
        assert!(
            state
                .device_bundles(&alice.user_id(), Some(&account))
                .is_empty()
        );
    }

    #[test]
    fn lifecycle_statements_draw_on_the_address_registration_budget() {
        let state = RelayState::new();
        let here = addr(3);
        let alice = Identity::generate();
        state.store.put_bundle(&alice.key_bundle()).unwrap();
        for _ in 0..state.policy.registrations_per_hour {
            state.apply_revocation(alice.revocation(1), here).unwrap();
        }
        let (code, _) = state
            .apply_revocation(alice.revocation(1), here)
            .unwrap_err();
        assert!(matches!(code, ErrorCode::RateLimited));
        // Another address has its own budget.
        state
            .apply_revocation(alice.revocation(1), addr(4))
            .unwrap();
    }
}
