//! Durable relay state: published key bundles, one-time prekeys and
//! per-recipient mailboxes.
//!
//! Backed by an embedded [`redb`] database so an update or reboot loses
//! nothing. Every mailbox entry is `received_at_ms (8 bytes BE) || envelope
//! JSON`, kept until the recipient acknowledges it or it expires.

use std::collections::HashSet;
use std::path::Path;

use anyhow::Context;
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use silver_protocol::encoding::b64_array;
use silver_protocol::group::{GroupId, MAILBOX_PAST_EPOCHS, mailbox_hash, token_hash};
use silver_protocol::prekey::OneTimePrekey;
use silver_protocol::transparency::{EntryKind, Hash, LogEntry, LogHead, LogPosition, subject};
use silver_protocol::wire::KeyPackageDeposit;
use silver_protocol::{
    DeviceRevocation, DhPublic, Envelope, KeyBundle, Revocation, SignedPqPrekey, Succession,
    UserId, now_ms,
};
use subtle::ConstantTimeEq;

/// A deposit of one-time keys: `(owner, key id) -> encoded public key` for
/// keys not yet handed out.
type DepositTable = TableDefinition<'static, (&'static [u8], u32), &'static [u8]>;
/// `(owner, key id)` for keys handed out that the owner may still list on
/// its next publish; forgotten once the owner stops listing them.
type UsedTable = TableDefinition<'static, (&'static [u8], u32), ()>;

// The tables. A backup ([`crate::backup`]) walks every one of them, so a
// table added here is added there too.

/// `owner -> bundle JSON` (the signed prekeys included, one-time keys not).
pub(crate) const BUNDLES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("bundles");
/// One-time X25519 prekeys, the raw 32-byte public key each.
pub(crate) const ONE_TIME: DepositTable = TableDefinition::new("one_time_prekeys");
pub(crate) const ONE_TIME_USED: UsedTable = TableDefinition::new("one_time_used");
/// One-time ML-KEM keys (protocol v3), each stored as the JSON of its
/// signed form so it is handed out signature and all.
pub(crate) const PQ_ONE_TIME: DepositTable = TableDefinition::new("pq_one_time_prekeys");
pub(crate) const PQ_ONE_TIME_USED: UsedTable = TableDefinition::new("pq_one_time_used");
/// `(recipient, sequence) -> stored entry`; the sequence gives delivery order.
pub(crate) const MAILBOX: TableDefinition<(&[u8], u64), &[u8]> = TableDefinition::new("mailbox");
/// `envelope id -> (recipient, sequence)` so acknowledgements are O(log n).
pub(crate) const BY_ID: TableDefinition<&str, (&[u8], u64)> = TableDefinition::new("by_id");
/// `recipient -> (message count, total bytes)` for quota checks.
pub(crate) const USAGE: TableDefinition<&[u8], (u64, u64)> = TableDefinition::new("usage");
/// Counters and the schema version.
pub(crate) const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const NEXT_SEQ: &str = "next_seq";
/// `"address:<ip>"` or `"identity:<id>"` -> [`Ban`] JSON, set by the
/// administrator and enforced until removed.
pub(crate) const BANS: TableDefinition<&str, &[u8]> = TableDefinition::new("bans");
/// Settings the administrator changed while the relay ran, which win over
/// the command line at the next start: the invite token, for one.
pub(crate) const ADMIN: TableDefinition<&str, &str> = TableDefinition::new("admin");
/// `identity -> Revocation JSON`: a self-signed statement that the identity
/// is dead, served on lookups so contacts learn of it.
pub(crate) const REVOCATIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("revocations");
/// `old identity -> Succession JSON`: a cross-signed statement that the
/// identity moved to a new one, served on lookups of the old identity.
pub(crate) const SUCCESSIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("successions");
/// `index -> LogEntry JSON`: the transparency log, one entry per bundle
/// change or lifecycle statement, each hashing the one before
/// (`docs/PROTOCOL.md` section 11). Append-only; nothing removes from it.
pub(crate) const LOG: TableDefinition<u64, &[u8]> = TableDefinition::new("transparency_log");
/// `subject -> Latest JSON`: where each identity last appears in the log
/// and the leaf of its last logged bundle, so a republished, unchanged
/// bundle adds no entry.
pub(crate) const LOG_LATEST: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("transparency_latest");
/// `blob id -> BlobMeta JSON` for encrypted file chunks on deposit.
pub(crate) const BLOBS: TableDefinition<&str, &[u8]> = TableDefinition::new("blobs");
/// `(blob id, chunk index) -> ciphertext`.
pub(crate) const BLOB_CHUNKS: TableDefinition<(&str, u32), &[u8]> =
    TableDefinition::new("blob_chunks");
/// Bytes of chunks stored in total, for the storage cap.
const BLOB_BYTES: &str = "blob_bytes";
/// Bytes queued in every mailbox together, kept as a counter so the cap
/// costs nothing to check; seeded from `USAGE` the first time a store is
/// opened after 0.10.1.
const MAILBOX_BYTES: &str = "mailbox_bytes";
/// `(owner, deposit sequence) -> KeyPackageDeposit JSON`: key packages not
/// yet handed out, in the order they were deposited (`docs/PROTOCOL.md`
/// section 13). The relay never parses them.
pub(crate) const KEY_PACKAGES: TableDefinition<(&[u8], u64), &[u8]> =
    TableDefinition::new("key_packages");
/// `(owner, key package ref)` for packages handed out that the owner may
/// still list on its next deposit; forgotten once it stops listing them.
pub(crate) const KEY_PACKAGES_USED: TableDefinition<(&[u8], &[u8]), ()> =
    TableDefinition::new("key_packages_used");
/// `owner -> KeyPackageDeposit JSON`: the last-resort package, handed out
/// again and again once the deposit is empty.
pub(crate) const KEY_PACKAGE_LAST_RESORT: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("key_package_last_resort");
/// `group id -> GroupEntry JSON`: the epoch sequencer, one counter and one
/// token hash per group the relay knows nothing else about.
pub(crate) const GROUPS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("groups");
/// `device id -> DeviceRevocation JSON`: an account's signed statement
/// that the device is no longer its own (`docs/PROTOCOL.md` section 14),
/// served on lookups of the device and of the account, and kept for good
/// like an identity's revocation.
pub(crate) const DEVICE_REVOCATIONS: TableDefinition<&[u8], &[u8]> =
    TableDefinition::new("device_revocations");
/// `(account, device)` for every device revocation, so an account's lookup
/// finds the ones it issued without a walk of the table.
pub(crate) const DEVICE_REVOCATIONS_BY_ACCOUNT: TableDefinition<(&[u8], &[u8]), ()> =
    TableDefinition::new("device_revocations_by_account");
/// `address -> AddressEntry JSON`: the private mailbox addresses
/// (`docs/PROTOCOL.md` section 7.6), each with the public half of the key
/// that reads it. Nothing here names an identity, a client address or
/// another address; what is queued at one sits in `MAILBOX` under
/// [`address_mailbox`].
pub(crate) const ADDRESSES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("addresses");
/// `(group id, seq) -> epoch (8 BE) || received_at_ms (8 BE) || item`: the
/// group mailboxes (`docs/PROTOCOL.md` section 13.11), one sealed item per
/// post or commit, read by every member and so never removed on
/// acknowledgement. `seq` comes from the mailbox counter, so it rises
/// within a group and is never reused.
pub(crate) const GROUP_ITEMS: TableDefinition<(&[u8], u64), &[u8]> =
    TableDefinition::new("group_items");
/// `(group id, epoch) -> SHA-256 of the epoch's mailbox capability`, for
/// every epoch whose items the mailbox may still hold and the three
/// before the current one.
pub(crate) const GROUP_CAPS: TableDefinition<(&[u8], u64), &[u8]> =
    TableDefinition::new("group_caps");
/// `group id -> (items, bytes)` held in its mailbox, for its cap.
pub(crate) const GROUP_USAGE: TableDefinition<&[u8], (u64, u64)> =
    TableDefinition::new("group_usage");
/// Bytes held in every group mailbox together. Kept apart from
/// [`MAILBOX_BYTES`], which a relay from before the group mailbox would
/// never bring down again, and checked with it against the cap over every
/// mailbox.
const GROUP_ITEM_BYTES: &str = "group_item_bytes";
/// The next deposit sequence number for key packages.
const NEXT_KEY_PACKAGE: &str = "next_key_package";

/// The first byte of an address's key in `MAILBOX`, `BY_ID` and `USAGE`.
/// An identity's key there is its 32 id bytes and an address's is this
/// byte and its 32 bytes, so the two can never name the same mailbox,
/// whatever value an address is given.
pub const ADDRESS_MAILBOX_PREFIX: u8 = 1;

/// The key the mail queued at `address` is kept under.
pub fn address_mailbox(address: &UserId) -> [u8; 33] {
    let mut key = [ADDRESS_MAILBOX_PREFIX; 33];
    key[1..].copy_from_slice(address.as_bytes());
    key
}

/// Whether `key` is a mailbox key of either kind: an identity's 32 bytes,
/// or an address's 33.
fn is_mailbox_key(key: &[u8]) -> bool {
    key.len() == 32 || (key.len() == 33 && key[0] == ADDRESS_MAILBOX_PREFIX)
}

/// A private mailbox address as the relay keeps it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AddressEntry {
    /// The public half of the key that subscribes to and deletes it.
    pub key: UserId,
    pub created_at_ms: u64,
    /// The last send to it or subscription to it, to the hour; an address
    /// unused for the message lifetime is deleted with whatever it holds.
    pub used_at_ms: u64,
}

/// What `create_address` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressCreated {
    /// Created, or already there with the same key (a repeated create).
    Created,
    /// Taken: by an address with another key, or by an identity.
    Exists,
    /// The relay holds as many addresses as it will.
    Full,
}
/// Bundles that carry `device_of`: linked devices, counted for the
/// metrics as bundles come and go rather than by a walk at every scrape.
const DEVICES: &str = "devices";

/// The layout of the tables, stamped into the database. It moves when a
/// change needs more than opening a table that was not there before, with
/// a step in [`migrate`] to bring older databases along; a database
/// stamped with a higher version was written by a newer relay and is
/// refused rather than misread.
pub const SCHEMA_VERSION: u64 = 3;
pub(crate) const SCHEMA: &str = "schema";

/// The database was written by a newer relay than this one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchemaTooNew {
    pub found: u64,
    pub supported: u64,
}

impl std::fmt::Display for SchemaTooNew {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the database has schema version {}, newer than the {} this silver-relay {} knows; run the relay that wrote it, or restore a backup taken by this version",
            self.found,
            self.supported,
            env!("CARGO_PKG_VERSION")
        )
    }
}

impl std::error::Error for SchemaTooNew {}

/// One step of the schema, from `from` to `from + 1`. The caller has
/// opened, and so created, every table already; a version whose only
/// change is a new table has nothing left to do here.
pub(crate) fn migrate(txn: &redb::WriteTransaction, from: u64) -> anyhow::Result<()> {
    match from {
        // 0 is the unstamped layout of 0.6.0 and before; 1 added the bans
        // and admin tables.
        0 => Ok(()),
        // 2 added the transparency log. Every bundle and lifecycle statement
        // the relay already holds is logged now, in one entry each, so that
        // from here on nothing it serves is missing from the log. The
        // version moves so that an older relay, which would serve changes
        // without logging them, refuses this database instead.
        1 => seed_log(txn),
        // 3 added the key package deposit, the group sequencer and the
        // device revocation tables, which opening creates. The version
        // moves so that an older relay, which would leave deposits to go
        // stale, every group without a sequencer and every revoked device
        // alive, refuses this database instead of half-serving it.
        2 => Ok(()),
        other => anyhow::bail!("no migration from schema version {other}"),
    }
}

/// What storing a succession came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SuccessionStored {
    /// Stored and logged.
    New,
    /// The very same statement is held already.
    Held,
    /// A statement made at the same time or later is held.
    Older,
}

/// What storing a device revocation came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceRevocationStored {
    /// Stored and logged.
    New,
    /// The account had already revoked the device; nothing was written.
    Held,
    /// Another account's statement about the device is held, and this one
    /// may not take its place; nothing was written.
    Taken,
    /// The account has issued as many as it may; nothing was written.
    Full,
}

/// Log everything already stored: bundles first, in key order, then
/// revocations and successions. A database that already has a log (a
/// backup taken with one but stamped older, say) is left alone: seeding
/// it again would enter every statement twice.
fn seed_log(txn: &redb::WriteTransaction) -> anyhow::Result<()> {
    if head_in(&txn.open_table(LOG)?)?.index > 0 {
        return Ok(());
    }
    let at_ms = now_ms();
    let bundles: Vec<KeyBundle> = txn
        .open_table(BUNDLES)?
        .iter()?
        .map(|item| Ok(serde_json::from_slice(item?.1.value())?))
        .collect::<anyhow::Result<_>>()?;
    for bundle in &bundles {
        log_bundle_in(txn, bundle, at_ms)?;
    }
    let revocations: Vec<Revocation> = txn
        .open_table(REVOCATIONS)?
        .iter()?
        .map(|item| Ok(serde_json::from_slice(item?.1.value())?))
        .collect::<anyhow::Result<_>>()?;
    for revocation in &revocations {
        append_log(
            txn,
            subject(&revocation.identity),
            EntryKind::Revocation,
            revocation.transparency_leaf(),
            at_ms,
        )?;
    }
    let successions: Vec<Succession> = txn
        .open_table(SUCCESSIONS)?
        .iter()?
        .map(|item| Ok(serde_json::from_slice(item?.1.value())?))
        .collect::<anyhow::Result<_>>()?;
    for succession in &successions {
        append_log(
            txn,
            subject(&succession.old),
            EntryKind::Succession,
            succession.transparency_leaf(),
            at_ms,
        )?;
    }
    Ok(())
}

/// Where an identity last appears in the log, and the leaf of its last
/// logged bundle (which a later statement entry does not replace).
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Latest {
    position: LogPosition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_leaf: Option<Hash>,
}

fn read_latest(txn: &redb::WriteTransaction, subject: &Hash) -> anyhow::Result<Option<Latest>> {
    Ok(match txn.open_table(LOG_LATEST)?.get(subject.as_slice())? {
        Some(guard) => Some(serde_json::from_slice(guard.value())?),
        None => None,
    })
}

fn head_in<T: ReadableTable<u64, &'static [u8]>>(log: &T) -> anyhow::Result<LogHead> {
    Ok(match log.last()? {
        Some((_, guard)) => serde_json::from_slice::<LogEntry>(guard.value())?.head(),
        None => LogHead::EMPTY,
    })
}

/// Append one entry after the current head and note it as the subject's
/// latest. For a bundle the leaf is also kept as the subject's last
/// bundle leaf.
fn append_log(
    txn: &redb::WriteTransaction,
    subject: Hash,
    kind: EntryKind,
    leaf: Hash,
    at_ms: u64,
) -> anyhow::Result<LogEntry> {
    let mut log = txn.open_table(LOG)?;
    let head = head_in(&log)?;
    let entry = LogEntry::after(&head, subject, kind, leaf, at_ms);
    log.insert(entry.index, serde_json::to_vec(&entry)?.as_slice())?;
    let previous = read_latest(txn, &subject)?.unwrap_or_default();
    let latest = Latest {
        position: LogPosition {
            index: entry.index,
            leaf,
        },
        bundle_leaf: match kind {
            EntryKind::Bundle => Some(leaf),
            _ => previous.bundle_leaf,
        },
    };
    txn.open_table(LOG_LATEST)?
        .insert(subject.as_slice(), serde_json::to_vec(&latest)?.as_slice())?;
    Ok(entry)
}

/// Log `bundle` unless its leaf is the one already logged for its owner.
fn log_bundle_in(
    txn: &redb::WriteTransaction,
    bundle: &KeyBundle,
    at_ms: u64,
) -> anyhow::Result<Option<LogEntry>> {
    let subject = subject(&bundle.user_id);
    let leaf = bundle.transparency_leaf();
    if read_latest(txn, &subject)?.and_then(|l| l.bundle_leaf) == Some(leaf) {
        return Ok(None);
    }
    append_log(txn, subject, EntryKind::Bundle, leaf, at_ms).map(Some)
}

/// Limits applied to each recipient's mailbox.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Messages one mailbox holds; 0 for no cap.
    pub max_messages: u64,
    /// Bytes one mailbox holds; 0 for no cap.
    pub max_bytes: u64,
    /// Bytes the relay will hold in every mailbox together; 0 for no cap.
    /// Without it a stranger could queue envelopes for made-up recipients
    /// until the disk was full, since nobody is there to acknowledge them
    /// and they only expire after the message lifetime.
    pub max_total_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_messages: 1000,
            max_bytes: 32 * 1024 * 1024,
            max_total_bytes: 4 * 1024 * 1024 * 1024,
        }
    }
}

/// Outcome of storing an envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Enqueue {
    Stored,
    /// An envelope with this id is already queued; nothing changed.
    Duplicate,
    MailboxFull,
    /// The relay holds as much queued mail as it will.
    StorageFull,
    /// The address it was sent to does not exist (any longer).
    NoAddress,
}

/// A ban on an address or an identity, as the administrator set it.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Ban {
    pub since_ms: u64,
    #[serde(default)]
    pub note: String,
}

/// What [`Store::remove_user`] deleted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Removed {
    pub had_bundle: bool,
    pub messages: u64,
    pub bytes: u64,
    pub prekeys: u64,
    /// Key packages on deposit, the last-resort one included.
    #[serde(default)]
    pub key_packages: u64,
}

/// Aggregate numbers for logs and health output.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Stats {
    pub bundles: u64,
    pub mailboxes: u64,
    pub messages: u64,
    pub bytes: u64,
    pub blobs: u64,
    pub blob_bytes: u64,
    /// Key packages on deposit, last-resort ones not counted.
    #[serde(default)]
    pub key_packages: u64,
    /// Groups with a live sequencer entry.
    #[serde(default)]
    pub groups: u64,
    /// Sequencer entries retired for sitting still, kept as headstones so
    /// the group ids cannot be taken over while the grace period runs.
    #[serde(default)]
    pub retired_groups: u64,
    /// Linked devices: bundles that carry a device certificate.
    #[serde(default)]
    pub devices: u64,
    /// Device revocations held, which nothing removes.
    #[serde(default)]
    pub device_revocations: u64,
    /// Private mailbox addresses (`docs/PROTOCOL.md` section 7.6).
    #[serde(default)]
    pub addresses: u64,
    /// Group mailboxes holding anything, the items in them, and their
    /// bytes (`docs/PROTOCOL.md` section 13.11).
    #[serde(default)]
    pub group_mailboxes: u64,
    #[serde(default)]
    pub group_items: u64,
    #[serde(default)]
    pub group_item_bytes: u64,
}

/// What one pass over the group sequencer's entries changed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GroupSweep {
    /// Live entries that had sat still long enough to be retired.
    pub retired: usize,
    /// Headstones past their grace period, dropped; their ids are free.
    pub dropped: usize,
}

/// What a group mailbox says to a post.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posted {
    /// In the mailbox at this position.
    Stored(u64),
    /// The group has no live sequencer entry.
    NoEntry,
    /// No capability is held for that epoch.
    NoCap,
    /// The capability is not the epoch's.
    Forbidden,
    /// Not an epoch a post is taken for; the entry stands here.
    Stale(u64),
    /// The relay holds as much queued mail as it will.
    StorageFull,
}

/// Whether a capability opens a group's mailbox at an epoch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapCheck {
    /// It does; the sequencer entry stands at this epoch.
    Opens(u64),
    NoEntry,
    NoCap,
    Forbidden,
}

/// One page of a group mailbox for a reader of some epoch.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ItemsPage {
    /// `(seq, epoch, item)` in mailbox order.
    pub items: Vec<(u64, u64, Vec<u8>)>,
    /// The last position looked at and either handed out or passed over
    /// as too old for the reader: where the next page starts after.
    pub through: Option<u64>,
    /// The page stopped at an item from a later epoch than the reader's.
    pub blocked: bool,
    /// The page stopped at its size, with more after it.
    pub full: bool,
}

/// What the epoch sequencer says to a create or a commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sequenced {
    /// Accepted; the entry now stands at this epoch.
    Stands(u64),
    /// A commit named an epoch the entry is not at; it stands here.
    Stale(u64),
    /// A create for an entry that exists with other values; it stands here.
    Exists(u64),
    /// A commit for a group with no entry.
    NotFound,
    /// The token does not hash to what the entry holds.
    Forbidden,
}

/// One group's sequencer entry.
#[derive(serde::Serialize, serde::Deserialize)]
struct GroupEntry {
    epoch: u64,
    /// The hash of the token that moves the group on.
    #[serde(with = "b64_array")]
    next: [u8; 32],
    created_at_ms: u64,
    updated_at_ms: u64,
    /// When the entry was retired for sitting still: it is a headstone
    /// from then on, keeping the epoch and the token hash it died at and
    /// nothing else. A member can raise it — by re-creating it at exactly
    /// those values, or by committing from that epoch, neither of which
    /// anyone outside the group at that epoch can do — and a headstone
    /// nobody raises is dropped once the grace period is up, after which
    /// the id is free again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retired_at_ms: Option<u64>,
}

/// Caps on encrypted file storage.
#[derive(Clone, Copy, Debug)]
pub struct BlobLimits {
    /// Largest blob, in bytes of ciphertext.
    pub max_blob_bytes: u64,
    /// Ciphertext bytes the relay keeps in total.
    pub max_total_bytes: u64,
}

impl Default for BlobLimits {
    fn default() -> Self {
        Self {
            max_blob_bytes: 16 * 1024 * 1024 + 256 * 16,
            max_total_bytes: 1024 * 1024 * 1024,
        }
    }
}

/// What the relay knows about a blob.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BlobMeta {
    pub total: u32,
    pub received: u32,
    pub bytes: u64,
    pub created_at_ms: u64,
}

impl BlobMeta {
    pub fn is_complete(&self) -> bool {
        self.received == self.total
    }
}

/// Outcome of storing a chunk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobPut {
    Stored {
        complete: bool,
    },
    /// This chunk is already there; nothing changed.
    Duplicate,
    /// `total` or `index` do not fit the blob as first announced.
    Mismatch,
    /// The blob would exceed the per-blob cap.
    TooLarge,
    /// The relay's blob storage is full.
    StorageFull,
}

pub struct Store {
    pub(crate) db: Database,
}

impl Store {
    /// Open (or create) the database file at `path`. The directory and the
    /// file are readable by the relay's user only: the database holds every
    /// mailbox and every key bundle.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            // Only a directory the relay makes is made private, and it is
            // made so as it is made rather than after. A path the operator
            // pointed at something that already exists is theirs: `--data-dir
            // .` should not chmod the working directory.
            Self::private_dir(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        Self::private_db_file(path).with_context(|| format!("opening {}", path.display()))?;
        let db = Database::create(path).with_context(|| format!("opening {}", path.display()))?;
        Self::init(db)
    }

    /// Make `dir` and any parents it lacks, private from the moment they
    /// exist on Unix.
    fn private_dir(dir: &Path) -> std::io::Result<()> {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(dir)
    }

    /// See that the database file at `path` is a regular file only its
    /// owner can read, making it so if it is new.
    ///
    /// A new file is made with `O_EXCL` and mode 0600, rather than made by
    /// the database engine and narrowed after: in between, anyone could
    /// have opened it, and an open file stays readable whatever its mode
    /// becomes. A link where the file should be is refused, so the relay
    /// never writes its database through one, and an existing file whose
    /// mode cannot be narrowed is an error, not a warning nobody reads.
    fn private_db_file(path: &Path) -> anyhow::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(path) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.into()),
        }
        let metadata = std::fs::symlink_metadata(path)?;
        anyhow::ensure!(
            metadata.file_type().is_file(),
            "{} is not a regular file; the relay will not keep its database through a link",
            path.display()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                    .context("making the database private to its owner")?;
            }
        }
        Ok(())
    }

    /// A database that lives only in memory, for tests and `--ephemeral`.
    pub fn in_memory() -> anyhow::Result<Self> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        Self::init(db)
    }

    /// Create the tables that are missing, bring an older layout up to
    /// [`SCHEMA_VERSION`] and stamp it, or refuse a newer one. All in one
    /// transaction: a refused database is left exactly as it was.
    fn init(db: Database) -> anyhow::Result<Self> {
        let txn = db.begin_write()?;
        // A database with no tables at all is new. One with tables but no
        // version was written before 0.7.0, when the layout was not
        // stamped: that is version 0.
        let fresh = txn.list_tables()?.next().is_none();
        Self::open_tables(&txn)?;
        let stamped = txn.open_table(META)?.get(SCHEMA)?.map(|g| g.value());
        let from = match stamped {
            Some(found) if found > SCHEMA_VERSION => {
                return Err(SchemaTooNew {
                    found,
                    supported: SCHEMA_VERSION,
                }
                .into());
            }
            Some(found) => found,
            None if fresh => SCHEMA_VERSION,
            None => 0,
        };
        for version in from..SCHEMA_VERSION {
            migrate(&txn, version)?;
        }
        if stamped != Some(SCHEMA_VERSION) {
            txn.open_table(META)?.insert(SCHEMA, SCHEMA_VERSION)?;
        }
        // The mailbox total is a counter kept as mail comes and goes. A
        // database written before there was one is counted up here, once;
        // no layout changes, so this is not a migration.
        if txn.open_table(META)?.get(MAILBOX_BYTES)?.is_none() {
            let mut held = 0u64;
            for item in txn.open_table(USAGE)?.iter()? {
                held += item?.1.value().1;
            }
            txn.open_table(META)?.insert(MAILBOX_BYTES, held)?;
        }
        txn.commit()?;
        if from < SCHEMA_VERSION {
            tracing::info!("database schema brought from version {from} to {SCHEMA_VERSION}");
        }
        Ok(Self { db })
    }

    /// Open every table, which creates the ones not there yet.
    pub(crate) fn open_tables(txn: &redb::WriteTransaction) -> anyhow::Result<()> {
        txn.open_table(BUNDLES)?;
        txn.open_table(ONE_TIME)?;
        txn.open_table(ONE_TIME_USED)?;
        txn.open_table(PQ_ONE_TIME)?;
        txn.open_table(PQ_ONE_TIME_USED)?;
        txn.open_table(MAILBOX)?;
        txn.open_table(BY_ID)?;
        txn.open_table(USAGE)?;
        txn.open_table(META)?;
        txn.open_table(BLOBS)?;
        txn.open_table(BLOB_CHUNKS)?;
        txn.open_table(BANS)?;
        txn.open_table(ADMIN)?;
        txn.open_table(REVOCATIONS)?;
        txn.open_table(SUCCESSIONS)?;
        txn.open_table(LOG)?;
        txn.open_table(LOG_LATEST)?;
        txn.open_table(KEY_PACKAGES)?;
        txn.open_table(KEY_PACKAGES_USED)?;
        txn.open_table(KEY_PACKAGE_LAST_RESORT)?;
        txn.open_table(GROUPS)?;
        txn.open_table(DEVICE_REVOCATIONS)?;
        txn.open_table(DEVICE_REVOCATIONS_BY_ACCOUNT)?;
        txn.open_table(ADDRESSES)?;
        txn.open_table(GROUP_ITEMS)?;
        txn.open_table(GROUP_CAPS)?;
        txn.open_table(GROUP_USAGE)?;
        Ok(())
    }

    /// The layout the database is stamped with.
    pub fn schema_version(&self) -> anyhow::Result<u64> {
        let txn = self.db.begin_read()?;
        Ok(txn
            .open_table(META)?
            .get(SCHEMA)?
            .map(|g| g.value())
            .unwrap_or(0))
    }

    /// Pretend the database was written by another relay: `None` for one
    /// from before the layout was stamped.
    #[cfg(test)]
    pub(crate) fn stamp_schema(&self, version: Option<u64>) -> anyhow::Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut meta = txn.open_table(META)?;
            match version {
                Some(v) => {
                    meta.insert(SCHEMA, v)?;
                }
                None => {
                    meta.remove(SCHEMA)?;
                }
            }
        }
        txn.commit()?;
        Ok(())
    }

    // --- administration --------------------------------------------------------

    /// Every identity with a bundle.
    pub fn users(&self) -> anyhow::Result<Vec<UserId>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(BUNDLES)?;
        let mut users = Vec::new();
        for item in table.iter()? {
            let (key, _) = item?;
            let bytes: [u8; 32] = key
                .value()
                .try_into()
                .context("a bundle key that is not a user id")?;
            users.push(UserId::from_bytes(bytes)?);
        }
        Ok(users)
    }

    /// Queued envelopes and their bytes for `user`.
    pub fn usage(&self, user: &UserId) -> anyhow::Result<(u64, u64)> {
        let txn = self.db.begin_read()?;
        Ok(txn
            .open_table(USAGE)?
            .get(user.as_bytes().as_slice())?
            .map(|guard| guard.value())
            .unwrap_or((0, 0)))
    }

    /// Delete everything kept for `user`: the bundle, prekeys of both
    /// kinds, the mailbox. Blobs belong to nobody and expire on their own.
    pub fn remove_user(&self, user: &UserId) -> anyhow::Result<Removed> {
        let key = user.as_bytes().as_slice();
        let txn = self.db.begin_write()?;
        let mut removed = Removed::default();
        {
            let mut bundles = txn.open_table(BUNDLES)?;
            let was_device = bundles
                .get(key)?
                .map(|g| serde_json::from_slice::<KeyBundle>(g.value()))
                .transpose()?
                .is_some_and(|b| b.device_of.is_some());
            removed.had_bundle = bundles.remove(key)?.is_some();
            drop(bundles);
            if was_device {
                adjust_count(&mut txn.open_table(META)?, DEVICES, -1)?;
            }
            remove_user_data(&txn, key, &mut removed)?;
        }
        txn.commit()?;
        Ok(removed)
    }

    /// Delete everything kept for `user` but the bundle: the mailbox and
    /// the deposits of prekeys and key packages. What a device loses when
    /// its account revokes it; its bundle stays, as a revoked identity's
    /// does, so a lookup still answers with the bundle the log covers.
    pub fn cut_off(&self, user: &UserId) -> anyhow::Result<Removed> {
        let txn = self.db.begin_write()?;
        let mut removed = Removed::default();
        remove_user_data(&txn, user.as_bytes().as_slice(), &mut removed)?;
        txn.commit()?;
        Ok(removed)
    }

    pub fn set_ban(&self, key: &str, ban: &Ban) -> anyhow::Result<()> {
        let bytes = serde_json::to_vec(ban)?;
        let txn = self.db.begin_write()?;
        txn.open_table(BANS)?.insert(key, bytes.as_slice())?;
        txn.commit()?;
        Ok(())
    }

    /// Whether there was one.
    pub fn remove_ban(&self, key: &str) -> anyhow::Result<bool> {
        let txn = self.db.begin_write()?;
        let was = txn.open_table(BANS)?.remove(key)?.is_some();
        txn.commit()?;
        Ok(was)
    }

    pub fn bans(&self) -> anyhow::Result<Vec<(String, Ban)>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(BANS)?;
        let mut bans = Vec::new();
        for item in table.iter()? {
            let (key, value) = item?;
            bans.push((
                key.value().to_owned(),
                serde_json::from_slice(value.value())?,
            ));
        }
        Ok(bans)
    }

    // --- identity lifecycle ----------------------------------------------------

    /// Record a self-signed revocation for its identity, logging it in the
    /// same transaction; `false`, and nothing written, when the identity
    /// is revoked already. The first statement stands.
    pub fn set_revocation(&self, revocation: &Revocation) -> anyhow::Result<bool> {
        let bytes = serde_json::to_vec(revocation)?;
        let key = revocation.identity.as_bytes().as_slice();
        if self.is_revoked(&revocation.identity)? {
            return Ok(false);
        }
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(REVOCATIONS)?;
            if table.get(key)?.is_some() {
                return Ok(false);
            }
            table.insert(key, bytes.as_slice())?;
        }
        append_log(
            &txn,
            subject(&revocation.identity),
            EntryKind::Revocation,
            revocation.transparency_leaf(),
            now_ms(),
        )?;
        txn.commit()?;
        Ok(true)
    }

    pub fn revocation(&self, user: &UserId) -> anyhow::Result<Option<Revocation>> {
        let txn = self.db.begin_read()?;
        match txn
            .open_table(REVOCATIONS)?
            .get(user.as_bytes().as_slice())?
        {
            Some(guard) => Ok(Some(serde_json::from_slice(guard.value())?)),
            None => Ok(None),
        }
    }

    /// Whether the identity has been revoked.
    pub fn is_revoked(&self, user: &UserId) -> anyhow::Result<bool> {
        let txn = self.db.begin_read()?;
        Ok(txn
            .open_table(REVOCATIONS)?
            .get(user.as_bytes().as_slice())?
            .is_some())
    }

    /// Record a cross-signed succession, keyed by the old identity, logging
    /// it in the same transaction. The same statement again changes
    /// nothing, and one made before the one held is refused, so that a
    /// copy of an earlier handover cannot take a later one back; nothing
    /// is written or logged in either case.
    pub fn set_succession(&self, succession: &Succession) -> anyhow::Result<SuccessionStored> {
        let bytes = serde_json::to_vec(succession)?;
        let key = succession.old.as_bytes().as_slice();
        let judge = |held: Option<Succession>| match held {
            Some(held) if held == *succession => Some(SuccessionStored::Held),
            Some(held) if held.created_at_ms >= succession.created_at_ms => {
                Some(SuccessionStored::Older)
            }
            _ => None,
        };
        if let Some(outcome) = judge(self.succession(&succession.old)?) {
            return Ok(outcome);
        }
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(SUCCESSIONS)?;
            let held = table
                .get(key)?
                .map(|g| serde_json::from_slice(g.value()))
                .transpose()?;
            if let Some(outcome) = judge(held) {
                return Ok(outcome);
            }
            table.insert(key, bytes.as_slice())?;
        }
        append_log(
            &txn,
            subject(&succession.old),
            EntryKind::Succession,
            succession.transparency_leaf(),
            now_ms(),
        )?;
        txn.commit()?;
        Ok(SuccessionStored::New)
    }

    pub fn succession(&self, user: &UserId) -> anyhow::Result<Option<Succession>> {
        let txn = self.db.begin_read()?;
        match txn
            .open_table(SUCCESSIONS)?
            .get(user.as_bytes().as_slice())?
        {
            Some(guard) => Ok(Some(serde_json::from_slice(guard.value())?)),
            None => Ok(None),
        }
    }

    // --- devices ---------------------------------------------------------------

    /// Record an account's revocation of one of its devices, keyed by the
    /// device, indexed by the account, and logged in the same transaction
    /// as a revocation entry whose subject is the device.
    ///
    /// A device holds one statement. One from the same account already
    /// held stays as it was, whatever the new one says. One from another
    /// account is replaced only when `replace` says so -- the caller has
    /// seen that the device claims the new statement's account, so the
    /// held one binds nothing -- and otherwise stays. An account that has
    /// issued `max_per_account` statements gets no more. Nothing is
    /// written or logged unless the outcome is [`DeviceRevocationStored::New`].
    pub fn set_device_revocation(
        &self,
        revocation: &DeviceRevocation,
        replace: bool,
        max_per_account: usize,
    ) -> anyhow::Result<DeviceRevocationStored> {
        let bytes = serde_json::to_vec(revocation)?;
        let device = revocation.device.as_bytes().as_slice();
        let account = revocation.account.as_bytes().as_slice();
        let txn = self.db.begin_write()?;
        let outcome = {
            let mut table = txn.open_table(DEVICE_REVOCATIONS)?;
            let mut index = txn.open_table(DEVICE_REVOCATIONS_BY_ACCOUNT)?;
            let held: Option<DeviceRevocation> = table
                .get(device)?
                .map(|g| serde_json::from_slice(g.value()))
                .transpose()
                .context("stored device revocation is unreadable")?;
            match held {
                Some(held) if held.account == revocation.account => DeviceRevocationStored::Held,
                Some(_) if !replace => DeviceRevocationStored::Taken,
                _ if index
                    .range((account, REF_LOW)..=(account, REF_HIGH))?
                    .take(max_per_account)
                    .count()
                    >= max_per_account =>
                {
                    DeviceRevocationStored::Full
                }
                held => {
                    if let Some(held) = held {
                        index.remove((held.account.as_bytes().as_slice(), device))?;
                    }
                    table.insert(device, bytes.as_slice())?;
                    index.insert((account, device), ())?;
                    DeviceRevocationStored::New
                }
            }
        };
        if outcome == DeviceRevocationStored::New {
            append_log(
                &txn,
                subject(&revocation.device),
                EntryKind::Revocation,
                revocation.transparency_leaf(),
                now_ms(),
            )?;
        }
        txn.commit()?;
        Ok(outcome)
    }

    /// The revocation held for `device`, whichever account issued it.
    pub fn device_revocation(&self, device: &UserId) -> anyhow::Result<Option<DeviceRevocation>> {
        let txn = self.db.begin_read()?;
        match txn
            .open_table(DEVICE_REVOCATIONS)?
            .get(device.as_bytes().as_slice())?
        {
            Some(guard) => Ok(Some(serde_json::from_slice(guard.value())?)),
            None => Ok(None),
        }
    }

    /// Whether `device` has been revoked by its account.
    pub fn is_device_revoked(&self, device: &UserId) -> anyhow::Result<bool> {
        let txn = self.db.begin_read()?;
        Ok(txn
            .open_table(DEVICE_REVOCATIONS)?
            .get(device.as_bytes().as_slice())?
            .is_some())
    }

    /// Drop the revocation held for `device`, so nothing is refused on its
    /// strength any more; `true` when there was one. The log entry stays,
    /// as an append-only log's entries do: a client compares it with the
    /// statement served beside the bundle, and there is none after this.
    pub fn remove_device_revocation(&self, device: &UserId) -> anyhow::Result<bool> {
        let key = device.as_bytes();
        let txn = self.db.begin_write()?;
        let removed = {
            let mut table = txn.open_table(DEVICE_REVOCATIONS)?;
            match table.remove(key.as_slice())? {
                Some(guard) => {
                    let revocation: DeviceRevocation = serde_json::from_slice(guard.value())?;
                    txn.open_table(DEVICE_REVOCATIONS_BY_ACCOUNT)?
                        .remove((revocation.account.as_bytes().as_slice(), key.as_slice()))?;
                    true
                }
                None => false,
            }
        };
        txn.commit()?;
        Ok(removed)
    }

    /// Every device revocation `account` issued, in device id order.
    pub fn device_revocations_by(&self, account: &UserId) -> anyhow::Result<Vec<DeviceRevocation>> {
        let account = account.as_bytes().as_slice();
        let txn = self.db.begin_read()?;
        let index = txn.open_table(DEVICE_REVOCATIONS_BY_ACCOUNT)?;
        let table = txn.open_table(DEVICE_REVOCATIONS)?;
        let mut out = Vec::new();
        for item in index.range((account, REF_LOW)..=(account, REF_HIGH))? {
            let (key, _) = item?;
            if let Some(guard) = table.get(key.value().1)? {
                out.push(serde_json::from_slice(guard.value())?);
            }
        }
        Ok(out)
    }

    pub fn admin_setting(&self, key: &str) -> anyhow::Result<Option<String>> {
        let txn = self.db.begin_read()?;
        Ok(txn
            .open_table(ADMIN)?
            .get(key)?
            .map(|guard| guard.value().to_owned()))
    }

    /// `None` removes the setting.
    pub fn set_admin_setting(&self, key: &str, value: Option<&str>) -> anyhow::Result<()> {
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(ADMIN)?;
            match value {
                Some(value) => {
                    table.insert(key, value)?;
                }
                None => {
                    table.remove(key)?;
                }
            }
        }
        txn.commit()?;
        Ok(())
    }
}

/// Note `address` as used at `now_ms`; `false` when there is no such
/// address.
fn touch_address(
    txn: &redb::WriteTransaction,
    address: &UserId,
    now_ms: u64,
) -> anyhow::Result<bool> {
    let mut table = txn.open_table(ADDRESSES)?;
    let id = address.as_bytes().as_slice();
    let Some(mut entry) = table
        .get(id)?
        .map(|g| serde_json::from_slice::<AddressEntry>(g.value()))
        .transpose()
        .context("stored address is unreadable")?
    else {
        return Ok(false);
    };
    // Written down to the hour: an address in steady use is not rewritten
    // on every message for nothing, and its lifetime is counted in days.
    if now_ms.saturating_sub(entry.used_at_ms) >= ADDRESS_TOUCH_MS {
        entry.used_at_ms = now_ms;
        table.insert(id, serde_json::to_vec(&entry)?.as_slice())?;
    }
    Ok(true)
}

/// How stale an address's last use may be before using it writes the new
/// time down.
const ADDRESS_TOUCH_MS: u64 = 60 * 60 * 1000;

/// Delete `address` and its mail inside `txn`; how many envelopes went,
/// or `None` when it was not there.
fn delete_address_in(
    txn: &redb::WriteTransaction,
    address: &UserId,
) -> anyhow::Result<Option<u64>> {
    if txn
        .open_table(ADDRESSES)?
        .remove(address.as_bytes().as_slice())?
        .is_none()
    {
        return Ok(None);
    }
    let mut removed = Removed::default();
    remove_user_data(txn, &address_mailbox(address), &mut removed)?;
    Ok(Some(removed.messages))
}

/// Everything kept for `key` but its bundle: the mailbox, the prekey
/// deposits of both kinds, the key packages; counted into `removed`.
fn remove_user_data(
    txn: &redb::WriteTransaction,
    key: &[u8],
    removed: &mut Removed,
) -> anyhow::Result<()> {
    let mut mailbox = txn.open_table(MAILBOX)?;
    let mut by_id = txn.open_table(BY_ID)?;
    let entries = mailbox
        .range((key, 0u64)..=(key, u64::MAX))?
        .map(|item| {
            let (k, v) = item?;
            let (_, envelope) = decode_entry(v.value())?;
            Ok((k.value().1, envelope.id, v.value().len() as u64))
        })
        .collect::<anyhow::Result<Vec<(u64, String, u64)>>>()?;
    let mut freed = 0;
    for (seq, id, size) in entries {
        mailbox.remove((key, seq))?;
        by_id.remove(id.as_str())?;
        removed.messages += 1;
        removed.bytes += size;
        freed += size;
    }
    take_from(&mut txn.open_table(META)?, MAILBOX_BYTES, freed)?;
    txn.open_table(USAGE)?.remove(key)?;
    for (deposit, used) in [(ONE_TIME, ONE_TIME_USED), (PQ_ONE_TIME, PQ_ONE_TIME_USED)] {
        let mut table = txn.open_table(deposit)?;
        let ids = table
            .range((key, 0u32)..=(key, u32::MAX))?
            .map(|item| item.map(|(k, _)| k.value().1))
            .collect::<Result<Vec<u32>, _>>()?;
        for id in ids {
            table.remove((key, id))?;
            removed.prekeys += 1;
        }
        let mut table = txn.open_table(used)?;
        let ids = table
            .range((key, 0u32)..=(key, u32::MAX))?
            .map(|item| item.map(|(k, _)| k.value().1))
            .collect::<Result<Vec<u32>, _>>()?;
        for id in ids {
            table.remove((key, id))?;
        }
    }
    let mut packages = txn.open_table(KEY_PACKAGES)?;
    let seqs = packages
        .range((key, 0u64)..=(key, u64::MAX))?
        .map(|item| item.map(|(k, _)| k.value().1))
        .collect::<Result<Vec<u64>, _>>()?;
    for seq in seqs {
        packages.remove((key, seq))?;
        removed.key_packages += 1;
    }
    let mut used = txn.open_table(KEY_PACKAGES_USED)?;
    let refs = used
        .range((key, REF_LOW)..=(key, REF_HIGH))?
        .map(|item| item.map(|(k, _)| k.value().1.to_vec()))
        .collect::<Result<Vec<Vec<u8>>, _>>()?;
    for r in refs {
        used.remove((key, r.as_slice()))?;
    }
    if txn
        .open_table(KEY_PACKAGE_LAST_RESORT)?
        .remove(key)?
        .is_some()
    {
        removed.key_packages += 1;
    }
    Ok(())
}

/// What one stored chunk costs at least, whatever it holds: a row of
/// its own in two tables. Shared with the per-address upload budget.
pub const CHUNK_OVERHEAD_BYTES: u64 = 1024;

impl Store {
    // --- blobs ---------------------------------------------------------------

    /// Store one chunk of a blob, creating the blob on its first chunk.
    pub fn put_blob_chunk(
        &self,
        blob: &str,
        index: u32,
        total: u32,
        data: &[u8],
        now_ms: u64,
        limits: BlobLimits,
    ) -> anyhow::Result<BlobPut> {
        // What the chunk costs the store: its bytes, or the price of a row
        // for a tiny one. Counted at its payload alone, a zero-byte chunk
        // added a row that no cap and no metric ever saw.
        let charge = (data.len() as u64).max(CHUNK_OVERHEAD_BYTES);
        // A chunk that will be refused is refused on a read: a write
        // transaction commits durably whether or not it changed anything,
        // so refused chunks were a cheap way to queue up disk syncs.
        {
            let txn = self.db.begin_read()?;
            let blobs = txn.open_table(BLOBS)?;
            if let Some(guard) = blobs.get(blob)? {
                let meta: BlobMeta = serde_json::from_slice(guard.value())?;
                if meta.total != total || index >= total {
                    return Ok(BlobPut::Mismatch);
                }
                if txn.open_table(BLOB_CHUNKS)?.get((blob, index))?.is_some() {
                    return Ok(BlobPut::Duplicate);
                }
            } else if index >= total {
                return Ok(BlobPut::Mismatch);
            }
        }
        let txn = self.db.begin_write()?;
        let outcome = {
            let mut blobs = txn.open_table(BLOBS)?;
            let mut chunks = txn.open_table(BLOB_CHUNKS)?;
            let mut meta_table = txn.open_table(META)?;
            let mut meta: BlobMeta = match blobs.get(blob)? {
                Some(guard) => serde_json::from_slice(guard.value())?,
                None => BlobMeta {
                    total,
                    received: 0,
                    bytes: 0,
                    created_at_ms: now_ms,
                },
            };
            let stored = meta_table.get(BLOB_BYTES)?.map(|g| g.value()).unwrap_or(0);
            if meta.total != total || index >= total {
                BlobPut::Mismatch
            } else if chunks.get((blob, index))?.is_some() {
                BlobPut::Duplicate
            } else if meta.bytes.saturating_add(charge) > limits.max_blob_bytes {
                BlobPut::TooLarge
            } else if stored.saturating_add(charge) > limits.max_total_bytes {
                BlobPut::StorageFull
            } else {
                chunks.insert((blob, index), data)?;
                meta.received += 1;
                meta.bytes += charge;
                blobs.insert(blob, serde_json::to_vec(&meta)?.as_slice())?;
                meta_table.insert(BLOB_BYTES, stored + charge)?;
                BlobPut::Stored {
                    complete: meta.is_complete(),
                }
            }
        };
        txn.commit()?;
        Ok(outcome)
    }

    pub fn blob_meta(&self, blob: &str) -> anyhow::Result<Option<BlobMeta>> {
        let txn = self.db.begin_read()?;
        match txn.open_table(BLOBS)?.get(blob)? {
            Some(guard) => Ok(Some(serde_json::from_slice(guard.value())?)),
            None => Ok(None),
        }
    }

    pub fn blob_chunk(&self, blob: &str, index: u32) -> anyhow::Result<Option<Vec<u8>>> {
        let txn = self.db.begin_read()?;
        Ok(txn
            .open_table(BLOB_CHUNKS)?
            .get((blob, index))?
            .map(|g| g.value().to_vec()))
    }

    /// Delete blobs created before `cutoff_ms`, complete or not. Returns
    /// how many.
    pub fn expire_blobs(&self, cutoff_ms: u64) -> anyhow::Result<usize> {
        let victims: Vec<(String, BlobMeta)> = {
            let txn = self.db.begin_read()?;
            let table = txn.open_table(BLOBS)?;
            let mut victims = Vec::new();
            for item in table.iter()? {
                let (key, value) = item?;
                let meta: BlobMeta = serde_json::from_slice(value.value())?;
                if meta.created_at_ms < cutoff_ms {
                    victims.push((key.value().to_owned(), meta));
                }
            }
            victims
        };
        if victims.is_empty() {
            return Ok(0);
        }
        let txn = self.db.begin_write()?;
        {
            let mut blobs = txn.open_table(BLOBS)?;
            let mut chunks = txn.open_table(BLOB_CHUNKS)?;
            let mut meta_table = txn.open_table(META)?;
            let mut stored = meta_table.get(BLOB_BYTES)?.map(|g| g.value()).unwrap_or(0);
            for (blob, meta) in &victims {
                for index in 0..meta.total {
                    chunks.remove((blob.as_str(), index))?;
                }
                blobs.remove(blob.as_str())?;
                stored = stored.saturating_sub(meta.bytes);
            }
            meta_table.insert(BLOB_BYTES, stored)?;
        }
        txn.commit()?;
        Ok(victims.len())
    }

    /// Whether logging `bundle` would add an entry, which is true when it
    /// differs from the owner's last logged one.
    ///
    /// For the budget in `RelayState::publish`: the log is append-only
    /// and hash-chained, so growth cannot be answered by removing
    /// entries, only by refusing to add them — and refusing is only fair
    /// for a publish that would actually add one. A publish that changes
    /// nothing costs the log nothing and is never refused.
    pub fn bundle_would_log(&self, bundle: &KeyBundle) -> anyhow::Result<bool> {
        let txn = self.db.begin_write()?;
        let latest = read_latest(&txn, &subject(&bundle.user_id))?;
        // A read through a write transaction, then dropped without
        // committing: `read_latest` wants one, and this writes nothing.
        drop(txn);
        Ok(latest.and_then(|l| l.bundle_leaf) != Some(bundle.transparency_leaf()))
    }

    /// Store `bundle` and, if it differs from the owner's last logged one,
    /// log it in the same transaction, so nothing served is ever missing
    /// from the log.
    pub fn put_bundle(&self, bundle: &KeyBundle) -> anyhow::Result<()> {
        let txn = self.db.begin_write()?;
        store_bundle_in(&txn, bundle)?;
        log_bundle_in(&txn, bundle, now_ms())?;
        txn.commit()?;
        Ok(())
    }

    /// Store `bundle` *without* logging it: what a relay lying to one client
    /// would do. For tests of the client's checks only.
    #[doc(hidden)]
    pub fn put_bundle_unlogged(&self, bundle: &KeyBundle) -> anyhow::Result<()> {
        let txn = self.db.begin_write()?;
        store_bundle_in(&txn, bundle)?;
        txn.commit()?;
        Ok(())
    }

    // --- transparency log --------------------------------------------------------

    /// Where the log stands.
    pub fn log_head(&self) -> anyhow::Result<LogHead> {
        let txn = self.db.begin_read()?;
        head_in(&txn.open_table(LOG)?)
    }

    /// Where `user` last appears in the log, if anywhere.
    pub fn log_latest(&self, user: &UserId) -> anyhow::Result<Option<LogPosition>> {
        let txn = self.db.begin_read()?;
        Ok(
            match txn.open_table(LOG_LATEST)?.get(subject(user).as_slice())? {
                Some(guard) => Some(serde_json::from_slice::<Latest>(guard.value())?.position),
                None => None,
            },
        )
    }

    /// Up to `limit` entries after `index`, in order.
    pub fn log_since(&self, index: u64, limit: usize) -> anyhow::Result<Vec<LogEntry>> {
        let txn = self.db.begin_read()?;
        txn.open_table(LOG)?
            .range(index.saturating_add(1)..)?
            .take(limit)
            .map(|item| Ok(serde_json::from_slice(item?.1.value())?))
            .collect()
    }

    /// How many entries the log has.
    pub fn log_len(&self) -> anyhow::Result<u64> {
        Ok(self.log_head()?.index)
    }

    pub fn bundle(&self, user: &UserId) -> anyhow::Result<Option<KeyBundle>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(BUNDLES)?;
        match table.get(user.as_bytes().as_slice())? {
            Some(guard) => Ok(Some(serde_json::from_slice(guard.value())?)),
            None => Ok(None),
        }
    }

    // --- one-time prekeys -----------------------------------------------------

    /// Replace `user`'s one-time prekeys with `keys`, the full list the
    /// client still holds. Keys already handed out are not stored again
    /// even if listed; keys no longer listed are forgotten.
    pub fn set_one_time_prekeys(
        &self,
        user: &UserId,
        keys: &[OneTimePrekey],
    ) -> anyhow::Result<()> {
        let keys: Vec<(u32, Vec<u8>)> = keys.iter().map(|k| (k.id, k.public.0.to_vec())).collect();
        self.replace_deposit((ONE_TIME, ONE_TIME_USED), user, &keys)
    }

    /// Hand out one of `user`'s one-time prekeys, never to be handed out
    /// again. `None` when there are none left.
    pub fn take_one_time_prekey(&self, user: &UserId) -> anyhow::Result<Option<OneTimePrekey>> {
        self.take_from_deposit((ONE_TIME, ONE_TIME_USED), user)?
            .map(|(id, public)| {
                let bytes: [u8; 32] = public
                    .as_slice()
                    .try_into()
                    .context("stored one-time prekey has the wrong length")?;
                Ok(OneTimePrekey {
                    id,
                    public: DhPublic(bytes),
                })
            })
            .transpose()
    }

    /// How many one-time prekeys `user` has left, and the ids handed out
    /// that the user has not dropped from its list yet.
    pub fn one_time_status(&self, user: &UserId) -> anyhow::Result<(u32, Vec<u32>)> {
        self.deposit_status((ONE_TIME, ONE_TIME_USED), user)
    }

    /// The same three operations for one-time ML-KEM keys.
    pub fn set_pq_one_time_prekeys(
        &self,
        user: &UserId,
        keys: &[SignedPqPrekey],
    ) -> anyhow::Result<()> {
        let keys = keys
            .iter()
            .map(|k| Ok((k.id, serde_json::to_vec(k)?)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        self.replace_deposit((PQ_ONE_TIME, PQ_ONE_TIME_USED), user, &keys)
    }

    pub fn take_pq_one_time_prekey(&self, user: &UserId) -> anyhow::Result<Option<SignedPqPrekey>> {
        self.take_from_deposit((PQ_ONE_TIME, PQ_ONE_TIME_USED), user)?
            .map(|(_, json)| {
                serde_json::from_slice(&json).context("stored one-time ML-KEM key is unreadable")
            })
            .transpose()
    }

    pub fn pq_one_time_status(&self, user: &UserId) -> anyhow::Result<(u32, Vec<u32>)> {
        self.deposit_status((PQ_ONE_TIME, PQ_ONE_TIME_USED), user)
    }

    fn replace_deposit(
        &self,
        (deposit, used_keys): (DepositTable, UsedTable),
        user: &UserId,
        keys: &[(u32, Vec<u8>)],
    ) -> anyhow::Result<()> {
        let user = user.as_bytes().as_slice();
        let listed: HashSet<u32> = keys.iter().map(|(id, _)| *id).collect();
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(deposit)?;
            let mut used = txn.open_table(used_keys)?;
            let mut stale = Vec::new();
            for item in table.range((user, 0u32)..=(user, u32::MAX))? {
                let (key, _) = item?;
                let id = key.value().1;
                if !listed.contains(&id) {
                    stale.push(id);
                }
            }
            for id in stale {
                table.remove((user, id))?;
            }
            let mut stale_used = Vec::new();
            for item in used.range((user, 0u32)..=(user, u32::MAX))? {
                let (key, _) = item?;
                let id = key.value().1;
                if !listed.contains(&id) {
                    stale_used.push(id);
                }
            }
            for id in stale_used {
                used.remove((user, id))?;
            }
            for (id, encoded) in keys {
                if used.get((user, *id))?.is_some() || table.get((user, *id))?.is_some() {
                    continue;
                }
                table.insert((user, *id), encoded.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    fn take_from_deposit(
        &self,
        (deposit, used): (DepositTable, UsedTable),
        user: &UserId,
    ) -> anyhow::Result<Option<(u32, Vec<u8>)>> {
        let user = user.as_bytes().as_slice();
        let txn = self.db.begin_write()?;
        let taken = {
            let mut table = txn.open_table(deposit)?;
            let first = table
                .range((user, 0u32)..=(user, u32::MAX))?
                .next()
                .transpose()?
                .map(|(key, value)| (key.value().1, value.value().to_vec()));
            if let Some((id, _)) = &first {
                table.remove((user, *id))?;
                txn.open_table(used)?.insert((user, *id), ())?;
            }
            first
        };
        txn.commit()?;
        Ok(taken)
    }

    fn deposit_status(
        &self,
        (deposit, used_keys): (DepositTable, UsedTable),
        user: &UserId,
    ) -> anyhow::Result<(u32, Vec<u32>)> {
        let user = user.as_bytes().as_slice();
        let txn = self.db.begin_read()?;
        let mut remaining = 0u32;
        for item in txn
            .open_table(deposit)?
            .range((user, 0u32)..=(user, u32::MAX))?
        {
            item?;
            remaining += 1;
        }
        let mut used = Vec::new();
        for item in txn
            .open_table(used_keys)?
            .range((user, 0u32)..=(user, u32::MAX))?
        {
            let (key, _) = item?;
            used.push(key.value().1);
        }
        Ok((remaining, used))
    }

    // --- key packages ---------------------------------------------------------

    /// Replace `user`'s key package deposit with `packages`, the full list
    /// the client still holds, and its last-resort package (`None` drops
    /// it). Packages already on deposit keep their place in the queue; ones
    /// handed out are not stored again even if listed; ones no longer
    /// listed are forgotten.
    pub fn set_key_packages(
        &self,
        user: &UserId,
        packages: &[KeyPackageDeposit],
        last_resort: Option<&KeyPackageDeposit>,
    ) -> anyhow::Result<()> {
        let user = user.as_bytes().as_slice();
        let listed: HashSet<[u8; 32]> = packages.iter().map(|p| p.r#ref).collect();
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(KEY_PACKAGES)?;
            let mut used = txn.open_table(KEY_PACKAGES_USED)?;
            let mut present = HashSet::new();
            let mut stale = Vec::new();
            for item in table.range((user, 0u64)..=(user, u64::MAX))? {
                let (key, value) = item?;
                let deposit: KeyPackageDeposit = serde_json::from_slice(value.value())
                    .context("stored key package is unreadable")?;
                if listed.contains(&deposit.r#ref) {
                    present.insert(deposit.r#ref);
                } else {
                    stale.push(key.value().1);
                }
            }
            for seq in stale {
                table.remove((user, seq))?;
            }
            let mut stale_used = Vec::new();
            for item in used.range((user, REF_LOW)..=(user, REF_HIGH))? {
                let (key, _) = item?;
                let r = key.value().1.to_vec();
                let known = <[u8; 32]>::try_from(r.as_slice()).is_ok_and(|r| listed.contains(&r));
                if !known {
                    stale_used.push(r);
                }
            }
            for r in stale_used {
                used.remove((user, r.as_slice()))?;
            }
            let mut meta = txn.open_table(META)?;
            for package in packages {
                if present.contains(&package.r#ref)
                    || used.get((user, package.r#ref.as_slice()))?.is_some()
                {
                    continue;
                }
                let seq = meta.get(NEXT_KEY_PACKAGE)?.map(|g| g.value()).unwrap_or(0);
                meta.insert(NEXT_KEY_PACKAGE, seq + 1)?;
                table.insert((user, seq), serde_json::to_vec(package)?.as_slice())?;
                present.insert(package.r#ref);
            }
            let mut last = txn.open_table(KEY_PACKAGE_LAST_RESORT)?;
            match last_resort {
                Some(package) => {
                    last.insert(user, serde_json::to_vec(package)?.as_slice())?;
                }
                None => {
                    last.remove(user)?;
                }
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Hand out one of `user`'s key packages: the oldest on deposit that
    /// has not expired, removed as it goes and remembered as handed out;
    /// failing that, the last-resort one, which stays (`true` says so).
    /// `None` when the identity has nothing on deposit. Expired packages
    /// met on the way are dropped.
    pub fn take_key_package(
        &self,
        user: &UserId,
        now_ms: u64,
    ) -> anyhow::Result<Option<(KeyPackageDeposit, bool)>> {
        let user = user.as_bytes().as_slice();
        let txn = self.db.begin_write()?;
        let taken = {
            let mut table = txn.open_table(KEY_PACKAGES)?;
            let mut expired = Vec::new();
            let mut found = None;
            for item in table.range((user, 0u64)..=(user, u64::MAX))? {
                let (key, value) = item?;
                let deposit: KeyPackageDeposit = serde_json::from_slice(value.value())
                    .context("stored key package is unreadable")?;
                if deposit.expires_at_ms <= now_ms {
                    expired.push(key.value().1);
                    continue;
                }
                found = Some((key.value().1, deposit));
                break;
            }
            for seq in expired {
                table.remove((user, seq))?;
            }
            match found {
                Some((seq, deposit)) => {
                    table.remove((user, seq))?;
                    txn.open_table(KEY_PACKAGES_USED)?
                        .insert((user, deposit.r#ref.as_slice()), ())?;
                    Some((deposit, false))
                }
                None => last_resort_in(&txn, user, now_ms)?.map(|d| (d, true)),
            }
        };
        txn.commit()?;
        Ok(taken)
    }

    /// Whether `user` has anything on deposit at all, read without a write
    /// transaction: a lookup for an identity with nothing here costs no
    /// write and no hand-out bucket.
    pub fn holds_key_packages(&self, user: &UserId) -> anyhow::Result<bool> {
        let user = user.as_bytes().as_slice();
        let txn = self.db.begin_read()?;
        if txn
            .open_table(KEY_PACKAGE_LAST_RESORT)?
            .get(user)?
            .is_some()
        {
            return Ok(true);
        }
        Ok(txn
            .open_table(KEY_PACKAGES)?
            .range((user, 0u64)..=(user, u64::MAX))?
            .next()
            .is_some())
    }

    /// The last-resort package alone, for handouts past the rate limit.
    pub fn last_resort_key_package(
        &self,
        user: &UserId,
        now_ms: u64,
    ) -> anyhow::Result<Option<KeyPackageDeposit>> {
        let txn = self.db.begin_write()?;
        let package = last_resort_in(&txn, user.as_bytes(), now_ms)?;
        txn.commit()?;
        Ok(package)
    }

    /// How many key packages `user` has on deposit (the last-resort one
    /// not counted), and the refs handed out that the user has not dropped
    /// from its list yet.
    pub fn key_package_status(&self, user: &UserId) -> anyhow::Result<(u32, Vec<[u8; 32]>)> {
        let user = user.as_bytes().as_slice();
        let txn = self.db.begin_read()?;
        let mut remaining = 0u32;
        for item in txn
            .open_table(KEY_PACKAGES)?
            .range((user, 0u64)..=(user, u64::MAX))?
        {
            item?;
            remaining += 1;
        }
        let mut used = Vec::new();
        for item in txn
            .open_table(KEY_PACKAGES_USED)?
            .range((user, REF_LOW)..=(user, REF_HIGH))?
        {
            let (key, _) = item?;
            if let Ok(r) = <[u8; 32]>::try_from(key.value().1) {
                used.push(r);
            }
        }
        Ok((remaining, used))
    }

    /// Drop every key package whose lifetime ended. Returns how many.
    pub fn expire_key_packages(&self, now_ms: u64) -> anyhow::Result<usize> {
        let txn = self.db.begin_write()?;
        let mut dropped = 0;
        {
            let mut table = txn.open_table(KEY_PACKAGES)?;
            let mut victims = Vec::new();
            for item in table.iter()? {
                let (key, value) = item?;
                let deposit: KeyPackageDeposit = serde_json::from_slice(value.value())
                    .context("stored key package is unreadable")?;
                if deposit.expires_at_ms <= now_ms {
                    let (user, seq) = key.value();
                    victims.push((user.to_vec(), seq));
                }
            }
            for (user, seq) in &victims {
                table.remove((user.as_slice(), *seq))?;
            }
            dropped += victims.len();
            let mut last = txn.open_table(KEY_PACKAGE_LAST_RESORT)?;
            let mut victims = Vec::new();
            for item in last.iter()? {
                let (key, value) = item?;
                let deposit: KeyPackageDeposit = serde_json::from_slice(value.value())
                    .context("stored key package is unreadable")?;
                if deposit.expires_at_ms <= now_ms {
                    victims.push(key.value().to_vec());
                }
            }
            for user in &victims {
                last.remove(user.as_slice())?;
            }
            dropped += victims.len();
        }
        txn.commit()?;
        Ok(dropped)
    }

    // --- the group epoch sequencer ---------------------------------------------

    /// Create the sequencer entry for `group` at `epoch`, `next` being the
    /// hash of the token that moves it on. Idempotent for the same values.
    ///
    /// A retired entry is raised by the same values it died at, and only
    /// by them: the epoch and the hash of that epoch's token, which every
    /// member of the group at that epoch can work out from its own key
    /// schedule and nobody else can. So an id that has been used cannot be
    /// taken over by whoever asks for it first — a member who left, above
    /// all — for as long as the headstone stands.
    ///
    /// `mailbox`, the hash of the epoch's mailbox capability, is kept when
    /// the create stands and none is held for that epoch yet: the members
    /// of an epoch an older client committed to, which sent none, fill it
    /// in this way (`docs/PROTOCOL.md` section 13.11).
    pub fn group_create(
        &self,
        group: &GroupId,
        epoch: u64,
        next: [u8; 32],
        mailbox: Option<[u8; 32]>,
        now_ms: u64,
    ) -> anyhow::Result<Sequenced> {
        let key = group.as_bytes().as_slice();
        // Answered from a read where nothing would change, so that asking
        // over and over for an entry that exists costs no write each time.
        if let Some(entry) = self.group_entry(key)? {
            let same = entry.epoch == epoch && bool::from(entry.next.ct_eq(&next));
            if !same {
                return Ok(Sequenced::Exists(entry.epoch));
            }
            let cap_missing = mailbox.is_some() && self.group_cap(key, epoch)?.is_none();
            if entry.retired_at_ms.is_none() && !cap_missing {
                return Ok(Sequenced::Stands(epoch));
            }
        }
        let txn = self.db.begin_write()?;
        let outcome = {
            let mut table = txn.open_table(GROUPS)?;
            let existing = table.get(key)?.map(|g| g.value().to_vec());
            match existing {
                Some(json) => {
                    let mut entry: GroupEntry = serde_json::from_slice(&json)
                        .context("stored group entry is unreadable")?;
                    let same = entry.epoch == epoch && bool::from(entry.next.ct_eq(&next));
                    if same && entry.retired_at_ms.is_some() {
                        entry.retired_at_ms = None;
                        entry.updated_at_ms = now_ms;
                        table.insert(key, serde_json::to_vec(&entry)?.as_slice())?;
                        Sequenced::Stands(epoch)
                    } else if same {
                        Sequenced::Stands(epoch)
                    } else {
                        Sequenced::Exists(entry.epoch)
                    }
                }
                None => {
                    let entry = GroupEntry {
                        epoch,
                        next,
                        created_at_ms: now_ms,
                        updated_at_ms: now_ms,
                        retired_at_ms: None,
                    };
                    table.insert(key, serde_json::to_vec(&entry)?.as_slice())?;
                    Sequenced::Stands(epoch)
                }
            }
        };
        if let (Sequenced::Stands(_), Some(mailbox)) = (outcome, mailbox) {
            let mut caps = txn.open_table(GROUP_CAPS)?;
            if caps.get((key, epoch))?.is_none() {
                caps.insert((key, epoch), mailbox.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(outcome)
    }

    /// Move `group` from `epoch` to `epoch + 1` if it stands at `epoch` and
    /// `token` hashes to what the entry holds; `next` is the hash of the
    /// token for the epoch after. A commit that passes those checks raises
    /// a retired entry as well as moving it: holding the epoch's token is
    /// the strongest claim to a group there is.
    pub fn group_commit(
        &self,
        group: &GroupId,
        epoch: u64,
        token: &[u8; 32],
        next: [u8; 32],
        now_ms: u64,
    ) -> anyhow::Result<Sequenced> {
        self.group_commit_with(group, epoch, token, next, None, None, now_ms)
            .map(|(outcome, _)| outcome)
    }

    /// [`Store::group_commit`] with what the group mailbox adds
    /// (`docs/PROTOCOL.md` section 13.11): `mailbox`, the hash of the new
    /// epoch's capability, is kept with it, and `item`, the commit sealed
    /// as an item, is appended under the epoch it leaves in the same
    /// transaction that moves the entry, so a reader finds the commits in
    /// epoch order. The position it went in at comes back with the
    /// outcome; none when there was no item, or no room for it under
    /// `limits.max_total_bytes`, and the commit then moves the entry all
    /// the same, since its fan-out goes by envelope instead.
    #[allow(clippy::too_many_arguments)]
    pub fn group_commit_with(
        &self,
        group: &GroupId,
        epoch: u64,
        token: &[u8; 32],
        next: [u8; 32],
        mailbox: Option<[u8; 32]>,
        item: Option<(&[u8], Limits)>,
        now_ms: u64,
    ) -> anyhow::Result<(Sequenced, Option<u64>)> {
        let key = group.as_bytes().as_slice();
        // A commit that would be refused is refused from a read: wrong
        // guesses at a group's token cost no write transaction.
        match self.group_entry(key)? {
            None => return Ok((Sequenced::NotFound, None)),
            Some(entry) if entry.epoch != epoch || entry.epoch == u64::MAX => {
                return Ok((Sequenced::Stale(entry.epoch), None));
            }
            Some(entry) if !bool::from(token_hash(token).ct_eq(&entry.next)) => {
                return Ok((Sequenced::Forbidden, None));
            }
            Some(_) => {}
        }
        let txn = self.db.begin_write()?;
        let outcome = {
            let mut table = txn.open_table(GROUPS)?;
            let existing = table.get(key)?.map(|g| g.value().to_vec());
            match existing {
                None => Sequenced::NotFound,
                Some(json) => {
                    let mut entry: GroupEntry = serde_json::from_slice(&json)
                        .context("stored group entry is unreadable")?;
                    if entry.epoch != epoch {
                        Sequenced::Stale(entry.epoch)
                    } else if !bool::from(token_hash(token).ct_eq(&entry.next)) {
                        Sequenced::Forbidden
                    } else if entry.epoch == u64::MAX {
                        // Nothing follows the last epoch. Under overflow
                        // checks the increment below would panic, and the
                        // panic would unwind a write transaction and skip
                        // the connection's own cleanup; a group that got
                        // here is beyond saving anyway, so it is refused
                        // as standing where it stands.
                        Sequenced::Stale(entry.epoch)
                    } else {
                        entry.epoch += 1;
                        entry.next = next;
                        entry.updated_at_ms = now_ms;
                        entry.retired_at_ms = None;
                        table.insert(key, serde_json::to_vec(&entry)?.as_slice())?;
                        Sequenced::Stands(entry.epoch)
                    }
                }
            }
        };
        let mut seq = None;
        if let Sequenced::Stands(now_at) = outcome {
            if let Some(mailbox) = mailbox {
                txn.open_table(GROUP_CAPS)?
                    .insert((key, now_at), mailbox.as_slice())?;
            }
            if let Some((item, limits)) = item {
                seq = append_item_in(&txn, key, epoch, item, now_ms, limits)?;
            }
        }
        txn.commit()?;
        Ok((outcome, seq))
    }

    /// `group`'s sequencer entry as it stands, read without a write.
    fn group_entry(&self, key: &[u8]) -> anyhow::Result<Option<GroupEntry>> {
        let txn = self.db.begin_read()?;
        txn.open_table(GROUPS)?
            .get(key)?
            .map(|g| serde_json::from_slice(g.value()).context("stored group entry is unreadable"))
            .transpose()
    }

    /// The capability hash held for `group` at `epoch`, read without a
    /// write.
    fn group_cap(&self, key: &[u8], epoch: u64) -> anyhow::Result<Option<[u8; 32]>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(GROUP_CAPS)?;
        let held = table.get((key, epoch))?;
        Ok(held.and_then(|h| h.value().try_into().ok()))
    }

    /// Whether `cap` opens `group`'s mailbox at `epoch`: the group has a
    /// live sequencer entry and `cap` hashes to what is held for that
    /// epoch. Any epoch whose capability is still held opens it, so a
    /// member who was away reads from where it stopped.
    pub fn group_cap_check(
        &self,
        group: &GroupId,
        epoch: u64,
        cap: &[u8; 32],
    ) -> anyhow::Result<CapCheck> {
        let key = group.as_bytes().as_slice();
        let stands = match self.group_entry(key)? {
            Some(entry) if entry.retired_at_ms.is_none() => entry.epoch,
            _ => return Ok(CapCheck::NoEntry),
        };
        match self.group_cap(key, epoch)? {
            None => Ok(CapCheck::NoCap),
            Some(held) if bool::from(mailbox_hash(cap).ct_eq(&held)) => Ok(CapCheck::Opens(stands)),
            Some(_) => Ok(CapCheck::Forbidden),
        }
    }

    /// Append a sealed item to `group`'s mailbox under `epoch`, shown with
    /// that epoch's capability. Only the current epoch and the
    /// [`MAILBOX_PAST_EPOCHS`] before it post: application messages read
    /// for that long after their epoch, and nothing older is any use to a
    /// member. The oldest items go when the group is over its own cap;
    /// the post is refused when every mailbox together is over
    /// `limits.max_total_bytes`.
    pub fn group_post(
        &self,
        group: &GroupId,
        epoch: u64,
        cap: &[u8; 32],
        item: &[u8],
        now_ms: u64,
        limits: Limits,
    ) -> anyhow::Result<Posted> {
        let key = group.as_bytes().as_slice();
        // Refused from a read wherever it would be refused, so a stranger
        // guessing at capabilities costs no write transaction.
        let stands = match self.group_cap_check(group, epoch, cap)? {
            CapCheck::Opens(stands) => stands,
            CapCheck::NoEntry => return Ok(Posted::NoEntry),
            CapCheck::NoCap if epoch <= self.group_epoch(group)?.unwrap_or(0) => {
                return Ok(Posted::NoCap);
            }
            CapCheck::NoCap => return Ok(Posted::Stale(self.group_epoch(group)?.unwrap_or(0))),
            CapCheck::Forbidden => return Ok(Posted::Forbidden),
        };
        if epoch > stands || epoch.saturating_add(MAILBOX_PAST_EPOCHS) < stands {
            return Ok(Posted::Stale(stands));
        }
        let txn = self.db.begin_write()?;
        let seq = append_item_in(&txn, key, epoch, item, now_ms, limits)?;
        txn.commit()?;
        Ok(match seq {
            Some(seq) => Posted::Stored(seq),
            None => Posted::StorageFull,
        })
    }

    /// The items of `group`'s mailbox after position `since` that a
    /// reader at `epoch` is shown, a page at a time: those from `epoch`
    /// and the [`MAILBOX_PAST_EPOCHS`] before it, in order, stopping
    /// before the first item from a later epoch, which the reader cannot
    /// open yet and whose commit it has to take first. Older items are
    /// passed over. The capability is checked by
    /// [`Store::group_cap_check`] when the reader asks; this only reads.
    pub fn group_items(
        &self,
        group: &GroupId,
        epoch: u64,
        since: u64,
        max_items: usize,
        max_bytes: usize,
    ) -> anyhow::Result<ItemsPage> {
        let key = group.as_bytes().as_slice();
        let txn = self.db.begin_read()?;
        let table = txn.open_table(GROUP_ITEMS)?;
        let mut page = ItemsPage::default();
        let mut bytes = 0;
        let Some(start) = since.checked_add(1) else {
            return Ok(page);
        };
        for row in table.range((key, start)..=(key, u64::MAX))? {
            let (k, v) = row?;
            let seq = k.value().1;
            let (item_epoch, _, data) = decode_item(v.value())?;
            if item_epoch > epoch {
                page.blocked = true;
                break;
            }
            if item_epoch.saturating_add(MAILBOX_PAST_EPOCHS) < epoch {
                page.through = Some(seq);
                continue;
            }
            if !page.items.is_empty()
                && (page.items.len() >= max_items || bytes + data.len() > max_bytes)
            {
                page.full = true;
                break;
            }
            bytes += data.len();
            page.items.push((seq, item_epoch, data.to_vec()));
            page.through = Some(seq);
        }
        Ok(page)
    }

    /// Drop group items received before `cutoff_ms`, the mailbox of every
    /// group with no sequencer entry left, and the capabilities no reader
    /// can use any more: those of epochs older than both the oldest item
    /// still held for the group and the three before its current epoch.
    /// Returns how many items went.
    pub fn expire_group_items(&self, cutoff_ms: u64) -> anyhow::Result<usize> {
        let txn = self.db.begin_write()?;
        let mut removed = 0;
        {
            let groups = txn.open_table(GROUPS)?;
            let mut items = txn.open_table(GROUP_ITEMS)?;
            let mut usage = txn.open_table(GROUP_USAGE)?;
            let mut caps = txn.open_table(GROUP_CAPS)?;
            let mut meta = txn.open_table(META)?;
            // Where each group stands, for the groups that have items or
            // capabilities; `None` for one whose entry has gone.
            let mut stands: std::collections::BTreeMap<Vec<u8>, Option<u64>> =
                std::collections::BTreeMap::new();
            for row in caps.iter()? {
                let (k, _) = row?;
                stands.entry(k.value().0.to_vec()).or_insert(None);
            }
            for row in usage.iter()? {
                let (k, _) = row?;
                stands.entry(k.value().to_vec()).or_insert(None);
            }
            for (group, at) in stands.iter_mut() {
                if let Some(entry) = groups.get(group.as_slice())? {
                    let entry: GroupEntry = serde_json::from_slice(entry.value())
                        .context("stored group entry is unreadable")?;
                    *at = Some(entry.epoch);
                }
            }
            for (group, at) in &stands {
                let key = group.as_slice();
                let mut victims = Vec::new();
                let mut oldest_kept = None;
                for row in items.range((key, 0)..=(key, u64::MAX))? {
                    let (k, v) = row?;
                    let (epoch, received_at, _) = decode_item(v.value())?;
                    if at.is_none() || received_at < cutoff_ms {
                        victims.push((k.value().1, v.value().len() as u64));
                    } else if oldest_kept.is_none() {
                        oldest_kept = Some(epoch);
                    }
                }
                for (seq, size) in victims {
                    if items.remove((key, seq))?.is_some() {
                        adjust_usage(&mut usage, key, 1, size)?;
                        take_from(&mut meta, GROUP_ITEM_BYTES, size)?;
                        removed += 1;
                    }
                }
                let floor = match at {
                    None => u64::MAX,
                    Some(at) => {
                        let recent = at.saturating_sub(MAILBOX_PAST_EPOCHS);
                        oldest_kept.map_or(recent, |oldest| oldest.min(recent))
                    }
                };
                let stale: Vec<u64> = caps
                    .range((key, 0)..(key, floor))?
                    .map(|row| row.map(|(k, _)| k.value().1))
                    .collect::<Result<_, _>>()?;
                for epoch in stale {
                    caps.remove((key, epoch))?;
                }
            }
        }
        txn.commit()?;
        Ok(removed)
    }

    /// Where `group`'s sequencer entry stands, if it has one.
    pub fn group_epoch(&self, group: &GroupId) -> anyhow::Result<Option<u64>> {
        let txn = self.db.begin_read()?;
        txn.open_table(GROUPS)?
            .get(group.as_bytes().as_slice())?
            .map(|g| {
                let entry: GroupEntry = serde_json::from_slice(g.value())
                    .context("stored group entry is unreadable")?;
                Ok(entry.epoch)
            })
            .transpose()
    }

    /// How many groups have a live sequencer entry. Retired ones are not
    /// counted: a group that died is not one the relay is still carrying,
    /// and its headstone must not hold a place under the operator's cap.
    /// Group entries held, live or retired, without reading them: the
    /// cap is checked on every creation, which any connection may ask
    /// for, and counting only the live ones meant reading every entry.
    /// A retired one still takes a row until its grace period is over.
    pub fn group_rows(&self) -> anyhow::Result<u64> {
        let txn = self.db.begin_read()?;
        Ok(txn.open_table(GROUPS)?.len()?)
    }

    /// Identities with a bundle, without reading them.
    pub fn bundle_count(&self) -> anyhow::Result<u64> {
        let txn = self.db.begin_read()?;
        Ok(txn.open_table(BUNDLES)?.len()?)
    }

    pub fn group_count(&self) -> anyhow::Result<u64> {
        let txn = self.db.begin_read()?;
        let mut live = 0;
        for item in txn.open_table(GROUPS)?.iter()? {
            let (_, value) = item?;
            let entry: GroupEntry = serde_json::from_slice(value.value())
                .context("stored group entry is unreadable")?;
            if entry.retired_at_ms.is_none() {
                live += 1;
            }
        }
        Ok(live)
    }

    /// Retire sequencer entries not moved since `idle_cutoff_ms`, and drop
    /// the headstones of those retired before `grace_cutoff_ms`. Returns
    /// how many of each.
    pub fn expire_groups(
        &self,
        now_ms: u64,
        idle_cutoff_ms: u64,
        grace_cutoff_ms: u64,
    ) -> anyhow::Result<GroupSweep> {
        let txn = self.db.begin_write()?;
        let (retiring, dropping) = {
            let table = txn.open_table(GROUPS)?;
            let mut retiring = Vec::new();
            let mut dropping = Vec::new();
            for item in table.iter()? {
                let (key, value) = item?;
                let entry: GroupEntry = serde_json::from_slice(value.value())
                    .context("stored group entry is unreadable")?;
                match entry.retired_at_ms {
                    None if entry.updated_at_ms < idle_cutoff_ms => {
                        retiring.push((key.value().to_vec(), entry));
                    }
                    Some(at) if at < grace_cutoff_ms => dropping.push(key.value().to_vec()),
                    _ => {}
                }
            }
            (retiring, dropping)
        };
        let sweep = GroupSweep {
            retired: retiring.len(),
            dropped: dropping.len(),
        };
        {
            let mut table = txn.open_table(GROUPS)?;
            for (group, mut entry) in retiring {
                entry.retired_at_ms = Some(now_ms);
                table.insert(group.as_slice(), serde_json::to_vec(&entry)?.as_slice())?;
            }
            for group in dropping {
                table.remove(group.as_slice())?;
            }
        }
        txn.commit()?;
        Ok(sweep)
    }

    /// Queue an envelope for its recipient.
    pub fn enqueue(
        &self,
        envelope: &Envelope,
        now_ms: u64,
        limits: Limits,
    ) -> anyhow::Result<Enqueue> {
        self.enqueue_in(envelope.to.as_bytes(), envelope, now_ms, limits)
    }

    /// Queue an envelope at the address its `to` names, under `limits`,
    /// and note the address as used. [`Enqueue::NoAddress`] when there is
    /// no such address: checked in the same transaction as the write, so
    /// mail cannot land in a mailbox deleted a moment before.
    pub fn enqueue_at_address(
        &self,
        envelope: &Envelope,
        now_ms: u64,
        limits: Limits,
    ) -> anyhow::Result<Enqueue> {
        self.enqueue_in(&address_mailbox(&envelope.to), envelope, now_ms, limits)
    }

    fn enqueue_in(
        &self,
        user: &[u8],
        envelope: &Envelope,
        now_ms: u64,
        limits: Limits,
    ) -> anyhow::Result<Enqueue> {
        let mut value = now_ms.to_be_bytes().to_vec();
        serde_json::to_writer(&mut value, envelope)?;
        let size = value.len() as u64;

        let txn = self.db.begin_write()?;
        if user.len() == 33 && !touch_address(&txn, &envelope.to, now_ms)? {
            return Ok(Enqueue::NoAddress);
        }
        let outcome = {
            let mut by_id = txn.open_table(BY_ID)?;
            if by_id.get(envelope.id.as_str())?.is_some() {
                Enqueue::Duplicate
            } else {
                let mut usage = txn.open_table(USAGE)?;
                let (count, bytes) = usage.get(user)?.map(|g| g.value()).unwrap_or((0, 0));
                let mut meta = txn.open_table(META)?;
                let total = meta.get(MAILBOX_BYTES)?.map(|g| g.value()).unwrap_or(0);
                // Zero is no cap, as it is for `max_total_bytes` below and
                // for `--mailbox-storage-mib` and `--max-identities`,
                // which document it. It used to mean the opposite here:
                // `count >= 0` is true of every mailbox, so an operator
                // who wrote `--max-mailbox-messages 0` got a relay that
                // refused every message to every recipient and said only
                // "mailbox full". The saturating adds are for the same
                // reason the multiply below saturates -- a limit near the
                // top of the range should refuse, not wrap into
                // accepting.
                let over_count = limits.max_messages > 0 && count >= limits.max_messages;
                let over_bytes =
                    limits.max_bytes > 0 && bytes.saturating_add(size) > limits.max_bytes;
                if over_count || over_bytes {
                    Enqueue::MailboxFull
                } else if limits.max_total_bytes > 0
                    && total.saturating_add(size) > limits.max_total_bytes
                {
                    Enqueue::StorageFull
                } else {
                    let seq = meta.get(NEXT_SEQ)?.map(|g| g.value()).unwrap_or(0);
                    meta.insert(NEXT_SEQ, seq + 1)?;
                    meta.insert(MAILBOX_BYTES, total + size)?;
                    txn.open_table(MAILBOX)?
                        .insert((user, seq), value.as_slice())?;
                    by_id.insert(envelope.id.as_str(), (user, seq))?;
                    usage.insert(user, (count + 1, bytes + size))?;
                    Enqueue::Stored
                }
            }
        };
        txn.commit()?;
        Ok(outcome)
    }

    /// Everything waiting for `user`, oldest first.
    pub fn queued(&self, user: &UserId) -> anyhow::Result<Vec<Envelope>> {
        Ok(self
            .queued_from(user, 0, usize::MAX)?
            .into_iter()
            .map(|(_, envelope)| envelope)
            .collect())
    }

    /// At most `limit` envelopes waiting for `user` from mailbox position
    /// `from` on, oldest first, each with the position it sits at. The
    /// position rises with every envelope stored for a user and is never
    /// reused, so a reader that remembers the last one it took can ask for
    /// what came after without seeing anything twice. This is how a
    /// connection is fed: a page at a time, as the client acknowledges
    /// what it already has, rather than the whole mailbox at once.
    pub fn queued_from(
        &self,
        user: &UserId,
        from: u64,
        limit: usize,
    ) -> anyhow::Result<Vec<(u64, Envelope)>> {
        self.queued_in(user.as_bytes(), from, limit)
    }

    /// [`Store::queued_from`] for the mailbox of an address.
    pub fn queued_at_address(
        &self,
        address: &UserId,
        from: u64,
        limit: usize,
    ) -> anyhow::Result<Vec<(u64, Envelope)>> {
        self.queued_in(&address_mailbox(address), from, limit)
    }

    fn queued_in(
        &self,
        user: &[u8],
        from: u64,
        limit: usize,
    ) -> anyhow::Result<Vec<(u64, Envelope)>> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(MAILBOX)?;
        let mut out = Vec::new();
        for item in table.range((user, from)..=(user, u64::MAX))? {
            if out.len() >= limit {
                break;
            }
            let (key, value) = item?;
            out.push((key.value().1, decode_entry(value.value())?.1));
        }
        Ok(out)
    }

    pub fn queued_count(&self, user: &UserId) -> anyhow::Result<u64> {
        let txn = self.db.begin_read()?;
        let table = txn.open_table(USAGE)?;
        Ok(table
            .get(user.as_bytes().as_slice())?
            .map(|g| g.value().0)
            .unwrap_or(0))
    }

    /// Drop an envelope from `user`'s mailbox. Returns whether it was there.
    pub fn ack(&self, user: &UserId, id: &str) -> anyhow::Result<bool> {
        self.ack_in(user.as_bytes(), id)
    }

    /// [`Store::ack`] for the mailbox of an address.
    pub fn ack_at_address(&self, address: &UserId, id: &str) -> anyhow::Result<bool> {
        self.ack_in(&address_mailbox(address), id)
    }

    fn ack_in(&self, user: &[u8], id: &str) -> anyhow::Result<bool> {
        // A read first: an id that is not this user's mail changes
        // nothing, and a write transaction commits durably (an fsync, with
        // the single writer held meanwhile) whether or not it wrote.
        {
            let txn = self.db.begin_read()?;
            let mine = txn
                .open_table(BY_ID)?
                .get(id)?
                .is_some_and(|g| g.value().0 == user);
            if !mine {
                return Ok(false);
            }
        }
        let txn = self.db.begin_write()?;
        let removed = {
            let mut by_id = txn.open_table(BY_ID)?;
            let target = by_id.get(id)?.map(|g| {
                let (owner, seq) = g.value();
                (owner.to_vec(), seq)
            });
            match target {
                Some((owner, seq)) if owner.as_slice() == user => {
                    by_id.remove(id)?;
                    let mut mailbox = txn.open_table(MAILBOX)?;
                    let size = mailbox
                        .remove((owner.as_slice(), seq))?
                        .map(|g| g.value().len() as u64)
                        .unwrap_or(0);
                    let mut usage = txn.open_table(USAGE)?;
                    adjust_usage(&mut usage, &owner, 1, size)?;
                    take_from(&mut txn.open_table(META)?, MAILBOX_BYTES, size)?;
                    true
                }
                _ => false,
            }
        };
        txn.commit()?;
        Ok(removed)
    }

    /// Register `address`, read with `key`. Refused as taken when an
    /// identity has that id or another key holds the address, and when
    /// `max` addresses (0 for no cap) are kept already. Creating one that
    /// exists with the same key is a no-op, so a client may repeat a
    /// create whose answer it lost.
    pub fn create_address(
        &self,
        address: &UserId,
        key: &UserId,
        now_ms: u64,
        max: u64,
    ) -> anyhow::Result<AddressCreated> {
        let id = address.as_bytes().as_slice();
        let txn = self.db.begin_write()?;
        let outcome = {
            let mut table = txn.open_table(ADDRESSES)?;
            let existing: Option<AddressEntry> = table
                .get(id)?
                .map(|g| serde_json::from_slice(g.value()))
                .transpose()
                .context("stored address is unreadable")?;
            match existing {
                Some(entry) if entry.key == *key => AddressCreated::Created,
                Some(_) => AddressCreated::Exists,
                None if txn.open_table(BUNDLES)?.get(id)?.is_some() => AddressCreated::Exists,
                None if max > 0 && table.len()? >= max => AddressCreated::Full,
                None => {
                    let entry = AddressEntry {
                        key: *key,
                        created_at_ms: now_ms,
                        used_at_ms: now_ms,
                    };
                    table.insert(id, serde_json::to_vec(&entry)?.as_slice())?;
                    AddressCreated::Created
                }
            }
        };
        txn.commit()?;
        Ok(outcome)
    }

    /// The address as kept, if it is.
    pub fn address(&self, address: &UserId) -> anyhow::Result<Option<AddressEntry>> {
        let txn = self.db.begin_read()?;
        txn.open_table(ADDRESSES)?
            .get(address.as_bytes().as_slice())?
            .map(|g| serde_json::from_slice(g.value()))
            .transpose()
            .context("stored address is unreadable")
    }

    /// Note these addresses as used now (a connection subscribed to them),
    /// so they are not taken for abandoned. One transaction for all.
    pub fn touch_addresses(&self, addresses: &[UserId], now_ms: u64) -> anyhow::Result<()> {
        if addresses.is_empty() {
            return Ok(());
        }
        let txn = self.db.begin_write()?;
        for address in addresses {
            touch_address(&txn, address, now_ms)?;
        }
        txn.commit()?;
        Ok(())
    }

    /// Delete `address` and everything queued at it. Returns how many
    /// envelopes went with it, or `None` when there was no such address.
    pub fn delete_address(&self, address: &UserId) -> anyhow::Result<Option<u64>> {
        let txn = self.db.begin_write()?;
        let removed = delete_address_in(&txn, address)?;
        txn.commit()?;
        Ok(removed)
    }

    /// Delete every address unused since `cutoff_ms`, with what it holds:
    /// abandoned ones, those of devices that were revoked or reinstalled,
    /// and those whose owner deleted them while offline. Returns how many.
    pub fn expire_addresses(&self, cutoff_ms: u64) -> anyhow::Result<usize> {
        let txn = self.db.begin_write()?;
        let stale = {
            let table = txn.open_table(ADDRESSES)?;
            let mut stale = Vec::new();
            for item in table.iter()? {
                let (key, value) = item?;
                let entry: AddressEntry = serde_json::from_slice(value.value())
                    .context("stored address is unreadable")?;
                if entry.used_at_ms < cutoff_ms {
                    let bytes: [u8; 32] = key
                        .value()
                        .try_into()
                        .context("an address is filed under a key of the wrong length")?;
                    stale.push(UserId::from_bytes(bytes)?);
                }
            }
            stale
        };
        for address in &stale {
            delete_address_in(&txn, address)?;
        }
        txn.commit()?;
        Ok(stale.len())
    }

    pub fn address_count(&self) -> anyhow::Result<u64> {
        let txn = self.db.begin_read()?;
        Ok(txn.open_table(ADDRESSES)?.len()?)
    }

    /// Delete every envelope received before `cutoff_ms`. Returns how many.
    ///
    /// All of it in one write transaction. It used to list the victims in
    /// a read transaction, end that, and remove them in a write
    /// transaction opened afterwards -- and an acknowledgement landing in
    /// the window between the two had already taken its entry out of the
    /// mailbox and subtracted its size. The sweep then subtracted the same
    /// size again, so the mailbox's recorded usage fell below the truth
    /// (a quota that lets a sender past the policy) and `MAILBOX_BYTES`
    /// drifted away from the store it describes. `saturating_sub` stopped
    /// it wrapping and hid it. The same window let the sweep drop a
    /// `BY_ID` entry that a message queued *after* the acknowledgement had
    /// since taken over, which would let that message be stored a second
    /// time and delivered twice.
    ///
    /// Holding the writer across the scan is what removes the window;
    /// there is only one writer, so nothing else can touch the mailbox
    /// while this runs. The checks below are then belt and braces, and say
    /// what is being relied on.
    pub fn expire(&self, cutoff_ms: u64) -> anyhow::Result<usize> {
        let txn = self.db.begin_write()?;
        let mut removed = 0;
        {
            let mut mailbox = txn.open_table(MAILBOX)?;
            let victims: Vec<(Vec<u8>, u64, String)> = {
                let mut victims = Vec::new();
                for item in mailbox.iter()? {
                    let (key, value) = item?;
                    let (received_at, envelope) = decode_entry(value.value())?;
                    if received_at < cutoff_ms {
                        let (owner, seq) = key.value();
                        victims.push((owner.to_vec(), seq, envelope.id));
                    }
                }
                victims
            };
            let mut by_id = txn.open_table(BY_ID)?;
            let mut usage = txn.open_table(USAGE)?;
            let mut meta = txn.open_table(META)?;
            for (owner, seq, id) in &victims {
                // Charge for what this removal actually removed, taking the
                // size from the entry as stored.
                let Some(gone) = mailbox.remove((owner.as_slice(), *seq))? else {
                    continue;
                };
                let size = gone.value().len() as u64;
                // And drop the index only while it still points here.
                if by_id
                    .get(id.as_str())?
                    .is_some_and(|e| e.value() == (owner.as_slice(), *seq))
                {
                    by_id.remove(id.as_str())?;
                }
                adjust_usage(&mut usage, owner, 1, size)?;
                take_from(&mut meta, MAILBOX_BYTES, size)?;
                removed += 1;
            }
        }
        txn.commit()?;
        Ok(removed)
    }

    pub fn stats(&self) -> anyhow::Result<Stats> {
        let txn = self.db.begin_read()?;
        let bundles = txn.open_table(BUNDLES)?.len()?;
        let blobs = txn.open_table(BLOBS)?.len()?;
        let blob_bytes = txn
            .open_table(META)?
            .get(BLOB_BYTES)?
            .map(|g| g.value())
            .unwrap_or(0);
        let usage = txn.open_table(USAGE)?;
        let key_packages = txn.open_table(KEY_PACKAGES)?.len()?;
        let (mut groups, mut retired_groups) = (0, 0);
        for item in txn.open_table(GROUPS)?.iter()? {
            let (_, value) = item?;
            let entry: GroupEntry = serde_json::from_slice(value.value())
                .context("stored group entry is unreadable")?;
            if entry.retired_at_ms.is_some() {
                retired_groups += 1;
            } else {
                groups += 1;
            }
        }
        let devices = txn
            .open_table(META)?
            .get(DEVICES)?
            .map(|g| g.value())
            .unwrap_or(0);
        let device_revocations = txn.open_table(DEVICE_REVOCATIONS)?.len()?;
        let addresses = txn.open_table(ADDRESSES)?.len()?;
        let mut stats = Stats {
            addresses,
            bundles,
            blobs,
            blob_bytes,
            key_packages,
            groups,
            retired_groups,
            devices,
            device_revocations,
            ..Stats::default()
        };
        for item in usage.iter()? {
            let (_, value) = item?;
            let (count, bytes) = value.value();
            stats.mailboxes += 1;
            stats.messages += count;
            stats.bytes += bytes;
        }
        for item in txn.open_table(GROUP_USAGE)?.iter()? {
            let (_, value) = item?;
            let (count, bytes) = value.value();
            stats.group_mailboxes += 1;
            stats.group_items += count;
            stats.group_item_bytes += bytes;
        }
        Ok(stats)
    }
}

/// The range of key package refs under one owner: every ref is 32 bytes.
const REF_LOW: &[u8] = &[];
const REF_HIGH: &[u8] = &[0xff; 33];

/// `user`'s last-resort key package, dropped if its lifetime ended.
fn last_resort_in(
    txn: &redb::WriteTransaction,
    user: &[u8],
    now_ms: u64,
) -> anyhow::Result<Option<KeyPackageDeposit>> {
    let mut last = txn.open_table(KEY_PACKAGE_LAST_RESORT)?;
    let Some(json) = last.get(user)?.map(|g| g.value().to_vec()) else {
        return Ok(None);
    };
    let deposit: KeyPackageDeposit =
        serde_json::from_slice(&json).context("stored key package is unreadable")?;
    if deposit.expires_at_ms <= now_ms {
        last.remove(user)?;
        return Ok(None);
    }
    Ok(Some(deposit))
}

/// Store `bundle` under its owner, keeping the count of linked devices
/// right: one more when a bundle gains `device_of`, one fewer when a
/// bundle loses it.
fn store_bundle_in(txn: &redb::WriteTransaction, bundle: &KeyBundle) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(bundle)?;
    let key = bundle.user_id.as_bytes().as_slice();
    let mut bundles = txn.open_table(BUNDLES)?;
    let was_device = bundles
        .get(key)?
        .map(|g| serde_json::from_slice::<KeyBundle>(g.value()))
        .transpose()?
        .is_some_and(|b| b.device_of.is_some());
    bundles.insert(key, bytes.as_slice())?;
    drop(bundles);
    let change = i64::from(bundle.device_of.is_some()) - i64::from(was_device);
    if change != 0 {
        adjust_count(&mut txn.open_table(META)?, DEVICES, change)?;
    }
    Ok(())
}

/// Move a counter in the meta table by `by`, never below zero.
fn adjust_count(meta: &mut redb::Table<'_, &str, u64>, key: &str, by: i64) -> anyhow::Result<()> {
    let count = meta.get(key)?.map(|g| g.value()).unwrap_or(0);
    let next = if by < 0 {
        count.saturating_sub(by.unsigned_abs())
    } else {
        count.saturating_add(by as u64)
    };
    meta.insert(key, next)?;
    Ok(())
}

/// Check what a restore put in the tables and bring every counter in line
/// with it, before the restore is committed.
///
/// A backup is checked against its own digest, which says it arrived as
/// it was written, not that a relay wrote it. So the statements the relay
/// acts on by itself -- revocations, which refuse logins and publishes,
/// and successions -- must verify and be filed under the identity they
/// name, or nothing is restored; and the counters the caps are checked
/// against are counted again from what is actually there, so that a wrong
/// one can neither let a mailbox or the file store past its cap nor make
/// a new message take the slot of one already queued. Bundles are checked
/// for where they are filed and not for their signatures: a client checks
/// those itself, and rules that have tightened since an old bundle was
/// published should not make a backup of it unrestorable.
pub(crate) fn check_restored(txn: &redb::WriteTransaction) -> anyhow::Result<()> {
    let id_of = |bytes: &[u8], what: &str| -> anyhow::Result<[u8; 32]> {
        <[u8; 32]>::try_from(bytes)
            .map_err(|_| anyhow::anyhow!("{what} is filed under a key that is not an identity"))
    };
    let mut devices = 0u64;
    for item in txn.open_table(BUNDLES)?.iter()? {
        let (key, value) = item?;
        let bundle: KeyBundle =
            serde_json::from_slice(value.value()).context("a stored bundle is unreadable")?;
        anyhow::ensure!(
            id_of(key.value(), "a bundle")? == *bundle.user_id.as_bytes(),
            "a bundle is filed under another identity"
        );
        if bundle.device_of.is_some() {
            devices += 1;
        }
    }
    for item in txn.open_table(REVOCATIONS)?.iter()? {
        let (key, value) = item?;
        let revocation: Revocation =
            serde_json::from_slice(value.value()).context("a stored revocation is unreadable")?;
        anyhow::ensure!(
            id_of(key.value(), "a revocation")? == *revocation.identity.as_bytes(),
            "a revocation is filed under another identity"
        );
        revocation
            .verify()
            .map_err(|e| anyhow::anyhow!("a revocation does not verify: {e}"))?;
    }
    for item in txn.open_table(SUCCESSIONS)?.iter()? {
        let (key, value) = item?;
        let succession: Succession =
            serde_json::from_slice(value.value()).context("a stored succession is unreadable")?;
        anyhow::ensure!(
            id_of(key.value(), "a succession")? == *succession.old.as_bytes(),
            "a succession is filed under another identity"
        );
        succession
            .verify()
            .map_err(|e| anyhow::anyhow!("a succession does not verify: {e}"))?;
    }
    // The index of device revocations is built again from the statements
    // themselves, so that it names no statement that is not there.
    let mut by_account = Vec::new();
    for item in txn.open_table(DEVICE_REVOCATIONS)?.iter()? {
        let (key, value) = item?;
        let revocation: DeviceRevocation = serde_json::from_slice(value.value())
            .context("a stored device revocation is unreadable")?;
        anyhow::ensure!(
            id_of(key.value(), "a device revocation")? == *revocation.device.as_bytes(),
            "a device revocation is filed under another device"
        );
        revocation
            .verify()
            .map_err(|e| anyhow::anyhow!("a device revocation does not verify: {e}"))?;
        by_account.push((
            *revocation.account.as_bytes(),
            *revocation.device.as_bytes(),
        ));
    }
    txn.delete_table(DEVICE_REVOCATIONS_BY_ACCOUNT)?;
    {
        let mut index = txn.open_table(DEVICE_REVOCATIONS_BY_ACCOUNT)?;
        for (account, device) in &by_account {
            index.insert((account.as_slice(), device.as_slice()), ())?;
        }
    }

    // The mailboxes: what each recipient holds, the total, and the next
    // sequence number past every one in use.
    let mut usage: std::collections::BTreeMap<Vec<u8>, (u64, u64)> = Default::default();
    let mut total = 0u64;
    let mut next_seq = 0u64;
    let mut queued = HashSet::new();
    for item in txn.open_table(MAILBOX)?.iter()? {
        let (key, value) = item?;
        let (user, seq) = key.value();
        anyhow::ensure!(
            is_mailbox_key(user),
            "a queued message is filed under a key that is neither an identity nor an address"
        );
        let user = user.to_vec();
        let size = value.value().len() as u64;
        let held = usage.entry(user.clone()).or_default();
        held.0 += 1;
        held.1 += size;
        total += size;
        next_seq = next_seq.max(seq.saturating_add(1));
        queued.insert((user, seq));
    }
    {
        let mut table = txn.open_table(USAGE)?;
        let mut wrong = Vec::new();
        for item in table.iter()? {
            let (user, held) = item?;
            let counted = usage.get(user.value()).copied().unwrap_or((0, 0));
            if held.value() != counted {
                wrong.push(user.value().to_vec());
            }
        }
        for user in &wrong {
            table.remove(user.as_slice())?;
        }
        for (user, held) in &usage {
            if table.get(user.as_slice())?.map(|g| g.value()) != Some(*held) {
                table.insert(user.as_slice(), *held)?;
            }
        }
    }
    // An id that names nothing queued would answer an acknowledgement for
    // a message that is not there; it goes.
    let mut dangling = Vec::new();
    for item in txn.open_table(BY_ID)?.iter()? {
        let (id, place) = item?;
        let (user, seq) = place.value();
        let known = queued.contains(&(user.to_vec(), seq));
        if !known {
            dangling.push(id.value().to_owned());
        }
    }
    {
        let mut by_id = txn.open_table(BY_ID)?;
        for id in &dangling {
            by_id.remove(id.as_str())?;
        }
    }

    // The files: every blob's bytes and chunks counted again, at what a
    // chunk is charged; chunks of no blob, or past its end, dropped.
    let mut metas: std::collections::BTreeMap<String, BlobMeta> = Default::default();
    for item in txn.open_table(BLOBS)?.iter()? {
        let (id, value) = item?;
        let mut meta: BlobMeta = serde_json::from_slice(value.value())
            .context("a stored file's record is unreadable")?;
        anyhow::ensure!(
            meta.total > 0 && meta.total <= silver_protocol::blob::MAX_CHUNKS,
            "a stored file has {} chunks",
            meta.total
        );
        meta.received = 0;
        meta.bytes = 0;
        metas.insert(id.value().to_owned(), meta);
    }
    let mut stray = Vec::new();
    for item in txn.open_table(BLOB_CHUNKS)?.iter()? {
        let (key, value) = item?;
        let (id, index) = key.value();
        match metas.get_mut(id) {
            Some(meta) if index < meta.total => {
                meta.received += 1;
                meta.bytes += (value.value().len() as u64).max(CHUNK_OVERHEAD_BYTES);
            }
            _ => stray.push((id.to_owned(), index)),
        }
    }
    let mut blob_bytes = 0u64;
    {
        let mut chunks = txn.open_table(BLOB_CHUNKS)?;
        for (id, index) in &stray {
            chunks.remove((id.as_str(), *index))?;
        }
        let mut blobs = txn.open_table(BLOBS)?;
        for (id, meta) in &metas {
            blob_bytes += meta.bytes;
            let stored: Option<BlobMeta> = blobs
                .get(id.as_str())?
                .map(|g| serde_json::from_slice(g.value()))
                .transpose()?;
            if stored.as_ref() != Some(meta) {
                blobs.insert(id.as_str(), serde_json::to_vec(meta)?.as_slice())?;
            }
        }
    }

    // Addresses: filed under the address they are, holding a key that is
    // a valid point (checked as the entry is decoded).
    for item in txn.open_table(ADDRESSES)?.iter()? {
        let (key, value) = item?;
        let _: AddressEntry =
            serde_json::from_slice(value.value()).context("a stored address is unreadable")?;
        UserId::from_bytes(id_of(key.value(), "an address")?)
            .map_err(|_| anyhow::anyhow!("an address is filed under a key that is no address"))?;
    }

    let mut next_key_package = 0u64;
    for item in txn.open_table(KEY_PACKAGES)?.iter()? {
        let (key, _) = item?;
        let (user, seq) = key.value();
        id_of(user, "a key package")?;
        next_key_package = next_key_package.max(seq.saturating_add(1));
    }

    // Written only where they are wrong, so that a backup restored as it
    // was taken is the database it was taken from, byte for byte.
    let mut meta = txn.open_table(META)?;
    let held = |meta: &redb::Table<'_, &str, u64>, key: &str| -> anyhow::Result<u64> {
        Ok(meta.get(key)?.map(|g| g.value()).unwrap_or(0))
    };
    for (key, value, floor) in [
        (NEXT_SEQ, next_seq, true),
        (NEXT_KEY_PACKAGE, next_key_package, true),
        (MAILBOX_BYTES, total, false),
        (BLOB_BYTES, blob_bytes, false),
        (DEVICES, devices, false),
    ] {
        let now = held(&meta, key)?;
        let right = if floor { now.max(value) } else { value };
        if now != right {
            meta.insert(key, right)?;
        }
    }
    Ok(())
}

/// Append `item` to the mailbox of the group keyed `key`, under `epoch`:
/// its position, or `None` when every mailbox together is over
/// `limits.max_total_bytes`. The group's oldest items make room when it is
/// over its own cap (`limits.max_messages` items, `limits.max_bytes`).
fn append_item_in(
    txn: &redb::WriteTransaction,
    key: &[u8],
    epoch: u64,
    item: &[u8],
    now_ms: u64,
    limits: Limits,
) -> anyhow::Result<Option<u64>> {
    let mut value = Vec::with_capacity(16 + item.len());
    value.extend_from_slice(&epoch.to_be_bytes());
    value.extend_from_slice(&now_ms.to_be_bytes());
    value.extend_from_slice(item);
    let size = value.len() as u64;
    let mut meta = txn.open_table(META)?;
    let held = meta.get(MAILBOX_BYTES)?.map(|g| g.value()).unwrap_or(0);
    let in_groups = meta.get(GROUP_ITEM_BYTES)?.map(|g| g.value()).unwrap_or(0);
    if limits.max_total_bytes > 0
        && held.saturating_add(in_groups).saturating_add(size) > limits.max_total_bytes
    {
        return Ok(None);
    }
    let mut items = txn.open_table(GROUP_ITEMS)?;
    let mut usage = txn.open_table(GROUP_USAGE)?;
    let (mut count, mut bytes) = usage.get(key)?.map(|g| g.value()).unwrap_or((0, 0));
    let mut freed = 0u64;
    while count > 0
        && ((limits.max_messages > 0 && count >= limits.max_messages)
            || (limits.max_bytes > 0 && bytes.saturating_add(size) > limits.max_bytes))
    {
        let oldest = items
            .range((key, 0)..=(key, u64::MAX))?
            .next()
            .transpose()?
            .map(|(k, v)| (k.value().1, v.value().len() as u64));
        let Some((seq, gone)) = oldest else {
            break;
        };
        items.remove((key, seq))?;
        count -= 1;
        bytes = bytes.saturating_sub(gone);
        freed += gone;
    }
    // Positions start at 1, so that a reader with nothing read yet asks
    // for what comes after 0.
    let seq = meta.get(NEXT_SEQ)?.map(|g| g.value()).unwrap_or(0).max(1);
    meta.insert(NEXT_SEQ, seq + 1)?;
    meta.insert(
        GROUP_ITEM_BYTES,
        in_groups.saturating_sub(freed).saturating_add(size),
    )?;
    items.insert((key, seq), value.as_slice())?;
    usage.insert(key, (count + 1, bytes + size))?;
    Ok(Some(seq))
}

/// An item as stored: `(epoch, received_at_ms, sealed bytes)`.
fn decode_item(bytes: &[u8]) -> anyhow::Result<(u64, u64, &[u8])> {
    anyhow::ensure!(bytes.len() >= 16, "stored group item is too short");
    let epoch = u64::from_be_bytes(bytes[..8].try_into().expect("8 bytes"));
    let received_at = u64::from_be_bytes(bytes[8..16].try_into().expect("8 bytes"));
    Ok((epoch, received_at, &bytes[16..]))
}

/// Subtract from a counter in `META`, never below zero.
fn take_from(meta: &mut redb::Table<'_, &str, u64>, key: &str, amount: u64) -> anyhow::Result<()> {
    let held = meta.get(key)?.map(|g| g.value()).unwrap_or(0);
    meta.insert(key, held.saturating_sub(amount))?;
    Ok(())
}

fn adjust_usage(
    usage: &mut redb::Table<'_, &[u8], (u64, u64)>,
    owner: &[u8],
    fewer_messages: u64,
    fewer_bytes: u64,
) -> anyhow::Result<()> {
    let (count, bytes) = usage.get(owner)?.map(|g| g.value()).unwrap_or((0, 0));
    let next = (
        count.saturating_sub(fewer_messages),
        bytes.saturating_sub(fewer_bytes),
    );
    if next.0 == 0 {
        usage.remove(owner)?;
    } else {
        usage.insert(owner, next)?;
    }
    Ok(())
}

fn decode_entry(bytes: &[u8]) -> anyhow::Result<(u64, Envelope)> {
    let (stamp, json) = bytes
        .split_first_chunk::<8>()
        .context("mailbox entry shorter than its timestamp")?;
    Ok((u64::from_be_bytes(*stamp), serde_json::from_slice(json)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use silver_protocol::{Content, Identity, PqPrekeySecret, seal};

    fn mail_at(address: UserId, text: &str) -> Envelope {
        let (alice, bob) = (Identity::generate(), Identity::generate());
        silver_protocol::envelope::seal_bytes_at(
            &alice,
            &bob.key_bundle(),
            address,
            text.as_bytes(),
            true,
        )
        .unwrap()
    }

    #[test]
    fn addresses_are_made_once_kept_apart_from_identities_and_capped() {
        let store = Store::in_memory().unwrap();
        let (address, key, other) = (
            silver_protocol::address::new_address(),
            Identity::generate().user_id(),
            Identity::generate().user_id(),
        );
        assert_eq!(
            store.create_address(&address, &key, 1, 2).unwrap(),
            AddressCreated::Created
        );
        // The same again is the same answer; another key is refused.
        assert_eq!(
            store.create_address(&address, &key, 1, 2).unwrap(),
            AddressCreated::Created
        );
        assert_eq!(
            store.create_address(&address, &other, 1, 2).unwrap(),
            AddressCreated::Exists
        );
        // An identity's id is not an address to be had.
        let bob = Identity::generate();
        store.put_bundle(&bob.key_bundle()).unwrap();
        assert_eq!(
            store.create_address(&bob.user_id(), &key, 1, 2).unwrap(),
            AddressCreated::Exists
        );
        let second = silver_protocol::address::new_address();
        assert_eq!(
            store.create_address(&second, &key, 1, 2).unwrap(),
            AddressCreated::Created
        );
        assert_eq!(
            store
                .create_address(&silver_protocol::address::new_address(), &key, 1, 2)
                .unwrap(),
            AddressCreated::Full
        );
        assert_eq!(store.address_count().unwrap(), 2);
        assert_eq!(store.stats().unwrap().addresses, 2);
        assert_eq!(store.address(&address).unwrap().unwrap().key, key);
    }

    #[test]
    fn mail_at_an_address_is_its_own_queue_and_goes_with_it() {
        let store = Store::in_memory().unwrap();
        let address = silver_protocol::address::new_address();
        let limits = Limits {
            max_messages: 2,
            ..Limits::default()
        };
        // No address, no mail; and none is filed under an identity.
        assert_eq!(
            store
                .enqueue_at_address(&mail_at(address, "early"), 1, limits)
                .unwrap(),
            Enqueue::NoAddress
        );
        store
            .create_address(&address, &Identity::generate().user_id(), 1, 0)
            .unwrap();
        let (first, second) = (mail_at(address, "one"), mail_at(address, "two"));
        for envelope in [&first, &second] {
            assert_eq!(
                store.enqueue_at_address(envelope, 2, limits).unwrap(),
                Enqueue::Stored
            );
        }
        assert_eq!(
            store.enqueue_at_address(&first, 2, limits).unwrap(),
            Enqueue::Duplicate
        );
        assert_eq!(
            store
                .enqueue_at_address(&mail_at(address, "three"), 2, limits)
                .unwrap(),
            Enqueue::MailboxFull
        );
        assert_eq!(store.queued_count(&address).unwrap(), 0);
        assert!(store.queued(&address).unwrap().is_empty());
        let waiting = store.queued_at_address(&address, 0, 10).unwrap();
        assert_eq!(
            waiting
                .iter()
                .map(|(_, e)| e.id.clone())
                .collect::<Vec<_>>(),
            vec![first.id.clone(), second.id.clone()]
        );
        // Paged from where the reader stands.
        let rest = store
            .queued_at_address(&address, waiting[0].0 + 1, 10)
            .unwrap();
        assert_eq!(rest.len(), 1);
        assert!(store.ack_at_address(&address, &first.id).unwrap());
        assert!(!store.ack(&address, &second.id).unwrap());
        assert_eq!(store.stats().unwrap().messages, 1);
        assert_eq!(store.delete_address(&address).unwrap(), Some(1));
        assert_eq!(store.delete_address(&address).unwrap(), None);
        assert_eq!(store.stats().unwrap().messages, 0);
        assert!(store.queued_at_address(&address, 0, 10).unwrap().is_empty());
    }

    #[test]
    fn unused_addresses_expire_and_used_ones_stay() {
        let store = Store::in_memory().unwrap();
        let key = Identity::generate().user_id();
        let (idle, read, written) = (
            silver_protocol::address::new_address(),
            silver_protocol::address::new_address(),
            silver_protocol::address::new_address(),
        );
        for address in [&idle, &read, &written] {
            store.create_address(address, &key, 0, 0).unwrap();
        }
        let day = 24 * 60 * 60 * 1000;
        store.touch_addresses(&[read], 10 * day).unwrap();
        store
            .enqueue_at_address(&mail_at(written, "kept"), 10 * day, Limits::default())
            .unwrap();
        store
            .enqueue_at_address(&mail_at(idle, "lost"), 1, Limits::default())
            .unwrap();
        assert_eq!(store.expire_addresses(5 * day).unwrap(), 1);
        assert!(store.address(&idle).unwrap().is_none());
        assert!(store.queued_at_address(&idle, 0, 10).unwrap().is_empty());
        assert!(store.address(&read).unwrap().is_some());
        assert!(store.address(&written).unwrap().is_some());
        assert_eq!(store.stats().unwrap().messages, 1);
    }

    fn package(n: u8, expires_at_ms: u64) -> KeyPackageDeposit {
        KeyPackageDeposit {
            r#ref: [n; 32],
            expires_at_ms,
            data: vec![n; 10],
        }
    }

    #[test]
    fn key_packages_are_deposited_handed_out_oldest_first_and_reported() {
        let store = Store::in_memory().unwrap();
        let bob = Identity::generate().user_id();
        assert_eq!(store.take_key_package(&bob, 0).unwrap(), None);
        store
            .set_key_packages(
                &bob,
                &[package(1, 100), package(2, 100), package(3, 5)],
                Some(&package(9, 100)),
            )
            .unwrap();
        assert_eq!(store.key_package_status(&bob).unwrap(), (3, vec![]));
        assert_eq!(store.stats().unwrap().key_packages, 3);
        // Oldest first, remembered as handed out.
        let (taken, last_resort) = store.take_key_package(&bob, 10).unwrap().unwrap();
        assert_eq!((taken.r#ref, last_resort), ([1; 32], false));
        assert_eq!(store.key_package_status(&bob).unwrap(), (2, vec![[1; 32]]));
        assert_eq!(
            store.take_key_package(&bob, 10).unwrap().unwrap().0.r#ref,
            [2; 32]
        );
        // The expired one is dropped when met; the last resort follows and
        // stays.
        let (taken, last_resort) = store.take_key_package(&bob, 10).unwrap().unwrap();
        assert_eq!((taken.r#ref, last_resort), ([9; 32], true));
        assert_eq!(
            store.key_package_status(&bob).unwrap(),
            (0, vec![[1; 32], [2; 32]])
        );
        assert_eq!(
            store.take_key_package(&bob, 10).unwrap().unwrap().0.r#ref,
            [9; 32]
        );
        // A re-deposit: a handed-out package listed again is not stored
        // again, an unlisted handed-out one is forgotten, new ones queue.
        store
            .set_key_packages(
                &bob,
                &[package(2, 100), package(4, 100)],
                Some(&package(9, 100)),
            )
            .unwrap();
        assert_eq!(store.key_package_status(&bob).unwrap(), (1, vec![[2; 32]]));
        // Packages keep their place across re-deposits.
        store
            .set_key_packages(
                &bob,
                &[package(6, 100), package(4, 100), package(5, 100)],
                Some(&package(9, 100)),
            )
            .unwrap();
        let mut order = Vec::new();
        for _ in 0..3 {
            order.push(store.take_key_package(&bob, 10).unwrap().unwrap().0.r#ref[0]);
        }
        assert_eq!(order, vec![4, 6, 5]);
        // Dropping everything, including the last resort.
        store.set_key_packages(&bob, &[], None).unwrap();
        assert_eq!(store.take_key_package(&bob, 10).unwrap(), None);
        assert_eq!(store.key_package_status(&bob).unwrap(), (0, vec![]));
        // An expired last resort is dropped when asked for.
        store
            .set_key_packages(&bob, &[], Some(&package(8, 5)))
            .unwrap();
        assert_eq!(store.last_resort_key_package(&bob, 10).unwrap(), None);
        assert_eq!(store.stats().unwrap().key_packages, 0);
    }

    #[test]
    fn key_packages_expire_and_go_with_their_owner() {
        let store = Store::in_memory().unwrap();
        let bob = Identity::generate();
        store.put_bundle(&bob.key_bundle()).unwrap();
        store
            .set_key_packages(
                &bob.user_id(),
                &[package(1, 50), package(2, 100)],
                Some(&package(9, 50)),
            )
            .unwrap();
        assert_eq!(store.expire_key_packages(60).unwrap(), 2);
        assert_eq!(
            store.key_package_status(&bob.user_id()).unwrap(),
            (1, vec![])
        );
        assert_eq!(
            store.last_resort_key_package(&bob.user_id(), 60).unwrap(),
            None
        );
        store
            .set_key_packages(
                &bob.user_id(),
                &[package(2, 100), package(3, 100)],
                Some(&package(9, 100)),
            )
            .unwrap();
        store.take_key_package(&bob.user_id(), 60).unwrap();
        let removed = store.remove_user(&bob.user_id()).unwrap();
        assert!(removed.had_bundle);
        assert_eq!(
            removed.key_packages, 2,
            "one on deposit and the last resort"
        );
        assert_eq!(
            store.key_package_status(&bob.user_id()).unwrap(),
            (0, vec![])
        );
        assert_eq!(store.stats().unwrap().key_packages, 0);
    }

    /// A group at epoch 0 whose capability is `cap(0)`, moved on by
    /// `commits` commits, each keeping `cap(e)` for the epoch it makes.
    fn mailbox_group(store: &Store, group: &GroupId, commits: u64) {
        let token = |e: u64| [e as u8 + 10; 32];
        assert_eq!(
            store
                .group_create(
                    group,
                    0,
                    token_hash(&token(0)),
                    Some(mailbox_hash(&cap(0))),
                    1
                )
                .unwrap(),
            Sequenced::Stands(0)
        );
        for e in 0..commits {
            let (outcome, seq) = store
                .group_commit_with(
                    group,
                    e,
                    &token(e),
                    token_hash(&token(e + 1)),
                    Some(mailbox_hash(&cap(e + 1))),
                    None,
                    2,
                )
                .unwrap();
            assert_eq!((outcome, seq), (Sequenced::Stands(e + 1), None));
        }
    }

    fn cap(epoch: u64) -> [u8; 32] {
        [epoch as u8 + 100; 32]
    }

    fn page_of(
        store: &Store,
        group: &GroupId,
        epoch: u64,
        since: u64,
    ) -> (Vec<(u64, Vec<u8>)>, bool) {
        let page = store.group_items(group, epoch, since, 64, 1 << 20).unwrap();
        (
            page.items.into_iter().map(|(_, e, d)| (e, d)).collect(),
            page.blocked,
        )
    }

    #[test]
    fn a_group_mailbox_files_items_in_the_order_the_commits_went() {
        let store = Store::in_memory().unwrap();
        let group = GroupId([3; 32]);
        let limits = Limits::default();
        mailbox_group(&store, &group, 0);
        // Only the epoch's capability opens it, and only for an epoch the
        // relay has one for.
        assert_eq!(
            store
                .group_post(&group, 0, &cap(9), b"x", 3, limits)
                .unwrap(),
            Posted::Forbidden
        );
        assert_eq!(
            store
                .group_post(&group, 1, &cap(1), b"x", 3, limits)
                .unwrap(),
            Posted::Stale(0)
        );
        assert_eq!(
            store
                .group_post(&GroupId([4; 32]), 0, &cap(0), b"x", 3, limits)
                .unwrap(),
            Posted::NoEntry
        );
        let Posted::Stored(first) = store
            .group_post(&group, 0, &cap(0), b"hello", 3, limits)
            .unwrap()
        else {
            panic!("the post was refused");
        };
        assert!(
            first >= 1,
            "positions start at 1, so 0 reads from the start"
        );
        // The commit leaving epoch 0 goes in with the move.
        let (outcome, seq) = store
            .group_commit_with(
                &group,
                0,
                &[10; 32],
                token_hash(&[11; 32]),
                Some(mailbox_hash(&cap(1))),
                Some((b"commit", limits)),
                4,
            )
            .unwrap();
        assert_eq!(outcome, Sequenced::Stands(1));
        assert!(seq.is_some_and(|s| s > first));
        assert!(matches!(
            store
                .group_post(&group, 1, &cap(1), b"after", 5, limits)
                .unwrap(),
            Posted::Stored(_)
        ));
        // A member still at epoch 0 is held at the first item of epoch 1:
        // it has the commit to take first.
        assert_eq!(
            page_of(&store, &group, 0, 0),
            (vec![(0, b"hello".to_vec()), (0, b"commit".to_vec())], true)
        );
        // A late post at the epoch left still goes in, and is read at the
        // next.
        assert!(matches!(
            store
                .group_post(&group, 0, &cap(0), b"late", 6, limits)
                .unwrap(),
            Posted::Stored(_)
        ));
        let (items, blocked) = page_of(&store, &group, 1, 0);
        assert!(!blocked);
        assert_eq!(
            items,
            vec![
                (0, b"hello".to_vec()),
                (0, b"commit".to_vec()),
                (1, b"after".to_vec()),
                (0, b"late".to_vec()),
            ]
        );
        // Filling in a capability changes none that is held, and a create
        // with other values fills nothing in.
        assert_eq!(
            store
                .group_create(
                    &group,
                    1,
                    token_hash(&[11; 32]),
                    Some(mailbox_hash(&cap(7))),
                    7
                )
                .unwrap(),
            Sequenced::Stands(1)
        );
        assert_eq!(
            store.group_cap_check(&group, 1, &cap(1)).unwrap(),
            CapCheck::Opens(1)
        );
        let stats = store.stats().unwrap();
        assert_eq!((stats.group_mailboxes, stats.group_items), (1, 4));
    }

    #[test]
    fn a_member_fills_in_the_capability_an_older_commit_left_out() {
        let store = Store::in_memory().unwrap();
        let group = GroupId([5; 32]);
        assert_eq!(
            store
                .group_create(&group, 0, token_hash(&[10; 32]), None, 1)
                .unwrap(),
            Sequenced::Stands(0)
        );
        // A commit from a client without the mailbox keeps no capability.
        assert_eq!(
            store
                .group_commit(&group, 0, &[10; 32], token_hash(&[11; 32]), 2)
                .unwrap(),
            Sequenced::Stands(1)
        );
        assert_eq!(
            store.group_cap_check(&group, 1, &cap(1)).unwrap(),
            CapCheck::NoCap
        );
        assert_eq!(
            store
                .group_post(&group, 1, &cap(1), b"x", 3, Limits::default())
                .unwrap(),
            Posted::NoCap
        );
        // Not with the wrong token's hash, nor for another epoch.
        assert_eq!(
            store
                .group_create(
                    &group,
                    1,
                    token_hash(&[12; 32]),
                    Some(mailbox_hash(&cap(1))),
                    4
                )
                .unwrap(),
            Sequenced::Exists(1)
        );
        assert_eq!(
            store.group_cap_check(&group, 1, &cap(1)).unwrap(),
            CapCheck::NoCap
        );
        // A member of epoch 1 can.
        assert_eq!(
            store
                .group_create(
                    &group,
                    1,
                    token_hash(&[11; 32]),
                    Some(mailbox_hash(&cap(1))),
                    5
                )
                .unwrap(),
            Sequenced::Stands(1)
        );
        assert_eq!(
            store.group_cap_check(&group, 1, &cap(1)).unwrap(),
            CapCheck::Opens(1)
        );
    }

    #[test]
    fn a_group_mailbox_takes_posts_for_four_epochs_and_keeps_to_its_caps() {
        let store = Store::in_memory().unwrap();
        let group = GroupId([6; 32]);
        mailbox_group(&store, &group, 5);
        let limits = Limits {
            max_messages: 3,
            max_bytes: 0,
            max_total_bytes: 0,
        };
        assert_eq!(
            store
                .group_post(&group, 1, &cap(1), b"x", 3, limits)
                .unwrap(),
            Posted::Stale(5)
        );
        for (n, epoch) in [2u64, 3, 4, 5, 5].into_iter().enumerate() {
            assert!(matches!(
                store
                    .group_post(&group, epoch, &cap(epoch), &[n as u8; 10], 3, limits)
                    .unwrap(),
                Posted::Stored(_)
            ));
        }
        // The oldest went to make room.
        let (items, _) = page_of(&store, &group, 5, 0);
        assert_eq!(
            items,
            vec![(4, vec![2; 10]), (5, vec![3; 10]), (5, vec![4; 10])]
        );
        let stats = store.stats().unwrap();
        assert_eq!(stats.group_items, 3);
        // Every mailbox together is held to the relay's total.
        let full = Limits {
            max_messages: 0,
            max_bytes: 0,
            max_total_bytes: stats.group_item_bytes + 20,
        };
        assert_eq!(
            store
                .group_post(&group, 5, &cap(5), &[9; 40], 4, full)
                .unwrap(),
            Posted::StorageFull
        );
        // A reader at epoch 5 is not shown what is older than epoch 2.
        let page = store.group_items(&group, 5, 0, 1, 1 << 20).unwrap();
        assert_eq!(page.items.len(), 1);
        assert!(page.full, "one item a page: there is more");
    }

    #[test]
    fn group_items_and_capabilities_expire() {
        let store = Store::in_memory().unwrap();
        let group = GroupId([7; 32]);
        mailbox_group(&store, &group, 6);
        let limits = Limits::default();
        assert!(matches!(
            store
                .group_post(&group, 4, &cap(4), b"old", 10, limits)
                .unwrap(),
            Posted::Stored(_)
        ));
        assert!(matches!(
            store
                .group_post(&group, 6, &cap(6), b"new", 50, limits)
                .unwrap(),
            Posted::Stored(_)
        ));
        // The capabilities of epochs no reader can use any more go; those
        // back to the oldest item kept stay.
        assert_eq!(store.expire_group_items(20).unwrap(), 1);
        assert_eq!(
            store.group_cap_check(&group, 2, &cap(2)).unwrap(),
            CapCheck::NoCap
        );
        assert_eq!(
            store.group_cap_check(&group, 3, &cap(3)).unwrap(),
            CapCheck::Opens(6)
        );
        let stats = store.stats().unwrap();
        assert_eq!((stats.group_items, stats.group_mailboxes), (1, 1));
        assert_eq!(store.expire_group_items(60).unwrap(), 1);
        let stats = store.stats().unwrap();
        assert_eq!(
            (
                stats.group_items,
                stats.group_mailboxes,
                stats.group_item_bytes
            ),
            (0, 0, 0)
        );
    }

    #[test]
    fn the_sequencer_orders_commits_and_refuses_the_rest() {
        let store = Store::in_memory().unwrap();
        let group = GroupId([1; 32]);
        let (t0, t1, t2) = ([10u8; 32], [11u8; 32], [12u8; 32]);
        assert_eq!(
            store
                .group_commit(&group, 0, &t0, token_hash(&t1), 1)
                .unwrap(),
            Sequenced::NotFound
        );
        assert_eq!(
            store
                .group_create(&group, 0, token_hash(&t0), None, 1)
                .unwrap(),
            Sequenced::Stands(0)
        );
        // Idempotent for the same values, refused for others.
        assert_eq!(
            store
                .group_create(&group, 0, token_hash(&t0), None, 2)
                .unwrap(),
            Sequenced::Stands(0)
        );
        assert_eq!(
            store
                .group_create(&group, 1, token_hash(&t0), None, 2)
                .unwrap(),
            Sequenced::Exists(0)
        );
        assert_eq!(
            store
                .group_commit(&group, 1, &t0, token_hash(&t1), 3)
                .unwrap(),
            Sequenced::Stale(0)
        );
        assert_eq!(
            store
                .group_commit(&group, 0, &t1, token_hash(&t1), 3)
                .unwrap(),
            Sequenced::Forbidden
        );
        assert_eq!(
            store
                .group_commit(&group, 0, &t0, token_hash(&t1), 3)
                .unwrap(),
            Sequenced::Stands(1)
        );
        assert_eq!(store.group_epoch(&group).unwrap(), Some(1));
        // The second committer built on epoch 0 loses.
        assert_eq!(
            store
                .group_commit(&group, 0, &t0, token_hash(&t2), 4)
                .unwrap(),
            Sequenced::Stale(1)
        );
        assert_eq!(
            store
                .group_commit(&group, 1, &t1, token_hash(&t2), 4)
                .unwrap(),
            Sequenced::Stands(2)
        );
        assert_eq!(store.group_count().unwrap(), 1);
        assert_eq!(store.stats().unwrap().groups, 1);
        // An entry that has sat still is retired by its last move. It is
        // not gone: the epoch and the token hash it died at stay behind.
        assert_eq!(store.expire_groups(5, 4, 0).unwrap(), GroupSweep::default());
        assert_eq!(
            store.expire_groups(5, 5, 0).unwrap(),
            GroupSweep {
                retired: 1,
                dropped: 0
            }
        );
        assert_eq!(store.group_epoch(&group).unwrap(), Some(2));
        assert_eq!(store.group_count().unwrap(), 0);
        assert_eq!(store.stats().unwrap().groups, 0);
        assert_eq!(store.stats().unwrap().retired_groups, 1);
        // Nobody outside the group at that epoch can raise it: not with
        // another epoch, and not with another token's hash.
        assert_eq!(
            store
                .group_create(&group, 3, token_hash(&t2), None, 6)
                .unwrap(),
            Sequenced::Exists(2)
        );
        assert_eq!(
            store
                .group_create(&group, 2, token_hash(&t1), None, 6)
                .unwrap(),
            Sequenced::Exists(2)
        );
        assert_eq!(
            store
                .group_commit(&group, 2, &t1, token_hash(&t0), 6)
                .unwrap(),
            Sequenced::Forbidden
        );
        // A member has both, and either one raises it.
        assert_eq!(
            store
                .group_create(&group, 2, token_hash(&t2), None, 6)
                .unwrap(),
            Sequenced::Stands(2)
        );
        assert_eq!(store.group_count().unwrap(), 1);
        assert_eq!(
            store.expire_groups(7, 7, 0).unwrap(),
            GroupSweep {
                retired: 1,
                dropped: 0
            }
        );
        assert_eq!(
            store
                .group_commit(&group, 2, &t2, token_hash(&t0), 8)
                .unwrap(),
            Sequenced::Stands(3)
        );
        assert_eq!(store.group_count().unwrap(), 1);
        // A headstone nobody raises goes once the grace period is up, and
        // the id is anyone's again.
        assert_eq!(
            store.expire_groups(9, 9, 0).unwrap(),
            GroupSweep {
                retired: 1,
                dropped: 0
            }
        );
        assert_eq!(
            store.expire_groups(10, 0, 10).unwrap(),
            GroupSweep {
                retired: 0,
                dropped: 1
            }
        );
        assert_eq!(store.group_epoch(&group).unwrap(), None);
        assert_eq!(
            store.group_commit(&group, 3, &t0, [0; 32], 11).unwrap(),
            Sequenced::NotFound
        );
        assert_eq!(
            store
                .group_create(&group, 9, token_hash(&t1), None, 11)
                .unwrap(),
            Sequenced::Stands(9)
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_database_is_private_from_the_start_and_never_kept_through_a_link() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let path = data.join("relay.redb");
        drop(Store::open(&path).unwrap());
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&data), 0o700);
        assert_eq!(mode(&path), 0o600);
        // A database left readable by others is narrowed on the way in.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(Store::open(&path).unwrap());
        assert_eq!(mode(&path), 0o600);
        // A link where the database should be is refused, and what it
        // points at is left alone.
        let elsewhere = dir.path().join("elsewhere");
        std::fs::write(&elsewhere, b"not a database").unwrap();
        let linked = dir.path().join("linked.redb");
        std::os::unix::fs::symlink(&elsewhere, &linked).unwrap();
        assert!(Store::open(&linked).is_err());
        assert_eq!(std::fs::read(&elsewhere).unwrap(), b"not a database");
    }

    #[test]
    fn a_version_two_database_gains_the_group_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.redb");
        let alice = Identity::generate();
        {
            let store = Store::open(&path).unwrap();
            store.put_bundle(&alice.key_bundle()).unwrap();
            // As 0.8.0 left it: no group or device tables, schema 2.
            let txn = store.db.begin_write().unwrap();
            txn.delete_table(KEY_PACKAGES).unwrap();
            txn.delete_table(KEY_PACKAGES_USED).unwrap();
            txn.delete_table(KEY_PACKAGE_LAST_RESORT).unwrap();
            txn.delete_table(GROUPS).unwrap();
            txn.delete_table(DEVICE_REVOCATIONS).unwrap();
            txn.delete_table(DEVICE_REVOCATIONS_BY_ACCOUNT).unwrap();
            txn.commit().unwrap();
            store.stamp_schema(Some(2)).unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        assert!(store.bundle(&alice.user_id()).unwrap().is_some());
        assert_eq!(
            store.key_package_status(&alice.user_id()).unwrap(),
            (0, vec![])
        );
        assert_eq!(store.group_count().unwrap(), 0);
        assert!(!store.is_device_revoked(&alice.user_id()).unwrap());
        assert_eq!(store.stats().unwrap().device_revocations, 0);
        assert_eq!(store.log_head().unwrap().index, 1, "the log is untouched");
    }

    #[test]
    fn device_revocations_are_kept_once_indexed_by_account_and_logged() {
        use silver_protocol::transparency::{EntryKind, subject};
        let store = Store::in_memory().unwrap();
        let alice = Identity::generate();
        let laptop = Identity::generate();
        let phone = Identity::generate();
        store.put_bundle(&alice.key_bundle()).unwrap();
        assert!(!store.is_device_revoked(&laptop.user_id()).unwrap());
        assert!(
            store
                .device_revocation(&laptop.user_id())
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .device_revocations_by(&alice.user_id())
                .unwrap()
                .is_empty()
        );

        let first = alice.revoke_device(&laptop.user_id(), 10);
        assert_eq!(
            store.set_device_revocation(&first, false, 8).unwrap(),
            DeviceRevocationStored::New
        );
        assert!(store.is_device_revoked(&laptop.user_id()).unwrap());
        assert_eq!(
            store.device_revocation(&laptop.user_id()).unwrap(),
            Some(first.clone())
        );
        // Logged under the device, as a revocation, with the device leaf.
        let entries = store.log_since(0, 10).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[1].kind, EntryKind::Revocation);
        assert_eq!(entries[1].subject, subject(&laptop.user_id()));
        assert_eq!(entries[1].leaf, first.transparency_leaf());
        assert_eq!(
            store.log_latest(&laptop.user_id()).unwrap().unwrap().index,
            2
        );
        // A second statement about the same device changes nothing, even
        // one the caller would let replace another account's.
        let again = alice.revoke_device(&laptop.user_id(), 11);
        for replace in [false, true] {
            assert_eq!(
                store.set_device_revocation(&again, replace, 8).unwrap(),
                DeviceRevocationStored::Held
            );
        }
        assert_eq!(
            store.device_revocation(&laptop.user_id()).unwrap(),
            Some(first.clone())
        );
        assert_eq!(store.log_head().unwrap().index, 2);
        // The account's lookup finds every one it issued, in device order,
        // and another account's finds none of them.
        let second = alice.revoke_device(&phone.user_id(), 12);
        assert_eq!(
            store.set_device_revocation(&second, false, 8).unwrap(),
            DeviceRevocationStored::New
        );
        let mut expected = vec![first.clone(), second.clone()];
        expected.sort_by_key(|revocation| revocation.device);
        assert_eq!(
            store.device_revocations_by(&alice.user_id()).unwrap(),
            expected
        );
        assert!(
            store
                .device_revocations_by(&laptop.user_id())
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.stats().unwrap().device_revocations, 2);
        // Another account's statement about the same device is kept out,
        // unless the caller says it may take the place of the one held;
        // then it does, in the index and the log as well.
        let carol = Identity::generate();
        let theirs = carol.revoke_device(&laptop.user_id(), 13);
        assert_eq!(
            store.set_device_revocation(&theirs, false, 8).unwrap(),
            DeviceRevocationStored::Taken
        );
        assert_eq!(store.log_head().unwrap().index, 3);
        assert_eq!(
            store.set_device_revocation(&theirs, true, 8).unwrap(),
            DeviceRevocationStored::New
        );
        assert_eq!(
            store.device_revocation(&laptop.user_id()).unwrap(),
            Some(theirs.clone())
        );
        assert_eq!(
            store.device_revocations_by(&alice.user_id()).unwrap(),
            vec![second]
        );
        assert_eq!(
            store.device_revocations_by(&carol.user_id()).unwrap(),
            vec![theirs.clone()]
        );
        assert_eq!(
            store.log_latest(&laptop.user_id()).unwrap().unwrap().index,
            4
        );
        assert_eq!(store.stats().unwrap().device_revocations, 2);
        // An account that has issued its share gets no more.
        assert_eq!(
            store
                .set_device_revocation(&carol.revoke_device(&phone.user_id(), 14), true, 1)
                .unwrap(),
            DeviceRevocationStored::Full
        );
        // A revocation outlives the device's bundle, as an identity's does.
        store.put_bundle(&laptop.key_bundle()).unwrap();
        store.remove_user(&laptop.user_id()).unwrap();
        assert!(store.is_device_revoked(&laptop.user_id()).unwrap());
    }

    #[test]
    fn a_cut_off_device_keeps_its_bundle_and_loses_the_rest() {
        let store = Store::in_memory().unwrap();
        let alice = Identity::generate();
        let laptop = Identity::generate();
        let certificate = alice
            .certify_device(&laptop.user_id(), "laptop", 1)
            .unwrap();
        store
            .put_bundle(&laptop.key_bundle().as_device_of(certificate))
            .unwrap();
        store
            .set_one_time_prekeys(
                &laptop.user_id(),
                &[silver_protocol::PrekeySecret::generate(2, 0).one_time()],
            )
            .unwrap();
        store
            .set_key_packages(
                &laptop.user_id(),
                &[package(1, 100)],
                Some(&package(9, 100)),
            )
            .unwrap();
        store
            .enqueue(&envelope(&alice, &laptop, "hello"), 1, Limits::default())
            .unwrap();
        assert_eq!(store.stats().unwrap().devices, 1);

        let removed = store.cut_off(&laptop.user_id()).unwrap();
        assert_eq!(
            removed,
            Removed {
                had_bundle: false,
                messages: 1,
                bytes: removed.bytes,
                prekeys: 1,
                key_packages: 2,
            }
        );
        assert!(removed.bytes > 0);
        assert!(store.bundle(&laptop.user_id()).unwrap().is_some());
        assert!(store.queued(&laptop.user_id()).unwrap().is_empty());
        assert_eq!(
            store.one_time_status(&laptop.user_id()).unwrap(),
            (0, vec![])
        );
        assert_eq!(
            store.key_package_status(&laptop.user_id()).unwrap(),
            (0, vec![])
        );
        assert_eq!(store.stats().unwrap().devices, 1, "still a device");
        // The count follows the bundles: a device that drops its certificate
        // or goes altogether is one fewer; a plain identity is none.
        store.put_bundle(&laptop.key_bundle()).unwrap();
        assert_eq!(store.stats().unwrap().devices, 0);
        store.put_bundle(&alice.key_bundle()).unwrap();
        let phone = Identity::generate();
        let certificate = alice.certify_device(&phone.user_id(), "phone", 2).unwrap();
        store
            .put_bundle(&phone.key_bundle().as_device_of(certificate.clone()))
            .unwrap();
        store
            .put_bundle(&phone.key_bundle().as_device_of(certificate))
            .unwrap();
        assert_eq!(
            store.stats().unwrap().devices,
            1,
            "republished, not doubled"
        );
        store.remove_user(&phone.user_id()).unwrap();
        assert_eq!(store.stats().unwrap().devices, 0);
    }

    #[test]
    fn a_user_is_removed_from_every_table_and_nobody_else_is() {
        let store = Store::in_memory().unwrap();
        let bob = Identity::generate();
        let carol = Identity::generate();
        for who in [&bob, &carol] {
            let signed = silver_protocol::PrekeySecret::generate(1, 0);
            store
                .put_bundle(&who.key_bundle_with(silver_protocol::Prekeys::classical(
                    signed.signed_by(who),
                    vec![silver_protocol::PrekeySecret::generate(2, 0).one_time()],
                )))
                .unwrap();
            store
                .set_one_time_prekeys(
                    &who.user_id(),
                    &[silver_protocol::PrekeySecret::generate(2, 0).one_time()],
                )
                .unwrap();
            store
                .set_pq_one_time_prekeys(
                    &who.user_id(),
                    &[PqPrekeySecret::generate(3, 0).signed_by(who)],
                )
                .unwrap();
            let alice = Identity::generate();
            for text in ["one", "two"] {
                store
                    .enqueue(&envelope(&alice, who, text), 1, Limits::default())
                    .unwrap();
            }
        }
        store.take_one_time_prekey(&bob.user_id()).unwrap();
        assert_eq!(store.users().unwrap().len(), 2);
        let (count, bytes) = store.usage(&bob.user_id()).unwrap();
        assert_eq!(count, 2);
        assert!(bytes > 0);

        let removed = store.remove_user(&bob.user_id()).unwrap();
        assert!(removed.had_bundle);
        assert_eq!(removed.messages, 2);
        assert_eq!(removed.bytes, bytes);
        assert_eq!(
            removed.prekeys, 1,
            "the pq one; the x25519 one was handed out"
        );
        assert!(store.bundle(&bob.user_id()).unwrap().is_none());
        assert_eq!(store.usage(&bob.user_id()).unwrap(), (0, 0));
        assert!(store.queued(&bob.user_id()).unwrap().is_empty());
        assert_eq!(store.one_time_status(&bob.user_id()).unwrap(), (0, vec![]));
        assert_eq!(
            store.pq_one_time_status(&bob.user_id()).unwrap(),
            (0, vec![])
        );
        assert_eq!(store.users().unwrap(), vec![carol.user_id()]);
        assert_eq!(store.queued(&carol.user_id()).unwrap().len(), 2);
        assert_eq!(store.stats().unwrap().messages, 2);
        // Removing again is a harmless no-op.
        assert_eq!(
            store.remove_user(&bob.user_id()).unwrap(),
            Removed::default()
        );
    }

    #[test]
    fn lifecycle_statements_round_trip_and_outlive_the_user() {
        let store = Store::in_memory().unwrap();
        let old = Identity::generate();
        let new = Identity::generate();
        assert!(!store.is_revoked(&old.user_id()).unwrap());
        assert!(store.revocation(&old.user_id()).unwrap().is_none());

        let revocation = old.revocation(1000);
        store.set_revocation(&revocation).unwrap();
        assert!(store.is_revoked(&old.user_id()).unwrap());
        assert_eq!(store.revocation(&old.user_id()).unwrap(), Some(revocation));

        let succession = old.succeed_to(&new, 2000);
        store.set_succession(&succession).unwrap();
        assert_eq!(
            store.succession(&old.user_id()).unwrap(),
            Some(succession.clone())
        );
        // Keyed by the old identity; the successor is not "the one who moved".
        assert!(store.succession(&new.user_id()).unwrap().is_none());

        // A revocation is permanent: removing the user does not lift it, so a
        // revoked key can never be re-registered.
        store.remove_user(&old.user_id()).unwrap();
        assert!(store.is_revoked(&old.user_id()).unwrap());
        assert_eq!(store.succession(&old.user_id()).unwrap(), Some(succession));
    }

    #[test]
    fn the_log_records_each_change_once_and_pages_in_order() {
        use silver_protocol::transparency::{EntryKind, LogHead};
        let store = Store::in_memory().unwrap();
        assert_eq!(store.log_head().unwrap(), LogHead::EMPTY);
        let alice = Identity::generate();
        let bundle = |prekey_id| {
            alice.key_bundle_with(silver_protocol::Prekeys::classical(
                silver_protocol::PrekeySecret::generate(prekey_id, 0).signed_by(&alice),
                Vec::new(),
            ))
        };
        let b1 = bundle(1);
        store.put_bundle(&b1).unwrap();
        store.put_bundle(&b1).unwrap(); // the same again: nothing new to log
        assert_eq!(store.log_head().unwrap().index, 1);
        let b2 = bundle(2);
        store.put_bundle(&b2).unwrap();
        assert_eq!(store.log_head().unwrap().index, 2);
        let latest = store.log_latest(&alice.user_id()).unwrap().unwrap();
        assert_eq!(latest.index, 2);
        assert_eq!(latest.leaf, b2.transparency_leaf());
        assert!(
            store
                .log_latest(&Identity::generate().user_id())
                .unwrap()
                .is_none()
        );

        // Statements are logged too, and do not count as a bundle change.
        store.set_revocation(&alice.revocation(5)).unwrap();
        assert_eq!(store.log_head().unwrap().index, 3);
        assert_eq!(
            store.log_latest(&alice.user_id()).unwrap().unwrap().index,
            3
        );
        store.put_bundle(&b2).unwrap();
        assert_eq!(store.log_head().unwrap().index, 3);

        // Pages chain, in order.
        let page = store.log_since(0, 2).unwrap();
        assert_eq!(page.len(), 2);
        assert!(page[0].follows(&LogHead::EMPTY));
        assert!(page[1].follows(&page[0].head()));
        assert_eq!(page[0].kind, EntryKind::Bundle);
        let rest = store.log_since(2, 10).unwrap();
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].kind, EntryKind::Revocation);
        assert_eq!(rest[0].head(), store.log_head().unwrap());
        assert!(store.log_since(3, 10).unwrap().is_empty());

        // Append-only: removing the user removes nothing from it.
        store.remove_user(&alice.user_id()).unwrap();
        assert_eq!(store.log_head().unwrap().index, 3);
        assert_eq!(store.log_len().unwrap(), 3);
    }

    #[test]
    fn an_older_database_gets_its_log_seeded_on_opening() {
        use silver_protocol::transparency::EntryKind;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.redb");
        let alice = Identity::generate();
        let bob = Identity::generate();
        let successor = Identity::generate();
        {
            let store = Store::open(&path).unwrap();
            store.put_bundle(&alice.key_bundle()).unwrap();
            store.put_bundle(&bob.key_bundle()).unwrap();
            store
                .set_succession(&bob.succeed_to(&successor, 1))
                .unwrap();
            // As a relay before the log left it: no log tables, schema 1.
            let txn = store.db.begin_write().unwrap();
            txn.delete_table(LOG).unwrap();
            txn.delete_table(LOG_LATEST).unwrap();
            txn.commit().unwrap();
            store.stamp_schema(Some(1)).unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        assert_eq!(
            store.log_head().unwrap().index,
            3,
            "two bundles, one succession"
        );
        let entries = store.log_since(0, 10).unwrap();
        assert_eq!(
            entries
                .iter()
                .filter(|e| e.kind == EntryKind::Bundle)
                .count(),
            2
        );
        assert_eq!(entries[2].kind, EntryKind::Succession);
        assert_eq!(
            store.log_latest(&alice.user_id()).unwrap().unwrap().leaf,
            alice.key_bundle().transparency_leaf()
        );
        // Republishing an unchanged bundle after seeding adds nothing.
        store.put_bundle(&alice.key_bundle()).unwrap();
        assert_eq!(store.log_head().unwrap().index, 3);
    }

    #[test]
    fn a_new_database_is_stamped_and_an_unstamped_one_is_brought_along() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.redb");
        let bob = Identity::generate();
        {
            let store = Store::open(&path).unwrap();
            assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
            store.put_bundle(&bob.key_bundle()).unwrap();
            // As 0.6.0 left it: tables, data, no version.
            store.stamp_schema(None).unwrap();
            assert_eq!(store.schema_version().unwrap(), 0);
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(store.schema_version().unwrap(), SCHEMA_VERSION);
        assert!(store.bundle(&bob.user_id()).unwrap().is_some());
        assert!(Store::in_memory().unwrap().schema_version().unwrap() == SCHEMA_VERSION);
    }

    #[test]
    fn a_database_from_a_newer_relay_is_refused_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.redb");
        let bob = Identity::generate();
        {
            let store = Store::open(&path).unwrap();
            store.put_bundle(&bob.key_bundle()).unwrap();
            store.stamp_schema(Some(SCHEMA_VERSION + 1)).unwrap();
        }
        let err = Store::open(&path).err().expect("refused");
        assert_eq!(
            err.downcast_ref::<SchemaTooNew>(),
            Some(&SchemaTooNew {
                found: SCHEMA_VERSION + 1,
                supported: SCHEMA_VERSION
            })
        );
        assert!(err.to_string().contains("newer"), "{err}");
        // Still as the newer relay left it, for that relay to open.
        let db = Database::open(&path).unwrap();
        let txn = db.begin_read().unwrap();
        let version = txn
            .open_table(META)
            .unwrap()
            .get(SCHEMA)
            .unwrap()
            .map(|g| g.value());
        assert_eq!(version, Some(SCHEMA_VERSION + 1));
    }

    #[test]
    fn bans_and_settings_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.redb");
        {
            let store = Store::open(&path).unwrap();
            store
                .set_ban(
                    "address:203.0.113.9",
                    &Ban {
                        since_ms: 5,
                        note: "flood".into(),
                    },
                )
                .unwrap();
            store.set_ban("identity:abc", &Ban::default()).unwrap();
            assert!(store.remove_ban("identity:abc").unwrap());
            assert!(!store.remove_ban("identity:abc").unwrap());
            store
                .set_admin_setting("invite_token", Some("new-token"))
                .unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(
            store.bans().unwrap(),
            vec![(
                "address:203.0.113.9".to_owned(),
                Ban {
                    since_ms: 5,
                    note: "flood".into()
                }
            )]
        );
        assert_eq!(
            store.admin_setting("invite_token").unwrap().as_deref(),
            Some("new-token")
        );
        store.set_admin_setting("invite_token", None).unwrap();
        assert_eq!(store.admin_setting("invite_token").unwrap(), None);
    }

    #[test]
    fn one_time_ml_kem_keys_are_handed_out_once_signature_and_all() {
        let store = Store::in_memory().unwrap();
        let bob = Identity::generate();
        let me = bob.user_id();
        let keys: Vec<_> = (1..=3)
            .map(|i| PqPrekeySecret::generate(i, 0).signed_by(&bob))
            .collect();
        store.set_pq_one_time_prekeys(&me, &keys).unwrap();
        assert_eq!(store.pq_one_time_status(&me).unwrap(), (3, vec![]));
        // The classical deposit is a different one.
        assert_eq!(store.one_time_status(&me).unwrap(), (0, vec![]));

        let first = store.take_pq_one_time_prekey(&me).unwrap().unwrap();
        assert_eq!(first, keys[0]);
        assert!(first.verify(&me).is_ok());
        assert_eq!(store.pq_one_time_status(&me).unwrap(), (2, vec![1]));
        // Relisting the handed-out key does not bring it back; dropping it
        // from the list is the client acknowledging the handout.
        store.set_pq_one_time_prekeys(&me, &keys).unwrap();
        assert_eq!(store.pq_one_time_status(&me).unwrap(), (2, vec![1]));
        store.set_pq_one_time_prekeys(&me, &keys[1..]).unwrap();
        assert_eq!(store.pq_one_time_status(&me).unwrap(), (2, vec![]));
        assert_eq!(store.take_pq_one_time_prekey(&me).unwrap().unwrap().id, 2);
        assert_eq!(store.take_pq_one_time_prekey(&me).unwrap().unwrap().id, 3);
        assert!(store.take_pq_one_time_prekey(&me).unwrap().is_none());
        // A client that stops publishing ML-KEM keys leaves none behind.
        store.set_pq_one_time_prekeys(&me, &keys).unwrap();
        store.set_pq_one_time_prekeys(&me, &[]).unwrap();
        assert_eq!(store.pq_one_time_status(&me).unwrap(), (0, vec![]));
    }

    fn envelope(from: &Identity, to: &Identity, text: &str) -> Envelope {
        seal(from, &to.key_bundle(), Content::text(text), 0).unwrap()
    }

    #[test]
    fn bundles_round_trip() {
        let store = Store::in_memory().unwrap();
        let id = Identity::generate();
        assert!(store.bundle(&id.user_id()).unwrap().is_none());
        store.put_bundle(&id.key_bundle()).unwrap();
        assert_eq!(store.bundle(&id.user_id()).unwrap(), Some(id.key_bundle()));
        assert_eq!(store.stats().unwrap().bundles, 1);
    }

    #[test]
    fn one_time_prekeys_are_handed_out_once_and_reconciled() {
        use silver_protocol::PrekeySecret;
        let store = Store::in_memory().unwrap();
        let bob = Identity::generate();
        let keys: Vec<OneTimePrekey> = (1..=3)
            .map(|i| PrekeySecret::generate(i, 0).one_time())
            .collect();
        store.set_one_time_prekeys(&bob.user_id(), &keys).unwrap();
        assert_eq!(store.one_time_status(&bob.user_id()).unwrap(), (3, vec![]));

        // Handed out in id order, each exactly once.
        let first = store.take_one_time_prekey(&bob.user_id()).unwrap().unwrap();
        assert_eq!(first, keys[0]);
        assert_eq!(store.one_time_status(&bob.user_id()).unwrap(), (2, vec![1]));

        // Bob republishes the same list (he does not know yet): id 1 is not
        // stored again, a new id 4 is.
        let mut relisted = keys.clone();
        relisted.push(PrekeySecret::generate(4, 0).one_time());
        store
            .set_one_time_prekeys(&bob.user_id(), &relisted)
            .unwrap();
        assert_eq!(store.one_time_status(&bob.user_id()).unwrap(), (3, vec![1]));

        // Once Bob drops id 1 and 2 from his list, both are forgotten.
        store
            .set_one_time_prekeys(&bob.user_id(), &relisted[2..])
            .unwrap();
        assert_eq!(store.one_time_status(&bob.user_id()).unwrap(), (2, vec![]));
        assert_eq!(
            store
                .take_one_time_prekey(&bob.user_id())
                .unwrap()
                .unwrap()
                .id,
            3
        );
        assert_eq!(
            store
                .take_one_time_prekey(&bob.user_id())
                .unwrap()
                .unwrap()
                .id,
            4
        );
        assert!(
            store
                .take_one_time_prekey(&bob.user_id())
                .unwrap()
                .is_none()
        );
        // Other users are untouched.
        assert!(
            store
                .take_one_time_prekey(&Identity::generate().user_id())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn blob_chunks_are_stored_once_capped_and_expired() {
        let store = Store::in_memory().unwrap();
        // Every chunk is charged at least the overhead, so the caps are
        // counted in it here.
        let c = CHUNK_OVERHEAD_BYTES;
        let limits = BlobLimits {
            max_blob_bytes: 2 * c,
            max_total_bytes: 3 * c,
        };
        let over = vec![7u8; c as usize + 1];
        let id = "a".repeat(32);
        assert_eq!(
            store
                .put_blob_chunk(&id, 0, 2, b"12345", 1, limits)
                .unwrap(),
            BlobPut::Stored { complete: false }
        );
        assert_eq!(
            store
                .put_blob_chunk(&id, 0, 2, b"12345", 1, limits)
                .unwrap(),
            BlobPut::Duplicate
        );
        assert_eq!(
            store.put_blob_chunk(&id, 1, 3, b"1", 1, limits).unwrap(),
            BlobPut::Mismatch
        );
        assert_eq!(
            store.put_blob_chunk(&id, 2, 2, b"1", 1, limits).unwrap(),
            BlobPut::Mismatch
        );
        assert_eq!(
            store.put_blob_chunk(&id, 1, 2, &over, 1, limits).unwrap(),
            BlobPut::TooLarge
        );
        assert_eq!(
            store
                .put_blob_chunk(&id, 1, 2, b"12345", 1, limits)
                .unwrap(),
            BlobPut::Stored { complete: true }
        );
        let meta = store.blob_meta(&id).unwrap().unwrap();
        assert!(meta.is_complete() && meta.bytes == 2 * c);
        assert_eq!(store.blob_chunk(&id, 1).unwrap().unwrap(), b"12345");
        assert!(store.blob_chunk(&id, 2).unwrap().is_none());
        // The relay-wide cap counts every blob.
        let other = "b".repeat(32);
        assert_eq!(
            store
                .put_blob_chunk(&other, 0, 1, &over, 2, limits)
                .unwrap(),
            BlobPut::StorageFull
        );
        assert_eq!(
            store
                .put_blob_chunk(&other, 0, 1, b"12345", 2, limits)
                .unwrap(),
            BlobPut::Stored { complete: true }
        );
        let stats = store.stats().unwrap();
        assert_eq!((stats.blobs, stats.blob_bytes), (2, 3 * c));
        // An empty chunk is charged like any other: the cap is full now.
        let third = "c".repeat(32);
        assert_eq!(
            store.put_blob_chunk(&third, 0, 1, b"", 2, limits).unwrap(),
            BlobPut::StorageFull
        );
        // Expiry frees the space.
        assert_eq!(store.expire_blobs(2).unwrap(), 1);
        assert!(store.blob_meta(&id).unwrap().is_none());
        assert!(store.blob_chunk(&id, 0).unwrap().is_none());
        assert_eq!(store.stats().unwrap().blob_bytes, c);
    }

    #[test]
    fn mailbox_keeps_order_and_acks_by_id() {
        let store = Store::in_memory().unwrap();
        let (alice, bob, carol) = (
            Identity::generate(),
            Identity::generate(),
            Identity::generate(),
        );
        let first = envelope(&alice, &bob, "first");
        let second = envelope(&alice, &bob, "second");
        assert_eq!(
            store.enqueue(&first, 1, Limits::default()).unwrap(),
            Enqueue::Stored
        );
        assert_eq!(
            store.enqueue(&second, 2, Limits::default()).unwrap(),
            Enqueue::Stored
        );
        assert_eq!(
            store.enqueue(&first, 3, Limits::default()).unwrap(),
            Enqueue::Duplicate
        );

        let queued = store.queued(&bob.user_id()).unwrap();
        assert_eq!(queued, vec![first.clone(), second.clone()]);
        assert_eq!(store.queued_count(&bob.user_id()).unwrap(), 2);
        assert!(store.queued(&carol.user_id()).unwrap().is_empty());

        // Only the owner can acknowledge, and only once.
        assert!(!store.ack(&carol.user_id(), &first.id).unwrap());
        assert!(store.ack(&bob.user_id(), &first.id).unwrap());
        assert!(!store.ack(&bob.user_id(), &first.id).unwrap());
        assert_eq!(store.queued(&bob.user_id()).unwrap(), vec![second.clone()]);
        assert!(store.ack(&bob.user_id(), &second.id).unwrap());
        assert_eq!(store.stats().unwrap(), Stats::default());
    }

    #[test]
    fn limits_are_enforced() {
        let store = Store::in_memory().unwrap();
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let two = Limits {
            max_messages: 2,
            max_bytes: u64::MAX,
            ..Limits::default()
        };
        assert_eq!(
            store.enqueue(&envelope(&alice, &bob, "a"), 0, two).unwrap(),
            Enqueue::Stored
        );
        assert_eq!(
            store.enqueue(&envelope(&alice, &bob, "b"), 0, two).unwrap(),
            Enqueue::Stored
        );
        assert_eq!(
            store.enqueue(&envelope(&alice, &bob, "c"), 0, two).unwrap(),
            Enqueue::MailboxFull
        );

        let tiny = Limits {
            max_messages: u64::MAX,
            max_bytes: 10,
            ..Limits::default()
        };
        let store = Store::in_memory().unwrap();
        assert_eq!(
            store
                .enqueue(&envelope(&alice, &bob, "a"), 0, tiny)
                .unwrap(),
            Enqueue::MailboxFull
        );

        // The relay-wide cap counts every mailbox together, and frees as
        // mail is acknowledged: without it a stranger fills the disk with
        // envelopes for recipients that will never read them.
        let store = Store::in_memory().unwrap();
        let small = Limits {
            max_total_bytes: 900,
            ..Limits::default()
        };
        let mut stored = Vec::new();
        for i in 0..100 {
            let envelope = envelope(&alice, &bob, &format!("m{i}"));
            match store.enqueue(&envelope, 0, small).unwrap() {
                Enqueue::Stored => stored.push(envelope),
                Enqueue::StorageFull => break,
                other => panic!("{other:?}"),
            }
        }
        assert!(!stored.is_empty(), "the first ones fit");
        assert!(stored.len() < 100, "the cap bites");
        assert_eq!(
            store
                .enqueue(&envelope(&alice, &bob, "over"), 0, small)
                .unwrap(),
            Enqueue::StorageFull
        );
        store.ack(&bob.user_id(), &stored[0].id).unwrap();
        assert_eq!(
            store
                .enqueue(&envelope(&alice, &bob, "after"), 0, small)
                .unwrap(),
            Enqueue::Stored,
            "acknowledged mail gives the room back"
        );
    }

    /// A mailbox cap of zero is no cap, not a mailbox that refuses
    /// everything.
    ///
    /// `count >= 0` is true of every mailbox, so `--max-mailbox-messages
    /// 0` used to give a relay that answered "mailbox full" to every
    /// message for every recipient, silently and with nothing in the log
    /// to say why. Zero is no cap for `--mailbox-storage-mib` and
    /// `--max-identities`, which document it; these two now agree.
    #[test]
    fn a_mailbox_cap_of_zero_is_no_cap() {
        let store = Store::in_memory().unwrap();
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let no_caps = Limits {
            max_messages: 0,
            max_bytes: 0,
            max_total_bytes: 0,
        };
        for i in 0..8 {
            assert_eq!(
                store
                    .enqueue(&envelope(&alice, &bob, &format!("m{i}")), 100, no_caps)
                    .unwrap(),
                Enqueue::Stored,
                "message {i} was refused by a cap that is turned off"
            );
        }
        assert_eq!(store.queued(&bob.user_id()).unwrap().len(), 8);

        // A cap that is set still caps.
        let one = Limits {
            max_messages: 1,
            max_bytes: 0,
            max_total_bytes: 0,
        };
        let carol = Identity::generate();
        assert_eq!(
            store
                .enqueue(&envelope(&alice, &carol, "first"), 100, one)
                .unwrap(),
            Enqueue::Stored
        );
        assert_eq!(
            store
                .enqueue(&envelope(&alice, &carol, "second"), 100, one)
                .unwrap(),
            Enqueue::MailboxFull
        );

        // And a byte cap near the top of the range refuses rather than
        // wrapping into acceptance.
        let huge = Limits {
            max_messages: 0,
            max_bytes: u64::MAX,
            max_total_bytes: u64::MAX,
        };
        let dave = Identity::generate();
        assert_eq!(
            store
                .enqueue(&envelope(&alice, &dave, "fits"), 100, huge)
                .unwrap(),
            Enqueue::Stored,
            "a cap of u64::MAX accepts; the addition must not wrap"
        );
    }

    #[test]
    fn expiry_removes_old_entries_only() {
        let store = Store::in_memory().unwrap();
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let old = envelope(&alice, &bob, "old");
        let fresh = envelope(&alice, &bob, "fresh");
        store.enqueue(&old, 100, Limits::default()).unwrap();
        store.enqueue(&fresh, 200, Limits::default()).unwrap();
        assert_eq!(store.expire(150).unwrap(), 1);
        assert_eq!(store.queued(&bob.user_id()).unwrap(), vec![fresh.clone()]);
        assert_eq!(store.stats().unwrap().messages, 1);
        // The expired id is forgotten, so a resend is stored again.
        assert_eq!(
            store.enqueue(&old, 300, Limits::default()).unwrap(),
            Enqueue::Stored
        );
    }

    /// An acknowledgement arriving while the sweep runs must not be
    /// charged for twice.
    ///
    /// The sweep used to list its victims in a read transaction, end it,
    /// and remove them in a write transaction opened afterwards. A read
    /// transaction blocks no writer, so an acknowledgement could land in
    /// between, take its entry out of the mailbox and subtract its size --
    /// and the sweep would subtract the same size again for an entry that
    /// was no longer there. What that costs is the mail it did *not*
    /// touch: the over-subtraction comes out of the accounting for
    /// messages still queued, so the usage a quota is checked against
    /// sits below the truth and `MAILBOX_BYTES` drifts away from the
    /// store it describes. `saturating_sub` stopped it wrapping and hid
    /// it, which is why the mailbox has to be left non-empty here -- with
    /// everything gone, both the right answer and the wrong one floor at
    /// zero and the bug is invisible.
    #[test]
    fn a_sweep_racing_an_acknowledgement_keeps_the_accounting_exact() {
        for round in 0..40u64 {
            let store = std::sync::Arc::new(Store::in_memory().unwrap());
            let (alice, bob) = (Identity::generate(), Identity::generate());
            let bob_id = bob.user_id();

            // Old enough to sweep, and all of them acknowledged as it runs.
            let old: Vec<_> = (0..24)
                .map(|i| envelope(&alice, &bob, &format!("old{i}")))
                .collect();
            for e in &old {
                store.enqueue(e, 100, Limits::default()).unwrap();
            }
            // Too new to sweep, never acknowledged: this is the mail whose
            // accounting a double subtraction eats into.
            let kept: Vec<_> = (0..4)
                .map(|i| envelope(&alice, &bob, &format!("kept{i}")))
                .collect();
            for e in &kept {
                store.enqueue(e, 900, Limits::default()).unwrap();
            }
            let sweeper = {
                let store = std::sync::Arc::clone(&store);
                std::thread::spawn(move || store.expire(500).unwrap())
            };
            let acker = {
                let store = std::sync::Arc::clone(&store);
                let ids: Vec<String> = old.iter().map(|e| e.id.clone()).collect();
                std::thread::spawn(move || {
                    // Varied per round so the acknowledgements land at
                    // different points of the sweep's scan.
                    std::thread::sleep(std::time::Duration::from_micros(round * 15));
                    for id in ids {
                        let _ = store.ack(&bob_id, &id);
                    }
                })
            };
            acker.join().unwrap();
            sweeper.join().unwrap();

            // However the two interleaved, the four newest are untouched
            // and the accounting describes exactly them.
            let left = store.queued(&bob_id).unwrap();
            assert_eq!(left.len(), 4, "round {round}: the sweep took live mail");
            let (count, bytes) = store.usage(&bob_id).unwrap();
            assert_eq!(
                count, 4,
                "round {round}: four messages are queued, so usage must say four"
            );
            assert_eq!(
                store.stats().unwrap().bytes,
                bytes,
                "round {round}: one mailbox holds everything, so the two agree"
            );
            assert!(
                bytes > 0,
                "round {round}: four queued messages cannot weigh nothing -- the sweep charged for mail an acknowledgement had already paid for"
            );
        }
    }

    /// An id is the client's to choose, so the same one can be queued again
    /// once the first is out of the way. A sweep that then removed the id's
    /// index would take the *new* entry's index with it, and the message it
    /// points at could be stored a second time and delivered twice.
    #[test]
    fn a_sweep_leaves_the_index_of_a_message_reusing_an_expired_id() {
        let store = Store::in_memory().unwrap();
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let bob_id = bob.user_id();
        let first = envelope(&alice, &bob, "first");
        store.enqueue(&first, 100, Limits::default()).unwrap();
        assert!(store.ack(&bob_id, &first.id).unwrap());
        // The same id again, after the sweep's cutoff.
        store.enqueue(&first, 900, Limits::default()).unwrap();

        // The cutoff catches nothing: the only entry is newer than it. The
        // old victim list is what would have carried the stale id.
        assert_eq!(store.expire(500).unwrap(), 0);
        assert_eq!(store.queued(&bob_id).unwrap(), vec![first.clone()]);
        assert_eq!(
            store.enqueue(&first, 950, Limits::default()).unwrap(),
            Enqueue::Duplicate,
            "the index still covers the queued message, so a resend is caught"
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_database_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state").join("relay.redb");
        let _store = Store::open(&path).unwrap();
        let dir_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!((dir_mode, file_mode), (0o700, 0o600));
    }

    #[test]
    fn data_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.redb");
        let (alice, bob) = (Identity::generate(), Identity::generate());
        let env = envelope(&alice, &bob, "persist me");
        {
            let store = Store::open(&path).unwrap();
            store.put_bundle(&bob.key_bundle()).unwrap();
            store.enqueue(&env, 1, Limits::default()).unwrap();
        }
        let store = Store::open(&path).unwrap();
        assert_eq!(
            store.bundle(&bob.user_id()).unwrap(),
            Some(bob.key_bundle())
        );
        assert_eq!(store.queued(&bob.user_id()).unwrap(), vec![env]);
    }
}
