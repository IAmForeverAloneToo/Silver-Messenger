//! Application state, key handling and command dispatch.

mod backup;
mod bounds;
mod devices;
mod everyday;
mod groups;
mod journal;
mod pairing;
mod typing;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{
    self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind,
};
use ratatui::layout::Rect;
use silver_client::files::MAX_ALIAS_CHARS;
use silver_client::sequence::{self, SequenceCheck};
use silver_client::{
    Client, ClientError, ClientEvent, Contact, ContactRequest, Conversation, Delivery, DeviceLink,
    Direction, FileInfo, HeldMessage, HistoryEntry, InviteLink, Progress, Reaction, ReceiptQueue,
    Store,
};
use silver_protocol::envelope::{ReceiptKind, capability};
use silver_protocol::{Content, KeyBundle, Message, UserId, now_ms};
use tokio::sync::mpsc;

use crate::clipboard::{Clipboard, Copied};
use crate::commands;
use crate::glyphs::{Glyphs, Marks};
use crate::notify::{Notifier, NotifyMode};
use crate::theme::{Theme, ThemeName};
use crate::{preview, qr, ui};

const TOAST_TTL: Duration = Duration::from_secs(6);
/// How long a toast stands before typing may clear it.
const TOAST_READ: Duration = Duration::from_millis(1500);
/// A second Ctrl-C within this long quits.
const QUIT_CONFIRM: Duration = Duration::from_secs(3);
const SCROLL_STEP: usize = 5;
const MOUSE_SCROLL_STEP: usize = 3;
const HISTORY_LIMIT: usize = 200;
const SEARCH_LIMIT: usize = 30;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Connection {
    Connecting,
    Connected,
    Disconnected,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    /// A row of a QR code: drawn dark on light, unwrapped, without a clock.
    Code,
}

/// One row in a conversation.
pub struct ChatLine {
    pub id: String,
    pub direction: Direction,
    pub timestamp_ms: u64,
    pub text: String,
    /// The relay has accepted this outgoing message.
    pub delivered: bool,
    /// The relay refused this outgoing message for good.
    pub failed: bool,
    /// For sent messages: the furthest receipt the peer returned.
    pub receipt: Option<ReceiptKind>,
    /// For received files: where the file was saved.
    pub file: Option<PathBuf>,
    /// For received files not fetched yet: how to fetch it.
    pub pending: Option<FileInfo>,
    /// In a group: who wrote it (`None` for our own lines and for notes
    /// about the group).
    pub sender: Option<UserId>,
    /// A note this client wrote about the conversation rather than a
    /// message somebody sent; `None` for a line written before the flag
    /// existed. See [`ChatLine::is_note`].
    pub note: Option<bool>,
    /// The message this one answers, if it is a reply.
    pub reply_to: Option<String>,
    /// The text was replaced by an edit.
    pub edited: bool,
    /// Its author deleted it for everyone; a placeholder shows.
    pub deleted: bool,
    /// The reactions to it, one per person (`from` `None`: one's own).
    pub reactions: Vec<Reaction>,
    /// The conversation's disappearing-message timer when it was sent or
    /// received, in seconds; 0 for none.
    pub expire_after_s: u64,
    /// When a received message was first shown, from which its timer
    /// runs.
    pub read_at_ms: Option<u64>,
}

impl ChatLine {
    /// A line with the essentials only: not delivered yet, no receipt, no
    /// file, no sender, nothing of section 4.7 about it.
    pub fn new(
        id: impl Into<String>,
        direction: Direction,
        timestamp_ms: u64,
        text: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            direction,
            timestamp_ms,
            text: text.into(),
            delivered: false,
            failed: false,
            receipt: None,
            file: None,
            pending: None,
            sender: None,
            note: Some(false),
            reply_to: None,
            edited: false,
            deleted: false,
            reactions: Vec::new(),
            expire_after_s: 0,
            read_at_ms: None,
        }
    }

    /// A line as the history keeps it. `downloads` is where received
    /// files are written, which is the only place a saved file can be.
    fn from_history(h: HistoryEntry, delivered: bool, downloads: &std::path::Path) -> Self {
        // The saved path is data the download wrote. Older histories have
        // it only inside the text, which is the sender's, so a path
        // parsed out of one counts only where a received file could
        // actually be: `[file] x → /home/me/.local/…/identity.json` in a
        // message body is a claim about somebody else's file. A path from
        // a sibling device's snapshot names that device's directory, and
        // is left alone here for the same reason.
        let file = match (&h.saved, h.direction) {
            (Some(saved), _) => Some(saved.clone()),
            (None, Direction::Received) => saved_file_path(&h.text),
            (None, Direction::Sent) => None,
        }
        .filter(|p| p.starts_with(downloads));
        // A file still waits until its line says where it went.
        let pending = h.file.filter(|_| file.is_none());
        Self {
            id: h.id,
            direction: h.direction,
            timestamp_ms: h.timestamp_ms,
            text: h.text,
            delivered,
            failed: false,
            receipt: h.receipt,
            file,
            pending,
            sender: h.from,
            note: h.note,
            reply_to: h.reply_to,
            edited: h.edited,
            deleted: h.deleted,
            reactions: h.reactions,
            expire_after_s: h.expire_after_s,
            read_at_ms: h.read_at_ms,
        }
    }

    /// When this message goes, if it has a timer and its clock runs.
    pub fn expires_at_ms(&self) -> Option<u64> {
        silver_client::everyday::expires_at(
            self.direction,
            self.timestamp_ms,
            self.read_at_ms,
            self.expire_after_s,
        )
    }

    /// A note about the conversation rather than a message in it.
    /// A note this client wrote about the conversation — someone joined,
    /// the timer changed — rather than a message somebody sent.
    ///
    /// A note is dimmed, loses its author when read aloud, and is skipped
    /// by `/reply`, `/react`, `/edit` and `/delete`, so a received
    /// message that passed for one would be a message its sender could
    /// dress up as the group's own voice. The flag says which it is;
    /// only lines written before 0.11.0 fall back to the old guess, and
    /// no new line adds to them.
    pub fn is_note(&self) -> bool {
        match self.note {
            Some(note) => note,
            None => {
                self.direction == Direction::Received
                    && self.sender.is_none()
                    && self.text.starts_with("· ")
            }
        }
    }

    /// A file, fetched or waiting.
    pub fn is_file(&self) -> bool {
        self.file.is_some() || self.pending.is_some() || self.text.starts_with("[file] ")
    }
}

/// What a file line says after the path of a file written under the data
/// key.
const ENCRYPTED_MARK: &str = " (encrypted)";
/// Where `/open` puts the private plain copy of an encrypted file, under
/// `downloads/`; emptied at start and at exit.
const OPEN_DIR: &str = ".open";

/// What the toast says once a file is sent: its name and size, and that
/// a picture went without its location and camera details.
pub(crate) fn sent_note(info: &FileInfo, stripped: bool) -> String {
    if stripped {
        format!(
            "Sent {}, without its location and camera details (/send --original keeps them).",
            info.label()
        )
    } else {
        format!("Sent {}", info.label())
    }
}

/// The saved location a file line names, if it does: `[file] name (size)
/// → /path` (or `->` in ASCII), `(encrypted)` after the path or not.
fn saved_file_path(text: &str) -> Option<PathBuf> {
    let rest = text.strip_prefix("[file] ")?;
    let path = rest
        .rsplit_once(" → ")
        .or_else(|| rest.rsplit_once(" -> "))
        .map(|(_, path)| path.trim())?;
    let path = path
        .strip_suffix(ENCRYPTED_MARK.trim_start())
        .map_or(path, str::trim_end);
    (!path.is_empty()).then(|| PathBuf::from(path))
}

/// One row in the system pane.
pub struct SystemLine {
    pub timestamp_ms: u64,
    pub level: Level,
    pub text: String,
}

/// The relay out of reach: see [`App::note_outage`].
struct Outage {
    since: Instant,
    tries: u32,
    /// The System line as last written, to know it is still the last.
    text: String,
}

/// Why the relay is out of reach, in words; what is not one of the usual
/// network failures is given as it came, since it may matter (a
/// certificate, a refusal).
fn outage_cause(reason: &str) -> String {
    let lower = reason.to_lowercase();
    // Tor's own words say more than any of the guesses below.
    if reason.contains("Tor") {
        reason.to_owned()
    } else if lower.contains("connection refused") {
        "nothing answers at its address".to_owned()
    } else if lower.contains("reset")
        || lower.contains("without closing handshake")
        || lower.contains("broken pipe")
    {
        "the connection was cut".to_owned()
    } else if lower.contains("timed out") || lower.contains("timeout") {
        "it did not answer in time".to_owned()
    } else if lower.contains("lookup address")
        || lower.contains("name or service not known")
        || lower.contains("no such host")
        || lower.contains("dns")
    {
        "its name could not be looked up (offline?)".to_owned()
    } else if lower.contains("network is unreachable") || lower.contains("no route to host") {
        "this computer has no network route to it (offline?)".to_owned()
    } else {
        reason.to_owned()
    }
}

/// `30m`, `8h`, `2d` or `1w` as a span of time; nothing else.
fn parse_span(text: &str) -> Option<Duration> {
    let text = text.trim();
    let unit = text.chars().last()?;
    let n: u64 = text[..text.len() - unit.len_utf8()].parse().ok()?;
    let secs = match unit {
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        'w' => 604_800,
        _ => return None,
    };
    if n == 0 {
        return None;
    }
    Some(Duration::from_secs(n.checked_mul(secs)?))
}

/// An outage's length in words: seconds, then minutes, then hours.
fn outage_length(d: Duration) -> String {
    let s = d.as_secs();
    match s {
        0..=89 => format!("{}s", s.max(1)),
        90..=5399 => format!("{} minutes", (s + 30) / 60),
        _ => format!("{:.1} hours", s as f64 / 3600.0),
    }
}

/// What the message pane shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pane {
    System,
    Thread(UserId),
    Group(silver_protocol::group::GroupId),
    /// A stranger's messages, waiting to be accepted, declined or blocked
    /// (`docs/design/requests.md`).
    Request(UserId),
    /// A stranger's invitation to a group, waiting for a yes or a no.
    Invitation(silver_protocol::group::GroupId),
}

/// One row of the message pane as laid out: its text, and which entry of
/// the pane's list (a message, a system line) it belongs to.
pub struct ViewRow {
    pub text: String,
    pub source: Option<usize>,
}

/// What the last frame drew, so mouse positions and selections can be
/// mapped back to text.
pub struct View {
    pub pane: Pane,
    /// The inside of the message pane.
    pub messages: Rect,
    /// Every row of the pane's content, visible or not.
    pub rows: Vec<ViewRow>,
    /// Index into `rows` of the first visible row.
    pub start: usize,
    pub sidebar: Rect,
    /// The pane under each drawn row of the chat list, top to bottom
    /// inside its border; `None` for a divider.
    pub sidebar_rows: Vec<Option<usize>>,
    pub input: Rect,
    pub status: Rect,
    /// The pictures drawn by escape sequence, where they go on screen.
    pub placements: Vec<preview::Placement>,
}

impl Default for View {
    fn default() -> Self {
        Self {
            pane: Pane::System,
            messages: Rect::default(),
            rows: Vec::new(),
            start: 0,
            sidebar: Rect::default(),
            sidebar_rows: Vec::new(),
            input: Rect::default(),
            status: Rect::default(),
            placements: Vec::new(),
        }
    }
}

/// Whom a typed name may resolve to (`App::resolve_person`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum People {
    Contacts,
    /// Contacts and the strangers whose requests wait.
    Both,
}

/// Tab completion in progress: what was typed before the completed part,
/// the candidates, and which one is shown.
struct Completion {
    stem: String,
    candidates: Vec<String>,
    index: usize,
}

/// A selection in the message pane, in (row, column) coordinates of
/// `View::rows`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Selection {
    pub anchor: (usize, usize),
    pub head: (usize, usize),
    /// Whole rows, whatever the columns say (keyboard and triple click).
    pub rows_only: bool,
}

impl Selection {
    /// Start and end (both inclusive), ordered.
    pub fn bounds(&self) -> ((usize, usize), (usize, usize)) {
        if self.anchor <= self.head {
            (self.anchor, self.head)
        } else {
            (self.head, self.anchor)
        }
    }
}

/// Clicks closer together than this on the same cell count as one.
const MULTI_CLICK: Duration = Duration::from_millis(450);
/// Strangers waiting in the Requests pane, at most.
const MAX_REQUESTS: usize = 50;
/// Messages kept per waiting stranger, at most; older ones go first.
const MAX_HELD_PER_SENDER: usize = 20;
/// Characters kept of a held message.
const MAX_HELD_CHARS: usize = 4000;
/// How long a command held at its confirmation step waits for the line
/// that goes ahead with it. A confirmation is an answer to a question
/// just asked; after this the question is forgotten rather than left
/// lying around for a later line to answer by accident.
const CONFIRM_PATIENCE: Duration = Duration::from_secs(120);
/// Key events handled between two frames at most, when they come faster
/// than frames: enough that a paste does not crawl in a frame a key, few
/// enough that the screen keeps up with somebody holding a key down.
const KEYS_PER_FRAME: usize = 256;
/// Message ids remembered for de-duplication.
const KNOWN_IDS_CAP: usize = 20_000;
/// Blob ids of parked group messages already fetched, remembered so that
/// a member cannot make everyone else download one blob again per
/// envelope that names it.
const FETCHED_BLOBS_CAP: usize = 4_000;
/// How far ahead of this clock a peer's claimed send time may be.
const FUTURE_SLACK_MS: u64 = 2 * 60 * 1000;

/// A peer's claimed send time, kept from placing a message in the future.
fn claimed_time(sent_at_ms: u64) -> u64 {
    sent_at_ms.min(now_ms().saturating_add(FUTURE_SLACK_MS))
}

/// A command stopped at its confirmation step.
///
/// Three commands take something pasted — a device link, a group link, a
/// relay URL — and have an effect beyond this computer. The paste guard
/// ([`App::typed_it_themselves`]) cannot hold those on its own, because
/// its remedy is "type it out" and nobody types out a link carrying a
/// user id and a secret; a guard whose only answer is impossible is a
/// guard people learn to route around. So the first line parses the
/// argument, checks it, and says what it would do; a short second line
/// goes ahead, and the guard sits on *that* line, where typing three
/// words is a fair thing to ask.
///
/// One slot rather than one per command: asking for a second thing
/// forgets the first, so a confirmation always answers the question last
/// put, never an older one still lying about.
#[derive(Clone, Debug)]
enum Pending {
    /// `/devices link`: the identity is about to sign a certificate for
    /// another computer.
    LinkDevice {
        link: Box<DeviceLink>,
        name: String,
        days: u32,
    },
    /// `/group join`: a stranger is about to be told this id and asked
    /// to add it to a group.
    JoinGroup(Box<silver_client::groups::GroupLink>),
    /// `/relay`: the account is about to move to another operator.
    Relay(String),
}

/// The most recent message ids, for telling a re-delivery from a new
/// message without remembering every id ever seen.
pub struct RecentIds {
    set: HashSet<String>,
    order: std::collections::VecDeque<String>,
    cap: usize,
}

impl RecentIds {
    pub fn new(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: std::collections::VecDeque::new(),
            cap: cap.max(1),
        }
    }

    pub fn insert(&mut self, id: String) {
        if !self.set.insert(id.clone()) {
            return;
        }
        self.order.push_back(id);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
    }

    pub fn contains(&self, id: &str) -> bool {
        self.set.contains(id)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.set.len()
    }
}

/// Results of background work spawned by the UI.
#[allow(clippy::large_enum_variant)] // a looked-up bundle carries ML-KEM keys
enum Internal {
    /// Background work on a backup finished (`/backup`).
    Backup(backup::BackupOutcome),
    /// A pairing by short code moved on (`/invite code`, `/add code`).
    Pair(silver_client::pairing::PairEvent),
    /// The releases page answered `/update` or the daily check: a newer
    /// release, none, or why it could not be asked.
    UpdateChecked(Result<Option<silver_client::update::Release>, String>),
    /// A release is downloaded and checked, or could not be.
    UpdatePrepared(Result<crate::update::Staged, String>),
    LookupDone {
        user_id: UserId,
        alias: Option<String>,
        result: Result<Option<KeyBundle>, ClientError>,
        /// Mark the contact verified this way once the key is in: a
        /// pairing whose code the person says was read in person or on a
        /// call.
        mark: Option<silver_client::VerifiedHow>,
    },
    SendDone {
        peer: UserId,
        content: Content,
        result: Result<Box<Delivery>, String>,
    },
    /// A transfer moved on; shown as a toast.
    Progress { text: String },
    /// The preview of a saved file is made (`preview::prepare`).
    PreviewReady {
        path: PathBuf,
        details: Option<silver_client::preview::Details>,
        picture: Option<silver_client::preview::Picture>,
        note: Option<String>,
    },
    /// A file is on the relay (or could not be put there).
    Uploaded {
        peer: UserId,
        /// The description, and whether a picture's details were taken
        /// out before sending.
        result: Result<(FileInfo, bool), String>,
    },
    /// A received file was fetched and saved (or not).
    Downloaded {
        peer: UserId,
        id: String,
        info: FileInfo,
        result: Result<PathBuf, String>,
        /// The file was written under the data key.
        encrypted: bool,
    },
    /// The relay's sequencer answered about a group.
    GroupSequenced {
        group: silver_protocol::group::GroupId,
        purpose: groups::Purpose,
        answer: Result<silver_client::SequencerAnswer, String>,
        /// The relay appended the commit to the group mailbox.
        appended: bool,
    },
    /// A group message's envelopes (and blobs) were handed to the relay.
    GroupSent {
        group: silver_protocol::group::GroupId,
        id: Option<String>,
        text: Option<String>,
        /// The message the text answers, for the line it makes.
        reply_to: Option<String>,
        result: Result<(), String>,
        /// Envelopes kept for members who read the group mailbox, not
        /// needed: the post went in.
        unused: Vec<String>,
    },
    /// A parked group message was fetched from the blob store.
    GroupParked {
        from: UserId,
        body: Box<silver_protocol::group::GroupBody>,
        chunks: Result<Vec<Vec<u8>>, String>,
        /// It was read from the group mailbox.
        mailbox: bool,
    },
    /// The relay answered the key package requests for `user` and each of
    /// their devices, in that order.
    KeyPackagesFor {
        group: silver_protocol::group::GroupId,
        user: UserId,
        packages: Vec<(UserId, KeyPackageAnswer)>,
    },
    /// The relay answered a key package deposit.
    KeyPackages {
        result: Result<silver_client::KeyPackageStatus, String>,
    },
    /// The admin an invite link names was looked up.
    GroupJoinLookup {
        link: silver_client::GroupLink,
        result: Result<Option<KeyBundle>, String>,
    },
    GroupUploaded {
        group: silver_protocol::group::GroupId,
        result: Result<(FileInfo, bool), String>,
    },
    GroupDownloaded {
        group: silver_protocol::group::GroupId,
        id: String,
        info: FileInfo,
        result: Result<PathBuf, String>,
        encrypted: bool,
    },
    /// A device was linked (or not).
    DeviceLinked {
        name: String,
        result: Result<silver_protocol::DeviceCertificate, String>,
    },
    /// The relay answered for a device of ours, one key package per group
    /// it is to be added to.
    DeviceKeyPackages {
        device: UserId,
        attempt: u32,
        packages: Vec<(silver_protocol::group::GroupId, KeyPackageAnswer)>,
    },
    /// A device was unlinked (or not).
    DeviceRevoked {
        device: UserId,
        name: String,
        result: Result<silver_protocol::DeviceRevocation, String>,
    },
    DeviceRenamed {
        device: UserId,
        result: Result<silver_protocol::DeviceCertificate, String>,
    },
    /// This device's leave is in the outbox under these envelope ids.
    LeaveQueued { ids: Vec<String> },
}

/// What the relay answered to a key package request: the package and
/// whether it was the last-resort one, none on deposit, or an error.
pub(crate) type KeyPackageAnswer =
    Result<Option<(silver_protocol::wire::KeyPackageDeposit, bool)>, String>;

pub struct App {
    store: Store,
    client: Client,
    pub relay_url: String,
    /// This device's own id: the identity's on a primary.
    pub me: UserId,
    /// The identity this device acts for: `me` on a primary, the
    /// account on a linked device. Contacts know the account; safety
    /// numbers, invite links and group membership go by it.
    pub account: UserId,
    /// On a linked device, its name as the primary certified it.
    pub device_name: Option<String>,
    /// This is a linked device, not the primary.
    linked: bool,
    /// `/devices leave` is under way: the leave's envelope ids the relay
    /// has not taken yet, and since when.
    leaving: Option<(HashSet<String>, Instant)>,
    /// The data directory was erased; what to say once the screen is
    /// given back.
    wiped: Option<String>,
    /// The relay refused this device as unlinked, and the user was told.
    unlinked_noted: bool,
    /// Since when the relay has been out of reach, how many tries have
    /// failed, and the System line that says so, kept up to date in place
    /// rather than one line a retry. `None` while connected.
    outage: Option<Outage>,
    pub connection: Connection,
    pub contacts: Vec<Contact>,
    /// Messages from unknown senders awaiting /accept, /decline or /block.
    pub requests: Vec<ContactRequest>,
    blocked: Vec<UserId>,
    /// Strangers told *not now*: their next request rings nothing.
    declined: Vec<silver_client::Declined>,
    /// The number each waiting request or invitation was given when it
    /// was first seen this run. A number is never given twice in a run,
    /// so one said in a line stays true until the entry is handled.
    waiting_numbers: HashMap<Pane, u32>,
    next_waiting_number: u32,
    /// Rows the chat list is scrolled down, so the selected entry shows.
    pub sidebar_scroll: usize,
    pub threads: HashMap<UserId, Vec<ChatLine>>,
    /// Ids of messages received but not yet shown, per contact.
    pub unread: HashMap<UserId, Vec<String>>,
    /// The groups engine (`docs/design/groups.md`).
    groups: silver_client::Groups,
    /// Groups in the chat list, in order; invitations are not listed.
    pub group_list: Vec<silver_protocol::group::GroupId>,
    pub group_threads: HashMap<silver_protocol::group::GroupId, Vec<ChatLine>>,
    pub group_unread: HashMap<silver_protocol::group::GroupId, Vec<String>>,
    /// The first unread message of the group that was just opened.
    pub group_new_marker: Option<(silver_protocol::group::GroupId, String)>,
    /// Envelope id -> (group, message id), for the sent mark of a message
    /// that goes out as one envelope per member.
    group_envelopes: HashMap<String, (silver_protocol::group::GroupId, String)>,
    /// Message id -> envelopes the relay has not accepted yet.
    group_outstanding: HashMap<String, usize>,
    /// When to put key packages on deposit again.
    key_packages_due: Option<Instant>,
    last_group_maintenance: Instant,
    /// When the last "could not be read" notice was made, and how many
    /// have arrived since: a stranger, a blocked id or the relay can make
    /// these at will, so they are gathered up rather than each getting a
    /// line of its own.
    unreadable: (Option<Instant>, usize),
    /// Whether messages are going out on the relay's anonymous submission
    /// connection. `None` until the relay says.
    pub anonymous_submission: Option<bool>,
    /// When each member's rejoin requests were answered, per group, for
    /// the last hour: answering one is a commit and a Welcome, and a
    /// member that stays out of sync asks again and again.
    rejoins: HashMap<(silver_protocol::group::GroupId, UserId), Vec<Instant>>,
    known_ids: RecentIds,
    /// Blob ids of parked group messages already fetched.
    fetched_blobs: RecentIds,
    /// The group mailboxes asked for, at the epoch each was asked for at.
    mailbox_watched: HashMap<silver_protocol::group::GroupId, u64>,
    /// Group mailboxes the relay would not let us read, to ask for again
    /// at the next maintenance pass.
    mailbox_retry: HashSet<silver_protocol::group::GroupId>,
    /// The epochs whose mailbox capability this client filled in, or
    /// tried to: once each.
    mailbox_filled: HashSet<(silver_protocol::group::GroupId, u64)>,
    /// Where mailbox reads go to the connection, in order.
    mailbox_tx: Option<mpsc::UnboundedSender<groups::WatchOp>>,
    /// The note that the Requests pane is full has been made.
    requests_full_noted: bool,
    /// Receipts waiting to go out.
    receipts: ReceiptQueue,
    /// Whether to tell contacts when their messages were shown.
    pub read_receipts: bool,
    /// Whether to send cover traffic to contacts who do the same.
    pub cover: bool,
    /// Who is being covered and when the next cover message is due.
    cover_schedule: silver_client::CoverSchedule,
    /// The symbols the interface draws with.
    pub glyphs: Glyphs,
    pub theme: Theme,
    /// The terminal is too narrow for the chat list; set by the renderer.
    pub narrow: bool,
    /// The first unread message of the chat that was just opened, for the
    /// "new messages" rule above it.
    pub new_marker: Option<(UserId, String)>,
    clipboard: Clipboard,
    /// When Ctrl-C was pressed with nothing to copy; a second press quits.
    quit_armed: Option<Instant>,
    /// What the last frame drew.
    pub view: View,
    /// The open conversation's rows as last laid out; see
    /// [`ui::RowCache`].
    pub row_cache: ui::RowCache,
    pub selection: Option<Selection>,
    /// The left button is down in the message pane.
    selecting: bool,
    /// The last press: when, where, and how many in a row.
    last_click: Option<(Instant, (usize, usize), u8)>,
    /// Columns given to the chat list; the divider drags it.
    pub sidebar_width: u16,
    /// Most `downloads/` may hold, from `downloads_quota_mib` in the config.
    downloads_quota: Option<u64>,
    /// Received files are written under the data key (`/files encrypt`).
    encrypted_downloads: bool,
    /// Previews of saved files (`/previews`): what was asked for, what
    /// this terminal is drawn with, the previews made, and the pictures
    /// the terminal holds.
    preview_setting: preview::Setting,
    pub preview_mode: preview::Mode,
    preview_terminal: preview::Terminal,
    pub previews: preview::Previews,
    graphics: preview::Graphics,
    /// The left button is down on the divider.
    resizing: bool,
    /// The left button is down on the scrollbar.
    dragging_scrollbar: bool,
    /// The help overlay is up.
    pub help_open: bool,
    /// Rows the help overlay is scrolled down; clamped by the renderer.
    pub help_scroll: usize,
    completion: Option<Completion>,
    notifier: Notifier,
    pub system: Vec<SystemLine>,
    /// 0 is the system pane; `i >= 1` selects `contacts[i - 1]`.
    pub selected: usize,
    /// The chat a command left for the System pane to show its answer:
    /// Esc goes back to it, and a command about the person in it
    /// (`/verify` after `/whois`) runs there rather than failing for want
    /// of an open chat. Forgotten whenever the user picks a pane.
    came_from: Option<Pane>,
    pub input: String,
    /// Cursor position in `input`, in chars.
    pub cursor: usize,
    /// Lines sent or run before, oldest first, for Up/Down recall.
    history: Vec<String>,
    /// Which history entry the input currently shows, while recalling.
    history_pos: Option<usize>,
    /// What was being typed when recall started.
    history_draft: String,
    /// What was typed in each chat and left unsent, with the cursor, kept
    /// while another is open: a line follows its chat, never the user to
    /// the next one, where Enter would send it to someone else.
    drafts: HashMap<Pane, (String, usize)>,
    /// The pane whose line the input holds.
    input_pane: Pane,
    /// `Config::muted`: chats that do not notify, and until when.
    muted: std::collections::BTreeMap<String, Option<u64>>,
    /// The terminal window has focus, as far as it tells us.
    pub focused: bool,
    /// Rows scrolled up from the bottom of the message pane.
    pub scroll: usize,
    /// Set by the renderer so scrolling can be clamped.
    pub max_scroll: usize,
    pub toast: Option<(String, Instant)>,
    internal_tx: mpsc::Sender<Internal>,
    internal_rx: Option<mpsc::Receiver<Internal>>,
    /// Epoch for numbering outgoing messages; see [`silver_protocol::Sequence`].
    send_epoch: u64,
    should_quit: bool,
    /// How the data directory is protected on disk.
    at_rest: AtRest,
    /// Lock after this long without a keystroke, when set and possible.
    lock_after: Option<Duration>,
    last_activity: Instant,
    /// How the keys of the current input line arrived, and whether the
    /// line just submitted was pasted rather than typed (see
    /// [`typing::LineTiming`]).
    typing: typing::LineTiming,
    pasted_line: bool,
    /// Each group's and invitation's name as last checked against the
    /// contacts' names (see [`App::check_group_names`]).
    group_names_checked: HashMap<silver_protocol::group::GroupId, String>,
    /// An `/add` whose lookup is out, and the pane that was open when it
    /// was asked for: the new chat opens only if that is still the one.
    adding: Option<(UserId, Pane)>,
    /// A command held at its confirmation step, and when it was held; see
    /// [`Pending`].
    pending: Option<(Pending, Instant)>,
    /// How long `pending` waits: [`CONFIRM_PATIENCE`], except in tests,
    /// which shorten it rather than sit out two minutes to watch a stale
    /// confirmation be refused.
    confirm_patience: Duration,
    /// `/lock` was asked for, or the idle time ran out.
    lock_requested: bool,
    /// Where an update stands (`/update`).
    update: UpdateState,
    /// The built-in Tor client, when the settings turned it on: requests
    /// to the releases page go through it too, and the status line says
    /// how far it has got.
    pub tor: Option<silver_client::Tor>,
    /// `/update` was asked for with a release ready: put it in place and
    /// start it.
    restart_requested: bool,
    /// `/rotate` handed over to a new identity this session. The data
    /// directory already holds the new key while this session still runs
    /// as the old one, so no further identity change is taken until a
    /// restart: `/revoke` would retire the new key, not the old.
    rotated: bool,
    /// The earliest moment a message on screen goes, once known; the
    /// sweeper reads nothing from disk before then.
    next_expiry: Option<u64>,
    /// A line with a timer came, went or was read: `next_expiry` is to be
    /// worked out again.
    expiry_dirty: bool,
    /// Edits, reactions and deletions for messages not held yet.
    late: Vec<everyday::LateUpdate>,
    /// A backup is being written, or recovery words stretched.
    backup_running: bool,
    /// A pairing by short code in progress, or its offer waiting for an
    /// answer.
    pairing: Option<pairing::Pairing>,
    /// A planned backup failed; not tried again before this.
    backup_retry_at: Option<Instant>,
    /// When the plan was last looked at for a backup due.
    last_backup_check: Instant,
    /// Conversations whose file holds lines older than the window in
    /// memory (`bounds::HISTORY_WINDOW`).
    has_older: HashSet<Conversation>,
    /// Reader mode: the journal is printed line by line instead of the
    /// screen being drawn (`docs/design/accessibility.md`).
    reader: bool,
    journal: Vec<String>,
    /// In reader mode, the selected message as an index into the open
    /// chat's lines (the screen's selection has no rows to refer to).
    reader_cursor: Option<usize>,
    /// Debug builds only: when to panic on request, for the terminal test
    /// of the panic hook.
    #[cfg(debug_assertions)]
    debug_panic_at: Option<Instant>,
}

/// What the app draws on: the terminal as a screen, or a line at a time
/// for a screen reader.
pub enum Surface {
    Screen(DefaultTerminal),
    Reader(crate::reader::Reader),
}

/// What stands between the data directory and whoever copies it, as the
/// front end tells the user at the start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AtRest {
    Passphrase,
    /// A security key, or its recovery passphrase.
    SecurityKey,
    Keystore,
    /// Plain files, and why.
    Plain(String),
}

/// Where an update stands.
#[derive(Clone, Debug, PartialEq, Eq)]
enum UpdateState {
    Idle,
    /// Asking the releases page, or downloading and checking.
    Busy,
    /// Downloaded and checked; `/update` puts it in place.
    Ready(crate::update::Staged),
}

/// Why [`App::run`] returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Exit {
    Quit,
    /// Put this update in place and start it.
    Restart(crate::update::Staged),
    /// Drop everything that holds keys and ask for the passphrase again.
    Lock,
    /// This device unlinked itself and erased its data directory; what to
    /// tell the user once the screen is given back.
    Wiped(String),
}

impl App {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: Store,
        client: Client,
        relay_url: String,
        fresh_identity: bool,
        send_epoch: u64,
        glyphs: Glyphs,
        theme: Theme,
        at_rest: AtRest,
    ) -> anyhow::Result<Self> {
        let me = client.user_id();
        let (account, device_name) = client
            .devices()
            .map(|shared| {
                let d = shared.lock().unwrap_or_else(|e| e.into_inner());
                (d.account(), d.certificate().map(|c| c.name.clone()))
            })
            .unwrap_or((me, None));
        let linked = device_name.is_some();
        let contacts = store.load_contacts()?;
        let requests = store.load_requests()?;
        let blocked = store.load_blocked()?;
        let declined = store.load_declined()?;
        let config = store.load_config()?;
        let read_receipts = config.read_receipts;
        let cover = config.cover;
        client.set_cover(cover);
        let lock_after = (config.lock_after_minutes > 0)
            .then(|| Duration::from_secs(config.lock_after_minutes.saturating_mul(60)));
        let notifier = Notifier::new(NotifyMode::parse(&config.notify).unwrap_or(NotifyMode::All));
        let pending: HashSet<String> = client.pending_ids().into_iter().collect();
        let mut threads = HashMap::new();
        let mut known_ids = RecentIds::new(KNOWN_IDS_CAP);
        for id in requests
            .iter()
            .flat_map(|r| r.messages.iter().map(|m| &m.id))
        {
            known_ids.insert(id.clone());
        }
        // What ran out while the client was not running goes before
        // anything is shown.
        if let Err(e) = silver_client::everyday::sweep_expired(&store, now_ms()) {
            tracing::warn!("could not remove messages whose time ran out: {e:#}");
        }
        // Every id is known, so nothing is shown twice; the newest window
        // of lines is kept, the file has the rest.
        let mut has_older = HashSet::new();
        let downloads = store.downloads_dir();
        for contact in &contacts {
            let mut entries = store.load_history(&contact.user_id)?;
            for h in &entries {
                known_ids.insert(h.id.clone());
            }
            if entries.len() > bounds::HISTORY_WINDOW {
                entries.drain(..entries.len() - bounds::HISTORY_WINDOW);
                has_older.insert(Conversation::Contact(contact.user_id));
            }
            let lines: Vec<ChatLine> = entries
                .into_iter()
                .map(|h| {
                    let delivered = !pending.contains(&h.id);
                    ChatLine::from_history(h, delivered, &downloads)
                })
                .collect();
            threads.insert(contact.user_id, lines);
        }
        let groups = silver_client::Groups::load(&store, client.identity_arc())?;
        let mut group_threads = HashMap::new();
        for (id, _) in groups.list() {
            let mut entries = store.load_group_history(id)?;
            for h in &entries {
                known_ids.insert(h.id.clone());
            }
            if entries.len() > bounds::HISTORY_WINDOW {
                entries.drain(..entries.len() - bounds::HISTORY_WINDOW);
                has_older.insert(Conversation::Group(*id));
            }
            let lines: Vec<ChatLine> = entries
                .into_iter()
                .map(|h| ChatLine::from_history(h, true, &downloads))
                .collect();
            group_threads.insert(*id, lines);
        }
        let preview_setting =
            preview::Setting::parse(&config.previews).unwrap_or(preview::Setting::Auto);
        let preview_terminal = preview::Terminal::from_env();
        let preview_mode = preview::mode_for(
            preview_setting,
            &preview_terminal,
            glyphs.ascii,
            theme.name == ThemeName::Mono,
        );
        let (internal_tx, internal_rx) = mpsc::channel(64);
        let mut app = Self {
            store,
            client,
            relay_url,
            me,
            account,
            device_name,
            linked,
            leaving: None,
            wiped: None,
            unlinked_noted: false,
            outage: None,
            connection: Connection::Connecting,
            contacts,
            requests,
            blocked,
            threads,
            unread: HashMap::new(),
            groups,
            group_list: Vec::new(),
            group_threads,
            group_unread: HashMap::new(),
            group_new_marker: None,
            group_envelopes: HashMap::new(),
            group_outstanding: HashMap::new(),
            key_packages_due: None,
            last_group_maintenance: Instant::now(),
            unreadable: (None, 0),
            anonymous_submission: None,
            rejoins: HashMap::new(),
            known_ids,
            fetched_blobs: RecentIds::new(FETCHED_BLOBS_CAP),
            mailbox_watched: HashMap::new(),
            mailbox_retry: HashSet::new(),
            mailbox_filled: HashSet::new(),
            mailbox_tx: None,
            requests_full_noted: false,
            declined,
            waiting_numbers: HashMap::new(),
            next_waiting_number: 1,
            sidebar_scroll: 0,
            receipts: ReceiptQueue::default(),
            read_receipts,
            cover,
            cover_schedule: silver_client::CoverSchedule::default(),
            glyphs,
            theme,
            narrow: false,
            new_marker: None,
            clipboard: Clipboard::new(),
            quit_armed: None,
            view: View::default(),
            row_cache: ui::RowCache::default(),
            selection: None,
            selecting: false,
            last_click: None,
            sidebar_width: config.sidebar_width.clamp(12, 60),
            downloads_quota: config.downloads_quota(),
            encrypted_downloads: config.encrypted_downloads,
            preview_setting,
            preview_mode,
            preview_terminal,
            previews: preview::Previews::default(),
            graphics: preview::Graphics::default(),
            resizing: false,
            dragging_scrollbar: false,
            help_open: false,
            help_scroll: 0,
            completion: None,
            notifier,
            system: Vec::new(),
            selected: 0,
            came_from: None,
            input: String::new(),
            cursor: 0,
            history: Vec::new(),
            history_pos: None,
            history_draft: String::new(),
            drafts: HashMap::new(),
            input_pane: Pane::System,
            muted: config.muted.clone(),
            focused: true,
            scroll: 0,
            max_scroll: 0,
            toast: None,
            internal_tx,
            internal_rx: Some(internal_rx),
            send_epoch,
            should_quit: false,
            at_rest,
            lock_after,
            last_activity: Instant::now(),
            typing: typing::LineTiming::default(),
            pasted_line: false,
            group_names_checked: HashMap::new(),
            adding: None,
            pending: None,
            confirm_patience: CONFIRM_PATIENCE,
            lock_requested: false,
            update: UpdateState::Idle,
            tor: None,
            restart_requested: false,
            rotated: false,
            next_expiry: None,
            expiry_dirty: true,
            late: Vec::new(),
            backup_running: false,
            pairing: None,
            backup_retry_at: None,
            last_backup_check: Instant::now() - Duration::from_secs(3600),
            has_older,
            reader: false,
            journal: Vec::new(),
            reader_cursor: None,
            #[cfg(debug_assertions)]
            debug_panic_at: None,
        };
        app.refresh_group_list();
        app.system(Level::Info, "Welcome to Silver Messenger.");
        match &app.at_rest {
            AtRest::Passphrase | AtRest::SecurityKey => {}
            AtRest::Keystore => app.system(
                Level::Info,
                "Keys, contacts and history are encrypted with a key kept in this computer's key store: a copy of the data directory is useless elsewhere. A passphrase (--set-passphrase) protects them from anyone using this account too.",
            ),
            AtRest::Plain(why) => app.system(
                Level::Warn,
                format!(
                    "Keys, contacts and history are stored unencrypted: {why}. --set-passphrase protects them with a passphrase."
                ),
            ),
        }
        if fresh_identity {
            app.system(
                Level::Info,
                format!("Generated a new identity in {}", app.store.root().display()),
            );
        }
        match &app.device_name {
            Some(name) => {
                let name = silver_client::files::printable(name, 32);
                app.system(
                    Level::Info,
                    format!("This is the device \"{name}\" of the identity {account}; this device's own id is {me}."),
                );
                app.system(
                    Level::Info,
                    "Share the identity's id with people who want to message you; /devices lists the identity's devices. F1 or /help lists every command and key.",
                );
            }
            None => {
                app.system(Level::Info, format!("Your id: {me}"));
                app.system(
                    Level::Info,
                    "Share it with people who want to message you. F1 or /help lists every command and key.",
                );
            }
        }
        if fresh_identity && !linked {
            app.system(
                Level::Info,
                "Already using Silver Messenger elsewhere? Then quit, and run silver --link with an empty data directory to make this computer a device of that identity instead.",
            );
        }
        if !linked && (fresh_identity || (app.contacts.is_empty() && app.requests.is_empty())) {
            for line in [
                "Getting started:",
                "  1. Share your id: /invite shows it as a link and a QR code, /copy id puts it on the clipboard.",
                "  2. Add someone with /add <their id or link>, or open their request in the chat list when they write first and answer it.",
                "     Together, or on a call? /invite code shows a short code; they type /add code and it, and you each have the other, verified.",
                "  3. Type to chat. /send <path> sends a file. Tab completes commands and paths; F1 shows everything.",
            ] {
                app.system(Level::Info, line);
            }
        }
        app.number_waiting();
        let waiting = app.waiting().len();
        if waiting > 0 {
            app.system(
                Level::Info,
                format!("{waiting} request(s) waiting in the chat list; /requests lists them."),
            );
        }
        app.remind_backup();
        // Plain copies a previous run left behind (a crash, a kill).
        app.remove_open_copies();
        // Seed the receive path with the keys pinned for each contact
        // (`docs/design/dh-rotation.md` section 4.2).
        app.client.sync_contact_keys(&app.contacts);
        Ok(app)
    }

    /// Something has asked for the session to end or lock, or to restart
    /// into an update: no more input is taken before the loop sees it.
    fn leaving(&self) -> bool {
        self.should_quit || self.lock_requested || self.restart_requested || self.wiped.is_some()
    }

    /// Debug builds only: panic on the first tick after `delay`, so the
    /// terminal test can see what the panic hook leaves behind.
    #[cfg(debug_assertions)]
    pub fn debug_panic_after(&mut self, delay: Duration) {
        self.debug_panic_at = Some(Instant::now() + delay);
    }

    pub async fn run(
        mut self,
        mut surface: Surface,
        mut events: mpsc::Receiver<ClientEvent>,
    ) -> anyhow::Result<Exit> {
        let mut keys = spawn_input_thread();
        let mut internal_rx = self.internal_rx.take().expect("run is called once");
        let mut tick = tokio::time::interval(Duration::from_millis(250));

        let exit = loop {
            self.check_group_names();
            match &mut surface {
                Surface::Screen(terminal) => {
                    terminal.draw(|frame| ui::draw(frame, &mut self))?;
                    self.draw_graphics(terminal)?;
                    self.make_wanted_previews();
                }
                Surface::Reader(reader) => reader.flush(&mut self)?,
            }
            let unread: usize = self.unread.values().map(Vec::len).sum::<usize>()
                + self.group_unread.values().map(Vec::len).sum::<usize>()
                + self.held_message_count();
            self.notifier.set_unread(unread);
            tokio::select! {
                Some((ev, arrival)) = keys.recv() => {
                    self.last_activity = Instant::now();
                    let mut key = matches!(ev, Event::Key(_));
                    self.handle_terminal_event(ev, arrival);
                    // Keys already waiting are taken before the next frame:
                    // a frame a key made a long paste take minutes to
                    // type in. Up to the first event that is not a key, so
                    // the mouse still sees the screen it clicked on, and
                    // never past a key that ends the session or locks it.
                    let mut taken = 0;
                    while key && taken < KEYS_PER_FRAME && !self.leaving() {
                        let Ok((ev, arrival)) = keys.try_recv() else {
                            break;
                        };
                        key = matches!(ev, Event::Key(_));
                        self.handle_terminal_event(ev, arrival);
                        taken += 1;
                    }
                }
                Some(ev) = events.recv() => self.handle_client_event(ev),
                Some(ev) = internal_rx.recv() => self.handle_internal(ev),
                _ = tick.tick() => {
                    #[cfg(debug_assertions)]
                    if self.debug_panic_at.is_some_and(|at| Instant::now() >= at) {
                        panic!("a panic asked for by SILVER_DEBUG_PANIC_AFTER_MS, for the terminal test");
                    }
                    self.expire_toast();
                    self.flush_receipts();
                    self.flush_cover();
                    self.maintain_groups();
                    self.maintain_identity();
                    self.tick_leave();
                    self.sweep_if_due();
                    self.prune_late();
                    self.prune_previews();
                    self.backup_if_due();
                    if let Some(after) = self.lock_after
                        && self.can_lock() && self.last_activity.elapsed() >= after {
                            self.lock_requested = true;
                        }
                }
            }
            if let Some(word) = self.wiped.take() {
                break Exit::Wiped(word);
            }
            if self.lock_requested {
                break Exit::Lock;
            }
            if self.restart_requested
                && let UpdateState::Ready(staged) = &self.update
            {
                break Exit::Restart(staged.clone());
            }
            if self.should_quit {
                break Exit::Quit;
            }
        };
        self.remove_open_copies();
        if let Surface::Screen(_) = &surface {
            let _ = self.graphics.clear(&mut std::io::stdout());
        }
        if let Surface::Reader(reader) = &mut surface {
            reader.finish(&mut self, matches!(exit, Exit::Quit))?;
        }
        self.client.shutdown().await;
        Ok(exit)
    }

    /// Locking only means something when a passphrase or a security key
    /// stands between the files and the next start.
    fn can_lock(&self) -> bool {
        matches!(self.at_rest, AtRest::Passphrase | AtRest::SecurityKey)
    }

    /// `/update`: with a release downloaded and checked, put it in place
    /// and start it; otherwise ask the releases page and, if there is a
    /// newer one, get it ready in the background while the client is in
    /// use (docs/design/updates.md, section 6).
    fn cmd_update(&mut self) {
        let current = env!("CARGO_PKG_VERSION");
        match &self.update {
            UpdateState::Ready(staged) => {
                self.system(
                    Level::Info,
                    format!("Restarting into Silver Messenger {}…", staged.version),
                );
                self.restart_requested = true;
            }
            UpdateState::Busy => {
                self.system(Level::Info, "An update is already on its way.");
            }
            UpdateState::Idle => {
                if let Some(command) = crate::update::managed_by() {
                    self.system(
                        Level::Info,
                        format!(
                            "This is Silver Messenger {current}, installed by a package manager; \
                             update it with: {command}"
                        ),
                    );
                    return;
                }
                self.system(
                    Level::Info,
                    format!("This is Silver Messenger {current}; asking the releases page…"),
                );
                self.update = UpdateState::Busy;
                let options = self.release_options();
                let tx = self.internal_tx.clone();
                tokio::spawn(async move {
                    let result = silver_client::update::latest_release(
                        silver_client::update::RELEASES_API,
                        &options,
                    )
                    .await
                    .map_err(|e| format!("{e:#}"))
                    .map(|release| {
                        matches!(
                            silver_client::update::compare(release.version(), current),
                            Some(std::cmp::Ordering::Greater)
                        )
                        .then_some(release)
                    });
                    let _ = tx.send(Internal::UpdateChecked(result)).await;
                });
            }
        }
    }

    /// A newer release is out (the daily check found it): get it ready in
    /// the background.
    /// How a request to the releases page goes: the way the relay
    /// connection goes. Settings that cannot be read leave Tor on if it
    /// was, rather than fall back to a direct request.
    fn release_options(&self) -> silver_client::tls::ConnectOptions {
        match self.store.load_config() {
            Ok(config) => crate::update::options_from(&config, self.tor.as_ref()),
            Err(_) => silver_client::tls::ConnectOptions {
                tor: self.tor.clone(),
                ..Default::default()
            },
        }
    }

    pub fn offer_update(&mut self, release: silver_client::update::Release) {
        if crate::update::managed_by().is_some() {
            self.system(
                Level::Info,
                format!(
                    "Silver Messenger {} is available; this one is updated by its package manager.",
                    release.version()
                ),
            );
            return;
        }
        self.update = UpdateState::Busy;
        self.prepare_update(release);
    }

    fn prepare_update(&mut self, release: silver_client::update::Release) {
        self.system(
            Level::Info,
            format!(
                "Silver Messenger {} is available; downloading and checking it in the background.",
                release.version()
            ),
        );
        let options = self.release_options();
        let data_dir = self.store.root().to_path_buf();
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let result = crate::update::prepare(&release, &options, &data_dir)
                .await
                .map_err(|e| format!("{e:#}"));
            let _ = tx.send(Internal::UpdatePrepared(result)).await;
        });
    }

    fn cmd_lock(&mut self) {
        if self.can_lock() {
            self.lock_requested = true;
        } else {
            self.toast("Locking needs a passphrase: set one with --set-passphrase.");
        }
    }

    // --- derived state -----------------------------------------------------

    /// The panes the chat list shows, in order: System, one per contact,
    /// one per group, then what waits -- a request per stranger and an
    /// invitation per group -- in the order it was first seen
    /// (`docs/design/requests.md`, section 3).
    pub fn panes(&self) -> Vec<Pane> {
        let mut panes = Vec::with_capacity(1 + self.contacts.len() + self.group_list.len());
        panes.push(Pane::System);
        panes.extend(self.contacts.iter().map(|c| Pane::Thread(c.user_id)));
        panes.extend(self.group_list.iter().map(|g| Pane::Group(*g)));
        panes.extend(self.waiting().into_iter().map(|(_, pane)| pane));
        panes
    }

    pub fn pane_count(&self) -> usize {
        self.panes().len()
    }

    /// The selected pane; System when the index points past the list.
    pub fn selected_pane(&self) -> Pane {
        self.panes()
            .get(self.selected)
            .copied()
            .unwrap_or(Pane::System)
    }

    /// Where `pane` is in the chat list, if it is listed.
    pub fn pane_index(&self, pane: Pane) -> Option<usize> {
        self.panes().iter().position(|p| *p == pane)
    }

    /// Keep `open` the open pane across a change to the chat list.
    ///
    /// The selection is an index into the list, so a contact added or
    /// removed before the open pane moves what the index points at; this
    /// puts it back on the same pane without the side effects of opening
    /// one. A pane that is gone gives way to System.
    pub(super) fn keep_open(&mut self, open: Pane) {
        match self.pane_index(open) {
            Some(index) => self.selected = index,
            // A request that became a contact goes on as their chat.
            None => match open {
                Pane::Request(from) if self.select_pane(Pane::Thread(from)) => {}
                _ => self.select(0),
            },
        }
    }

    /// Warn about a group, or an invitation to one, whose name is also a
    /// contact's or the System pane's, once per name it takes.
    ///
    /// A group's name is its creator's to choose, and a contact can
    /// create one called what you call another contact. The chat list
    /// draws a group as one and reader mode says "group", but a name
    /// that is somebody else's is worth a word of its own when it
    /// arrives: whoever chose it may be hoping for text meant for that
    /// somebody.
    pub(super) fn check_group_names(&mut self) {
        let mut named: Vec<(silver_protocol::group::GroupId, String, bool)> = self
            .group_list
            .iter()
            .map(|g| (*g, self.group_name(g), false))
            .collect();
        named.extend(
            self.invitations()
                .into_iter()
                .map(|held| (held.group, held.name, true)),
        );
        for (group, name, invitation) in named {
            if self.group_names_checked.get(&group) == Some(&name) {
                continue;
            }
            self.group_names_checked.insert(group, name.clone());
            let Some(clash) = self.name_clash(&name) else {
                continue;
            };
            let shown = silver_client::files::printable(&name, MAX_ALIAS_CHARS);
            let what = if invitation {
                "An invitation is to a group called"
            } else {
                "A group is called"
            };
            self.system(
                Level::Warn,
                format!(
                    "{what} \"{shown}\", which is also {clash}. It is not that chat: the chat list marks it as a group and reader mode says \"group {shown}\". Check which chat is open before writing anything meant for one person."
                ),
            );
        }
    }

    /// What else answers to `name`, if anything: a contact, or a pane
    /// this program names itself.
    fn name_clash(&self, name: &str) -> Option<String> {
        let wanted: String = name
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();
        if wanted.is_empty() {
            return None;
        }
        match wanted.as_str() {
            "system" => return Some("the name of the System pane".to_owned()),
            "requests" => return Some("what /go calls the requests that wait".to_owned()),
            "you" => return Some("what reader mode calls you".to_owned()),
            _ => {}
        }
        self.contacts
            .iter()
            .find(|c| {
                c.display_name().to_lowercase() == wanted
                    || format!("{}…", c.user_id.short()).to_lowercase() == wanted
                    || c.user_id.to_string().to_lowercase() == wanted
            })
            .map(|c| format!("what you call the contact {}", c.display_name()))
    }

    /// Open `pane`, if it is listed.
    pub fn select_pane(&mut self, pane: Pane) -> bool {
        match self.pane_index(pane) {
            Some(index) => {
                self.select(index);
                true
            }
            None => false,
        }
    }

    pub fn selected_contact(&self) -> Option<&Contact> {
        self.selected_contact_index().map(|i| &self.contacts[i])
    }

    fn contact_index(&self, user_id: &UserId) -> Option<usize> {
        self.contacts.iter().position(|c| c.user_id == *user_id)
    }

    /// Index into `contacts` of the selected pane, if it is a contact.
    fn selected_contact_index(&self) -> Option<usize> {
        match self.selected_pane() {
            Pane::Thread(id) => self.contact_index(&id),
            _ => None,
        }
    }

    /// Index into `requests` of the selected pane, if it is a request.
    fn selected_request_index(&self) -> Option<usize> {
        match self.selected_pane() {
            Pane::Request(from) => self.requests.iter().position(|r| r.from == from),
            _ => None,
        }
    }

    /// The invitation whose pane is selected, if one is.
    pub fn selected_invitation(&self) -> Option<silver_client::HeldWelcome> {
        match self.selected_pane() {
            Pane::Invitation(group) => self.invitations().into_iter().find(|h| h.group == group),
            _ => None,
        }
    }

    /// Whether anything waits: a stranger's request or invitation.
    pub fn has_waiting(&self) -> bool {
        !self.requests.is_empty() || !self.invitations().is_empty()
    }

    /// What waits, each with its number, in the order first seen.
    pub fn waiting(&self) -> Vec<(u32, Pane)> {
        let mut out: Vec<(u32, Pane)> = self
            .requests
            .iter()
            .map(|r| Pane::Request(r.from))
            .chain(self.invitations().iter().map(|h| Pane::Invitation(h.group)))
            .map(|pane| (self.number_of(pane).unwrap_or(u32::MAX), pane))
            .collect();
        out.sort_by_key(|(n, _)| *n);
        out
    }

    /// The number a waiting entry was given, if it has one.
    pub fn number_of(&self, pane: Pane) -> Option<u32> {
        self.waiting_numbers.get(&pane).copied()
    }

    /// Give every waiting entry without a number the next one, in the
    /// order they arrived, and forget the numbers of entries that are
    /// gone. A number is never given twice in a run.
    pub(super) fn number_waiting(&mut self) {
        let mut fresh: Vec<(u64, Pane)> = self
            .requests
            .iter()
            .map(|r| (r.first_seen_ms, Pane::Request(r.from)))
            .chain(
                self.invitations()
                    .iter()
                    .map(|h| (h.received_at_ms, Pane::Invitation(h.group))),
            )
            .collect();
        let present: std::collections::HashSet<Pane> = fresh.iter().map(|(_, p)| *p).collect();
        self.waiting_numbers
            .retain(|pane, _| present.contains(pane));
        fresh.retain(|(_, pane)| !self.waiting_numbers.contains_key(pane));
        fresh.sort_by_key(|(at, _)| *at);
        for (_, pane) in fresh {
            self.waiting_numbers.insert(pane, self.next_waiting_number);
            self.next_waiting_number += 1;
        }
    }

    /// Total messages waiting in contact requests, plus group invitations.
    pub fn held_message_count(&self) -> usize {
        self.requests
            .iter()
            .map(|r| r.messages.len())
            .sum::<usize>()
            + self.invitations().len()
    }

    /// Who `who` names among `among` (`docs/design/requests.md`, section
    /// 4): an alias, compared without case, among contacts; a full id; or
    /// a prefix of an id that exactly one of them has. Several sharing the
    /// prefix are named, and nothing is chosen.
    pub(super) fn resolve_person(&self, who: &str, among: People) -> Result<UserId, String> {
        let who = who.trim();
        if who.is_empty() {
            return Err("Say who: an alias, an id, or enough of an id.".to_owned());
        }
        let contacts = matches!(among, People::Contacts | People::Both);
        let requesters = matches!(among, People::Both);
        if contacts
            && let Some(contact) = self.contacts.iter().find(|c| {
                c.alias
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(who))
            })
        {
            return Ok(contact.user_id);
        }
        let mut ids: Vec<UserId> = Vec::new();
        if contacts {
            ids.extend(self.contacts.iter().map(|c| c.user_id));
        }
        if requesters {
            ids.extend(self.requests.iter().map(|r| r.from));
        }
        if let Ok(id) = who.parse::<UserId>()
            && ids.contains(&id)
        {
            return Ok(id);
        }
        let matches: Vec<UserId> = ids
            .into_iter()
            .filter(|id| id.to_string().starts_with(who))
            .collect();
        match matches.as_slice() {
            [one] => Ok(*one),
            [] => Err(format!("Nobody is called {who}, and no id starts with it.")),
            several => Err(format!(
                "{} ids start with {who}: {}. Say more of it.",
                several.len(),
                several
                    .iter()
                    .map(|id| self.contact_name(id))
                    .collect::<Vec<_>>()
                    .join(", ")
            )),
        }
    }

    fn contact_name(&self, user_id: &UserId) -> String {
        self.contact_index(user_id)
            .map(|i| self.contacts[i].display_name())
            .unwrap_or_else(|| format!("{}…", user_id.short()))
    }

    /// Outgoing messages the relay has not accepted yet.
    pub fn pending_count(&self) -> usize {
        self.client.pending_count()
    }

    /// How messages with this contact are protected, for the pane title.
    pub fn encryption_label(&self, contact: &Contact) -> Option<&'static str> {
        if let Some(info) = self.client.session_info(&contact.user_id) {
            Some(if info.post_quantum {
                "forward secret, post-quantum"
            } else {
                "forward secret"
            })
        } else if contact
            .bundle
            .as_ref()
            .is_some_and(|b| !b.supports_sessions())
        {
            if self.relay_supports_prekeys() {
                Some("no forward secrecy: cannot be messaged")
            } else {
                Some("relay too old: cannot be messaged")
            }
        } else {
            None
        }
    }

    fn relay_supports_prekeys(&self) -> bool {
        self.client
            .relay_supports(silver_protocol::wire::feature::PREKEYS)
    }

    fn mark_line(&mut self, id: &str, update: impl FnOnce(&mut ChatLine)) {
        for lines in self.threads.values_mut() {
            if let Some(line) = lines.iter_mut().rev().find(|l| l.id == id) {
                update(line);
                return;
            }
        }
    }

    fn contact_supports(&self, user_id: &UserId, cap: &str) -> bool {
        self.contact_index(user_id)
            .is_some_and(|i| self.contacts[i].supports(cap))
    }

    // --- notices -----------------------------------------------------------

    /// A line in the System pane.
    ///
    /// Filtered to one line with nothing a terminal acts on: some of what
    /// lands here is the relay's, or a peer's, and the pane is also read
    /// aloud and written to the log. This program's own lines are single
    /// lines of plain text, so nothing of theirs is lost.
    pub(crate) fn system(&mut self, level: Level, text: impl Into<String>) {
        let text = silver_client::files::one_line(&text.into());
        if self.reader && level != Level::Code {
            self.say(journal::system_sentence(level, &text));
        }
        self.system.push(SystemLine {
            timestamp_ms: now_ms(),
            level,
            text,
        });
        self.trim_system();
    }

    /// The relay is out of reach: one System line says so, in words, and
    /// each failed retry updates it while it is still the last line,
    /// instead of adding a raw error a retry.
    fn note_outage(&mut self, reason: &str, retry_in: Duration) {
        let since = self.outage.as_ref().map_or_else(Instant::now, |o| o.since);
        let tries = self.outage.as_ref().map_or(0, |o| o.tries) + 1;
        let since_clock = ui::clock(now_ms().saturating_sub(since.elapsed().as_millis() as u64));
        let text = silver_client::files::one_line(&format!(
            "Can't reach the relay: {}. Trying again in {}s{}; messages wait until it is back.",
            outage_cause(reason),
            retry_in.as_secs(),
            if tries > 1 {
                format!(" (try {tries}, out since {since_clock})")
            } else {
                String::new()
            }
        ));
        let last_is_ours = self
            .outage
            .as_ref()
            .zip(self.system.last())
            .is_some_and(|(o, line)| line.text == o.text);
        if last_is_ours {
            if let Some(line) = self.system.last_mut() {
                line.text = text.clone();
                line.timestamp_ms = now_ms();
            }
        } else {
            self.system(Level::Warn, text.clone());
        }
        self.outage = Some(Outage { since, tries, text });
    }

    fn toast(&mut self, text: impl Into<String>) {
        let text = silver_client::files::one_line(&text.into());
        self.say(text.clone());
        self.toast = Some((text, Instant::now()));
    }

    fn expire_toast(&mut self) {
        if self
            .toast
            .as_ref()
            .is_some_and(|(_, at)| at.elapsed() > TOAST_TTL)
        {
            self.toast = None;
        }
    }

    // --- terminal input ----------------------------------------------------

    /// One event from the terminal, with when and in which read the input
    /// thread got it.
    fn handle_terminal_event(&mut self, ev: Event, arrival: typing::Arrival) {
        match ev {
            Event::Key(key) if key.kind != KeyEventKind::Release => {
                // Every key counts, spaces and all, so that a line that
                // was pasted can be told from a typed one on a terminal
                // with no bracketed paste; an empty input is a new line.
                if self.input.is_empty() {
                    self.typing.start();
                }
                self.typing.key(arrival);
                let before = self.input.len();
                let typed_at = self.cursor;
                self.handle_key(key);
                // Typing on means the last message was read: it gives way
                // to the hint for what is being typed now. Not at once,
                // so a key pressed as it appears does not hide it unread.
                if (self.input.len(), self.cursor) != (before, typed_at)
                    && self
                        .toast
                        .as_ref()
                        .is_some_and(|(_, at)| at.elapsed() > TOAST_READ)
                {
                    self.toast = None;
                }
            }
            Event::Paste(text) => {
                self.typing.paste();
                self.insert_str(&text.replace("\r\n", "\n").replace('\r', "\n"))
            }
            Event::Mouse(mouse) => match mouse.kind {
                MouseEventKind::ScrollUp if self.help_open => {
                    self.help_scroll = self.help_scroll.saturating_sub(MOUSE_SCROLL_STEP)
                }
                MouseEventKind::ScrollDown if self.help_open => {
                    self.help_scroll += MOUSE_SCROLL_STEP
                }
                MouseEventKind::ScrollUp => self.scroll_by(MOUSE_SCROLL_STEP as isize),
                MouseEventKind::ScrollDown => self.scroll_by(-(MOUSE_SCROLL_STEP as isize)),
                MouseEventKind::Down(MouseButton::Right) => self.paste_from_clipboard(),
                MouseEventKind::Down(MouseButton::Left) => self.mouse_down(mouse.column, mouse.row),
                MouseEventKind::Drag(MouseButton::Left) => self.mouse_drag(mouse.column, mouse.row),
                MouseEventKind::Up(MouseButton::Left) => self.mouse_up(),
                _ => {}
            },
            Event::FocusGained => {
                self.focused = true;
                self.mark_selected_read();
            }
            Event::FocusLost => self.focused = false,
            _ => {}
        }
    }

    fn scroll_by(&mut self, rows: isize) {
        self.scroll = self.scroll.saturating_add_signed(rows).min(self.max_scroll);
    }

    // --- selection ---------------------------------------------------------

    /// The content row and column under a screen position inside the
    /// message pane, if any.
    fn cell_at(&self, x: u16, y: u16) -> Option<(usize, usize)> {
        let pane = self.view.messages;
        if !pane.contains(ratatui::layout::Position::new(x, y)) {
            return None;
        }
        let row = self.view.start + (y - pane.y) as usize;
        (row < self.view.rows.len()).then_some((row, (x - pane.x) as usize))
    }

    /// Whether (x, y) is the sidebar's right border, which drags to resize.
    fn on_divider(&self, x: u16, y: u16) -> bool {
        let sidebar = self.view.sidebar;
        sidebar.width > 0
            && x == sidebar.x + sidebar.width - 1
            && y >= sidebar.y
            && y < sidebar.y + sidebar.height
    }

    /// Whether (x, y) is on the message pane's title row (its top border).
    fn on_title(&self, x: u16, y: u16) -> bool {
        let pane = self.view.messages;
        pane.width > 0
            && pane.y > 0
            && y + 1 == pane.y
            && x + 1 >= pane.x
            && x <= pane.x + pane.width
    }

    /// Whether (x, y) is on the message pane's scrollbar (its right border).
    fn on_scrollbar(&self, x: u16, y: u16) -> bool {
        let pane = self.view.messages;
        self.max_scroll > 0 && x == pane.x + pane.width && y >= pane.y && y < pane.y + pane.height
    }

    /// Scroll so the position on the scrollbar at row `y` is under the thumb.
    fn scroll_to_scrollbar(&mut self, y: u16) {
        let pane = self.view.messages;
        let span = pane.height.saturating_sub(1).max(1) as usize;
        let at = (y.saturating_sub(pane.y) as usize).min(span);
        let from_top = (at * self.max_scroll).div_ceil(span).min(self.max_scroll);
        self.scroll = self.max_scroll - from_top;
    }

    fn mouse_down(&mut self, x: u16, y: u16) {
        if self.help_open {
            self.help_open = false;
            self.help_scroll = 0;
            return;
        }
        if self
            .view
            .status
            .contains(ratatui::layout::Position::new(x, y))
        {
            // The status line always offers help.
            self.help_open = true;
            return;
        }
        if self.on_divider(x, y) {
            self.resizing = true;
            return;
        }
        if self.on_scrollbar(x, y) {
            self.dragging_scrollbar = true;
            self.scroll_to_scrollbar(y);
            return;
        }
        if self.on_title(x, y) {
            // The title shows the id and cannot be selected; a click on
            // it copies the id (docs/design/requests.md, section 4).
            if let Pane::Thread(id) | Pane::Request(id) = self.view.pane {
                self.copy_id(id);
            }
            return;
        }
        let Some(cell) = self.cell_at(x, y) else {
            // A click anywhere else drops the selection; in the chat list
            // it also opens the chat under the pointer.
            self.selection = None;
            self.selecting = false;
            let sidebar = self.view.sidebar;
            if sidebar.contains(ratatui::layout::Position::new(x, y))
                && y > sidebar.y
                && x > sidebar.x
            {
                let row = (y - sidebar.y - 1) as usize;
                if let Some(Some(pane)) = self.view.sidebar_rows.get(row) {
                    self.select(*pane);
                }
            }
            return;
        };
        let clicks = match self.last_click {
            Some((at, last, n)) if last == cell && at.elapsed() < MULTI_CLICK => n % 3 + 1,
            _ => 1,
        };
        self.last_click = Some((Instant::now(), cell, clicks));
        match clicks {
            1 => {
                self.selection = Some(Selection {
                    anchor: cell,
                    head: cell,
                    rows_only: false,
                });
                self.selecting = true;
            }
            2 => match (self.file_at_row(cell.0), self.pending_at_row(cell.0)) {
                (Some(path), _) => {
                    self.selection = None;
                    self.open_file(&path);
                }
                (None, Some((peer, id, info))) => {
                    self.selection = None;
                    self.start_download(peer, id, info);
                }
                (None, None) => self.select_word(cell),
            },
            _ => self.select_source(cell.0),
        }
    }

    fn mouse_drag(&mut self, x: u16, y: u16) {
        if self.resizing {
            let sidebar = self.view.sidebar;
            self.sidebar_width = (x.saturating_sub(sidebar.x) + 1).clamp(12, 60);
            return;
        }
        if self.dragging_scrollbar {
            self.scroll_to_scrollbar(y);
            return;
        }
        if !self.selecting {
            return;
        }
        let pane = self.view.messages;
        // Dragging past the top or bottom scrolls the pane along.
        if y < pane.y {
            self.scroll_by(1);
        } else if y >= pane.y + pane.height {
            self.scroll_by(-1);
        }
        let y = y.clamp(pane.y, (pane.y + pane.height).saturating_sub(1).max(pane.y));
        let x = x.clamp(pane.x, (pane.x + pane.width).saturating_sub(1).max(pane.x));
        let Some(cell) = self.cell_at(x, y) else {
            return;
        };
        if let Some(selection) = &mut self.selection {
            selection.head = cell;
        }
    }

    fn mouse_up(&mut self) {
        if self.resizing {
            self.resizing = false;
            let mut config = self.store.load_config().unwrap_or_default();
            config.sidebar_width = self.sidebar_width;
            if let Err(e) = self.store.save_config(&config) {
                self.toast(format!("Could not save config: {e}"));
            }
            return;
        }
        self.dragging_scrollbar = false;
        if !self.selecting {
            return;
        }
        self.selecting = false;
        // A click without a drag is not a selection; it may be an open.
        if let Some(s) = self
            .selection
            .filter(|s| s.anchor == s.head && !s.rows_only)
        {
            self.selection = None;
            self.click_row(s.anchor.0);
        }
    }

    /// Double click: the word under the cursor.
    fn select_word(&mut self, (row, col): (usize, usize)) {
        let Some(text) = self.view.rows.get(row).map(|r| r.text.as_str()) else {
            return;
        };
        self.selection = ui::word_at(text, col).map(|(from, to)| Selection {
            anchor: (row, from),
            head: (row, to),
            rows_only: false,
        });
    }

    /// Triple click: every row of the message (or system line) the row
    /// belongs to; a row that belongs to none is selected alone.
    fn select_source(&mut self, row: usize) {
        if row >= self.view.rows.len() {
            return;
        }
        let (first, last) = self.source_rows(row);
        self.selection = Some(Selection {
            anchor: (first, 0),
            head: (last, usize::MAX),
            rows_only: true,
        });
    }

    /// Shift-Up / Shift-Down: extend a selection of whole messages from the
    /// newest one upwards, or shrink it again.
    fn select_rows_by_key(&mut self, up: bool) {
        let total = self.view.rows.len();
        if total == 0 {
            return;
        }
        let selection = match self.selection {
            Some(s) if s.rows_only => s,
            _ => {
                // The first press selects the newest message.
                let (first, last) = self.source_rows(total - 1);
                self.selection = Some(Selection {
                    anchor: (last, usize::MAX),
                    head: (first, 0),
                    rows_only: true,
                });
                self.scroll_row_into_view(first);
                return;
            }
        };
        let head_row = if up {
            let Some(above) = selection.head.0.checked_sub(1) else {
                return;
            };
            self.source_rows(above).0
        } else {
            let below = self.source_rows(selection.head.0).1 + 1;
            if below > selection.anchor.0 {
                return; // nothing left to shrink
            }
            below
        };
        self.selection = Some(Selection {
            head: (head_row, 0),
            ..selection
        });
        self.scroll_row_into_view(head_row);
    }

    /// First and last row of the message that `row` belongs to, or `row`
    /// alone when it belongs to none (a date rule).
    fn source_rows(&self, row: usize) -> (usize, usize) {
        let Some(source) = self.view.rows.get(row).and_then(|r| r.source) else {
            return (row, row);
        };
        let mut rows = self
            .view
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| r.source == Some(source))
            .map(|(i, _)| i);
        let first = rows.next().unwrap_or(row);
        let last = rows.next_back().unwrap_or(first);
        (first, last)
    }

    /// Scroll so that content row `row` is on screen.
    fn scroll_row_into_view(&mut self, row: usize) {
        let height = self.view.messages.height as usize;
        let total = self.view.rows.len();
        if height == 0 || total == 0 {
            return;
        }
        let end = total.saturating_sub(self.scroll);
        let start = end.saturating_sub(height);
        if row < start {
            self.scroll = total
                .saturating_sub(height)
                .saturating_sub(row)
                .min(self.max_scroll);
        } else if row >= end {
            self.scroll = total.saturating_sub(row + 1);
        }
    }

    /// The selected text, as a terminal would copy it: whole messages come
    /// out as "time name: text", partial rows as what is on screen.
    fn selection_text(&self) -> Option<String> {
        let selection = self.selection?;
        let ((r0, c0), (r1, c1)) = selection.bounds();
        let rows = &self.view.rows;
        if rows.is_empty() {
            return None;
        }
        let r1 = r1.min(rows.len() - 1);
        let mut out: Vec<String> = Vec::new();
        let mut skip_source: Option<usize> = None;
        for (i, row) in rows.iter().enumerate().take(r1 + 1).skip(r0) {
            if selection.rows_only {
                if row.source.is_some() && row.source == skip_source {
                    continue;
                }
                skip_source = None;
                // Date rules between messages are not text anyone wants.
                if row.source.is_none()
                    && matches!(self.view.pane, Pane::Thread(_) | Pane::Group(_))
                {
                    continue;
                }
                if let Some(source) = row.source {
                    let all_rows: Vec<usize> = rows
                        .iter()
                        .enumerate()
                        .filter(|(_, r)| r.source == Some(source))
                        .map(|(j, _)| j)
                        .collect();
                    let whole = all_rows.iter().all(|j| (r0..=r1).contains(j));
                    if whole && let Some(text) = self.source_text(source) {
                        out.push(text);
                        skip_source = Some(source);
                        continue;
                    }
                }
                out.push(row.text.trim_end().to_owned());
            } else {
                let from = if i == r0 { c0 } else { 0 };
                let to = if i == r1 { c1 } else { usize::MAX };
                out.push(ui::slice_columns(&row.text, from, to).trim_end().to_owned());
            }
        }
        let text = out.join("\n");
        (!text.trim().is_empty()).then_some(text)
    }

    /// The clean text of entry `source` of the shown pane.
    fn source_text(&self, source: usize) -> Option<String> {
        match self.view.pane {
            Pane::System => self.system.get(source).map(|l| {
                if l.level == Level::Code {
                    l.text.clone()
                } else {
                    format!("{} {}", ui::clock(l.timestamp_ms), l.text)
                }
            }),
            Pane::Request(from) => {
                let request = self.requests.iter().find(|r| r.from == from)?;
                let held = request.messages.get(source)?;
                Some(format!(
                    "{} {}…: {}",
                    ui::clock(held.timestamp_ms),
                    from.short(),
                    held.text
                ))
            }
            Pane::Invitation(_) => None,
            Pane::Thread(peer) => {
                let line = self.threads.get(&peer)?.get(source)?;
                let who = match line.direction {
                    Direction::Sent => "you".to_owned(),
                    Direction::Received => self.contact_name(&peer),
                };
                Some(format!(
                    "{} {who}: {}",
                    ui::clock(line.timestamp_ms),
                    line.text
                ))
            }
            Pane::Group(group) => {
                let line = self.group_threads.get(&group)?.get(source)?;
                let who = match (line.direction, line.sender) {
                    (Direction::Sent, _) => "you".to_owned(),
                    (_, Some(sender)) => self.member_name(&sender),
                    (_, None) => String::new(),
                };
                Some(if who.is_empty() {
                    format!("{} {}", ui::clock(line.timestamp_ms), line.text)
                } else {
                    format!("{} {who}: {}", ui::clock(line.timestamp_ms), line.text)
                })
            }
        }
    }

    fn handle_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);
        if self.help_open {
            // The help scrolls with the usual keys; any other key closes it.
            match key.code {
                KeyCode::Up => self.help_scroll = self.help_scroll.saturating_sub(1),
                KeyCode::Down => self.help_scroll += 1,
                KeyCode::PageUp => self.help_scroll = self.help_scroll.saturating_sub(SCROLL_STEP),
                KeyCode::PageDown => self.help_scroll += SCROLL_STEP,
                _ => {
                    self.help_open = false;
                    self.help_scroll = 0;
                }
            }
            return;
        }
        if key.code != KeyCode::Tab {
            self.completion = None;
        }
        match key.code {
            KeyCode::F(1) => self.print_help(),
            KeyCode::Char('q') if ctrl => self.should_quit = true,
            KeyCode::Char('c') if ctrl => self.copy_or_quit(),
            KeyCode::Char('v') if ctrl => self.paste_from_clipboard(),
            KeyCode::Insert if shift => self.paste_from_clipboard(),
            KeyCode::Char('n') if ctrl => self.select_next(),
            KeyCode::Char('p') if ctrl => self.select_prev(),
            KeyCode::Char('u') if ctrl => self.clear_input(),
            KeyCode::Char('a') if ctrl => self.cursor = self.line_start(),
            KeyCode::Char('e') if ctrl => self.cursor = self.line_end(),
            KeyCode::Tab
                if self.input.starts_with('/')
                    || self.completion.is_some()
                    || self.mention_partial().is_some() =>
            {
                self.complete()
            }
            KeyCode::Tab => self.select_next(),
            KeyCode::BackTab => self.select_prev(),
            KeyCode::Down if alt => self.select_next(),
            KeyCode::Up if alt => self.select_prev(),
            KeyCode::Up if shift && self.reader => self.reader_select(true),
            KeyCode::Down if shift && self.reader => self.reader_select(false),
            KeyCode::Up if shift => self.select_rows_by_key(true),
            KeyCode::Down if shift => self.select_rows_by_key(false),
            KeyCode::Up => self.input_up(),
            KeyCode::Down => self.input_down(),
            KeyCode::Home if ctrl => self.scroll = self.max_scroll,
            KeyCode::End if ctrl => self.scroll = 0,
            KeyCode::Home => self.cursor = self.line_start(),
            KeyCode::End => self.cursor = self.line_end(),
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.input.chars().count()),
            KeyCode::Enter if alt => self.insert_str("\n"),
            KeyCode::Backspace => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    let at = self.byte_index(self.cursor);
                    self.input.remove(at);
                    self.history_pos = None;
                }
            }
            KeyCode::Delete => {
                if self.cursor < self.input.chars().count() {
                    let at = self.byte_index(self.cursor);
                    self.input.remove(at);
                    self.history_pos = None;
                }
            }
            KeyCode::PageUp => self.scroll = (self.scroll + SCROLL_STEP).min(self.max_scroll),
            KeyCode::PageDown => self.scroll = self.scroll.saturating_sub(SCROLL_STEP),
            KeyCode::Esc if self.selection.is_some() || self.reader_cursor.is_some() => {
                self.clear_selection()
            }
            // Back to the chat a command left, with anything typed in
            // the meantime still there to send.
            KeyCode::Esc if self.came_from.is_some() => {
                if let Some(pane) = self.came_from {
                    self.select_pane(pane);
                }
            }
            KeyCode::Esc => self.clear_input(),
            KeyCode::Enter => self.submit(),
            KeyCode::Char(c) if !ctrl && !alt => {
                let at = self.byte_index(self.cursor);
                self.input.insert(at, c);
                self.cursor += 1;
                self.history_pos = None;
            }
            _ => {}
        }
    }

    // --- clipboard ---------------------------------------------------------

    /// Ctrl-C: copy what is selected; with nothing selected, quit on the
    /// second press so a copy habit from other programs does not end the
    /// session by accident.
    fn copy_or_quit(&mut self) {
        if self.copy_selection() {
            return;
        }
        if self
            .quit_armed
            .is_some_and(|at| at.elapsed() < QUIT_CONFIRM)
        {
            self.should_quit = true;
            return;
        }
        self.quit_armed = Some(Instant::now());
        self.toast("Nothing selected to copy. Press Ctrl-C again to quit (Ctrl-Q quits at once).");
    }

    /// Copy the selection in the message pane, if there is one.
    fn copy_selection(&mut self) -> bool {
        let Some(text) = self.selection_text() else {
            return false;
        };
        let rows = text.lines().count();
        let what = if rows > 1 {
            format!("{rows} lines")
        } else {
            "the selection".to_owned()
        };
        self.copy_text(&text, &what);
        true
    }

    /// Put `text` on the clipboard and say so; `what` names it in the toast.
    fn copy_text(&mut self, text: &str, what: &str) {
        match self.clipboard.set(text) {
            Copied::System => self.toast(format!("Copied {what} to the clipboard.")),
            Copied::Terminal => self.toast(format!(
                "Handed {what} to the terminal's clipboard (no system clipboard here)."
            )),
        }
    }

    fn paste_from_clipboard(&mut self) {
        match self.clipboard.get() {
            Some(text) => {
                self.typing.paste();
                self.insert_str(&text.replace("\r\n", "\n").replace('\r', "\n"))
            }
            None if self.clipboard.can_read() => self.toast("The clipboard is empty."),
            None => self.toast(
                "No system clipboard here; paste with the terminal's own shortcut (Ctrl-Shift-V, Shift-Insert or the menu).",
            ),
        }
    }

    /// `/copy`: the last message in the selected chat; `/copy id`, `/copy
    /// link` for your id and invite link.
    fn cmd_copy(&mut self, args: &[&str]) {
        match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("id") | Some("me") => {
                let who = args[1..].join(" ");
                if who.trim().is_empty() {
                    let me = self.me.to_string();
                    self.copy_text(&me, "your id");
                    return;
                }
                // A contact's or a requester's id, so nobody has to read
                // it off the title (docs/design/requests.md, section 4).
                match self.resolve_person(&who, People::Both) {
                    Ok(id) => self.copy_id(id),
                    Err(why) => self.toast(why),
                }
            }
            Some("link") | Some("invite") => {
                let link = self.invite_link().to_string();
                self.copy_text(&link, "your invite link");
            }
            Some(_) => self.toast("Usage: /copy (last message), /copy id [who], /copy link"),
            None => {
                let text = match self.selected_pane() {
                    Pane::Thread(peer) => self
                        .threads
                        .get(&peer)
                        .and_then(|lines| lines.last())
                        .map(|line| line.text.clone()),
                    Pane::Request(from) => self
                        .requests
                        .iter()
                        .find(|r| r.from == from)
                        .and_then(|r| r.messages.last())
                        .map(|held| held.text.clone()),
                    _ => {
                        self.toast("Select a chat first, or /copy id, /copy link.");
                        return;
                    }
                };
                let Some(text) = text else {
                    self.toast("No messages in this chat yet.");
                    return;
                };
                self.copy_text(&text, "the last message");
            }
        }
    }

    /// Put a person's id on the clipboard, named as the chat list names
    /// them.
    fn copy_id(&mut self, id: UserId) {
        let what = format!("{}'s id", self.contact_name(&id));
        let text = id.to_string();
        self.copy_text(&text, &what);
    }

    /// `/whois [who]`: a person's id and standing, as selectable text in
    /// the System pane; the open chat's or request's without an argument.
    fn cmd_whois(&mut self, args: &[&str]) {
        let who = args.join(" ");
        let id = if who.trim().is_empty() {
            match self.selected_pane() {
                Pane::Thread(id) | Pane::Request(id) => id,
                Pane::Invitation(_) => match self.selected_invitation() {
                    Some(held) => held.from,
                    None => return,
                },
                _ => {
                    self.toast(
                        "Open a chat or a request first, or /whois <alias, id or enough of it>.",
                    );
                    return;
                }
            }
        } else {
            match self.resolve_person(&who, People::Both) {
                Ok(id) => id,
                Err(why) => {
                    self.toast(why);
                    return;
                }
            }
        };
        let mut lines = vec![format!("{}: {id}", self.contact_name(&id))];
        if let Some(contact) = self.contacts.iter().find(|c| c.user_id == id) {
            lines.push(match &contact.alias {
                Some(alias) => format!("alias: {alias} (yours; /alias changes it)"),
                None => "alias: none (/alias gives one)".to_owned(),
            });
            // A name reaching for two lookalike alphabets at once is how
            // one person's name is made to read as another's. Said here
            // rather than refused: the name is the user's own to change,
            // and a wholly non-Latin name is somebody's actual name.
            if silver_client::files::mixes_scripts(&self.contact_name(&id)) {
                lines.push(
                    "name: mixes alphabets whose letters look alike (Latin with Cyrillic or Greek), so it can be made to read as someone else's — compare safety numbers with /verify before trusting it"
                        .to_owned(),
                );
            }
            lines.push(verified_line(contact));
            if contact.revoked {
                lines.push("identity: revoked; nothing can be sent to it".to_owned());
            }
            lines.push(match self.encryption_label(contact) {
                Some(label) => format!("messages: {label}"),
                None => "messages: no session yet; the first message starts one".to_owned(),
            });
        } else if let Some(request) = self.requests.iter().find(|r| r.from == id) {
            let n = self.number_of(Pane::Request(id)).unwrap_or(0);
            lines.push(format!(
                "not a contact: request {n}, {} message(s) held; /accept, /decline or /block",
                request.messages.len()
            ));
        } else if self.blocked.contains(&id) {
            lines.push("blocked (/unblock undoes it)".to_owned());
        } else {
            lines.push("not a contact".to_owned());
        }
        if self.is_declined(&id) {
            lines.push("declined before: their next request waits without ringing".to_owned());
        }
        for line in lines {
            self.system(Level::Info, line);
        }
        self.select(0);
    }

    fn byte_index(&self, char_index: usize) -> usize {
        self.input
            .char_indices()
            .nth(char_index)
            .map_or(self.input.len(), |(i, _)| i)
    }

    /// Line and column (in chars) of the cursor within a multi-line input.
    pub fn cursor_line_col(&self) -> (usize, usize) {
        let mut line = 0;
        let mut col = 0;
        for c in self.input.chars().take(self.cursor) {
            if c == '\n' {
                line += 1;
                col = 0;
            } else {
                col += 1;
            }
        }
        (line, col)
    }

    /// Char index where the cursor's line starts.
    fn line_start(&self) -> usize {
        self.input
            .chars()
            .take(self.cursor)
            .enumerate()
            .filter(|(_, c)| *c == '\n')
            .last()
            .map_or(0, |(i, _)| i + 1)
    }

    /// Char index where the cursor's line ends.
    fn line_end(&self) -> usize {
        self.input
            .chars()
            .enumerate()
            .skip(self.cursor)
            .find(|(_, c)| *c == '\n')
            .map_or(self.input.chars().count(), |(i, _)| i)
    }

    /// Put the cursor on `line` at `col` (clamped to the line's length).
    fn move_cursor_to(&mut self, line: usize, col: usize) {
        let mut index = 0;
        for (i, text) in self.input.split('\n').enumerate() {
            let len = text.chars().count();
            if i == line {
                self.cursor = index + col.min(len);
                return;
            }
            index += len + 1;
        }
    }

    /// Up: the previous line of a multi-line input, else the previous
    /// history entry.
    fn input_up(&mut self) {
        let (line, col) = self.cursor_line_col();
        if self.history_pos.is_none() && line > 0 {
            self.move_cursor_to(line - 1, col);
            return;
        }
        if self.history.is_empty() {
            return;
        }
        let pos = match self.history_pos {
            None => {
                self.history_draft = self.input.clone();
                self.history.len() - 1
            }
            Some(0) => return,
            Some(p) => p - 1,
        };
        self.history_pos = Some(pos);
        self.input = self.history[pos].clone();
        self.cursor = self.input.chars().count();
    }

    /// Down: the next line of a multi-line input, else the next history
    /// entry, and past the newest back to what was being typed.
    fn input_down(&mut self) {
        let (line, col) = self.cursor_line_col();
        if self.history_pos.is_none() && line < self.input.matches('\n').count() {
            self.move_cursor_to(line + 1, col);
            return;
        }
        let Some(pos) = self.history_pos else {
            return;
        };
        if pos + 1 < self.history.len() {
            self.history_pos = Some(pos + 1);
            self.input = self.history[pos + 1].clone();
        } else {
            self.history_pos = None;
            self.input = std::mem::take(&mut self.history_draft);
        }
        self.cursor = self.input.chars().count();
    }

    fn remember(&mut self, line: &str) {
        if self.history.last().is_none_or(|last| last != line) {
            self.history.push(line.to_owned());
            if self.history.len() > HISTORY_LIMIT {
                self.history.remove(0);
            }
        }
        self.history_pos = None;
        self.history_draft.clear();
    }

    fn insert_str(&mut self, text: &str) {
        let at = self.byte_index(self.cursor);
        self.input.insert_str(at, text);
        self.cursor += text.chars().count();
        // Editing a recalled line makes it the current line.
        self.history_pos = None;
    }

    /// The input line follows the open pane: what was typed in the pane
    /// left is kept for it, and the one opened gets back its own.
    ///
    /// Text typed in System, where nothing is sent, goes along into a
    /// chat that has none of its own: it was meant for one.
    fn swap_draft(&mut self) {
        let arriving = self.selected_pane();
        let mut leaving = self.input_pane;
        if leaving == arriving {
            return;
        }
        self.input_pane = arriving;
        // A request accepted while its line was being typed is a chat now.
        if let Pane::Request(id) = leaving
            && !self.panes().contains(&leaving)
        {
            leaving = Pane::Thread(id);
        }
        let text = std::mem::take(&mut self.input);
        let cursor = std::mem::replace(&mut self.cursor, 0);
        self.history_pos = None;
        self.completion = None;
        let carried = leaving == Pane::System
            && arriving != Pane::System
            && !text.is_empty()
            && !self.drafts.contains_key(&arriving);
        if carried {
            self.input = text;
            self.cursor = cursor;
            return;
        }
        if !text.trim().is_empty() {
            self.drafts.insert(leaving, (text, cursor));
        }
        if let Some((text, cursor)) = self.drafts.remove(&arriving) {
            self.input = text;
            self.cursor = cursor;
        }
    }

    /// The key a chat is muted under in `Config::muted`.
    fn mute_key(pane: Pane) -> Option<String> {
        match pane {
            Pane::Thread(id) => Some(format!("c:{id}")),
            Pane::Group(group) => Some(format!("g:{group}")),
            _ => None,
        }
    }

    /// Whether a chat's messages do not notify now.
    pub fn is_muted(&self, pane: Pane) -> bool {
        Self::mute_key(pane)
            .and_then(|key| self.muted.get(&key).copied())
            .is_some_and(|until| until.is_none_or(|at| at > now_ms()))
    }

    /// Ring for a message in `pane`, unless the chat is muted and the
    /// message does not name this user.
    pub(super) fn announce_for(&mut self, pane: Pane, mentioned: bool) {
        if mentioned || !self.is_muted(pane) {
            self.notifier.announce();
        }
    }

    /// `/mute [30m|8h|2d|1w|off]`: the open chat or group stops (or
    /// starts again) notifying, for good or for a while. Its unread count
    /// still shows; in a group, a message naming you still notifies.
    fn cmd_mute(&mut self, args: &[&str]) {
        let pane = self.selected_pane();
        let Some(key) = Self::mute_key(pane) else {
            self.toast("Open a chat or a group to mute it.");
            return;
        };
        let name = self.pane_name();
        let until = match args.first().map(|a| a.to_lowercase()) {
            None => None,
            Some(off) if off == "off" => {
                let was = self.is_muted(pane);
                self.muted.remove(&key);
                self.save_muted();
                self.toast(if was {
                    format!("{name} notifies again.")
                } else {
                    format!("{name} was not muted.")
                });
                return;
            }
            Some(time) => match parse_span(&time) {
                Some(span) => Some(now_ms() + span.as_millis() as u64),
                None => {
                    self.toast("Usage: /mute, /mute 30m|8h|2d|1w for a while, or /mute off.");
                    return;
                }
            },
        };
        // Expired entries go whenever the list is written.
        let now = now_ms();
        self.muted
            .retain(|_, until| until.is_none_or(|at| at > now));
        self.muted.insert(key, until);
        self.save_muted();
        self.toast(match until {
            None => format!("{name} is muted; /mute off undoes it."),
            Some(at) => format!(
                "{name} is muted until {}; /mute off undoes it sooner.",
                ui::clock(at)
            ),
        });
    }

    fn save_muted(&mut self) {
        let mut config = self.store.load_config().unwrap_or_default();
        config.muted = self.muted.clone();
        if let Err(e) = self.store.save_config(&config) {
            self.toast(format!("Could not save config: {e}"));
        }
    }

    /// Whether a chat has a line typed and not sent, for the chat list.
    pub fn has_draft(&self, pane: Pane) -> bool {
        self.drafts.contains_key(&pane)
    }

    fn clear_input(&mut self) {
        self.input.clear();
        self.cursor = 0;
    }

    fn select_next(&mut self) {
        let n = self.pane_count();
        self.select((self.selected + 1) % n);
    }

    /// `/go <name>`: open the chat whose alias, group name or id starts
    /// with `name`, without the mouse and without cycling through the
    /// list; `system` names that pane, `requests` the first entry that
    /// waits, and `group <name>` looks among the groups alone.
    ///
    /// A name you gave — a contact's alias, System — wins over the same
    /// name a group's creator gave their group, and a group's name that
    /// is only part of a contact's is not taken as the one meant: a
    /// contact can make a group called what you call somebody else, and
    /// `/go` landing there would send what was meant for one person to
    /// a roomful.
    fn cmd_go(&mut self, args: &[&str]) {
        let wanted = args.join(" ").trim().to_lowercase();
        if wanted.is_empty() {
            self.toast("Usage: /go <contact, group, request, system or requests>");
            return;
        }
        let (wanted, groups_only) = match wanted.strip_prefix("group ") {
            Some(rest) => (rest.trim().to_owned(), true),
            None => (wanted, false),
        };
        // Every name a pane answers to, lower-cased, with its index and
        // whether somebody else chose it.
        let mut panes: Vec<(usize, String, bool)> = Vec::new();
        for (index, pane) in self.panes().into_iter().enumerate() {
            match pane {
                Pane::System => panes.push((index, "system".to_owned(), false)),
                Pane::Thread(id) => {
                    if let Some(contact) = self.contacts.iter().find(|c| c.user_id == id) {
                        panes.push((index, contact.display_name().to_lowercase(), false));
                    }
                    panes.push((index, id.to_string().to_lowercase(), false));
                }
                Pane::Group(group) => {
                    panes.push((index, self.group_name(&group).to_lowercase(), true));
                    panes.push((index, group.to_string().to_lowercase(), true));
                }
                Pane::Request(id) => panes.push((index, id.to_string().to_lowercase(), false)),
                Pane::Invitation(group) => {
                    if let Some(held) = self.invitations().iter().find(|h| h.group == group) {
                        panes.push((index, held.name.to_lowercase(), true));
                    }
                }
            }
        }
        if let Some(index) = self
            .waiting()
            .first()
            .and_then(|(_, first)| self.pane_index(*first))
        {
            panes.push((index, "requests".to_owned(), false));
        }
        if groups_only {
            panes.retain(|(_, _, theirs)| *theirs);
        }
        let indexes = |keep: &dyn Fn(&(usize, String, bool)) -> bool| -> Vec<usize> {
            let mut found: Vec<usize> = panes.iter().filter(|p| keep(p)).map(|p| p.0).collect();
            found.sort_unstable();
            found.dedup();
            found
        };
        let exact_mine = indexes(&|(_, name, theirs)| !theirs && *name == wanted);
        let exact = indexes(&|(_, name, _)| *name == wanted);
        let found = if !exact_mine.is_empty() {
            exact_mine
        } else if !exact.is_empty() {
            // Only a group answers to it exactly. A contact whose name
            // starts with it might be the one meant all the same.
            let mut found = exact;
            found.extend(indexes(&|(_, name, theirs)| {
                !theirs && name.starts_with(&wanted)
            }));
            found.sort_unstable();
            found.dedup();
            found
        } else {
            indexes(&|(_, name, _)| name.starts_with(&wanted))
        };
        let any_group = found
            .iter()
            .any(|i| panes.iter().any(|(at, _, theirs)| at == i && *theirs));
        match found.as_slice() {
            [] => self.toast(format!("No chat called {wanted}.")),
            [pane] => self.select(*pane),
            _ if any_group && !groups_only => self.toast(format!(
                "{} chats answer to {wanted}, a group among them; say more of the name, or /go group {wanted} for the group.",
                found.len()
            )),
            _ => self.toast(format!(
                "{} chats start with {wanted}; say more of the name.",
                found.len()
            )),
        }
    }

    /// `/sidebar <columns>`: the chat list's width, kept in the config,
    /// as dragging the divider sets it.
    fn cmd_sidebar(&mut self, args: &[&str]) {
        let Some(arg) = args.first() else {
            self.toast(format!(
                "The chat list is {} columns wide. Usage: /sidebar <12-60>",
                self.sidebar_width
            ));
            return;
        };
        let Ok(width) = arg.parse::<u16>() else {
            self.toast("Usage: /sidebar <12-60>");
            return;
        };
        self.sidebar_width = width.clamp(12, 60);
        let mut config = self.store.load_config().unwrap_or_default();
        config.sidebar_width = self.sidebar_width;
        if let Err(e) = self.store.save_config(&config) {
            self.toast(format!("Could not save config: {e}"));
        }
        self.toast(format!(
            "The chat list is {} columns wide.",
            self.sidebar_width
        ));
    }

    fn select_prev(&mut self) {
        let n = self.pane_count();
        self.select((self.selected + n - 1) % n);
    }

    fn select(&mut self, index: usize) {
        self.selected = index.min(self.pane_count() - 1);
        self.swap_draft();
        self.came_from = None;
        self.scroll = 0;
        self.selection = None;
        self.reader_cursor = None;
        // Said before the unread marks go, so the reader hears what waited.
        self.say_chat();
        // A rule above what arrived while this chat was not open.
        self.new_marker = self.selected_contact().map(|c| c.user_id).and_then(|id| {
            self.unread
                .get(&id)
                .and_then(|ids| ids.first().cloned())
                .map(|first| (id, first))
        });
        self.group_new_marker = self.selected_group().and_then(|id| {
            self.group_unread
                .get(&id)
                .and_then(|ids| ids.iter().find(|i| !i.is_empty()).cloned())
                .map(|first| (id, first))
        });
        self.mark_selected_read();
    }

    /// The selected chat is in front of the user: its unread messages are
    /// read now, and their sender may be told so.
    fn mark_selected_read(&mut self) {
        if !self.focused {
            return;
        }
        if let Some(id) = self.selected_contact().map(|c| c.user_id) {
            let shown = self.unread.remove(&id).unwrap_or_default();
            if !shown.is_empty() {
                let now = now_ms();
                // This identity's other devices need not send read
                // receipts for what was read here, and a timer runs from
                // the same moment on each of them.
                self.sync(silver_protocol::device::Sync::Read {
                    peer: id,
                    ids: shown.clone(),
                    at_ms: Some(now),
                });
                self.note_read(&Conversation::Contact(id), &shown, now);
            }
            if self.read_receipts && self.contact_supports(&id, capability::RECEIPTS) {
                for message_id in shown {
                    self.receipts.read(id, message_id);
                }
            }
        }
        if let Some(group) = self.selected_group()
            && let Some(shown) = self.group_unread.remove(&group)
        {
            self.note_read(&Conversation::Group(group), &shown, now_ms());
        }
    }

    fn submit(&mut self) {
        // Judged before anything is trimmed: padding is part of how the
        // line arrived.
        self.pasted_line = self.typing.judge();
        let line = std::mem::take(&mut self.input).trim().to_owned();
        self.cursor = 0;
        if line.is_empty() {
            return;
        }
        self.remember(&line);
        match line.strip_prefix('/') {
            Some(command) => self.run_command(command),
            // Nothing in System to send it to: keep it rather than lose
            // it, so it can go once a chat is open.
            None if self.selected_pane() == Pane::System => {
                self.input = line;
                self.cursor = self.input.chars().count();
                self.toast(match self.came_from {
                    Some(_) => format!(
                        "Messages go to a chat, not System; Esc returns to {}.",
                        self.came_from_name()
                    ),
                    None => "Messages go to a chat, not System: open one first, or /add <user-id>."
                        .to_owned(),
                });
            }
            None => self.send_message(line),
        }
    }

    /// The name of the chat `came_from` holds, for a hint.
    fn came_from_name(&self) -> String {
        match self.came_from {
            Some(Pane::Thread(id) | Pane::Request(id)) => self.contact_name(&id),
            Some(Pane::Group(group)) => self.group_name(&group),
            _ => "the chat".to_owned(),
        }
    }

    /// Refuse a command whose effect is not to be had on somebody else's
    /// say-so when the line it came on was pasted rather than typed
    /// ([`typing::LineTiming::judge`]), and say why.
    fn typed_it_themselves(&mut self, what: &str) -> bool {
        if !self.pasted_line {
            return true;
        }
        self.system(
            Level::Warn,
            format!(
                "That line arrived faster than anyone types, so it was pasted rather than typed, and {what} is not something to do on somebody else's say-so. Type it out to go ahead."
            ),
        );
        self.toast("Pasted; type it out to confirm.");
        false
    }

    /// Hold a command at its confirmation step. The caller has already
    /// said, in System, what the command would do; this asks for the
    /// line that goes ahead with it.
    fn confirm_step(&mut self, pending: Pending, line: &str) {
        self.system(Level::Warn, format!("Run {line} to go ahead."));
        self.toast(format!("Type {line} to go ahead."));
        self.pending = Some((pending, Instant::now()));
    }

    /// Take the command held at its confirmation step, when the line just
    /// submitted confirms *that* command, it was held recently enough,
    /// and it was typed rather than pasted.
    ///
    /// `what` names the act for the paste guard ("linking a device");
    /// `first` is the line that puts the command up for confirmation, for
    /// somebody who typed the confirmation with nothing waiting.
    fn confirm(&mut self, what: &str, first: &str, is_it: fn(&Pending) -> bool) -> Option<Pending> {
        if let Some((_, at)) = &self.pending
            && at.elapsed() >= self.confirm_patience
        {
            self.pending = None;
        }
        if !self.pending.as_ref().is_some_and(|(p, _)| is_it(p)) {
            self.toast(format!("Nothing waiting: run {first} first."));
            return None;
        }
        if !self.typed_it_themselves(what) {
            return None;
        }
        self.pending.take().map(|(pending, _)| pending)
    }

    // --- commands ----------------------------------------------------------

    fn run_command(&mut self, command: &str) {
        let mut parts = command.split_whitespace();
        let name = parts.next().unwrap_or_default();
        let rest: Vec<&str> = parts.collect();
        // A command about the open chat's person, typed while System shows
        // what an earlier one answered, means the chat it came from.
        if let Some(pane) = self.came_from
            && Self::about_open_chat(name, &rest)
        {
            self.select_pane(pane);
        }
        let before = self.selected_pane();
        let toast_before = self.toast.as_ref().map(|(_, at)| *at);
        self.dispatch(name, &rest);
        if before != Pane::System && self.selected_pane() == Pane::System {
            self.came_from = Some(before);
            // Unless the command said something of its own.
            if self.toast.as_ref().map(|(_, at)| *at) == toast_before {
                self.toast(format!("Esc returns to {}.", self.came_from_name()));
            }
        }
    }

    /// Whether a command acts on the open chat's person when given no one
    /// else: these follow `came_from` back to the chat.
    fn about_open_chat(name: &str, rest: &[&str]) -> bool {
        match name {
            "verify" | "session" | "refresh" | "alias" | "files" => true,
            "whois" | "who" => rest.is_empty(),
            _ => false,
        }
    }

    fn dispatch(&mut self, name: &str, rest: &[&str]) {
        let rest = rest.to_vec();
        match name {
            "help" | "h" | "?" => self.print_help(),
            "me" | "id" => {
                let account = self.account;
                self.system(Level::Info, format!("Your id: {account}"));
                if self.linked {
                    self.system(
                        Level::Info,
                        format!(
                            "This device's own id: {} (contacts see the identity's).",
                            self.me
                        ),
                    );
                }
                self.system(
                    Level::Info,
                    format!("Your invite link: {}", self.invite_link()),
                );
                self.select(0);
            }
            "devices" | "device" => self.cmd_devices(&rest),
            "invite" | "link" | "qr" if rest.first().is_some_and(|a| *a == "copy") => {
                self.cmd_copy(&["link"])
            }
            "invite" if rest.first().is_some_and(|a| a.eq_ignore_ascii_case("code")) => {
                self.cmd_invite_code(&rest[1..])
            }
            "invite" | "link" | "qr" => self.cmd_invite(),
            "copy" => self.cmd_copy(&rest),
            "add" if rest.first().is_some_and(|a| a.eq_ignore_ascii_case("code")) => {
                self.cmd_add_code(&rest[1..])
            }
            "add" => self.cmd_add(&rest),
            "pair" | "pairing" => self.cmd_pair(&rest),
            "alias" | "rename" => self.cmd_alias(&rest),
            "remove" | "rm" => self.cmd_remove(),
            "verify" => self.cmd_verify(&rest),
            "backup" | "backups" => self.cmd_backup(&rest),
            "refresh" => self.cmd_refresh(),
            "session" => self.cmd_session(),
            "receipts" => self.cmd_receipts(&rest),
            "cover" => self.cmd_cover(&rest),
            // Making somebody an admin hands them the group: who is in
            // it, and who else runs it. The rest of `/group` lives with
            // the groups; the guard sits here, where every command passes.
            "group" | "g"
                if rest.len() > 2
                    && rest[0].eq_ignore_ascii_case("admin")
                    && rest[1].eq_ignore_ascii_case("add")
                    && !self.typed_it_themselves("making somebody a group admin") => {}
            "group" | "g" => self.cmd_group(&rest),
            "decline" => self.cmd_decline(&rest),
            "notify" => self.cmd_notify(&rest),
            "marks" | "ascii" => self.cmd_marks(&rest),
            "theme" | "colors" | "colours" => self.cmd_theme(&rest),
            "go" | "chat" => self.cmd_go(&rest),
            "sidebar" | "list" => self.cmd_sidebar(&rest),
            "history" => self.cmd_history(&rest),
            "unread" => self.cmd_unread(),
            "reader" => self.cmd_reader(&rest),
            "search" | "find" => self.cmd_search(&rest),
            "accept" => self.cmd_accept(&rest),
            "requests" => self.cmd_requests(),
            "whois" | "who" => self.cmd_whois(&rest),
            "mute" => self.cmd_mute(&rest),
            "unmute" => self.cmd_mute(&["off"]),
            "block" => self.cmd_block(&rest),
            "unblock" => self.cmd_unblock(&rest),
            "blocked" => self.cmd_blocked(),
            "send" | "file" | "attach" => self.cmd_send(&rest),
            "timer" => self.cmd_timer(&rest),
            "delete" | "del" => self.cmd_delete(&rest),
            "edit" => self.cmd_edit(&rest),
            "reply" => self.cmd_reply(&rest),
            "react" => self.cmd_react(&rest),
            "get" | "fetch" => self.cmd_get(&rest),
            "files" => self.cmd_files(&rest),
            "previews" => self.cmd_previews(&rest),
            "open" => self.cmd_open(),
            "relay" => self.cmd_relay(&rest),
            "revoke" => self.cmd_revoke(&rest),
            "rotate" => self.cmd_rotate(&rest),
            "rekey" => self.cmd_rekey(&rest),
            "log" | "keylog" => self.cmd_log(),
            "lock" => self.cmd_lock(),
            "update" => self.cmd_update(),
            "quit" | "q" | "exit" => self.should_quit = true,
            other => match commands::closest(other) {
                Some(meant) => self.toast(format!(
                    "Unknown command /{other}. Did you mean /{meant}? F1 lists them all."
                )),
                None => self.toast(format!("Unknown command /{other}. F1 lists them all.")),
            },
        }
    }

    // --- help, completion and hints -----------------------------------------

    /// Tab in a command line: complete the command name, a path, a
    /// person's alias or a chat's name, whichever the command takes
    /// there; repeated presses cycle through the candidates.
    fn complete(&mut self) {
        if self.cursor != self.input.chars().count() {
            return; // only at the end of the line
        }
        if let Some(c) = &mut self.completion {
            c.index = (c.index + 1) % c.candidates.len();
            self.input = format!("{}{}", c.stem, c.candidates[c.index]);
            self.cursor = self.input.chars().count();
            return;
        }
        if let Some((group, stem, partial)) = self.mention_partial() {
            let candidates = self.mention_candidates(&group, &partial);
            return self.offer(stem, candidates);
        }
        let Some(body) = self.input.strip_prefix('/') else {
            return;
        };
        let (stem, candidates) = match body.split_once(' ') {
            None => (
                "/".to_owned(),
                commands::matching(body)
                    .iter()
                    .map(|c| format!("{} ", c.name))
                    .collect::<Vec<_>>(),
            ),
            Some((name, rest)) => {
                let Some(c) = commands::find(name) else {
                    return;
                };
                if c.arg == commands::Arg::Path {
                    (
                        format!("/{name} "),
                        commands::complete_path(rest.trim_start()),
                    )
                } else {
                    // The last word is what is being completed; the words
                    // before it say what kind of thing it is.
                    let rest = rest.trim_start();
                    let (before, partial) = match rest.rsplit_once(' ') {
                        Some((before, partial)) => (before.trim(), partial),
                        None => ("", rest),
                    };
                    let words: Vec<&str> = before.split_whitespace().collect();
                    let stem = if before.is_empty() {
                        format!("/{name} ")
                    } else {
                        format!("/{name} {before} ")
                    };
                    match commands::argument_kind(c, &words) {
                        commands::Arg::Person => (stem, self.name_candidates(partial, false)),
                        commands::Arg::Chat => (stem, self.name_candidates(partial, true)),
                        _ => return,
                    }
                }
            }
        };
        self.offer(stem, candidates);
    }

    /// The input as `stem` and the first candidate, the others a Tab away.
    fn offer(&mut self, stem: String, candidates: Vec<String>) {
        match candidates.len() {
            0 => self.toast("Nothing to complete."),
            1 => {
                self.input = format!("{stem}{}", candidates[0]);
                self.cursor = self.input.chars().count();
            }
            _ => {
                self.input = format!("{stem}{}", candidates[0]);
                self.cursor = self.input.chars().count();
                self.completion = Some(Completion {
                    stem,
                    candidates,
                    index: 0,
                });
            }
        }
    }

    /// In a group's line, with the cursor at its end after `@` and the
    /// start of a name: the group, the line before the `@`, and the start.
    fn mention_partial(&self) -> Option<(silver_protocol::group::GroupId, String, String)> {
        let group = self.selected_group()?;
        if self.input.starts_with('/') || self.cursor != self.input.chars().count() {
            return None;
        }
        let at = self.input.rfind('@')?;
        let partial = &self.input[at + 1..];
        if partial.contains(char::is_whitespace) {
            return None;
        }
        if at > 0 && !self.input[..at].ends_with(char::is_whitespace) {
            return None; // an address, not a mention
        }
        Some((group, self.input[..at].to_owned(), partial.to_owned()))
    }

    /// The names that start like `partial`, for Tab: contact aliases,
    /// and for a chat also group names, `system` and `requests`; sorted,
    /// compared without case.
    fn name_candidates(&self, partial: &str, chats: bool) -> Vec<String> {
        let wanted = partial.to_lowercase();
        let mut names: Vec<String> = self
            .contacts
            .iter()
            .filter_map(|c| c.alias.clone())
            .collect();
        if chats {
            names.extend(self.group_list.iter().map(|g| self.group_name(g)));
            names.push("system".to_owned());
            if self.has_waiting() {
                names.push("requests".to_owned());
            }
        }
        names.retain(|n| n.to_lowercase().starts_with(&wanted));
        names.sort_by_key(|n| n.to_lowercase());
        names.dedup();
        names
    }

    /// What the status line says when there is no toast: the keys and
    /// commands that matter right now.
    pub fn status_hint(&self) -> String {
        if self.help_open {
            return "PgUp / PgDn or the wheel scroll the help · any other key closes it".to_owned();
        }
        if let Some(c) = &self.completion {
            let mut out = String::new();
            for (i, cand) in c.candidates.iter().enumerate() {
                // Command names get their slash back; paths are shown as typed.
                let shown = if c.stem == "/" {
                    format!("/{}", cand.trim_end())
                } else {
                    cand.trim_end().to_owned()
                };
                let piece = if i == c.index {
                    format!("[{shown}]")
                } else {
                    shown
                };
                if out.len() + piece.len() > 90 {
                    out.push_str(" …");
                    break;
                }
                if !out.is_empty() {
                    out.push_str("  ");
                }
                out.push_str(&piece);
            }
            return format!("Tab cycles: {out}");
        }
        if self.selection.is_some() {
            if let Some((conversation, index)) =
                self.selected_conversation().zip(self.selected_source())
                && let Some(line) = self.lines_of(&conversation).get(index)
                && !line.is_note()
            {
                let mut hint = match self.author_of(&conversation, line) {
                    None => format!("Your message of {}", ui::clock(line.timestamp_ms)),
                    Some(who) => format!(
                        "{}'s message of {}",
                        self.member_name(&who),
                        ui::clock(line.timestamp_ms)
                    ),
                };
                if let Some(at) = line.expires_at_ms() {
                    hint.push_str(&format!(
                        " · {}",
                        silver_client::everyday::time_left(at, now_ms())
                    ));
                }
                hint.push_str(" · /reply, /react, /edit and /delete act on it · Esc clears");
                return hint;
            }
            return "Ctrl-C copies the selection · Esc clears it".to_owned();
        }
        if let Some(body) = self.input.strip_prefix('/') {
            let name = body.split_whitespace().next().unwrap_or("");
            if let Some(c) = commands::find(name) {
                return if c.args.is_empty() {
                    format!("/{}: {}", c.name, c.help)
                } else {
                    format!("/{} {}: {}", c.name, c.args, c.help)
                };
            }
            let matches = commands::matching(name);
            return if matches.is_empty() {
                match commands::closest(name) {
                    Some(meant) => format!("No such command; did you mean /{meant}?"),
                    None => "No such command; F1 lists them all.".to_owned(),
                }
            } else {
                let names: Vec<String> = matches.iter().map(|c| format!("/{}", c.name)).collect();
                format!("{} · Tab completes", names.join("  "))
            };
        }
        match self.selected_pane() {
            Pane::Request(_) => {
                return "/accept · /decline · /block · typing a reply accepts · F1 help".to_owned();
            }
            Pane::Invitation(_) => {
                return "/accept joins · /decline · /block the inviter · F1 help".to_owned();
            }
            _ => {}
        }
        // At the top of a chat whose older lines are in the file alone.
        if self.max_scroll > 0
            && self.scroll >= self.max_scroll
            && self
                .selected_conversation()
                .is_some_and(|c| self.has_older_lines(&c))
        {
            return "Older messages are in the history file: /search finds them, --export-history writes them · F1 help".to_owned();
        }
        if let Some(group) = self.selected_group() {
            return match self.group_state_label(&group) {
                None => "Enter sends to everyone · /group members · /group add <contact> · F1 help"
                    .to_owned(),
                Some(state) => {
                    format!("This group is {state} · /group forget removes it · F1 help")
                }
            };
        }
        if self.selected_contact().is_none() {
            return if self.contacts.is_empty() {
                "/add <id or link> · /invite shows yours · F1 help".to_owned()
            } else {
                "Tab or a click opens a chat · F1 help".to_owned()
            };
        }
        if let Some(info) = self.selected_contact().and_then(|c| {
            self.threads
                .get(&c.user_id)?
                .iter()
                .rev()
                .find_map(|l| l.pending.as_ref())
        }) {
            let name: String = info.name.chars().take(24).collect();
            return format!("/get fetches {name} · /files auto skips the asking · F1 help");
        }
        "Enter sends · /send <path> a file · F1 help".to_owned()
    }

    fn print_help(&mut self) {
        if !self.reader {
            self.help_open = true;
            return;
        }
        // The overlay's text as lines, for the reader.
        self.say("Commands:");
        for c in commands::COMMANDS {
            let head = if c.args.is_empty() {
                format!("/{}", c.name)
            } else {
                format!("/{} {}", c.name, c.args)
            };
            self.say(format!("{head}: {}", c.help));
        }
        self.say("Keys:");
        for k in commands::KEY_HELP {
            self.say(*k);
        }
        self.say("(end of help)");
    }

    fn invite_link(&self) -> InviteLink {
        InviteLink::new(self.account, Some(self.relay_url.clone()))
    }

    /// Show the invite link and a QR code of it in the System pane.
    fn cmd_invite(&mut self) {
        let link = self.invite_link().to_string();
        self.system(
            Level::Info,
            "Your invite link. Anyone can paste it into /add, or scan the code with a phone:",
        );
        self.system(Level::Info, link.clone());
        match qr::render(&link) {
            Ok(rows) => {
                for row in rows {
                    self.system(Level::Code, row);
                }
            }
            Err(e) => self.system(Level::Warn, format!("Could not draw the QR code: {e}")),
        }
        self.system(
            Level::Info,
            "The code holds the same link; PgUp/PgDn scroll if it does not fit.",
        );
        self.select(0);
    }

    fn cmd_add(&mut self, args: &[&str]) {
        let Some(id_text) = args.first() else {
            self.toast("Usage: /add <user-id or invite link> [alias]");
            return;
        };
        let (user_id, their_relay) = if InviteLink::looks_like(id_text) {
            match id_text.parse::<InviteLink>() {
                Ok(link) => (link.user_id, link.relay),
                Err(e) => {
                    self.toast(format!("Bad invite link: {e}"));
                    return;
                }
            }
        } else {
            match id_text.parse::<UserId>() {
                Ok(id) => (id, None),
                Err(_) => {
                    self.toast("That is not a valid user id or invite link.");
                    return;
                }
            }
        };
        if user_id == self.me || user_id == self.account {
            self.toast("That is your own id.");
            return;
        }
        if let Some(relay) = their_relay.filter(|r| *r != self.relay_url) {
            // The link's author chose this string; it is shown filtered
            // and, when it is plain `ws://`, without a command to copy:
            // moving to an unencrypted relay is not something to suggest
            // in passing.
            let relay = silver_client::files::one_line(&relay);
            let plain = relay.to_ascii_lowercase().starts_with("ws://");
            self.system(
                Level::Warn,
                format!(
                    "This invite names the relay {relay}, but you are on {}. Relays do not talk to each other yet, so messages only reach them if you both use the same one{}",
                    self.relay_url,
                    if plain {
                        ". That relay is reached over plain ws://, without transport encryption, so what it is told is open to anyone on the path; ask them for a wss:// address before moving."
                    } else {
                        " (/relay it, if you trust them and their relay)."
                    }
                ),
            );
            self.toast("They use a different relay; see System.");
        }
        // The alias is the user's own text, but it is stored and shown, so
        // it is kept to what a name can be.
        let alias = args
            .get(1)
            .map(|s| silver_client::files::printable(s, 64))
            .filter(|alias| !alias.is_empty());
        if let Some(i) = self.contact_index(&user_id) {
            if alias.is_some() {
                self.contacts[i].alias = alias.clone();
                self.persist_contacts();
            }
            self.select(i + 1);
        }
        self.adding = Some((user_id, self.selected_pane()));
        self.lookup_contact(user_id, alias);
    }

    /// Fetch a contact's key bundle in the background; the result arrives
    /// as [`Internal::LookupDone`].
    fn lookup_contact(&mut self, user_id: UserId, alias: Option<String>) {
        self.lookup_contact_marked(user_id, alias, None);
    }

    /// [`App::lookup_contact`], marking the contact verified as `mark`
    /// says once their key is in.
    fn lookup_contact_marked(
        &mut self,
        user_id: UserId,
        alias: Option<String>,
        mark: Option<silver_client::VerifiedHow>,
    ) {
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let result = client.lookup(user_id).await;
            let _ = tx
                .send(Internal::LookupDone {
                    user_id,
                    alias,
                    result,
                    mark,
                })
                .await;
        });
        self.toast(format!("Looking up {}…", user_id.short()));
    }

    fn cmd_refresh(&mut self) {
        let Some(contact) = self.selected_contact() else {
            self.toast("Select a contact first.");
            return;
        };
        let user_id = contact.user_id;
        self.lookup_contact(user_id, None);
    }

    fn cmd_notify(&mut self, args: &[&str]) {
        let mode = match args.first() {
            None => {
                self.toast(format!(
                    "Notifications: {}. Usage: /notify {}",
                    self.notifier.mode().as_str(),
                    NotifyMode::USAGE
                ));
                return;
            }
            Some(arg) => match NotifyMode::parse(arg) {
                Some(mode) => mode,
                None => {
                    self.toast(format!("Usage: /notify {}", NotifyMode::USAGE));
                    return;
                }
            },
        };
        self.notifier.set_mode(mode);
        let mut config = self.store.load_config().unwrap_or_default();
        config.notify = mode.as_str().to_owned();
        if let Err(e) = self.store.save_config(&config) {
            self.toast(format!("Could not save config: {e}"));
        }
        let line = match mode {
            NotifyMode::All => format!(
                "Notifications on: the terminal rings for a message you are not looking at, and a desktop notification says \"New message\" and nothing else; here, {}. The window title shows the unread count.",
                self.notifier.route().describe()
            ),
            NotifyMode::Terminal => "Notifications through this terminal's own sequences, whatever it is: the bell, and a \"New message\" notification where the terminal raises one.".to_owned(),
            NotifyMode::Desktop => "Notifications from the desktop, whatever the terminal is: the bell, and a \"New message\" notification from the operating system.".to_owned(),
            NotifyMode::Bell => "Notifications: bell only.".to_owned(),
            NotifyMode::Off => "Notifications off. The window title still shows the unread count.".to_owned(),
        };
        self.system(Level::Info, line);
    }

    fn cmd_theme(&mut self, args: &[&str]) {
        let name = match args.first() {
            None => {
                self.toast(format!(
                    "Theme: {}. Usage: /theme dark|light|mono|contrast",
                    self.theme.name.as_str()
                ));
                return;
            }
            Some(arg) => match ThemeName::parse(arg) {
                Some(name) => name,
                None => {
                    self.toast("Usage: /theme dark|light|mono|contrast");
                    return;
                }
            },
        };
        self.theme = Theme::named(name);
        self.refresh_preview_mode();
        let mut config = self.store.load_config().unwrap_or_default();
        config.theme = name.as_str().to_owned();
        if let Err(e) = self.store.save_config(&config) {
            self.toast(format!("Could not save config: {e}"));
        }
        self.toast(format!("Theme: {} (remembered).", name.as_str()));
    }

    fn cmd_marks(&mut self, args: &[&str]) {
        let marks = match args.first() {
            None => {
                self.toast(format!(
                    "Marks are drawn in {}. Usage: /marks ascii|unicode|auto",
                    if self.glyphs.ascii {
                        "ASCII"
                    } else {
                        "Unicode"
                    }
                ));
                return;
            }
            Some(arg) => match Marks::parse(arg) {
                Some(marks) => marks,
                None => {
                    self.toast("Usage: /marks ascii|unicode|auto");
                    return;
                }
            },
        };
        self.glyphs = Glyphs::for_marks(marks);
        self.refresh_preview_mode();
        let mut config = self.store.load_config().unwrap_or_default();
        config.marks = marks.as_str().to_owned();
        if let Err(e) = self.store.save_config(&config) {
            self.toast(format!("Could not save config: {e}"));
        }
        let g = self.glyphs;
        self.system(
            Level::Info,
            format!(
                "Marks: {} pending, {} accepted by the relay, {} delivered, {} in colour read, {} refused ({}; remembered).",
                g.pending,
                g.accepted,
                g.delivered,
                g.delivered,
                g.failed,
                marks.as_str()
            ),
        );
    }

    fn cmd_receipts(&mut self, args: &[&str]) {
        let on = match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            None => {
                let state = if self.read_receipts { "on" } else { "off" };
                self.toast(format!(
                    "Read receipts are {state} (delivery receipts are always sent). Usage: /receipts on|off"
                ));
                return;
            }
            Some("on") => true,
            Some("off") => false,
            Some(_) => {
                self.toast("Usage: /receipts on|off");
                return;
            }
        };
        self.read_receipts = on;
        let mut config = self.store.load_config().unwrap_or_default();
        config.read_receipts = on;
        if let Err(e) = self.store.save_config(&config) {
            self.toast(format!("Could not save config: {e}"));
        }
        let line = if on {
            format!(
                "Read receipts on: contacts see {} in colour when you have looked at their messages.",
                self.glyphs.delivered
            )
        } else {
            "Read receipts off: contacts only learn that their messages arrived, not that you read them.".to_owned()
        };
        self.system(Level::Info, line);
    }

    /// `/cover on|off`: cover traffic to contacts who have it on too.
    fn cmd_cover(&mut self, args: &[&str]) {
        let on = match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            None => {
                let state = if self.cover { "on" } else { "off" };
                let covering = self.cover_schedule.len();
                self.toast(format!(
                    "Cover traffic is {state}{}. Usage: /cover on|off",
                    if self.cover {
                        format!(", covering {covering} contact(s) right now")
                    } else {
                        String::new()
                    }
                ));
                return;
            }
            Some("on") => true,
            Some("off") => false,
            Some(_) => {
                self.toast("Usage: /cover on|off");
                return;
            }
        };
        self.cover = on;
        self.client.set_cover(on);
        if !on {
            self.cover_schedule.clear();
        }
        let mut config = self.store.load_config().unwrap_or_default();
        config.cover = on;
        if let Err(e) = self.store.save_config(&config) {
            self.toast(format!("Could not save config: {e}"));
        }
        let line = if on {
            "Cover traffic on: contacts who turn it on too get meaningless messages from you at random moments while you are both around, and you from them, so the relay cannot tell when you really talk. It shows that you are in contact, and long messages, files and bursts still stand out. It costs some bandwidth (about 20 KB an hour per contact)."
        } else {
            "Cover traffic off: the relay sees when you really send to and hear from each contact."
        };
        self.system(Level::Info, line);
    }

    fn cmd_session(&mut self) {
        let Some(index) = self.selected_contact_index() else {
            self.toast("Select a contact first.");
            return;
        };
        let contact = &self.contacts[index];
        let name = contact.display_name();
        let line = match self.client.session_info(&contact.user_id) {
            Some(info) => format!(
                "Messages with {name} are forward secret: each one is encrypted under a key used once and then discarded. The session was started by {} at {}{}. {}{}",
                if info.initiated_by_us { "you" } else { "them" },
                crate::ui::clock(info.established_at_ms),
                if info.awaiting_reply {
                    "; it completes when they answer"
                } else {
                    ""
                },
                if info.pq_ratchet {
                    "Its handshake and every ratchet step use ML-KEM-768, so it heals after a compromise even against a quantum computer; and its messages are deniable, since nothing in them proves to a third party who wrote them."
                } else if info.post_quantum {
                    "Its handshake used ML-KEM-768, so a recording of it stays closed even to a quantum computer; the ratchet after it is X25519 only. It becomes a fully post-quantum ratchet by itself when the next session starts, once both clients are on 0.8.0."
                } else {
                    "Its handshake was classical (X25519 only): their client or the relay predates the post-quantum handshake of 0.6.0. It becomes post-quantum by itself when the next session starts after they update."
                },
                // The warning at the time is one line in System that
                // scrolls away; this is where somebody who half-remembers
                // it can check. Said only while the session is still the
                // weaker one, so it goes by itself once they come back up.
                match contact.best_pq {
                    Some(best) if best > info.pq_level() => format!(
                        " Sessions with {name} used to be {}, so this one has lost ground -- either they moved to an older client, or their key bundle is reaching you with the ML-KEM keys taken out. Ask them on another channel.",
                        best.describe()
                    ),
                    _ => String::new(),
                }
            ),
            None => match &contact.bundle {
                Some(b) if !b.supports_sessions() && !self.relay_supports_prekeys() => format!(
                    "Nothing can be sent to {name}: the relay is older than 0.3.0 and does not keep forward-secrecy keys, so the only message it could carry would stay readable by whoever holds their long-term key. Sending starts by itself once the relay is updated."
                ),
                Some(b) if !b.supports_sessions() => format!(
                    "Nothing can be sent to {name}: their client publishes no forward-secrecy keys (it is older than 0.3.0), so the only message it could read would stay readable by whoever holds their long-term key. Sending starts by itself once they update."
                ),
                Some(_) => format!(
                    "No session with {name} yet; the next message you send starts a forward-secret one."
                ),
                None => format!("No key for {name} yet; /refresh fetches it."),
            },
        };
        self.system(Level::Info, line);
        if let Some(devices) = self.device_sessions_line(&self.contacts[index]) {
            self.system(Level::Info, devices);
        }
        self.select(0);
    }

    /// The relay served a different long-term key for a contact than the
    /// one pinned: adopt it, but say so loudly.
    fn note_key_change(&mut self, index: usize, new: KeyBundle) {
        let user_id = self.contacts[index].user_id;
        // Sessions were agreed with the old key; they cannot continue.
        self.client.forget_sessions(&user_id);
        self.note_key_change_keeping_sessions(index, new);
    }

    /// The key-change notice without dropping the sessions: for a change
    /// learned from a session the peer just started with the key they now
    /// publish, which is a session made with the right key and stays
    /// (`docs/design/dh-rotation.md` section 4.2). Older sessions with
    /// the old key were made inactive when that one was established.
    fn note_key_change_keeping_sessions(&mut self, index: usize, new: KeyBundle) {
        let name = self.contacts[index].display_name();
        self.contacts[index].pin(Some(new));
        let was_verified = self.contacts[index].note_key_change(silver_protocol::now_ms());
        self.persist_contacts();
        // The safety number is made of the identity key, which has not
        // changed, so comparing it again would pass whatever the reason.
        // The one check that tells a rekey from a stolen identity key is
        // asking the person.
        self.system(
            Level::Warn,
            format!(
                "KEY CHANGE: {name}'s encryption key is different from the one you had. It is signed by their identity, so either they replaced it (/rekey, or a reinstall) or their identity key is compromised. Your safety number with them has not changed, so comparing it again cannot tell these apart: ask them, by voice or in person, whether they ran /rekey or reinstalled, and if they did, /verify ok{}.",
                if was_verified { " (verified mark cleared)" } else { "" }
            ),
        );
        self.toast(format!("Key change for {name}! See System."));
    }

    fn cmd_verify(&mut self, args: &[&str]) {
        let Some(index) = self.selected_contact_index() else {
            self.toast("Select a contact first.");
            return;
        };
        let contact = &self.contacts[index];
        let name = contact.display_name();
        let peer = contact.user_id;
        match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            None => {
                if let Some(changed) = contact.key_changed_at_ms {
                    // The number has not moved: it is made of the
                    // identity key. Reading it again would pass whether
                    // the change was theirs or a thief's.
                    let compared = contact
                        .verified_at_ms
                        .map(|at| format!(" on {}", crate::ui::day(at)))
                        .unwrap_or_default();
                    self.system(
                        Level::Warn,
                        format!(
                            "Your safety number with {name} is the one you compared{compared}: it is made of their identity key, which has not changed. What changed, on {}, is their encryption key. Ask them, by voice or in person, whether they ran /rekey or reinstalled. If they did, /verify ok; if they did not, their identity key may be in someone else's hands: do not trust this contact.",
                            crate::ui::day(changed)
                        ),
                    );
                    self.select(0);
                    return;
                }
                let number = silver_protocol::safety_number(&self.account, &peer);
                let groups: Vec<&str> = number.split(' ').collect();
                let status = if contact.verified {
                    format!("verified {}", self.glyphs.verified)
                } else {
                    "not verified yet".to_owned()
                };
                self.system(
                    Level::Info,
                    format!("Safety number with {name} ({status}). Read it to each other by voice or in person; all three rows must match on both sides:"),
                );
                for (row, groups) in groups.chunks(4).enumerate() {
                    self.system(
                        Level::Info,
                        format!("  {}.  {}", row + 1, groups.join("  ")),
                    );
                }
                self.system(
                    Level::Info,
                    "If it matches, run /verify ok. If it does not, someone may be between you: do not trust this contact.",
                );
                self.select(0);
            }
            Some("ok") | Some("yes") => {
                // The mark says a person compared the number; a pasted
                // line is somebody else saying so.
                if !self.typed_it_themselves("marking a contact verified") {
                    return;
                }
                self.contacts[index].set_verified(true);
                self.persist_contacts();
                self.sync_contact(silver_protocol::device::ContactAction::Verify {
                    user: peer,
                    verified: true,
                });
                let mark = self.glyphs.verified;
                self.system(Level::Info, format!("Marked {name} as verified {mark}"));
                self.toast(format!("{name} verified {mark}"));
            }
            Some("no") | Some("clear") => {
                self.contacts[index].set_verified(false);
                self.persist_contacts();
                self.sync_contact(silver_protocol::device::ContactAction::Verify {
                    user: peer,
                    verified: false,
                });
                self.toast(format!("{name} is no longer marked verified"));
            }
            Some(_) => self.toast("Usage: /verify, /verify ok, /verify no"),
        }
    }

    /// Mark the contact at `index` verified, when a pairing said to: the
    /// code went between the two in person or on a call.
    fn mark_paired(&mut self, index: usize, mark: Option<silver_client::VerifiedHow>) {
        let Some(how) = mark else { return };
        let peer = self.contacts[index].user_id;
        self.contacts[index].mark_verified(how, now_ms(), None);
        self.persist_contacts();
        self.sync_contact(silver_protocol::device::ContactAction::Verify {
            user: peer,
            verified: true,
        });
        let name = self.contacts[index].display_name();
        let glyph = self.glyphs.verified;
        self.system(
            Level::Info,
            format!("Marked {name} as verified {glyph}: the code you read to each other matched."),
        );
        self.toast(format!("{name} added and verified {glyph}"));
    }

    fn cmd_alias(&mut self, args: &[&str]) {
        if let Some(group) = self.selected_group() {
            // `set_alias` filters too, for the copies that arrive from
            // this identity's other devices; this keeps the two branches
            // of the command the same shape.
            let alias = silver_client::files::printable(&args.join(" "), MAX_ALIAS_CHARS);
            let alias = (!alias.is_empty()).then_some(alias);
            match self.groups.set_alias(&group, alias) {
                Ok(()) => self.toast(format!("Now shown as {}.", self.group_name(&group))),
                Err(e) => self.toast(format!("Could not set the alias: {e}")),
            }
            return;
        }
        let Some(index) = self.selected_contact_index() else {
            self.toast("Select a contact first.");
            return;
        };
        if args.is_empty() {
            self.toast("Usage: /alias <name>");
            return;
        }
        // Only what can be seen, and not a paragraph of it.
        let alias = silver_client::files::printable(&args.join(" "), MAX_ALIAS_CHARS);
        if alias.is_empty() {
            self.toast("An alias needs at least one visible character.");
            return;
        }
        let user = self.contacts[index].user_id;
        self.contacts[index].alias = Some(alias.clone());
        self.persist_contacts();
        self.sync_contact(silver_protocol::device::ContactAction::Alias {
            user,
            alias: Some(alias),
        });
    }

    fn cmd_remove(&mut self) {
        let Some(index) = self.selected_contact_index() else {
            self.toast("Select a contact first.");
            return;
        };
        // The pinned key and the verified mark go with the contact, on
        // every device of this identity.
        if !self.typed_it_themselves("removing a contact") {
            return;
        }
        let removed = self.contacts.remove(index);
        self.threads.remove(&removed.user_id);
        self.unread.remove(&removed.user_id);
        self.persist_contacts();
        self.sync_contact(silver_protocol::device::ContactAction::Remove {
            user: removed.user_id,
        });
        self.select(0);
        self.system(
            Level::Info,
            format!("Removed {} ({})", removed.display_name(), removed.user_id),
        );
    }

    /// `/relay <url>`: say what moving would cost, and stop. `/relay
    /// confirm` writes it.
    ///
    /// A URL is pasted, and the move is quiet: it takes effect at the
    /// next start, so a line slipped into somebody's terminal would show
    /// its work only once they had already restarted somewhere else.
    fn cmd_relay(&mut self, args: &[&str]) {
        if args
            .first()
            .is_some_and(|a| a.eq_ignore_ascii_case("confirm") || a.eq_ignore_ascii_case("yes"))
        {
            if let Some(Pending::Relay(url)) =
                self.confirm("moving to another relay", "/relay <url>", |p| {
                    matches!(p, Pending::Relay(_))
                })
            {
                self.relay_now(&url);
            }
            return;
        }
        let Some(url) = args.first() else {
            let current = self.relay_url.clone();
            self.toast(format!("Relay: {current}. Usage: /relay <ws-url>"));
            return;
        };
        let config = self.store.load_config().unwrap_or_default();
        if let Some(host) = config.downgrade(url) {
            self.system(
                Level::Warn,
                format!(
                    "{host} was reached over wss:// before, so it is not talked to over plain ws://. \
                     Use a wss:// URL, or remove the host from secure_hosts in config.json if the \
                     relay really stopped offering TLS."
                ),
            );
            self.toast("Refused: that relay speaks wss://; see System.");
            return;
        }
        if url.trim_end_matches('/') == self.relay_url.trim_end_matches('/') {
            self.toast("You are on that relay already.");
            return;
        }
        self.system(
            Level::Warn,
            "One relay is one network. Moving takes your whole account: you register again there, and until your contacts move too you cannot reach them and they cannot reach you. Anything waiting for you on the relay you are leaving stays on it.",
        );
        self.system(Level::Info, format!("  from     {}", self.relay_url));
        self.system(Level::Info, format!("  to       {url}"));
        self.confirm_step(Pending::Relay((*url).to_owned()), "/relay confirm");
    }

    fn relay_now(&mut self, url: &str) {
        let mut config = self.store.load_config().unwrap_or_default();
        if let Some(host) = config.downgrade(url) {
            self.toast(format!("Refused: {host} speaks wss://."));
            return;
        }
        config.relay_url = Some(url.to_owned());
        match self.store.save_config(&config) {
            Ok(()) => self.system(
                Level::Info,
                format!("Relay set to {url}; restart to connect to it."),
            ),
            Err(e) => self.toast(format!("Could not save config: {e}")),
        }
    }

    /// Retire this identity for good. Publishes the pre-signed revocation to
    /// the relay and, best-effort, to every contact that understands lifecycle
    /// statements. Needs `/revoke confirm`, because it cannot be undone.
    fn cmd_revoke(&mut self, args: &[&str]) {
        if self.linked {
            self.toast(
                "The identity is revoked on your primary; /devices leave unlinks this device.",
            );
            return;
        }
        if self.rotated {
            self.system(
                Level::Warn,
                "You handed over to a new identity this session, so nothing more is changed until you restart: a revocation now would retire the new key, not the old. The old key needs no revoking; the handover already retires it.",
            );
            self.toast("Restart first: a rotation is pending.");
            return;
        }
        let confirmed = matches!(
            args.first().map(|a| a.to_ascii_lowercase()).as_deref(),
            Some("confirm") | Some("yes")
        );
        if !confirmed {
            self.system(
                Level::Warn,
                "This retires your identity for good: contacts will be told it is dead and stop trusting it, and the relay will refuse to publish your key again. It cannot be undone; to keep talking you would start a new identity. Run /revoke confirm to go ahead.",
            );
            self.toast("Type /revoke confirm to retire this identity.");
            return;
        }
        if !self.typed_it_themselves("retiring your identity") {
            return;
        }
        let (identity, _) = match self.store.load_or_create_identity() {
            Ok(pair) => pair,
            Err(e) => {
                self.toast(format!("Could not load your identity: {e}"));
                return;
            }
        };
        let revocation = match self.store.load_or_create_revocation(&identity, now_ms()) {
            Ok(revocation) => revocation,
            Err(e) => {
                self.toast(format!("Could not read your revocation certificate: {e}"));
                return;
            }
        };
        // Tell contacts that can hear it now; the relay serves it to the rest.
        let peers: Vec<UserId> = self
            .contacts
            .iter()
            .filter(|c| !c.revoked && c.supports(capability::LIFECYCLE))
            .map(|c| c.user_id)
            .collect();
        for peer in peers {
            self.send_content_to(peer, Content::Revocation(revocation.clone()));
        }
        let client = self.client.clone();
        tokio::spawn(async move {
            let _ = client.revoke(revocation).await;
        });
        self.system(
            Level::Warn,
            "Your identity is revoked. The relay and your contacts have been told it is dead. Start a fresh installation to make a new identity; if you kept a backup, its contacts come with it.",
        );
        self.toast("Identity revoked. See System.");
    }

    /// Move to a fresh identity with a cross-signed succession, so contacts
    /// re-pin to the new key on their own. Needs `/rotate confirm`.
    fn cmd_rotate(&mut self, args: &[&str]) {
        if self.linked {
            self.toast("The identity is rotated on your primary.");
            return;
        }
        if self.rotated {
            self.system(
                Level::Warn,
                "You already handed over to a new identity this session. Restart to run as it before rotating again; a second handover now would be signed by a key your contacts have not pinned yet.",
            );
            self.toast("Restart first: a rotation is pending.");
            return;
        }
        let confirmed = matches!(
            args.first().map(|a| a.to_ascii_lowercase()).as_deref(),
            Some("confirm") | Some("yes")
        );
        if !confirmed {
            self.system(
                Level::Warn,
                "This makes a new identity and hands over to it: the move is signed by both your old and new keys, so contacts re-pin to the new one without having to compare safety numbers again from scratch (though it is worth doing). Restart afterwards to run as the new identity. Run /rotate confirm to go ahead.",
            );
            self.toast("Type /rotate confirm to rotate your identity.");
            return;
        }
        if !self.typed_it_themselves("handing over to a new identity") {
            return;
        }
        let (old, _) = match self.store.load_or_create_identity() {
            Ok(pair) => pair,
            Err(e) => {
                self.toast(format!("Could not load your identity: {e}"));
                return;
            }
        };
        let new = silver_protocol::Identity::generate();
        let now = now_ms();
        let succession = old.succeed_to(&new, now);
        let new_id = new.user_id();
        // Announce to contacts that understand it, over the still-live old
        // sessions, then to the relay.
        let peers: Vec<UserId> = self
            .contacts
            .iter()
            .filter(|c| !c.revoked && c.supports(capability::LIFECYCLE))
            .map(|c| c.user_id)
            .collect();
        for peer in peers {
            self.send_content_to(peer, Content::Succession(succession.clone()));
        }
        let client = self.client.clone();
        let announced = succession.clone();
        tokio::spawn(async move {
            let _ = client.succeed(announced).await;
        });
        // Persist the new identity so the next start runs as it: its keys, a
        // fresh revocation certificate for it, and no carried-over sessions.
        if let Err(e) = self.store.save_identity(&new) {
            self.toast(format!("Could not save the new identity: {e}"));
            return;
        }
        if let Err(e) = self.store.load_or_create_revocation(&new, now) {
            self.system(
                Level::Warn,
                format!(
                    "New identity saved, but its revocation certificate could not be written: {e}"
                ),
            );
        }
        if let Err(e) = self.store.clear_sessions() {
            self.system(
                Level::Warn,
                format!("New identity saved, but old sessions could not be cleared: {e}"),
            );
        }
        self.rotated = true;
        self.system(
            Level::Info,
            format!(
                "Handed over to a new identity ({new_id}). Contacts have been told and will re-pin to it. Restart Silver to run as the new identity; until you do, this session still uses the old one, and no further identity change is taken."
            ),
        );
        self.toast("Rotation announced. Restart to use the new identity.");
    }

    /// Replace the encryption (Diffie–Hellman) key under the same identity
    /// (`docs/design/dh-rotation.md` section 7). Needs `/rekey confirm`.
    fn cmd_rekey(&mut self, args: &[&str]) {
        if self.linked {
            self.toast("The encryption key is rekeyed on your primary.");
            return;
        }
        if self.rotated {
            self.system(
                Level::Warn,
                "You handed over to a new identity this session. Restart to run as it before rekeying; a key published now would be signed by an identity your contacts have not pinned yet.",
            );
            self.toast("Restart first: a rotation is pending.");
            return;
        }
        let confirmed = matches!(
            args.first().map(|a| a.to_ascii_lowercase()).as_deref(),
            Some("confirm") | Some("yes")
        );
        if !confirmed {
            self.system(
                Level::Warn,
                "This replaces your encryption key and keeps your identity: your safety number does not change, and no restart is needed. Your next message to each contact starts a fresh session under the new key, and they see a KEY CHANGE notice with their verified mark for you cleared, so tell them it was you; the safety number stays the same; every group refreshes your entry. Do it if your encryption key may have been read (the threat model says what it is worth); nothing you already received is lost, and the old key goes on opening what was sealed to it for 30 days. Run /rekey confirm to go ahead.",
            );
            self.toast("Type /rekey confirm to replace your encryption key.");
            return;
        }
        if !self.typed_it_themselves("replacing your encryption key") {
            return;
        }
        let identity = self.client.identity_arc();
        identity.rotate_dh(now_ms());
        // On disk before it is published: a key nobody holds must not be
        // told to the world.
        if let Err(e) = self.store.save_identity(&identity) {
            identity.unrotate_dh();
            self.toast(format!("Could not save the new key; nothing changed: {e}"));
            return;
        }
        // Once the relay has the new key, the sessions are retired, not
        // forgotten: the next message to each contact starts a fresh
        // handshake under the new key, which is how a contact with a live
        // session learns of the change (it looks nobody up while it has
        // one), while whatever they send on the old session before then
        // still reads. Retiring before the relay has the key would hand a
        // contact a handshake it cannot yet confirm and would refuse
        // (`docs/design/dh-rotation.md` sections 4.2 and 7). Retired
        // whether or not the publish went through: a publish that failed
        // is one the next connection makes on its way in, before it
        // sends anything queued, so a handshake made under the new key
        // reaches nobody before the relay has it.
        let client = self.client.clone();
        tokio::spawn(async move {
            let _ = client.republish().await;
            client.retire_sessions();
        });
        let groups = match self.groups.mark_leaves_stale() {
            Ok(n) => n,
            Err(e) => {
                self.system(
                    Level::Warn,
                    format!(
                        "New key saved and published, but the groups could not be marked for a refresh: {e}. Each will refresh its entry on its own schedule."
                    ),
                );
                0
            }
        };
        if groups > 0 {
            self.maintain_groups_now();
        }
        self.system(
            Level::Info,
            format!(
                "Encryption key replaced; your identity and safety number are what they were. Your next message to each contact starts a fresh session under the new key; they see a KEY CHANGE notice and their verified mark for you clears, so tell them it was you. {groups} group{} will refresh your entry. The old key goes on opening what was sealed to it for 30 days, then is erased.",
                if groups == 1 { "" } else { "s" },
            ),
        );
        self.toast("Encryption key replaced. See System.");
    }

    /// Forget the previous encryption key once its grace has run out
    /// (`docs/design/dh-rotation.md` section 5).
    fn maintain_identity(&mut self) {
        let identity = self.client.identity_arc();
        if identity.expire_previous_dh(now_ms())
            && let Err(e) = self.store.save_identity(&identity)
        {
            self.system(
                Level::Warn,
                format!("The previous encryption key is past its grace but could not be erased from disk: {e}"),
            );
        }
    }

    fn persist_contacts(&mut self) {
        if let Err(e) = self.store.save_contacts(&self.contacts) {
            self.toast(format!("Could not save contacts: {e}"));
        }
        // The receive path checks a peer-started session's key against the
        // pin; keep its copy of the pins in step with every change to a
        // contact's bundle (`docs/design/dh-rotation.md` section 4.2).
        self.client.sync_contact_keys(&self.contacts);
    }

    /// Record what a new session with `peer` is worth against a quantum
    /// adversary, and say so when it is worth less than one with them has
    /// been before.
    ///
    /// The session line already says what the new session *is*; what it
    /// cannot say on its own is that this is a step down, because a
    /// classical session with somebody who has only ever had classical
    /// sessions reads exactly the same. That difference is the whole
    /// signal: a peer's ML-KEM keys go missing either because they moved
    /// to an older client or because something between you served their
    /// bundle with those keys taken out, and the second is what an
    /// attacker who wants this handshake breakable later would do. Neither
    /// is distinguishable from here, so this says what changed and leaves
    /// the judgement to the person who can ask them.
    ///
    /// Only a fall is worth saying: a rise is the ordinary result of them
    /// updating, and the session line already names it.
    fn note_pq_level(&mut self, peer: &UserId, name: &str, now: silver_client::PqLevel) {
        let Some(i) = self.contact_index(peer) else {
            return;
        };
        let before = self.contacts[i].best_pq;
        if before == Some(now) {
            return;
        }
        self.contacts[i].best_pq = Some(before.map_or(now, |b| b.max(now)));
        self.persist_contacts();
        // Nothing to compare against on the first session, or on the first
        // after an upgrade from a version that did not record this.
        let Some(before) = before else {
            return;
        };
        if now >= before {
            return;
        }
        self.system(
            Level::Warn,
            format!(
                "The new session with {name} is {}, where sessions with them used to be {}. That happens when a contact moves to an older client, and equally when something between you serves their key bundle with the ML-KEM keys taken out -- which is what somebody who wanted to record this conversation and open it with a quantum computer later would do. Ask {name} on another channel whether they changed clients. /whois {name} shows the session as it stands.",
                now.describe(),
                before.describe(),
            ),
        );
        self.toast(format!(
            "{name}'s session lost post-quantum protection; see System."
        ));
    }

    // --- messaging ---------------------------------------------------------

    fn send_message(&mut self, text: String) {
        // Answering a stranger is accepting them (docs/design/requests.md),
        // and so it is guarded as `/accept` is. The answer stays in the
        // input: Enter, pressed by hand, sends it.
        if let Some(index) = self.selected_request_index() {
            if !self.typed_it_themselves("accepting a request") {
                self.input = text;
                self.cursor = self.input.chars().count();
                return;
            }
            let from = self.accept_request(index);
            self.send_content_to(from, Content::text(text));
            return;
        }
        if matches!(self.selected_pane(), Pane::Invitation(_)) {
            self.toast("/accept joins the group first; nothing can be sent to it before that.");
            return;
        }
        if let Some(group) = self.selected_group() {
            self.send_group_text(group, text);
            return;
        }
        let Some(index) = self.selected_contact_index() else {
            self.toast("Select a contact first, or /add <user-id>.");
            return;
        };
        if self.contacts[index].revoked {
            let name = self.contacts[index].display_name();
            self.system(
                Level::Warn,
                format!(
                    "{name} revoked their identity, so nothing can be sent to it. If they gave you a new identity, /add it and message that instead."
                ),
            );
            self.toast(format!("{name}'s identity is revoked; not sent."));
            return;
        }
        let peer = self.contacts[index].user_id;
        if !self.contacts[index].verified && !self.contacts[index].verify_hint_shown {
            // Once per contact, at the first message, and never again: a
            // reminder that repeats is one people learn to skip.
            self.contacts[index].verify_hint_shown = true;
            let name = self.contacts[index].display_name();
            self.system(
                Level::Info,
                format!(
                    "{name} is not verified yet. When you next talk by voice or in person, /verify shows the safety number to compare."
                ),
            );
        }
        self.new_marker = None; // answered: nothing is "new" any more
        self.send_content_to(peer, Content::text(text));
    }

    /// Number and send any content to a contact; the outcome arrives as
    /// [`Internal::SendDone`].
    fn send_content_to(&mut self, peer: UserId, content: Content) {
        let Some(index) = self.contact_index(&peer) else {
            return;
        };
        let contact = &mut self.contacts[index];
        let pinned = contact.bundle.clone();
        let sequence = contact.next_sequence(self.send_epoch);
        self.persist_contacts();
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let result = client
                .send_content(peer, pinned, content.clone(), sequence)
                .await
                .map_err(|e| e.to_string());
            let _ = tx
                .send(Internal::SendDone {
                    peer,
                    content,
                    result: result.map(Box::new),
                })
                .await;
        });
    }

    /// Send the receipts whose batching delay has passed.
    fn flush_receipts(&mut self) {
        if self.receipts.is_empty() {
            return;
        }
        for (peer, content) in self.receipts.take_due(Instant::now()) {
            self.send_content_to(peer, content);
        }
    }

    /// Send cover traffic to the contacts whose turn has come, while
    /// connected. Nothing is queued for later: cover that cannot go now
    /// is not worth sending later.
    fn flush_cover(&mut self) {
        if !self.cover || self.cover_schedule.is_empty() {
            return;
        }
        if !matches!(self.connection, Connection::Connected) {
            return;
        }
        for peer in self.cover_schedule.take_due(Instant::now()) {
            // Only while they still advertise it: a contact who turned
            // cover off stops receiving it with their next message, and a
            // revoked one is dead.
            if self.covers(&peer) {
                self.send_content_to(peer, silver_client::cover::message());
            } else {
                self.cover_schedule.forget(&peer);
            }
        }
    }

    /// A contact sent something: if both sides have cover on, keep
    /// covering them.
    fn note_heard(&mut self, peer: UserId) {
        if self.cover && self.covers(&peer) {
            self.cover_schedule.heard(peer, Instant::now());
        }
    }

    /// Whether `peer` is a live contact whose last message asked for cover.
    fn covers(&self, peer: &UserId) -> bool {
        self.contact_index(peer).is_some_and(|i| {
            let contact = &self.contacts[i];
            !contact.revoked && contact.supports(capability::COVER)
        })
    }

    fn handle_internal(&mut self, ev: Internal) {
        match ev {
            Internal::Backup(outcome) => self.on_backup(outcome),
            Internal::Pair(event) => self.on_pair(event),
            Internal::UpdateChecked(Ok(Some(release))) => self.prepare_update(release),
            Internal::UpdateChecked(Ok(None)) => {
                self.update = UpdateState::Idle;
                self.system(Level::Info, "This is the newest release.");
            }
            Internal::UpdateChecked(Err(e)) | Internal::UpdatePrepared(Err(e)) => {
                self.update = UpdateState::Idle;
                self.system(Level::Warn, format!("Could not update: {e}"));
            }
            Internal::UpdatePrepared(Ok(staged)) => {
                let text = format!(
                    "Silver Messenger {} is downloaded and checked. /update restarts into it.",
                    staged.version
                );
                self.toast(text.clone());
                self.system(Level::Info, text);
                self.update = UpdateState::Ready(staged);
            }
            Internal::LookupDone {
                user_id,
                alias,
                result,
                mark,
            } => {
                // Done: "Looking up…" no longer says what is happening.
                if self
                    .toast
                    .as_ref()
                    .is_some_and(|(text, _)| text.starts_with("Looking up "))
                {
                    self.toast = None;
                }
                match result {
                    Ok(bundle) => match self.contact_index(&user_id) {
                        // An existing contact: compare with the pinned key.
                        Some(index) => {
                            let name = self.contacts[index].display_name();
                            match (self.contacts[index].bundle.clone(), bundle) {
                                (_, None) => self.system(
                                    Level::Warn,
                                    format!("The relay has no key for {name} right now."),
                                ),
                                (None, Some(new)) => {
                                    self.contacts[index].pin(Some(new));
                                    self.persist_contacts();
                                    self.system(Level::Info, format!("Got {name}'s key."));
                                    self.mark_paired(index, mark);
                                }
                                (Some(old), Some(new)) if old.dh_public == new.dh_public => {
                                    // Same identity; keep the fresher prekeys.
                                    self.contacts[index].pin(Some(new));
                                    self.persist_contacts();
                                    self.toast(format!("{name}'s key is unchanged."));
                                    self.mark_paired(index, mark);
                                }
                                (Some(_), Some(new)) => self.note_key_change(index, new),
                            }
                        }
                        None => {
                            let found = bundle.is_some();
                            let mut contact = Contact::new(user_id);
                            contact.alias = alias.clone();
                            contact.bundle = bundle.clone();
                            let name = contact.display_name();
                            let open = self.selected_pane();
                            self.contacts.push(contact);
                            self.threads.entry(user_id).or_default();
                            self.persist_contacts();
                            self.sync_contact(silver_protocol::device::ContactAction::Add {
                                user: user_id,
                                alias,
                                bundle: bundle.map(Box::new),
                            });
                            // The relay says when this answer comes. If the
                            // user has gone on to another chat meanwhile,
                            // and may be typing into it, the new one does
                            // not take its place: text meant for one person
                            // would go to another.
                            if self.adding.take() == Some((user_id, open)) {
                                self.select(self.contacts.len());
                            } else {
                                self.keep_open(open);
                            }
                            if found && mark.is_some() {
                                self.system(Level::Info, format!("Added {name} ({user_id})"));
                                self.mark_paired(self.contacts.len() - 1, mark);
                            } else if found {
                                self.system(Level::Info, format!("Added {name} ({user_id})"));
                                // The id is the key, so the one moment
                                // someone can get between two people is
                                // while it travels to here.
                                self.system(
                                    Level::Info,
                                    "If this id or link came to you from them in person or on a call, it is already checked: /verify ok. If it came another way, compare safety numbers with /verify the next time you talk.",
                                );
                            } else {
                                self.system(
                                Level::Warn,
                                format!("Added {name}, but the relay has no key for them yet; they need to connect once before you can message them."),
                            );
                            }
                        }
                    },
                    Err(e) => self.toast(format!("Lookup failed: {e}")),
                }
            }
            Internal::SendDone {
                peer,
                content,
                result,
            } => match result {
                Ok(delivery) => {
                    if let Some(i) = self.contact_index(&peer) {
                        if delivery.key_changed {
                            self.note_key_change(i, delivery.bundle);
                        } else {
                            self.contacts[i].pin(Some(delivery.bundle));
                            self.persist_contacts();
                        }
                    }
                    let text = match &content {
                        Content::Text { body, .. } => Some(body.clone()),
                        Content::File { .. } => FileInfo::from_content(&content)
                            .map(|i| format!("[file] {}", i.label())),
                        // Receipts, lifecycle statements and cover traffic
                        // are not shown in the conversation as messages of
                        // their own.
                        Content::Receipt { .. }
                        | Content::Revocation(_)
                        | Content::Succession(_)
                        | Content::DeviceRevocation(_)
                        | Content::Cover { .. }
                        | Content::Address { .. }
                        | Content::Sync(_)
                        | Content::Provision(_) => None,
                        // An edit, a deletion, a reaction or a timer changes
                        // what other lines show and is no line itself.
                        Content::Edit { .. }
                        | Content::Delete { .. }
                        | Content::Reaction { .. }
                        | Content::Timer { .. } => None,
                    };
                    if let Some(text) = text {
                        // The relay may have answered before this event was
                        // handled; a line born delivered shows no pending mark.
                        let id = delivery.envelope.id;
                        let delivered = !self.client.pending_ids().contains(&id);
                        let line = self.timed(
                            &Conversation::Contact(peer),
                            ChatLine {
                                delivered,
                                reply_to: content.reply_to().map(str::to_owned),
                                ..ChatLine::new(id, Direction::Sent, now_ms(), text)
                            },
                        );
                        self.record(peer, line);
                        self.scroll = 0;
                    }
                }
                Err(e) => {
                    if matches!(
                        content,
                        Content::Receipt { .. } | Content::Cover { .. } | Content::Address { .. }
                    ) {
                        tracing::debug!("receipt or cover to {peer} not sent: {e}");
                    } else {
                        self.toast(format!("Not sent: {e}"));
                        self.system(
                            Level::Warn,
                            format!("Message to {} not sent: {e}", self.contact_name(&peer)),
                        );
                    }
                }
            },
            Internal::Progress { text } => self.toast(text),
            Internal::PreviewReady {
                path,
                details,
                picture,
                note,
            } => self.previews.ready(path, details, picture, note),
            Internal::Uploaded { peer, result } => match result {
                Ok((info, stripped)) => {
                    self.toast(sent_note(&info, stripped));
                    self.send_content_to(peer, info.into_content());
                }
                Err(e) => {
                    self.toast(format!("File not sent: {e}"));
                    self.system(
                        Level::Warn,
                        format!("File to {} not sent: {e}", self.contact_name(&peer)),
                    );
                }
            },
            Internal::GroupSequenced {
                group,
                purpose,
                answer,
                appended,
            } => self.on_group_sequenced(group, purpose, answer, appended),
            Internal::GroupSent {
                group,
                id,
                text,
                reply_to,
                result,
                unused,
            } => self.on_group_sent(group, id, text, reply_to, result, unused),
            Internal::GroupParked {
                from,
                body,
                chunks,
                mailbox,
            } => self.on_group_parked(from, body, chunks, mailbox),
            Internal::KeyPackagesFor {
                group,
                user,
                packages,
            } => self.on_key_packages_for(group, user, packages),
            Internal::KeyPackages { result } => self.on_key_packages(result),
            Internal::DeviceLinked { name, result } => self.on_device_linked(name, result),
            Internal::DeviceKeyPackages {
                device,
                attempt,
                packages,
            } => self.on_device_key_packages(device, attempt, packages),
            Internal::DeviceRevoked {
                device,
                name,
                result,
            } => self.on_device_revoked(device, name, result),
            Internal::DeviceRenamed { device, result } => self.on_device_renamed(device, result),
            Internal::LeaveQueued { ids } => self.on_leave_queued(ids),
            Internal::GroupJoinLookup { link, result } => self.on_group_join_lookup(link, result),
            Internal::GroupUploaded { group, result } => self.on_group_uploaded(group, result),
            Internal::GroupDownloaded {
                group,
                id,
                info,
                result,
                encrypted,
            } => self.on_group_downloaded(group, id, info, result, encrypted),
            Internal::Downloaded {
                peer,
                id,
                info,
                result,
                encrypted,
            } => {
                let label = info.label();
                let text = match &result {
                    Ok(path) => format!(
                        "[file] {label} {} {}{}",
                        self.glyphs.arrow,
                        path.display(),
                        if encrypted { ENCRYPTED_MARK } else { "" }
                    ),
                    Err(e) => format!(
                        "[file] {label} {} {e} · /get tries again",
                        self.glyphs.failed
                    ),
                };
                self.set_line_text(&peer, &id, text.clone());
                if let Err(e) = self.store.append_text(
                    &peer,
                    &id,
                    &text,
                    result.as_ref().ok().map(PathBuf::as_path),
                ) {
                    self.toast(format!("Could not save history: {e}"));
                }
                match result {
                    Ok(path) => {
                        if let Some(line) = self.line_mut(&peer, &id) {
                            line.file = Some(path.clone());
                            line.pending = None;
                        }
                        self.toast(format!(
                            "Saved {}. Double-click the line or /open to open it.",
                            path.display()
                        ));
                    }
                    Err(e) => {
                        // Still fetchable: the failure may have been the network.
                        if let Some(line) = self.line_mut(&peer, &id) {
                            line.pending = Some(info);
                        }
                        self.system(
                            Level::Warn,
                            format!(
                                "Could not fetch {label} from {}: {e}",
                                self.contact_name(&peer)
                            ),
                        )
                    }
                }
            }
        }
    }

    fn handle_client_event(&mut self, ev: ClientEvent) {
        match ev {
            ClientEvent::Connected { relay_url } => {
                self.connection = Connection::Connected;
                match self.outage.take() {
                    Some(outage) => self.system(
                        Level::Info,
                        format!(
                            "Reached the relay again after {}; anything queued is going out now.",
                            outage_length(outage.since.elapsed())
                        ),
                    ),
                    None => self.system(Level::Info, format!("Connected to {relay_url}")),
                }
                self.deposit_key_packages();
                // Every group mailbox is asked for afresh on a new
                // connection; those refused before are tried again.
                self.mailbox_watched.clear();
                self.mailbox_retry.clear();
                self.sync_group_watches();
                // Reached over TLS: from now on, never without.
                let mut config = self.store.load_config().unwrap_or_default();
                if config.note_secure(&relay_url)
                    && let Err(e) = self.store.save_config(&config)
                {
                    self.toast(format!("Could not save config: {e}"));
                }
            }
            ClientEvent::Disconnected { reason, retry_in } => {
                self.connection = Connection::Disconnected;
                self.note_outage(&reason, retry_in);
                if self.linked && !self.unlinked_noted && reason.contains("revoked") {
                    self.unlinked_noted = true;
                    self.system(
                        Level::Warn,
                        "The relay refuses this device as unlinked: your primary revoked it. Nothing more is sent or received here. The keys, contacts and history stay on disk until /devices leave confirm erases them; link the computer anew to use the identity here again.",
                    );
                    self.toast("This device was unlinked by your primary; see System.");
                }
            }
            ClientEvent::Sent { id } => {
                self.on_leave_sent(&id);
                if !self.on_group_envelope_done(&id, true) {
                    self.mark_line(&id, |line| line.delivered = true);
                }
            }
            ClientEvent::Rejected { id, reason } => {
                if self.on_group_envelope_done(&id, false) {
                    return;
                }
                self.mark_line(&id, |line| line.failed = true);
                self.system(Level::Warn, format!("Relay refused a message: {reason}"));
                self.toast(format!("Not delivered: {reason}"));
            }
            ClientEvent::Message(message) => {
                let message = *message;
                tracing::debug!(id = %message.id, "front end received a message");
                if self.known_ids.contains(&message.id) {
                    return; // relay re-delivered something we already have
                }
                let from = message.from;
                if self.blocked.contains(&from) {
                    return;
                }
                let Some(index) = self.contact_index(&from) else {
                    // Strangers get no receipts, and their receipts mean nothing.
                    if !matches!(message.content, Content::Receipt { .. }) {
                        self.hold_request(message);
                    }
                    return;
                };
                if self.contacts[index].caps != message.caps {
                    self.contacts[index].caps = message.caps.clone();
                    self.persist_contacts();
                }
                self.note_heard(from);

                // Sequence numbers: drop replays, mention gaps and resets.
                // Each of a contact's devices numbers its own stream.
                let name = self.contact_name(&from);
                let stream = message.device.as_ref().map(|c| c.device);
                let check = sequence::check(
                    self.contacts[index].received_from(stream.as_ref()),
                    message.sequence,
                );
                match check {
                    SequenceCheck::Replay => {
                        self.system(
                            Level::Warn,
                            format!("Dropped a replayed message from {name}."),
                        );
                        return;
                    }
                    SequenceCheck::Gap { missing } => self.system(
                        Level::Warn,
                        format!("{missing} earlier message(s) from {name} have not arrived (yet)."),
                    ),
                    // One that was reported missing and has now turned up:
                    // the relay hands a mailbox over in whatever order it
                    // likes, and before 0.11.0 this was dropped as a replay.
                    SequenceCheck::Late => self.system(
                        Level::Info,
                        format!("An earlier message from {name} arrived out of order."),
                    ),
                    SequenceCheck::NewEpoch => self.system(
                        Level::Info,
                        format!("{name} is sending from a fresh installation."),
                    ),
                    SequenceCheck::Fresh | SequenceCheck::Legacy => {}
                }
                if check != SequenceCheck::Legacy {
                    self.contacts[index].note_received(stream.as_ref(), message.sequence);
                    self.persist_contacts();
                }

                let conversation = Conversation::Contact(from);
                let (text, file, reply_to) = match message.content {
                    Content::Text { body, reply_to } => (body, None, reply_to),
                    Content::File { .. } => {
                        let info = FileInfo::from_content(&message.content).expect("file content");
                        let reply_to = message.content.reply_to().map(str::to_owned);
                        (format!("[file] {}", info.label()), Some(info), reply_to)
                    }
                    Content::Receipt { kind, ids } => {
                        self.known_ids.insert(message.id);
                        self.apply_receipt(from, kind, &ids);
                        return;
                    }
                    // Lifecycle statements are handled from PeerRevoked /
                    // PeerSucceeded events, which the client raises after
                    // verifying the signatures; they never reach here as a
                    // plain message.
                    Content::Revocation(_) | Content::Succession(_) => {
                        self.known_ids.insert(message.id);
                        return;
                    }
                    // Cover traffic says nothing and leaves no trace: no
                    // line, no receipt, no notification, no unread mark. It
                    // counted as hearing from them above, which is its job.
                    Content::Cover { .. } => {
                        self.known_ids.insert(message.id);
                        return;
                    }
                    // A mailbox address is the client's business (it was
                    // taken note of before the message got here), and the
                    // same as cover to the conversation.
                    Content::Address { .. } => {
                        self.known_ids.insert(message.id);
                        return;
                    }
                    // What one's own devices say to each other reaches the
                    // front end as its own events; a device revocation is
                    // handled from DeviceRevoked. None is a line.
                    Content::Sync(_) | Content::Provision(_) | Content::DeviceRevocation(_) => {
                        self.known_ids.insert(message.id);
                        return;
                    }
                    // An edit, a deletion, a reaction or a timer changes
                    // what other lines show and is no line itself.
                    Content::Edit { .. }
                    | Content::Delete { .. }
                    | Content::Reaction { .. }
                    | Content::Timer { .. } => {
                        self.known_ids.insert(message.id.clone());
                        self.apply_everyday(
                            conversation,
                            Some(from),
                            &message.id,
                            claimed_time(message.sent_at_ms),
                            message.content,
                        );
                        return;
                    }
                };
                // Deleted for everyone by its author before it came: it
                // shows nothing.
                if self.arrived_deleted(&conversation, &message.id, Some(from)) {
                    self.known_ids.insert(message.id);
                    return;
                }
                // A file is fetched now only for a contact on /files auto;
                // otherwise it waits for /get. What the sender claims about
                // it is checked before either.
                let (text, fetch_now, pending) = match file {
                    None => (text, None, None),
                    Some(info) => match info.check() {
                        Err(e) => (format!("{text} · refused: {e}"), None, None),
                        Ok(()) if self.contacts[index].auto_files => (text, Some(info), None),
                        Ok(()) => (format!("{text} · /get to fetch"), None, Some(info)),
                    },
                };
                let id = message.id.clone();
                let line = self.timed(
                    &conversation,
                    ChatLine {
                        delivered: true,
                        pending,
                        reply_to,
                        ..ChatLine::new(
                            message.id,
                            Direction::Received,
                            claimed_time(message.sent_at_ms),
                            text,
                        )
                    },
                );
                self.record(from, line);
                self.apply_late(&conversation, &id);
                // Shown means in the selected chat of a window that has focus;
                // a chat open on an unattended screen has not been read.
                let shown =
                    self.selected_contact().map(|c| c.user_id) == Some(from) && self.focused;
                if shown {
                    self.note_read(&conversation, std::slice::from_ref(&id), now_ms());
                } else {
                    self.announce_for(Pane::Thread(from), false);
                }
                let wants = self.contacts[index].supports(capability::RECEIPTS);
                if shown && wants && self.read_receipts {
                    self.receipts.read(from, id.clone());
                } else if wants {
                    self.receipts.delivered(from, id.clone());
                }
                if !shown {
                    self.unread.entry(from).or_default().push(id.clone());
                }
                if let Some(info) = fetch_now {
                    self.start_download(from, id, info);
                }
            }
            ClientEvent::SessionEstablished {
                peer,
                initiated_by_us,
                identity_dh,
                published,
            } => {
                let name = self.contact_name(&peer);
                // A session they started carries the long-term key their
                // handshake claimed, and, when the relay could be asked,
                // the bundle it publishes for them now. Whoever built the
                // handshake holds their identity key, which is not the
                // same as it being the key they publish: somebody with a
                // copy of the identity key can sign a fresh one, and
                // somebody with a copy of a key they have since replaced
                // holds a signature that stays valid. The rule is the
                // key they publish; the pin decides only what could not
                // be checked (`docs/design/dh-rotation.md` section 4.2).
                if let Some(used) = identity_dh {
                    let index = self.contact_index(&peer);
                    let pinned = index
                        .and_then(|i| self.contacts[i].bundle.as_ref())
                        .map(|b| b.dh_public);
                    match published {
                        Some(now) if now.dh_public != used => {
                            // Nothing is replied into it: the next message
                            // to them starts a session against the key
                            // they publish.
                            self.client.forget_sessions(&peer);
                            let why = if pinned == Some(used) {
                                format!(
                                    "A message from {name} started a session with an encryption key they have since replaced: the relay publishes a different one for them, signed by their identity. Somebody holding a copy of their old key can do that, and the message may not be from {name}; the session has been dropped, so nothing you send goes into it. Your next message to them starts afresh under the key they publish."
                                )
                            } else {
                                format!(
                                    "A message from {name} started a session with an encryption key that is neither the one the relay publishes for them nor the one pinned here. Somebody holding their identity key can do that, and the message may not be from {name}; the session has been dropped, so nothing you send goes into it. Compare safety numbers with {name} over another channel before trusting the message."
                                )
                            };
                            self.system(Level::Warn, why);
                            self.toast(format!(
                                "{name}'s key is not the one they publish; see System."
                            ));
                            return;
                        }
                        Some(now) => {
                            if let Some(i) = index
                                && pinned.is_some_and(|pin| pin != used)
                            {
                                // The key they publish, and not the one
                                // pinned: a key change, learned from their
                                // side rather than from a lookup of ours.
                                self.note_key_change_keeping_sessions(i, *now);
                            }
                        }
                        None => {
                            if pinned.is_some_and(|pin| pin != used) {
                                self.client.forget_sessions(&peer);
                                self.system(
                                    Level::Warn,
                                    format!(
                                        "A message from {name} started a session with a long-term key that is not the one pinned for them, and the relay could not be asked which key they publish now. Somebody holding their identity key can do that, and the message may not be from {name}; the session has been dropped, so nothing you send goes into it. Compare safety numbers with {name} over another channel before trusting the message, and /remove and re-add them if their key really did change."
                                    ),
                                );
                                self.toast(format!(
                                    "{name}'s key does not match the pin; see System."
                                ));
                                return;
                            }
                        }
                    }
                }
                let info = self.client.session_info(&peer);
                let note = match info {
                    Some(s) if s.pq_ratchet => {
                        " Its handshake and every ratchet step use ML-KEM-768, so it is post-quantum throughout, and its messages are deniable."
                    }
                    Some(s) if s.post_quantum => {
                        " The handshake also used ML-KEM-768, so it is post-quantum."
                    }
                    _ => "",
                };
                self.system(
                    Level::Info,
                    format!(
                        "Forward-secret session with {name} started by {}. From here each message is encrypted under a key that is used once and then discarded.{note}",
                        if initiated_by_us { "you" } else { "them" },
                    ),
                );
                if let Some(info) = info {
                    self.note_pq_level(&peer, &name, info.pq_level());
                }
            }
            ClientEvent::Undecryptable { hint, reason, .. } => {
                self.on_undecryptable(hint, reason);
            }
            ClientEvent::RelayFeatures {
                relay_url,
                features,
            } => self.on_relay_features(&relay_url, &features),
            ClientEvent::AnonymousSubmission { on } => {
                if self.anonymous_submission != Some(on) {
                    self.anonymous_submission = Some(on);
                    if !on {
                        self.system(
                            Level::Warn,
                            "Messages are going out on the authenticated connection: this relay is not taking anonymous submissions, so it sees which identity sent each one (it still cannot read any of them). --require-anonymous refuses to send at all rather than fall back.".to_owned(),
                        );
                    }
                }
            }
            ClientEvent::PeerRevoked { revocation } => self.handle_peer_revoked(revocation),
            ClientEvent::PeerSucceeded { succession } => self.handle_peer_succeeded(succession),
            ClientEvent::Transparency(event) => self.handle_transparency(event),
            ClientEvent::Group { from, id, body } => self.on_group_body(from, id, body),
            ClientEvent::GroupItems {
                group,
                epoch,
                items,
                stands,
            } => self.on_group_items(group, epoch, items, stands),
            ClientEvent::GroupFetchRefused {
                group,
                epoch,
                code,
                message,
            } => self.on_group_fetch_refused(group, epoch, code, message),
            ClientEvent::Sync { device, sync } => self.on_sync(device, *sync),
            // A provisioning message is for `silver --link`; a running
            // client that gets one is not waiting for a link.
            ClientEvent::Provision { .. } => {}
            // A contact's device was unlinked: the client dropped its
            // sessions with it and sends it no copies; the pinned list is
            // the account's signed word and the next lookup replaces it.
            ClientEvent::DeviceRevoked { revocation } => {
                tracing::debug!(
                    "a device of {}'s was revoked",
                    self.contact_name(&revocation.account)
                );
                // The group engine refuses Welcomes and requests from a
                // revoked device, and takes its leaves out, only once it
                // has been told.
                if let Err(e) = self.groups.note_revoked_devices([revocation.device]) {
                    tracing::warn!("noting a revoked device for the groups: {e}");
                }
            }
            ClientEvent::DeviceGone { account, .. } => {
                tracing::debug!("a device of {}… is gone", account.short());
            }
            ClientEvent::Error(text) => {
                self.system(Level::Warn, text.clone());
                self.toast(text);
            }
        }
    }

    // --- identity lifecycle ----------------------------------------------------

    /// A validly-signed revocation reached us (from a lookup or pushed inside
    /// a message; the client checked the signature first). If it names a
    /// contact we have pinned, retire that contact: mark it revoked, drop the
    /// sessions and warn. A revocation for someone we do not know is ignored.
    /// What the relay says it can do, on every connection.
    ///
    /// The list is the relay's own word, and it can differ per client and
    /// per connection. What matters is what a host offered *before*: a
    /// relay that stops offering `transparency` turns off the checking of
    /// the keys it serves, and one that stops offering `anonymous_send`
    /// learns which identity sent every message. Both are downgrades a
    /// relay can make for one client alone, and neither shows unless
    /// somebody remembers. The client remembers, and says so every time
    /// it happens, until the relay offers the feature again.
    fn on_relay_features(&mut self, relay_url: &str, features: &[String]) {
        self.groups.set_mailbox(
            features
                .iter()
                .any(|f| f == silver_protocol::wire::feature::GROUP_MAILBOX),
        );
        let mut config = self.store.load_config().unwrap_or_default();
        let withdrawn = config.note_features(relay_url, features);
        if let Err(e) = self.store.save_config(&config) {
            tracing::warn!("could not remember the relay's features: {e:#}");
        }
        for feature in &withdrawn {
            let costs = match feature.as_str() {
                silver_protocol::wire::feature::TRANSPARENCY => {
                    "the keys it serves for your contacts are no longer checked against its published log, which is what would catch it serving you a different key"
                }
                silver_protocol::wire::feature::ANONYMOUS_SEND => {
                    "your messages now go out on the authenticated connection, so it learns which identity sent each one"
                }
                silver_protocol::wire::feature::PREKEYS
                | silver_protocol::wire::feature::PQ_PREKEYS => {
                    "new conversations with it lose forward secrecy, or its post-quantum half"
                }
                silver_protocol::wire::feature::DEVICES => {
                    "your linked devices are no longer served to your contacts, so messages stop reaching them"
                }
                silver_protocol::wire::feature::GROUPS => "groups stop working through it",
                silver_protocol::wire::feature::GROUP_MAILBOX => {
                    "group messages go to each member by envelope again, so it sees who is in each group"
                }
                silver_protocol::wire::feature::BLOBS => "files cannot be sent through it",
                _ => "what it did with that feature is no longer done",
            };
            self.system(
                Level::Warn,
                format!(
                    "This relay used to offer `{feature}` and no longer says it does: {costs}. A relay that wanted to do exactly that would look like this. If the operator did not say they were changing it, treat the relay as untrusted and check with them."
                ),
            );
        }
        if !withdrawn.is_empty() {
            self.toast("The relay withdrew something it offered before; see System.");
        }
    }

    /// A message opened at the sealed-sender layer but could not be read.
    ///
    /// `hint` names the sender only when the failure came from a session
    /// this client holds, which no one but that peer could have produced.
    /// Every other failure — `UnknownSession` above all, which needs no
    /// keys at all — carries a sender that is the sender's own claim, so
    /// nobody is named: rendering it as a contact would be a way to write
    /// on screen in someone else's name, and past `/block`.
    ///
    /// The notices are gathered: one line, then a count, for a minute.
    fn on_undecryptable(&mut self, hint: Option<UserId>, reason: String) {
        const EVERY: Duration = Duration::from_secs(60);
        let now = Instant::now();
        let quiet = self.unreadable.0.is_some_and(|at| now < at + EVERY);
        if quiet {
            self.unreadable.1 += 1;
            return;
        }
        let more = std::mem::take(&mut self.unreadable.1);
        self.unreadable.0 = Some(now);
        let also = if more > 0 {
            format!(" ({more} more since the last notice.)")
        } else {
            String::new()
        };
        match hint {
            Some(peer) => {
                let name = self.contact_name(&peer);
                self.system(
                    Level::Warn,
                    format!(
                        "A message from {name} could not be read: {reason}. It is lost; sending them a message starts a fresh session so the next ones get through.{also}"
                    ),
                );
                self.toast(format!("Unreadable message from {name}; see System."));
            }
            None => {
                self.system(
                    Level::Warn,
                    format!(
                        "A message arrived that could not be read: {reason}. Who sent it is not confirmed — a message this client cannot open names its sender without proving it — so nobody is named here. If a contact says their messages are not arriving, send them one: that starts a fresh session.{also}"
                    ),
                );
                self.toast("An unreadable message arrived; see System.");
            }
        }
    }

    fn handle_peer_revoked(&mut self, revocation: silver_protocol::Revocation) {
        let Some(index) = self.contact_index(&revocation.identity) else {
            return; // not a contact of ours
        };
        if self.contacts[index].revoked {
            return; // already known dead
        }
        let name = self.contact_name(&revocation.identity);
        let peer = revocation.identity;
        self.contacts[index].revoked = true;
        self.contacts[index].set_verified(false);
        self.persist_contacts();
        self.client.forget_sessions(&peer);
        self.system(
            Level::Warn,
            format!(
                "{name} revoked their identity. It is dead: do not trust it and you can no longer message it. If they move to a new identity you will be told, or they can send you a new one to /add."
            ),
        );
        self.toast(format!("{name} revoked their identity. See System."));
    }

    /// A validly-signed, cross-signed succession reached us. If its old key is
    /// a contact we have pinned, re-pin that contact to the successor key:
    /// migrate the conversation, clear the pinned bundle and the verified mark,
    /// start numbering afresh, and look the new key up. A succession whose old
    /// key we have not pinned is ignored.
    fn handle_peer_succeeded(&mut self, succession: silver_protocol::Succession) {
        let Some(index) = self.contact_index(&succession.old) else {
            return; // the old key is not one of ours
        };
        // A revocation is final: a dead key cannot hand over, so a
        // succession never lifts a revoked mark. Otherwise whoever holds a
        // compromised key could name their own successor after the owner
        // revoked it.
        if self.contacts[index].revoked {
            let name = self.contact_name(&succession.old);
            self.system(
                Level::Warn,
                format!(
                    "Ignored a handover from {name}'s revoked identity: a revoked key cannot name a successor."
                ),
            );
            return;
        }
        // Nothing to do if we already moved to (or past) this successor.
        if self.contact_index(&succession.new).is_some() {
            return;
        }
        let name = self.contact_name(&succession.old);
        let (old, new) = (succession.old, succession.new);
        // Migrate the on-disk conversation, then the in-memory view.
        if let Err(e) = self.store.migrate_history(&old, &new) {
            self.system(
                Level::Warn,
                format!("Could not move the conversation with {name} to their new key: {e}"),
            );
        }
        if let Some(thread) = self.threads.remove(&old) {
            self.threads.insert(new, thread);
        }
        if let Some(unread) = self.unread.remove(&old) {
            self.unread.entry(new).or_default().extend(unread);
        }
        let contact = &mut self.contacts[index];
        contact.user_id = new;
        contact.pin(None); // re-pinned by the lookup below
        contact.forget_verification();
        contact.revoked = false;
        contact.sent_seq = 0;
        contact.received = None;
        self.persist_contacts();
        self.client.forget_sessions(&old);
        self.system(
            Level::Warn,
            format!(
                "{name} moved to a new identity ({new}). It is signed by both their old and new keys, so it is genuine, and I have re-pinned them. The safety number has changed: run /verify and compare it again before you trust it."
            ),
        );
        self.toast(format!("{name} rotated their identity. See System."));
        // Fetch and pin the successor's key so messages can flow again.
        self.lookup_contact(new, None);
    }

    // --- key transparency ------------------------------------------------------

    /// The client checked the relay's key log: say what it found. A first
    /// sync is a quiet note; everything else means the relay's story to us
    /// and to a contact differ, which is the one thing the log is for.
    fn handle_transparency(&mut self, event: silver_client::TransparencyEvent) {
        use silver_client::TransparencyEvent as T;
        match event {
            T::Synced { head } => {
                self.system(
                    Level::Info,
                    format!(
                        "The relay's key log checks out up to entry {} ({}). /log shows where a contact's keys stand in it.",
                        head.index,
                        short_hash(&head.hash)
                    ),
                );
            }
            T::Lookup { who, problem } => {
                let name = self.contact_name(&who);
                self.system(
                    Level::Warn,
                    format!(
                        "KEY LOG: {problem} (looking up {name}). The key was refused and nothing was sent with it. The relay is showing you something it is not showing everyone; do not trust keys from it until this is explained."
                    ),
                );
                self.toast(format!(
                    "Key refused for {name}: the relay's log disagrees. See System."
                ));
            }
            T::Fork { peer, at } => {
                let whose = match peer {
                    Some(peer) => format!("{} was shown", self.contact_name(&peer)),
                    None => "the relay itself now shows".to_owned(),
                };
                self.system(
                    Level::Warn,
                    format!(
                        "KEY LOG FORK at entry {at}: {whose} a different key log than you have. The relay keeps two versions of its log, so it is lying to one of you about somebody's keys. Compare safety numbers (/verify) with the contacts that matter before trusting any key from this relay."
                    ),
                );
                self.toast("The relay's key log forks! See System.");
            }
            T::Withheld { peer, index } => {
                let whose = match peer {
                    Some(peer) => format!("{} has verified", self.contact_name(&peer)),
                    None => "it itself claims".to_owned(),
                };
                self.system(
                    Level::Warn,
                    format!(
                        "KEY LOG: the relay will not hand over its key log up to entry {index}, which {whose}. It is hiding entries from you; do not trust keys from it until this is explained."
                    ),
                );
                self.toast("The relay is withholding its key log. See System.");
            }
            T::Rewound { from, to } => {
                self.system(
                    Level::Warn,
                    format!(
                        "KEY LOG: the relay's key log went backwards, from {from} entries to {to}. Either it was restored from an older backup or its log was replaced. It is being replayed from the start; compare safety numbers (/verify) with any contact whose key changes from here."
                    ),
                );
                self.toast("The relay's key log went backwards. See System.");
            }
        }
    }

    /// Where the relay's key log stands, and where the selected contact
    /// appears in it.
    fn cmd_log(&mut self) {
        let Some(log) = self.client.transparency().cloned() else {
            self.toast("This client keeps no key log.");
            return;
        };
        if !self
            .client
            .relay_supports(silver_protocol::wire::feature::TRANSPARENCY)
        {
            self.system(
                Level::Info,
                "This relay keeps no key transparency log (it is older than 0.8.0), so what it shows about keys cannot be checked against one; safety numbers (/verify) are the only check.",
            );
            self.select(0);
            return;
        }
        let selected = self
            .selected_contact()
            .map(|c| (c.user_id, c.display_name()));
        let (head, verified_at, latest, breaks) = {
            let log = log.lock().unwrap_or_else(|e| e.into_inner());
            let latest = selected.as_ref().map(|(id, _)| log.latest(id));
            (
                log.head(),
                log.verified_at_ms(),
                latest,
                log.breaks().to_vec(),
            )
        };
        let checked = if verified_at == 0 {
            "not verified yet".to_owned()
        } else {
            format!(
                "verified {}s ago",
                now_ms().saturating_sub(verified_at) / 1000
            )
        };
        self.system(
            Level::Info,
            format!(
                "Relay key log: {} entries, head {}, {checked}. Every key you are shown is checked against it, and contacts compare heads inside their messages.",
                head.index,
                short_hash(&head.hash)
            ),
        );
        // Every time the relay's chain contradicted this client's replay
        // of it, with what disagreed. A relay that rewrites its log is
        // caught exactly here, and before 0.11.0 the evidence was thrown
        // away as the replay started over.
        for evidence in &breaks {
            self.system(
                Level::Warn,
                format!(
                    "{}: this relay's log {} — it stood at {} entries, head {}, and the relay then showed {} entries, head {}. The replay started again from the relay's chain, so what you have been shown since rests on the relay's word alone. The head and the {} checkpoint(s) from before are kept here as the evidence; if the operator cannot account for it, the relay has rewritten its log and the keys it served are not to be trusted.",
                    ui::stamp(evidence.at_ms),
                    if evidence.rewound {
                        "went backwards"
                    } else {
                        "showed a different chain at the same length"
                    },
                    evidence.ours.index,
                    short_hash(&evidence.ours.hash),
                    evidence.theirs.index,
                    short_hash(&evidence.theirs.hash),
                    evidence.checkpoints.len(),
                ),
            );
        }
        if let (Some((_, name)), Some(latest)) = (selected, latest) {
            match latest {
                Some(l) => {
                    let what = match l.kind {
                        Some(silver_protocol::EntryKind::Bundle) => "a key",
                        Some(silver_protocol::EntryKind::Revocation) => "a revocation",
                        Some(silver_protocol::EntryKind::Succession) => "a handover",
                        None => "an entry",
                    };
                    self.system(
                        Level::Info,
                        format!(
                            "{name} last appears at entry {} ({what}){}.",
                            l.last.index,
                            l.bundle
                                .map(|b| format!(", current key logged at entry {}", b.index))
                                .unwrap_or_default()
                        ),
                    );
                }
                None => self.system(
                    Level::Info,
                    format!("{name} does not appear in the log yet (they have not published a key on this relay since it started logging)."),
                ),
            }
        }
        self.select(0);
    }

    // --- contact requests ------------------------------------------------------

    /// A contact told us how far our messages got: update their marks and
    /// remember it in the history.
    fn apply_receipt(&mut self, from: UserId, kind: ReceiptKind, ids: &[String]) {
        let mut applied = Vec::new();
        if let Some(lines) = self.threads.get_mut(&from) {
            for line in lines.iter_mut() {
                if line.direction == Direction::Sent
                    && ids.contains(&line.id)
                    && line.receipt.is_none_or(|r| r < kind)
                {
                    line.receipt = Some(kind);
                    applied.push(line.id.clone());
                }
            }
        }
        if applied.is_empty() {
            return;
        }
        if let Err(e) = self.store.append_receipt(&from, kind, &applied, now_ms()) {
            self.toast(format!("Could not save receipt: {e}"));
        }
    }

    /// Fetch a file a contact sent, updating its line as it goes. The line
    /// stops waiting while the fetch runs, so a second `/get` does not
    /// start it twice; a failure puts it back.
    fn start_download(&mut self, peer: UserId, id: String, info: FileInfo) {
        let label = info.label();
        if let Some(line) = self.line_mut(&peer, &id) {
            line.pending = None;
        }
        self.set_line_text(&peer, &id, format!("[file] {label} · receiving…"));
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        let dir = self.store.downloads_dir();
        let quota = self.downloads_quota;
        let encrypt = self.download_cipher();
        let encrypted = encrypt.is_some();
        let (ptx, prx) = mpsc::channel::<Progress>(16);
        tokio::spawn(async move {
            let result = with_progress(
                &tx,
                prx,
                &format!("Receiving {label}"),
                client.download_file(&info, &dir, quota, Some(ptx), encrypt),
            )
            .await
            .map_err(|e| e.to_string());
            let _ = tx
                .send(Internal::Downloaded {
                    peer,
                    id,
                    info,
                    result,
                    encrypted,
                })
                .await;
        });
    }

    /// The key received files are written under, when `/files encrypt`
    /// is on and the directory is protected.
    pub(super) fn download_cipher(&self) -> Option<std::sync::Arc<silver_client::FileCipher>> {
        if self.encrypted_downloads {
            self.store.cipher()
        } else {
            None
        }
    }

    /// `path`, resolved, if it is a received file: inside the downloads
    /// directory and nowhere else. Every path that reaches the opener or
    /// the decrypter goes through here, because the cipher that reads a
    /// received file reads `identity.json` just as well, and a line's
    /// text is the sender's to write.
    fn received_file(&self, path: &std::path::Path) -> anyhow::Result<PathBuf> {
        use anyhow::Context;
        let dir = self.store.downloads_dir();
        let dir = dir.canonicalize().unwrap_or(dir);
        let real = path
            .canonicalize()
            .with_context(|| format!("{} is not there", path.display()))?;
        anyhow::ensure!(
            real.starts_with(&dir),
            "{} is not a received file: only what is under {} can be opened here",
            real.display(),
            dir.display()
        );
        Ok(real)
    }

    /// `path` itself for a plain file; for one written under the data
    /// key, a private plain copy under `downloads/.open/`, which is
    /// removed at exit and at the next start.
    fn plain_copy_for_opening(&self, path: &std::path::Path) -> anyhow::Result<PathBuf> {
        use anyhow::Context;
        let path = &self.received_file(path)?;
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        if !silver_client::FileCipher::is_encrypted_download(&bytes) {
            return Ok(path.to_path_buf());
        }
        let cipher = self
            .store
            .cipher()
            .context("the data directory is not unlocked")?;
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .context("no file name")?;
        let plain = cipher.decrypt_download(&name, &bytes)?;
        let dir = self.store.downloads_dir().join(OPEN_DIR);
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let copy = dir.join(&name);
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
            options.mode(0o600);
        }
        let mut file = options
            .open(&copy)
            .with_context(|| format!("creating {}", copy.display()))?;
        std::io::Write::write_all(&mut file, &plain)?;
        drop(file);
        // The same mark the download itself carries. Without it a file
        // opened out of an encrypted download misses SmartScreen,
        // Protected View and Office's macro blocking, which the plain
        // file beside it gets.
        silver_client::files::mark_of_the_web(&copy)
            .with_context(|| format!("marking {} as a download", copy.display()))?;
        Ok(copy)
    }

    /// Remove the plain copies `/open` made; nothing else lives there.
    fn remove_open_copies(&self) {
        let dir = self.store.downloads_dir().join(OPEN_DIR);
        if dir.exists()
            && let Err(e) = std::fs::remove_dir_all(&dir)
        {
            tracing::warn!("could not remove {}: {e}", dir.display());
        }
    }

    /// `/files encrypt [on|off]`: whether received files are written
    /// under the data key from now on.
    fn cmd_files_encrypt(&mut self, arg: Option<&str>) {
        let protected = self.store.cipher().is_some();
        match arg.map(str::to_ascii_lowercase).as_deref() {
            None => self.toast(if self.encrypted_downloads {
                "Received files are written encrypted; /open reads them, /files decrypt writes a plain copy."
            } else {
                "Received files are written as plain files; /files encrypt on keeps them encrypted."
            }),
            Some("on") if !protected => self.toast(
                "Not possible: the data directory itself is stored unencrypted, so the files would be no safer. Set a passphrase (silver --set-passphrase) or a key store first.",
            ),
            Some("on") => {
                self.set_encrypted_downloads(true);
                self.toast(
                    "Received files are written encrypted from now on; /open decrypts a private copy, /files decrypt writes a plain one.",
                );
            }
            Some("off") => {
                self.set_encrypted_downloads(false);
                self.toast(
                    "Received files are written as plain files from now on; the encrypted ones stay so, and /open still reads them.",
                );
            }
            Some(_) => self.toast("Usage: /files encrypt on|off"),
        }
    }

    fn set_encrypted_downloads(&mut self, on: bool) {
        self.encrypted_downloads = on;
        let mut config = self.store.load_config().unwrap_or_default();
        config.encrypted_downloads = on;
        if let Err(e) = self.store.save_config(&config) {
            self.toast(format!("Could not save config: {e}"));
        }
    }

    /// `/files decrypt`: a plain copy, beside it, of the last received
    /// file in this chat that was written under the data key.
    fn cmd_files_decrypt(&mut self) {
        let Some(conversation) = self.selected_conversation() else {
            self.toast("Open a chat first.");
            return;
        };
        let Some(path) = self
            .lines_of(&conversation)
            .iter()
            .rev()
            .find_map(|l| l.file.clone())
        else {
            self.toast("No saved file in this chat yet.");
            return;
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let result = (|| -> anyhow::Result<PathBuf> {
            use anyhow::Context;
            let path = self.received_file(&path)?;
            let bytes = std::fs::read(&path)?;
            if !silver_client::FileCipher::is_encrypted_download(&bytes) {
                anyhow::bail!("{name} is a plain file already");
            }
            let cipher = self
                .store
                .cipher()
                .context("the data directory is not unlocked")?;
            let plain = cipher.decrypt_download(&name, &bytes)?;
            let dir = self.store.downloads_dir();
            silver_client::files::save(&dir, &name, &plain, self.downloads_quota)
        })();
        match result {
            Ok(copy) => self.toast(format!("Plain copy written: {}", copy.display())),
            Err(e) => self.toast(format!("Not decrypted: {e}")),
        }
    }

    fn line_mut(&mut self, peer: &UserId, id: &str) -> Option<&mut ChatLine> {
        self.threads
            .get_mut(peer)
            .and_then(|lines| lines.iter_mut().rev().find(|l| l.id == id))
    }

    fn set_line_text(&mut self, peer: &UserId, id: &str, text: String) {
        if let Some(line) = self.line_mut(peer, id) {
            line.text = text;
        }
    }

    /// Open a received file with whatever the system uses for its kind,
    /// unless that would run it.
    fn open_file(&mut self, path: &std::path::Path) {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let path = &match self.received_file(path) {
            Ok(path) => path,
            Err(e) => {
                self.toast(format!("Not opening {name}: {e}"));
                return;
            }
        };
        if let Some(why) = silver_client::files::refuse_to_open(path) {
            self.toast(format!("Not opening {name}: {why}."));
            return;
        }
        // A file kept as ciphertext is handed to the opener as a private
        // plain copy, which goes at exit.
        let to_open = match self.plain_copy_for_opening(path) {
            Ok(copy) => copy,
            Err(e) => {
                self.toast(format!("Could not open {name}: {e}"));
                return;
            }
        };
        match open::that_detached(&to_open) {
            Ok(()) => self.toast(format!("Opening {}", to_open.display())),
            Err(e) => self.toast(format!("Could not open {}: {e}", to_open.display())),
        }
    }

    /// Make the previews the last frame asked for, a few at a time, each
    /// on a blocking thread. A file is read only from the downloads
    /// directory, and one kept under the data key is decrypted in memory.
    fn make_wanted_previews(&mut self) {
        if self.preview_mode == preview::Mode::Off {
            return;
        }
        let side = match self.preview_mode {
            preview::Mode::Kitty | preview::Mode::Sixel => preview::KEPT_SIDE,
            _ => preview::KEPT_SIDE_BLOCKS,
        };
        for path in self.previews.take_wanted() {
            let Ok(real) = self.received_file(&path) else {
                self.previews.ready(path, None, None, None);
                continue;
            };
            let cipher = self.store.cipher();
            let tx = self.internal_tx.clone();
            tokio::task::spawn_blocking(move || {
                let (details, picture, note) = preview::prepare(&real, side, |name, bytes| {
                    if silver_client::FileCipher::is_encrypted_download(&bytes) {
                        let cipher = cipher.ok_or_else(|| anyhow::anyhow!("locked"))?;
                        cipher.decrypt_download(name, &bytes)
                    } else {
                        Ok(zeroize::Zeroizing::new(bytes))
                    }
                });
                let _ = tx.blocking_send(Internal::PreviewReady {
                    path,
                    details,
                    picture,
                    note,
                });
            });
        }
    }

    /// Previews only of files some line still shows.
    fn prune_previews(&mut self) {
        if self.previews.is_empty() {
            return;
        }
        let shown: HashSet<&std::path::Path> = self
            .threads
            .values()
            .chain(self.group_threads.values())
            .flatten()
            .filter(|l| !l.deleted)
            .filter_map(|l| l.file.as_deref())
            .collect();
        self.previews.retain(&shown);
    }

    /// Put the pictures drawn by escape sequence where this frame wants
    /// them, if that changed; let the terminal drop the ones gone.
    fn draw_graphics(&mut self, terminal: &mut DefaultTerminal) -> anyhow::Result<()> {
        let mut out = std::io::stdout();
        let gone = self.previews.take_evicted();
        if !gone.is_empty() {
            self.graphics.forget(self.preview_mode, &gone, &mut out)?;
        }
        if !self.preview_mode.is_graphics() {
            return Ok(());
        }
        let placements = self.view.placements.clone();
        if !self.graphics.changed(&placements) {
            return Ok(());
        }
        if self.preview_mode == preview::Mode::Sixel {
            // Sixel pixels stay until something is written over their
            // cells, and the renderer writes only cells that changed: a
            // frame drawn whole takes the old pictures down.
            terminal.clear()?;
            terminal.draw(|frame| ui::draw(frame, self))?;
        }
        self.graphics.draw(
            self.preview_mode,
            &self.view.placements.clone(),
            &self.previews,
            &mut out,
        )?;
        Ok(())
    }

    /// Work out how previews are drawn again, after `/previews`, `/theme`
    /// or `/marks`; a change takes down what the terminal holds.
    fn refresh_preview_mode(&mut self) {
        let mode = preview::mode_for(
            self.preview_setting,
            &self.preview_terminal,
            self.glyphs.ascii,
            self.theme.name == ThemeName::Mono,
        );
        if mode != self.preview_mode {
            let _ = self.graphics.clear(&mut std::io::stdout());
            self.previews.clear();
            self.preview_mode = mode;
        }
    }

    /// `/previews [auto|blocks|kitty|sixel|text|off]`.
    fn cmd_previews(&mut self, args: &[&str]) {
        let Some(arg) = args.first() else {
            self.toast(format!(
                "Previews: {} ({}). /previews auto|blocks|kitty|sixel|text|off changes it.",
                self.preview_setting.name(),
                self.preview_mode.describe()
            ));
            return;
        };
        let Some(setting) = preview::Setting::parse(arg) else {
            self.toast("Usage: /previews auto|blocks|kitty|sixel|text|off");
            return;
        };
        self.preview_setting = setting;
        self.refresh_preview_mode();
        let mut config = self.store.load_config().unwrap_or_default();
        config.previews = setting.name().to_owned();
        if let Err(e) = self.store.save_config(&config) {
            self.toast(format!("Could not save config: {e}"));
            return;
        }
        let note = match (setting, self.preview_mode) {
            (
                preview::Setting::Kitty | preview::Setting::Sixel | preview::Setting::Blocks,
                preview::Mode::Text,
            ) => " (without colours or Unicode here, only what a file is)",
            _ => "",
        };
        self.toast(format!("Previews: {}{note}.", self.preview_mode.describe()));
    }

    /// `/open`: the last received file in this chat that was saved.
    fn cmd_open(&mut self) {
        let Some(peer) = self.selected_contact().map(|c| c.user_id) else {
            self.toast("Select a chat first.");
            return;
        };
        let path = self
            .threads
            .get(&peer)
            .and_then(|lines| lines.iter().rev().find_map(|l| l.file.clone()));
        match path {
            Some(path) => self.open_file(&path),
            None => self.toast("No saved file in this chat yet."),
        }
    }

    /// The saved file behind a row of the message pane, if it shows one.
    fn file_at_row(&self, row: usize) -> Option<PathBuf> {
        let source = self.view.rows.get(row)?.source?;
        match self.view.pane {
            Pane::Thread(peer) => self.threads.get(&peer)?.get(source)?.file.clone(),
            Pane::Group(group) => self.group_threads.get(&group)?.get(source)?.file.clone(),
            _ => None,
        }
    }

    /// The file waiting to be fetched behind a row, if it shows one.
    fn pending_at_row(&self, row: usize) -> Option<(UserId, String, FileInfo)> {
        let Pane::Thread(peer) = self.view.pane else {
            return None;
        };
        let source = self.view.rows.get(row)?.source?;
        let line = self.threads.get(&peer)?.get(source)?;
        line.pending
            .clone()
            .map(|info| (peer, line.id.clone(), info))
    }

    /// A single click on a received file's line says how to open or fetch
    /// it; a double click does.
    fn click_row(&mut self, row: usize) {
        if let Some(path) = self.file_at_row(row) {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            self.toast(format!("Double-click to open {name}, or /open."));
        } else if let Some((_, _, info)) = self.pending_at_row(row) {
            self.toast(format!("Double-click to fetch {}, or /get.", info.label()));
        }
    }

    /// `/get [all]`: fetch the newest file waiting in this chat, or all of
    /// them.
    fn cmd_get(&mut self, args: &[&str]) {
        let all = args.first().is_some_and(|a| a.eq_ignore_ascii_case("all"));
        if let Some(group) = self.selected_group() {
            self.group_get(group, all);
            return;
        }
        let Some(peer) = self.selected_contact().map(|c| c.user_id) else {
            self.toast("Select a chat first.");
            return;
        };
        let waiting: Vec<(String, FileInfo)> = self
            .threads
            .get(&peer)
            .map(|lines| {
                lines
                    .iter()
                    .rev()
                    .filter_map(|l| l.pending.clone().map(|p| (l.id.clone(), p)))
                    .collect()
            })
            .unwrap_or_default();
        if waiting.is_empty() {
            self.toast("No file is waiting in this chat.");
            return;
        }
        let chosen = if all { waiting.len() } else { 1 };
        for (id, info) in waiting.into_iter().take(chosen) {
            self.start_download(peer, id, info);
        }
    }

    /// `/files auto|ask`: whether the selected contact's files are fetched
    /// as they arrive or wait for `/get`.
    fn cmd_files(&mut self, args: &[&str]) {
        match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("encrypt") => return self.cmd_files_encrypt(args.get(1).copied()),
            Some("decrypt") => return self.cmd_files_decrypt(),
            _ => {}
        }
        let Some(index) = self.selected_contact_index() else {
            self.toast("Select a contact first.");
            return;
        };
        let name = self.contacts[index].display_name();
        match args.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            None => {
                let state = if self.contacts[index].auto_files {
                    "fetched as they arrive"
                } else {
                    "wait for /get"
                };
                let kept = if self.encrypted_downloads {
                    " Saved encrypted."
                } else {
                    ""
                };
                self.toast(format!(
                    "Files from {name} {state}. /files auto fetches them at once, /files ask waits.{kept}"
                ));
            }
            Some("auto") | Some("on") => {
                // Whatever they send then lands on this disk unasked.
                if !self.typed_it_themselves("fetching their files as they arrive") {
                    return;
                }
                self.contacts[index].auto_files = true;
                self.persist_contacts();
                self.sync_contact(silver_protocol::device::ContactAction::Files {
                    user: self.contacts[index].user_id,
                    auto: true,
                });
                self.toast(format!(
                    "Files from {name} are fetched as they arrive, into downloads/. /files ask undoes that."
                ));
            }
            Some("ask") | Some("off") => {
                self.contacts[index].auto_files = false;
                self.persist_contacts();
                self.sync_contact(silver_protocol::device::ContactAction::Files {
                    user: self.contacts[index].user_id,
                    auto: false,
                });
                self.toast(format!("Files from {name} wait for /get."));
            }
            Some(_) => self.toast("Usage: /files auto|ask, /files encrypt on|off, /files decrypt"),
        }
    }

    /// Send a file to the selected contact: upload it, then a message that
    /// says where it is and how to read it.
    fn cmd_send(&mut self, args: &[&str]) {
        // A path is something a person can type, so here the paste guard
        // is the whole control and no confirmation step is wanted: one
        // pasted `/send ~/.ssh/id_ed25519` is the file gone, and the
        // transfer report arrives too late to be an answer.
        if !args.is_empty() && !self.typed_it_themselves("sending a file") {
            return;
        }
        if let Some(group) = self.selected_group() {
            self.send_group_file(group, args);
            return;
        }
        let Some(index) = self.selected_contact_index() else {
            self.toast("Select a contact first.");
            return;
        };
        let (original, args) = commands::split_original(args);
        if args.is_empty() {
            self.toast("Usage: /send [--original] <path to file>");
            return;
        }
        let contact = &self.contacts[index];
        let (peer, name) = (contact.user_id, contact.display_name());
        if !contact.supports(capability::FILES) {
            self.system(
                Level::Warn,
                format!(
                    "{name}'s client has not shown that it can receive files. They need Silver Messenger 0.4.0 or later and to have written to you since updating."
                ),
            );
            self.toast(format!("{name} cannot receive files yet; see System."));
            return;
        }
        if !self
            .client
            .relay_supports(silver_protocol::wire::feature::BLOBS)
        {
            self.system(
                Level::Warn,
                "The relay does not store files; it needs Silver Messenger 0.4.0 or later.",
            );
            self.toast("The relay is too old for files; see System.");
            return;
        }
        // A recipient that cuts files to their promised size can be sent a
        // padded one, so the relay sees only a multiple of the chunk size.
        let pad = contact.supports(capability::PADDED_FILES);
        let path = commands::expand_home(&args.join(" "));
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        let (ptx, prx) = mpsc::channel::<Progress>(16);
        self.toast(format!("Sending {}…", path.display()));
        tokio::spawn(async move {
            let result = with_progress(
                &tx,
                prx,
                &format!("Sending {}", path.display()),
                client.upload_file_stripped(&path, pad, !original, Some(ptx)),
            )
            .await
            .map_err(|e| e.to_string());
            let _ = tx.send(Internal::Uploaded { peer, result }).await;
        });
    }

    /// Keep a message from an unknown sender until the user decides.
    fn hold_request(&mut self, message: Message) {
        let from = message.from;
        let mut file = None;
        let text = match message.content {
            Content::Text { body, .. } => body,
            Content::File { .. } => {
                let info = FileInfo::from_content(&message.content).expect("file content");
                match info.check() {
                    Ok(()) => {
                        let text = format!(
                            "[file] {} (not fetched; /get can once you accept them)",
                            info.label()
                        );
                        file = Some(info);
                        text
                    }
                    Err(e) => format!("[file] {} · refused: {e}", info.label()),
                }
            }
            Content::Receipt { .. }
            | Content::Revocation(_)
            | Content::Succession(_)
            | Content::DeviceRevocation(_)
            | Content::Cover { .. }
            | Content::Address { .. }
            | Content::Sync(_)
            | Content::Provision(_)
            | Content::Edit { .. }
            | Content::Delete { .. }
            | Content::Reaction { .. }
            | Content::Timer { .. } => return,
        };
        // Strangers get bounded room: so many senders, so much per sender.
        let mut text: String = text.chars().take(MAX_HELD_CHARS).collect();
        if text.chars().count() == MAX_HELD_CHARS {
            text.push('…');
        }
        let held = HeldMessage {
            id: message.id.clone(),
            timestamp_ms: claimed_time(message.sent_at_ms),
            text,
            sequence: message.sequence,
            file,
            caps: message.caps.clone(),
        };
        self.known_ids.insert(message.id);
        let is_new = match self.requests.iter().position(|r| r.from == from) {
            Some(i) => {
                let request = &mut self.requests[i];
                request.messages.push(held);
                // The newest ones are kept: they are what /accept shows.
                while request.messages.len() > MAX_HELD_PER_SENDER {
                    request.messages.remove(0);
                }
                false
            }
            None if self.requests.len() >= MAX_REQUESTS => {
                if !self.requests_full_noted {
                    self.requests_full_noted = true;
                    self.system(
                        Level::Warn,
                        format!(
                            "{MAX_REQUESTS} strangers are waiting in the chat list; messages from anyone else are dropped until some are accepted, declined or blocked."
                        ),
                    );
                }
                return;
            }
            None => {
                self.requests.push(ContactRequest {
                    from,
                    first_seen_ms: now_ms(),
                    messages: vec![held],
                });
                true
            }
        };
        self.persist_requests();
        if is_new {
            let n = self.number_of(Pane::Request(from)).unwrap_or(0);
            // Someone told *not now* waits like anyone else, but quietly:
            // a stranger must not ring the terminal by writing again.
            let quiet = self.is_declined(&from);
            self.system(
                Level::Info,
                format!(
                    "Contact request from {}… ({from}), number {n}: it is in the chat list; open it, or /accept {n}, /decline {n} or /block {n}.{}",
                    from.short(),
                    if quiet {
                        " You declined them before, so this rang nothing."
                    } else {
                        ""
                    }
                ),
            );
            if !quiet {
                self.toast(format!("Contact request from {}…", from.short()));
                self.notifier.announce();
            }
        }
    }

    /// A waiting entry named by a number (`3`; `g3` names an invitation
    /// only, so an old habit cannot take a person by mistake), by a
    /// requester's full id or a prefix of it that one requester has, or
    /// by a group name that one invitation has.
    fn resolve_waiting(&self, arg: &str) -> Result<Pane, String> {
        let arg = arg.trim();
        if let Some(rest) = arg.strip_prefix(['g', 'G'])
            && let Ok(n) = rest.parse::<u32>()
        {
            return match self.waiting().into_iter().find(|(number, _)| *number == n) {
                Some((_, pane @ Pane::Invitation(_))) => Ok(pane),
                Some(_) => Err(format!(
                    "{n} is a contact request, not an invitation; /accept {n} takes it."
                )),
                None => Err(format!(
                    "No invitation {n} is waiting; /requests lists what is."
                )),
            };
        }
        if let Ok(n) = arg.parse::<u32>() {
            return self
                .waiting()
                .into_iter()
                .find(|(number, _)| *number == n)
                .map(|(_, pane)| pane)
                .ok_or_else(|| {
                    format!("Nothing numbered {n} is waiting; /requests lists what is.")
                });
        }
        if let Ok(id) = arg.parse::<UserId>()
            && self.requests.iter().any(|r| r.from == id)
        {
            return Ok(Pane::Request(id));
        }
        let by_prefix: Vec<UserId> = self
            .requests
            .iter()
            .map(|r| r.from)
            .filter(|id| id.to_string().starts_with(arg))
            .collect();
        let by_name: Vec<silver_protocol::group::GroupId> = self
            .invitations()
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(arg))
            .map(|h| h.group)
            .collect();
        match (by_prefix.as_slice(), by_name.as_slice()) {
            ([one], []) => Ok(Pane::Request(*one)),
            ([], [one]) => Ok(Pane::Invitation(*one)),
            ([], []) => Err(format!(
                "Nothing waiting is called {arg}; /requests lists what is."
            )),
            _ => Err(format!(
                "{} waiting entries answer to {arg}; use the number /requests shows.",
                by_prefix.len() + by_name.len()
            )),
        }
    }

    /// The entry a bare /accept, /decline or /block means: the open one.
    fn waiting_here(&self) -> Option<Pane> {
        match self.selected_pane() {
            pane @ (Pane::Request(_) | Pane::Invitation(_)) => Some(pane),
            _ => None,
        }
    }

    /// The entry an argument names, or the open one without an argument.
    fn waiting_named(&mut self, args: &[&str], verb: &str) -> Option<Pane> {
        match args.first() {
            Some(arg) => match self.resolve_waiting(arg) {
                Ok(pane) => Some(pane),
                Err(why) => {
                    self.toast(why);
                    None
                }
            },
            None => {
                // With one entry waiting there is nothing to choose
                // between: /accept takes it. Turning one down still needs
                // it open or named.
                let only = match self.waiting().as_slice() {
                    [(_, pane)] if verb == "accept" => Some(*pane),
                    _ => None,
                };
                let here = self.waiting_here().or(only);
                if here.is_none() {
                    self.toast(format!(
                        "Open a request or an invitation first, or /{verb} <number or id>; /requests lists what waits."
                    ));
                }
                here
            }
        }
    }

    fn cmd_accept(&mut self, args: &[&str]) {
        // A stranger accepted is a contact: their messages land in a chat
        // of their own, and a pasted `/send` after it has somewhere to go.
        if !self.typed_it_themselves("accepting a request") {
            return;
        }
        let Some(pane) = self.waiting_named(args, "accept") else {
            return;
        };
        match pane {
            Pane::Request(from) => {
                if let Some(index) = self.requests.iter().position(|r| r.from == from) {
                    self.accept_request(index);
                }
            }
            Pane::Invitation(group) => self.accept_invitation_of(group),
            _ => {}
        }
    }

    /// Accept the request at `index`: its sender becomes a contact, their
    /// messages move into the chat, and the chat opens. Whose.
    fn accept_request(&mut self, index: usize) -> UserId {
        // Unread until the chat opens below, which reads them: a contact
        // now, they hear it as they would for anything read in their chat
        // (with read receipts on), and this identity's other devices
        // learn they were read here.
        let held: Vec<_> = self.requests[index]
            .messages
            .iter()
            .map(|m| m.id.clone())
            .collect();
        let (from, count) = self.take_request(index);
        self.unread.entry(from).or_default().extend(held);
        self.forget_declined(&from);
        self.sync_contact(silver_protocol::device::ContactAction::Add {
            user: from,
            alias: None,
            bundle: None,
        });
        self.select_pane(Pane::Thread(from));
        self.system(
            Level::Info,
            format!(
                "Accepted {}… ({from}); {count} message(s) moved into the chat. Use /alias to name them and /verify to confirm who they are.",
                from.short()
            ),
        );
        from
    }

    /// `/decline`: *not now*. The request goes, the sender is told
    /// nothing, and their next one waits without ringing.
    fn cmd_decline(&mut self, args: &[&str]) {
        let Some(pane) = self.waiting_named(args, "decline") else {
            return;
        };
        match pane {
            Pane::Request(from) => {
                let Some(index) = self.requests.iter().position(|r| r.from == from) else {
                    return;
                };
                let request = self.requests.remove(index);
                self.persist_requests();
                self.note_declined(from);
                self.select(0);
                self.system(
                    Level::Info,
                    format!(
                        "Declined {}… ({from}); {} message(s) dropped and nothing sent. If they write again it waits here without ringing; /block {from} would drop it unseen.",
                        from.short(),
                        request.messages.len()
                    ),
                );
            }
            Pane::Invitation(group) => self.decline_invitation_of(group),
            _ => {}
        }
    }

    /// `/requests`: what waits, numbered, in the System pane.
    fn cmd_requests(&mut self) {
        let waiting = self.waiting();
        if waiting.is_empty() {
            self.system(
                Level::Info,
                "Nothing is waiting: no requests, no invitations.",
            );
            self.select(0);
            return;
        }
        let mut lines = Vec::with_capacity(waiting.len() + 1);
        for (n, pane) in waiting {
            match pane {
                Pane::Request(from) => {
                    if let Some(request) = self.requests.iter().find(|r| r.from == from) {
                        let last = request
                            .messages
                            .last()
                            .map(|m| format!(", the last at {}", ui::clock(m.timestamp_ms)))
                            .unwrap_or_default();
                        lines.push(format!(
                            "{n}. request from {}… ({from}): {} message(s){last}",
                            from.short(),
                            request.messages.len()
                        ));
                    }
                }
                Pane::Invitation(group) => {
                    if let Some(held) = self.invitations().iter().find(|h| h.group == group) {
                        lines.push(format!(
                            "{n}. invitation to {} from {}… ({}), {} members",
                            held.name,
                            held.from.short(),
                            held.from,
                            held.members.len()
                        ));
                    }
                }
                _ => {}
            }
        }
        lines.push(
            "/accept, /decline and /block take a number, or act on the open entry.".to_owned(),
        );
        for line in lines {
            self.system(Level::Info, line);
        }
        self.select(0);
    }

    fn is_declined(&self, id: &UserId) -> bool {
        self.declined.iter().any(|d| d.user == *id)
    }

    fn note_declined(&mut self, id: UserId) {
        self.declined.retain(|d| d.user != id);
        self.declined.push(silver_client::Declined {
            user: id,
            at_ms: now_ms(),
        });
        while self.declined.len() > silver_client::MAX_DECLINED {
            self.declined.remove(0);
        }
        self.persist_declined();
    }

    fn forget_declined(&mut self, id: &UserId) {
        if self.is_declined(id) {
            self.declined.retain(|d| d.user != *id);
            self.persist_declined();
        }
    }

    fn persist_declined(&mut self) {
        if let Err(e) = self.store.save_declined(&self.declined) {
            self.toast(format!("Could not save the declined list: {e}"));
        }
    }

    /// Accept the request at `index`: its sender becomes a contact (or
    /// was made one already) and its messages move into the chat. Whose,
    /// and how many. The selection is left where it was: the caller
    /// opens the chat, or settles the Requests pane.
    fn take_request(&mut self, index: usize) -> (UserId, usize) {
        let request = self.requests.remove(index);
        self.persist_requests();
        let from = request.from;
        if self.contact_index(&from).is_none() {
            let mut contact = Contact::new(from);
            if let Some(last) = request.messages.last() {
                contact.note_received(None, last.sequence);
                // Remember what their client can do, so a file or receipt
                // can go to them at once rather than waiting for their
                // next message.
                contact.caps = last.caps.clone();
            }
            self.contacts.push(contact);
            self.persist_contacts();
        }
        let count = request.messages.len();
        for held in request.messages {
            // A file they sent while a stranger can be fetched now.
            let (text, pending) = match held.file {
                Some(info) => (
                    format!("[file] {} · /get to fetch", info.label()),
                    Some(info),
                ),
                None => (held.text, None),
            };
            self.record(
                from,
                ChatLine {
                    delivered: true,
                    pending,
                    ..ChatLine::new(held.id, Direction::Received, held.timestamp_ms, text)
                },
            );
        }
        (from, count)
    }

    /// `/block`: never. Bare, it means the open chat, request or
    /// invitation's inviter; with an argument, a waiting entry's number, a
    /// person by alias, id or id prefix, or any id at all.
    fn cmd_block(&mut self, args: &[&str]) {
        // A block reaches every device of this identity and takes the
        // person out of every group shared with them.
        if !self.typed_it_themselves("blocking someone") {
            return;
        }
        let id = match args.first() {
            None => match self.selected_pane() {
                Pane::Request(from) => from,
                Pane::Thread(id) => id,
                Pane::Invitation(_) => {
                    let Some(held) = self.selected_invitation() else {
                        return;
                    };
                    held.from
                }
                _ => {
                    self.toast("Open a chat or a request first, or /block <number, alias or id>.");
                    return;
                }
            },
            Some(arg) => {
                let numbered = arg.parse::<u32>().is_ok() || arg.starts_with(['g', 'G']);
                let waiting = if numbered {
                    Some(self.resolve_waiting(arg))
                } else {
                    None
                };
                match waiting {
                    Some(Ok(Pane::Request(from))) => from,
                    Some(Ok(Pane::Invitation(group))) => {
                        match self.invitations().into_iter().find(|h| h.group == group) {
                            Some(held) => held.from,
                            None => return,
                        }
                    }
                    Some(Ok(_)) => return,
                    Some(Err(why)) => {
                        self.toast(why);
                        return;
                    }
                    None => match self
                        .resolve_person(arg, People::Both)
                        .or_else(|why| arg.parse::<UserId>().map_err(|_| why))
                    {
                        Ok(id) => id,
                        Err(why) => {
                            self.toast(why);
                            return;
                        }
                    },
                }
            }
        };
        self.block(id);
    }

    /// Drop everything of `id`'s from now on: their request and
    /// invitations go, they stop being a contact, and their messages are
    /// dropped on arrival. Nothing is sent to them.
    fn block(&mut self, id: UserId) {
        if let Some(index) = self.requests.iter().position(|r| r.from == id) {
            self.requests.remove(index);
            self.persist_requests();
        }
        for held in self.invitations() {
            if held.from == id {
                let _ = self.groups.decline_welcome(&held.group);
            }
        }
        self.forget_declined(&id);
        if let Some(index) = self.contact_index(&id) {
            self.contacts.remove(index);
            self.threads.remove(&id);
            self.unread.remove(&id);
            self.persist_contacts();
        }
        if !self.blocked.contains(&id) {
            self.blocked.push(id);
            self.persist_blocked();
        }
        self.client.forget_sessions(&id);
        // The addresses this device gave them are deleted on the relay,
        // so what they send there is refused rather than read.
        self.client.drop_addresses_for(&id);
        self.sync_contact(silver_protocol::device::ContactAction::Block { user: id });
        self.refresh_group_list();
        self.number_waiting();
        self.select(0);
        self.system(
            Level::Info,
            format!("Blocked {id}. Their messages are dropped; /unblock {id} undoes this."),
        );
    }

    /// `/unblock <who>`: a blocked id, whole or by a prefix one of them has.
    fn cmd_unblock(&mut self, args: &[&str]) {
        let Some(who) = args.first().map(|a| a.trim()).filter(|a| !a.is_empty()) else {
            self.toast("Usage: /unblock <id, or enough of it>; /blocked lists them");
            return;
        };
        let matches: Vec<UserId> = self
            .blocked
            .iter()
            .copied()
            .filter(|b| b.to_string().starts_with(who))
            .collect();
        let id = match matches.as_slice() {
            [one] => *one,
            [] => {
                self.toast("No blocked id starts like that; /blocked lists them.");
                return;
            }
            several => {
                self.toast(format!(
                    "{} blocked ids start like that; say more of it.",
                    several.len()
                ));
                return;
            }
        };
        self.blocked.retain(|b| *b != id);
        self.persist_blocked();
        self.sync_contact(silver_protocol::device::ContactAction::Unblock { user: id });
        self.system(Level::Info, format!("Unblocked {id}."));
    }

    fn cmd_blocked(&mut self) {
        if self.blocked.is_empty() {
            self.system(Level::Info, "No blocked ids.");
        } else {
            for id in self.blocked.clone() {
                self.system(Level::Info, format!("Blocked: {id}"));
            }
        }
        self.select(0);
    }

    /// Save the requests and renumber what waits; a selection past the end
    /// of the shortened list is pulled back onto it, and the caller says
    /// which pane opens.
    fn persist_requests(&mut self) {
        self.save_requests();
        self.number_waiting();
        self.selected = self.selected.min(self.pane_count() - 1);
    }

    fn save_requests(&mut self) {
        if let Err(e) = self.store.save_requests(&self.requests) {
            self.toast(format!("Could not save requests: {e}"));
        }
    }

    fn persist_blocked(&mut self) {
        if let Err(e) = self.store.save_blocked(&self.blocked) {
            self.toast(format!("Could not save the blocked list: {e}"));
        }
    }

    /// Append a line to a thread and to the on-disk history.
    fn record(&mut self, peer: UserId, line: ChatLine) {
        let entry = HistoryEntry {
            file: line.pending.clone(),
            note: line.note,
            reply_to: line.reply_to.clone(),
            expire_after_s: line.expire_after_s,
            ..HistoryEntry::new(
                line.id.clone(),
                line.direction,
                line.timestamp_ms,
                line.text.clone(),
            )
        };
        if let Err(e) = self.store.append_history(&peer, &entry) {
            self.toast(format!("Could not save history: {e}"));
        }
        if line.expire_after_s > 0 {
            self.expiry_dirty = true;
        }
        self.say_line(&Conversation::Contact(peer), &line);
        self.known_ids.insert(line.id.clone());
        self.threads.entry(peer).or_default().push(line);
        self.trim_window(&Conversation::Contact(peer));
    }
}

/// Drive a transfer while showing its progress as "`label`: N%" toasts. The
/// transfer's outcome is returned only once the reports made before it were
/// shown, so a stale percentage never lands on top of the final word.
async fn with_progress<T>(
    tx: &mpsc::Sender<Internal>,
    mut reports: mpsc::Receiver<Progress>,
    label: &str,
    work: impl Future<Output = T>,
) -> T {
    let mut work = std::pin::pin!(work);
    let mut open = true;
    loop {
        tokio::select! {
            result = &mut work => return result,
            report = reports.recv(), if open => match report {
                Some(p) => {
                    let percent = p.done * 100 / p.total.max(1);
                    let _ = tx
                        .send(Internal::Progress {
                            text: format!("{label}: {percent}%"),
                        })
                        .await;
                }
                None => open = false,
            },
        }
    }
}

/// The first bytes of a log hash, for telling heads apart by eye.
/// The `/whois` line on whether, when and how a contact was verified.
fn verified_line(contact: &silver_client::Contact) -> String {
    use silver_client::VerifiedHow;
    if contact.verified {
        let when = contact
            .verified_at_ms
            .map(|at| format!(" on {}", crate::ui::day(at)))
            .unwrap_or_default();
        return match contact.verified_how {
            Some(VerifiedHow::Synced) => {
                format!("verified: yes{when}, as one of your other devices said")
            }
            Some(VerifiedHow::Code) => {
                format!("verified: yes{when}, by a pairing code read in person or on a call")
            }
            _ => format!("verified: yes{when}, by comparing safety numbers"),
        };
    }
    match contact.key_changed_at_ms {
        Some(changed) => format!(
            "verified: no, cleared when their encryption key changed on {}; ask them whether they ran /rekey, then /verify ok",
            crate::ui::day(changed)
        ),
        None => "verified: no (/verify shows the safety number to compare)".to_owned(),
    }
}

fn short_hash(hash: &[u8; 32]) -> String {
    hash[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Crossterm's reader blocks, so it gets a thread of its own.
///
/// Each event is stamped here, as it is read, with the time and with
/// which read brought it ([`typing::Arrival`]): the paste guard judges a
/// line by how its keys arrived, and nothing the app does afterwards —
/// a slow frame, a busy turn — may change that. The channel is unbounded
/// for the same reason: a thread blocked on a full channel would leave
/// typed keys piling up in the terminal, to be read later in one go and
/// look pasted.
fn spawn_input_thread() -> mpsc::UnboundedReceiver<(Event, typing::Arrival)> {
    let (tx, rx) = mpsc::unbounded_channel();
    std::thread::spawn(move || {
        let mut burst = 0u64;
        loop {
            // Nothing waiting: the next event needs the terminal to
            // write again, so it starts a new read.
            if !event::poll(Duration::ZERO).unwrap_or(false) {
                burst += 1;
            }
            let Ok(ev) = event::read() else {
                break;
            };
            let arrival = typing::Arrival {
                at: Instant::now(),
                burst,
            };
            if tx.send((ev, arrival)).is_err() {
                break;
            }
        }
    });
    rx
}

#[cfg(test)]
mod tests {
    use super::*;
    use silver_client::{Client, ConnectOptions, Contact, Store};
    use silver_protocol::Identity;
    use std::sync::Arc;

    /// An app over a fresh store, with a client that never reaches a relay.
    fn app() -> (App, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (identity, _) = store.load_or_create_identity().unwrap();
        let url = "ws://127.0.0.1:1/ws".to_owned();
        let (client, _events) =
            Client::spawn(url.clone(), Arc::new(identity), ConnectOptions::default()).unwrap();
        let app = App::new(
            store,
            client,
            url,
            false,
            1,
            crate::glyphs::UNICODE,
            crate::theme::Theme::dark(),
            AtRest::Passphrase,
        )
        .unwrap();
        (app, dir)
    }

    /// An update made ready in the background waits for `/update`, which
    /// ends the session with it to put in place; a failure says why and
    /// leaves the next `/update` free to try again.
    #[tokio::test]
    async fn an_update_ready_in_the_background_is_put_in_place_by_update() {
        let (mut app, dir) = app();
        let staged = crate::update::Staged {
            version: "9.9.9".into(),
            path: dir.path().join("update/download"),
        };
        app.update = UpdateState::Busy;
        app.handle_internal(Internal::UpdatePrepared(Ok(staged.clone())));
        assert_eq!(app.update, UpdateState::Ready(staged));
        assert!(
            !app.restart_requested,
            "nothing restarts until it is asked for"
        );
        app.cmd_update();
        assert!(app.restart_requested);

        let (mut failed, _dir) = super::tests::app();
        failed.update = UpdateState::Busy;
        failed.handle_internal(Internal::UpdatePrepared(Err("no network".into())));
        assert_eq!(failed.update, UpdateState::Idle);
        failed.handle_internal(Internal::UpdateChecked(Ok(None)));
        assert_eq!(failed.update, UpdateState::Idle);
        assert!(!failed.restart_requested);
    }

    fn message_from(
        id: &str,
        from: &Identity,
        to: UserId,
        content: silver_protocol::Content,
    ) -> Message {
        Message {
            id: id.to_owned(),
            from: from.user_id(),
            to,
            sent_at_ms: 1,
            sequence: silver_protocol::Sequence::default(),
            content,
            forward_secret: true,
            signed: false,
            caps: vec![capability::COVER.to_owned()],
            head: None,
            device: None,
        }
    }

    #[tokio::test]
    async fn cover_is_off_by_default_and_the_setting_is_advertised_and_kept() {
        let (mut app, _dir) = app();
        assert!(!app.cover);
        assert!(!app.client.capabilities().contains(&capability::COVER));
        app.cmd_cover(&["on"]);
        assert!(app.cover);
        assert!(app.client.capabilities().contains(&capability::COVER));
        assert!(app.store.load_config().unwrap().cover);
        app.cmd_cover(&["off"]);
        assert!(!app.cover);
        assert!(!app.client.capabilities().contains(&capability::COVER));
        assert!(!app.store.load_config().unwrap().cover);
    }

    #[tokio::test]
    async fn a_cover_message_leaves_no_trace_and_keeps_its_sender_covered() {
        let (mut app, _dir) = app();
        let me = app.me;
        let peer = Identity::generate();
        let mut contact = Contact::new(peer.user_id());
        contact.bundle = Some(peer.key_bundle());
        app.contacts.push(contact);

        // With cover off, a cover message is discarded and nobody is covered.
        let message = message_from(
            "c1",
            &peer,
            me,
            silver_protocol::Content::Cover { pad: "x".into() },
        );
        let id = message.id.clone();
        app.handle_client_event(ClientEvent::Message(Box::new(message)));
        assert!(
            app.threads
                .get(&peer.user_id())
                .is_none_or(|t| t.is_empty())
        );
        assert!(app.unread.get(&peer.user_id()).is_none_or(|u| u.is_empty()));
        assert!(app.receipts.is_empty(), "no receipt for cover");
        assert!(app.known_ids.contains(&id));
        assert!(app.cover_schedule.is_empty());

        // With cover on, hearing from a contact who advertises it starts
        // covering them; a real message counts the same, and is shown.
        app.cmd_cover(&["on"]);
        let message = message_from(
            "c2",
            &peer,
            me,
            silver_protocol::Content::Cover { pad: "y".into() },
        );
        app.handle_client_event(ClientEvent::Message(Box::new(message)));
        assert_eq!(app.cover_schedule.len(), 1);
        assert!(
            app.threads
                .get(&peer.user_id())
                .is_none_or(|t| t.is_empty())
        );
        let message = message_from("t1", &peer, me, silver_protocol::Content::text("hello"));
        app.handle_client_event(ClientEvent::Message(Box::new(message)));
        assert_eq!(app.threads[&peer.user_id()].len(), 1);
        assert_eq!(app.cover_schedule.len(), 1);

        // A contact who does not advertise cover is never covered.
        let other = Identity::generate();
        app.contacts.push(Contact::new(other.user_id()));
        let mut message = message_from("t2", &other, me, silver_protocol::Content::text("hi"));
        message.caps = Vec::new();
        app.handle_client_event(ClientEvent::Message(Box::new(message)));
        assert_eq!(app.cover_schedule.len(), 1);

        // Turning cover off stops it at once.
        app.cmd_cover(&["off"]);
        assert!(app.cover_schedule.is_empty());
    }

    #[tokio::test]
    async fn a_revoked_contact_never_hands_over() {
        let (mut app, _dir) = app();
        let old = Identity::generate();
        let new = Identity::generate();
        app.contacts.push(Contact::new(old.user_id()));

        // The order one lookup delivers them in: the revocation, then the
        // succession. The succession must not lift the revoked mark.
        app.handle_client_event(ClientEvent::PeerRevoked {
            revocation: old.revocation(1),
        });
        assert!(app.contacts[0].revoked);
        app.handle_client_event(ClientEvent::PeerSucceeded {
            succession: old.succeed_to(&new, 2),
        });
        assert_eq!(
            app.contacts[0].user_id,
            old.user_id(),
            "still the revoked key, not the would-be successor"
        );
        assert!(app.contacts[0].revoked);
        assert!(app.contact_index(&new.user_id()).is_none());
        // Once revoked, it stays so.
        app.handle_client_event(ClientEvent::PeerRevoked {
            revocation: old.revocation(3),
        });
        assert!(app.contacts[0].revoked);
    }

    #[tokio::test]
    async fn a_live_contact_is_re_pinned_by_a_succession() {
        let (mut app, _dir) = app();
        let old = Identity::generate();
        let new = Identity::generate();
        let mut contact = Contact::new(old.user_id());
        contact.verified = true;
        contact.sent_seq = 5;
        contact.bundle = Some(old.key_bundle());
        app.contacts.push(contact);
        app.threads
            .entry(old.user_id())
            .or_default()
            .push(ChatLine {
                delivered: true,
                ..ChatLine::new("1", Direction::Sent, 1, "before")
            });

        app.handle_client_event(ClientEvent::PeerSucceeded {
            succession: old.succeed_to(&new, 1),
        });
        let contact = &app.contacts[0];
        assert_eq!(contact.user_id, new.user_id());
        assert!(!contact.verified, "the safety number changed");
        assert!(!contact.revoked);
        assert!(contact.bundle.is_none(), "re-pinned on the next lookup");
        assert_eq!(contact.sent_seq, 0);
        assert_eq!(
            app.threads.get(&new.user_id()).map(Vec::len),
            Some(1),
            "the conversation moved with the contact"
        );
        assert!(!app.threads.contains_key(&old.user_id()));

        // A later revocation of the old key names nobody still pinned.
        app.handle_client_event(ClientEvent::PeerRevoked {
            revocation: old.revocation(2),
        });
        assert!(!app.contacts[0].revoked);
        // Statements about strangers are ignored, not added.
        let stranger = Identity::generate();
        app.handle_client_event(ClientEvent::PeerRevoked {
            revocation: stranger.revocation(3),
        });
        app.handle_client_event(ClientEvent::PeerSucceeded {
            succession: stranger.succeed_to(&Identity::generate(), 4),
        });
        assert_eq!(app.contacts.len(), 1);
    }

    /// A pairing code that matched: `/pair yes` adds the person under
    /// the name they suggested and marks them verified by the code once
    /// their key is in; `/pair no` adds nobody; a stale answer does
    /// nothing.
    #[tokio::test]
    async fn a_matched_pairing_code_adds_the_person_verified_on_yes() {
        use silver_client::pairing::PairEvent;
        use silver_protocol::pairing::Offer;
        let (mut app, _dir) = app();
        let app_relay = || "ws://relay.test/ws".to_owned();
        let offer = |who: &Identity, name: &str| {
            PairEvent::Offer(Box::new(Offer::new(
                who.user_id(),
                app_relay(),
                Some(name.to_owned()),
            )))
        };
        app.relay_url = app_relay();

        let bob = Identity::generate();
        app.handle_internal(Internal::Pair(offer(&bob, "Bob\u{202e}")));
        assert!(
            app.system
                .iter()
                .any(|l| l.text.contains("The code matched"))
        );
        app.cmd_pair(&["yes"]);
        assert!(app.pairing.is_none());
        app.handle_internal(Internal::LookupDone {
            user_id: bob.user_id(),
            alias: Some("Bob".into()),
            result: Ok(Some(bob.key_bundle())),
            mark: Some(silver_client::VerifiedHow::Code),
        });
        let i = app.contact_index(&bob.user_id()).expect("added");
        assert!(app.contacts[i].verified);
        assert_eq!(
            app.contacts[i].verified_how,
            Some(silver_client::VerifiedHow::Code)
        );
        assert!(verified_line(&app.contacts[i]).contains("pairing code"));

        let carol = Identity::generate();
        app.handle_internal(Internal::Pair(offer(&carol, "Carol")));
        app.cmd_pair(&["no"]);
        assert!(app.pairing.is_none());
        assert!(app.contact_index(&carol.user_id()).is_none());
        app.cmd_pair(&["yes"]);
        assert!(app.contact_index(&carol.user_id()).is_none());

        // Offering one's own account back is refused outright.
        let me = app.account;
        app.handle_internal(Internal::Pair(PairEvent::Offer(Box::new(Offer::new(
            me,
            app_relay(),
            None,
        )))));
        assert!(app.pairing.is_none());
    }

    /// A key change clears the mark but leaves the safety number as it
    /// was, so `/verify` then says to ask the person, not to compare the
    /// same number again; `/whois` says when and how.
    #[tokio::test]
    async fn after_a_key_change_verify_says_to_ask_not_to_compare() {
        let (mut app, _dir) = app();
        let peer = Identity::generate();
        let mut contact = Contact::new(peer.user_id());
        contact.bundle = Some(peer.key_bundle());
        app.contacts.push(contact);
        app.threads.entry(peer.user_id()).or_default();
        app.contacts[0].set_verified(true);
        assert_eq!(
            app.contacts[0].verified_how,
            Some(silver_client::VerifiedHow::Number)
        );
        assert!(verified_line(&app.contacts[0]).contains("by comparing safety numbers"));

        app.note_key_change(0, Identity::generate().key_bundle());
        let contact = &app.contacts[0];
        assert!(!contact.verified);
        assert!(contact.key_changed_at_ms.is_some());
        assert!(
            contact.verified_at_ms.is_some(),
            "when it was compared stays"
        );
        assert!(verified_line(contact).contains("ask them whether they ran /rekey"));
        let warning = &app.system.last().unwrap().text;
        assert!(warning.contains("has not changed"), "{warning}");

        app.select(1);
        let before = app.system.len();
        app.cmd_verify(&[]);
        let said: Vec<&str> = app.system[before..]
            .iter()
            .map(|l| l.text.as_str())
            .collect();
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(said[0].contains("Ask them, by voice or in person"));

        // Set again, the change is answered and the number is shown again.
        app.contacts[0].set_verified(true);
        assert!(app.contacts[0].key_changed_at_ms.is_none());
        app.select(1);
        let before = app.system.len();
        app.cmd_verify(&[]);
        let rows = |n: &str| {
            app.system[before..]
                .iter()
                .any(|l| l.text.trim_start().starts_with(&format!("{n}.  ")))
        };
        assert!(rows("1") && rows("2") && rows("3"));

        // A succession is a new identity: nothing compared before counts.
        let new = Identity::generate();
        app.handle_client_event(ClientEvent::PeerSucceeded {
            succession: peer.succeed_to(&new, 1),
        });
        let contact = &app.contacts[0];
        assert!(contact.verified_at_ms.is_none() && contact.verified_how.is_none());
    }

    /// The first message to someone not verified says once how to check
    /// them, and never again.
    #[tokio::test]
    async fn the_first_message_to_an_unverified_contact_hints_once() {
        let (mut app, _dir) = app();
        let peer = Identity::generate();
        let mut contact = Contact::new(peer.user_id());
        contact.bundle = Some(peer.key_bundle());
        app.contacts.push(contact);
        app.threads.entry(peer.user_id()).or_default();
        app.select(1);
        let hints = |app: &App| {
            app.system
                .iter()
                .filter(|l| l.text.contains("is not verified yet"))
                .count()
        };
        app.send_message("hello".into());
        assert_eq!(hints(&app), 1);
        app.send_message("again".into());
        assert_eq!(hints(&app), 1, "once");
        assert!(app.store.load_contacts().unwrap()[0].verify_hint_shown);
    }

    /// `/backup setup` shows the words once, writes a backup that opens
    /// with them, and keeps the plan; the next one waits for its day.
    #[tokio::test(flavor = "multi_thread")]
    async fn backup_setup_writes_one_that_opens_with_the_words_shown() {
        let (mut app, dir) = app();
        let mut internal = app.internal_rx.take().unwrap();
        let folder = dir.path().parent().unwrap().join(format!(
            "backups-{}",
            dir.path().file_name().unwrap().to_string_lossy()
        ));
        let folder_text = folder.to_string_lossy().into_owned();
        app.cmd_backup(&["setup", &folder_text, "weekly"]);
        let words = app
            .system
            .iter()
            .find(|l| l.level == Level::Code)
            .map(|l| l.text.trim().to_owned())
            .expect("the words are shown");
        assert_eq!(words.split(' ').count(), 12);
        // Stretched, then written: two answers from the background.
        for _ in 0..2 {
            let ev = tokio::time::timeout(Duration::from_secs(120), internal.recv())
                .await
                .unwrap()
                .unwrap();
            app.handle_internal(ev);
        }
        let config = app.store.load_config().unwrap();
        let plan = config.backup.as_ref().expect("the plan is kept");
        assert_eq!(plan.every, silver_client::backup::Every::Week);
        let written = config.last_backup_path.clone().unwrap();
        assert!(written.starts_with(&folder));
        let payload = silver_client::read_backup(&written, &words).unwrap();
        assert_eq!(
            Identity::from_secrets(&payload.identity).user_id(),
            app.account
        );
        assert!(
            !plan.due(config.last_backup_ms, now_ms()),
            "not again today"
        );
        // Off: kept, but nothing is due.
        app.cmd_backup(&["off"]);
        let config = app.store.load_config().unwrap();
        assert!(!config.backup.unwrap().due(None, now_ms()));
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn no_identity_change_is_taken_after_a_rotation_until_restart() {
        let (mut app, _dir) = app();
        let before = app.system.len();
        app.rotated = true;
        app.cmd_revoke(&["confirm"]);
        app.cmd_rotate(&["confirm"]);
        // Both refused with an explanation, and the stored identity is the
        // one the rotation left, untouched.
        assert_eq!(app.system.len(), before + 2);
        assert!(app.store.revocation().unwrap().is_none());
    }

    // --- groups ------------------------------------------------------------------

    use super::groups::Purpose;
    use silver_client::SequencerAnswer;
    use silver_client::groups::{Groups, Outgoing};
    use silver_protocol::envelope::{Body, Envelope, open_bytes};
    use silver_protocol::group::GroupId;

    /// Another member's client: an engine over a fresh identity.
    #[tokio::test]
    async fn people_are_named_by_alias_id_or_prefix() {
        let (mut app, _dir) = app();
        let nima = Identity::generate().user_id();
        let nimrod = Identity::generate().user_id();
        let mut contact = Contact::new(nima);
        contact.alias = Some("nima".into());
        app.contacts.push(contact);
        let mut contact = Contact::new(nimrod);
        contact.alias = Some("Nimrod".into());
        app.contacts.push(contact);

        assert_eq!(app.resolve_person("NIMA", People::Contacts), Ok(nima));
        assert_eq!(app.resolve_person("nimrod", People::Both), Ok(nimrod));
        assert_eq!(
            app.resolve_person(&nima.to_string(), People::Contacts),
            Ok(nima)
        );
        let most_of_it: String = nima.to_string().chars().take(40).collect();
        assert_eq!(app.resolve_person(&most_of_it, People::Contacts), Ok(nima));
        assert!(app.resolve_person("nobody", People::Both).is_err());
        assert!(app.resolve_person("  ", People::Both).is_err());

        // A stranger who wrote is a person among Both, not among Contacts.
        let stranger = Identity::generate().user_id();
        app.requests.push(ContactRequest {
            from: stranger,
            first_seen_ms: 1,
            messages: Vec::new(),
        });
        assert!(
            app.resolve_person(&stranger.to_string(), People::Contacts)
                .is_err()
        );
        assert_eq!(
            app.resolve_person(&stranger.to_string(), People::Both),
            Ok(stranger)
        );

        // Tab offers aliases, and for a chat the group names and panes too.
        assert_eq!(app.name_candidates("NI", false), vec!["nima", "Nimrod"]);
        assert!(app.name_candidates("", true).contains(&"system".to_owned()));
        assert!(
            app.name_candidates("req", true)
                .contains(&"requests".to_owned())
        );
        assert!(app.name_candidates("zz", true).is_empty());
    }

    #[tokio::test]
    async fn waiting_entries_keep_their_numbers_and_decline_is_remembered() {
        let (mut app, _dir) = app();
        let first = Identity::generate().user_id();
        let second = Identity::generate().user_id();
        let third = Identity::generate().user_id();
        let request = |from, at| ContactRequest {
            from,
            first_seen_ms: at,
            messages: Vec::new(),
        };
        app.requests.push(request(first, 10));
        app.number_waiting();
        app.requests.push(request(second, 20));
        app.number_waiting();
        assert_eq!(app.number_of(Pane::Request(first)), Some(1));
        assert_eq!(app.number_of(Pane::Request(second)), Some(2));
        assert_eq!(
            app.panes(),
            vec![Pane::System, Pane::Request(first), Pane::Request(second)]
        );

        // Handled, a number is not given again: the next entry is 3.
        app.requests.remove(0);
        app.number_waiting();
        app.requests.push(request(third, 30));
        app.number_waiting();
        assert_eq!(app.number_of(Pane::Request(third)), Some(3));
        assert_eq!(app.resolve_waiting("2"), Ok(Pane::Request(second)));
        assert!(app.resolve_waiting("1").is_err(), "1 was handled");
        assert!(
            app.resolve_waiting("g2").is_err(),
            "g names an invitation only"
        );
        let prefix: String = second.to_string().chars().take(12).collect();
        assert_eq!(app.resolve_waiting(&prefix), Ok(Pane::Request(second)));
        assert!(app.resolve_waiting("nothing").is_err());

        // The open entry is what a bare command means; declined, it goes,
        // the stranger is remembered as told not now, and System opens.
        assert!(app.select_pane(Pane::Request(third)));
        assert_eq!(app.selected_pane(), Pane::Request(third));
        assert_eq!(app.waiting_here(), Some(Pane::Request(third)));
        app.cmd_decline(&[]);
        assert!(app.requests.iter().all(|r| r.from != third));
        assert!(app.is_declined(&third));
        assert_eq!(app.selected_pane(), Pane::System);
        assert!(
            app.store
                .load_declined()
                .unwrap()
                .iter()
                .any(|d| d.user == third),
            "remembered on disk"
        );
        app.forget_declined(&third);
        assert!(!app.is_declined(&third));
        assert!(app.store.load_declined().unwrap().is_empty());

        // Accepted from its entry, a request becomes the open chat.
        assert!(app.select_pane(Pane::Request(second)));
        app.cmd_accept(&[]);
        assert_eq!(app.selected_pane(), Pane::Thread(second));
        assert!(app.contacts.iter().any(|c| c.user_id == second));
        assert!(app.waiting().is_empty());
    }

    #[tokio::test]
    async fn the_only_request_is_accepted_bare_and_what_it_held_is_reported_read() {
        let (mut app, _dir) = app();
        app.read_receipts = true;
        let from = Identity::generate().user_id();
        app.requests.push(ContactRequest {
            from,
            first_seen_ms: 10,
            messages: vec![HeldMessage {
                id: "m1".to_owned(),
                timestamp_ms: 10,
                text: "hello".to_owned(),
                sequence: Default::default(),
                file: None,
                caps: vec![capability::RECEIPTS.to_owned()],
            }],
        });
        app.number_waiting();
        // From System, with nothing open: the one waiting is the one meant.
        assert_eq!(app.selected_pane(), Pane::System);
        app.cmd_accept(&[]);
        assert_eq!(app.selected_pane(), Pane::Thread(from));
        assert!(app.unread.get(&from).is_none_or(|ids| ids.is_empty()));
        assert!(!app.receipts.is_empty(), "a read receipt is queued");

        // With two waiting, a bare /accept still needs one open or named.
        let (a, b) = (
            Identity::generate().user_id(),
            Identity::generate().user_id(),
        );
        for (who, at) in [(a, 20), (b, 30)] {
            app.requests.push(ContactRequest {
                from: who,
                first_seen_ms: at,
                messages: Vec::new(),
            });
        }
        app.number_waiting();
        app.select(0);
        app.cmd_accept(&[]);
        assert_eq!(app.requests.len(), 2);
    }

    #[tokio::test]
    async fn a_command_answering_in_system_leaves_the_way_back_to_its_chat() {
        let (mut app, _dir) = app();
        let bob = Identity::generate().user_id();
        app.contacts.push(Contact::new(bob));
        assert!(app.select_pane(Pane::Thread(bob)));

        app.run_command("whois");
        assert_eq!(app.selected_pane(), Pane::System);
        assert!(app.toast.as_ref().unwrap().0.starts_with("Esc returns to"));
        // A command about the chat's person goes back to that chat ...
        app.run_command("session");
        assert_eq!(app.came_from, Some(Pane::Thread(bob)));
        // ... and text typed in System is kept, not sent nowhere.
        app.input = "hi bob".to_owned();
        app.submit();
        assert_eq!(app.input, "hi bob");
        // Esc goes back, with it, ready to send there.
        app.handle_key(KeyEvent::from(KeyCode::Esc));
        assert_eq!(app.selected_pane(), Pane::Thread(bob));
        assert_eq!(app.input, "hi bob");
        assert_eq!(app.came_from, None);
    }

    #[tokio::test]
    async fn an_outage_is_one_line_in_words_and_its_end_another() {
        let (mut app, _dir) = app();
        let before = app.system.len();
        let down = |reason: &str, s| ClientEvent::Disconnected {
            reason: reason.to_owned(),
            retry_in: Duration::from_secs(s),
        };
        app.handle_client_event(down("IO error: Connection refused (os error 111)", 1));
        app.handle_client_event(down(
            "websocket error: WebSocket protocol error: Connection reset without closing handshake",
            2,
        ));
        app.handle_client_event(down("IO error: Connection refused (os error 111)", 4));
        assert_eq!(app.system.len(), before + 1, "one line, updated");
        let line = &app.system.last().unwrap().text;
        assert!(line.contains("nothing answers at its address"), "{line}");
        assert!(line.contains("try 3"), "{line}");
        assert!(!line.contains("os error"), "{line}");

        // Something else said in between: the next retry starts a new line.
        app.system(Level::Info, "something else");
        app.handle_client_event(down("certificate expired", 8));
        assert_eq!(app.system.len(), before + 3);
        assert!(
            app.system
                .last()
                .unwrap()
                .text
                .contains("certificate expired")
        );

        app.handle_client_event(ClientEvent::Connected {
            relay_url: "ws://relay".to_owned(),
        });
        assert!(
            app.system
                .last()
                .unwrap()
                .text
                .starts_with("Reached the relay again after")
        );
        assert!(app.outage.is_none());
    }

    #[tokio::test]
    async fn a_typed_line_stays_with_its_chat() {
        let (mut app, _dir) = app();
        let bob = Identity::generate().user_id();
        let carol = Identity::generate().user_id();
        app.contacts.push(Contact::new(bob));
        app.contacts.push(Contact::new(carol));

        assert!(app.select_pane(Pane::Thread(bob)));
        app.input = "for bob".to_owned();
        app.cursor = 3;
        assert!(app.select_pane(Pane::Thread(carol)));
        assert!(app.input.is_empty(), "bob's line does not follow to carol");
        assert!(app.has_draft(Pane::Thread(bob)));
        app.input = "for carol".to_owned();
        assert!(app.select_pane(Pane::Thread(bob)));
        assert_eq!((app.input.as_str(), app.cursor), ("for bob", 3));
        assert!(app.has_draft(Pane::Thread(carol)));
        assert!(!app.has_draft(Pane::Thread(bob)), "open, it is the input");

        // Typed in System, a line goes along into a chat without one ...
        app.submit(); // sent to bob, or queued: either way gone from the input
        assert!(app.select_pane(Pane::System));
        app.input = "meant for bob".to_owned();
        assert!(app.select_pane(Pane::Thread(bob)));
        assert_eq!(app.input, "meant for bob");
        // ... but not over one the chat already has.
        app.input.clear();
        assert!(app.select_pane(Pane::System));
        app.input = "stray".to_owned();
        assert!(app.select_pane(Pane::Thread(carol)));
        assert_eq!(app.input, "for carol");
        assert!(app.has_draft(Pane::System));
    }

    fn engine() -> (Arc<Identity>, Groups) {
        let identity = Arc::new(Identity::generate());
        (identity.clone(), Groups::ephemeral(identity))
    }

    /// Open an envelope another engine sealed to the app's user, as the
    /// connection task would, and hand its group body to the app.
    fn deliver(app: &mut App, envelope: &Envelope) {
        let identity = app.client.identity_arc();
        let opened = open_bytes(&identity, envelope).unwrap();
        let Body::Group(body) = Body::decode(&opened.body).unwrap() else {
            panic!("not a group body");
        };
        app.handle_client_event(ClientEvent::Group {
            from: opened.from,
            id: opened.id,
            body: Box::new(body),
        });
    }

    /// `admin` adds the app's user to `group` with the app's `n`th key
    /// package on deposit: the Welcome to send.
    fn add_me(app: &mut App, admin: &mut Groups, group: &GroupId, n: usize) -> Outgoing {
        let (packages, _) = app.groups.deposit(now_ms()).unwrap();
        let verified = admin
            .verify_key_package(&app.me, &packages[n].data, now_ms())
            .unwrap();
        admin.stage_add(group, &[verified]).unwrap();
        admin.commit_staged(group, now_ms()).unwrap()
    }

    fn text(s: &str) -> Content {
        Content::text(s)
    }

    fn group_texts(app: &App, group: &GroupId) -> Vec<String> {
        app.group_threads
            .get(group)
            .map(|lines| lines.iter().map(|l| l.text.clone()).collect())
            .unwrap_or_default()
    }

    #[tokio::test]
    async fn a_group_stands_on_the_sequencers_word_and_falls_without_it() {
        let (mut app, _dir) = app();
        assert_eq!(app.pane_count(), 1);
        let created = app.groups.create("team", now_ms()).unwrap();
        let group = created.group;
        app.refresh_group_list();
        assert_eq!(app.group_list, vec![group]);
        assert_eq!(app.pane_count(), 2);
        assert_eq!(
            app.selected_group(),
            None,
            "not opened before the relay agrees"
        );

        // The relay takes it: the pane opens.
        app.on_group_sequenced(
            group,
            Purpose::Create,
            Ok(SequencerAnswer::Stands(0)),
            false,
        );
        assert_eq!(app.selected_group(), Some(group));
        assert!(app.group_title(&group).contains("you are an admin"));
        assert!(
            app.system
                .iter()
                .any(|l| l.text.starts_with("Created team"))
        );

        // A rename the relay calls stale is discarded, and the name stays.
        app.groups.stage_rename(&group, "crew").unwrap();
        app.on_group_sequenced(
            group,
            Purpose::Rename("crew".into()),
            Ok(SequencerAnswer::Stale(3)),
            false,
        );
        assert!(!app.groups.has_staged(&group));
        assert_eq!(app.group_name(&group), "team");
        assert!(
            app.toast
                .as_ref()
                .is_some_and(|(t, _)| t.contains("did not go through"))
        );

        // One that stands is merged and noted in the group.
        app.groups.stage_rename(&group, "crew").unwrap();
        app.on_group_sequenced(
            group,
            Purpose::Rename("crew".into()),
            Ok(SequencerAnswer::Stands(1)),
            false,
        );
        assert_eq!(app.group_name(&group), "crew");
        assert_eq!(
            group_texts(&app, &group),
            vec!["· you renamed the group to crew"]
        );
        assert_eq!(app.store.load_group_history(&group).unwrap().len(), 1);

        // A second group the relay refuses is dropped again.
        let other = app.groups.create("other", now_ms()).unwrap();
        app.refresh_group_list();
        assert_eq!(app.group_list.len(), 2);
        app.on_group_sequenced(
            other.group,
            Purpose::Create,
            Ok(SequencerAnswer::Exists(4)),
            false,
        );
        assert_eq!(app.group_list, vec![group]);
        assert!(app.groups.get(&other.group).is_none());
        assert_eq!(app.pane_count(), 2);
    }

    #[tokio::test]
    async fn a_mention_names_one_person_to_everyone_and_rings_through_a_mute() {
        let (mut app, _dir) = app();
        let (alice_id, mut alice) = engine();
        let alice_id = alice_id.user_id();
        let mut contact = Contact::new(alice_id);
        contact.alias = Some("Alice".to_owned());
        app.contacts.push(contact);
        let created = alice.create("team", now_ms()).unwrap();
        let group = created.group;
        let out = add_me(&mut app, &mut alice, &group, 0);
        deliver(&mut app, &out.envelopes[0]);
        assert_eq!(app.group_list, vec![group], "from a contact: taken");
        assert!(app.select_pane(Pane::Group(group)));

        // Typed with the name this side knows her by, sent with her id.
        let wire = app.encode_mentions(&group, "hi @alice! and @nobody, mail@example");
        assert_eq!(
            wire,
            format!("hi @{}! and @nobody, mail@example", alice_id.short())
        );
        assert_eq!(
            app.decode_mentions(&group, &wire),
            "hi @Alice! and @nobody, mail@example"
        );
        assert!(!app.mentions_me(&wire));
        assert!(app.mentions_me(&format!("@{} look", app.account.short())));
        assert_eq!(
            app.decode_mentions(&group, &format!("@{} look", app.account.short())),
            "@you look"
        );

        // Tab after @ completes a member, and only in a group's line.
        app.input = "hey @al".to_owned();
        app.cursor = app.input.chars().count();
        app.handle_key(KeyEvent::from(KeyCode::Tab));
        assert_eq!(app.input, "hey @Alice ");

        // Muted, the group stays quiet; for a while, it says until when.
        app.cmd_mute(&[]);
        assert!(app.is_muted(Pane::Group(group)));
        assert!(
            app.store
                .load_config()
                .unwrap()
                .muted
                .contains_key(&format!("g:{group}")),
            "kept in config.json"
        );
        app.cmd_mute(&["off"]);
        assert!(!app.is_muted(Pane::Group(group)));
        app.cmd_mute(&["8h"]);
        assert!(app.is_muted(Pane::Group(group)));
        app.muted.insert(format!("g:{group}"), Some(now_ms() - 1));
        assert!(!app.is_muted(Pane::Group(group)), "expired");
        assert_eq!(parse_span("30m"), Some(Duration::from_secs(1800)));
        assert_eq!(parse_span("0h"), None);
        assert_eq!(parse_span("5x"), None);
        assert_eq!(parse_span("h"), None);
    }

    #[tokio::test]
    async fn an_invitation_waits_for_a_stranger_and_is_taken_from_a_contact() {
        let (mut app, _dir) = app();
        let (alice_id, mut alice) = engine();
        let alice_id = alice_id.user_id();
        let created = alice.create("the papers", now_ms()).unwrap();
        let group = created.group;
        let out = add_me(&mut app, &mut alice, &group, 0);
        assert_eq!(out.envelopes.len(), 1, "a Welcome to us alone");
        deliver(&mut app, &out.envelopes[0]);

        // A stranger's Welcome waits in Requests; nothing of the group shows.
        assert!(app.group_list.is_empty());
        assert_eq!(app.invitations().len(), 1);
        assert!(app.has_waiting());
        assert_eq!(app.held_message_count(), 1);
        assert_eq!(app.pane_count(), 2);
        assert!(
            app.system
                .iter()
                .any(|l| l.text.contains("invites you to the group the papers"))
        );
        let out = alice
            .send(&group, text("before you said yes"), None, now_ms())
            .unwrap();
        deliver(&mut app, &out.envelopes[0]);
        assert!(group_texts(&app, &group).is_empty());

        // /accept g1 opens it, and what comes next shows with its writer.
        app.cmd_accept(&["g1"]);
        assert_eq!(app.group_list, vec![group]);
        assert!(app.invitations().is_empty());
        assert!(!app.has_waiting());
        assert_eq!(app.selected_group(), Some(group));
        assert!(
            group_texts(&app, &group)
                .iter()
                .any(|t| t.ends_with(" added you"))
        );
        let out = alice.send(&group, text("hello"), None, now_ms()).unwrap();
        deliver(&mut app, &out.envelopes[0]);
        let last = app.group_threads[&group].last().unwrap();
        assert_eq!(last.text, "hello");
        assert_eq!(last.direction, Direction::Received);
        assert_eq!(last.sender, Some(alice_id));
        assert!(
            app.group_unread.get(&group).is_none_or(|u| u.is_empty()),
            "read at once in the open, focused pane"
        );
        let history = app.store.load_group_history(&group).unwrap();
        assert_eq!(history.last().unwrap().from, Some(alice_id));
        // The same envelope again is not shown twice.
        deliver(&mut app, &out.envelopes[0]);
        assert_eq!(
            group_texts(&app, &group)
                .iter()
                .filter(|t| *t == "hello")
                .count(),
            1
        );

        // A second invitation gets the next number, not the first one
        // again: numbers hold still (docs/design/requests.md). Declined,
        // it goes without a trace, and the inviter is remembered as
        // told *not now*.
        let second = alice.create("another", now_ms()).unwrap();
        let out = add_me(&mut app, &mut alice, &second.group, 1);
        deliver(&mut app, &out.envelopes[0]);
        assert_eq!(app.invitations().len(), 1);
        assert_eq!(app.number_of(Pane::Invitation(second.group)), Some(2));
        app.cmd_decline(&["g1"]);
        assert_eq!(app.invitations().len(), 1, "g1 was taken; nothing is 1 now");
        app.cmd_decline(&["2"]);
        assert!(app.invitations().is_empty());
        assert!(app.groups.get(&second.group).is_none());
        assert_eq!(app.group_list, vec![group]);
        assert!(app.is_declined(&alice_id));

        // A contact's Welcome is taken at once, with a badge on the pane.
        let (bob_id, mut bob) = engine();
        app.contacts.push(Contact::new(bob_id.user_id()));
        let third = bob.create("bob's", now_ms()).unwrap();
        let out = add_me(&mut app, &mut bob, &third.group, 2);
        deliver(&mut app, &out.envelopes[0]);
        assert!(app.invitations().is_empty());
        assert!(app.group_list.contains(&third.group));
        assert!(
            app.group_unread
                .get(&third.group)
                .is_some_and(|u| !u.is_empty())
        );

        // A blocked sender's Welcome is declined without a word.
        let (eve_id, mut eve) = engine();
        app.blocked.push(eve_id.user_id());
        let fourth = eve.create("eve's", now_ms()).unwrap();
        let out = add_me(&mut app, &mut eve, &fourth.group, 3);
        let before = app.system.len();
        deliver(&mut app, &out.envelopes[0]);
        assert!(app.invitations().is_empty());
        assert!(app.groups.get(&fourth.group).is_none());
        assert_eq!(app.system.len(), before);
    }

    #[tokio::test]
    async fn a_group_message_is_marked_sent_once_every_member_has_it() {
        let (mut app, _dir) = app();
        let created = app.groups.create("team", now_ms()).unwrap();
        let group = created.group;
        app.refresh_group_list();
        app.on_group_sequenced(
            group,
            Purpose::Create,
            Ok(SequencerAnswer::Stands(0)),
            false,
        );

        // Two envelopes went out for one message; the relay took one so far.
        app.group_envelopes
            .insert("e1".into(), (group, "m1".into()));
        app.group_envelopes
            .insert("e2".into(), (group, "m1".into()));
        app.group_outstanding.insert("m1".into(), 2);
        app.on_group_sent(
            group,
            Some("m1".into()),
            Some("hello".into()),
            None,
            Ok(()),
            Vec::new(),
        );
        let line = app.group_line_mut(&group, "m1").unwrap();
        assert_eq!(line.direction, Direction::Sent);
        assert!(!line.delivered);
        assert!(app.on_group_envelope_done("e1", true));
        assert!(!app.group_line_mut(&group, "m1").unwrap().delivered);
        assert!(app.on_group_envelope_done("e2", true));
        assert!(app.group_line_mut(&group, "m1").unwrap().delivered);
        assert!(app.group_outstanding.is_empty());
        // An envelope of a one-to-one message is not ours to count.
        assert!(!app.on_group_envelope_done("elsewhere", true));

        // A message the relay refused is not shown as sent.
        app.on_group_sent(
            group,
            Some("m2".into()),
            Some("lost".into()),
            None,
            Err("gone".into()),
            Vec::new(),
        );
        assert!(app.group_line_mut(&group, "m2").is_none());
        assert!(
            app.system
                .last()
                .is_some_and(|l| l.text.contains("not sent"))
        );
    }

    /// A contact can make a group called what you call somebody else.
    /// `/go` with that name opens the person, a group whose name is only
    /// the start of a contact's is not taken for them, `/go group` names
    /// the group, the group's arrival is flagged once, and reader mode
    /// says it is a group wherever it names it.
    #[tokio::test]
    async fn a_group_named_like_a_contact_is_not_taken_for_them() {
        let (mut app, _dir) = app();
        let alice = Identity::generate();
        let mut contact = Contact::new(alice.user_id());
        contact.alias = Some("alice".into());
        app.contacts.push(contact);
        let impostor = app.groups.create("Alice", now_ms()).unwrap().group;
        app.groups.create("ali", now_ms()).unwrap();
        app.refresh_group_list();
        let flagged = |app: &App| {
            app.system
                .iter()
                .filter(|l| l.level == Level::Warn && l.text.contains("the contact alice"))
                .count()
        };
        app.check_group_names();
        assert_eq!(
            flagged(&app),
            1,
            "the group called alice, not the one called ali"
        );
        app.check_group_names();
        assert_eq!(flagged(&app), 1, "once, not every frame");

        app.cmd_go(&["alice"]);
        assert_eq!(app.selected_pane(), Pane::Thread(alice.user_id()));
        app.select(0);
        app.cmd_go(&["ali"]);
        assert_eq!(
            app.selected_pane(),
            Pane::System,
            "ambiguous, so nothing opens"
        );
        assert!(
            app.toast
                .as_ref()
                .is_some_and(|(t, _)| t.contains("/go group ali"))
        );
        app.cmd_go(&["group", "alice"]);
        assert_eq!(app.selected_pane(), Pane::Group(impostor));

        app.reader = true;
        assert_eq!(app.reader_prompt(), "group Alice> ");
    }

    /// A lookup's answer comes when the relay sends it. Waited for, the
    /// new chat opens; after the user has gone on to another, that one
    /// stays open, though the new contact now comes before it in the list.
    #[tokio::test]
    async fn a_late_add_does_not_take_the_open_chat() {
        let (mut app, _dir) = app();
        let created = app.groups.create("team", now_ms()).unwrap();
        app.refresh_group_list();
        let answer = |who: &Identity| Internal::LookupDone {
            user_id: who.user_id(),
            alias: None,
            result: Ok(Some(who.key_bundle())),
            mark: None,
        };

        let carol = Identity::generate();
        app.cmd_add(&[&carol.user_id().to_string()]);
        app.select_pane(Pane::Group(created.group));
        app.handle_internal(answer(&carol));
        assert_eq!(app.selected_pane(), Pane::Group(created.group));
        assert!(
            app.contact_index(&carol.user_id()).is_some(),
            "added all the same"
        );

        let dave = Identity::generate();
        app.cmd_add(&[&dave.user_id().to_string()]);
        app.handle_internal(answer(&dave));
        assert_eq!(app.selected_pane(), Pane::Thread(dave.user_id()));
    }

    #[tokio::test]
    async fn chats_are_reached_by_name_and_the_list_sized_by_command() {
        let (mut app, _dir) = app();
        let bob = Identity::generate();
        let bobby = Identity::generate();
        let mut contact = Contact::new(bob.user_id());
        contact.alias = Some("bob".into());
        app.contacts.push(contact);
        let mut contact = Contact::new(bobby.user_id());
        contact.alias = Some("bobby".into());
        app.contacts.push(contact);
        // A prefix that fits one, an exact name among longer ones, an
        // ambiguous one, and the panes by name.
        app.cmd_go(&["bobb"]);
        assert_eq!(app.selected, 2);
        app.cmd_go(&["BOB"]);
        assert_eq!(app.selected, 1, "an exact name wins over a longer one");
        app.cmd_go(&["b"]);
        assert_eq!(app.selected, 1, "an ambiguous prefix changes nothing");
        assert!(
            app.toast
                .as_ref()
                .unwrap()
                .0
                .contains("2 chats start with b")
        );
        app.cmd_go(&["sys"]);
        assert_eq!(app.selected, 0);
        app.cmd_go(&[&bobby.user_id().to_string()[..6]]);
        assert_eq!(app.selected, 2, "an id works too");
        app.cmd_go(&["nobody"]);
        assert!(
            app.toast
                .as_ref()
                .unwrap()
                .0
                .contains("No chat called nobody")
        );

        app.cmd_sidebar(&["40"]);
        assert_eq!(app.sidebar_width, 40);
        assert_eq!(app.store.load_config().unwrap().sidebar_width, 40);
        app.cmd_sidebar(&["999"]);
        assert_eq!(app.sidebar_width, 60, "clamped");
        app.cmd_sidebar(&["wide"]);
        assert!(app.toast.as_ref().unwrap().0.starts_with("Usage"));
        assert_eq!(app.sidebar_width, 60);
    }

    #[tokio::test]
    async fn a_parked_group_message_is_fetched_once_and_only_where_it_could_belong() {
        use silver_protocol::blob::{BlobKey, chunk_count};
        use silver_protocol::group::{BlobRef, GroupBody, GroupId, GroupKind};

        let (mut app, _dir) = app();
        let stranger = Identity::generate().user_id();
        let size = 40_000;
        let reference = BlobRef {
            blob: "00112233445566778899aabbccddeeff".into(),
            key: BlobKey::from_parts([1; 32], [2; 24]),
            chunks: chunk_count(size),
            size,
            sha256: [3; 32],
        };
        let group = GroupId::generate();
        let parked = |kind, n: u32| {
            (
                format!("m{n}"),
                Box::new(GroupBody::parked(group, kind, reference.clone())),
            )
        };

        // A group id is public, and an envelope naming one costs its
        // sender nothing: a handshake for a group this client is not in
        // is not worth a download.
        let (id, body) = parked(GroupKind::Handshake, 1);
        app.on_group_body(stranger, id, body);
        assert!(!app.fetched_blobs.contains(&reference.blob));

        // A Welcome is how a group first arrives, so that one is fetched
        // — once. Every later envelope naming the same blob is free for
        // its sender and would not be for the reader.
        let (id, body) = parked(GroupKind::Welcome, 2);
        app.on_group_body(stranger, id, body);
        assert!(app.fetched_blobs.contains(&reference.blob));
        let (id, body) = parked(GroupKind::Welcome, 3);
        app.on_group_body(stranger, id, body);
        assert_eq!(
            app.fetched_blobs.len(),
            1,
            "the same blob, not fetched again"
        );
    }

    #[tokio::test]
    async fn a_file_line_names_a_saved_file_only_where_a_saved_file_can_be() {
        let (app, dir) = app();
        let downloads = app.store.downloads_dir();
        std::fs::create_dir_all(&downloads).unwrap();
        let identity = dir.path().join("identity.json");

        // A contact writes their own message text, so a line that reads
        // like a saved file is a claim about a path they chose.
        let crafted = HistoryEntry::new(
            "1",
            Direction::Received,
            1,
            format!("[file] notes.txt (1 KiB) → {}", identity.display()),
        );
        let line = ChatLine::from_history(crafted, true, &downloads);
        assert_eq!(line.file, None, "a path they named is not a saved file");

        // What the download itself wrote is taken, from the field and
        // from the text of a history written before the field existed.
        let saved = downloads.join("notes.txt");
        let mut fetched = HistoryEntry::new("2", Direction::Received, 1, "[file] notes.txt");
        fetched.saved = Some(saved.clone());
        let line = ChatLine::from_history(fetched, true, &downloads);
        assert_eq!(line.file, Some(saved.clone()));
        let older = HistoryEntry::new(
            "3",
            Direction::Received,
            1,
            format!("[file] notes.txt (1 KiB) → {}", saved.display()),
        );
        let line = ChatLine::from_history(older, true, &downloads);
        assert_eq!(line.file, Some(saved.clone()));

        // And whatever a line says, opening and decrypting reach nothing
        // outside the downloads directory: the cipher that reads a
        // received file reads the identity file just as well.
        std::fs::write(&saved, b"hello").unwrap();
        std::fs::write(&identity, b"{}").unwrap();
        assert_eq!(
            app.received_file(&saved).unwrap(),
            saved.canonicalize().unwrap()
        );
        let refused = app.received_file(&identity).unwrap_err().to_string();
        assert!(refused.contains("not a received file"), "{refused}");
        let escape = downloads.join("..").join("identity.json");
        let refused = app.received_file(&escape).unwrap_err().to_string();
        assert!(refused.contains("not a received file"), "{refused}");
    }

    /// A device of one's own can add a contact with a pinned bundle and
    /// mark them verified from over there. Both are its word, so both are
    /// remembered as its and go when it is unlinked (SM-G-13).
    #[tokio::test]
    async fn what_another_device_pinned_and_verified_goes_when_it_is_unlinked() {
        use silver_protocol::device::{ContactAction, Sync};

        let (mut app, _dir) = app();
        let phone = Identity::generate().user_id();
        let peer = Identity::generate();
        let bundle = peer.key_bundle();

        app.on_sync(
            phone,
            Sync::Contact {
                action: ContactAction::Add {
                    user: peer.user_id(),
                    alias: Some("bob".into()),
                    bundle: Some(Box::new(bundle.clone())),
                },
            },
        );
        app.on_sync(
            phone,
            Sync::Contact {
                action: ContactAction::Verify {
                    user: peer.user_id(),
                    verified: true,
                },
            },
        );
        let index = app.contact_index(&peer.user_id()).unwrap();
        assert_eq!(app.contacts[index].bundle, Some(bundle.clone()));
        assert_eq!(app.contacts[index].pinned_by, Some(phone));
        assert!(app.contacts[index].verified);
        assert_eq!(app.contacts[index].verified_by, Some(phone));

        app.drop_trust_from(&phone);
        let index = app.contact_index(&peer.user_id()).unwrap();
        assert_eq!(app.contacts[index].bundle, None, "re-pinned on next lookup");
        assert!(!app.contacts[index].verified);
        assert_eq!(app.contacts[index].pinned_by, None);
        assert_eq!(app.contacts[index].verified_by, None);
        assert_eq!(
            app.contacts[index].alias.as_deref(),
            Some("bob"),
            "only the trust goes; the contact stays"
        );
        // It is on disk, not only in memory.
        assert_eq!(app.store.load_contacts().unwrap()[index].bundle, None);

        // What this device pins and verifies itself is not the phone's to
        // lose.
        let index = app.contact_index(&peer.user_id()).unwrap();
        app.contacts[index].pin(Some(bundle.clone()));
        app.contacts[index].set_verified(true);
        app.drop_trust_from(&phone);
        assert_eq!(app.contacts[index].bundle, Some(bundle));
        assert!(app.contacts[index].verified);
    }

    // --- the confirmation step ---------------------------------------------
    //
    // `/relay` stands in for the mechanism in these: it is the one of the
    // three commands whose effect is a local file, so the tests can read
    // the outcome without a relay to talk to. `/devices link`, whose
    // grant is the reason the step exists, is covered end to end by
    // tests/tui/test_devices.py.

    const ELSEWHERE: &str = "ws://elsewhere.example:7777/ws";

    fn relay_in_config(app: &App) -> Option<String> {
        app.store.load_config().unwrap().relay_url
    }

    #[tokio::test]
    async fn moving_relay_says_what_it_costs_and_waits_for_a_second_line() {
        let (mut app, _dir) = app();
        app.cmd_relay(&[ELSEWHERE]);
        assert_ne!(
            relay_in_config(&app).as_deref(),
            Some(ELSEWHERE),
            "the first line changes nothing"
        );
        assert!(
            app.system
                .iter()
                .any(|line| line.text.contains("One relay is one network")),
            "and says what moving would cost"
        );
        app.cmd_relay(&["confirm"]);
        assert_eq!(relay_in_config(&app).as_deref(), Some(ELSEWHERE));
        assert!(app.pending.is_none(), "the question is answered and gone");
    }

    #[tokio::test]
    async fn a_pasted_confirmation_is_refused_but_leaves_the_question_standing() {
        let (mut app, _dir) = app();
        app.cmd_relay(&[ELSEWHERE]);
        app.pasted_line = true;
        app.cmd_relay(&["confirm"]);
        assert_ne!(relay_in_config(&app).as_deref(), Some(ELSEWHERE));
        assert!(
            app.toast
                .as_ref()
                .is_some_and(|(t, _)| t.contains("type it out")),
            "and the remedy is the one the user can act on"
        );
        // The remedy has to work: refusing a pasted confirmation must not
        // throw away what it was confirming, or "type it out" would be
        // advice to start over.
        app.pasted_line = false;
        app.cmd_relay(&["confirm"]);
        assert_eq!(relay_in_config(&app).as_deref(), Some(ELSEWHERE));
    }

    #[tokio::test]
    async fn a_confirmation_with_nothing_waiting_does_nothing() {
        let (mut app, _dir) = app();
        let before = relay_in_config(&app);
        app.cmd_relay(&["confirm"]);
        assert_eq!(relay_in_config(&app), before);
        assert!(
            app.toast
                .as_ref()
                .is_some_and(|(t, _)| t.contains("Nothing waiting")),
        );
    }

    #[tokio::test]
    async fn a_confirmation_answers_the_question_last_asked() {
        let (mut app, _dir) = app();
        app.cmd_relay(&["ws://first.example:7777/ws"]);
        app.cmd_relay(&[ELSEWHERE]);
        app.cmd_relay(&["confirm"]);
        assert_eq!(
            relay_in_config(&app).as_deref(),
            Some(ELSEWHERE),
            "asking a second thing forgets the first"
        );
    }

    #[tokio::test]
    async fn a_confirmation_that_comes_too_late_is_refused() {
        let (mut app, _dir) = app();
        app.confirm_patience = Duration::ZERO;
        app.cmd_relay(&[ELSEWHERE]);
        app.cmd_relay(&["confirm"]);
        assert_ne!(relay_in_config(&app).as_deref(), Some(ELSEWHERE));
        assert!(app.pending.is_none(), "and the stale question is dropped");
    }

    #[tokio::test]
    async fn moving_to_the_relay_already_in_use_asks_nothing() {
        let (mut app, _dir) = app();
        let here = app.relay_url.clone();
        app.cmd_relay(&[&here]);
        assert!(app.pending.is_none());
    }

    #[tokio::test]
    async fn a_pasted_send_does_not_put_a_file_on_the_relay() {
        let (mut app, _dir) = app();
        let peer = Identity::generate();
        let mut contact = Contact::new(peer.user_id());
        contact.bundle = Some(peer.key_bundle());
        app.contacts.push(contact);
        app.select_pane(Pane::Thread(peer.user_id()));
        app.pasted_line = true;
        app.cmd_send(&["/etc/hostname"]);
        assert!(
            app.toast
                .as_ref()
                .is_some_and(|(t, _)| t.contains("type it out")),
            "a path is typeable, so the guard is the whole control here"
        );
    }

    /// Feed `text` and an Enter through the terminal event path, the keys
    /// `gap` apart and `per_read` of them to a read, as the input thread
    /// would stamp them.
    fn keys_in(app: &mut App, text: &str, gap: Duration, per_read: usize, burst: &mut u64) {
        let mut at = Instant::now();
        let keys = text
            .chars()
            .map(KeyCode::Char)
            .chain(std::iter::once(KeyCode::Enter));
        for (i, code) in keys.enumerate() {
            if i % per_read == 0 {
                *burst += 1;
            }
            at += gap;
            app.handle_terminal_event(
                Event::Key(KeyEvent::new(code, KeyModifiers::NONE)),
                typing::Arrival { at, burst: *burst },
            );
        }
    }

    /// The paste guard end to end, on a command it newly covers: a
    /// `/verify ok` padded with spaces either side, as a terminal without
    /// bracketed paste hands it over, is refused; the same line typed
    /// goes ahead.
    #[tokio::test]
    async fn a_padded_paste_does_not_verify_a_contact() {
        let (mut app, _dir) = app();
        let peer = Identity::generate();
        let mut contact = Contact::new(peer.user_id());
        contact.bundle = Some(peer.key_bundle());
        app.contacts.push(contact);
        app.select_pane(Pane::Thread(peer.user_id()));
        let padded = format!("{}/verify ok{}", " ".repeat(3000), " ".repeat(3000));
        let mut burst = 0;
        keys_in(
            &mut app,
            &padded,
            Duration::from_micros(3),
            1024,
            &mut burst,
        );
        assert!(
            !app.contacts[0].verified,
            "a pasted line is not a comparison"
        );
        assert!(
            app.toast
                .as_ref()
                .is_some_and(|(t, _)| t.contains("type it out")),
        );
        keys_in(
            &mut app,
            "/verify ok",
            Duration::from_millis(80),
            1,
            &mut burst,
        );
        assert!(app.contacts[0].verified, "typed, it goes ahead");
    }

    /// Bracketed paste is a paste whatever the timing: the text arrives
    /// in one event, and the Enter after it may well be typed.
    #[tokio::test]
    async fn bracketed_paste_counts_as_pasted() {
        let (mut app, _dir) = app();
        let peer = Identity::generate();
        app.contacts.push(Contact::new(peer.user_id()));
        app.select_pane(Pane::Thread(peer.user_id()));
        let at = Instant::now();
        app.handle_terminal_event(
            Event::Paste("/verify ok".into()),
            typing::Arrival { at, burst: 1 },
        );
        app.handle_terminal_event(
            Event::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE)),
            typing::Arrival {
                at: at + Duration::from_secs(1),
                burst: 2,
            },
        );
        assert!(!app.contacts[0].verified);
    }

    /// A session that loses post-quantum protection reads exactly like one
    /// that never had it, so the loss has to be said outright. It is what
    /// stripping the ML-KEM keys out of a served bundle would look like
    /// from here, and the client cannot tell that from a peer moving to an
    /// older client -- so it says what changed and who to ask.
    #[tokio::test]
    async fn a_session_that_loses_post_quantum_protection_says_so() {
        use silver_client::PqLevel;
        let (mut app, _dir) = app();
        let peer = Identity::generate();
        let id = peer.user_id();
        let mut contact = Contact::new(id);
        contact.alias = Some("bob".into());
        app.contacts.push(contact);
        let warned = |app: &App| {
            app.system
                .iter()
                .any(|l| l.level == Level::Warn && l.text.contains("used to be"))
        };

        // The first session has nothing to be compared against, and a
        // contact carried over from before this was recorded is the same
        // case: note it, say nothing.
        app.note_pq_level(&id, "bob", PqLevel::Ratchet);
        assert_eq!(app.contacts[0].best_pq, Some(PqLevel::Ratchet));
        assert!(!warned(&app), "the first session is not a downgrade");

        // Losing the ratchet half is a fall, and is said.
        app.note_pq_level(&id, "bob", PqLevel::Handshake);
        assert!(warned(&app), "dropping to a classical ratchet went unsaid");
        assert!(
            app.toast.as_ref().is_some_and(|(t, _)| t.contains("bob")),
            "the toast names the contact"
        );
        // The mark is the best it has ever been, not the latest: a peer
        // who flips back and forth must not quietly reset the bar.
        assert_eq!(app.contacts[0].best_pq, Some(PqLevel::Ratchet));

        // Losing the handshake half too is a further fall from the same
        // mark, and says so again.
        app.system.clear();
        app.note_pq_level(&id, "bob", PqLevel::Classical);
        assert!(warned(&app), "dropping to classical went unsaid");

        // Coming back up is ordinary: the session line already names it.
        app.system.clear();
        app.note_pq_level(&id, "bob", PqLevel::Ratchet);
        assert!(!warned(&app), "recovering is not a downgrade");
        assert_eq!(app.contacts[0].best_pq, Some(PqLevel::Ratchet));

        // And it survives a restart, which is when a slow downgrade would
        // otherwise be invisible: the mark is on the contact, not in memory.
        app.persist_contacts();
        let reloaded = app.store.load_contacts().unwrap();
        assert_eq!(reloaded[0].best_pq, Some(PqLevel::Ratchet));
    }

    /// A contact written by a version that did not record this has no mark,
    /// and the first session after the upgrade sets one rather than
    /// reporting a fall it cannot actually see.
    #[tokio::test]
    async fn a_contact_from_before_the_mark_does_not_warn_on_its_first_session() {
        use silver_client::PqLevel;
        let (mut app, _dir) = app();
        let peer = Identity::generate();
        let id = peer.user_id();
        app.contacts.push(Contact::new(id));
        assert_eq!(app.contacts[0].best_pq, None);

        app.note_pq_level(&id, "bob", PqLevel::Classical);
        assert_eq!(app.contacts[0].best_pq, Some(PqLevel::Classical));
        assert!(
            !app.system.iter().any(|l| l.level == Level::Warn),
            "nothing is known about what came before, so nothing is claimed"
        );
    }
}
