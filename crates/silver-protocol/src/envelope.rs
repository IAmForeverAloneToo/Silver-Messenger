//! Sealing and opening end-to-end encrypted envelopes.
//!
//! The envelope is the "sealed sender" layer: a fresh ephemeral key, a
//! Diffie–Hellman with the recipient's long-term key, and an AEAD over
//! `sender id || signature || body`. The relay sees only the recipient.
//!
//! The body inside is one of three things ([`Body`]): a plain v1 body (the
//! message itself), a ratchet body (v2, or the post-quantum and deniable
//! v4) carrying a message encrypted once more under a forward-secret
//! [`Session`](crate::session::Session), or a group body (v5) carrying one
//! MLS message for one group ([`crate::group`]). The sealed layer is the
//! same for all of them, so relays and v1 clients cannot tell them apart
//! from the outside; v4 and v5 bodies omit the sealed-layer signature,
//! which the relay cannot see either.

use crate::rng::OsRng;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::CryptoRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroizing;

use crate::ProtocolError;
use crate::blob::{BlobKey, MAX_CHUNKS, MAX_FILE_BYTES, chunk_count, is_valid_blob_id};
use crate::bundle::KeyBundle;
use crate::encoding::{b64, b64_array};
use crate::group::GroupBody;
use crate::identity::{DhKey, DhPublic, Identity, UserId};
use crate::session::{InitHeader, RatchetMessage, SessionId};

pub const ENVELOPE_DOMAIN: &[u8] = b"silver-messenger/v1/envelope";
const KDF_INFO: &[u8] = b"silver-messenger/v1/xchacha20poly1305";

/// Upper bound on the serialized plaintext body.
pub const MAX_BODY_BYTES: usize = 32 * 1024;
/// Upper bound on ciphertext a relay or client will accept.
pub const MAX_CIPHERTEXT_BYTES: usize = MAX_BODY_BYTES + 96 + 16 + 1024;

/// What the relay sees: an opaque blob addressed to a recipient.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Random id used for acknowledgements and de-duplication.
    pub id: String,
    pub to: UserId,
    pub ephemeral_public: DhPublic,
    #[serde(with = "b64_array")]
    pub nonce: [u8; 24],
    #[serde(with = "b64")]
    pub ciphertext: Vec<u8>,
}

/// The kinds of content a message can carry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Content {
    Text {
        body: String,
        /// The id of the message this one answers, in the same
        /// conversation (section 4.7). A reader that does not know the
        /// field shows the text alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<String>,
    },
    /// Acknowledges the messages with these ids. Only sent to peers whose
    /// messages advertised the `receipts` capability.
    Receipt { kind: ReceiptKind, ids: Vec<String> },
    /// A file parked on the relay as an encrypted blob; everything needed
    /// to fetch and read it. Only sent to peers that advertised `files`.
    File {
        name: String,
        size: u64,
        blob: String,
        key: BlobKey,
        chunks: u32,
        #[serde(with = "b64_array")]
        sha256: [u8; 32],
        /// As on a text: the message this file answers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<String>,
    },
    /// The new text of the message `id`, which the sender sent (section
    /// 4.7). Only sent to peers that advertised `edits`; a recipient
    /// applies it only from the author.
    Edit { id: String, body: String },
    /// The sender asks that its messages named here be removed wherever
    /// they were delivered (section 4.7). Only sent to peers that
    /// advertised `edits`; applied only for the author's own messages.
    Delete { ids: Vec<String> },
    /// The sender's reaction to the message `id`: a short string, or empty
    /// to remove the sender's reaction (section 4.7). One per sender per
    /// message. Only sent to peers that advertised `reactions`.
    Reaction { id: String, emoji: String },
    /// The conversation's disappearing-message timer from now on, in
    /// seconds; 0 turns it off (section 4.7). Only sent to peers that
    /// advertised `timers`; in a group, applied only from an admin.
    Timer { seconds: u64 },
    /// A signed statement that the sender's identity is revoked (dead).
    /// Verified by its own signature, so it is trusted however it arrived.
    /// Only sent to peers that advertised `lifecycle`.
    Revocation(crate::lifecycle::Revocation),
    /// A signed statement that the sender has moved to a new identity.
    /// Cross-signed by both keys. Only sent to peers that advertised
    /// `lifecycle`.
    Succession(crate::lifecycle::Succession),
    /// Cover traffic: a message that says nothing, sent at random moments
    /// so the relay cannot tell when two people are really talking. The
    /// recipient discards it without a trace (no history, no receipt, no
    /// notification). `pad` is random letters whose length varies the
    /// padded size the way real messages do. Only sent to peers that
    /// advertised `cover`, which a client does only while its user has
    /// cover traffic on, so both sides have agreed to the cost.
    Cover { pad: String },
    /// What one of the sender's own devices tells another (section 14);
    /// accepted only from a device certified for the recipient's own
    /// account, ignored from anyone else.
    Sync(crate::device::Sync),
    /// The message that links a new device: everything it needs to start,
    /// sealed under the key the link's secret derives, so only the device
    /// that printed the link reads it.
    Provision(crate::device::Provision),
    /// A signed statement that one of the sender's devices is no longer its
    /// own (section 14). Verified by its own signature, so it is trusted
    /// however it arrived; the recipient drops its sessions with the device
    /// and stops sending to it. Only sent to peers that advertised
    /// `devices`, which know the kind.
    DeviceRevocation(crate::device::DeviceRevocation),
    /// A mailbox address the sending device made for the recipient device
    /// alone (section 4.8): the recipient seals everything it sends that
    /// device from now on with `to` set to `addr` instead of the device's
    /// id. It replaces any address the same device gave before. `ask`
    /// says the sender holds no address from the recipient device and
    /// would like one. Only sent to peers that advertised `addresses`;
    /// like cover, it is not shown.
    Address {
        addr: UserId,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        ask: bool,
    },
}

/// Longest id a plain body may name for the message it is a copy of; an
/// envelope id is a 36-character UUID.
pub const MAX_MESSAGE_ID_BYTES: usize = 64;

/// Whether `id` may name a message: printable ASCII, not empty, not too
/// long. The envelope ids this crate makes always pass.
pub fn is_valid_message_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_MESSAGE_ID_BYTES && id.bytes().all(|b| b.is_ascii_graphic())
}

/// A fresh id for a message, in the shape an envelope id has.
///
/// The sender mints this *before* sealing so that the same value can go
/// inside the body, where the AEAD covers it, and on the envelope, where
/// it does not. That is SM-P-14: the envelope id is chosen after the
/// ciphertext is made and is bound by nothing, so a relay can rename a
/// message — and a recipient that took its id from there would file the
/// message under the relay's name, leaving the sender's later edits,
/// deletions, reactions and receipts, which all name the sender's id,
/// with nothing to match.
pub fn new_message_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Longest reaction, in bytes of UTF-8: an emoji with its modifiers and
/// joiners (a family is 18 bytes), or a few characters.
pub const MAX_REACTION_BYTES: usize = 32;

/// Characters a reaction may not carry besides controls and blanks: the
/// invisible ones that reorder or hide what is around them. The zero
/// width joiner (U+200D) is not among them, since emoji sequences are
/// built with it.
pub(crate) fn is_invisible(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'
            | '\u{200C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}'
    )
}
/// Longest disappearing-message timer, in seconds: a year.
pub const MAX_TIMER_SECONDS: u64 = 365 * 24 * 60 * 60;
/// Most messages one `delete` names.
pub const MAX_DELETE_IDS: usize = 64;

impl Content {
    /// A text that answers nothing.
    pub fn text(body: impl Into<String>) -> Self {
        Self::Text {
            body: body.into(),
            reply_to: None,
        }
    }

    /// The message this text or file answers, if it is a reply.
    pub fn reply_to(&self) -> Option<&str> {
        match self {
            Self::Text { reply_to, .. } | Self::File { reply_to, .. } => reply_to.as_deref(),
            _ => None,
        }
    }

    /// Check the bounds of section 4.7: every message id named is a valid
    /// one, a reaction is short and printable, a timer is at most a year,
    /// a deletion names at least one and at most [`MAX_DELETE_IDS`]
    /// messages. A copy between one's own devices is checked for what it
    /// carries. Called when a body is encoded and when one is decoded.
    pub fn check(&self) -> Result<(), ProtocolError> {
        let malformed = |what: &str| ProtocolError::Malformed(what.into());
        let id_ok = |id: &str, what: &str| {
            if is_valid_message_id(id) {
                Ok(())
            } else {
                Err(malformed(what))
            }
        };
        match self {
            Self::Text { reply_to, .. } => match reply_to {
                Some(id) => id_ok(id, "reply_to is not a message id"),
                None => Ok(()),
            },
            // The same rules `BlobRef::validate` applies to a file in a
            // group, applied to one in a conversation. The client checks
            // size and chunk count on every path that fetches a file,
            // before it allocates anything, which is why nothing here was
            // reachable -- but the group half of the protocol checks at
            // the boundary and this half did not, and a rule enforced in
            // one of two places is a rule waiting for a third caller.
            Self::File {
                size,
                blob,
                chunks,
                reply_to,
                ..
            } => {
                if !is_valid_blob_id(blob) {
                    return Err(malformed("file names no blob"));
                }
                // Not `size == 0`, which `BlobRef::validate` refuses for
                // a group: an empty file is a thing a person sends, and
                // `chunk_count` gives it one chunk. The two halves
                // disagree about that and this is not the change that
                // settles it -- what matters here is the upper bound and
                // that the chunk count matches, neither of which was
                // checked at all.
                if *size > MAX_FILE_BYTES {
                    return Err(malformed("file is larger than the cap"));
                }
                if *chunks == 0 || *chunks > MAX_CHUNKS || *chunks != chunk_count(*size) {
                    return Err(malformed("file chunk count does not match its size"));
                }
                match reply_to {
                    Some(id) => id_ok(id, "reply_to is not a message id"),
                    None => Ok(()),
                }
            }
            Self::Edit { id, .. } => id_ok(id, "edit names no message id"),
            Self::Delete { ids } => {
                if ids.is_empty() || ids.len() > MAX_DELETE_IDS {
                    return Err(malformed("delete names no messages, or too many"));
                }
                ids.iter()
                    .try_for_each(|id| id_ok(id, "delete names something that is no message id"))
            }
            Self::Reaction { id, emoji } => {
                id_ok(id, "reaction names no message id")?;
                if emoji.len() > MAX_REACTION_BYTES {
                    return Err(malformed("reaction too long"));
                }
                if emoji
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace() || is_invisible(c))
                {
                    return Err(malformed(
                        "reaction with a control, blank or invisible character",
                    ));
                }
                Ok(())
            }
            Self::Timer { seconds } => {
                if *seconds > MAX_TIMER_SECONDS {
                    return Err(malformed("timer longer than a year"));
                }
                Ok(())
            }
            Self::Sync(crate::device::Sync::Sent { content, .. })
            | Self::Sync(crate::device::Sync::Received { content, .. }) => content.check(),
            Self::Receipt { .. }
            | Self::Revocation(_)
            | Self::Succession(_)
            | Self::Cover { .. }
            | Self::Sync(_)
            | Self::Provision(_)
            | Self::DeviceRevocation(_)
            | Self::Address { .. } => Ok(()),
        }
    }
}

/// How far a message got on the recipient's side. Ordered: read implies
/// delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptKind {
    /// Decrypted and stored by the recipient's client.
    Delivered,
    /// Shown to the recipient.
    Read,
}

/// Capability names a client may advertise in the bodies it sends.
pub mod capability {
    /// The client understands `Content::Receipt` and would like to get them.
    pub const RECEIPTS: &str = "receipts";
    /// The client understands `Content::File` and fetches blobs.
    pub const FILES: &str = "files";
    /// The client reads files whose last chunk was padded to a whole chunk
    /// (it cuts them to `size`), so the relay sees file sizes in 64 KiB
    /// steps only.
    pub const PADDED_FILES: &str = "padded_files";
    /// The client understands `Content::Revocation` and
    /// `Content::Succession`: identity-lifecycle statements pushed inside a
    /// message so a peer learns of a revoked or rotated key promptly.
    pub const LIFECYCLE: &str = "lifecycle";
    /// The client understands `Content::Cover` and wants it: its user has
    /// turned cover traffic on, so it sends cover to peers that advertise
    /// this too and discards what it receives. Advertised only while the
    /// setting is on, so cover flows only between two clients whose users
    /// both agreed to it.
    pub const COVER: &str = "cover";
    /// The client sends to every device of the recipient's it knows of
    /// (section 14), so the recipient's primary need not forward the
    /// message to its other devices; and it reads `sync` content from its
    /// own devices.
    pub const DEVICES: &str = "devices";
    /// The client understands `Content::Edit` and `Content::Delete`
    /// (section 4.7): it shows an edited message in its new form and
    /// removes a deleted one.
    pub const EDITS: &str = "edits";
    /// The client understands `Content::Reaction` (section 4.7).
    pub const REACTIONS: &str = "reactions";
    /// The client understands `Content::Timer` (section 4.7): it deletes
    /// messages of a conversation with a timer when their time comes.
    pub const TIMERS: &str = "timers";
    /// Understands `address` content and sends to the mailbox addresses
    /// it is given (section 7.6), through a relay that offers them.
    pub const ADDRESSES: &str = "addresses";
}

/// Bodies are padded to a multiple of this many bytes, so a relay sees
/// sizes in steps: a receipt, a short and a long message look alike.
pub const PAD_BLOCK: usize = 160;

/// Pad an encoded body with trailing spaces, which JSON ignores, to the
/// next multiple of [`PAD_BLOCK`]. Clients before 0.6.0 read padded bodies
/// as they are, and unpadded bodies from them still decode.
pub fn pad(bytes: &mut Vec<u8>) {
    let target = bytes.len().div_ceil(PAD_BLOCK).max(1) * PAD_BLOCK;
    bytes.resize(target, b' ');
}

/// Position of a message in the sender's stream to one recipient.
///
/// `seq` counts up by one per message; `epoch` is a random value chosen when
/// a client starts counting from scratch (a fresh installation), so a reset
/// is distinguishable from a replay. Both live inside the encrypted body and
/// let the recipient detect replayed, missing or reordered messages. A zero
/// `seq` means the sender does not number messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sequence {
    pub epoch: u64,
    pub seq: u64,
}

/// The v1 body: the message itself.
#[derive(Serialize, Deserialize)]
struct PlainBody {
    sent_at_ms: u64,
    #[serde(default)]
    epoch: u64,
    #[serde(default)]
    seq: u64,
    content: Content,
    /// What the sending client understands beyond text; see [`capability`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    caps: Vec<String>,
    /// The head of the relay's transparency log as the sender last verified
    /// it, for the recipient to compare with its own view (section 11).
    /// Inside the encrypted body, so the relay can neither read nor alter
    /// it. Absent from clients before 0.8.0 and from clients whose relay
    /// keeps no log.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    head: Option<crate::transparency::LogHead>,
    /// The sender's device certificate when the sender is a linked device
    /// (section 14), so the recipient can attribute the message to the
    /// account and verify the device without a lookup. Absent from a
    /// primary and from clients before 0.9.0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    device: Option<crate::device::DeviceCertificate>,
    /// The id the message goes by, sealed here where the AEAD covers it
    /// (SM-P-14; section 4.1). For a copy sealed for another device than
    /// the one the message was first sealed for (section 14) it is the id
    /// of the message being copied, so every device's receipts name the
    /// same id whatever envelope each copy travels in. Required from
    /// 0.17.0: a body without one is refused, since the only id left to
    /// read would be the envelope's, which the relay chooses.
    id: String,
}

/// A ratchet body: a plain body encrypted again under a session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatchetBody {
    /// 2 for the classical ratchet, 4 for the post-quantum, deniable one
    /// (section 4.2 of `docs/PROTOCOL.md`); absent from v1 bodies.
    pub v: u32,
    #[serde(with = "b64_array")]
    pub session: SessionId,
    /// Present until the initiator hears back from the responder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init: Option<InitHeader>,
    pub message: RatchetMessage,
}

/// Everything the sealed layer can carry.
pub enum Body {
    Plain {
        sent_at_ms: u64,
        sequence: Sequence,
        content: Content,
        caps: Vec<String>,
        /// The sender's last verified transparency log head, if any.
        head: Option<crate::transparency::LogHead>,
        /// The sender's device certificate, when it is a linked device.
        device: Option<Box<crate::device::DeviceCertificate>>,
        /// The message's id: its own, or for a copy to another of the
        /// recipient's devices the id of the message it copies. Never
        /// the envelope's, which is the relay's to choose.
        id: String,
    },
    Ratchet(RatchetBody),
    /// One MLS message for one group (v5); see [`crate::group`].
    Group(GroupBody),
}

impl RatchetBody {
    /// Check what can be checked without keys, at the point of parsing.
    ///
    /// The v0/v1 body has done this since 0.3.0 and the v5 group body
    /// since 0.9.0; the ratchet body, which carries every ordinary
    /// message, did none of it. Its fields were checked further in, where
    /// they are used -- `RatchetHeader::check_lengths` inside the decrypt
    /// path, the handshake's shape inside `Session::accept` -- so a body
    /// that never reached those, because it named a session or a prekey
    /// this client does not have, was carried around unexamined and its
    /// failure came from somewhere further away than it needed to.
    ///
    /// Nothing here is a new rule. It is the rules that already existed,
    /// applied where every body passes rather than only where the ones
    /// that get that far do.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.message.header.check_lengths()?;
        if let Some(init) = &self.init {
            init.check_lengths()?;
            // A v4 body carries no sealed-layer signature, so this
            // signature is the only thing tying `identity_dh` to the
            // sender. `Session::accept` requires it; requiring it here
            // means a v4 handshake that arrives without one is refused
            // whether or not it reaches a client that could accept it.
            if self.v == 4 && init.identity_dh_signature.is_none() {
                return Err(ProtocolError::Malformed(
                    "a v4 handshake carries no key-binding signature".into(),
                ));
            }
        }
        Ok(())
    }
}

/// Peek at the version before choosing how to parse.
#[derive(Deserialize)]
struct Version {
    #[serde(default)]
    v: u32,
}

impl Body {
    pub fn plain(content: Content, sent_at_ms: u64, sequence: Sequence) -> Self {
        Self::plain_with_caps(content, sent_at_ms, sequence, &[])
    }

    /// A plain body that also advertises capabilities.
    pub fn plain_with_caps(
        content: Content,
        sent_at_ms: u64,
        sequence: Sequence,
        caps: &[&str],
    ) -> Self {
        Self::plain_with_caps_and_head(content, sent_at_ms, sequence, caps, None)
    }

    /// A plain body that advertises capabilities and carries the sender's
    /// last verified transparency log head for the recipient to compare.
    ///
    /// The body is given a fresh id ([`new_message_id`]); a sender that
    /// has one already — the message a copy is of — sets it with
    /// [`Body::with_id`].
    pub fn plain_with_caps_and_head(
        content: Content,
        sent_at_ms: u64,
        sequence: Sequence,
        caps: &[&str],
        head: Option<crate::transparency::LogHead>,
    ) -> Self {
        Self::Plain {
            sent_at_ms,
            sequence,
            content,
            caps: caps.iter().map(|c| (*c).to_owned()).collect(),
            head,
            device: None,
            id: new_message_id(),
        }
    }

    /// The same plain body carrying the sender's device certificate; a
    /// ratchet or group body is returned unchanged.
    pub fn with_device(mut self, certificate: Option<crate::device::DeviceCertificate>) -> Self {
        if let Self::Plain { device, .. } = &mut self {
            *device = certificate.map(Box::new);
        }
        self
    }

    /// The same plain body under `message_id`: the id the sender put on
    /// the envelope too, or, for a copy to a device other than the one
    /// the message was first sealed for, the id of the message it copies.
    /// A ratchet or group body is returned unchanged.
    pub fn with_id(mut self, message_id: String) -> Self {
        if let Self::Plain { id, .. } = &mut self {
            *id = message_id;
        }
        self
    }

    /// The body as bytes, padded to a multiple of [`PAD_BLOCK`].
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut bytes = match self {
            Self::Plain {
                sent_at_ms,
                sequence,
                content,
                caps,
                head,
                device,
                id,
            } => {
                if !is_valid_message_id(id) {
                    return Err(ProtocolError::Malformed("message id".into()));
                }
                content.check()?;
                serde_json::to_vec(&PlainBody {
                    sent_at_ms: *sent_at_ms,
                    epoch: sequence.epoch,
                    seq: sequence.seq,
                    content: content.clone(),
                    caps: caps.clone(),
                    head: *head,
                    device: device.as_deref().cloned(),
                    id: id.clone(),
                })
            }
            Self::Ratchet(body) => serde_json::to_vec(body),
            Self::Group(body) => {
                body.validate()?;
                serde_json::to_vec(body)
            }
        }
        .map_err(|e| ProtocolError::Malformed(e.to_string()))?;
        pad(&mut bytes);
        if bytes.len() > MAX_BODY_BYTES {
            return Err(ProtocolError::TooLarge(bytes.len()));
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        let malformed = |e: serde_json::Error| ProtocolError::Malformed(e.to_string());
        let version: Version = serde_json::from_slice(bytes).map_err(malformed)?;
        match version.v {
            0 | 1 => {
                // A body without an `id` fails here, in serde, as a missing
                // field: from 0.17.0 the id is required (SM-P-14), and the
                // envelope's id is not a fallback -- it is the relay's to
                // choose, which is the whole finding.
                let body: PlainBody = serde_json::from_slice(bytes).map_err(malformed)?;
                if !is_valid_message_id(&body.id) {
                    return Err(ProtocolError::Malformed("message id".into()));
                }
                body.content.check()?;
                Ok(Self::Plain {
                    sent_at_ms: body.sent_at_ms,
                    sequence: Sequence {
                        epoch: body.epoch,
                        seq: body.seq,
                    },
                    content: body.content,
                    caps: body.caps,
                    head: body.head,
                    device: body.device.map(Box::new),
                    id: body.id,
                })
            }
            2 | 4 => {
                let body: RatchetBody = serde_json::from_slice(bytes).map_err(malformed)?;
                body.validate()?;
                Ok(Self::Ratchet(body))
            }
            5 => {
                let body: GroupBody = serde_json::from_slice(bytes).map_err(malformed)?;
                body.validate()?;
                Ok(Self::Group(body))
            }
            other => Err(ProtocolError::Malformed(format!(
                "unsupported body version {other}"
            ))),
        }
    }
}

/// A decrypted and authenticated message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub id: String,
    pub from: UserId,
    pub to: UserId,
    pub sent_at_ms: u64,
    pub sequence: Sequence,
    pub content: Content,
    /// Encrypted under a forward-secret session (protocol v2) rather than
    /// only the recipient's long-term key.
    pub forward_secret: bool,
    /// The sealed layer carried the sender's identity-key signature over the
    /// message. True for v1/v2/v3; false for a deniable v4 body, which the
    /// session's own authentication and handshake key-binding cover instead,
    /// so no third party can be shown who wrote it.
    pub signed: bool,
    /// Capabilities the sender advertised; see [`capability`].
    pub caps: Vec<String>,
    /// The relay's transparency log head as the sender last verified it,
    /// for the recipient to compare with its own; see
    /// [`crate::transparency`]. Absent from older clients.
    pub head: Option<crate::transparency::LogHead>,
    /// The sender's device certificate when `from` is a linked device of
    /// some account (section 14); absent from a primary and from older
    /// clients. Not yet verified: the recipient checks it against the
    /// account it names.
    pub device: Option<crate::device::DeviceCertificate>,
}

/// The sealed layer of an envelope, opened: who sent it and the raw body.
pub struct Opened {
    pub id: String,
    pub from: UserId,
    pub to: UserId,
    pub body: Zeroizing<Vec<u8>>,
    /// Whether the sealed layer carried a valid signature by `from` (v1/v2/v3)
    /// or was a deniable v4 body (false). See [`Message::signed`].
    pub signed: bool,
}

/// Encrypt and sign `content` from `sender` to `recipient`, without a
/// sequence number. Prefer [`seal_with`].
pub fn seal(
    sender: &Identity,
    recipient: &KeyBundle,
    content: Content,
    sent_at_ms: u64,
) -> Result<Envelope, ProtocolError> {
    seal_with(sender, recipient, content, sent_at_ms, Sequence::default())
}

/// Encrypt and sign `content` from `sender` to `recipient` as a v1 body,
/// numbered with `sequence` so the recipient can spot replays and gaps.
pub fn seal_with(
    sender: &Identity,
    recipient: &KeyBundle,
    content: Content,
    sent_at_ms: u64,
    sequence: Sequence,
) -> Result<Envelope, ProtocolError> {
    // One id, minted first and put in both places (SM-P-14): inside the
    // body, where the AEAD covers it and a recipient reads it, and on the
    // envelope, which the relay de-duplicates on.
    let id = new_message_id();
    let body = Body::plain(content, sent_at_ms, sequence)
        .with_id(id.clone())
        .encode()?;
    let mut envelope = seal_bytes(sender, recipient, &body)?;
    envelope.id = id;
    Ok(envelope)
}

/// Seal an already encoded [`Body`] for `recipient`, signed by `sender` at
/// the sealed layer (v1/v2/v3).
pub fn seal_bytes(
    sender: &Identity,
    recipient: &KeyBundle,
    body: &[u8],
) -> Result<Envelope, ProtocolError> {
    seal_bytes_inner(sender, recipient, body, true, &mut OsRng)
}

/// [`seal_bytes`] with every random choice drawn from `rng`, in this
/// order: the ephemeral key (32 bytes), the nonce (24 bytes), then the 16
/// bytes the envelope id is made from. Exists so the published test
/// vectors can replay an envelope; every other caller wants `seal_bytes`.
pub fn seal_bytes_with_rng<R: CryptoRng>(
    sender: &Identity,
    recipient: &KeyBundle,
    body: &[u8],
    rng: &mut R,
) -> Result<Envelope, ProtocolError> {
    seal_bytes_inner(sender, recipient, body, true, rng)
}

/// Seal an already encoded [`Body`] for `recipient` *without* a sealed-layer
/// signature (protocol v4, deniable; and v5, whose MLS message carries its
/// own signature). The sender's id still travels inside the ciphertext for
/// routing; for v4 the session's AEAD and the handshake's key-binding are
/// what authenticate it, and neither lets the recipient prove to anyone
/// else who wrote it.
pub fn seal_bytes_unsigned(
    sender: &Identity,
    recipient: &KeyBundle,
    body: &[u8],
) -> Result<Envelope, ProtocolError> {
    seal_bytes_inner(sender, recipient, body, false, &mut OsRng)
}

/// [`seal_bytes_unsigned`] with its random choices drawn from `rng`, in
/// the order [`seal_bytes_with_rng`] documents. For the test vectors.
pub fn seal_bytes_unsigned_with_rng<R: CryptoRng>(
    sender: &Identity,
    recipient: &KeyBundle,
    body: &[u8],
    rng: &mut R,
) -> Result<Envelope, ProtocolError> {
    seal_bytes_inner(sender, recipient, body, false, rng)
}

/// Seal a group body (v5) for a member known only by id and sealing key,
/// as the MLS tree lists them: no sealed-layer signature, the way
/// [`seal_bytes_unsigned`] works, without needing the member's bundle.
pub fn seal_bytes_unsigned_to(
    sender: &Identity,
    to: UserId,
    dh_public: &DhPublic,
    body: &[u8],
) -> Result<Envelope, ProtocolError> {
    seal_bytes_to(sender, to, dh_public, body, false, &mut OsRng)
}

/// Seal an already encoded [`Body`] for `recipient`, delivered at the
/// mailbox address `at` rather than at the recipient's id (section 7.6):
/// the key still comes from the recipient's sealing key, and `at` takes
/// the place of the id in `to`, in the signature (when `signed`) and in
/// the associated data, so the relay can no more re-address it than it
/// could before.
pub fn seal_bytes_at(
    sender: &Identity,
    recipient: &KeyBundle,
    at: UserId,
    body: &[u8],
    signed: bool,
) -> Result<Envelope, ProtocolError> {
    seal_bytes_to(sender, at, &recipient.dh_public, body, signed, &mut OsRng)
}

/// [`seal_bytes_at`] with its random choices drawn from `rng`, in the
/// order [`seal_bytes_with_rng`] documents. For the test vectors.
pub fn seal_bytes_at_with_rng<R: CryptoRng>(
    sender: &Identity,
    recipient: &KeyBundle,
    at: UserId,
    body: &[u8],
    signed: bool,
    rng: &mut R,
) -> Result<Envelope, ProtocolError> {
    seal_bytes_to(sender, at, &recipient.dh_public, body, signed, rng)
}

fn seal_bytes_inner<R: CryptoRng>(
    sender: &Identity,
    recipient: &KeyBundle,
    body: &[u8],
    sign: bool,
    rng: &mut R,
) -> Result<Envelope, ProtocolError> {
    seal_bytes_to(
        sender,
        recipient.user_id,
        &recipient.dh_public,
        body,
        sign,
        rng,
    )
}

fn seal_bytes_to<R: CryptoRng>(
    sender: &Identity,
    to: UserId,
    recipient_dh: &DhPublic,
    body: &[u8],
    sign: bool,
    rng: &mut R,
) -> Result<Envelope, ProtocolError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(ProtocolError::TooLarge(body.len()));
    }

    let ephemeral = EphemeralSecret::random_from_rng(&mut *rng);
    let ephemeral_public = PublicKey::from(&ephemeral).to_bytes();
    let shared = ephemeral.diffie_hellman(&recipient_dh.as_x25519());
    if !shared.was_contributory() {
        return Err(ProtocolError::WeakKey);
    }
    let key = derive_key(shared.as_bytes(), &ephemeral_public, &recipient_dh.0);

    let mut nonce = [0u8; 24];
    rng.fill_bytes(&mut nonce);

    // A deniable body carries a zero signature: the 96-byte prefix layout
    // (id, signature, body) is unchanged, so the message is the same size on
    // the wire and indistinguishable to the relay.
    let signature = if sign {
        sender.sign(
            ENVELOPE_DOMAIN,
            &signed_bytes(&to, &ephemeral_public, &nonce, body),
        )
    } else {
        [0u8; 64]
    };

    let mut plaintext = Zeroizing::new(Vec::with_capacity(96 + body.len()));
    plaintext.extend_from_slice(sender.user_id().as_bytes());
    plaintext.extend_from_slice(&signature);
    plaintext.extend_from_slice(body);

    let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice()).expect("a 32-byte key");
    let ciphertext = cipher
        .encrypt(
            &XNonce::try_from(&nonce[..]).expect("a 24-byte nonce"),
            Payload {
                msg: &plaintext,
                aad: &aad(&to, &ephemeral_public),
            },
        )
        .map_err(|_| ProtocolError::Malformed("encryption failed".into()))?;

    // The same v4 UUID `Uuid::new_v4` would make, from bytes we control.
    let mut id = [0u8; 16];
    rng.fill_bytes(&mut id);
    Ok(Envelope {
        id: uuid::Builder::from_random_bytes(id).into_uuid().to_string(),
        to,
        ephemeral_public: DhPublic(ephemeral_public),
        nonce,
        ciphertext,
    })
}

/// Decrypt a v1 envelope addressed to `recipient` and verify the sender's
/// signature. Fails on a v2 or v5 body; use [`open_bytes`] and
/// [`Body::decode`] to handle every kind.
pub fn open(recipient: &Identity, envelope: &Envelope) -> Result<Message, ProtocolError> {
    let opened = open_bytes(recipient, envelope)?;
    match Body::decode(&opened.body)? {
        Body::Plain {
            sent_at_ms,
            sequence,
            content,
            caps,
            head,
            device,
            id,
        } => Ok(Message {
            // The body's id, never the envelope's: that one is the
            // relay's to choose (SM-P-14).
            id,
            from: opened.from,
            to: opened.to,
            sent_at_ms,
            sequence,
            content,
            forward_secret: false,
            signed: opened.signed,
            caps,
            head,
            device: device.map(|d| *d),
        }),
        Body::Ratchet(_) => Err(ProtocolError::Malformed(
            "body is encrypted under a session".into(),
        )),
        Body::Group(_) => Err(ProtocolError::Malformed("body is a group message".into())),
    }
}

/// Open the sealed layer: verify we are the recipient, decrypt, and check
/// the sender's signature. The body is returned undecoded.
pub fn open_bytes(recipient: &Identity, envelope: &Envelope) -> Result<Opened, ProtocolError> {
    open_bytes_at(recipient, envelope, |_| false)
}

/// [`open_bytes`] for a recipient that also reads mailbox addresses of its
/// own (section 7.6): an envelope whose `to` is the recipient's id, or one
/// of the addresses `owns` says is the recipient's, is opened; any other
/// is refused before anything is decrypted. `Opened::to` is the `to` the
/// envelope carried.
pub fn open_bytes_at(
    recipient: &Identity,
    envelope: &Envelope,
    owns: impl Fn(&UserId) -> bool,
) -> Result<Opened, ProtocolError> {
    if envelope.to != recipient.user_id() && !owns(&envelope.to) {
        return Err(ProtocolError::WrongRecipient);
    }
    if envelope.ciphertext.len() > MAX_CIPHERTEXT_BYTES {
        return Err(ProtocolError::TooLarge(envelope.ciphertext.len()));
    }

    // The current key first; then, while one is held, the key this
    // identity published before its last rekey — a sender that had not
    // seen the change sealed to that one, and the relay may have held
    // the envelope since (`docs/design/dh-rotation.md` section 5). The
    // key derivation binds the recipient's public key, so the wrong one
    // fails at the tag and says nothing else.
    let mut plaintext = None;
    for which in [DhKey::Current, DhKey::Previous] {
        let Some((secret, public)) = recipient.dh_pair(which) else {
            continue;
        };
        let shared = secret.diffie_hellman(&envelope.ephemeral_public.as_x25519());
        if !shared.was_contributory() {
            return Err(ProtocolError::WeakKey);
        }
        let key = derive_key(shared.as_bytes(), &envelope.ephemeral_public.0, &public.0);
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_slice()).expect("a 32-byte key");
        match cipher.decrypt(
            &XNonce::try_from(&envelope.nonce[..]).expect("a 24-byte nonce"),
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad(&envelope.to, &envelope.ephemeral_public.0),
            },
        ) {
            Ok(bytes) => {
                plaintext = Some(Zeroizing::new(bytes));
                break;
            }
            Err(_) => continue,
        }
    }
    let plaintext = plaintext.ok_or(ProtocolError::DecryptFailed)?;

    if plaintext.len() < 96 {
        return Err(ProtocolError::Malformed("plaintext too short".into()));
    }
    let from_bytes: [u8; 32] = plaintext[..32].try_into().expect("length checked");
    let from = UserId::from_bytes(from_bytes)?;
    let signature: [u8; 64] = plaintext[32..96].try_into().expect("length checked");
    let body = &plaintext[96..];

    // A v4 body is deniable: it carries no sealed-layer signature, and is
    // authenticated by the session it decrypts under instead. A v5 body
    // carries none either: the MLS message inside is signed by the
    // sender's leaf. Every other version is signed by the sender's identity
    // key, and that signature is required. The version is a field of the
    // body, which is inside the ciphertext the AEAD authenticates, so a
    // relay cannot flip a signed body to "deniable" to strip the check
    // without breaking decryption.
    let version: Version =
        serde_json::from_slice(body).map_err(|e| ProtocolError::Malformed(e.to_string()))?;
    let signed = !matches!(version.v, 4 | 5);
    if signed {
        from.verify(
            ENVELOPE_DOMAIN,
            &signed_bytes(
                &envelope.to,
                &envelope.ephemeral_public.0,
                &envelope.nonce,
                body,
            ),
            &signature,
        )?;
    }

    Ok(Opened {
        id: envelope.id.clone(),
        from,
        to: envelope.to,
        body: Zeroizing::new(body.to_vec()),
        signed,
    })
}

fn derive_key(
    shared: &[u8; 32],
    ephemeral_public: &[u8; 32],
    recipient_dh: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(KDF_INFO.len() + 64);
    info.extend_from_slice(KDF_INFO);
    info.extend_from_slice(ephemeral_public);
    info.extend_from_slice(recipient_dh);
    let hk = Hkdf::<Sha256>::new(None, shared);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&info, key.as_mut_slice())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    key
}

fn aad(to: &UserId, ephemeral_public: &[u8; 32]) -> Vec<u8> {
    let mut v = Vec::with_capacity(64);
    v.extend_from_slice(to.as_bytes());
    v.extend_from_slice(ephemeral_public);
    v
}

fn signed_bytes(
    to: &UserId,
    ephemeral_public: &[u8; 32],
    nonce: &[u8; 24],
    body: &[u8],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(32 + 32 + 24 + body.len());
    v.extend_from_slice(to.as_bytes());
    v.extend_from_slice(ephemeral_public);
    v.extend_from_slice(nonce);
    v.extend_from_slice(body);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::DH_ROTATION_GRACE_MS;
    use crate::prekey::{PrekeySecret, Prekeys};
    use crate::session::Session;

    fn text(s: &str) -> Content {
        Content::text(s)
    }

    /// SM-P-14. The envelope id is chosen after the ciphertext is made
    /// and is covered by neither the AEAD nor the signature, so a relay
    /// can put any id it likes on a message in flight. What stops that
    /// mattering is the id inside the body: a recipient that takes it
    /// from there files the message under the name its sender gave it,
    /// which is the name the sender's own edits, deletions, reactions
    /// and receipts will use.
    #[test]
    fn a_relay_that_renames_an_envelope_does_not_rename_the_message() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let bundle = bob.key_bundle();

        let id = new_message_id();
        assert!(is_valid_message_id(&id));
        let body = Body::plain(text("on Tuesday"), 1, Sequence::default())
            .with_id(id.clone())
            .encode()
            .unwrap();
        let mut envelope = seal_bytes(&alice, &bundle, &body).unwrap();
        // As the sender leaves it: the two agree.
        envelope.id = id.clone();

        // A relay rewrites the one part it can.
        envelope.id = "not-the-senders-id".to_owned();
        let message = open(&bob, &envelope).unwrap();
        assert_eq!(
            message.id, id,
            "the message must keep the id its sender sealed into it"
        );
    }

    /// The second half of the transition the design note asks for: from
    /// 0.17.0 a body without an id is refused, and the envelope's id does
    /// not stand in -- it is the relay's to choose, which is the finding.
    /// The bytes are what a client before 0.16.0 sent.
    #[test]
    fn a_body_without_an_id_is_refused() {
        let json = r#"{"sent_at_ms":1,"epoch":0,"seq":0,"content":{"type":"text","body":"hello"}}"#;
        let mut bytes = json.as_bytes().to_vec();
        pad(&mut bytes);
        let err = Body::decode(&bytes)
            .err()
            .expect("a body without an id is refused");
        assert!(
            matches!(&err, ProtocolError::Malformed(m) if m.contains("id")),
            "{err:?}"
        );
        // Sealed and opened, the same: the envelope's id is not read.
        let alice = Identity::generate();
        let bob = Identity::generate();
        let envelope = seal_bytes(&alice, &bob.key_bundle(), &bytes).unwrap();
        assert!(open(&bob, &envelope).is_err());
        // With one, the body's id is the message's, whatever the envelope
        // says: a relay that renames the envelope renames nothing.
        let id = new_message_id();
        let body = Body::plain(text("hello"), 1, Sequence::default())
            .with_id(id.clone())
            .encode()
            .unwrap();
        let mut envelope = seal_bytes(&alice, &bob.key_bundle(), &body).unwrap();
        envelope.id = "the-relay's-name-for-it".into();
        assert_eq!(open(&bob, &envelope).unwrap().id, id);
    }

    #[test]
    fn the_everyday_kinds_round_trip_within_their_bounds() {
        let id = "0f0e0d0c-0b0a-4908-8706-050403020100".to_owned();
        let good = vec![
            Content::Text {
                body: "yes".into(),
                reply_to: Some(id.clone()),
            },
            Content::Edit {
                id: id.clone(),
                body: "yes, on Tuesday".into(),
            },
            Content::Delete {
                ids: vec![id.clone(), "m2".into()],
            },
            Content::Reaction {
                id: id.clone(),
                emoji: "👍🏽".into(),
            },
            Content::Reaction {
                id: id.clone(),
                emoji: "👨\u{200d}👩\u{200d}👧".into(),
            },
            Content::Reaction {
                id: id.clone(),
                emoji: "❤\u{fe0f}".into(),
            },
            Content::Reaction {
                id: id.clone(),
                emoji: String::new(),
            },
            Content::Timer { seconds: 0 },
            Content::Timer {
                seconds: MAX_TIMER_SECONDS,
            },
        ];
        for content in good {
            assert!(content.check().is_ok(), "{content:?}");
            let bytes = Body::plain(content.clone(), 1, Sequence::default())
                .encode()
                .unwrap();
            let Body::Plain { content: back, .. } = Body::decode(&bytes).unwrap() else {
                panic!("a plain body");
            };
            assert_eq!(back, content);
        }
        // A text that answers nothing carries no field, as before 0.10.0.
        let plain = serde_json::to_string(&Content::text("hi")).unwrap();
        assert_eq!(plain, r#"{"type":"text","body":"hi"}"#);
        assert_eq!(Content::text("hi").reply_to(), None);
        // And a text with the field is read by a reader that does not know
        // it: the field is ignored, the text stands.
        #[derive(serde::Deserialize)]
        #[serde(tag = "type", rename_all = "snake_case")]
        enum Older {
            Text { body: String },
        }
        let json = serde_json::to_string(&Content::Text {
            body: "hi".into(),
            reply_to: Some(id.clone()),
        })
        .unwrap();
        let Older::Text { body } = serde_json::from_str(&json).unwrap();
        assert_eq!(body, "hi");

        let bad = vec![
            Content::Text {
                body: "yes".into(),
                reply_to: Some(String::new()),
            },
            Content::Text {
                body: "yes".into(),
                reply_to: Some("a b".into()),
            },
            Content::Edit {
                id: "x".repeat(MAX_MESSAGE_ID_BYTES + 1),
                body: "text".into(),
            },
            Content::Delete { ids: Vec::new() },
            Content::Delete {
                ids: vec![id.clone(); MAX_DELETE_IDS + 1],
            },
            Content::Delete {
                ids: vec!["\u{7}".into()],
            },
            Content::Reaction {
                id: id.clone(),
                emoji: "x".repeat(MAX_REACTION_BYTES + 1),
            },
            Content::Reaction {
                id: id.clone(),
                emoji: "a\u{200b}".into(),
            },
            Content::Reaction {
                id: id.clone(),
                emoji: "\u{202e}ok".into(),
            },
            Content::Reaction {
                id: id.clone(),
                emoji: "\n".into(),
            },
            Content::Reaction {
                id: id.clone(),
                emoji: "a b".into(),
            },
            Content::Timer {
                seconds: MAX_TIMER_SECONDS + 1,
            },
        ];
        for content in bad {
            assert!(
                matches!(content.check(), Err(ProtocolError::Malformed(_))),
                "{content:?}"
            );
            assert!(
                Body::plain(content.clone(), 1, Sequence::default())
                    .encode()
                    .is_err(),
                "{content:?}"
            );
            // Decoding is as strict as encoding: a malformed one made by
            // hand is refused.
            let json = format!(
                r#"{{"sent_at_ms":1,"content":{}}}"#,
                serde_json::to_string(&content).unwrap()
            );
            assert!(Body::decode(json.as_bytes()).is_err(), "{content:?}");
        }
        // A sync copy is checked for what it carries.
        let copy = Content::Sync(crate::device::Sync::Sent {
            peer: Identity::generate().user_id(),
            id: "m1".into(),
            sent_at_ms: 1,
            content: Box::new(Content::Timer {
                seconds: MAX_TIMER_SECONDS + 1,
            }),
        });
        assert!(copy.check().is_err());
    }

    #[test]
    fn sequence_travels_inside_the_body() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let sequence = Sequence { epoch: 42, seq: 7 };
        let env = seal_with(&alice, &bob.key_bundle(), text("x"), 0, sequence).unwrap();
        assert_eq!(open(&bob, &env).unwrap().sequence, sequence);
        // The relay-visible bytes do not reveal it.
        assert!(!serde_json::to_string(&env).unwrap().contains("\"seq\""));
        // Unnumbered senders read as sequence zero.
        let legacy = seal(&alice, &bob.key_bundle(), text("x"), 0).unwrap();
        assert_eq!(open(&bob, &legacy).unwrap().sequence, Sequence::default());
    }

    #[test]
    fn seal_then_open_round_trips() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let env = seal(&alice, &bob.key_bundle(), text("hello bob"), 1234).unwrap();
        let msg = open(&bob, &env).unwrap();
        assert_eq!(msg.from, alice.user_id());
        assert_eq!(msg.to, bob.user_id());
        assert_eq!(msg.sent_at_ms, 1234);
        assert_eq!(msg.content, text("hello bob"));
        assert_eq!(msg.id, env.id);
        assert!(!msg.forward_secret);
    }

    /// `docs/design/dh-rotation.md` section 5: an envelope sealed to the
    /// key a recipient has since replaced opens while the old key is
    /// held, and not after it is expired; one sealed to the new key opens
    /// throughout.
    #[test]
    fn an_envelope_sealed_to_a_replaced_key_opens_during_the_grace() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let old_bundle = bob.key_bundle();
        let to_old = seal(&alice, &old_bundle, text("before the rekey"), 1).unwrap();
        bob.rotate_dh(1_000);
        let to_new = seal(&alice, &bob.key_bundle(), text("after"), 2).unwrap();
        assert_eq!(
            open(&bob, &to_old).unwrap().content,
            text("before the rekey")
        );
        assert_eq!(open(&bob, &to_new).unwrap().content, text("after"));
        // A sender still sealing to the old key, as one that could not
        // reach the relay does, is read too.
        let late = seal(&alice, &old_bundle, text("still the old key"), 3).unwrap();
        assert_eq!(
            open(&bob, &late).unwrap().content,
            text("still the old key")
        );
        assert!(bob.expire_previous_dh(1_000 + DH_ROTATION_GRACE_MS));
        assert!(matches!(
            open(&bob, &to_old),
            Err(ProtocolError::DecryptFailed)
        ));
        assert!(matches!(
            open(&bob, &late),
            Err(ProtocolError::DecryptFailed)
        ));
        assert_eq!(open(&bob, &to_new).unwrap().content, text("after"));
    }

    #[test]
    fn relay_visible_bytes_contain_no_plaintext_or_sender() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let env = seal(&alice, &bob.key_bundle(), text("secret words"), 0).unwrap();
        let json = serde_json::to_string(&env).unwrap();
        assert!(!json.contains("secret words"));
        assert!(!json.contains(&alice.user_id().to_string()));
        assert!(json.contains(&bob.user_id().to_string()));
        let back: Envelope = serde_json::from_str(&json).unwrap();
        assert_eq!(back, env);
    }

    #[test]
    fn only_the_recipient_can_open() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let eve = Identity::generate();
        let env = seal(&alice, &bob.key_bundle(), text("x"), 0).unwrap();
        assert_eq!(open(&eve, &env), Err(ProtocolError::WrongRecipient));
        assert_eq!(open(&alice, &env), Err(ProtocolError::WrongRecipient));
    }

    #[test]
    fn tampering_is_detected() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let env = seal(&alice, &bob.key_bundle(), text("x"), 0).unwrap();

        let mut flipped = env.clone();
        let last = flipped.ciphertext.len() - 1;
        flipped.ciphertext[last] ^= 1;
        assert_eq!(open(&bob, &flipped), Err(ProtocolError::DecryptFailed));

        let mut nonce = env.clone();
        nonce.nonce[0] ^= 1;
        assert_eq!(open(&bob, &nonce), Err(ProtocolError::DecryptFailed));

        let mut eph = env.clone();
        eph.ephemeral_public = Identity::generate().dh_public();
        assert_eq!(open(&bob, &eph), Err(ProtocolError::DecryptFailed));
    }

    #[test]
    fn envelope_cannot_be_readdressed() {
        // Even a recipient who knows the key cannot re-address an envelope to
        // someone else: the AAD and the signature both bind `to`.
        let alice = Identity::generate();
        let bob = Identity::generate();
        let carol = Identity::generate();
        let mut env = seal(&alice, &bob.key_bundle(), text("x"), 0).unwrap();
        env.to = carol.user_id();
        assert_eq!(open(&carol, &env), Err(ProtocolError::DecryptFailed));
    }

    #[test]
    fn oversized_body_is_rejected() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let big = "a".repeat(MAX_BODY_BYTES + 1);
        assert!(matches!(
            seal(&alice, &bob.key_bundle(), text(&big), 0),
            Err(ProtocolError::TooLarge(_))
        ));
    }

    #[test]
    fn plain_body_encoding_is_v1_json_padded_with_spaces() {
        let bytes = Body::plain(text("hi"), 5, Sequence { epoch: 1, seq: 2 })
            .with_id("0f0e0d0c-0b0a-4908-8706-050403020100".into())
            .encode()
            .unwrap();
        let json = String::from_utf8(bytes.clone()).unwrap();
        assert_eq!(
            json.trim_end(),
            r#"{"sent_at_ms":5,"epoch":1,"seq":2,"content":{"type":"text","body":"hi"},"id":"0f0e0d0c-0b0a-4908-8706-050403020100"}"#
        );
        assert_eq!(bytes.len(), PAD_BLOCK);
        assert!(matches!(Body::decode(&bytes), Ok(Body::Plain { .. })));
        // Unpadded bodies (from clients before 0.6.0) still decode.
        assert!(matches!(
            Body::decode(json.trim_end().as_bytes()),
            Ok(Body::Plain { .. })
        ));
        assert!(Body::decode(br#"{"v":9}"#).is_err());
        assert!(Body::decode(b"nonsense").is_err());
    }

    #[test]
    fn bodies_come_in_size_steps() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        // With the values a message really carries: a 13-digit time and a
        // random 64-bit epoch. With zeros in their place every body came
        // out a block smaller than on the wire, and this test went on
        // saying a receipt fits in one block after 0.16.0 put the
        // message's id inside every body and it no longer did.
        let at = 1_700_000_000_000;
        let sequence = Sequence {
            epoch: 0x0123_4567_89ab_cdef,
            seq: 42,
        };
        let size = |content: Content| {
            seal_with(&alice, &bob.key_bundle(), content, at, sequence)
                .unwrap()
                .ciphertext
                .len()
        };
        // A medium message and a read receipt for one message are the
        // same size on the wire, two blocks; only a text of a dozen
        // characters or so fits in one. The id (36 bytes and its framing)
        // is what moved the receipt up a block: before it a receipt and a
        // short text were the same size.
        let short = size(text("hi"));
        let medium = size(text("see you at eight, bring the papers"));
        let receipt = size(Content::Receipt {
            kind: ReceiptKind::Read,
            ids: vec!["0".repeat(36)],
        });
        assert_eq!(medium, short + PAD_BLOCK, "short {short}, medium {medium}");
        assert_eq!(receipt, medium, "receipt {receipt}, medium {medium}");
        // Every body is a whole number of blocks, plus the envelope's fixed
        // overhead (sender id, signature, tag).
        for n in [1, 100, 200, 1000] {
            let len = size(text(&"x".repeat(n)));
            assert_eq!((len - 96 - 16) % PAD_BLOCK, 0, "{n} chars gave {len} bytes");
        }
        assert!(size(text(&"x".repeat(1000))) > medium);
    }

    #[test]
    fn a_v4_body_is_deniable_yet_still_names_its_sender() {
        use crate::bundle::capability::PQ_RATCHET;
        use crate::pq::PqPrekeySecret;
        let alice = Identity::generate();
        let bob = Identity::generate();
        let signed = PrekeySecret::generate(1, 0);
        let pq = PqPrekeySecret::generate(2, 0);
        let bob_bundle = bob
            .key_bundle_with(Prekeys {
                signed: signed.signed_by(&bob),
                one_time: Vec::new(),
                pq_signed: Some(pq.signed_by(&bob)),
                pq_one_time: Vec::new(),
            })
            .with_caps(&bob, vec![PQ_RATCHET.to_owned()]);
        assert!(bob_bundle.verify().is_ok() && bob_bundle.supports_pq_ratchet());

        let (mut alice_session, init) = Session::initiate(&alice, &bob_bundle).unwrap();
        assert_eq!(alice_session.body_version(), 4);
        let inner = Body::plain(text("deniable"), 9, Sequence::default())
            .encode()
            .unwrap();
        let message = alice_session.encrypt(&inner).unwrap();
        let body = Body::Ratchet(RatchetBody {
            v: 4,
            session: *alice_session.id(),
            init: Some(init.clone()),
            message,
        });
        // A v4 body is sealed without a sealed-layer signature.
        let env = seal_bytes_unsigned(&alice, &bob_bundle, &body.encode().unwrap()).unwrap();

        let opened = open_bytes(&bob, &env).unwrap();
        assert!(!opened.signed, "a v4 body is deniable");
        assert_eq!(
            opened.from,
            alice.user_id(),
            "but still routed to its sender"
        );
        // The session it decrypts under is what authenticates the sender.
        let Body::Ratchet(ratchet) = Body::decode(&opened.body).unwrap() else {
            panic!("expected a ratchet body");
        };
        assert_eq!(ratchet.v, 4);
        let mut bob_session = Session::respond(
            &bob,
            &alice.user_id(),
            &signed,
            None,
            Some(&pq),
            &init,
            true,
        )
        .unwrap();
        let inner_plain = bob_session.decrypt(&ratchet.message).unwrap();
        let Body::Plain { content, .. } = Body::decode(&inner_plain).unwrap() else {
            panic!("expected a plain body inside");
        };
        assert_eq!(content, text("deniable"));

        // A plain (v1) body may not be sent unsigned: it has nothing else to
        // authenticate it, so open_bytes rejects the zero signature.
        let plain = seal_bytes_unsigned(
            &alice,
            &bob.key_bundle(),
            &Body::plain(text("x"), 0, Sequence::default())
                .encode()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            open_bytes(&bob, &plain).err(),
            Some(ProtocolError::InvalidSignature)
        );
    }

    #[test]
    fn a_group_body_is_unsigned_at_the_sealed_layer_and_sized_like_a_text() {
        use crate::group::{GroupBody, GroupId, GroupKind};
        let alice = Identity::generate();
        let bob = Identity::generate();
        let group = GroupId::generate();
        // An application message the size the spike measured for a short text.
        let body = Body::Group(GroupBody::inline(
            group,
            GroupKind::Message,
            vec![0x17; 156],
        ));
        let env = seal_bytes_unsigned(&alice, &bob.key_bundle(), &body.encode().unwrap()).unwrap();
        let opened = open_bytes(&bob, &env).unwrap();
        assert!(!opened.signed);
        assert_eq!(opened.from, alice.user_id());
        let Body::Group(back) = Body::decode(&opened.body).unwrap() else {
            panic!("expected a group body");
        };
        assert_eq!(back.group, group);
        assert_eq!(back.mls.as_deref(), Some(&[0x17u8; 156][..]));
        // The same size on the wire as a short one-to-one text.
        let text_size = seal(&alice, &bob.key_bundle(), text("hi"), 0)
            .unwrap()
            .ciphertext
            .len();
        assert_eq!(env.ciphertext.len(), text_size + PAD_BLOCK);
        // Sealing by id and sealing key alone, as the tree lists members,
        // gives the same result.
        let by_key = seal_bytes_unsigned_to(
            &alice,
            bob.user_id(),
            &bob.dh_public(),
            &body.encode().unwrap(),
        )
        .unwrap();
        assert_eq!(open_bytes(&bob, &by_key).unwrap().from, alice.user_id());
        // A signed group body opens too (the signature is simply not needed).
        let signed = seal_bytes(&alice, &bob.key_bundle(), &body.encode().unwrap()).unwrap();
        assert!(!open_bytes(&bob, &signed).unwrap().signed);
        // The v1 opener refuses it, and a malformed group body never encodes.
        assert!(open(&bob, &env).is_err());
        assert!(
            Body::Group(GroupBody::inline(group, GroupKind::Join, vec![1]))
                .encode()
                .is_err()
        );
        assert!(Body::decode(br#"{"v":5,"group":"AAAA","kind":"message"}"#).is_err());
    }

    #[test]
    fn ratchet_bodies_ride_inside_the_sealed_layer() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let signed = PrekeySecret::generate(1, 0);
        let bob_bundle =
            bob.key_bundle_with(Prekeys::classical(signed.signed_by(&bob), Vec::new()));
        let (mut alice_session, init) = Session::initiate(&alice, &bob_bundle).unwrap();
        let inner = Body::plain(text("ratcheted"), 9, Sequence { epoch: 3, seq: 1 })
            .encode()
            .unwrap();
        let message = alice_session.encrypt(&inner).unwrap();
        let body = Body::Ratchet(RatchetBody {
            v: 2,
            session: *alice_session.id(),
            init: Some(init.clone()),
            message,
        });
        let env = seal_bytes(&alice, &bob_bundle, &body.encode().unwrap()).unwrap();

        // The v1 opener refuses it; the raw opener hands the body over.
        assert!(open(&bob, &env).is_err());
        let opened = open_bytes(&bob, &env).unwrap();
        assert_eq!(opened.from, alice.user_id());
        let Body::Ratchet(ratchet) = Body::decode(&opened.body).unwrap() else {
            panic!("expected a ratchet body");
        };
        assert_eq!(ratchet.init, Some(init.clone()));
        let mut bob_session =
            Session::respond(&bob, &alice.user_id(), &signed, None, None, &init, false).unwrap();
        let plain = bob_session.decrypt(&ratchet.message).unwrap();
        let Body::Plain {
            content, sequence, ..
        } = Body::decode(&plain).unwrap()
        else {
            panic!("expected a plain body inside");
        };
        assert_eq!(content, text("ratcheted"));
        assert_eq!(sequence.seq, 1);
    }

    /// A file's own numbers are checked where the body is parsed.
    ///
    /// The group half of the protocol has always done this
    /// (`BlobRef::validate`); the conversation half validated only
    /// `reply_to`, and left size, chunk count and the blob id to the
    /// client, which checks them on every path that fetches a file. That
    /// made the rule real but dependent on one caller remembering it.
    #[test]
    fn a_file_is_checked_where_it_is_parsed() {
        let file = |size: u64, chunks: u32, blob: &str| Content::File {
            name: "photo.jpg".into(),
            size,
            blob: blob.into(),
            key: crate::blob::BlobKey::from_parts([1u8; 32], [2u8; 24]),
            chunks,
            sha256: [3u8; 32],
            reply_to: None,
        };
        let good = "00112233445566778899aabbccddeeff";

        // What an honest client sends.
        file(1, 1, good).check().expect("a one-byte file");
        file(0, 1, good)
            .check()
            .expect("an empty file, which has one chunk and is a thing people send");
        let big = crate::blob::MAX_FILE_BYTES;
        file(big, crate::blob::chunk_count(big), good)
            .check()
            .expect("a file at the cap");

        // And what nobody honest does.
        assert!(
            file(big + 1, crate::blob::chunk_count(big), good)
                .check()
                .is_err()
        );
        assert!(
            file(1024, 9999, good).check().is_err(),
            "a chunk count that does not follow from the size"
        );
        assert!(file(1024, 0, good).check().is_err(), "no chunks at all");
        for bad in [
            "",
            "nothex",
            &"0".repeat(31),
            &"0".repeat(33),
            "00112233445566778899aabbccddeegg",
        ] {
            assert!(
                file(1024, crate::blob::chunk_count(1024), bad)
                    .check()
                    .is_err(),
                "blob id {bad:?} was accepted"
            );
        }
    }

    /// A ratchet body is checked where it is parsed, not only where its
    /// parts are used.
    ///
    /// Every one of these was already refused somewhere further in --
    /// inside the decrypt path, or inside `Session::accept`. The point is
    /// that a body which never reaches those, because it names a session
    /// or a prekey this client does not hold, used to be carried around
    /// unexamined. `decode` is where every body passes.
    #[test]
    fn a_ratchet_body_is_refused_at_the_boundary_not_only_at_the_point_of_use() {
        let base = serde_json::json!({
            "v": 2,
            "session": crate::encoding::to_base64(&[7u8; 16]),
            "message": {
                "header": {
                    "dh": crate::encoding::to_base64(&[1u8; 32]),
                    "pn": 0,
                    "n": 0,
                },
                "ciphertext": crate::encoding::to_base64(b"nothing readable"),
            }
        });
        // The shape itself is fine.
        Body::decode(base.to_string().as_bytes()).expect("a well-formed v2 body parses");

        let refused = |mutate: &dyn Fn(&mut serde_json::Value), what: &str| {
            let mut body = base.clone();
            mutate(&mut body);
            let got = Body::decode(body.to_string().as_bytes());
            assert!(
                matches!(got, Err(ProtocolError::Malformed(_))),
                "{what} was accepted at the boundary"
            );
        };

        // An ML-KEM ratchet key of the wrong length. The associated data
        // concatenates these without a length prefix, which is why the
        // lengths are fixed rather than merely expected.
        refused(
            &|b| {
                b["message"]["header"]["kem"] =
                    serde_json::json!(crate::encoding::to_base64(&[0u8; 8]))
            },
            "a short ML-KEM ratchet key",
        );
        refused(
            &|b| {
                b["message"]["header"]["kem_ct"] =
                    serde_json::json!(crate::encoding::to_base64(&[0u8; 8]))
            },
            "a short ML-KEM chain ciphertext",
        );

        // A handshake whose post-quantum half is only half there: the
        // ciphertext says one thing and the absent prekey id another.
        refused(
            &|b| {
                b["init"] = serde_json::json!({
                    "identity_dh": crate::encoding::to_base64(&[2u8; 32]),
                    "ephemeral": crate::encoding::to_base64(&[3u8; 32]),
                    "signed_prekey_id": 1,
                    "kem_ciphertext": crate::encoding::to_base64(&[0u8; 1088]),
                })
            },
            "a handshake with a ciphertext and no prekey id",
        );
        refused(
            &|b| {
                b["init"] = serde_json::json!({
                    "identity_dh": crate::encoding::to_base64(&[2u8; 32]),
                    "ephemeral": crate::encoding::to_base64(&[3u8; 32]),
                    "signed_prekey_id": 1,
                    "pq_prekey_id": 4,
                    "kem_ciphertext": crate::encoding::to_base64(&[0u8; 9]),
                })
            },
            "a handshake ML-KEM ciphertext of the wrong length",
        );

        // A v4 handshake with no key-binding signature. A v4 body is not
        // signed at the sealed layer, so without this nothing ties the
        // initiator's key to the sender.
        refused(
            &|b| {
                b["v"] = serde_json::json!(4);
                b["init"] = serde_json::json!({
                    "identity_dh": crate::encoding::to_base64(&[2u8; 32]),
                    "ephemeral": crate::encoding::to_base64(&[3u8; 32]),
                    "signed_prekey_id": 1,
                    "pq_prekey_id": 4,
                    "kem_ciphertext": crate::encoding::to_base64(&[0u8; 1088]),
                })
            },
            "an unsigned v4 handshake",
        );

        // And a v2 handshake without one is still fine: its envelope
        // signature does that job.
        let mut ok = base.clone();
        ok["init"] = serde_json::json!({
            "identity_dh": crate::encoding::to_base64(&[2u8; 32]),
            "ephemeral": crate::encoding::to_base64(&[3u8; 32]),
            "signed_prekey_id": 1,
        });
        Body::decode(ok.to_string().as_bytes()).expect("a classical v2 handshake still parses");
    }
}
