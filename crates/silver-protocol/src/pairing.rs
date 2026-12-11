//! Pairing by short code (`docs/PROTOCOL.md` section 7.7,
//! `docs/design/pairing.md`).
//!
//! One person asks the relay for a nameplate, a small number, and shows a
//! code such as `417-maple-walnut`: the nameplate and two words of the
//! word list ([`crate::words`]). The other types it. Both meet at the
//! nameplate on the relay and run CPace (draft-irtf-cfrg-cpace-21, the
//! ristretto255 and SHA-512 suite) with the whole code as the password,
//! so each ends with the same key only if both used the same code. The
//! relay, and anyone else, learns nothing from watching that would let
//! them test guesses offline; each guess costs a live join, and the relay
//! allows one join per nameplate.
//!
//! On the agreed key each side sends a confirmation, then an [`Offer`]
//! sealed to the other: its account id, its relay, a suggested name, and
//! a signature by the key it holds over this exchange, so the id offered
//! is one the sender has the key for. What to do with an offer (look the
//! bundle up, pin it) is the client's.
//!
//! The CPace functions follow the draft's own definitions and are checked
//! against its test vectors (appendix B.3) below.

use std::fmt;
use std::str::FromStr;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::ProtocolError;
use crate::device::DeviceCertificate;
use crate::encoding::b64_array;
use crate::identity::{Identity, UserId};
use crate::rng::OsRng;
use crate::words;

// --- CPace on ristretto255 with SHA-512 -------------------------------------

/// The suite's domain-separation identifier, `G.DSI`.
pub const CPACE_DSI: &[u8] = b"CPaceRistretto255";
/// SHA-512's input block size, `H.s_in_bytes`.
const SHA512_BLOCK_BYTES: usize = 128;
/// The encoding of the neutral element, `G.I`.
pub const IDENTITY: [u8; 32] = [0; 32];

/// `prepend_len`: the LEB128 encoding of the length, then the bytes.
pub fn prepend_len(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 2);
    let mut length = data.len();
    loop {
        if length < 128 {
            out.push(length as u8);
        } else {
            out.push((length & 0x7f) as u8 | 0x80);
        }
        length >>= 7;
        if length == 0 {
            break;
        }
    }
    out.extend_from_slice(data);
    out
}

/// `lv_cat`: each part with its length prepended, one after another.
pub fn lv_cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|part| prepend_len(part)).collect()
}

/// `generator_string`: the inputs, length-prefixed, with zero padding
/// after the password so that the domain and the password fill the first
/// hash block.
pub fn generator_string(dsi: &[u8], prs: &[u8], ci: &[u8], sid: &[u8]) -> Vec<u8> {
    let len_zpad = SHA512_BLOCK_BYTES
        .saturating_sub(1)
        .saturating_sub(prepend_len(prs).len())
        .saturating_sub(prepend_len(dsi).len());
    lv_cat(&[dsi, prs, &vec![0u8; len_zpad], ci, sid])
}

/// `G.calculate_generator`: the generator string hashed to 64 bytes and
/// mapped onto the group by ristretto255's element derivation.
pub fn calculate_generator(prs: &[u8], ci: &[u8], sid: &[u8]) -> RistrettoPoint {
    let mut gen_str = Zeroizing::new(generator_string(CPACE_DSI, prs, ci, sid));
    let hash: [u8; 64] = Sha512::digest(&*gen_str).into();
    gen_str.zeroize();
    RistrettoPoint::from_uniform_bytes(&hash)
}

/// `G.sample_scalar`, as the draft recommends: 32 random bytes with every
/// bit above the 252nd cleared, read little-endian. Such a value is below
/// the group order, so it is a canonical scalar; zero is drawn again.
pub fn sample_scalar() -> Scalar {
    loop {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *bytes);
        bytes[31] &= 0x0f;
        let scalar = Scalar::from_bytes_mod_order(*bytes);
        if scalar != Scalar::ZERO {
            return scalar;
        }
    }
}

/// `G.scalar_mult`: `y * g`, encoded.
pub fn scalar_mult(y: &Scalar, g: &RistrettoPoint) -> [u8; 32] {
    (g * y).compress().to_bytes()
}

/// `G.scalar_mult_vfy`: `y * decode(x)`, encoded; the neutral element
/// when `x` is not the canonical encoding of a group element.
pub fn scalar_mult_vfy(y: &Scalar, x: &[u8; 32]) -> [u8; 32] {
    match CompressedRistretto(*x).decompress() {
        Some(point) => (point * y).compress().to_bytes(),
        None => IDENTITY,
    }
}

/// `transcript_ir`: the initiator's message and associated data, then the
/// responder's.
pub fn transcript_ir(ya: &[u8], ada: &[u8], yb: &[u8], adb: &[u8]) -> Vec<u8> {
    let mut out = lv_cat(&[ya, ada]);
    out.extend(lv_cat(&[yb, adb]));
    out
}

/// The intermediate session key, `ISK`, for the initiator-responder
/// transcript.
pub fn isk(sid: &[u8], k: &[u8; 32], transcript: &[u8]) -> Zeroizing<[u8; 64]> {
    let dsi = [CPACE_DSI, b"_ISK"].concat();
    let mut hash = Sha512::new();
    hash.update(lv_cat(&[&dsi, sid, k]));
    hash.update(transcript);
    Zeroizing::new(hash.finalize().into())
}

/// The draft's optional session identifier output, which both sides
/// compute alike from the transcript: what a signature over the exchange
/// signs.
pub fn sid_output(transcript: &[u8]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(b"CPaceSidOutput");
    hash.update(transcript);
    hash.finalize().into()
}

// --- the code ---------------------------------------------------------------

/// Words in a code after the nameplate: 22 bits.
pub const CODE_WORDS: usize = 2;
/// Largest nameplate a code may carry. The relay hands out the smallest
/// free one and holds far fewer open at once.
pub const MAX_NAMEPLATE: u32 = 999_999;
/// How long a nameplate stays open, from when it was handed out.
pub const PAIRING_LIFETIME_SECS: u64 = 10 * 60;
/// Messages one side may send through the relay in one pairing.
pub const MAX_PAIR_MESSAGES: usize = 4;
/// Largest message one side may send through the relay.
pub const MAX_PAIR_MESSAGE_BYTES: usize = 4 * 1024;
/// Bytes of the session id the relay hands out with a nameplate.
pub const SESSION_BYTES: usize = 16;

/// A pairing code: the relay's nameplate and two words, written
/// `417-maple-walnut`.
#[derive(Clone, PartialEq, Eq)]
pub struct Code {
    pub nameplate: u32,
    words: [&'static str; CODE_WORDS],
}

impl Code {
    /// A fresh code for `nameplate`, its words drawn uniformly.
    pub fn new(nameplate: u32) -> Self {
        let list = words::list();
        let pick = || list[(OsRng.next_u32() as usize) & (words::COUNT - 1)];
        Self {
            nameplate,
            words: [pick(), pick()],
        }
    }

    /// The password the exchange runs on: the code as it is written, so
    /// however it was typed, the same code gives the same bytes.
    fn password(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.to_string().into_bytes())
    }
}

// The words are the secret half: kept out of logs.
impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Code({}-…)", self.nameplate)
    }
}

impl fmt::Display for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.nameplate)?;
        for word in &self.words {
            write!(f, "-{word}")?;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CodeError {
    #[error("a code starts with a number, such as 417-maple-walnut")]
    NoNameplate,
    #[error("a code has a number and two words, such as 417-maple-walnut")]
    WordCount,
    #[error("\"{0}\" is not one of the code words; check the spelling")]
    UnknownWord(String),
}

impl FromStr for Code {
    type Err = CodeError;

    /// Reads a code however it was typed: dashes, spaces or commas between
    /// the parts, any case, and each word as its first four letters or
    /// more.
    fn from_str(text: &str) -> Result<Self, CodeError> {
        let mut parts = text
            .split(|c: char| c.is_whitespace() || c == '-' || c == ',')
            .filter(|part| !part.is_empty());
        let nameplate = parts
            .next()
            .filter(|n| n.len() <= 6 && n.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|n| n.parse::<u32>().ok())
            .filter(|n| (1..=MAX_NAMEPLATE).contains(n))
            .ok_or(CodeError::NoNameplate)?;
        let typed: Vec<&str> = parts.collect();
        if typed.len() != CODE_WORDS {
            return Err(CodeError::WordCount);
        }
        let mut words = [""; CODE_WORDS];
        for (slot, word) in words.iter_mut().zip(&typed) {
            *slot = words::complete(word)
                .ok_or_else(|| CodeError::UnknownWord(word.chars().take(24).collect()))?;
        }
        Ok(Self { nameplate, words })
    }
}

// --- the exchange -----------------------------------------------------------

/// Which side of the exchange: the one who asked for the nameplate and
/// showed the code (CPace's initiator), or the one who typed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Opener,
    Joiner,
}

impl Role {
    /// The associated data each side sends with its point.
    fn ad(self) -> &'static [u8] {
        match self {
            Role::Opener => b"opener",
            Role::Joiner => b"joiner",
        }
    }

    fn other(self) -> Role {
        match self {
            Role::Opener => Role::Joiner,
            Role::Joiner => Role::Opener,
        }
    }
}

/// The channel identifier: the protocol, both roles and the relay's host
/// name as normalised by [`crate::wire::normalize_host`], so a code used
/// at one relay agrees on nothing at another.
pub const PAIRING_DOMAIN: &[u8] = b"silver-messenger/v1/pairing";
/// What an offer's signature is made under.
pub const OFFER_DOMAIN: &[u8] = b"silver-messenger/v1/pairing-offer";
/// The info string of the keys derived from the agreed key.
pub const KEYS_INFO: &[u8] = b"silver-messenger/v1/pairing-keys";

/// The channel identifier `CI` for a relay reached as `host`.
pub fn channel_id(host: &str) -> Vec<u8> {
    lv_cat(&[
        PAIRING_DOMAIN,
        Role::Opener.ad(),
        Role::Joiner.ad(),
        host.as_bytes(),
    ])
}

/// One side's half of a CPace run: started with the code, waiting for the
/// other side's point.
pub struct Exchange {
    role: Role,
    y: Scalar,
    own: [u8; 32],
    session: [u8; SESSION_BYTES],
}

impl Drop for Exchange {
    fn drop(&mut self) {
        self.y.zeroize();
    }
}

impl Exchange {
    /// Start: compute the generator from the code, the session id the
    /// relay handed out and the relay's host, and this side's point.
    pub fn start(role: Role, code: &Code, session: &[u8; SESSION_BYTES], host: &str) -> Self {
        Self::start_with(role, code, session, host, sample_scalar())
    }

    /// [`Exchange::start`] with the scalar given rather than drawn, for
    /// the test vectors (`docs/vectors/pairing.json`).
    pub fn start_with(
        role: Role,
        code: &Code,
        session: &[u8; SESSION_BYTES],
        host: &str,
        y: Scalar,
    ) -> Self {
        let g = calculate_generator(&code.password(), &channel_id(host), session);
        let own = scalar_mult(&y, &g);
        Self {
            role,
            y,
            own,
            session: *session,
        }
    }

    /// The point to send to the other side.
    pub fn message(&self) -> [u8; 32] {
        self.own
    }

    /// Finish with the other side's point. Fails when it is not a valid
    /// encoding or gives the neutral element, as the draft requires.
    pub fn finish(self, theirs: &[u8; 32]) -> Result<Agreed, PairError> {
        let k = Zeroizing::new(scalar_mult_vfy(&self.y, theirs));
        if *k == IDENTITY {
            return Err(PairError::BadPoint);
        }
        let (ya, yb) = match self.role {
            Role::Opener => (&self.own, theirs),
            Role::Joiner => (theirs, &self.own),
        };
        let transcript = transcript_ir(ya, Role::Opener.ad(), yb, Role::Joiner.ad());
        let isk = isk(&self.session, &k, &transcript);
        let mut okm = Zeroizing::new([0u8; 128]);
        Hkdf::<Sha512>::new(None, &*isk)
            .expand(KEYS_INFO, &mut *okm)
            .expect("128 bytes is a valid length for HKDF-SHA-512");
        let key = |i: usize| -> [u8; 32] { okm[i * 32..(i + 1) * 32].try_into().expect("32") };
        Ok(Agreed {
            role: self.role,
            confirm: Zeroizing::new([key(0), key(1)]),
            seal: Zeroizing::new([key(2), key(3)]),
            sid: sid_output(&transcript),
        })
    }
}

/// Both points exchanged: the keys for confirming and for the offers.
/// Index 0 of each pair is the opener's, 1 the joiner's.
pub struct Agreed {
    role: Role,
    confirm: Zeroizing<[[u8; 32]; 2]>,
    seal: Zeroizing<[[u8; 32]; 2]>,
    sid: [u8; 64],
}

fn index(role: Role) -> usize {
    match role {
        Role::Opener => 0,
        Role::Joiner => 1,
    }
}

type HmacSha512 = Hmac<Sha512>;

impl Agreed {
    fn confirmation_mac(&self, role: Role) -> HmacSha512 {
        let mut mac = <HmacSha512 as hmac::KeyInit>::new_from_slice(&self.confirm[index(role)])
            .expect("any key length");
        mac.update(Role::ad(role));
        mac.update(&self.sid);
        mac
    }

    /// This side's key confirmation: an HMAC over the exchange under its
    /// own confirmation key, cut to 32 bytes.
    pub fn confirmation(&self) -> [u8; 32] {
        let tag = self.confirmation_mac(self.role).finalize().into_bytes();
        tag[..32].try_into().expect("32 bytes")
    }

    /// Check the other side's confirmation, in constant time. A mismatch
    /// means the two used different codes: a typo, or someone else's
    /// guess.
    pub fn check_confirmation(&self, tag: &[u8]) -> Result<(), PairError> {
        if tag.len() != 32 {
            return Err(PairError::Mismatch);
        }
        self.confirmation_mac(self.role.other())
            .verify_truncated_left(tag)
            .map_err(|_| PairError::Mismatch)
    }

    /// A value both sides share and nobody else can compute, for showing
    /// the same thing on both screens if they want to compare.
    pub fn session_output(&self) -> &[u8; 64] {
        &self.sid
    }

    /// Sign `offer` for this exchange with `identity` (the account's key,
    /// or a linked device's together with its certificate) and seal it to
    /// the other side. Each side's seal key is used once, so the nonce is
    /// fixed.
    pub fn seal_offer(&self, identity: &Identity, mut offer: Offer) -> Result<Vec<u8>, PairError> {
        offer.signature = identity.sign(OFFER_DOMAIN, &offer.signed_bytes(&self.sid, self.role));
        let plain = Zeroizing::new(
            serde_json::to_vec(&offer).map_err(|e| PairError::Malformed(e.to_string()))?,
        );
        if plain.len() > MAX_OFFER_BYTES {
            return Err(PairError::Malformed("the offer is too large".into()));
        }
        let cipher =
            ChaCha20Poly1305::new_from_slice(&self.seal[index(self.role)]).expect("a 32-byte key");
        cipher
            .encrypt(
                &Nonce::default(),
                Payload {
                    msg: &plain,
                    aad: &self.sid,
                },
            )
            .map_err(|_| PairError::Malformed("sealing the offer failed".into()))
    }

    /// Open and check the other side's offer: its signature must be by the
    /// account it names, or by a device that account certified, over this
    /// exchange.
    pub fn open_offer(&self, sealed: &[u8]) -> Result<Offer, PairError> {
        if sealed.len() > MAX_OFFER_BYTES + 16 {
            return Err(PairError::Malformed("the offer is too large".into()));
        }
        let cipher = ChaCha20Poly1305::new_from_slice(&self.seal[index(self.role.other())])
            .expect("a 32-byte key");
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::default(),
                    Payload {
                        msg: sealed,
                        aad: &self.sid,
                    },
                )
                .map_err(|_| PairError::Mismatch)?,
        );
        let offer: Offer =
            serde_json::from_slice(&plain).map_err(|e| PairError::Malformed(e.to_string()))?;
        offer.verify(&self.sid, self.role.other())?;
        Ok(offer)
    }
}

/// Largest offer, as JSON before sealing; the relay carries at most
/// [`MAX_PAIR_MESSAGE_BYTES`] a message.
pub const MAX_OFFER_BYTES: usize = 3 * 1024;
/// Longest suggested name, in bytes.
pub const MAX_OFFER_NAME_BYTES: usize = 64;
/// Longest relay URL an offer may carry.
pub const MAX_OFFER_RELAY_BYTES: usize = 256;

/// What each side tells the other once the code matched.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    /// The account to add.
    pub account: UserId,
    /// The relay the account uses.
    pub relay: String,
    /// The name the sender suggests for themself; the receiver filters it
    /// as it filters an alias, and may ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// For a linked device: the certificate its account signed for it,
    /// counter-signed by the device. The signature below is then the
    /// device's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceCertificate>,
    /// Over [`OFFER_DOMAIN`], the exchange, the sender's role and the
    /// fields above; filled in by [`Agreed::seal_offer`].
    #[serde(with = "b64_array")]
    pub signature: [u8; 64],
}

impl Offer {
    pub fn new(account: UserId, relay: String, name: Option<String>) -> Self {
        Self {
            account,
            relay,
            name,
            device: None,
            signature: [0; 64],
        }
    }

    /// `sid (64) || role (1) || account (32) || lv_cat(relay, name,
    /// device certificate encoding)`.
    fn signed_bytes(&self, sid: &[u8; 64], role: Role) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(sid);
        out.push(index(role) as u8);
        out.extend_from_slice(self.account.as_bytes());
        let device = self.device.as_ref().map(DeviceCertificate::encode);
        out.extend(lv_cat(&[
            self.relay.as_bytes(),
            self.name.as_deref().unwrap_or_default().as_bytes(),
            device.as_deref().unwrap_or_default(),
        ]));
        out
    }

    fn verify(&self, sid: &[u8; 64], role: Role) -> Result<(), PairError> {
        if self.relay.len() > MAX_OFFER_RELAY_BYTES
            || self
                .name
                .as_ref()
                .is_some_and(|n| n.len() > MAX_OFFER_NAME_BYTES)
        {
            return Err(PairError::Malformed("an offer field is too long".into()));
        }
        let signer = match &self.device {
            None => self.account,
            Some(cert) => {
                cert.verify_presented().map_err(PairError::Protocol)?;
                if cert.account != self.account {
                    return Err(PairError::Malformed(
                        "the device certificate is for another account".into(),
                    ));
                }
                cert.device
            }
        };
        signer
            .verify(OFFER_DOMAIN, &self.signed_bytes(sid, role), &self.signature)
            .map_err(|_| PairError::BadSignature)
    }
}

/// One message of the exchange as it goes through the relay: a tag byte,
/// then the point, the confirmation or the sealed offer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PairMessage {
    Point([u8; 32]),
    Confirm([u8; 32]),
    Offer(Vec<u8>),
}

impl PairMessage {
    pub fn encode(&self) -> Vec<u8> {
        let (tag, body): (u8, &[u8]) = match self {
            PairMessage::Point(p) => (1, p),
            PairMessage::Confirm(c) => (2, c),
            PairMessage::Offer(o) => (3, o),
        };
        let mut out = Vec::with_capacity(1 + body.len());
        out.push(tag);
        out.extend_from_slice(body);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, PairError> {
        let malformed = || PairError::Malformed("not a pairing message".into());
        let (&tag, body) = bytes.split_first().ok_or_else(malformed)?;
        match tag {
            1 => Ok(PairMessage::Point(
                body.try_into().map_err(|_| malformed())?,
            )),
            2 => Ok(PairMessage::Confirm(
                body.try_into().map_err(|_| malformed())?,
            )),
            3 if body.len() <= MAX_PAIR_MESSAGE_BYTES => Ok(PairMessage::Offer(body.to_vec())),
            _ => Err(malformed()),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PairError {
    /// The two sides did not use the same code.
    #[error("the code did not match")]
    Mismatch,
    /// The other side's point was not a valid group element, or gave the
    /// neutral element.
    #[error("the other side sent an invalid point")]
    BadPoint,
    #[error("the offer's signature does not verify")]
    BadSignature,
    #[error("malformed pairing message: {0}")]
    Malformed(String),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn arr32(s: &str) -> [u8; 32] {
        hex(s).try_into().unwrap()
    }

    // draft-irtf-cfrg-cpace-21, appendix A.1.
    #[test]
    fn string_utilities_match_the_draft() {
        assert_eq!(prepend_len(b""), hex("00"));
        assert_eq!(prepend_len(b"1234"), hex("0431323334"));
        let r127: Vec<u8> = (0..127).collect();
        assert_eq!(prepend_len(&r127)[..1], [0x7f]);
        let r128: Vec<u8> = (0..128).collect();
        assert_eq!(prepend_len(&r128)[..2], [0x80, 0x01]);
        assert_eq!(
            lv_cat(&[b"1234", b"5", b"", b"678"]),
            hex("043132333401350003363738")
        );
        assert_eq!(
            transcript_ir(b"123", b"PartyA", b"234", b"PartyB"),
            hex("03313233065061727479410332333406506172747942")
        );
    }

    // Appendix B.3: CPace with ristretto255 and SHA-512.
    const PRS: &[u8] = b"Password";
    const CI: &str = "0b415f696e69746961746f720b425f726573706f6e646572";
    const SID: &str = "7e4b4791d6a8ef019b936c79fb7f2c57";
    const YA: &str = "da3d23700a9e5699258aef94dc060dfda5ebb61f02a5ea77fad53f4ff0976d08";
    const YB: &str = "d2316b454718c35362d83d69df6320f38578ed5984651435e2949762d900b80d";

    #[test]
    fn the_draft_ristretto255_vectors_come_out() {
        let ci = hex(CI);
        let sid = hex(SID);
        let gen_str = generator_string(CPACE_DSI, PRS, &ci, &sid);
        assert_eq!(gen_str.len(), 170);
        assert_eq!(
            Sha512::digest(&gen_str).to_vec(),
            hex("da6d3ddc8802fca9058755ffd3ebde08a9c2c74945901a258482a288
                 b6663af06bf645c93cd1c51512307199c80e84908916d983b34af772
                 05f90851a657ee27")
        );
        let g = calculate_generator(PRS, &ci, &sid);
        assert_eq!(
            g.compress().to_bytes(),
            arr32("222b6b195fe84b1652badb6f6a3ae3d24341e7306967f0b8115b40d5698c7e56")
        );

        let ya = Scalar::from_bytes_mod_order(arr32(YA));
        let yb = Scalar::from_bytes_mod_order(arr32(YB));
        let a = scalar_mult(&ya, &g);
        let b = scalar_mult(&yb, &g);
        assert_eq!(
            a,
            arr32("d6bac480f2c386c394efc7c47adb9925dcd2630b64f240c50f8d0eec482b9157")
        );
        assert_eq!(
            b,
            arr32("3ea7e0b19560d7c0b0f5734f63b955286dfa8232b5ebe63324e2d9e7433f7258")
        );
        let k = arr32("80b69a8a76457ab6a4d7f887a4bf6b55a2f80ac19c333f917a05fc9887c8b40f");
        assert_eq!(scalar_mult_vfy(&ya, &b), k);
        assert_eq!(scalar_mult_vfy(&yb, &a), k);

        let transcript = transcript_ir(&a, b"ADa", &b, b"ADb");
        assert_eq!(transcript.len(), 74);
        assert_eq!(
            isk(&sid, &k, &transcript).to_vec(),
            hex("b69effbf61b51d56401c0f65601abe428de8206feaaf0e32198896dc
                 ae7b35cd2b38950a39dfd5d4a79164614c2984f7daa460b588c1e80c
                 3fa2068af7900447")
        );
        assert_eq!(
            sid_output(&transcript).to_vec(),
            hex("bb1c449b35f0ea79a65c209f329a693d475e0ce2387bed9fe4b78f60
                 b2a27c219813fb2cfe175ef40d2222d9261e66da7d78f7c55a303b1b
                 8611dcdfab880c47")
        );
    }

    #[test]
    fn the_draft_scalar_mult_cases_come_out() {
        let s = Scalar::from_bytes_mod_order(arr32(
            "7cd0e075fa7955ba52c02759a6c90dbbfc10e6d40aea8d283e407d88cf538a05",
        ));
        let x = arr32("2c3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c");
        let expected = arr32("7c13645fe790a468f62c39beb7388e541d8405d1ade69d1778c5fe3e7f6b600e");
        let decoded = CompressedRistretto(x).decompress().unwrap();
        assert_eq!(scalar_mult(&s, &decoded), expected);
        assert_eq!(scalar_mult_vfy(&s, &x), expected);
        // B.3.11: an invalid encoding and the neutral element both give
        // the neutral element, which the exchange refuses.
        let invalid = arr32("2b3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c");
        assert_eq!(scalar_mult_vfy(&s, &invalid), IDENTITY);
        assert_eq!(scalar_mult_vfy(&s, &IDENTITY), IDENTITY);
    }

    #[test]
    fn codes_read_however_they_are_typed() {
        let code: Code = "417-maple-walnut".parse().unwrap();
        assert_eq!(code.nameplate, 417);
        assert_eq!(code.to_string(), "417-maple-walnut");
        for typed in [
            "417 maple walnut",
            " 417-MAPLE-Walnut ",
            "417, mapl waln",
            "417 - maple - walnut",
        ] {
            assert_eq!(typed.parse::<Code>().unwrap(), code, "{typed}");
        }
        assert_eq!("maple-walnut".parse::<Code>(), Err(CodeError::NoNameplate));
        assert_eq!(
            "0-maple-walnut".parse::<Code>(),
            Err(CodeError::NoNameplate)
        );
        assert_eq!("417-maple".parse::<Code>(), Err(CodeError::WordCount));
        assert_eq!(
            "417-maple-walnut-zoo".parse::<Code>(),
            Err(CodeError::WordCount)
        );
        assert!(matches!(
            "417-maple-wolnut".parse::<Code>(),
            Err(CodeError::UnknownWord(_))
        ));
        let fresh = Code::new(9);
        assert_eq!(fresh.to_string().parse::<Code>().unwrap(), fresh);
        assert!(!format!("{fresh:?}").contains(fresh.words[0]));
    }

    fn run(code_a: &Code, code_b: &Code, host_a: &str, host_b: &str) -> (Agreed, Agreed) {
        let session = [7u8; SESSION_BYTES];
        let a = Exchange::start(Role::Opener, code_a, &session, host_a);
        let b = Exchange::start(Role::Joiner, code_b, &session, host_b);
        let (pa, pb) = (a.message(), b.message());
        (a.finish(&pb).unwrap(), b.finish(&pa).unwrap())
    }

    #[test]
    fn the_same_code_agrees_and_offers_cross() {
        let code = Code::new(417);
        let (a, b) = run(&code, &code, "relay.example", "relay.example");
        assert_eq!(a.session_output(), b.session_output());
        b.check_confirmation(&a.confirmation()).unwrap();
        a.check_confirmation(&b.confirmation()).unwrap();
        // A side's own confirmation is not taken back as the other's.
        assert!(a.check_confirmation(&a.confirmation()).is_err());

        let alice = Identity::generate();
        let sealed = a
            .seal_offer(
                &alice,
                Offer::new(
                    alice.user_id(),
                    "wss://relay.example".into(),
                    Some("Alice".into()),
                ),
            )
            .unwrap();
        let offer = b.open_offer(&sealed).unwrap();
        assert_eq!(offer.account, alice.user_id());
        assert_eq!(offer.name.as_deref(), Some("Alice"));
        // Sealed to the other side: the sender cannot open its own.
        assert!(a.open_offer(&sealed).is_err());
    }

    #[test]
    fn another_code_or_relay_agrees_on_nothing() {
        let code = Code::new(417);
        let other: Code = format!(
            "417-{}",
            if code.words[0] == "abandon" {
                "ability-able"
            } else {
                "abandon-ability"
            }
        )
        .parse()
        .unwrap();
        for (a, b) in [
            run(&code, &other, "relay.example", "relay.example"),
            run(&code, &code, "relay.example", "other.example"),
        ] {
            assert!(matches!(
                b.check_confirmation(&a.confirmation()),
                Err(PairError::Mismatch)
            ));
            let alice = Identity::generate();
            let sealed = a
                .seal_offer(&alice, Offer::new(alice.user_id(), "wss://r".into(), None))
                .unwrap();
            assert!(matches!(b.open_offer(&sealed), Err(PairError::Mismatch)));
        }
    }

    #[test]
    fn invalid_points_end_the_exchange() {
        let code = Code::new(1);
        for bad in [
            IDENTITY,
            arr32("2b3c6b8c4f3800e7aef6864025b4ed79bd599117e427c41bd47d93d654b4a51c"),
            [0xff; 32],
        ] {
            let a = Exchange::start(Role::Opener, &code, &[0; SESSION_BYTES], "h");
            assert!(matches!(a.finish(&bad), Err(PairError::BadPoint)));
        }
    }

    #[test]
    fn an_offer_signed_by_someone_else_is_refused() {
        let code = Code::new(5);
        let (a, b) = run(&code, &code, "h", "h");
        let alice = Identity::generate();
        let mallory = Identity::generate();
        // Mallory names Alice's account and signs with her own key.
        let sealed = a
            .seal_offer(
                &mallory,
                Offer::new(alice.user_id(), "wss://h".into(), None),
            )
            .unwrap();
        assert!(matches!(
            b.open_offer(&sealed),
            Err(PairError::BadSignature)
        ));
    }

    #[test]
    fn a_linked_device_offers_its_account() {
        let code = Code::new(5);
        let (a, b) = run(&code, &code, "h", "h");
        let account = Identity::generate();
        let device = Identity::generate();
        let mut cert = account
            .certify_device(&device.user_id(), "laptop", 1)
            .unwrap();
        cert = device.countersign_device(&cert).unwrap();
        let mut offer = Offer::new(account.user_id(), "wss://h".into(), None);
        offer.device = Some(cert.clone());
        let sealed = a.seal_offer(&device, offer).unwrap();
        assert_eq!(b.open_offer(&sealed).unwrap().account, account.user_id());

        // The same certificate does not let another key speak for the
        // account.
        let (a, b) = run(&code, &code, "h", "h");
        let mut offer = Offer::new(account.user_id(), "wss://h".into(), None);
        offer.device = Some(cert);
        let sealed = a.seal_offer(&Identity::generate(), offer).unwrap();
        assert!(matches!(
            b.open_offer(&sealed),
            Err(PairError::BadSignature)
        ));
    }

    #[test]
    fn messages_round_trip_and_odd_ones_are_refused() {
        for message in [
            PairMessage::Point([1; 32]),
            PairMessage::Confirm([2; 32]),
            PairMessage::Offer(vec![3; 100]),
        ] {
            assert_eq!(PairMessage::decode(&message.encode()).unwrap(), message);
        }
        for bad in [&[][..], &[1, 2, 3], &[9; 33], &[2; 34]] {
            assert!(PairMessage::decode(bad).is_err());
        }
    }
}
