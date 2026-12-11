//! The conformance harness: replays the published test vectors in
//! `docs/vectors/*.json` against this crate and fails on any difference.
//!
//! Every file is a list of cases, each with the `inputs` another
//! implementation would start from and the `outputs` it must arrive at.
//! Where the crate draws randomness, the vector fixes it: a seed for the
//! deterministic generator below, and the documented order in which each
//! operation consumes it. Alongside the crate's own output, the harness
//! re-derives the intermediate values by hand (each Diffie–Hellman output,
//! each KDF step, each AEAD input), so a mismatch points at the step that
//! moved and the vector files double as a worked example of the protocol.
//!
//! `SILVER_WRITE_VECTORS=1 cargo test -p silver-protocol --test vectors`
//! rewrites the files from the inputs fixed here. A vector that changes is
//! a wire change: see `docs/vectors/README.md`.

use std::fmt::Debug;
use std::path::PathBuf;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand::Rng;
use rand::rand_core::{TryCryptoRng, TryRng};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::convert::Infallible;
use x25519_dalek::{PublicKey, StaticSecret};

use silver_protocol::blob::{BlobKey, seal_chunk};
use silver_protocol::bundle::{BUNDLE_CAPS_DOMAIN, BUNDLE_DOMAIN, capability as bundle_capability};
use silver_protocol::device::{
    DEVICE_DOMAIN, DEVICE_LIST_DOMAIN, DEVICE_REVOCATION_DOMAIN, DeviceCertificate,
    DeviceRevocation, LINK_KEY_INFO, PROVISION_DOMAIN, Sync, link_key as device_link_key,
    open_provision, seal_provision_with_rng,
};
use silver_protocol::encoding::{b64_array, b64_opt_array, from_base64, to_base64};
use silver_protocol::envelope::{
    Body, Content, ENVELOPE_DOMAIN, Envelope, RatchetBody, ReceiptKind, Sequence, capability,
    open_bytes, seal_bytes_unsigned_with_rng, seal_bytes_with_rng,
};
use silver_protocol::group::{
    BlobRef, EXTENSION_GROUP, EXTENSION_MAILBOX, EXTENSION_SEAL, GroupBody, GroupId, GroupKind,
    GroupPlaintext, INVITE_LINK_DOMAIN, ITEM_NONCE_BYTES, JOIN_PROOF_DOMAIN, MAILBOX_ITEM_DOMAIN,
    MAILBOX_KEY_LABEL, MAILBOX_LABEL, SEQUENCER_LABEL, SilverGroup, decode_seal_key,
    encode_seal_key, join_proof, link_key, mailbox_hash, open_item, seal_item_with_nonce,
    token_hash, verify_join_proof,
};
use silver_protocol::identity::IdentitySecrets;
use silver_protocol::lifecycle::{
    REVOCATION_DOMAIN, Revocation, SUCCESSION_ACCEPT_DOMAIN, SUCCESSION_DOMAIN, Succession,
};
use silver_protocol::pq::{KEM_SECRET_LEN, KemPublic, KemRatchetKey, PQ_PREKEY_DOMAIN};
use silver_protocol::prekey::{PrekeySecret, Prekeys, SIGNED_PREKEY_DOMAIN};
use silver_protocol::session::{InitHeader, RatchetHeader, RatchetMessage, Session, internals};
use silver_protocol::transparency::{
    EntryKind, LogEntry, LogHead, SUBJECT_DOMAIN, replay as replay_log, subject,
};
use silver_protocol::wire::{
    AUTH_BOUND_DOMAIN, AUTH_DOMAIN, auth_signature, auth_signature_bound, normalize_host,
};
use silver_protocol::{DhPublic, Identity, KeyBundle, PqPrekeySecret, UserId, safety_number};

// ---------------------------------------------------------------------------
// The generator the vectors fix randomness with

/// SHA-256 in counter mode: block `i` is `SHA-256(seed || i)` with `i` a
/// big-endian u64 from 0, and bytes are handed out from the blocks in order.
/// Not a generator for anything but vectors: it exists so the files depend
/// on nothing but SHA-256.
struct VectorRng {
    seed: [u8; 32],
    counter: u64,
    block: [u8; 32],
    used: usize,
}

impl VectorRng {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            seed,
            counter: 0,
            block: [0; 32],
            used: 32,
        }
    }

    fn draw<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        self.fill_bytes(&mut out);
        out
    }
}

impl TryRng for VectorRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_le_bytes(self.draw()))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_le_bytes(self.draw()))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Infallible> {
        for byte in dest {
            if self.used == 32 {
                let mut h = Sha256::new();
                h.update(self.seed);
                h.update(self.counter.to_be_bytes());
                self.block = h.finalize().into();
                self.counter += 1;
                self.used = 0;
            }
            *byte = self.block[self.used];
            self.used += 1;
        }
        Ok(())
    }
}

impl TryCryptoRng for VectorRng {}

// ---------------------------------------------------------------------------
// The file format and the runner

#[derive(Serialize, Deserialize)]
struct File<I, O> {
    description: String,
    cases: Vec<Case<I, O>>,
}

#[derive(Serialize, Deserialize)]
struct Case<I, O> {
    name: String,
    inputs: I,
    outputs: O,
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/vectors")
}

/// Replay every case of `file`: in check mode, from the inputs the file
/// holds (which must be the ones fixed here), comparing the outputs; with
/// `SILVER_WRITE_VECTORS` set, rewrite the file from the inputs fixed here.
fn run<I, O>(file: &str, description: &str, cases: Vec<(&str, I)>, replay: impl Fn(&I) -> O)
where
    I: Serialize + DeserializeOwned + PartialEq + Debug,
    O: Serialize + DeserializeOwned,
{
    let path = vectors_dir().join(file);
    if std::env::var_os("SILVER_WRITE_VECTORS").is_some() {
        let file = File {
            description: description.to_owned(),
            cases: cases
                .into_iter()
                .map(|(name, inputs)| {
                    let outputs = replay(&inputs);
                    Case {
                        name: name.to_owned(),
                        inputs,
                        outputs,
                    }
                })
                .collect(),
        };
        let mut text = serde_json::to_string_pretty(&file).unwrap();
        text.push('\n');
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        return;
    }
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    let loaded: File<I, O> = serde_json::from_str(&text)
        .unwrap_or_else(|e| panic!("{file} does not parse: {e} (regenerate it?)"));
    assert_eq!(
        loaded.description, description,
        "{file}: description drifted"
    );
    assert_eq!(
        loaded
            .cases
            .iter()
            .map(|c| c.name.as_str())
            .collect::<Vec<_>>(),
        cases.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
        "{file}: the cases on file are not the ones the harness fixes"
    );
    for (case, (_, inputs)) in loaded.cases.iter().zip(&cases) {
        assert_eq!(
            &case.inputs, inputs,
            "{file}#{}: inputs on file drifted from the harness",
            case.name
        );
        let actual = serde_json::to_value(replay(&case.inputs)).unwrap();
        let expected = serde_json::to_value(&case.outputs).unwrap();
        if actual != expected {
            panic!(
                "{file}#{}: outputs differ\n--- on file ---\n{}\n--- computed ---\n{}\n",
                case.name,
                serde_json::to_string_pretty(&expected).unwrap(),
                serde_json::to_string_pretty(&actual).unwrap()
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Shared pieces

/// Variable-length bytes, base64 in the files.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Bytes(Vec<u8>);

impl Serialize for Bytes {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&to_base64(&self.0))
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        from_base64(&s).map(Bytes).map_err(serde::de::Error::custom)
    }
}

/// An identity's two secrets.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct Seeds {
    #[serde(with = "b64_array")]
    signing_seed: [u8; 32],
    #[serde(with = "b64_array")]
    dh_secret: [u8; 32],
}

impl Seeds {
    fn identity(&self) -> Identity {
        Identity::from_secrets(&IdentitySecrets {
            signing_seed: self.signing_seed,
            dh_secret: self.dh_secret,
            previous_dh: None,
        })
    }
}

/// A classical prekey's secret.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct PrekeyIn {
    id: u32,
    #[serde(with = "b64_array")]
    secret: [u8; 32],
    created_at_ms: u64,
}

impl PrekeyIn {
    fn secret(&self) -> PrekeySecret {
        PrekeySecret::from_bytes(self.id, self.secret, self.created_at_ms)
    }
}

/// An ML-KEM prekey's seed.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct PqPrekeyIn {
    id: u32,
    #[serde(with = "b64_array")]
    seed: [u8; 64],
    created_at_ms: u64,
}

impl PqPrekeyIn {
    fn secret(&self) -> PqPrekeySecret {
        PqPrekeySecret::from_seed(self.id, self.seed, self.created_at_ms)
    }
}

/// Thirty-two fixed bytes from a label, so the inputs are readable here
/// and exact in the files.
fn label32(label: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"silver-messenger test vector: ");
    h.update(label.as_bytes());
    h.finalize().into()
}

fn label64(label: &str) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&label32(&format!("{label} (1)")));
    out[32..].copy_from_slice(&label32(&format!("{label} (2)")));
    out
}

fn seeds(who: &str) -> Seeds {
    Seeds {
        signing_seed: label32(&format!("{who} signing seed")),
        dh_secret: label32(&format!("{who} dh secret")),
    }
}

fn alice() -> Seeds {
    seeds("alice")
}

fn bob() -> Seeds {
    seeds("bob")
}

fn dh(secret: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
    StaticSecret::from(*secret)
        .diffie_hellman(&PublicKey::from(*public))
        .to_bytes()
}

fn dh_public(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

fn xchacha_encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    XChaCha20Poly1305::new_from_slice(key)
        .expect("a 32-byte key")
        .encrypt(
            &XNonce::try_from(nonce).expect("a 24-byte nonce"),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .unwrap()
}

fn text(s: &str) -> Content {
    Content::text(s)
}

// ---------------------------------------------------------------------------
// identity.json

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct IdentityIn {
    #[serde(flatten)]
    seeds: Seeds,
    /// Another identity, for the safety number.
    peer: UserId,
}

#[derive(Serialize, Deserialize)]
struct IdentityOut {
    user_id: UserId,
    dh_public: DhPublic,
    /// The identity key's signature over `dh_public` (the key bundle's).
    #[serde(with = "b64_array")]
    bundle_signature: [u8; 64],
    safety_number: String,
}

#[test]
fn identity() {
    run(
        "identity.json",
        "An identity from its two secrets: the Ed25519 signing seed (whose \
         public key, base58, is the user id) and the X25519 secret; the \
         bundle signature over the X25519 public key under the key-bundle \
         domain; the safety number of the identity and a peer.",
        vec![
            (
                "alice",
                IdentityIn {
                    seeds: alice(),
                    peer: bob().identity().user_id(),
                },
            ),
            (
                "bob",
                IdentityIn {
                    seeds: bob(),
                    peer: alice().identity().user_id(),
                },
            ),
        ],
        |input| {
            let id = input.seeds.identity();
            let bundle = id.key_bundle();
            bundle.verify().unwrap();
            assert_eq!(bundle.dh_public.0, dh_public(&input.seeds.dh_secret));
            IdentityOut {
                user_id: id.user_id(),
                dh_public: id.dh_public(),
                bundle_signature: bundle.signature,
                safety_number: safety_number(&id.user_id(), &input.peer),
            }
        },
    );
}

// ---------------------------------------------------------------------------
// signatures.json

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum SignIn {
    SignedPrekey {
        signer: Seeds,
        #[serde(flatten)]
        prekey: PrekeyIn,
    },
    PqSignedPrekey {
        signer: Seeds,
        #[serde(flatten)]
        prekey: PqPrekeyIn,
    },
    BundleCaps {
        signer: Seeds,
        caps: Vec<String>,
    },
    Revocation {
        signer: Seeds,
        created_at_ms: u64,
    },
    Succession {
        old: Seeds,
        new: Seeds,
        created_at_ms: u64,
    },
    DeviceCertificate {
        account: Seeds,
        device: Seeds,
        name: String,
        created_at_ms: u64,
    },
    DeviceList {
        signer: Seeds,
        devices: Vec<DeviceIn>,
    },
    DeviceRevocation {
        account: Seeds,
        device: Seeds,
        created_at_ms: u64,
    },
    RelayAuth {
        signer: Seeds,
        #[serde(with = "b64_array")]
        nonce: [u8; 32],
    },
    RelayAuthBound {
        signer: Seeds,
        host: String,
        #[serde(with = "b64_array")]
        nonce: [u8; 32],
    },
}

/// A device to certify: its keys, its name, when.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct DeviceIn {
    device: Seeds,
    name: String,
    created_at_ms: u64,
}

/// Every signature is Ed25519 over `domain || 0x00 || message`.
#[derive(Serialize, Deserialize)]
struct Signed {
    domain: String,
    message: Bytes,
    #[serde(with = "b64_array")]
    signature: [u8; 64],
}

impl Signed {
    /// Check that `message` under `domain` is what `signer` signed, by
    /// verifying the library's signature against the hand-built message.
    fn checked(signer: &Identity, domain: &[u8], message: Vec<u8>, signature: [u8; 64]) -> Self {
        signer
            .user_id()
            .verify(domain, &message, &signature)
            .expect("the hand-built message is not what was signed");
        assert_eq!(signer.sign(domain, &message), signature);
        Self {
            domain: String::from_utf8(domain.to_vec()).unwrap(),
            message: Bytes(message),
            signature,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum SignOut {
    SignedPrekey {
        public: DhPublic,
        #[serde(flatten)]
        signed: Signed,
    },
    PqSignedPrekey {
        public: KemPublic,
        #[serde(flatten)]
        signed: Signed,
    },
    BundleCaps {
        #[serde(flatten)]
        signed: Signed,
    },
    Revocation {
        #[serde(flatten)]
        signed: Signed,
    },
    Succession {
        old: Signed,
        new: Signed,
    },
    DeviceCertificate {
        #[serde(flatten)]
        signed: Signed,
    },
    DeviceList {
        #[serde(flatten)]
        signed: Signed,
    },
    DeviceRevocation {
        #[serde(flatten)]
        signed: Signed,
    },
    RelayAuth {
        #[serde(flatten)]
        signed: Signed,
    },
    RelayAuthBound {
        normalized_host: String,
        #[serde(flatten)]
        signed: Signed,
    },
}

fn be32(n: u32) -> [u8; 4] {
    n.to_be_bytes()
}

fn be64(n: u64) -> [u8; 8] {
    n.to_be_bytes()
}

#[test]
fn signatures() {
    run(
        "signatures.json",
        "Every signed statement other than the key bundle and the envelope: \
         the exact bytes signed and the domain they are signed under, \
         Ed25519 over domain || 0x00 || message.",
        vec![
            (
                "signed_prekey",
                SignIn::SignedPrekey {
                    signer: bob(),
                    prekey: PrekeyIn {
                        id: 7,
                        secret: label32("bob signed prekey 7"),
                        created_at_ms: 1_700_000_000_000,
                    },
                },
            ),
            (
                "pq_signed_prekey",
                SignIn::PqSignedPrekey {
                    signer: bob(),
                    prekey: PqPrekeyIn {
                        id: 200,
                        seed: label64("bob pq prekey 200"),
                        created_at_ms: 1_700_000_000_000,
                    },
                },
            ),
            (
                "bundle_caps",
                SignIn::BundleCaps {
                    signer: bob(),
                    caps: vec![bundle_capability::PQ_RATCHET.to_owned()],
                },
            ),
            (
                "revocation",
                SignIn::Revocation {
                    signer: alice(),
                    created_at_ms: 1_700_000_001_000,
                },
            ),
            (
                "succession",
                SignIn::Succession {
                    old: alice(),
                    new: seeds("alice successor"),
                    created_at_ms: 1_700_000_002_000,
                },
            ),
            (
                "device_certificate",
                SignIn::DeviceCertificate {
                    account: alice(),
                    device: seeds("alice laptop"),
                    name: "laptop".into(),
                    created_at_ms: 1_700_000_003_000,
                },
            ),
            (
                "device_list",
                SignIn::DeviceList {
                    signer: alice(),
                    devices: vec![
                        DeviceIn {
                            device: seeds("alice laptop"),
                            name: "laptop".into(),
                            created_at_ms: 1_700_000_003_000,
                        },
                        DeviceIn {
                            device: seeds("alice server"),
                            name: "server".into(),
                            created_at_ms: 1_700_000_004_000,
                        },
                    ],
                },
            ),
            (
                "device_revocation",
                SignIn::DeviceRevocation {
                    account: alice(),
                    device: seeds("alice laptop"),
                    created_at_ms: 1_700_000_005_000,
                },
            ),
            (
                "relay_auth_v1",
                SignIn::RelayAuth {
                    signer: alice(),
                    nonce: label32("relay nonce"),
                },
            ),
            (
                "relay_auth_bound",
                SignIn::RelayAuthBound {
                    signer: alice(),
                    host: "Relay.Example:8443".into(),
                    nonce: label32("relay nonce"),
                },
            ),
        ],
        |input| match input {
            SignIn::SignedPrekey { signer, prekey } => {
                let signer = signer.identity();
                let signed = prekey.secret().signed_by(&signer);
                signed.verify(&signer.user_id()).unwrap();
                let mut message = Vec::new();
                message.extend_from_slice(&be32(prekey.id));
                message.extend_from_slice(&signed.public.0);
                message.extend_from_slice(&be64(prekey.created_at_ms));
                SignOut::SignedPrekey {
                    public: signed.public,
                    signed: Signed::checked(
                        &signer,
                        SIGNED_PREKEY_DOMAIN,
                        message,
                        signed.signature,
                    ),
                }
            }
            SignIn::PqSignedPrekey { signer, prekey } => {
                let signer = signer.identity();
                let signed = prekey.secret().signed_by(&signer);
                signed.verify(&signer.user_id()).unwrap();
                let mut message = Vec::new();
                message.extend_from_slice(&be32(prekey.id));
                message.extend_from_slice(&signed.public.0);
                message.extend_from_slice(&be64(prekey.created_at_ms));
                SignOut::PqSignedPrekey {
                    public: signed.public.clone(),
                    signed: Signed::checked(&signer, PQ_PREKEY_DOMAIN, message, signed.signature),
                }
            }
            SignIn::BundleCaps { signer, caps } => {
                let signer = signer.identity();
                let bundle = signer.key_bundle().with_caps(&signer, caps.clone());
                bundle.verify().unwrap();
                let mut message = Vec::new();
                message.extend_from_slice(&bundle.dh_public.0);
                message.extend_from_slice(caps.join("\n").as_bytes());
                SignOut::BundleCaps {
                    signed: Signed::checked(
                        &signer,
                        BUNDLE_CAPS_DOMAIN,
                        message,
                        bundle.caps_signature.unwrap(),
                    ),
                }
            }
            SignIn::Revocation {
                signer,
                created_at_ms,
            } => {
                let signer = signer.identity();
                let rev = signer.revocation(*created_at_ms);
                rev.verify().unwrap();
                let mut message = Vec::new();
                message.extend_from_slice(signer.user_id().as_bytes());
                message.extend_from_slice(&be64(*created_at_ms));
                SignOut::Revocation {
                    signed: Signed::checked(&signer, REVOCATION_DOMAIN, message, rev.signature),
                }
            }
            SignIn::Succession {
                old,
                new,
                created_at_ms,
            } => {
                let (old, new) = (old.identity(), new.identity());
                let succ = old.succeed_to(&new, *created_at_ms);
                succ.verify().unwrap();
                let mut message = Vec::new();
                message.extend_from_slice(old.user_id().as_bytes());
                message.extend_from_slice(new.user_id().as_bytes());
                message.extend_from_slice(&be64(*created_at_ms));
                SignOut::Succession {
                    old: Signed::checked(
                        &old,
                        SUCCESSION_DOMAIN,
                        message.clone(),
                        succ.old_signature,
                    ),
                    new: Signed::checked(
                        &new,
                        SUCCESSION_ACCEPT_DOMAIN,
                        message,
                        succ.new_signature,
                    ),
                }
            }
            SignIn::DeviceCertificate {
                account,
                device,
                name,
                created_at_ms,
            } => {
                let account = account.identity();
                let device = device.identity().user_id();
                let cert = account
                    .certify_device(&device, name, *created_at_ms)
                    .unwrap();
                cert.verify().unwrap();
                let mut message = Vec::new();
                message.extend_from_slice(account.user_id().as_bytes());
                message.extend_from_slice(device.as_bytes());
                message.extend_from_slice(&be64(*created_at_ms));
                message.push(name.len() as u8);
                message.extend_from_slice(name.as_bytes());
                SignOut::DeviceCertificate {
                    signed: Signed::checked(&account, DEVICE_DOMAIN, message, cert.signature),
                }
            }
            SignIn::DeviceList { signer, devices } => {
                let signer = signer.identity();
                let certificates: Vec<DeviceCertificate> = devices
                    .iter()
                    .map(|d| {
                        signer
                            .certify_device(
                                &d.device.identity().user_id(),
                                &d.name,
                                d.created_at_ms,
                            )
                            .unwrap()
                    })
                    .collect();
                let bundle = signer
                    .key_bundle()
                    .with_devices(&signer, certificates)
                    .unwrap();
                bundle.verify().unwrap();
                // Ascending device ids, whatever order they were given in.
                assert!(bundle.devices.windows(2).all(|w| w[0].device < w[1].device));
                let mut message = Vec::new();
                message.extend_from_slice(&bundle.dh_public.0);
                message.extend_from_slice(&(bundle.devices.len() as u16).to_be_bytes());
                for device in &bundle.devices {
                    message.extend_from_slice(device.device.as_bytes());
                    message.extend_from_slice(&be64(device.created_at_ms));
                }
                SignOut::DeviceList {
                    signed: Signed::checked(
                        &signer,
                        DEVICE_LIST_DOMAIN,
                        message,
                        bundle.devices_signature.unwrap(),
                    ),
                }
            }
            SignIn::DeviceRevocation {
                account,
                device,
                created_at_ms,
            } => {
                let account = account.identity();
                let device = device.identity().user_id();
                let rev = account.revoke_device(&device, *created_at_ms);
                rev.verify().unwrap();
                let mut message = Vec::new();
                message.extend_from_slice(account.user_id().as_bytes());
                message.extend_from_slice(device.as_bytes());
                message.extend_from_slice(&be64(*created_at_ms));
                SignOut::DeviceRevocation {
                    signed: Signed::checked(
                        &account,
                        DEVICE_REVOCATION_DOMAIN,
                        message,
                        rev.signature,
                    ),
                }
            }
            SignIn::RelayAuth { signer, nonce } => {
                let signer = signer.identity();
                SignOut::RelayAuth {
                    signed: Signed::checked(
                        &signer,
                        AUTH_DOMAIN,
                        nonce.to_vec(),
                        auth_signature(&signer, nonce),
                    ),
                }
            }
            SignIn::RelayAuthBound {
                signer,
                host,
                nonce,
            } => {
                let signer = signer.identity();
                let normalized_host = normalize_host(host);
                let mut message = normalized_host.clone().into_bytes();
                message.extend_from_slice(nonce);
                SignOut::RelayAuthBound {
                    normalized_host,
                    signed: Signed::checked(
                        &signer,
                        AUTH_BOUND_DOMAIN,
                        message,
                        auth_signature_bound(&signer, host, nonce),
                    ),
                }
            }
        },
    );
}

// ---------------------------------------------------------------------------
// kdf.json

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum KdfIn {
    SessionId {
        ephemeral: DhPublic,
        signed_prekey: DhPublic,
    },
    HandshakeSecret {
        #[serde(with = "b64_array")]
        dh1: [u8; 32],
        #[serde(with = "b64_array")]
        dh2: [u8; 32],
        #[serde(with = "b64_array")]
        dh3: [u8; 32],
        #[serde(default, with = "b64_opt_array")]
        dh4: Option<[u8; 32]>,
        #[serde(default, with = "b64_opt_array")]
        kem: Option<[u8; 32]>,
    },
    Root {
        #[serde(with = "b64_array")]
        root: [u8; 32],
        #[serde(with = "b64_array")]
        dh: [u8; 32],
        #[serde(default, with = "b64_opt_array")]
        kem: Option<[u8; 32]>,
        pq_ratchet: bool,
    },
    Chain {
        #[serde(with = "b64_array")]
        chain: [u8; 32],
    },
    MessageKey {
        #[serde(with = "b64_array")]
        message_key: [u8; 32],
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum KdfOut {
    SessionId {
        domain: String,
        #[serde(with = "b64_array")]
        id: [u8; 16],
    },
    HandshakeSecret {
        info: String,
        /// The HKDF input keying material: 32 bytes of 0xFF, the DH
        /// outputs, then the ML-KEM secret when there is one.
        ikm: Bytes,
        #[serde(with = "b64_array")]
        secret: [u8; 32],
    },
    Root {
        info: String,
        #[serde(with = "b64_array")]
        root: [u8; 32],
        #[serde(with = "b64_array")]
        chain: [u8; 32],
    },
    Chain {
        #[serde(with = "b64_array")]
        next: [u8; 32],
        #[serde(with = "b64_array")]
        message_key: [u8; 32],
    },
    MessageKey {
        info: String,
        #[serde(with = "b64_array")]
        key: [u8; 32],
        #[serde(with = "b64_array")]
        nonce: [u8; 24],
    },
}

fn utf8(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn kdf() {
    let l = label32;
    run(
        "kdf.json",
        "The key derivations of a session, one at a time, over arbitrary \
         inputs: the session id, the handshake secret (classical and hybrid, \
         with and without a one-time prekey), the root KDF (v2, and v4 with \
         and without an ML-KEM secret), the chain KDF, and a message key's \
         AEAD key and nonce.",
        vec![
            (
                "session_id",
                KdfIn::SessionId {
                    ephemeral: DhPublic(dh_public(&l("ephemeral"))),
                    signed_prekey: DhPublic(dh_public(&l("signed prekey"))),
                },
            ),
            (
                "x3dh_v2_no_one_time",
                KdfIn::HandshakeSecret {
                    dh1: l("dh1"),
                    dh2: l("dh2"),
                    dh3: l("dh3"),
                    dh4: None,
                    kem: None,
                },
            ),
            (
                "x3dh_v2_one_time",
                KdfIn::HandshakeSecret {
                    dh1: l("dh1"),
                    dh2: l("dh2"),
                    dh3: l("dh3"),
                    dh4: Some(l("dh4")),
                    kem: None,
                },
            ),
            (
                "pqxdh_v3_no_one_time",
                KdfIn::HandshakeSecret {
                    dh1: l("dh1"),
                    dh2: l("dh2"),
                    dh3: l("dh3"),
                    dh4: None,
                    kem: Some(l("kem secret")),
                },
            ),
            (
                "pqxdh_v3_one_time",
                KdfIn::HandshakeSecret {
                    dh1: l("dh1"),
                    dh2: l("dh2"),
                    dh3: l("dh3"),
                    dh4: Some(l("dh4")),
                    kem: Some(l("kem secret")),
                },
            ),
            (
                "root_v2",
                KdfIn::Root {
                    root: l("root"),
                    dh: l("ratchet dh"),
                    kem: None,
                    pq_ratchet: false,
                },
            ),
            (
                "root_v4_dh_only",
                KdfIn::Root {
                    root: l("root"),
                    dh: l("ratchet dh"),
                    kem: None,
                    pq_ratchet: true,
                },
            ),
            (
                "root_v4_with_kem",
                KdfIn::Root {
                    root: l("root"),
                    dh: l("ratchet dh"),
                    kem: Some(l("ratchet kem")),
                    pq_ratchet: true,
                },
            ),
            ("chain", KdfIn::Chain { chain: l("chain") }),
            (
                "message_key",
                KdfIn::MessageKey {
                    message_key: l("message key"),
                },
            ),
        ],
        |input| match input {
            KdfIn::SessionId {
                ephemeral,
                signed_prekey,
            } => {
                let id = silver_protocol::session::session_id(ephemeral, signed_prekey);
                let mut h = Sha256::new();
                h.update(internals::SESSION_ID_DOMAIN);
                h.update([0u8]);
                h.update(ephemeral.0);
                h.update(signed_prekey.0);
                assert_eq!(&h.finalize()[..16], &id);
                KdfOut::SessionId {
                    domain: utf8(internals::SESSION_ID_DOMAIN),
                    id,
                }
            }
            KdfIn::HandshakeSecret {
                dh1,
                dh2,
                dh3,
                dh4,
                kem,
            } => {
                let secret = internals::x3dh_secret(dh1, dh2, dh3, dh4.as_ref(), kem.as_ref());
                let mut ikm = vec![0xFF; 32];
                for part in [Some(dh1), Some(dh2), Some(dh3), dh4.as_ref(), kem.as_ref()]
                    .into_iter()
                    .flatten()
                {
                    ikm.extend_from_slice(part);
                }
                let info = if kem.is_some() {
                    internals::PQXDH_INFO
                } else {
                    internals::X3DH_INFO
                };
                let mut by_hand = [0u8; 32];
                Hkdf::<Sha256>::new(Some(&[0u8; 32]), &ikm)
                    .expand(info, &mut by_hand)
                    .unwrap();
                assert_eq!(by_hand, secret);
                KdfOut::HandshakeSecret {
                    info: utf8(info),
                    ikm: Bytes(ikm),
                    secret,
                }
            }
            KdfIn::Root {
                root,
                dh,
                kem,
                pq_ratchet,
            } => {
                let (new_root, chain) = internals::kdf_root(root, dh, kem.as_ref(), *pq_ratchet);
                let info = if *pq_ratchet {
                    internals::ROOT_INFO_V4
                } else {
                    internals::ROOT_INFO
                };
                let mut ikm = dh.to_vec();
                if let Some(kem) = kem {
                    ikm.extend_from_slice(kem);
                }
                let mut out = [0u8; 64];
                Hkdf::<Sha256>::new(Some(root), &ikm)
                    .expand(info, &mut out)
                    .unwrap();
                assert_eq!(&out[..32], &new_root);
                assert_eq!(&out[32..], &chain);
                KdfOut::Root {
                    info: utf8(info),
                    root: new_root,
                    chain,
                }
            }
            KdfIn::Chain { chain } => {
                let (next, message_key) = internals::kdf_chain(chain);
                let hmac = |byte: u8| -> [u8; 32] {
                    use hmac::{Hmac, KeyInit, Mac};
                    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(chain).unwrap();
                    mac.update(&[byte]);
                    mac.finalize().into_bytes().into()
                };
                assert_eq!(hmac(0x02), next);
                assert_eq!(hmac(0x01), message_key);
                KdfOut::Chain { next, message_key }
            }
            KdfIn::MessageKey { message_key } => {
                let material = internals::message_key_material(message_key);
                let mut by_hand = [0u8; 56];
                Hkdf::<Sha256>::new(None, message_key)
                    .expand(internals::MESSAGE_INFO, &mut by_hand)
                    .unwrap();
                assert_eq!(by_hand, material);
                KdfOut::MessageKey {
                    info: utf8(internals::MESSAGE_INFO),
                    key: material[..32].try_into().unwrap(),
                    nonce: material[32..].try_into().unwrap(),
                }
            }
        },
    );
}

// ---------------------------------------------------------------------------
// handshake.json

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct HandshakeIn {
    alice: Seeds,
    bob: Seeds,
    bob_signed_prekey: PrekeyIn,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bob_one_time_prekey: Option<PrekeyIn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bob_pq_signed_prekey: Option<PqPrekeyIn>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bob_pq_one_time_prekey: Option<PqPrekeyIn>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bob_caps: Vec<String>,
    /// Seed of the generator Alice's `initiate` draws from.
    #[serde(with = "b64_array")]
    rng_seed: [u8; 32],
    /// Alice's first message.
    plaintext: Bytes,
}

impl HandshakeIn {
    /// Bob's bundle as a lookup serves it: with the one-time keys that
    /// were handed out.
    fn bundle(&self) -> KeyBundle {
        let bob = self.bob.identity();
        let prekeys = Prekeys {
            signed: self.bob_signed_prekey.secret().signed_by(&bob),
            one_time: self
                .bob_one_time_prekey
                .iter()
                .map(|k| k.secret().one_time())
                .collect(),
            pq_signed: self
                .bob_pq_signed_prekey
                .as_ref()
                .map(|k| k.secret().signed_by(&bob)),
            pq_one_time: self
                .bob_pq_one_time_prekey
                .iter()
                .map(|k| k.secret().signed_by(&bob))
                .collect(),
        };
        let bundle = bob.key_bundle_with(prekeys);
        if self.bob_caps.is_empty() {
            bundle
        } else {
            bundle.with_caps(&bob, self.bob_caps.clone())
        }
    }

    /// The ML-KEM key Alice encapsulates to: the one-time one if there is
    /// one, else the signed one.
    fn bob_pq_key(&self) -> Option<PqPrekeySecret> {
        self.bob_pq_one_time_prekey
            .as_ref()
            .or(self.bob_pq_signed_prekey.as_ref())
            .map(PqPrekeyIn::secret)
    }

    fn bob_responds(&self, init: &InitHeader, pq_ratchet: bool) -> Session {
        let signed = self.bob_signed_prekey.secret();
        let one_time = self.bob_one_time_prekey.as_ref().map(PrekeyIn::secret);
        let pq = init.pq_prekey_id.map(|id| {
            let key = self.bob_pq_key().unwrap();
            assert_eq!(key.id, id);
            key
        });
        Session::respond(
            &self.bob.identity(),
            &self.alice.identity().user_id(),
            &signed,
            one_time.as_ref(),
            pq.as_ref(),
            init,
            pq_ratchet,
        )
        .unwrap()
    }
}

/// What `initiate` drew from the generator, in order.
#[derive(Serialize, Deserialize)]
struct InitiateDraws {
    #[serde(with = "b64_array")]
    ephemeral_secret: [u8; 32],
    /// The 32 bytes FIPS 203 calls `m`, for the ML-KEM encapsulation.
    #[serde(
        default,
        with = "b64_opt_array",
        skip_serializing_if = "Option::is_none"
    )]
    kem_m: Option<[u8; 32]>,
    /// The seed (`d || z`) of Alice's first ML-KEM ratchet key.
    #[serde(
        default,
        with = "b64_opt_array",
        skip_serializing_if = "Option::is_none"
    )]
    kem_ratchet_seed: Option<[u8; 64]>,
    #[serde(with = "b64_array")]
    ratchet_secret: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct HandshakeOut {
    bob_bundle: KeyBundle,
    post_quantum: bool,
    pq_ratchet: bool,
    body_version: u32,
    draws: InitiateDraws,
    #[serde(with = "b64_array")]
    dh1: [u8; 32],
    #[serde(with = "b64_array")]
    dh2: [u8; 32],
    #[serde(with = "b64_array")]
    dh3: [u8; 32],
    #[serde(
        default,
        with = "b64_opt_array",
        skip_serializing_if = "Option::is_none"
    )]
    dh4: Option<[u8; 32]>,
    #[serde(
        default,
        with = "b64_opt_array",
        skip_serializing_if = "Option::is_none"
    )]
    kem_secret: Option<[u8; 32]>,
    #[serde(with = "b64_array")]
    handshake_secret: [u8; 32],
    /// The associated data both identities are bound with.
    ad: Bytes,
    #[serde(with = "b64_array")]
    session_id: [u8; 16],
    /// Alice's first ratchet step against Bob's signed prekey.
    #[serde(with = "b64_array")]
    ratchet_dh: [u8; 32],
    #[serde(with = "b64_array")]
    root_key: [u8; 32],
    #[serde(with = "b64_array")]
    chain_key: [u8; 32],
    #[serde(with = "b64_array")]
    message_key: [u8; 32],
    /// The AEAD's associated data for the first message: ad || session id
    /// || header bytes.
    aad: Bytes,
    init: InitHeader,
    message: RatchetMessage,
}

fn header_bytes(header: &RatchetHeader) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&header.dh.0);
    out.extend_from_slice(&be32(header.pn));
    out.extend_from_slice(&be32(header.n));
    if let Some(kem) = &header.kem {
        out.extend_from_slice(&kem.0);
    }
    if let Some(ct) = &header.kem_ct {
        out.extend_from_slice(ct);
    }
    out
}

fn handshake_cases() -> Vec<(&'static str, HandshakeIn)> {
    let base = HandshakeIn {
        alice: alice(),
        bob: bob(),
        bob_signed_prekey: PrekeyIn {
            id: 1,
            secret: label32("bob signed prekey 1"),
            created_at_ms: 1_700_000_000_000,
        },
        bob_one_time_prekey: Some(PrekeyIn {
            id: 100,
            secret: label32("bob one-time prekey 100"),
            created_at_ms: 1_700_000_000_000,
        }),
        bob_pq_signed_prekey: None,
        bob_pq_one_time_prekey: None,
        bob_caps: Vec::new(),
        rng_seed: label32("handshake rng"),
        plaintext: Bytes(b"hello, bob".to_vec()),
    };
    let pq_signed = Some(PqPrekeyIn {
        id: 200,
        seed: label64("bob pq prekey 200"),
        created_at_ms: 1_700_000_000_000,
    });
    let pq_one_time = Some(PqPrekeyIn {
        id: 300,
        seed: label64("bob pq one-time prekey 300"),
        created_at_ms: 1_700_000_000_000,
    });
    vec![
        ("v2_one_time", base.clone()),
        (
            "v2_signed_only",
            HandshakeIn {
                bob_one_time_prekey: None,
                ..base.clone()
            },
        ),
        (
            "v3_pqxdh",
            HandshakeIn {
                bob_pq_signed_prekey: pq_signed.clone(),
                bob_pq_one_time_prekey: pq_one_time.clone(),
                ..base.clone()
            },
        ),
        (
            "v4_pq_ratchet",
            HandshakeIn {
                bob_pq_signed_prekey: pq_signed.clone(),
                bob_pq_one_time_prekey: pq_one_time,
                bob_caps: vec![bundle_capability::PQ_RATCHET.to_owned()],
                ..base.clone()
            },
        ),
        (
            "v4_pq_ratchet_signed_keys_only",
            HandshakeIn {
                bob_one_time_prekey: None,
                bob_pq_signed_prekey: pq_signed,
                bob_pq_one_time_prekey: None,
                bob_caps: vec![bundle_capability::PQ_RATCHET.to_owned()],
                ..base
            },
        ),
    ]
}

fn replay_handshake(input: &HandshakeIn) -> HandshakeOut {
    let alice = input.alice.identity();
    let bob = input.bob.identity();
    let bundle = input.bundle();
    bundle.verify().unwrap();

    let (mut session, init) =
        Session::initiate_with_rng(&alice, &bundle, &mut VectorRng::new(input.rng_seed)).unwrap();
    let post_quantum = input.bob_pq_key().is_some();
    let pq_ratchet = post_quantum && !input.bob_caps.is_empty();
    assert_eq!(session.is_post_quantum(), post_quantum);
    assert_eq!(session.is_pq_ratchet(), pq_ratchet);
    let message = session.encrypt(&input.plaintext.0).unwrap();

    // By hand, from the same seed, in the documented order.
    let mut rng = VectorRng::new(input.rng_seed);
    let ephemeral_secret: [u8; 32] = rng.draw();
    let kem_m: Option<[u8; 32]> = post_quantum.then(|| rng.draw());
    let kem_ratchet_seed: Option<[u8; 64]> = pq_ratchet.then(|| rng.draw());
    let ratchet_secret: [u8; 32] = rng.draw();
    assert_eq!(init.ephemeral.0, dh_public(&ephemeral_secret));
    assert_eq!(init.identity_dh, alice.dh_public());
    assert_eq!(message.header.dh.0, dh_public(&ratchet_secret));

    let spk = input.bob_signed_prekey.secret().public().0;
    let dh1 = dh(&input.alice.dh_secret, &spk);
    let dh2 = dh(&ephemeral_secret, &bob.dh_public().0);
    let dh3 = dh(&ephemeral_secret, &spk);
    let dh4 = input
        .bob_one_time_prekey
        .as_ref()
        .map(|k| dh(&ephemeral_secret, &k.secret().public().0));
    let kem_secret: Option<[u8; KEM_SECRET_LEN]> = match (&kem_m, input.bob_pq_key()) {
        (Some(m), Some(key)) => {
            let (ciphertext, secret) = key.public().encapsulate_deterministic(m).unwrap();
            assert_eq!(init.kem_ciphertext.as_deref(), Some(ciphertext.as_slice()));
            assert_eq!(init.pq_prekey_id, Some(key.id));
            assert_eq!(*key.decapsulate(&ciphertext).unwrap(), *secret);
            Some(*secret)
        }
        _ => None,
    };
    let handshake_secret =
        internals::x3dh_secret(&dh1, &dh2, &dh3, dh4.as_ref(), kem_secret.as_ref());
    let mut ad = Vec::new();
    ad.extend_from_slice(alice.user_id().as_bytes());
    ad.extend_from_slice(&alice.dh_public().0);
    ad.extend_from_slice(bob.user_id().as_bytes());
    ad.extend_from_slice(&bob.dh_public().0);
    let session_id = silver_protocol::session::session_id(&init.ephemeral, &DhPublic(spk));
    assert_eq!(session.id(), &session_id);

    let ratchet_dh = dh(&ratchet_secret, &spk);
    let (root_key, chain_key) =
        internals::kdf_root(&handshake_secret, &ratchet_dh, None, pq_ratchet);
    let (_, message_key) = internals::kdf_chain(&chain_key);
    assert_eq!(message.header.pn, 0);
    assert_eq!(message.header.n, 0);
    assert_eq!(message.header.kem_ct, None);
    assert_eq!(
        message.header.kem,
        kem_ratchet_seed.map(|seed| KemRatchetKey::from_seed(seed).public())
    );
    let mut aad = ad.clone();
    aad.extend_from_slice(&session_id);
    aad.extend_from_slice(&header_bytes(&message.header));
    let material = internals::message_key_material(&message_key);
    assert_eq!(
        xchacha_encrypt(&material[..32], &material[32..], &input.plaintext.0, &aad),
        message.ciphertext
    );

    // The key-binding signature exactly when the body is v4.
    assert_eq!(init.identity_dh_signature.is_some(), pq_ratchet);
    if let Some(signature) = &init.identity_dh_signature {
        alice
            .user_id()
            .verify(BUNDLE_DOMAIN, &init.identity_dh.0, signature)
            .unwrap();
        assert_eq!(*signature, bundle_signature(&alice));
    }

    // Bob gets the same session.
    let mut bob_session = input.bob_responds(&init, pq_ratchet);
    assert_eq!(bob_session.id(), &session_id);
    assert_eq!(*bob_session.decrypt(&message).unwrap(), input.plaintext.0);

    HandshakeOut {
        bob_bundle: bundle,
        post_quantum,
        pq_ratchet,
        body_version: session.body_version(),
        draws: InitiateDraws {
            ephemeral_secret,
            kem_m,
            kem_ratchet_seed,
            ratchet_secret,
        },
        dh1,
        dh2,
        dh3,
        dh4,
        kem_secret,
        handshake_secret,
        ad: Bytes(ad),
        session_id,
        ratchet_dh,
        root_key,
        chain_key,
        message_key,
        aad: Bytes(aad),
        init,
        message,
    }
}

fn bundle_signature(id: &Identity) -> [u8; 64] {
    id.key_bundle().signature
}

#[test]
fn handshake() {
    run(
        "handshake.json",
        "The handshake from fixed keys and a fixed generator seed: Bob's \
         bundle as served, what Alice's initiate draws and in what order, \
         every Diffie–Hellman output, the ML-KEM secret, the handshake \
         secret, the first root and chain keys, the InitHeader and Alice's \
         first message. Classical (v2), hybrid handshake with the classical \
         ratchet (v3), and the post-quantum ratchet (v4).",
        handshake_cases(),
        replay_handshake,
    );
}

// ---------------------------------------------------------------------------
// ratchet.json

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Side {
    Alice,
    Bob,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Step {
    /// `from` encrypts `plaintext`; the message gets the next index.
    Send { from: Side, plaintext: Bytes },
    /// `by` decrypts message `index`, drawing from a generator seeded with
    /// `rng_seed` if the message starts a new ratchet chain.
    Receive {
        by: Side,
        index: usize,
        #[serde(with = "b64_array")]
        rng_seed: [u8; 32],
    },
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct RatchetIn {
    handshake: HandshakeIn,
    schedule: Vec<Step>,
}

#[derive(Serialize, Deserialize)]
struct SentMessage {
    index: usize,
    from: Side,
    #[serde(flatten)]
    message: RatchetMessage,
}

/// What a ratchet step drew from the generator, in order.
#[derive(Serialize, Deserialize)]
struct StepDraws {
    index: usize,
    by: Side,
    #[serde(with = "b64_array")]
    dh_secret: [u8; 32],
    #[serde(
        default,
        with = "b64_opt_array",
        skip_serializing_if = "Option::is_none"
    )]
    kem_ratchet_seed: Option<[u8; 64]>,
    #[serde(
        default,
        with = "b64_opt_array",
        skip_serializing_if = "Option::is_none"
    )]
    kem_m: Option<[u8; 32]>,
}

#[derive(Serialize, Deserialize)]
struct RatchetOut {
    init: InitHeader,
    messages: Vec<SentMessage>,
    /// One per `receive` that started a new chain.
    ratchet_steps: Vec<StepDraws>,
}

fn ratchet_schedule() -> Vec<Step> {
    let send = |from: Side, text: &str| Step::Send {
        from,
        plaintext: Bytes(text.as_bytes().to_vec()),
    };
    let receive = |by: Side, index: usize| Step::Receive {
        by,
        index,
        rng_seed: label32(&format!("receive {index}")),
    };
    // Messages are numbered in the order they are sent: 1 a1, 2 a2, 3 b1,
    // 4 b2, 5 a3, 6 a4, 7 b3.
    vec![
        send(Side::Alice, "a1"),
        send(Side::Alice, "a2"),
        // Bob's first read: a ratchet step, his sending chain starts.
        receive(Side::Bob, 1),
        send(Side::Bob, "b1"),
        send(Side::Bob, "b2"),
        // Alice's turn: a ratchet step.
        receive(Side::Alice, 3),
        send(Side::Alice, "a3"),
        // Late messages from old chains: no step, no skip.
        receive(Side::Bob, 2),
        receive(Side::Alice, 4),
        send(Side::Alice, "a4"),
        // Out of order within the new chain: a4 before a3 leaves a
        // skipped key that a3 then uses.
        receive(Side::Bob, 6),
        receive(Side::Bob, 5),
        send(Side::Bob, "b3"),
        receive(Side::Alice, 7),
    ]
}

fn replay_ratchet(input: &RatchetIn) -> RatchetOut {
    let h = &input.handshake;
    let alice = h.alice.identity();
    let bundle = h.bundle();
    let (mut a, init) =
        Session::initiate_with_rng(&alice, &bundle, &mut VectorRng::new(h.rng_seed)).unwrap();
    let pq_ratchet = a.is_pq_ratchet();
    let mut b = h.bob_responds(&init, pq_ratchet);

    let mut messages: Vec<SentMessage> = Vec::new();
    let mut plaintexts: Vec<Vec<u8>> = Vec::new();
    let mut ratchet_steps = Vec::new();
    for step in &input.schedule {
        match step {
            Step::Send { from, plaintext } => {
                let session = match from {
                    Side::Alice => &mut a,
                    Side::Bob => &mut b,
                };
                let message = session.encrypt(&plaintext.0).unwrap();
                plaintexts.push(plaintext.0.clone());
                messages.push(SentMessage {
                    index: messages.len() + 1,
                    from: *from,
                    message,
                });
            }
            Step::Receive {
                by,
                index,
                rng_seed,
            } => {
                let sent = &messages[index - 1];
                assert_ne!(sent.from, *by, "a side cannot receive its own message");
                let session = match by {
                    Side::Alice => &mut a,
                    Side::Bob => &mut b,
                };
                let before = session.clone();
                let plaintext = session
                    .decrypt_with_rng(&sent.message, &mut VectorRng::new(*rng_seed))
                    .unwrap();
                assert_eq!(*plaintext, plaintexts[index - 1]);
                // A new chain: the next message from `by` carries the key
                // the step drew, so the draws can be checked by hand.
                if starts_new_chain(&before, &sent.message) {
                    let mut rng = VectorRng::new(*rng_seed);
                    let dh_secret: [u8; 32] = rng.draw();
                    let kem_ratchet_seed: Option<[u8; 64]> = pq_ratchet.then(|| rng.draw());
                    let kem_m: Option<[u8; 32]> =
                        (pq_ratchet && sent.message.header.kem.is_some()).then(|| rng.draw());
                    let probe = session.clone().encrypt(b"").unwrap();
                    assert_eq!(probe.header.dh.0, dh_public(&dh_secret));
                    assert_eq!(
                        probe.header.kem,
                        kem_ratchet_seed.map(|seed| KemRatchetKey::from_seed(seed).public())
                    );
                    if let (Some(m), Some(peer)) = (&kem_m, &sent.message.header.kem) {
                        let (ciphertext, _) = peer.encapsulate_deterministic(m).unwrap();
                        assert_eq!(probe.header.kem_ct, Some(ciphertext));
                    } else {
                        assert_eq!(probe.header.kem_ct, None);
                    }
                    ratchet_steps.push(StepDraws {
                        index: *index,
                        by: *by,
                        dh_secret,
                        kem_ratchet_seed,
                        kem_m,
                    });
                }
            }
        }
    }
    RatchetOut {
        init,
        messages,
        ratchet_steps,
    }
}

/// Whether `message` moves `session` to a new ratchet chain: its key is
/// not the one the session last received under. Judged from the outside,
/// the way the harness must: by probing what the session would send.
fn starts_new_chain(before: &Session, message: &RatchetMessage) -> bool {
    let mut trial = before.clone();
    // A responder that has not received yet cannot send; every first read
    // is a step. Otherwise compare the sending key before and after.
    if !trial.can_send() {
        return true;
    }
    let was = trial.clone().encrypt(b"").unwrap().header.dh;
    trial.decrypt(message).unwrap();
    trial.encrypt(b"").unwrap().header.dh != was
}

#[test]
fn ratchet() {
    let handshakes = handshake_cases();
    let pick = |name: &str| {
        handshakes
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, h)| h.clone())
            .unwrap()
    };
    run(
        "ratchet.json",
        "Two round trips of the Double Ratchet from the handshake vectors, \
         with late and out-of-order delivery: every message's header and \
         ciphertext, and what each ratchet step drew from its generator. \
         The classical ratchet (v2) and the post-quantum one (v4), whose \
         steps carry an ML-KEM key and ciphertext.",
        vec![
            (
                "v2",
                RatchetIn {
                    handshake: pick("v2_one_time"),
                    schedule: ratchet_schedule(),
                },
            ),
            (
                "v4_pq_ratchet",
                RatchetIn {
                    handshake: pick("v4_pq_ratchet"),
                    schedule: ratchet_schedule(),
                },
            ),
        ],
        replay_ratchet,
    );
}

// ---------------------------------------------------------------------------
// envelope.json

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct EnvelopeIn {
    sender: Seeds,
    recipient: Seeds,
    /// The encoded body (see body.json).
    body: Bytes,
    /// Whether the sealed layer is signed (v1/v2/v3) or deniable (v4).
    signed: bool,
    #[serde(with = "b64_array")]
    rng_seed: [u8; 32],
}

#[derive(Serialize, Deserialize)]
struct SealDraws {
    #[serde(with = "b64_array")]
    ephemeral_secret: [u8; 32],
    #[serde(with = "b64_array")]
    nonce: [u8; 24],
    /// The 16 bytes the envelope id (a version-4 UUID) is made from.
    #[serde(with = "b64_array")]
    id_bytes: [u8; 16],
}

#[derive(Serialize, Deserialize)]
struct EnvelopeOut {
    draws: SealDraws,
    #[serde(with = "b64_array")]
    shared: [u8; 32],
    kdf_info: Bytes,
    #[serde(with = "b64_array")]
    key: [u8; 32],
    aad: Bytes,
    signature_domain: String,
    /// What the sender signs: recipient id || ephemeral || nonce || body.
    signed_bytes: Bytes,
    /// Zero for a deniable body.
    #[serde(with = "b64_array")]
    signature: [u8; 64],
    /// sender id || signature || body.
    plaintext: Bytes,
    envelope: Envelope,
    opened_from: UserId,
    opened_signed: bool,
}

const ENVELOPE_KDF_INFO: &[u8] = b"silver-messenger/v1/xchacha20poly1305";

fn replay_envelope(input: &EnvelopeIn) -> EnvelopeOut {
    let sender = input.sender.identity();
    let recipient = input.recipient.identity();
    let bundle = recipient.key_bundle();
    let mut rng = VectorRng::new(input.rng_seed);
    let envelope = if input.signed {
        seal_bytes_with_rng(&sender, &bundle, &input.body.0, &mut rng)
    } else {
        seal_bytes_unsigned_with_rng(&sender, &bundle, &input.body.0, &mut rng)
    }
    .unwrap();

    let mut rng = VectorRng::new(input.rng_seed);
    let ephemeral_secret: [u8; 32] = rng.draw();
    let nonce: [u8; 24] = rng.draw();
    let id_bytes: [u8; 16] = rng.draw();
    let ephemeral_public = dh_public(&ephemeral_secret);
    assert_eq!(envelope.ephemeral_public.0, ephemeral_public);
    assert_eq!(envelope.nonce, nonce);
    assert_eq!(
        envelope.id,
        uuid::Builder::from_random_bytes(id_bytes)
            .into_uuid()
            .to_string()
    );
    assert_eq!(envelope.to, recipient.user_id());

    let shared = dh(&ephemeral_secret, &recipient.dh_public().0);
    let mut kdf_info = ENVELOPE_KDF_INFO.to_vec();
    kdf_info.extend_from_slice(&ephemeral_public);
    kdf_info.extend_from_slice(&recipient.dh_public().0);
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, &shared)
        .expand(&kdf_info, &mut key)
        .unwrap();
    let mut aad = recipient.user_id().as_bytes().to_vec();
    aad.extend_from_slice(&ephemeral_public);
    let mut signed_bytes = recipient.user_id().as_bytes().to_vec();
    signed_bytes.extend_from_slice(&ephemeral_public);
    signed_bytes.extend_from_slice(&nonce);
    signed_bytes.extend_from_slice(&input.body.0);
    let signature = if input.signed {
        sender.sign(ENVELOPE_DOMAIN, &signed_bytes)
    } else {
        [0u8; 64]
    };
    let mut plaintext = sender.user_id().as_bytes().to_vec();
    plaintext.extend_from_slice(&signature);
    plaintext.extend_from_slice(&input.body.0);
    assert_eq!(
        xchacha_encrypt(&key, &nonce, &plaintext, &aad),
        envelope.ciphertext
    );

    let opened = open_bytes(&recipient, &envelope).unwrap();
    assert_eq!(opened.from, sender.user_id());
    assert_eq!(opened.signed, input.signed);
    assert_eq!(*opened.body, input.body.0);

    EnvelopeOut {
        draws: SealDraws {
            ephemeral_secret,
            nonce,
            id_bytes,
        },
        shared,
        kdf_info: Bytes(kdf_info),
        key,
        aad: Bytes(aad),
        signature_domain: utf8(ENVELOPE_DOMAIN),
        signed_bytes: Bytes(signed_bytes),
        signature,
        plaintext: Bytes(plaintext),
        envelope,
        opened_from: opened.from,
        opened_signed: opened.signed,
    }
}

/// A v4 ratchet body with fixed, meaningless contents: the sealed layer
/// only reads its version.
fn opaque_v4_body() -> Vec<u8> {
    Body::Ratchet(RatchetBody {
        v: 4,
        session: label32("session")[..16].try_into().unwrap(),
        init: None,
        message: RatchetMessage {
            header: RatchetHeader {
                dh: DhPublic(dh_public(&label32("ratchet key"))),
                pn: 0,
                n: 3,
                kem: None,
                kem_ct: None,
            },
            ciphertext: label32("ciphertext").to_vec(),
        },
    })
    .encode()
    .unwrap()
}

/// The id a message carries as its own (SM-P-14; required from 0.17.0). A
/// copy for a second device names the message it copies instead
/// (`text_copy_for_a_device` in body.json).
const MESSAGE_ID: &str = "00000000-0000-4000-8000-000000000001";

#[test]
fn envelope() {
    run(
        "envelope.json",
        "The sealed-sender layer from fixed keys and a fixed generator seed: \
         what seal draws and in what order, the shared secret, the HKDF \
         info and key, the associated data, the bytes signed, the plaintext \
         layout and the envelope. A signed v1 body and a deniable v4 body.",
        vec![
            (
                "v1_signed",
                EnvelopeIn {
                    sender: alice(),
                    recipient: bob(),
                    body: Bytes(
                        Body::plain(text("hello, bob"), 1_700_000_000_000, Sequence::default())
                            .with_id(MESSAGE_ID.into())
                            .encode()
                            .unwrap(),
                    ),
                    signed: true,
                    rng_seed: label32("envelope rng"),
                },
            ),
            (
                "v4_deniable",
                EnvelopeIn {
                    sender: alice(),
                    recipient: bob(),
                    body: Bytes(opaque_v4_body()),
                    signed: false,
                    rng_seed: label32("envelope rng"),
                },
            ),
        ],
        replay_envelope,
    );
}

// ---------------------------------------------------------------------------
// body.json

// The plain variant is the wide one, carrying a device certificate that
// the others do not; boxing it in a test fixture would only obscure the
// vector it mirrors.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum BodyIn {
    Plain {
        content: Content,
        sent_at_ms: u64,
        epoch: u64,
        seq: u64,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        caps: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        head: Option<LogHead>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<DeviceCertificate>,
        /// Required from 0.17.0 (SM-P-14): the message's own id, or for
        /// a copy to a second device the id of the message it copies.
        id: String,
    },
    Ratchet(RatchetBody),
    /// Wrapped in a field: a group body has a `kind` of its own.
    Group {
        body: GroupBody,
    },
}

#[derive(Serialize, Deserialize)]
struct BodyOut {
    /// The padded encoding, as text: JSON followed by spaces to a multiple
    /// of 160 bytes.
    encoded: String,
    encoded_len: usize,
}

#[test]
fn body() {
    let plain = |content: Content, caps: Vec<&str>, head: Option<LogHead>| BodyIn::Plain {
        content,
        sent_at_ms: 1_700_000_000_000,
        epoch: 0x0123_4567_89ab_cdef,
        seq: 42,
        caps: caps.into_iter().map(str::to_owned).collect(),
        head,
        device: None,
        id: MESSAGE_ID.into(),
    };
    let alice_id = alice().identity();
    let (a, init) = Session::initiate_with_rng(
        &alice_id,
        &handshake_cases()[0].1.bundle(),
        &mut VectorRng::new(label32("body handshake rng")),
    )
    .unwrap();
    let mut a = a;
    let first = a.encrypt(b"first").unwrap();
    let head = LogHead {
        index: 12,
        hash: label32("log head"),
    };
    run(
        "body.json",
        "Bodies as encoded before sealing: JSON in the field order given, \
         padded with spaces to a multiple of 160 bytes. Plain (v1) bodies \
         for each content kind (a text from a linked device carrying its \
         certificate, the copy of a text for a second device of the \
         recipient's naming the message's id, a sync copy between one's \
         own devices, a device revocation, a reply, an edit, a deletion, \
         a reaction given and one withdrawn, and a timer, among them), \
         ratchet bodies \
         (v2, with and without the InitHeader), and group bodies (v5: an \
         application message inline, a Welcome parked in the blob store, a \
         join request with its proof).",
        vec![
            ("text", plain(text("hello"), vec![], None)),
            (
                "text_with_caps_and_head",
                plain(
                    text("hello"),
                    vec![
                        capability::RECEIPTS,
                        capability::FILES,
                        capability::PADDED_FILES,
                        capability::LIFECYCLE,
                    ],
                    Some(head),
                ),
            ),
            (
                "receipt",
                plain(
                    Content::Receipt {
                        kind: ReceiptKind::Read,
                        ids: vec![
                            "0f0e0d0c-0b0a-4908-8706-050403020100".into(),
                            "00000000-0000-4000-8000-000000000001".into(),
                        ],
                    },
                    vec![],
                    None,
                ),
            ),
            (
                "file",
                plain(
                    Content::File {
                        name: "notes.txt".into(),
                        size: 70_000,
                        blob: "00112233445566778899aabbccddeeff".into(),
                        key: BlobKey::from_parts(
                            label32("blob key"),
                            label32("blob nonce")[..24].try_into().unwrap(),
                        ),
                        chunks: 2,
                        sha256: label32("file hash"),
                        reply_to: None,
                    },
                    vec![],
                    None,
                ),
            ),
            (
                "revocation",
                plain(
                    Content::Revocation(alice_id.revocation(1_700_000_001_000)),
                    vec![],
                    None,
                ),
            ),
            (
                "succession",
                plain(
                    Content::Succession(
                        alice_id
                            .succeed_to(&seeds("alice successor").identity(), 1_700_000_002_000),
                    ),
                    vec![],
                    None,
                ),
            ),
            (
                "cover",
                plain(
                    Content::Cover {
                        pad: "abcdefghijklmnopqrstuvwxyz".into(),
                    },
                    vec![capability::COVER],
                    None,
                ),
            ),
            (
                "text_from_device",
                BodyIn::Plain {
                    content: text("hello from my laptop"),
                    sent_at_ms: 1_700_000_000_000,
                    epoch: 0x0123_4567_89ab_cdef,
                    seq: 43,
                    caps: vec![capability::DEVICES.to_owned()],
                    head: None,
                    device: Some(laptop_presented_certificate()),
                    id: MESSAGE_ID.into(),
                },
            ),
            (
                "text_copy_for_a_device",
                BodyIn::Plain {
                    content: text("hello"),
                    sent_at_ms: 1_700_000_000_000,
                    epoch: 0x0123_4567_89ab_cdef,
                    seq: 44,
                    caps: vec![capability::DEVICES.to_owned()],
                    head: None,
                    device: None,
                    id: "0f0e0d0c-0b0a-4908-8706-050403020100".into(),
                },
            ),
            (
                "device_revocation",
                plain(
                    Content::DeviceRevocation(
                        alice()
                            .identity()
                            .revoke_device(&laptop_certificate().device, 1_700_000_000_000),
                    ),
                    vec![capability::DEVICES],
                    None,
                ),
            ),
            (
                "sync_sent",
                plain(
                    Content::Sync(Sync::Sent {
                        peer: bob().identity().user_id(),
                        id: "00000000-0000-4000-8000-000000000002".into(),
                        sent_at_ms: 1_700_000_000_000,
                        content: Box::new(text("hello, bob")),
                    }),
                    vec![capability::DEVICES],
                    None,
                ),
            ),
            (
                "reply",
                plain(
                    Content::Text {
                        body: "yes, tomorrow".into(),
                        reply_to: Some("0f0e0d0c-0b0a-4908-8706-050403020100".into()),
                    },
                    vec![],
                    None,
                ),
            ),
            (
                "edit",
                plain(
                    Content::Edit {
                        id: "0f0e0d0c-0b0a-4908-8706-050403020100".into(),
                        body: "yes, on Tuesday".into(),
                    },
                    vec![capability::EDITS],
                    None,
                ),
            ),
            (
                "delete",
                plain(
                    Content::Delete {
                        ids: vec![
                            "0f0e0d0c-0b0a-4908-8706-050403020100".into(),
                            "00000000-0000-4000-8000-000000000001".into(),
                        ],
                    },
                    vec![capability::EDITS],
                    None,
                ),
            ),
            (
                "reaction",
                plain(
                    Content::Reaction {
                        id: "0f0e0d0c-0b0a-4908-8706-050403020100".into(),
                        emoji: "👍".into(),
                    },
                    vec![capability::REACTIONS],
                    None,
                ),
            ),
            (
                "reaction_removed",
                plain(
                    Content::Reaction {
                        id: "0f0e0d0c-0b0a-4908-8706-050403020100".into(),
                        emoji: String::new(),
                    },
                    vec![capability::REACTIONS],
                    None,
                ),
            ),
            (
                "timer",
                plain(
                    Content::Timer { seconds: 86_400 },
                    vec![capability::TIMERS],
                    None,
                ),
            ),
            (
                "ratchet_v2_with_init",
                BodyIn::Ratchet(RatchetBody {
                    v: 2,
                    session: *a.id(),
                    init: Some(init.clone()),
                    message: first.clone(),
                }),
            ),
            (
                "ratchet_v2",
                BodyIn::Ratchet(RatchetBody {
                    v: 2,
                    session: *a.id(),
                    init: None,
                    message: first,
                }),
            ),
            (
                "group_message_inline",
                BodyIn::Group {
                    body: GroupBody::inline(
                        group_id(),
                        GroupKind::Message,
                        label32("an mls private message")[..24].to_vec(),
                    ),
                },
            ),
            (
                "group_welcome_parked",
                BodyIn::Group {
                    body: GroupBody::parked(
                        group_id(),
                        GroupKind::Welcome,
                        BlobRef {
                            blob: "00112233445566778899aabbccddeeff".into(),
                            key: BlobKey::from_parts(
                                label32("welcome blob key"),
                                label32("welcome blob nonce")[..24].try_into().unwrap(),
                            ),
                            chunks: 2,
                            size: 70_000,
                            sha256: label32("welcome hash"),
                        },
                    ),
                },
            ),
            (
                "group_join",
                BodyIn::Group {
                    body: GroupBody::inline(
                        group_id(),
                        GroupKind::Join,
                        label32("a key package")[..24].to_vec(),
                    )
                    .with_join_proof(join_proof(
                        &link_key(&label32("invite key"), &group_id()),
                        &group_id(),
                        &alice().identity().user_id(),
                    )),
                },
            ),
        ],
        |input| {
            let body = match input {
                BodyIn::Plain {
                    content,
                    sent_at_ms,
                    epoch,
                    seq,
                    caps,
                    head,
                    device,
                    id,
                } => Body::plain_with_caps_and_head(
                    content.clone(),
                    *sent_at_ms,
                    Sequence {
                        epoch: *epoch,
                        seq: *seq,
                    },
                    &caps.iter().map(String::as_str).collect::<Vec<_>>(),
                    *head,
                )
                .with_device(device.clone())
                .with_id(id.clone()),
                BodyIn::Ratchet(body) => Body::Ratchet(body.clone()),
                BodyIn::Group { body } => Body::Group(body.clone()),
            };
            let encoded = body.encode().unwrap();
            assert_eq!(encoded.len() % 160, 0);
            // Decoding gives the same body back.
            match (Body::decode(&encoded).unwrap(), input) {
                (
                    Body::Plain {
                        sent_at_ms,
                        sequence,
                        content,
                        caps,
                        head,
                        device,
                        id,
                    },
                    BodyIn::Plain {
                        content: c,
                        sent_at_ms: t,
                        epoch,
                        seq,
                        caps: cs,
                        head: h,
                        device: d,
                        id: i,
                    },
                ) => {
                    assert_eq!(
                        (sent_at_ms, sequence.epoch, sequence.seq),
                        (*t, *epoch, *seq)
                    );
                    assert_eq!(
                        (&content, &caps, &head, &device.as_deref().cloned(), &id),
                        (c, cs, h, d, i)
                    );
                    if let Some(device) = &device {
                        // A body's certificate is the device's own word,
                        // so both signatures (section 14.1).
                        device.verify_presented().unwrap();
                    }
                }
                (Body::Ratchet(decoded), BodyIn::Ratchet(body)) => assert_eq!(&decoded, body),
                (Body::Group(decoded), BodyIn::Group { body }) => assert_eq!(&decoded, body),
                _ => panic!("decoded as the other kind"),
            }
            BodyOut {
                encoded_len: encoded.len(),
                encoded: String::from_utf8(encoded).unwrap(),
            }
        },
    );
}

// ---------------------------------------------------------------------------
// group.json

fn group_id() -> GroupId {
    GroupId(label32("group id"))
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum GroupIn {
    /// The group context extension from its fields.
    Extension {
        name: String,
        /// Identities whose user ids are the admins; sorted by the harness.
        admins: Vec<Seeds>,
        #[serde(with = "b64_array")]
        invite_key: [u8; 32],
        created_at_ms: u64,
    },
    /// The leaf node extension from an identity.
    SealKey { member: Seeds },
    /// The link key from an invite key, and the join proof from the link.
    Invite {
        #[serde(with = "b64_array")]
        invite_key: [u8; 32],
        group: GroupId,
        joiner: Seeds,
    },
    /// What the relay stores of a sequencer token.
    Token {
        #[serde(with = "b64_array")]
        token: [u8; 32],
    },
    /// The plaintext of an application message.
    Plaintext(GroupPlaintext),
    /// An item of the group mailbox (section 13.11): the epoch's
    /// capability as the relay keeps it, and an inline group message
    /// sealed under the epoch's item key with a fixed nonce. The
    /// capability and the key are MLS exporter outputs, fixed here.
    Mailbox {
        #[serde(with = "b64_array")]
        cap: [u8; 32],
        #[serde(with = "b64_array")]
        key: [u8; 32],
        #[serde(with = "b64_array")]
        nonce: [u8; ITEM_NONCE_BYTES],
        group: GroupId,
        epoch: u64,
        mls: Bytes,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum GroupOut {
    Extension {
        extension_type: u16,
        admins: Vec<UserId>,
        encoded: Bytes,
    },
    SealKey {
        extension_type: u16,
        encoded: Bytes,
    },
    Invite {
        link_domain: String,
        #[serde(with = "b64_array")]
        link_key: [u8; 16],
        proof_domain: String,
        joiner: UserId,
        #[serde(with = "b64_array")]
        proof: [u8; 32],
    },
    Token {
        exporter_label: String,
        #[serde(with = "b64_array")]
        hash: [u8; 32],
    },
    Plaintext {
        encoded: String,
    },
    Mailbox {
        extension_type: u16,
        cap_label: String,
        key_label: String,
        #[serde(with = "b64_array")]
        cap_hash: [u8; 32],
        aad: Bytes,
        body: Bytes,
        item: Bytes,
    },
}

fn replay_group(input: &GroupIn) -> GroupOut {
    match input {
        GroupIn::Extension {
            name,
            admins,
            invite_key,
            created_at_ms,
        } => {
            let mut ids: Vec<UserId> = admins.iter().map(|s| s.identity().user_id()).collect();
            ids.sort();
            let group = SilverGroup {
                name: name.clone(),
                admins: ids.clone(),
                invite_key: *invite_key,
                created_at_ms: *created_at_ms,
            };
            let encoded = group.encode().unwrap();
            assert_eq!(SilverGroup::decode(&encoded).unwrap(), group);
            GroupOut::Extension {
                extension_type: EXTENSION_GROUP,
                admins: ids,
                encoded: Bytes(encoded),
            }
        }
        GroupIn::SealKey { member } => {
            let dh = member.identity().dh_public();
            let encoded = encode_seal_key(&dh);
            assert_eq!(decode_seal_key(&encoded).unwrap(), dh);
            GroupOut::SealKey {
                extension_type: EXTENSION_SEAL,
                encoded: Bytes(encoded),
            }
        }
        GroupIn::Invite {
            invite_key,
            group,
            joiner,
        } => {
            let joiner = joiner.identity().user_id();
            let key = link_key(invite_key, group);
            let proof = join_proof(&key, group, &joiner);
            assert!(verify_join_proof(invite_key, group, &joiner, &proof));
            GroupOut::Invite {
                link_domain: utf8(INVITE_LINK_DOMAIN),
                link_key: key,
                proof_domain: utf8(JOIN_PROOF_DOMAIN),
                joiner,
                proof,
            }
        }
        GroupIn::Token { token } => GroupOut::Token {
            exporter_label: SEQUENCER_LABEL.to_owned(),
            hash: token_hash(token),
        },
        GroupIn::Plaintext(plain) => {
            let encoded = plain.encode().unwrap();
            assert_eq!(&GroupPlaintext::decode(&encoded).unwrap(), plain);
            GroupOut::Plaintext {
                encoded: String::from_utf8(encoded).unwrap(),
            }
        }
        GroupIn::Mailbox {
            cap,
            key,
            nonce,
            group,
            epoch,
            mls,
        } => {
            let body = Body::Group(GroupBody::inline(*group, GroupKind::Message, mls.0.clone()))
                .encode()
                .unwrap();
            let item = seal_item_with_nonce(key, nonce, group, *epoch, &body).unwrap();
            // By hand: the nonce, then XChaCha20-Poly1305 over the padded
            // body, bound to the domain, the group and the epoch.
            let mut aad = MAILBOX_ITEM_DOMAIN.to_vec();
            aad.extend_from_slice(group.as_bytes());
            aad.extend_from_slice(&epoch.to_be_bytes());
            let sealed = XChaCha20Poly1305::new(key.into())
                .encrypt(
                    &XNonce::try_from(&nonce[..]).unwrap(),
                    Payload {
                        msg: &body,
                        aad: &aad,
                    },
                )
                .unwrap();
            assert_eq!(item, [nonce.as_slice(), &sealed].concat());
            assert_eq!(open_item(key, group, *epoch, &item).unwrap(), body);
            assert!(open_item(key, group, epoch + 1, &item).is_err());
            GroupOut::Mailbox {
                extension_type: EXTENSION_MAILBOX,
                cap_label: MAILBOX_LABEL.to_owned(),
                key_label: MAILBOX_KEY_LABEL.to_owned(),
                cap_hash: mailbox_hash(cap),
                aad: Bytes(aad),
                body: Bytes(body),
                item: Bytes(item),
            }
        }
    }
}

#[test]
fn group() {
    run(
        "group.json",
        "What surrounds MLS in a group (PROTOCOL.md section 13): the group \
         context extension and the leaf seal-key extension as bytes, the \
         invite link key and join proof, the sequencer token hash, the \
         plaintext of an application message, and an item of the group \
         mailbox. The MLS messages themselves follow RFC 9420 and are not \
         fixed here; nor are the exporter outputs, which the mailbox case \
         takes as given.",
        vec![
            (
                "extension",
                GroupIn::Extension {
                    name: "the papers".into(),
                    admins: vec![alice(), bob(), seeds("carol")],
                    invite_key: label32("invite key"),
                    created_at_ms: 1_700_000_000_000,
                },
            ),
            (
                "extension_unnamed",
                GroupIn::Extension {
                    name: String::new(),
                    admins: vec![alice()],
                    invite_key: label32("invite key"),
                    created_at_ms: 1_700_000_000_000,
                },
            ),
            ("seal_key", GroupIn::SealKey { member: bob() }),
            (
                "invite",
                GroupIn::Invite {
                    invite_key: label32("invite key"),
                    group: group_id(),
                    joiner: alice(),
                },
            ),
            (
                "token",
                GroupIn::Token {
                    token: label32("sequencer token"),
                },
            ),
            (
                "plaintext",
                GroupIn::Plaintext(GroupPlaintext {
                    id: "0f0e0d0c-0b0a-4908-8706-050403020100".into(),
                    sent_at_ms: 1_700_000_000_000,
                    content: text("hello, everyone"),
                    head: Some(LogHead {
                        index: 12,
                        hash: label32("log head"),
                    }),
                }),
            ),
            (
                "mailbox_item",
                GroupIn::Mailbox {
                    cap: label32("mailbox capability"),
                    key: label32("mailbox item key"),
                    nonce: label32("mailbox item nonce")[..ITEM_NONCE_BYTES]
                        .try_into()
                        .unwrap(),
                    group: group_id(),
                    epoch: 7,
                    mls: Bytes(b"an MLS PrivateMessage, as RFC 9420 frames it".to_vec()),
                },
            ),
        ],
        replay_group,
    );
}

// ---------------------------------------------------------------------------
// transparency.json

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct EntryIn {
    #[serde(with = "b64_array")]
    subject: [u8; 32],
    kind: EntryKind,
    #[serde(with = "b64_array")]
    leaf: [u8; 32],
    at_ms: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum TransparencyIn {
    Subject { user_id: UserId },
    BundleLeaf { bundle: Box<KeyBundle> },
    RevocationLeaf { revocation: Revocation },
    SuccessionLeaf { succession: Succession },
    DeviceRevocationLeaf { revocation: DeviceRevocation },
    Chain { entries: Vec<EntryIn> },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum TransparencyOut {
    Subject {
        domain: String,
        #[serde(with = "b64_array")]
        subject: [u8; 32],
    },
    BundleLeaf {
        /// The bytes hashed after the domain, in the fixed layout.
        preimage: Bytes,
        #[serde(with = "b64_array")]
        leaf: [u8; 32],
    },
    RevocationLeaf {
        #[serde(with = "b64_array")]
        leaf: [u8; 32],
    },
    SuccessionLeaf {
        #[serde(with = "b64_array")]
        leaf: [u8; 32],
    },
    DeviceRevocationLeaf {
        #[serde(with = "b64_array")]
        leaf: [u8; 32],
    },
    Chain {
        entries: Vec<LogEntry>,
        #[serde(rename = "entry_hashes")]
        hashes: Vec<Bytes>,
        heads: Vec<LogHead>,
    },
}

/// The bundle leaf's preimage, by hand, in the layout section 11 gives.
fn bundle_leaf_preimage(bundle: &KeyBundle) -> Vec<u8> {
    let mut v = Vec::new();
    let put_var = |v: &mut Vec<u8>, bytes: &[u8]| {
        v.extend_from_slice(&be32(bytes.len() as u32));
        v.extend_from_slice(bytes);
    };
    v.extend_from_slice(bundle.user_id.as_bytes());
    v.extend_from_slice(&bundle.dh_public.0);
    v.extend_from_slice(&bundle.signature);
    match &bundle.prekeys {
        None => v.push(0),
        Some(prekeys) => {
            v.push(1);
            v.extend_from_slice(&be32(prekeys.signed.id));
            v.extend_from_slice(&prekeys.signed.public.0);
            v.extend_from_slice(&be64(prekeys.signed.created_at_ms));
            v.extend_from_slice(&prekeys.signed.signature);
            match &prekeys.pq_signed {
                None => v.push(0),
                Some(pq) => {
                    v.push(1);
                    v.extend_from_slice(&be32(pq.id));
                    put_var(&mut v, &pq.public.0);
                    v.extend_from_slice(&be64(pq.created_at_ms));
                    v.extend_from_slice(&pq.signature);
                }
            }
        }
    }
    v.extend_from_slice(&be32(bundle.caps.len() as u32));
    for cap in &bundle.caps {
        put_var(&mut v, cap.as_bytes());
    }
    match &bundle.caps_signature {
        None => v.push(0),
        Some(signature) => {
            v.push(1);
            v.extend_from_slice(signature);
        }
    }
    // The device section (section 14) only when the bundle has any.
    if !bundle.devices.is_empty() || bundle.device_of.is_some() {
        v.extend_from_slice(&(bundle.devices.len() as u16).to_be_bytes());
        for device in &bundle.devices {
            v.extend_from_slice(device.device.as_bytes());
            v.extend_from_slice(&be64(device.created_at_ms));
        }
        match &bundle.devices_signature {
            None => v.push(0),
            Some(signature) => {
                v.push(1);
                v.extend_from_slice(signature);
            }
        }
        match &bundle.device_of {
            None => v.push(0),
            Some(certificate) => {
                v.push(1);
                put_var(&mut v, &certificate.encode());
            }
        }
    }
    v
}

/// Alice's certificate for her laptop, the device the vectors link.
fn laptop_certificate() -> DeviceCertificate {
    alice()
        .identity()
        .certify_device(
            &seeds("alice laptop").identity().user_id(),
            "laptop",
            1_700_000_003_000,
        )
        .unwrap()
}

/// The same certificate as the laptop presents it: with its own signature
/// added (section 14.1), which its bundle's `device_of` and the `device`
/// in every body it sends carry. The account's list keeps the copy above.
fn laptop_presented_certificate() -> DeviceCertificate {
    seeds("alice laptop")
        .identity()
        .countersign_device(&laptop_certificate())
        .unwrap()
}

fn sha256_with_domain(domain: &[u8], preimage: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(preimage);
    h.finalize().into()
}

#[test]
fn transparency() {
    let alice_id = alice().identity();
    let handshakes = handshake_cases();
    let v4_bundle = handshakes
        .iter()
        .find(|(n, _)| *n == "v4_pq_ratchet")
        .unwrap()
        .1
        .bundle();
    let v2_bundle = handshakes[0].1.bundle();
    run(
        "transparency.json",
        "The transparency log's hashes: the subject an identity's entries \
         are filed under, the leaf of a bundle (one-time prekeys excluded; \
         with and without a device list, and a linked device's own) and of \
         each statement, and a three-entry chain with the hash and head \
         after each entry.",
        vec![
            (
                "subject",
                TransparencyIn::Subject {
                    user_id: alice_id.user_id(),
                },
            ),
            (
                "bundle_leaf_v1",
                TransparencyIn::BundleLeaf {
                    bundle: Box::new(alice_id.key_bundle()),
                },
            ),
            (
                "bundle_leaf_v2_prekeys",
                TransparencyIn::BundleLeaf {
                    bundle: Box::new(v2_bundle),
                },
            ),
            (
                "bundle_leaf_v4_pq_and_caps",
                TransparencyIn::BundleLeaf {
                    bundle: Box::new(v4_bundle),
                },
            ),
            (
                "revocation_leaf",
                TransparencyIn::RevocationLeaf {
                    revocation: alice_id.revocation(1_700_000_001_000),
                },
            ),
            (
                "succession_leaf",
                TransparencyIn::SuccessionLeaf {
                    succession: alice_id
                        .succeed_to(&seeds("alice successor").identity(), 1_700_000_002_000),
                },
            ),
            (
                "bundle_leaf_with_devices",
                TransparencyIn::BundleLeaf {
                    bundle: Box::new(
                        alice_id
                            .key_bundle()
                            .with_devices(
                                &alice_id,
                                vec![
                                    laptop_certificate(),
                                    alice_id
                                        .certify_device(
                                            &seeds("alice server").identity().user_id(),
                                            "server",
                                            1_700_000_004_000,
                                        )
                                        .unwrap(),
                                ],
                            )
                            .unwrap(),
                    ),
                },
            ),
            (
                "device_bundle_leaf",
                TransparencyIn::BundleLeaf {
                    bundle: Box::new(
                        seeds("alice laptop")
                            .identity()
                            .key_bundle()
                            .as_device_of(laptop_presented_certificate()),
                    ),
                },
            ),
            (
                "device_revocation_leaf",
                TransparencyIn::DeviceRevocationLeaf {
                    revocation: alice_id.revoke_device(
                        &seeds("alice laptop").identity().user_id(),
                        1_700_000_005_000,
                    ),
                },
            ),
            (
                "chain",
                TransparencyIn::Chain {
                    entries: vec![
                        EntryIn {
                            subject: subject(&alice_id.user_id()),
                            kind: EntryKind::Bundle,
                            leaf: label32("leaf 1"),
                            at_ms: 1_700_000_000_000,
                        },
                        EntryIn {
                            subject: subject(&bob().identity().user_id()),
                            kind: EntryKind::Bundle,
                            leaf: label32("leaf 2"),
                            at_ms: 1_700_000_000_500,
                        },
                        EntryIn {
                            subject: subject(&alice_id.user_id()),
                            kind: EntryKind::Succession,
                            leaf: label32("leaf 3"),
                            at_ms: 1_700_000_001_000,
                        },
                    ],
                },
            ),
        ],
        |input| match input {
            TransparencyIn::Subject { user_id } => {
                let s = subject(user_id);
                assert_eq!(s, sha256_with_domain(SUBJECT_DOMAIN, user_id.as_bytes()));
                TransparencyOut::Subject {
                    domain: utf8(SUBJECT_DOMAIN),
                    subject: s,
                }
            }
            TransparencyIn::BundleLeaf { bundle } => {
                let bundle: &KeyBundle = bundle;
                bundle.verify().unwrap();
                let leaf = bundle.transparency_leaf();
                let preimage = bundle_leaf_preimage(bundle);
                assert_eq!(
                    leaf,
                    sha256_with_domain(
                        silver_protocol::transparency::BUNDLE_LEAF_DOMAIN,
                        &preimage
                    )
                );
                // One-time keys are not in the leaf.
                let mut stripped = bundle.clone();
                if let Some(prekeys) = &mut stripped.prekeys {
                    prekeys.one_time.clear();
                    prekeys.pq_one_time.clear();
                }
                assert_eq!(stripped.transparency_leaf(), leaf);
                TransparencyOut::BundleLeaf {
                    preimage: Bytes(preimage),
                    leaf,
                }
            }
            TransparencyIn::RevocationLeaf { revocation } => {
                revocation.verify().unwrap();
                let mut preimage = revocation.identity.as_bytes().to_vec();
                preimage.extend_from_slice(&be64(revocation.created_at_ms));
                preimage.extend_from_slice(&revocation.signature);
                let leaf = revocation.transparency_leaf();
                assert_eq!(
                    leaf,
                    sha256_with_domain(
                        silver_protocol::transparency::REVOCATION_LEAF_DOMAIN,
                        &preimage
                    )
                );
                TransparencyOut::RevocationLeaf { leaf }
            }
            TransparencyIn::SuccessionLeaf { succession } => {
                succession.verify().unwrap();
                let mut preimage = succession.old.as_bytes().to_vec();
                preimage.extend_from_slice(succession.new.as_bytes());
                preimage.extend_from_slice(&be64(succession.created_at_ms));
                preimage.extend_from_slice(&succession.old_signature);
                preimage.extend_from_slice(&succession.new_signature);
                let leaf = succession.transparency_leaf();
                assert_eq!(
                    leaf,
                    sha256_with_domain(
                        silver_protocol::transparency::SUCCESSION_LEAF_DOMAIN,
                        &preimage
                    )
                );
                TransparencyOut::SuccessionLeaf { leaf }
            }
            TransparencyIn::DeviceRevocationLeaf { revocation } => {
                revocation.verify().unwrap();
                let mut preimage = revocation.account.as_bytes().to_vec();
                preimage.extend_from_slice(revocation.device.as_bytes());
                preimage.extend_from_slice(&be64(revocation.created_at_ms));
                preimage.extend_from_slice(&revocation.signature);
                let leaf = revocation.transparency_leaf();
                assert_eq!(
                    leaf,
                    sha256_with_domain(
                        silver_protocol::transparency::DEVICE_REVOCATION_LEAF_DOMAIN,
                        &preimage
                    )
                );
                TransparencyOut::DeviceRevocationLeaf { leaf }
            }
            TransparencyIn::Chain { entries: inputs } => {
                let mut head = LogHead::EMPTY;
                let mut entries = Vec::new();
                let mut hashes = Vec::new();
                let mut heads = Vec::new();
                for e in inputs {
                    let entry = LogEntry::after(&head, e.subject, e.kind, e.leaf, e.at_ms);
                    let mut preimage = entry.prev.to_vec();
                    preimage.extend_from_slice(&be64(entry.index));
                    preimage.extend_from_slice(&entry.subject);
                    preimage.push(match entry.kind {
                        EntryKind::Bundle => 1,
                        EntryKind::Revocation => 2,
                        EntryKind::Succession => 3,
                    });
                    preimage.extend_from_slice(&entry.leaf);
                    preimage.extend_from_slice(&be64(entry.at_ms));
                    let hash = entry.hash();
                    assert_eq!(
                        hash,
                        sha256_with_domain(silver_protocol::transparency::ENTRY_DOMAIN, &preimage)
                    );
                    head = entry.head();
                    hashes.push(Bytes(hash.to_vec()));
                    heads.push(head);
                    entries.push(entry);
                }
                assert_eq!(
                    replay_log(&LogHead::EMPTY, &entries, Some(&head)).unwrap(),
                    head
                );
                TransparencyOut::Chain {
                    entries,
                    hashes,
                    heads,
                }
            }
        },
    );
}

// ---------------------------------------------------------------------------
// blob.json

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct BlobIn {
    #[serde(with = "b64_array")]
    key: [u8; 32],
    #[serde(with = "b64_array")]
    nonce: [u8; 24],
    blob: String,
    index: u32,
    total: u32,
    plaintext: Bytes,
}

#[derive(Serialize, Deserialize)]
struct BlobOut {
    /// The file nonce with the chunk index XORed into its last four bytes.
    #[serde(with = "b64_array")]
    chunk_nonce: [u8; 24],
    /// domain || blob id || index || total.
    aad: Bytes,
    ciphertext: Bytes,
}

const BLOB_CHUNK_DOMAIN: &[u8] = b"silver-messenger/v1/blob-chunk";

#[test]
fn blob() {
    let base = BlobIn {
        key: label32("blob key"),
        nonce: label32("blob nonce")[..24].try_into().unwrap(),
        blob: "00112233445566778899aabbccddeeff".into(),
        index: 0,
        total: 2,
        plaintext: Bytes(b"the first chunk".to_vec()),
    };
    run(
        "blob.json",
        "Encrypted file chunks: the per-chunk nonce, the associated data \
         that binds a chunk to its blob and place, and the ciphertext.",
        vec![
            ("chunk_0_of_2", base.clone()),
            (
                "chunk_1_of_2",
                BlobIn {
                    index: 1,
                    plaintext: Bytes(b"the second chunk".to_vec()),
                    ..base.clone()
                },
            ),
            (
                "empty_file",
                BlobIn {
                    total: 1,
                    plaintext: Bytes(Vec::new()),
                    ..base
                },
            ),
        ],
        |input| {
            let key = BlobKey::from_parts(input.key, input.nonce);
            let ciphertext = seal_chunk(
                &key,
                &input.blob,
                input.index,
                input.total,
                &input.plaintext.0,
            )
            .unwrap();
            let mut chunk_nonce = input.nonce;
            for (n, b) in chunk_nonce[20..].iter_mut().zip(be32(input.index)) {
                *n ^= b;
            }
            let mut aad = BLOB_CHUNK_DOMAIN.to_vec();
            aad.extend_from_slice(input.blob.as_bytes());
            aad.extend_from_slice(&be32(input.index));
            aad.extend_from_slice(&be32(input.total));
            assert_eq!(
                xchacha_encrypt(&input.key, &chunk_nonce, &input.plaintext.0, &aad),
                ciphertext
            );
            BlobOut {
                chunk_nonce,
                aad: Bytes(aad),
                ciphertext: Bytes(ciphertext),
            }
        },
    );
}

// ---------------------------------------------------------------------------
// device.json

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum DeviceVectorIn {
    /// The key a provisioning message is sealed under, from the link's
    /// secret.
    LinkKey {
        #[serde(with = "b64_array")]
        secret: [u8; 16],
    },
    /// A provisioning message sealed for a device under the link key, the
    /// nonce drawn from the seeded generator.
    Provision {
        #[serde(with = "b64_array")]
        secret: [u8; 16],
        device: Seeds,
        plaintext: String,
        #[serde(with = "b64_array")]
        rng_seed: [u8; 32],
    },
    /// A certificate as bytes, for the MLS leaf extension.
    CertificateEncoding {
        account: Seeds,
        device: Seeds,
        name: String,
        created_at_ms: u64,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum DeviceVectorOut {
    LinkKey {
        info: String,
        #[serde(with = "b64_array")]
        key: [u8; 32],
    },
    Provision {
        #[serde(with = "b64_array")]
        key: [u8; 32],
        aad: Bytes,
        #[serde(with = "b64_array")]
        nonce: [u8; 24],
        ciphertext: Bytes,
    },
    CertificateEncoding {
        certificate: DeviceCertificate,
        encoded: Bytes,
    },
}

#[test]
fn device() {
    run(
        "device.json",
        "Linking a device (section 14): the link key from the link's secret \
         (HKDF-SHA256, no salt, the info given), a provisioning message \
         sealed under it for one device (XChaCha20-Poly1305 with the \
         associated data given; the nonce is the first 24 bytes the seeded \
         generator yields), and a device certificate as the bytes a group \
         leaf carries.",
        vec![
            (
                "link_key",
                DeviceVectorIn::LinkKey {
                    secret: label32("link secret")[..16].try_into().unwrap(),
                },
            ),
            (
                "provision",
                DeviceVectorIn::Provision {
                    secret: label32("link secret")[..16].try_into().unwrap(),
                    device: seeds("alice laptop"),
                    plaintext:
                        "{\"account\":\"...\",\"certificate\":{},\"devices\":[],\"revoked\":[]}"
                            .into(),
                    rng_seed: label32("provision rng"),
                },
            ),
            (
                "certificate_encoding",
                DeviceVectorIn::CertificateEncoding {
                    account: alice(),
                    device: seeds("alice laptop"),
                    name: "laptop".into(),
                    created_at_ms: 1_700_000_003_000,
                },
            ),
        ],
        |input| match input {
            DeviceVectorIn::LinkKey { secret } => {
                let key = device_link_key(secret);
                let mut by_hand = [0u8; 32];
                Hkdf::<Sha256>::new(None, secret)
                    .expand(LINK_KEY_INFO, &mut by_hand)
                    .unwrap();
                assert_eq!(key, by_hand);
                DeviceVectorOut::LinkKey {
                    info: utf8(LINK_KEY_INFO),
                    key,
                }
            }
            DeviceVectorIn::Provision {
                secret,
                device,
                plaintext,
                rng_seed,
            } => {
                let key = device_link_key(secret);
                let device = device.identity().user_id();
                let sealed = seal_provision_with_rng(
                    &key,
                    &device,
                    plaintext.as_bytes(),
                    &mut VectorRng::new(*rng_seed),
                )
                .unwrap();
                let nonce: [u8; 24] = VectorRng::new(*rng_seed).draw();
                assert_eq!(sealed.nonce, nonce);
                let mut aad = PROVISION_DOMAIN.to_vec();
                aad.extend_from_slice(device.as_bytes());
                let by_hand = XChaCha20Poly1305::new_from_slice(&key)
                    .expect("a 32-byte key")
                    .encrypt(
                        &XNonce::try_from(&nonce[..]).expect("a 24-byte nonce"),
                        Payload {
                            msg: plaintext.as_bytes(),
                            aad: &aad,
                        },
                    )
                    .unwrap();
                assert_eq!(sealed.ciphertext, by_hand);
                assert_eq!(
                    open_provision(&key, &device, &sealed).unwrap(),
                    plaintext.as_bytes()
                );
                DeviceVectorOut::Provision {
                    key,
                    aad: Bytes(aad),
                    nonce,
                    ciphertext: Bytes(sealed.ciphertext),
                }
            }
            DeviceVectorIn::CertificateEncoding {
                account,
                device,
                name,
                created_at_ms,
            } => {
                let account = account.identity();
                let certificate = account
                    .certify_device(&device.identity().user_id(), name, *created_at_ms)
                    .unwrap();
                let encoded = certificate.encode();
                assert_eq!(DeviceCertificate::decode(&encoded).unwrap(), certificate);
                let mut by_hand = certificate.account.as_bytes().to_vec();
                by_hand.extend_from_slice(certificate.device.as_bytes());
                by_hand.extend_from_slice(&be64(*created_at_ms));
                by_hand.push(name.len() as u8);
                by_hand.extend_from_slice(name.as_bytes());
                by_hand.extend_from_slice(&certificate.signature);
                assert_eq!(encoded, by_hand);
                DeviceVectorOut::CertificateEncoding {
                    certificate,
                    encoded: Bytes(encoded),
                }
            }
        },
    );
}

// ---------------------------------------------------------------------------
// address.json

#[allow(clippy::large_enum_variant)]
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AddressVectorIn {
    /// The fetch key of the address at `index`, from a device's seed.
    FetchKey {
        #[serde(with = "b64_array")]
        seed: [u8; 32],
        index: u32,
    },
    /// A new address: the public key of an Ed25519 key pair whose 32-byte
    /// secret seed is the generator's first draw.
    NewAddress {
        #[serde(with = "b64_array")]
        rng_seed: [u8; 32],
    },
    /// The subscribe and delete proofs for `address` on a connection
    /// whose challenge was `nonce`, by the fetch key at `index`, and the
    /// frames that carry them.
    Proofs {
        #[serde(with = "b64_array")]
        seed: [u8; 32],
        index: u32,
        address: UserId,
        host: String,
        #[serde(with = "b64_array")]
        nonce: [u8; 32],
    },
    /// An envelope sealed to a recipient's key with `to` set to an
    /// address they gave.
    EnvelopeAtAddress {
        sender: Seeds,
        recipient: Seeds,
        address: UserId,
        body: Bytes,
        signed: bool,
        #[serde(with = "b64_array")]
        rng_seed: [u8; 32],
    },
    /// The body that gives a contact device an address (section 4.8).
    AddressBody {
        addr: UserId,
        ask: bool,
        sent_at_ms: u64,
        id: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum AddressVectorOut {
    FetchKey {
        info: Bytes,
        /// The HKDF output: the fetch key's Ed25519 secret seed.
        #[serde(with = "b64_array")]
        key_seed: [u8; 32],
        public: UserId,
    },
    NewAddress {
        #[serde(with = "b64_array")]
        drawn: [u8; 32],
        address: UserId,
    },
    Proofs {
        normalized_host: String,
        /// host || nonce || address.
        message: Bytes,
        subscribe_domain: String,
        /// The bytes signed: the domain, a zero byte, then the message.
        subscribe_signed: Bytes,
        #[serde(with = "b64_array")]
        subscribe_signature: [u8; 64],
        delete_domain: String,
        delete_signed: Bytes,
        #[serde(with = "b64_array")]
        delete_signature: [u8; 64],
        create_frame: String,
        subscribe_frame: String,
        delete_frame: String,
    },
    EnvelopeAtAddress {
        aad: Bytes,
        signed_bytes: Bytes,
        #[serde(with = "b64_array")]
        signature: [u8; 64],
        envelope: Envelope,
    },
    AddressBody {
        encoded: String,
    },
}

fn domain_tagged(domain: &[u8], message: &[u8]) -> Vec<u8> {
    let mut out = domain.to_vec();
    out.push(0);
    out.extend_from_slice(message);
    out
}

fn replay_address(input: &AddressVectorIn) -> AddressVectorOut {
    use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
    use silver_protocol::address::{
        AddressSeed, DELETE_DOMAIN, FETCH_KEY_INFO, SUBSCRIBE_DOMAIN, fetch_key_info,
        new_address_with, proof_message, verify_delete, verify_subscribe,
    };
    use silver_protocol::envelope::{open_bytes_at, seal_bytes_at_with_rng};
    use silver_protocol::wire::{AddressProof, ClientFrame};

    let key_seed = |seed: &[u8; 32], index: u32| {
        let mut info = FETCH_KEY_INFO.to_vec();
        info.extend_from_slice(&be32(index));
        assert_eq!(info, fetch_key_info(index));
        let mut out = [0u8; 32];
        Hkdf::<Sha256>::new(None, seed)
            .expand(&info, &mut out)
            .unwrap();
        (info, out)
    };
    match input {
        AddressVectorIn::FetchKey { seed, index } => {
            let (info, by_hand) = key_seed(seed, *index);
            let public = AddressSeed::from_bytes(*seed).fetch_key(*index).public();
            assert_eq!(
                public.as_bytes(),
                &SigningKey::from_bytes(&by_hand).verifying_key().to_bytes()
            );
            AddressVectorOut::FetchKey {
                info: Bytes(info),
                key_seed: by_hand,
                public,
            }
        }
        AddressVectorIn::NewAddress { rng_seed } => {
            let address = new_address_with(&mut VectorRng::new(*rng_seed));
            let drawn: [u8; 32] = VectorRng::new(*rng_seed).draw();
            assert_eq!(
                address.as_bytes(),
                &SigningKey::from_bytes(&drawn).verifying_key().to_bytes()
            );
            AddressVectorOut::NewAddress { drawn, address }
        }
        AddressVectorIn::Proofs {
            seed,
            index,
            address,
            host,
            nonce,
        } => {
            let key = AddressSeed::from_bytes(*seed).fetch_key(*index);
            let public = key.public();
            let normalized_host = normalize_host(host);
            let mut message = normalized_host.as_bytes().to_vec();
            message.extend_from_slice(nonce);
            message.extend_from_slice(address.as_bytes());
            assert_eq!(message, proof_message(host, nonce, address));
            let subscribe_signed = domain_tagged(SUBSCRIBE_DOMAIN, &message);
            let delete_signed = domain_tagged(DELETE_DOMAIN, &message);
            let subscribe_signature = key.subscribe(host, nonce, address);
            let delete_signature = key.delete(host, nonce, address);
            let verifying = VerifyingKey::from_bytes(public.as_bytes()).unwrap();
            verifying
                .verify(
                    &subscribe_signed,
                    &Signature::from_bytes(&subscribe_signature),
                )
                .unwrap();
            verifying
                .verify(&delete_signed, &Signature::from_bytes(&delete_signature))
                .unwrap();
            verify_subscribe(&public, host, nonce, address, &subscribe_signature).unwrap();
            verify_delete(&public, host, nonce, address, &delete_signature).unwrap();
            // Neither stands in for the other.
            assert!(verify_delete(&public, host, nonce, address, &subscribe_signature).is_err());
            assert!(verify_subscribe(&public, host, nonce, address, &delete_signature).is_err());
            AddressVectorOut::Proofs {
                normalized_host: normalized_host.clone(),
                message: Bytes(message),
                subscribe_domain: utf8(SUBSCRIBE_DOMAIN),
                subscribe_signed: Bytes(subscribe_signed),
                subscribe_signature,
                delete_domain: utf8(DELETE_DOMAIN),
                delete_signed: Bytes(delete_signed),
                delete_signature,
                create_frame: ClientFrame::AddrCreate {
                    addr: *address,
                    key: public,
                }
                .encode(),
                subscribe_frame: ClientFrame::Subscribe {
                    host: normalized_host.clone(),
                    addrs: vec![AddressProof {
                        addr: *address,
                        sig: subscribe_signature,
                    }],
                }
                .encode(),
                delete_frame: ClientFrame::AddrDelete {
                    host: normalized_host,
                    addr: *address,
                    sig: delete_signature,
                }
                .encode(),
            }
        }
        AddressVectorIn::EnvelopeAtAddress {
            sender,
            recipient,
            address,
            body,
            signed,
            rng_seed,
        } => {
            let sender = sender.identity();
            let recipient = recipient.identity();
            let envelope = seal_bytes_at_with_rng(
                &sender,
                &recipient.key_bundle(),
                *address,
                &body.0,
                *signed,
                &mut VectorRng::new(*rng_seed),
            )
            .unwrap();
            assert_eq!(envelope.to, *address);
            let mut rng = VectorRng::new(*rng_seed);
            let ephemeral_secret: [u8; 32] = rng.draw();
            let nonce: [u8; 24] = rng.draw();
            let ephemeral_public = dh_public(&ephemeral_secret);
            let shared = dh(&ephemeral_secret, &recipient.dh_public().0);
            let mut kdf_info = ENVELOPE_KDF_INFO.to_vec();
            kdf_info.extend_from_slice(&ephemeral_public);
            kdf_info.extend_from_slice(&recipient.dh_public().0);
            let mut key = [0u8; 32];
            Hkdf::<Sha256>::new(None, &shared)
                .expand(&kdf_info, &mut key)
                .unwrap();
            // The address stands where the recipient's id stood, in the
            // associated data and in what is signed.
            let mut aad = address.as_bytes().to_vec();
            aad.extend_from_slice(&ephemeral_public);
            let mut signed_bytes = address.as_bytes().to_vec();
            signed_bytes.extend_from_slice(&ephemeral_public);
            signed_bytes.extend_from_slice(&nonce);
            signed_bytes.extend_from_slice(&body.0);
            let signature = if *signed {
                sender.sign(ENVELOPE_DOMAIN, &signed_bytes)
            } else {
                [0u8; 64]
            };
            let mut plaintext = sender.user_id().as_bytes().to_vec();
            plaintext.extend_from_slice(&signature);
            plaintext.extend_from_slice(&body.0);
            assert_eq!(
                xchacha_encrypt(&key, &nonce, &plaintext, &aad),
                envelope.ciphertext
            );
            // Opened by the recipient only as an address it owns.
            assert!(open_bytes(&recipient, &envelope).is_err());
            let opened = open_bytes_at(&recipient, &envelope, |a| a == address).unwrap();
            assert_eq!(opened.from, sender.user_id());
            assert_eq!(*opened.body, body.0);
            AddressVectorOut::EnvelopeAtAddress {
                aad: Bytes(aad),
                signed_bytes: Bytes(signed_bytes),
                signature,
                envelope,
            }
        }
        AddressVectorIn::AddressBody {
            addr,
            ask,
            sent_at_ms,
            id,
        } => {
            let content = Content::Address {
                addr: *addr,
                ask: *ask,
            };
            let encoded = Body::plain(content.clone(), *sent_at_ms, Sequence::default())
                .with_id(id.clone())
                .encode()
                .unwrap();
            match Body::decode(&encoded).unwrap() {
                Body::Plain { content: back, .. } => assert_eq!(back, content),
                _ => panic!("an address body decoded as another kind"),
            }
            AddressVectorOut::AddressBody {
                encoded: String::from_utf8(encoded).unwrap(),
            }
        }
    }
}

#[test]
fn address() {
    let seed = label32("address seed");
    let address =
        silver_protocol::address::new_address_with(&mut VectorRng::new(label32("address rng")));
    run(
        "address.json",
        "Private mailbox addresses (sections 4.8 and 7.6): a fetch key from a \
         device's address seed, a new address from a fixed generator seed, \
         the subscribe and delete proofs and the frames that carry them, an \
         envelope sealed to an address, and the body that hands an address \
         to a contact's device.",
        vec![
            ("fetch_key_0", AddressVectorIn::FetchKey { seed, index: 0 }),
            ("fetch_key_7", AddressVectorIn::FetchKey { seed, index: 7 }),
            (
                "new_address",
                AddressVectorIn::NewAddress {
                    rng_seed: label32("address rng"),
                },
            ),
            (
                "proofs",
                AddressVectorIn::Proofs {
                    seed,
                    index: 7,
                    address,
                    host: "Relay.Example:443".into(),
                    nonce: label32("challenge nonce"),
                },
            ),
            (
                "envelope_at_address_signed",
                AddressVectorIn::EnvelopeAtAddress {
                    sender: alice(),
                    recipient: bob(),
                    address,
                    body: Bytes(
                        Body::plain(text("hello, bob"), 1_700_000_000_000, Sequence::default())
                            .with_id(MESSAGE_ID.into())
                            .encode()
                            .unwrap(),
                    ),
                    signed: true,
                    rng_seed: label32("envelope rng"),
                },
            ),
            (
                "envelope_at_address_deniable",
                AddressVectorIn::EnvelopeAtAddress {
                    sender: alice(),
                    recipient: bob(),
                    address,
                    body: Bytes(opaque_v4_body()),
                    signed: false,
                    rng_seed: label32("envelope rng"),
                },
            ),
            (
                "address_body_asking",
                AddressVectorIn::AddressBody {
                    addr: address,
                    ask: true,
                    sent_at_ms: 1_700_000_000_000,
                    id: MESSAGE_ID.into(),
                },
            ),
            (
                "address_body",
                AddressVectorIn::AddressBody {
                    addr: address,
                    ask: false,
                    sent_at_ms: 1_700_000_000_000,
                    id: MESSAGE_ID.into(),
                },
            ),
        ],
        replay_address,
    );
}

// ---------------------------------------------------------------------------
// pairing.json

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct PairingIn {
    /// The code as written.
    code: String,
    #[serde(with = "b64_array")]
    session: [u8; 16],
    /// The relay's host, as `normalize_host` leaves it.
    host: String,
    /// Each side's scalar as `sample_scalar` would draw it: 32 bytes read
    /// little-endian, every bit above the 252nd cleared.
    #[serde(with = "b64_array")]
    opener_scalar: [u8; 32],
    #[serde(with = "b64_array")]
    joiner_scalar: [u8; 32],
    opener: Seeds,
    joiner: Seeds,
    relay: String,
    opener_name: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct PairingOut {
    channel_id: Bytes,
    generator_string: Bytes,
    #[serde(with = "b64_array")]
    generator: [u8; 32],
    /// The opener's point and the joiner's, and each message as it goes
    /// in a `pair_msg` frame.
    #[serde(with = "b64_array")]
    ya: [u8; 32],
    #[serde(with = "b64_array")]
    yb: [u8; 32],
    ya_message: Bytes,
    #[serde(with = "b64_array")]
    k: [u8; 32],
    transcript: Bytes,
    isk: Bytes,
    sid_output: Bytes,
    keys_info: String,
    /// Opener's confirmation key, joiner's, opener's seal key, joiner's.
    #[serde(with = "b64_array")]
    opener_confirm_key: [u8; 32],
    #[serde(with = "b64_array")]
    joiner_confirm_key: [u8; 32],
    #[serde(with = "b64_array")]
    opener_seal_key: [u8; 32],
    #[serde(with = "b64_array")]
    joiner_seal_key: [u8; 32],
    #[serde(with = "b64_array")]
    opener_confirmation: [u8; 32],
    #[serde(with = "b64_array")]
    joiner_confirmation: [u8; 32],
    offer_domain: String,
    /// What the opener's offer signature is over, after the domain.
    opener_offer_signed: Bytes,
    opener_offer: String,
    opener_offer_sealed: Bytes,
    joiner_offer: String,
    joiner_offer_sealed: Bytes,
}

fn lv(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        // Every part here is shorter than 128 bytes but the zero padding,
        // which is shorter than 16384: one or two LEB128 bytes.
        let n = part.len();
        if n < 128 {
            out.push(n as u8);
        } else {
            out.push((n & 0x7f) as u8 | 0x80);
            out.push((n >> 7) as u8);
        }
        out.extend_from_slice(part);
    }
    out
}

fn replay_pairing(input: &PairingIn) -> PairingOut {
    use curve25519_dalek::ristretto::CompressedRistretto;
    use curve25519_dalek::scalar::Scalar;
    use hmac::{Hmac, Mac};
    use sha2::Sha512;
    use silver_protocol::pairing::{
        CPACE_DSI, Code, Exchange, KEYS_INFO, OFFER_DOMAIN, Offer, PAIRING_DOMAIN, PairMessage,
        Role, calculate_generator, channel_id, generator_string,
    };

    let code: Code = input.code.parse().unwrap();
    assert_eq!(code.to_string(), input.code);
    let ci = lv(&[PAIRING_DOMAIN, b"opener", b"joiner", input.host.as_bytes()]);
    assert_eq!(ci, channel_id(&input.host));
    let prs = input.code.as_bytes();
    let gen_str = generator_string(CPACE_DSI, prs, &ci, &input.session);
    let zpad = 128 - 1 - (prs.len() + 1) - (CPACE_DSI.len() + 1);
    assert_eq!(
        gen_str,
        lv(&[CPACE_DSI, prs, &vec![0; zpad], &ci, &input.session])
    );
    let g = calculate_generator(prs, &ci, &input.session);
    let hash: [u8; 64] = Sha512::digest(&gen_str).into();
    assert_eq!(
        g,
        curve25519_dalek::ristretto::RistrettoPoint::from_uniform_bytes(&hash)
    );

    let ya_scalar = Scalar::from_canonical_bytes(input.opener_scalar).unwrap();
    let yb_scalar = Scalar::from_canonical_bytes(input.joiner_scalar).unwrap();
    let a = Exchange::start_with(Role::Opener, &code, &input.session, &input.host, ya_scalar);
    let b = Exchange::start_with(Role::Joiner, &code, &input.session, &input.host, yb_scalar);
    let (ya, yb) = (a.message(), b.message());
    assert_eq!(ya, (g * ya_scalar).compress().to_bytes());
    let k = (CompressedRistretto(yb).decompress().unwrap() * ya_scalar)
        .compress()
        .to_bytes();
    let mut transcript = lv(&[&ya, b"opener"]);
    transcript.extend(lv(&[&yb, b"joiner"]));
    let mut isk_input = lv(&[b"CPaceRistretto255_ISK", &input.session, &k]);
    isk_input.extend_from_slice(&transcript);
    let isk: [u8; 64] = Sha512::digest(&isk_input).into();
    let mut sid_input = b"CPaceSidOutput".to_vec();
    sid_input.extend_from_slice(&transcript);
    let sid: [u8; 64] = Sha512::digest(&sid_input).into();
    let mut okm = [0u8; 128];
    Hkdf::<Sha512>::new(None, &isk)
        .expand(KEYS_INFO, &mut okm)
        .unwrap();
    let key = |i: usize| -> [u8; 32] { okm[i * 32..(i + 1) * 32].try_into().unwrap() };
    let confirmation = |key: [u8; 32], ad: &[u8]| -> [u8; 32] {
        let mut mac = <Hmac<Sha512> as hmac::KeyInit>::new_from_slice(&key).unwrap();
        mac.update(ad);
        mac.update(&sid);
        mac.finalize().into_bytes()[..32].try_into().unwrap()
    };

    let opener_agreed = a.finish(&yb).unwrap();
    let joiner_agreed = b.finish(&ya).unwrap();
    assert_eq!(opener_agreed.session_output(), &sid);
    assert_eq!(joiner_agreed.session_output(), &sid);
    let opener_confirmation = opener_agreed.confirmation();
    let joiner_confirmation = joiner_agreed.confirmation();
    assert_eq!(opener_confirmation, confirmation(key(0), b"opener"));
    assert_eq!(joiner_confirmation, confirmation(key(1), b"joiner"));
    joiner_agreed
        .check_confirmation(&opener_confirmation)
        .unwrap();
    opener_agreed
        .check_confirmation(&joiner_confirmation)
        .unwrap();

    let opener = input.opener.identity();
    let joiner = input.joiner.identity();
    let opener_offer = Offer::new(
        opener.user_id(),
        input.relay.clone(),
        input.opener_name.clone(),
    );
    let opener_sealed = opener_agreed.seal_offer(&opener, opener_offer).unwrap();
    let joiner_sealed = joiner_agreed
        .seal_offer(
            &joiner,
            Offer::new(joiner.user_id(), input.relay.clone(), None),
        )
        .unwrap();
    let open = |key: [u8; 32], sealed: &[u8]| -> Vec<u8> {
        use chacha20poly1305::{ChaCha20Poly1305, Nonce};
        ChaCha20Poly1305::new_from_slice(&key)
            .unwrap()
            .decrypt(
                &Nonce::default(),
                Payload {
                    msg: sealed,
                    aad: &sid,
                },
            )
            .unwrap()
    };
    let opener_plain = open(key(2), &opener_sealed);
    let joiner_plain = open(key(3), &joiner_sealed);
    let opened = joiner_agreed.open_offer(&opener_sealed).unwrap();
    assert_eq!(opened.account, opener.user_id());
    assert_eq!(
        opener_agreed.open_offer(&joiner_sealed).unwrap().account,
        joiner.user_id()
    );

    let mut signed = sid.to_vec();
    signed.push(0);
    signed.extend_from_slice(opener.user_id().as_bytes());
    signed.extend(lv(&[
        input.relay.as_bytes(),
        input.opener_name.as_deref().unwrap_or_default().as_bytes(),
        b"",
    ]));
    opener
        .user_id()
        .verify(OFFER_DOMAIN, &signed, &opened.signature)
        .unwrap();

    PairingOut {
        channel_id: Bytes(ci),
        generator_string: Bytes(gen_str),
        generator: g.compress().to_bytes(),
        ya,
        yb,
        ya_message: Bytes(PairMessage::Point(ya).encode()),
        k,
        transcript: Bytes(transcript),
        isk: Bytes(isk.to_vec()),
        sid_output: Bytes(sid.to_vec()),
        keys_info: utf8(KEYS_INFO),
        opener_confirm_key: key(0),
        joiner_confirm_key: key(1),
        opener_seal_key: key(2),
        joiner_seal_key: key(3),
        opener_confirmation,
        joiner_confirmation,
        offer_domain: utf8(OFFER_DOMAIN),
        opener_offer_signed: Bytes(signed),
        opener_offer: String::from_utf8(opener_plain).unwrap(),
        opener_offer_sealed: Bytes(opener_sealed),
        joiner_offer: String::from_utf8(joiner_plain).unwrap(),
        joiner_offer_sealed: Bytes(joiner_sealed),
    }
}

/// A scalar as `sample_scalar` draws one, from a label.
fn pairing_scalar(label: &str) -> [u8; 32] {
    let mut bytes = label32(label);
    bytes[31] &= 0x0f;
    bytes
}

#[test]
fn pairing() {
    let base = PairingIn {
        code: "417-maple-walnut".into(),
        session: label32("pairing session")[..16].try_into().unwrap(),
        host: "relay.example".into(),
        opener_scalar: pairing_scalar("pairing opener scalar"),
        joiner_scalar: pairing_scalar("pairing joiner scalar"),
        opener: alice(),
        joiner: bob(),
        relay: "wss://relay.example".into(),
        opener_name: Some("Alice".into()),
    };
    run(
        "pairing.json",
        "Pairing by short code (section 7.7): CPace on ristretto255 with \
         SHA-512 (draft-irtf-cfrg-cpace-21) with the code as the password, \
         every intermediate value, the keys derived from the agreed key, \
         both confirmations, and both offers signed and sealed.",
        vec![
            ("pairing", base.clone()),
            (
                "pairing_without_a_name",
                PairingIn {
                    code: "9-abandon-zoo".into(),
                    opener_name: None,
                    ..base
                },
            ),
        ],
        replay_pairing,
    );
}
