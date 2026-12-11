//! Encryption at rest for the data directory.
//!
//! A passphrase unlocks a random 256-bit data key kept in `vault.json`: the
//! passphrase is stretched with Argon2id and the result wraps the data key
//! with XChaCha20-Poly1305. Every file is then encrypted with the data key
//! and bound to its own name, so files cannot be swapped for one another.
//! Line-oriented files (history) encrypt each line separately, so appending
//! stays cheap.
//!
//! A directory unlocked by a security key has a version 2 vault instead
//! (docs/design/security-key.md, section 3): several slots, each wrapping
//! the same data key under its own key-encryption key, one per enrolled
//! key and one for the recovery passphrase. Every other directory keeps
//! the version 1 file exactly.

use std::fmt;

use anyhow::{Context, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use silver_protocol::encoding::{b64, b64_array, b64_opt, from_base64, to_base64};
use silver_protocol::rng::OsRng;
use zeroize::Zeroizing;

const VAULT_AAD: &[u8] = b"silver-messenger/v1/vault";
/// Associated data for the data key in a version 3 vault: the version 1
/// shape, wrapped so that it opens only as a directory that keeps a
/// record of what it wrote (`state`, [`crate::rollback`]).
///
/// The anchor in `vault.json` is plaintext, and so is any flag beside
/// it, so somebody who can write the directory can delete either and
/// make a bound directory look like one from before the record existed
/// -- which the client used to adopt, files put back and all. The wrap
/// cannot be edited that way: under these associated data the data key
/// does not open as version 1, and under version 1's it does not open
/// as this. So "this directory is bound" is something only the key can
/// say, and a bound vault without its anchor is refused rather than
/// adopted.
const BOUND_VAULT_AAD: &[u8] = b"silver-messenger/v3/vault";
/// The vault version whose data key is wrapped under [`BOUND_VAULT_AAD`].
pub const BOUND_VAULT_VERSION: u32 = 3;
/// Associated data for the naming key, so that it and the data key cannot
/// be swapped for one another inside the vault.
const NAMING_AAD: &[u8] = b"silver-messenger/v1/vault/naming";
/// In front of the id when naming a history file, so that this use of the
/// naming key stands apart from any other.
const HISTORY_NAME_DOMAIN: &[u8] = b"silver-messenger/v1/history-name\0";
pub(crate) const FILE_MAGIC: &[u8; 4] = b"SMV1";
/// A file that carries the generation it was written at, in the eight
/// bytes after this. Its own magic rather than a flag inside the first,
/// so a reader knows the shape before it has decrypted anything.
pub(crate) const GENERATION_MAGIC: &[u8; 4] = b"SMV2";
/// A received file written under the data key (`/files encrypt`).
///
/// Its own magic and its own associated data, so that a received file
/// and one of the store's files can never be read as each other. Until
/// 0.25.0 a download was sealed exactly as a name-only store file is,
/// `SMV1` and the bare name, so a sender who named a file `state` made
/// something the store's own reader would take for its record, and a
/// copy of the store's `state` dropped into `downloads/` was something
/// the decrypter would hand back in the clear.
pub(crate) const DOWNLOAD_MAGIC: &[u8; 4] = b"SMD1";
/// In front of a received file's name in its associated data.
const DOWNLOAD_DOMAIN: &[u8] = b"silver-messenger/v1/download\0";
/// Prefix of an encrypted line in a line-oriented file.
pub const LINE_PREFIX: &str = "enc:";
/// `Kdf::algorithm` when the data key is wrapped under a random key kept
/// in the operating system's key store rather than under a passphrase.
pub const KEYSTORE_ALGORITHM: &str = "os-keystore";
const PASSPHRASE_ALGORITHM: &str = "argon2id";
/// The relying party every security key credential is made under: one
/// string for the program, the same on every system, because a
/// credential answers only under the one it was made with.
pub const SECURITY_KEY_RP: &str = "silver-messenger.local";
/// In front of a security key slot's credential id and salt, when its
/// key-encryption key is derived from the key's output.
const FIDO_SLOT_INFO: &[u8] = b"silver-messenger/v2/vault/fido2-slot\0";
/// Associated data for the data key a rotation is moving off, which a
/// version 2 vault keeps wrapped under the current data key: whichever
/// slot opened that one opens it too.
const PREVIOUS_AAD: &[u8] = b"silver-messenger/v2/vault/previous";

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("wrong passphrase")]
    WrongPassphrase,
    #[error("the security key's answer does not open this vault")]
    WrongSecurityKey,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Argon2id parameters and salt used to stretch the passphrase.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Kdf {
    pub algorithm: String,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    #[serde(with = "b64_array")]
    pub salt: [u8; 16],
}

impl Kdf {
    /// 64 MiB, 3 passes: a few hundred milliseconds on a laptop.
    pub fn default_params() -> Self {
        Self::with_params(64 * 1024, 3, 1)
    }

    /// Cheap parameters for tests only.
    #[doc(hidden)]
    pub fn fast() -> Self {
        Self::with_params(8 * 1024, 1, 1)
    }

    fn with_params(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Self {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        Self {
            algorithm: PASSPHRASE_ALGORITHM.into(),
            m_cost_kib,
            t_cost,
            p_cost,
            salt,
        }
    }

    /// No stretching: the wrapping key comes from the key store. The salt
    /// doubles as the name the key is stored under.
    pub fn keystore() -> Self {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        Self {
            algorithm: KEYSTORE_ALGORITHM.into(),
            m_cost_kib: 0,
            t_cost: 0,
            p_cost: 0,
            salt,
        }
    }

    pub fn is_keystore(&self) -> bool {
        self.algorithm == KEYSTORE_ALGORITHM
    }

    /// The name the key store keeps this vault's wrapping key under.
    pub fn keystore_name(&self) -> String {
        let hex: String = self.salt.iter().map(|b| format!("{b:02x}")).collect();
        format!("data-key-{hex}")
    }
}

/// Contents of `vault.json`.
///
/// Version 1 wraps the data key once, under the key `kdf` describes.
/// Version 3 is version 1 with the data key wrapped under associated data
/// of its own ([`BOUND_VAULT_AAD`]), which says the directory keeps a
/// record of what it wrote; every version 1 vault is rewritten as one at
/// its first unlock by 0.25.0 or later. Version 2 has `slots` instead of
/// `kdf`, `wrapped_key` and `wrapped_naming_key`, and has kept a record
/// from the release that introduced it; the rest is common to all three.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultFile {
    pub version: u32,
    /// Version 1: how the key-encryption key is made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kdf: Option<Kdf>,
    /// Version 1: `nonce || XChaCha20-Poly1305(data key)` under the
    /// key-encryption key.
    #[serde(default, skip_serializing_if = "Vec::is_empty", with = "b64")]
    pub wrapped_key: Vec<u8>,
    /// The data key the directory is being moved off. Present only while a
    /// rotation is under way: it says that some files are still under the
    /// old key and that reading them is expected. When the last one has
    /// been rewritten the field goes, and with it the old key.
    ///
    /// Version 1 wraps it under the same key-encryption key as the data
    /// key; version 2 under the current data key, so that every slot
    /// reaches it.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "b64_opt")]
    pub previous_key: Option<Vec<u8>>,
    /// Which version of `state` belongs to this directory, or `None` in a
    /// directory written before rollback binding existed.
    ///
    /// This is the one number that anchors the rest, and it sits in the
    /// clear because `vault.json` is read before there is a key to read
    /// anything with. It says how many times the directory has been
    /// written and nothing else -- no name, no id -- which the
    /// modification times already say. Everything that would name
    /// something is in `state`, encrypted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_generation: Option<u64>,
    /// Version 1: the key history file names are MACed under (SM-C-25),
    /// wrapped under the same key-encryption key as the data key.
    ///
    /// A key of its own, and kept here rather than derived from the data
    /// key, because the data key rotates: a passphrase set or dropped
    /// moves every file onto a fresh one, and a name derived from it
    /// would rename every conversation on disk each time. It is also not
    /// in `state`, so that losing that record does not lose the names —
    /// the files would still decrypt and nobody would know which was
    /// which. Wrapping it here means a rotation re-wraps it and leaves it
    /// alone.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "b64_opt")]
    pub wrapped_naming_key: Option<Vec<u8>>,
    /// Version 2: the ways in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<Slot>,
}

impl VaultFile {
    /// Whether the key-encryption key is kept in the key store.
    pub fn is_keystore(&self) -> bool {
        self.is_single() && self.kdf.as_ref().is_some_and(Kdf::is_keystore)
    }

    /// Version 1 or 3: one wrapping, under the key `kdf` describes.
    pub fn is_single(&self) -> bool {
        self.version == 1 || self.version == BOUND_VAULT_VERSION
    }

    /// Whether the vault itself says the directory keeps a record of what
    /// it wrote, so that an anchor missing from it is tampering rather
    /// than a directory from before the record existed.
    ///
    /// The version is in the clear, but it cannot be changed to say
    /// otherwise: a version 3 vault read as version 1 does not open (the
    /// wrap's associated data differ), and a version 2 one read as either
    /// has no `kdf` to open with.
    pub fn is_bound(&self) -> bool {
        self.version == 2 || self.version == BOUND_VAULT_VERSION
    }

    /// The name the key store keeps the key-encryption key under, for a
    /// vault that keeps it there.
    pub fn keystore_name(&self) -> Option<String> {
        self.kdf
            .as_ref()
            .filter(|_| self.is_keystore())
            .map(Kdf::keystore_name)
    }

    /// Whether security keys open this directory.
    pub fn has_security_keys(&self) -> bool {
        self.version == 2
    }

    /// The security key slots: index, and the slot.
    pub fn security_key_slots(&self) -> impl Iterator<Item = (usize, &Slot)> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| matches!(slot.kind, SlotKind::Fido2 { .. }))
    }

    /// The recovery passphrase's slot.
    pub fn passphrase_slot(&self) -> Option<(usize, &Slot)> {
        self.slots
            .iter()
            .enumerate()
            .find(|(_, slot)| matches!(slot.kind, SlotKind::Passphrase { .. }))
    }
}

/// One way into a version 2 vault: the data key and the naming key
/// wrapped under a key-encryption key of the slot's own.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Slot {
    #[serde(flatten)]
    pub kind: SlotKind,
    /// What the person called it ("YubiKey", "recovery").
    pub label: String,
    #[serde(with = "b64")]
    pub wrapped_key: Vec<u8>,
    #[serde(with = "b64")]
    pub wrapped_naming_key: Vec<u8>,
}

/// What a slot's key-encryption key is made from.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum SlotKind {
    /// A security key's `hmac-secret` output for `salt`, as WebAuthn's
    /// `prf` input, from the credential `credential_id`. In the clear, as
    /// an Argon2 salt is: meaningless without the key.
    Fido2 {
        #[serde(with = "b64")]
        credential_id: Vec<u8>,
        #[serde(with = "b64_array")]
        salt: [u8; 32],
        rp_id: String,
    },
    /// The recovery passphrase, stretched as a passphrase is.
    Passphrase { kdf: Kdf },
}

/// A slot's key-encryption key, made and ready to wrap under.
pub struct SlotKey {
    kind: SlotKind,
    label: String,
    kek: Zeroizing<[u8; 32]>,
}

impl SlotKey {
    /// A security key slot: `output` is the key's secret for `salt`.
    pub fn security_key(
        credential_id: Vec<u8>,
        salt: [u8; 32],
        rp_id: &str,
        label: &str,
        output: &[u8; 32],
    ) -> Self {
        Self {
            kek: fido_kek(output, &credential_id, &salt),
            kind: SlotKind::Fido2 {
                credential_id,
                salt,
                rp_id: rp_id.to_owned(),
            },
            label: label.to_owned(),
        }
    }

    /// The recovery passphrase's slot.
    pub fn passphrase(passphrase: &str, kdf: Kdf, label: &str) -> anyhow::Result<Self> {
        Ok(Self {
            kek: derive(&kdf, passphrase)?,
            kind: SlotKind::Passphrase { kdf },
            label: label.to_owned(),
        })
    }
}

/// A fresh salt for a security key slot.
pub fn fresh_slot_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// A security key slot's key-encryption key: HKDF-SHA256 over the key's
/// output, with the credential and the salt in the info, so that a slot's
/// wrapping cannot be moved to another slot and still open.
fn fido_kek(output: &[u8; 32], credential_id: &[u8], salt: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut info = FIDO_SLOT_INFO.to_vec();
    let len = u16::try_from(credential_id.len()).unwrap_or(u16::MAX);
    info.extend_from_slice(&len.to_be_bytes());
    info.extend_from_slice(credential_id);
    info.extend_from_slice(salt);
    let mut kek = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, output)
        .expand(&info, kek.as_mut_slice())
        .expect("32 bytes is a valid HKDF-SHA256 output");
    kek
}

/// A file that opened, and the generation it says it was written at.
pub struct OpenedFile {
    /// `None` for a file bound to its name alone, which is every file in
    /// a directory that has not adopted rollback binding.
    pub generation: Option<u64>,
    pub plain: Zeroizing<Vec<u8>>,
}

/// The unlocked data key, the key history names are MACed under, and —
/// during a rotation — the data key before it.
pub struct FileCipher {
    key: Zeroizing<[u8; 32]>,
    previous: Option<Zeroizing<[u8; 32]>>,
    naming_key: Zeroizing<[u8; 32]>,
    /// The key-encryption key of a version 1 vault this was opened from,
    /// kept only until the vault has been rewritten as version 3
    /// ([`FileCipher::rebound`]). `None` for every other vault.
    rebind: Option<Zeroizing<[u8; 32]>>,
}

impl fmt::Debug for FileCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileCipher(..)")
    }
}

impl FileCipher {
    /// Make a fresh data key wrapped under `passphrase`.
    pub fn create(passphrase: &str, kdf: Kdf) -> anyhow::Result<(VaultFile, Self)> {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(key.as_mut_slice());
        let kek = derive(&kdf, passphrase)?;
        let wrapped_key = seal(&kek, BOUND_VAULT_AAD, key.as_slice());
        let naming_key = fresh_naming_key();
        Ok((
            VaultFile {
                version: BOUND_VAULT_VERSION,
                kdf: Some(kdf),
                wrapped_key,
                previous_key: None,
                // A fresh directory has no `state` yet. The store writes
                // its first record before it writes this vault, and the
                // vault it writes carries that record's generation.
                state_generation: None,
                wrapped_naming_key: Some(seal(&kek, NAMING_AAD, naming_key.as_slice())),
                slots: Vec::new(),
            },
            Self {
                key,
                previous: None,
                naming_key,
                rebind: None,
            },
        ))
    }

    /// A fresh data key and naming key, not yet written down anywhere.
    pub fn fresh() -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(key.as_mut_slice());
        Self {
            key,
            previous: None,
            naming_key: fresh_naming_key(),
            rebind: None,
        }
    }

    /// Recover the data key from `vault` with `passphrase`: the
    /// passphrase of a version 1 vault, or the recovery passphrase of a
    /// version 2 one.
    pub fn unlock(vault: &VaultFile, passphrase: &str) -> Result<Self, VaultError> {
        if vault.version == 2 {
            let (index, slot) = check_v2(vault)?
                .passphrase_slot()
                .ok_or_else(|| anyhow::anyhow!("the vault has no recovery passphrase"))?;
            let SlotKind::Passphrase { kdf } = &slot.kind else {
                unreachable!("a passphrase slot");
            };
            let kek = derive(kdf, passphrase)?;
            return Self::unwrap_slot(vault, index, &kek).map_err(|e| match e {
                VaultError::WrongSecurityKey => VaultError::WrongPassphrase,
                other => other,
            });
        }
        let kdf = match &vault.kdf {
            Some(kdf) if vault.is_single() && kdf.algorithm == PASSPHRASE_ALGORITHM => kdf,
            _ => return Err(anyhow::anyhow!("unsupported vault format").into()),
        };
        let kek = derive(kdf, passphrase)?;
        Self::unwrap(vault, &kek)
    }

    /// Recover the data key from the security key slot at `index` of a
    /// version 2 vault, with the key's secret for that slot's salt.
    pub fn unlock_with_security_key(
        vault: &VaultFile,
        index: usize,
        output: &[u8; 32],
    ) -> Result<Self, VaultError> {
        let slot = check_v2(vault)?
            .slots
            .get(index)
            .ok_or_else(|| anyhow::anyhow!("no such slot"))?;
        let SlotKind::Fido2 {
            credential_id,
            salt,
            ..
        } = &slot.kind
        else {
            return Err(anyhow::anyhow!("not a security key slot").into());
        };
        Self::unwrap_slot(vault, index, &fido_kek(output, credential_id, salt))
    }

    fn unwrap_slot(vault: &VaultFile, index: usize, kek: &[u8; 32]) -> Result<Self, VaultError> {
        let slot = &vault.slots[index];
        let key = open(kek, VAULT_AAD, &slot.wrapped_key).ok_or(VaultError::WrongSecurityKey)?;
        let key = to_key(&key, "a key")?;
        let naming_key =
            open(kek, NAMING_AAD, &slot.wrapped_naming_key).ok_or(VaultError::WrongSecurityKey)?;
        let naming_key = to_key(&naming_key, "a naming key")?;
        let previous = match &vault.previous_key {
            Some(wrapped) => {
                let old = open(&key, PREVIOUS_AAD, wrapped).ok_or_else(|| {
                    anyhow::anyhow!("the vault's previous key does not open under its data key")
                })?;
                Some(to_key(&old, "a previous key")?)
            }
            None => None,
        };
        Ok(Self {
            key,
            previous,
            naming_key,
            rebind: None,
        })
    }

    /// Whether `passphrase` is the recovery passphrase of `vault`, a
    /// version 2 one.
    pub fn is_recovery_passphrase(vault: &VaultFile, passphrase: &str) -> anyhow::Result<bool> {
        match Self::unlock(vault, passphrase) {
            Ok(_) => Ok(true),
            Err(VaultError::WrongPassphrase) => Ok(false),
            Err(e) => Err(anyhow::anyhow!(e)),
        }
    }

    /// The data key and naming key wrapped under each of `slots`: a
    /// version 2 vault.
    pub fn wrap_slots(&self, slots: &[SlotKey], state_generation: Option<u64>) -> VaultFile {
        VaultFile {
            version: 2,
            kdf: None,
            wrapped_key: Vec::new(),
            previous_key: self
                .previous
                .as_ref()
                .map(|old| seal(&self.key, PREVIOUS_AAD, old.as_slice())),
            state_generation,
            wrapped_naming_key: None,
            slots: slots.iter().map(|slot| self.slot(slot)).collect(),
        }
    }

    /// `slot` added to a version 2 vault, the others left as they are.
    pub fn add_slot(&self, vault: &mut VaultFile, slot: &SlotKey) {
        vault.slots.push(self.slot(slot));
    }

    fn slot(&self, slot: &SlotKey) -> Slot {
        Slot {
            kind: slot.kind.clone(),
            label: slot.label.clone(),
            wrapped_key: seal(&slot.kek, VAULT_AAD, self.key.as_slice()),
            wrapped_naming_key: seal(&slot.kek, NAMING_AAD, self.naming_key.as_slice()),
        }
    }

    /// Make a fresh data key wrapped under `kek`, a random key the caller
    /// keeps in the operating system's key store.
    pub fn create_with_kek(kek: &[u8; 32]) -> (VaultFile, Self) {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(key.as_mut_slice());
        let cipher = Self {
            key,
            previous: None,
            naming_key: fresh_naming_key(),
            rebind: None,
        };
        // A fresh directory, so no `state` to point at yet.
        let vault = cipher.wrap_under_kek(kek, Kdf::keystore(), None);
        (vault, cipher)
    }

    /// Recover the data key from a key-store vault with its `kek`.
    pub fn unlock_with_kek(vault: &VaultFile, kek: &[u8; 32]) -> Result<Self, VaultError> {
        if !vault.is_keystore() {
            return Err(anyhow::anyhow!("unsupported vault format").into());
        }
        Self::unwrap(vault, kek)
    }

    fn unwrap(vault: &VaultFile, kek: &[u8; 32]) -> Result<Self, VaultError> {
        // The version says which associated data the wrap is under, and
        // cannot lie about it: the other one does not open.
        let (aad, rebind) = match vault.version {
            1 => (VAULT_AAD, Some(Zeroizing::new(*kek))),
            BOUND_VAULT_VERSION => (BOUND_VAULT_AAD, None),
            _ => return Err(anyhow::anyhow!("unsupported vault format").into()),
        };
        let unwrap_one = |wrapped: &[u8]| -> Result<Zeroizing<[u8; 32]>, VaultError> {
            let key = open(kek, aad, wrapped).ok_or(VaultError::WrongPassphrase)?;
            let key: [u8; 32] = key
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("vault holds a key of the wrong size"))?;
            Ok(Zeroizing::new(key))
        };
        // A vault written before history names moved has no naming key,
        // and gets one now: it has no history under a MACed name to
        // orphan, so a fresh key costs nothing. It reaches the file at
        // the next write of the vault, which the adoption does.
        let naming_key = match &vault.wrapped_naming_key {
            Some(wrapped) => {
                let key = open(kek, NAMING_AAD, wrapped).ok_or(VaultError::WrongPassphrase)?;
                let key: [u8; 32] = key
                    .as_slice()
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("vault holds a naming key of the wrong size"))?;
                Zeroizing::new(key)
            }
            None => fresh_naming_key(),
        };
        Ok(Self {
            key: unwrap_one(&vault.wrapped_key)?,
            previous: vault.previous_key.as_deref().map(unwrap_one).transpose()?,
            naming_key,
            rebind,
        })
    }

    /// `vault`, a version 1 vault this cipher was opened from, rewritten
    /// as version 3: the same keys under the same key-encryption key, the
    /// same anchor, and the wrap now saying the directory is bound.
    /// `None` when there is nothing to rewrite.
    ///
    /// Done once the directory's record is in place, at the first unlock
    /// by 0.25.0 or later; from then on the anchor cannot be taken out of
    /// `vault.json` without the directory refusing to open.
    pub fn rebound(&self, vault: &VaultFile) -> Option<VaultFile> {
        let kek = self.rebind.as_ref()?;
        if vault.version != 1 {
            return None;
        }
        let kdf = vault.kdf.clone()?;
        Some(self.wrapped(kdf, kek, vault.state_generation))
    }

    /// The same keys without the key-encryption key [`FileCipher::rebound`]
    /// needed, once it has been used.
    pub fn without_rebind(&self) -> Self {
        Self {
            key: self.key.clone(),
            previous: self.previous.clone(),
            naming_key: self.naming_key.clone(),
            rebind: None,
        }
    }

    /// Whether this was opened from a version 1 vault, which still has to
    /// be rewritten as version 3.
    pub fn needs_rebind(&self) -> bool {
        self.rebind.is_some()
    }

    /// The version 1 shape the client wrote before 0.25.0, for the tests
    /// that need a directory from then.
    #[cfg(test)]
    pub(crate) fn wrap_unbound(&self, kek: &[u8; 32], kdf: Kdf) -> VaultFile {
        VaultFile {
            version: 1,
            kdf: Some(kdf),
            wrapped_key: seal(kek, VAULT_AAD, self.key.as_slice()),
            previous_key: None,
            state_generation: None,
            wrapped_naming_key: Some(seal(kek, NAMING_AAD, self.naming_key.as_slice())),
            slots: Vec::new(),
        }
    }

    /// A fresh data key to move the directory onto, with the current one
    /// kept alongside so files still under it can be read while they are
    /// rewritten. [`VaultFile::previous_key`] says the same on disk.
    pub fn rotating(&self) -> Self {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(key.as_mut_slice());
        Self {
            key,
            previous: Some(self.key.clone()),
            // Unchanged by a rotation, which is the point of keeping it
            // apart from the data key: the files keep their names.
            naming_key: self.naming_key.clone(),
            // A rotation writes a new vault, which is version 3 already.
            rebind: None,
        }
    }

    /// The same key with the rotation finished: nothing is left under the
    /// old one, so it is dropped.
    pub fn settled(&self) -> Self {
        Self {
            key: self.key.clone(),
            previous: None,
            naming_key: self.naming_key.clone(),
            rebind: self.rebind.clone(),
        }
    }

    /// The same data key wrapped under `passphrase` instead: files need no
    /// rewriting when the protection changes.
    ///
    /// `state_generation` is the directory's, carried over from the vault
    /// being replaced. It is a parameter rather than something this
    /// forgets so that changing the protection cannot quietly detach a
    /// directory from its own anchor.
    pub fn wrap_under_passphrase(
        &self,
        passphrase: &str,
        kdf: Kdf,
        state_generation: Option<u64>,
    ) -> anyhow::Result<VaultFile> {
        let kek = derive(&kdf, passphrase)?;
        Ok(self.wrapped(kdf, &kek, state_generation))
    }

    /// The same data key wrapped under a key-store `kek`.
    pub fn wrap_under_kek(
        &self,
        kek: &[u8; 32],
        kdf: Kdf,
        state_generation: Option<u64>,
    ) -> VaultFile {
        self.wrapped(kdf, kek, state_generation)
    }

    /// Both keys wrapped under `kek`, so a rotation left half-done is
    /// still readable: whichever key a file is under is in the vault.
    fn wrapped(&self, kdf: Kdf, kek: &[u8; 32], state_generation: Option<u64>) -> VaultFile {
        VaultFile {
            version: BOUND_VAULT_VERSION,
            kdf: Some(kdf),
            wrapped_key: seal(kek, BOUND_VAULT_AAD, self.key.as_slice()),
            previous_key: self
                .previous
                .as_ref()
                .map(|old| seal(kek, BOUND_VAULT_AAD, old.as_slice())),
            state_generation,
            wrapped_naming_key: Some(seal(kek, NAMING_AAD, self.naming_key.as_slice())),
            slots: Vec::new(),
        }
    }

    /// What the history of `id` is filed under.
    ///
    /// `history/<user id>.jsonl` named the contact in the file name, so a
    /// directory listing was the contact and group list and the
    /// modification times were the activity times, with every file
    /// encrypted (SM-C-25). A MAC of the id under the naming key says
    /// nothing to somebody without it, and is the same name every time
    /// for the client that has it.
    ///
    /// What is *not* hidden, and is documented rather than padded: how
    /// many conversations there are, how big each is, and when each was
    /// last written. Padding history to hide lengths from somebody who
    /// already has the directory is a lot of disk for an attacker who, in
    /// the cases that matter, also has the key.
    pub fn history_name(&self, id: &str) -> String {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(self.naming_key.as_slice())
            .expect("HMAC takes a key of any length");
        mac.update(HISTORY_NAME_DOMAIN);
        mac.update(id.as_bytes());
        mac.finalize()
            .into_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    pub fn is_encrypted(bytes: &[u8]) -> bool {
        bytes.starts_with(FILE_MAGIC) || bytes.starts_with(GENERATION_MAGIC)
    }

    /// Encrypt a whole file bound to its name alone.
    ///
    /// The shape written before generations existed, and the one a
    /// directory with no rollback binding still uses.
    pub fn encrypt(&self, name: &str, plaintext: &[u8]) -> Vec<u8> {
        let mut out = FILE_MAGIC.to_vec();
        out.extend(seal(&self.key, name.as_bytes(), plaintext));
        out
    }

    /// Encrypt a whole file at generation `at`.
    ///
    /// The generation goes in the header in the clear *and* into the
    /// associated data. In the clear so that a reader knows which
    /// generation to check the tag against without being told — otherwise
    /// losing the record of what was written would leave every file
    /// undecryptable, and a directory that opens for nobody is a worse
    /// answer than one whose past cannot be proved. In the associated
    /// data so the header cannot lie: change the number and the tag
    /// fails.
    ///
    /// It is not a secret. It counts writes, which the modification times
    /// and the anchor in `vault.json` already say.
    pub fn encrypt_at(&self, name: &str, at: u64, plaintext: &[u8]) -> Vec<u8> {
        let mut out = GENERATION_MAGIC.to_vec();
        out.extend_from_slice(&at.to_be_bytes());
        out.extend(seal(&self.key, &file_aad(name, Some(at)), plaintext));
        out
    }

    /// Decrypt a whole file of either shape, saying which generation it
    /// claims. The claim is checked by the tag, so it is the file's own
    /// and not something an editor could put there.
    ///
    /// A file may also be a generation-bearing one sealed a second time
    /// under its name alone. That is what a client from before
    /// generations existed (0.14.0 and earlier) leaves behind: it takes
    /// the shape it does not know for a plain file, "finishes" what it
    /// thinks is a cut-short protection by sealing it, and then fails to
    /// read the result. The file underneath is the one this client wrote,
    /// tag and generation intact, so it is read through both layers. The
    /// outer layer neither proves nor hides anything: making it took the
    /// key, and an older copy put back inside such a wrapping is still at
    /// the wrong generation.
    pub fn open_file(&self, name: &str, bytes: &[u8]) -> anyhow::Result<OpenedFile> {
        if let Some(rest) = bytes.strip_prefix(GENERATION_MAGIC) {
            let (at, body) = rest
                .split_at_checked(8)
                .context("file is too short to carry a generation")?;
            let at = u64::from_be_bytes(at.try_into().expect("split at eight"));
            let aad = file_aad(name, Some(at));
            let plain = open(&self.key, &aad, body)
                .or_else(|| self.previous(&aad, body))
                .with_context(|| format!("could not decrypt {name}: wrong key or damaged file"))?;
            return Ok(OpenedFile {
                generation: Some(at),
                plain,
            });
        }
        let plain = self.decrypt(name, bytes)?;
        if plain.starts_with(GENERATION_MAGIC) {
            // Only if it opens as one: a plaintext that merely begins with
            // the magic fails the inner tag and is its own content.
            if let Ok(inner) = self.open_file(name, &plain) {
                tracing::info!(
                    "{name} had been sealed a second time by an older client; read through both \
                     layers"
                );
                return Ok(inner);
            }
        }
        Ok(OpenedFile {
            generation: None,
            plain,
        })
    }

    pub fn decrypt(&self, name: &str, bytes: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        let body = bytes
            .strip_prefix(FILE_MAGIC)
            .context("file is not encrypted")?;
        open(&self.key, name.as_bytes(), body)
            .or_else(|| self.previous(name.as_bytes(), body))
            .with_context(|| format!("could not decrypt {name}: wrong key or damaged file"))
    }

    /// Encrypt a received file, bound to the name it is saved under.
    ///
    /// Never the shape of a store file: its own magic, and the name in
    /// associated data no store file uses, so neither can be read as the
    /// other whatever the sender called it.
    pub fn encrypt_download(&self, name: &str, plaintext: &[u8]) -> Vec<u8> {
        let mut out = DOWNLOAD_MAGIC.to_vec();
        out.extend(seal(&self.key, &download_aad(name), plaintext));
        out
    }

    /// Decrypt a received file saved as `name`.
    ///
    /// A file received before 0.25.0 is in the store's name-only shape,
    /// and is still read -- except under a name the store uses for one of
    /// its own files, because that is exactly what a copy of the store's
    /// `state` (or of anything else of its own) dropped into `downloads/`
    /// looks like, and reading it would hand the store's file back in the
    /// clear. Received files have been saved under such names with a `_`
    /// in front since then too ([`crate::files::sanitize_name`]).
    pub fn decrypt_download(&self, name: &str, bytes: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
        if let Some(body) = bytes.strip_prefix(DOWNLOAD_MAGIC) {
            let aad = download_aad(name);
            return open(&self.key, &aad, body)
                .or_else(|| self.previous(&aad, body))
                .with_context(|| format!("could not decrypt {name}: wrong key or damaged file"));
        }
        if bytes.starts_with(FILE_MAGIC) && crate::store::is_store_file_name(name) {
            bail!(
                "{name} has the name of one of the data directory's own files and is in their \
                 shape, so it is not opened as a received file"
            );
        }
        self.decrypt(name, bytes)
    }

    /// Whether `bytes` is a received file written under the data key, in
    /// either shape.
    pub fn is_encrypted_download(bytes: &[u8]) -> bool {
        bytes.starts_with(DOWNLOAD_MAGIC) || bytes.starts_with(FILE_MAGIC)
    }

    /// The same bytes under the key a rotation is moving off, if there is
    /// one. A file not yet rewritten is under it and is not damaged.
    fn previous(&self, aad: &[u8], body: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        open(self.previous.as_ref()?, aad, body)
    }

    /// Encrypt one line of a line-oriented file.
    pub fn encrypt_line(&self, name: &str, line: &str) -> String {
        self.encrypt_line_at(name, None, line)
    }

    /// Encrypt the line at index `at` of a line-oriented file.
    ///
    /// The index is bound in, so a line cannot be moved, dropped or
    /// repeated without the line it lands on failing to decrypt. `None`
    /// is the shape written before this existed.
    pub fn encrypt_line_at(&self, name: &str, at: Option<u64>, line: &str) -> String {
        format!(
            "{LINE_PREFIX}{}",
            to_base64(&seal(&self.key, &file_aad(name, at), line.as_bytes()))
        )
    }

    pub fn decrypt_line(&self, name: &str, line: &str) -> anyhow::Result<String> {
        self.decrypt_line_at(name, None, line)
    }

    /// Decrypt the line that must be at index `at`.
    pub fn decrypt_line_at(
        &self,
        name: &str,
        at: Option<u64>,
        line: &str,
    ) -> anyhow::Result<String> {
        let body = line
            .strip_prefix(LINE_PREFIX)
            .context("line is not encrypted")?;
        let bytes = from_base64(body.trim()).context("encrypted line is not base64")?;
        let aad = file_aad(name, at);
        let plain = open(&self.key, &aad, &bytes)
            .or_else(|| self.previous(&aad, &bytes))
            .with_context(|| match at {
                Some(at) => format!("could not decrypt line {at} of {name}"),
                None => format!("could not decrypt a line of {name}"),
            })?;
        String::from_utf8(plain.to_vec()).context("decrypted line is not UTF-8")
    }
}

/// What a received file is bound to: the name it is saved under, behind
/// a domain no store file's associated data starts with.
fn download_aad(name: &str) -> Vec<u8> {
    let mut aad = DOWNLOAD_DOMAIN.to_vec();
    aad.extend_from_slice(name.as_bytes());
    aad
}

/// What a file's contents are bound to: its name, and where it stands.
///
/// The name alone stops one file being read as another. The generation --
/// a write counter for a whole file, a line index for a line -- stops an
/// older copy of the *same* file being read as the current one, which the
/// name cannot do because an older copy has the right name.
///
/// The separator is a byte that cannot appear in a name, so
/// `("a", Some(1))` and `("a\u{1}1", None)` are different associated
/// data rather than the same bytes twice.
fn file_aad(name: &str, at: Option<u64>) -> Vec<u8> {
    match at {
        None => name.as_bytes().to_vec(),
        Some(at) => {
            let mut aad = Vec::with_capacity(name.len() + 9);
            aad.extend_from_slice(name.as_bytes());
            aad.push(0);
            aad.extend_from_slice(&at.to_be_bytes());
            aad
        }
    }
}

/// A version 2 vault, checked for the shape one must have.
fn check_v2(vault: &VaultFile) -> Result<&VaultFile, VaultError> {
    if vault.version != 2 || vault.slots.is_empty() || vault.kdf.is_some() {
        return Err(anyhow::anyhow!("unsupported vault format").into());
    }
    Ok(vault)
}

fn to_key(bytes: &[u8], what: &str) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let key: [u8; 32] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("vault holds {what} of the wrong size"))?;
    Ok(Zeroizing::new(key))
}

/// A random key for MACing history file names.
fn fresh_naming_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(key.as_mut_slice());
    key
}

/// Most a stored `Kdf` may ask for. The parameters live outside the AEAD
/// — they are what the key to check the AEAD is made from — so a file
/// handed to somebody, or a real one edited in place, can name any cost
/// the `argon2` crate accepts, which is up to 4 TiB of memory. These are
/// far above the defaults (64 MiB, 3 passes, 1 lane) and far below what
/// takes a machine down.
const MAX_M_COST_KIB: u32 = 1024 * 1024;
const MAX_T_COST: u32 = 16;
const MAX_P_COST: u32 = 8;

fn derive(kdf: &Kdf, passphrase: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    if passphrase.is_empty() {
        bail!("the passphrase must not be empty");
    }
    if kdf.m_cost_kib > MAX_M_COST_KIB || kdf.t_cost > MAX_T_COST || kdf.p_cost > MAX_P_COST {
        bail!(
            "the file asks for more work than this program will do to open it \
             ({} KiB of memory, {} passes, {} lanes; the most are {MAX_M_COST_KIB}, \
             {MAX_T_COST} and {MAX_P_COST})",
            kdf.m_cost_kib,
            kdf.t_cost,
            kdf.p_cost
        );
    }
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| anyhow::anyhow!("invalid KDF parameters: {e}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase.as_bytes(), &kdf.salt, out.as_mut_slice())
        .map_err(|e| anyhow::anyhow!("stretching the passphrase failed: {e}"))?;
    Ok(out)
}

/// `nonce || ciphertext`.
fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("a 32-byte key");
    let ciphertext = cipher
        .encrypt(
            &XNonce::try_from(&nonce[..]).expect("a 24-byte nonce"),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("XChaCha20-Poly1305 encryption cannot fail");
    let mut out = nonce.to_vec();
    out.extend(ciphertext);
    out
}

fn open(key: &[u8; 32], aad: &[u8], bytes: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (nonce, ciphertext) = bytes.split_first_chunk::<24>()?;
    let cipher = XChaCha20Poly1305::new_from_slice(key).expect("a 32-byte key");
    cipher
        .decrypt(
            &XNonce::try_from(&nonce[..]).expect("a 24-byte nonce"),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

/// Encrypt `plaintext` directly under a passphrase (no vault involved), for
/// self-contained files such as backups. Returns `nonce || ciphertext`.
pub fn encrypt_with_passphrase(
    passphrase: &str,
    kdf: &Kdf,
    aad: &[u8],
    plaintext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let key = derive(kdf, passphrase)?;
    Ok(seal(&key, aad, plaintext))
}

/// The key a passphrase stretches to under `kdf`, for sealing under it
/// again without the passphrase (automatic backups keep it this way).
pub fn derive_key(kdf: &Kdf, passphrase: &str) -> anyhow::Result<Zeroizing<[u8; 32]>> {
    derive(kdf, passphrase)
}

/// [`encrypt_with_passphrase`] with the key already stretched: what it
/// writes opens with the passphrase and the same `kdf`.
pub fn encrypt_with_key(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    seal(key, aad, plaintext)
}

/// Inverse of [`encrypt_with_passphrase`].
pub fn decrypt_with_passphrase(
    passphrase: &str,
    kdf: &Kdf,
    aad: &[u8],
    bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let key = derive(kdf, passphrase)?;
    open(&key, aad, bytes).ok_or(VaultError::WrongPassphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The wrap is what says a directory keeps a record, because it is
    /// the one thing in `vault.json` that cannot be edited: a version 3
    /// vault relabelled as version 1 does not open, so the anchor cannot
    /// be dropped and the directory passed off as one from before the
    /// record existed. A version 1 vault opens and is rewritten as 3.
    #[test]
    fn a_bound_vault_cannot_be_passed_off_as_an_older_one() {
        let kek = [7u8; 32];
        let (bound, cipher) = FileCipher::create_with_kek(&kek);
        assert_eq!(bound.version, BOUND_VAULT_VERSION);
        assert!(bound.is_bound() && bound.is_keystore());
        assert!(
            !FileCipher::unlock_with_kek(&bound, &kek)
                .unwrap()
                .needs_rebind()
        );

        let mut relabelled = bound.clone();
        relabelled.version = 1;
        relabelled.state_generation = None;
        assert!(!relabelled.is_bound());
        assert!(FileCipher::unlock_with_kek(&relabelled, &kek).is_err());

        let older = cipher.wrap_unbound(&kek, Kdf::keystore());
        let opened = FileCipher::unlock_with_kek(&older, &kek).unwrap();
        assert!(opened.needs_rebind());
        let mut anchored = older.clone();
        anchored.state_generation = Some(9);
        let rewritten = opened.rebound(&anchored).unwrap();
        assert_eq!(rewritten.version, BOUND_VAULT_VERSION);
        assert_eq!(rewritten.state_generation, Some(9));
        let again = FileCipher::unlock_with_kek(&rewritten, &kek).unwrap();
        assert_eq!(again.encrypt("x", b"y")[..4], *FILE_MAGIC);
        assert_eq!(
            again
                .decrypt("x", &cipher.encrypt("x", b"y"))
                .unwrap()
                .as_slice(),
            b"y"
        );
        assert!(opened.without_rebind().rebound(&anchored).is_none());
    }

    /// A received file and a store file are never one another, whatever
    /// the sender calls the file: a download named `state` does not open
    /// as the record, and a copy of the record dropped into `downloads/`
    /// does not open as a download.
    #[test]
    fn a_received_file_and_a_store_file_cannot_be_read_as_each_other() {
        let cipher = FileCipher::fresh();
        let download = cipher.encrypt_download("state", b"from a sender");
        assert!(FileCipher::is_encrypted_download(&download));
        assert!(!FileCipher::is_encrypted(&download));
        assert!(cipher.decrypt("state", &download).is_err());
        assert!(cipher.open_file("state", &download).is_err());
        assert_eq!(
            cipher
                .decrypt_download("state", &download)
                .unwrap()
                .as_slice(),
            b"from a sender"
        );
        assert!(cipher.decrypt_download("other", &download).is_err());

        let record = cipher.encrypt("state", b"the store's own");
        assert!(cipher.decrypt_download("state", &record).is_err());
        assert!(
            cipher
                .decrypt_download("identity.json", &cipher.encrypt("identity.json", b"k"))
                .is_err()
        );
        // A file received before downloads had a shape of their own still
        // opens under an ordinary name.
        let older = cipher.encrypt("photo.jpg", b"pixels");
        assert_eq!(
            cipher
                .decrypt_download("photo.jpg", &older)
                .unwrap()
                .as_slice(),
            b"pixels"
        );
    }

    /// The work the parameters ask for is what makes the key to check the
    /// AEAD, so they cannot be authenticated and a file can name any cost
    /// at all. One that names more than this program will do is refused,
    /// rather than asking the allocator for it and being killed.
    #[test]
    fn a_file_cannot_ask_for_more_work_than_the_program_will_do() {
        let (mut vault, _) = FileCipher::create("hunter2", Kdf::fast()).unwrap();
        assert!(FileCipher::unlock(&vault, "hunter2").is_ok());
        let sane = vault.kdf.clone().unwrap();
        for kdf in [
            Kdf {
                m_cost_kib: u32::MAX,
                ..sane.clone()
            },
            Kdf {
                t_cost: 1_000_000,
                ..sane.clone()
            },
            Kdf {
                p_cost: 4096,
                ..sane.clone()
            },
        ] {
            vault.kdf = Some(kdf);
            let refusal = FileCipher::unlock(&vault, "hunter2").unwrap_err();
            assert!(
                refusal.to_string().contains("more work"),
                "{refusal} should have been a refusal to do the work"
            );
        }
    }

    /// A rotation is readable from either side while it runs: the vault
    /// carries both keys, so a file already rewritten and one not yet are
    /// both opened by the cipher the vault yields.
    #[test]
    fn a_rotation_reads_what_is_under_either_key() {
        let (vault, old) = FileCipher::create("hunter2", Kdf::fast()).unwrap();
        let before = old.encrypt("contacts.json", b"[1]");
        let line_before = old.encrypt_line("history/x.jsonl", "old");

        let rotating = old.rotating();
        let vault = rotating
            .wrap_under_passphrase("hunter2", vault.kdf.unwrap(), None)
            .unwrap();
        assert!(vault.previous_key.is_some());
        let rotating = FileCipher::unlock(&vault, "hunter2").unwrap();
        let after = rotating.encrypt("contacts.json", b"[2]");
        assert_eq!(
            rotating
                .decrypt("contacts.json", &before)
                .unwrap()
                .as_slice(),
            b"[1]"
        );
        assert_eq!(
            rotating
                .decrypt("contacts.json", &after)
                .unwrap()
                .as_slice(),
            b"[2]"
        );
        assert_eq!(
            rotating
                .decrypt_line("history/x.jsonl", &line_before)
                .unwrap(),
            "old"
        );

        // Once the last file has moved the old key goes, and with it what
        // an old copy of the vault plus the old passphrase could open.
        let settled = rotating.settled();
        assert!(
            settled
                .wrap_under_passphrase("hunter2", vault.kdf.unwrap(), None)
                .unwrap()
                .previous_key
                .is_none()
        );
        assert_eq!(
            settled.decrypt("contacts.json", &after).unwrap().as_slice(),
            b"[2]"
        );
        assert!(settled.decrypt("contacts.json", &before).is_err());
    }

    /// A client from before generations existed takes a generation-bearing
    /// file for a plain one and seals it again under its name alone. The
    /// file is read through both layers, at the generation underneath; a
    /// plaintext that merely begins with the inner magic is its own
    /// content.
    #[test]
    fn a_file_sealed_a_second_time_by_an_older_client_opens_at_its_own_generation() {
        let (_, cipher) = FileCipher::create("hunter2", Kdf::fast()).unwrap();
        let inner = cipher.encrypt_at("contacts.json", 7, b"[1]");
        let wrapped = cipher.encrypt("contacts.json", &inner);
        let opened = cipher.open_file("contacts.json", &wrapped).unwrap();
        assert_eq!(opened.generation, Some(7));
        assert_eq!(opened.plain.as_slice(), b"[1]");

        // The outer layer is bound to the name like any other.
        assert!(cipher.open_file("sessions.json", &wrapped).is_err());

        let looks_like_one = cipher.encrypt("notes.json", b"SMV2 is not a shape here");
        let opened = cipher.open_file("notes.json", &looks_like_one).unwrap();
        assert_eq!(opened.generation, None);
        assert_eq!(opened.plain.as_slice(), b"SMV2 is not a shape here");
    }

    #[test]
    fn vault_round_trips_and_rejects_wrong_passphrase() {
        let (vault, cipher) = FileCipher::create("hunter2", Kdf::fast()).unwrap();
        let json = serde_json::to_string(&vault).unwrap();
        let vault: VaultFile = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            FileCipher::unlock(&vault, "hunter3"),
            Err(VaultError::WrongPassphrase)
        ));
        let again = FileCipher::unlock(&vault, "hunter2").unwrap();

        let blob = cipher.encrypt("contacts.json", b"[]");
        assert!(FileCipher::is_encrypted(&blob));
        assert_eq!(
            again.decrypt("contacts.json", &blob).unwrap().as_slice(),
            b"[]"
        );
        // Bound to the file name.
        assert!(again.decrypt("identity.json", &blob).is_err());

        let line = cipher.encrypt_line("history/x.jsonl", "{\"a\":1}");
        assert!(line.starts_with(LINE_PREFIX));
        assert_eq!(
            again.decrypt_line("history/x.jsonl", &line).unwrap(),
            "{\"a\":1}"
        );
        assert!(again.decrypt_line("history/y.jsonl", &line).is_err());
    }

    #[test]
    fn empty_passphrase_is_refused() {
        assert!(FileCipher::create("", Kdf::fast()).is_err());
    }

    #[test]
    fn the_data_key_moves_between_a_key_store_key_and_a_passphrase() {
        let kek = [9u8; 32];
        let (vault, cipher) = FileCipher::create_with_kek(&kek);
        assert!(vault.is_keystore());
        assert!(vault.keystore_name().unwrap().starts_with("data-key-"));
        let blob = cipher.encrypt("contacts.json", b"[1]");
        let again = FileCipher::unlock_with_kek(&vault, &kek).unwrap();
        assert_eq!(
            again.decrypt("contacts.json", &blob).unwrap().as_slice(),
            b"[1]"
        );
        assert!(FileCipher::unlock_with_kek(&vault, &[8u8; 32]).is_err());
        assert!(
            FileCipher::unlock(&vault, "hunter2").is_err(),
            "not a passphrase vault"
        );
        // Rewrapped under a passphrase, the files stay as they are.
        let rewrapped = cipher
            .wrap_under_passphrase("hunter2", Kdf::fast(), None)
            .unwrap();
        let by_passphrase = FileCipher::unlock(&rewrapped, "hunter2").unwrap();
        assert_eq!(
            by_passphrase
                .decrypt("contacts.json", &blob)
                .unwrap()
                .as_slice(),
            b"[1]"
        );
        assert!(FileCipher::unlock_with_kek(&rewrapped, &kek).is_err());
        // And back.
        let back = by_passphrase.wrap_under_kek(&kek, Kdf::keystore(), None);
        let by_kek = FileCipher::unlock_with_kek(&back, &kek).unwrap();
        assert_eq!(
            by_kek.decrypt("contacts.json", &blob).unwrap().as_slice(),
            b"[1]"
        );
    }

    fn two_slots(cipher: &FileCipher) -> (VaultFile, [u8; 32]) {
        let output = [7u8; 32];
        let slots = [
            SlotKey::security_key(vec![1, 2, 3], [5; 32], SECURITY_KEY_RP, "key", &output),
            SlotKey::passphrase("recovery words", Kdf::fast(), "recovery").unwrap(),
        ];
        (cipher.wrap_slots(&slots, Some(4)), output)
    }

    #[test]
    fn a_version_2_vault_opens_by_either_slot_and_by_nothing_else() {
        let cipher = FileCipher::fresh();
        let blob = cipher.encrypt("contacts.json", b"[1]");
        let (vault, output) = two_slots(&cipher);
        let json = serde_json::to_string(&vault).unwrap();
        let vault: VaultFile = serde_json::from_str(&json).unwrap();
        assert!(vault.has_security_keys() && !vault.is_keystore());
        assert_eq!(vault.state_generation, Some(4));
        assert!(vault.kdf.is_none() && vault.wrapped_key.is_empty());

        let by_key = FileCipher::unlock_with_security_key(&vault, 0, &output).unwrap();
        let by_words = FileCipher::unlock(&vault, "recovery words").unwrap();
        for c in [&by_key, &by_words] {
            assert_eq!(
                c.decrypt("contacts.json", &blob).unwrap().as_slice(),
                b"[1]"
            );
            assert_eq!(c.history_name("x"), cipher.history_name("x"));
        }
        assert!(matches!(
            FileCipher::unlock_with_security_key(&vault, 0, &[8; 32]),
            Err(VaultError::WrongSecurityKey)
        ));
        assert!(matches!(
            FileCipher::unlock(&vault, "other words"),
            Err(VaultError::WrongPassphrase)
        ));
        // The passphrase slot is not a security key's.
        assert!(FileCipher::unlock_with_security_key(&vault, 1, &output).is_err());
        assert!(FileCipher::unlock_with_kek(&vault, &output).is_err());
    }

    #[test]
    fn a_rotation_under_a_version_2_vault_reads_both_keys_from_any_slot() {
        let old = FileCipher::fresh();
        let before = old.encrypt("contacts.json", b"[1]");
        let rotating = old.rotating();
        let (vault, output) = two_slots(&rotating);
        assert!(vault.previous_key.is_some());
        for c in [
            FileCipher::unlock_with_security_key(&vault, 0, &output).unwrap(),
            FileCipher::unlock(&vault, "recovery words").unwrap(),
        ] {
            assert_eq!(
                c.decrypt("contacts.json", &before).unwrap().as_slice(),
                b"[1]"
            );
        }
        let (settled, _) = two_slots(&rotating.settled());
        assert!(settled.previous_key.is_none());
    }

    #[test]
    fn a_malformed_version_2_vault_is_refused() {
        let (mut vault, output) = two_slots(&FileCipher::fresh());
        vault.kdf = Some(Kdf::fast());
        assert!(FileCipher::unlock_with_security_key(&vault, 0, &output).is_err());
        let (mut vault, output) = two_slots(&FileCipher::fresh());
        vault.slots.clear();
        assert!(FileCipher::unlock_with_security_key(&vault, 0, &output).is_err());
        assert!(FileCipher::unlock(&vault, "recovery words").is_err());
        let (mut vault, _) = two_slots(&FileCipher::fresh());
        vault.version = 3;
        assert!(FileCipher::unlock(&vault, "recovery words").is_err());
    }
}
