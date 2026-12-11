//! Identity backup and restore.
//!
//! A backup is one self-contained file holding the identity keys, the
//! contact list, the device list (or, on a linked device, its link), the
//! block list, the settings, the groups this account is in (by name, so a
//! restore can say whom to ask) and, when asked for, the history with each
//! contact, encrypted under a passphrase of its own (Argon2id and
//! XChaCha20-Poly1305, like the vault). Restoring it onto a fresh
//! installation gives back the same user id, contacts and devices; message
//! numbering starts a new epoch, so contacts see a reinstall rather than
//! replays.
//!
//! The passphrase may be twelve generated recovery words
//! ([`silver_protocol::words`]), which put guessing out of reach. They
//! are typed as the passphrase, so a file sealed under them is the same
//! format, and opens in any earlier version given the words. With the
//! words stretched once and the key kept in the configuration, the client
//! writes backups on a schedule without asking ([`BackupPlan`];
//! `docs/design/onboarding.md` section 3).
//!
//! Every addition since the first version is an optional field of the
//! same version-1 file: 1.0 and 1.1 refuse any other version number, and
//! an older client given a newer backup restores what it knows of it.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use serde::{Deserialize, Serialize};
use silver_protocol::encoding::{b64, b64_array};
use silver_protocol::{GroupId, Identity, IdentitySecrets, Revocation, now_ms, words};
use zeroize::Zeroizing;

use std::collections::BTreeMap;

use silver_protocol::UserId;

use crate::devices::{DevicesFile, Linked};
use crate::linking::{Snapshot, SnapshotEntry, import_history};
use crate::store::{Config, Contact, Declined, Store};
use crate::vault::{
    Kdf, VaultError, decrypt_with_passphrase, derive_key, encrypt_with_key, encrypt_with_passphrase,
};

const FORMAT: &str = "silver-messenger-backup";
const BACKUP_AAD: &[u8] = b"silver-messenger/v1/backup";

/// What a backup file name starts with, in a folder of planned backups.
pub const FILE_PREFIX: &str = "silver-backup-";

/// Planned backups kept in their folder; older ones are deleted.
pub const KEEP: usize = 3;

/// What a backup file looks like on disk.
#[derive(Serialize, Deserialize)]
struct BackupFile {
    format: String,
    version: u32,
    kdf: Kdf,
    #[serde(with = "b64")]
    ciphertext: Vec<u8>,
}

/// A group the account was in when the backup was made. No MLS state is
/// kept — an old epoch's secrets restored would undo forward secrecy, and
/// the group would not take them — so a restore says whom to ask.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackedUpGroup {
    pub id: GroupId,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub admins: Vec<UserId>,
}

impl BackedUpGroup {
    /// The alias if there is one, else the name, made fit to print.
    pub fn display_name(&self) -> String {
        let name = self.alias.as_deref().unwrap_or(&self.name);
        let name = crate::files::printable(name, crate::files::MAX_ALIAS_CHARS);
        if name.is_empty() {
            "(unnamed group)".to_owned()
        } else {
            name
        }
    }
}

/// The settings a backup carries: the person's choices, not this
/// computer's. Left out: where a CA file or the downloads are, where a
/// Tor transport program is installed, how the directory is protected,
/// the message numbering, the backup plan, and how previews are drawn,
/// which follows this computer's terminal.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub relay_url: Option<String>,
    pub proxy: Option<String>,
    /// Built-in Tor on, and its bridges (1.2.0): a restore must not bring
    /// someone who reached the relay only through Tor back to it directly.
    pub tor: bool,
    pub tor_bridges: Vec<String>,
    pub relay_pins: Vec<String>,
    pub secure_hosts: Vec<String>,
    pub relay_features: BTreeMap<String, Vec<String>>,
    pub invite_token: Option<String>,
    pub update_check: bool,
    pub read_receipts: bool,
    pub cover: bool,
    pub notify: String,
    pub marks: String,
    pub theme: String,
    pub sidebar_width: u16,
    pub downloads_quota_mib: u64,
    pub lock_after_minutes: u64,
    pub reader: bool,
    pub muted: BTreeMap<String, Option<u64>>,
}

impl Settings {
    pub fn from_config(c: &Config) -> Self {
        Self {
            relay_url: c.relay_url.clone(),
            proxy: c.proxy.clone(),
            tor: c.tor,
            tor_bridges: c.tor_settings.bridges.clone(),
            relay_pins: c.relay_pins.clone(),
            secure_hosts: c.secure_hosts.clone(),
            relay_features: c.relay_features.clone(),
            invite_token: c.invite_token.clone(),
            update_check: c.update_check,
            read_receipts: c.read_receipts,
            cover: c.cover,
            notify: c.notify.clone(),
            marks: c.marks.clone(),
            theme: c.theme.clone(),
            sidebar_width: c.sidebar_width,
            downloads_quota_mib: c.downloads_quota_mib,
            lock_after_minutes: c.lock_after_minutes,
            reader: c.reader,
            muted: c.muted.clone(),
        }
    }

    /// Put these settings into `c`, keeping what belongs to this computer.
    /// What the relay offered and which hosts were reached securely are
    /// merged rather than replaced: both only ever grow, as memory of
    /// downgrades not to accept.
    pub fn apply(self, c: &mut Config) {
        c.relay_url = self.relay_url.or(c.relay_url.take());
        c.proxy = self.proxy.or(c.proxy.take());
        // Tor once chosen stays chosen: a backup that had it turns it on,
        // and one that did not leaves this computer's choice alone.
        if self.tor {
            c.tor = true;
            c.proxy = None;
        }
        if !self.tor_bridges.is_empty() {
            c.tor_settings.bridges = self.tor_bridges;
        }
        for pin in self.relay_pins {
            if !c.relay_pins.contains(&pin) {
                c.relay_pins.push(pin);
            }
        }
        for host in self.secure_hosts {
            if !c.secure_hosts.contains(&host) {
                c.secure_hosts.push(host);
            }
        }
        for (host, features) in self.relay_features {
            let known = c.relay_features.entry(host).or_default();
            for feature in features {
                if !known.contains(&feature) {
                    known.push(feature);
                }
            }
        }
        c.invite_token = self.invite_token.or(c.invite_token.take());
        c.update_check = self.update_check;
        c.read_receipts = self.read_receipts;
        c.cover = self.cover;
        if !self.notify.is_empty() {
            c.notify = self.notify;
        }
        if !self.marks.is_empty() {
            c.marks = self.marks;
        }
        if !self.theme.is_empty() {
            c.theme = self.theme;
        }
        if self.sidebar_width > 0 {
            c.sidebar_width = self.sidebar_width;
        }
        c.downloads_quota_mib = self.downloads_quota_mib;
        c.lock_after_minutes = self.lock_after_minutes;
        c.reader = self.reader;
        c.muted = self.muted;
    }
}

/// The decrypted contents of a backup.
#[derive(Serialize, Deserialize)]
pub struct BackupPayload {
    pub created_at_ms: u64,
    pub identity: IdentitySecrets,
    pub contacts: Vec<Contact>,
    /// The pre-signed revocation certificate, kept alongside the key so the
    /// identity can be declared dead after a loss. Optional for backups
    /// written before lifecycle statements existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation: Option<Revocation>,
    /// On a linked device, whose it is (`docs/PROTOCOL.md` section 14).
    /// Absent on a primary and in backups from before devices existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linked: Option<Linked>,
    /// The account's linked devices and the revocations issued, so a
    /// restored primary publishes its list again and the devices carry
    /// on. Absent in backups from before devices existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<DevicesFile>,
    /// The history with each contact, oldest first, when the backup was
    /// made with it (`--with-history`). Groups are not in a backup, so
    /// neither is their history. A line whose disappearing-message timer
    /// had run out is not in it either.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub history: BTreeMap<UserId, Vec<SnapshotEntry>>,
    /// Ids whose messages are dropped (1.2.0).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked: Vec<UserId>,
    /// Strangers whose requests were declined (1.2.0).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub declined: Vec<Declined>,
    /// The person's settings (1.2.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<Settings>,
    /// The groups the account was in, to say after a restore whom to ask
    /// to be added again (1.2.0).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<BackedUpGroup>,
}

/// The recovery words stretched once, so the client can write backups
/// under them without asking for them again. Anyone who can read the
/// configuration this sits in can open the backups — and could read the
/// data directory they are copies of anyway.
#[derive(Clone, Serialize, Deserialize)]
pub struct BackupKey {
    pub kdf: Kdf,
    #[serde(with = "b64_array")]
    key: [u8; 32],
}

impl std::fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupKey").finish_non_exhaustive()
    }
}

impl Drop for BackupKey {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.key);
    }
}

impl BackupKey {
    /// Stretch `passphrase` (the recovery words) under fresh parameters.
    pub fn derive(passphrase: &str) -> anyhow::Result<Self> {
        Self::derive_with(passphrase, Kdf::default_params())
    }

    #[doc(hidden)]
    pub fn derive_with(passphrase: &str, kdf: Kdf) -> anyhow::Result<Self> {
        let key = derive_key(&kdf, passphrase)?;
        Ok(Self { kdf, key: *key })
    }
}

/// How often planned backups are written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Every {
    Day,
    Week,
    /// Kept, but written only by `/backup now`.
    Never,
}

impl Every {
    pub fn ms(self) -> Option<u64> {
        match self {
            Every::Day => Some(24 * 60 * 60 * 1000),
            Every::Week => Some(7 * 24 * 60 * 60 * 1000),
            Every::Never => None,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Every::Day => "daily",
            Every::Week => "weekly",
            Every::Never => "only when asked",
        }
    }
}

/// Backups the client writes itself: where, how often, with history or
/// not, under which key. Part of the configuration, never of a backup.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackupPlan {
    pub folder: PathBuf,
    pub every: Every,
    #[serde(default)]
    pub history: bool,
    pub key: BackupKey,
}

impl BackupPlan {
    /// Whether a backup is due at `now_ms`, the last one written at
    /// `last_ms`.
    pub fn due(&self, last_ms: Option<u64>, now_ms: u64) -> bool {
        match (self.every.ms(), last_ms) {
            (None, _) => false,
            (Some(_), None) => true,
            (Some(every), Some(last)) => last.saturating_add(every) <= now_ms,
        }
    }
}

/// Twelve recovery words, freshly drawn: 132 bits, so a stolen backup
/// cannot be opened by guessing.
pub fn new_recovery_words() -> Zeroizing<String> {
    Zeroizing::new(words::random(words::RECOVERY_WORDS))
}

/// Gather what a backup holds. How many lines of history it has.
fn payload(store: &Store, history: bool) -> anyhow::Result<(BackupPayload, usize)> {
    if !store.has_identity() {
        bail!("there is no identity to back up yet");
    }
    let (identity, _) = store.load_or_create_identity()?;
    let now = now_ms();
    let payload = BackupPayload {
        created_at_ms: now,
        identity: identity.to_secrets(),
        contacts: store.load_contacts()?,
        revocation: Some(store.load_or_create_revocation(&identity, now)?),
        linked: store.load_linked()?,
        devices: Some(store.load_devices()?),
        history: if history {
            // All of it: the day count reaches back before the epoch.
            Snapshot::gather(store, &[], u32::MAX, now)?.history
        } else {
            BTreeMap::new()
        },
        blocked: store.load_blocked()?,
        declined: store.load_declined()?,
        settings: Some(Settings::from_config(&store.load_config()?)),
        groups: store.groups_for_backup()?,
    };
    let lines = payload.history.values().map(Vec::len).sum();
    Ok((payload, lines))
}

/// Seal `payload` into the file format, with `seal` doing the encryption
/// under `kdf`'s parameters.
fn write_file(
    path: &Path,
    payload: &BackupPayload,
    kdf: Kdf,
    seal: impl FnOnce(&[u8]) -> anyhow::Result<Vec<u8>>,
) -> anyhow::Result<()> {
    let plaintext = Zeroizing::new(serde_json::to_vec(payload)?);
    let ciphertext = seal(&plaintext)?;
    let file = BackupFile {
        format: FORMAT.into(),
        version: 1,
        kdf,
        ciphertext,
    };
    // Owner-only: the file is encrypted under the passphrase, and an
    // offline guess at one is easier the more copies there are of it.
    let mut out = crate::store::create_private(path)?;
    std::io::Write::write_all(&mut out, serde_json::to_string_pretty(&file)?.as_bytes())
        .with_context(|| format!("writing {}", path.display()))?;
    out.sync_all()?;
    Ok(())
}

/// Write the store's identity and contacts to `path`, encrypted under
/// `passphrase`; with `history`, every contact's history too. How many
/// lines of history went in.
pub fn export_backup(
    store: &Store,
    path: &Path,
    passphrase: &str,
    history: bool,
) -> anyhow::Result<usize> {
    export_backup_with(store, path, passphrase, Kdf::default_params(), history)
}

#[doc(hidden)]
pub fn export_backup_with(
    store: &Store,
    path: &Path,
    passphrase: &str,
    kdf: Kdf,
    history: bool,
) -> anyhow::Result<usize> {
    let (payload, lines) = payload(store, history)?;
    let params = kdf.clone();
    write_file(path, &payload, kdf, |plain| {
        encrypt_with_passphrase(passphrase, &params, BACKUP_AAD, plain)
    })?;
    Ok(lines)
}

/// Write a backup under a key stretched before. It opens with the
/// passphrase that key came from.
pub fn export_backup_with_key(
    store: &Store,
    path: &Path,
    key: &BackupKey,
    history: bool,
) -> anyhow::Result<usize> {
    let (payload, lines) = payload(store, history)?;
    write_file(path, &payload, key.kdf.clone(), |plain| {
        Ok(encrypt_with_key(&key.key, BACKUP_AAD, plain))
    })?;
    Ok(lines)
}

/// A planned backup, written into the plan's folder under a name that
/// sorts by time, then the folder pruned to the newest [`KEEP`]. Where it
/// went and how many lines of history it holds.
pub fn write_planned_backup(store: &Store, plan: &BackupPlan) -> anyhow::Result<(PathBuf, usize)> {
    fs::create_dir_all(&plan.folder)
        .with_context(|| format!("making {}", plan.folder.display()))?;
    let stamp = jiff::Timestamp::now().strftime("%Y%m%d-%H%M%S").to_string();
    // The counter keeps two backups in one second apart, and in order:
    // one past the highest already there for this second, since a lower
    // one may have been pruned.
    let same_second = format!("{FILE_PREFIX}{stamp}-");
    let n = fs::read_dir(&plan.folder)?
        .filter_map(Result::ok)
        .filter_map(|e| e.file_name().into_string().ok())
        .filter_map(|name| {
            name.strip_prefix(&same_second)?
                .strip_suffix(".json")?
                .parse::<u32>()
                .ok()
        })
        .max()
        .unwrap_or(0)
        + 1;
    let path = plan.folder.join(format!("{same_second}{n:03}.json"));
    // Written beside its final name and renamed, so a backup cut off
    // half-way is never the newest one.
    let partial = path.with_extension("part");
    let _ = fs::remove_file(&partial);
    let lines = export_backup_with_key(store, &partial, &plan.key, plan.history)?;
    fs::rename(&partial, &path).with_context(|| format!("naming {}", path.display()))?;
    prune(&plan.folder)?;
    Ok((path, lines))
}

/// Delete all but the newest [`KEEP`] planned backups in `folder`. Only
/// files this client names are touched.
fn prune(folder: &Path) -> anyhow::Result<()> {
    let mut ours: Vec<PathBuf> = fs::read_dir(folder)?
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(FILE_PREFIX) && n.ends_with(".json"))
        })
        .collect();
    ours.sort();
    let surplus = ours.len().saturating_sub(KEEP);
    for old in ours.into_iter().take(surplus) {
        fs::remove_file(&old).with_context(|| format!("removing {}", old.display()))?;
    }
    Ok(())
}

/// Decrypt a backup file. Recovery words are taken however they are
/// typed — any case, any spacing, the first four letters of each.
pub fn read_backup(path: &Path, passphrase: &str) -> Result<BackupPayload, VaultError> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("reading {}", path.display()))
        .map_err(VaultError::Other)?;
    let file: BackupFile = serde_json::from_str(&text)
        .context("this is not a Silver Messenger backup file")
        .map_err(VaultError::Other)?;
    if file.format != FORMAT || file.version != 1 {
        return Err(anyhow::anyhow!("unsupported backup format").into());
    }
    let plaintext =
        match decrypt_with_passphrase(passphrase, &file.kdf, BACKUP_AAD, &file.ciphertext) {
            Err(VaultError::WrongPassphrase) => {
                match words::normalize(passphrase, words::RECOVERY_WORDS)
                    .filter(|written| written != passphrase)
                {
                    Some(written) => {
                        let written = Zeroizing::new(written);
                        decrypt_with_passphrase(&written, &file.kdf, BACKUP_AAD, &file.ciphertext)?
                    }
                    None => return Err(VaultError::WrongPassphrase),
                }
            }
            other => other?,
        };
    serde_json::from_slice(&plaintext)
        .context("backup contents are damaged")
        .map_err(VaultError::Other)
}

/// Install a backup's identity, contacts and any history into `store`.
/// Refuses to replace an existing identity unless `force` is set. Message
/// numbering starts over with a fresh epoch. How many lines of history
/// were restored. The groups it lists are not restored — no MLS state is
/// in a backup — so the caller says whom to ask, from `payload.groups`.
pub fn import_backup(store: &Store, payload: BackupPayload, force: bool) -> anyhow::Result<usize> {
    if store.has_identity() && !force {
        bail!("this data directory already has an identity; pass --force to replace it");
    }
    let identity = Identity::from_secrets(&payload.identity);
    store.save_identity(&identity)?;
    // A linked device's link and the device list come back with the keys;
    // a backup from before devices existed restores a primary alone.
    let linked = payload
        .linked
        .filter(|l| l.certificate.device == identity.user_id() && l.certificate.verify().is_ok());
    store.save_linked(linked.as_ref())?;
    store.save_devices(&payload.devices.unwrap_or_default())?;
    // Restore the pre-signed revocation so a key lost after this restore can
    // still be declared dead. A backup that predates lifecycle statements
    // carries none; mint a fresh one from the restored key instead.
    match payload.revocation {
        Some(revocation) if revocation.identity == identity.user_id() => {
            store.save_revocation(&revocation)?;
        }
        _ => {
            store.load_or_create_revocation(&identity, payload.created_at_ms)?;
        }
    }
    // Sessions and prekeys belong to the installation, not the identity:
    // peers will be told to start over.
    store.clear_sessions()?;
    let contacts: Vec<Contact> = payload
        .contacts
        .into_iter()
        .map(|mut c| {
            // Numbering starts again under the installation's fresh
            // epoch, as every contact's did before they had their own.
            c.sent_seq = 0;
            c.send_epoch = None;
            c
        })
        .collect();
    store.save_contacts(&contacts)?;
    // The block list joins whatever this directory already blocks; a
    // restore never unblocks anybody.
    if !payload.blocked.is_empty() {
        let mut blocked = store.load_blocked()?;
        for id in payload.blocked {
            if !blocked.contains(&id) {
                blocked.push(id);
            }
        }
        store.save_blocked(&blocked)?;
    }
    if !payload.declined.is_empty() {
        let mut declined = store.load_declined()?;
        for d in payload.declined {
            if !declined.iter().any(|x| x.user == d.user) {
                declined.push(d);
            }
        }
        let surplus = declined.len().saturating_sub(crate::store::MAX_DECLINED);
        declined.drain(..surplus);
        store.save_declined(&declined)?;
    }
    let mut config = store.load_config()?;
    if let Some(settings) = payload.settings {
        settings.apply(&mut config);
    }
    config.send_epoch = None;
    store.save_config(&config)?;
    // History with the contacts restored, and only them. Where a received
    // file was saved is a path on the computer the backup came from.
    let mut history = payload.history;
    history.retain(|peer, _| contacts.iter().any(|c| c.user_id == *peer));
    for line in history.values_mut().flatten() {
        line.entry.saved = None;
    }
    import_history(store, &history)
}

#[cfg(test)]
mod tests {
    use super::*;
    use silver_protocol::Identity;
    use silver_protocol::envelope::ReceiptKind;

    #[test]
    fn backup_round_trips_into_a_fresh_store() {
        let source_dir = tempfile::tempdir().unwrap();
        let source = Store::open(source_dir.path()).unwrap();
        let (identity, _) = source.load_or_create_identity().unwrap();
        let peer = Identity::generate();
        let mut contact = Contact::new(peer.user_id());
        contact.alias = Some("peer".into());
        contact.sent_seq = 9;
        source.save_contacts(&[contact]).unwrap();
        // A linked device, and one revoked.
        let laptop = Identity::generate();
        let devices = DevicesFile {
            devices: vec![
                identity
                    .certify_device(&laptop.user_id(), "laptop", 1)
                    .unwrap(),
            ],
            revoked: vec![identity.revoke_device(&Identity::generate().user_id(), 2)],
        };
        source.save_devices(&devices).unwrap();

        let file = source_dir.path().join("backup.json");
        export_backup_with(&source, &file, "backup pass", Kdf::fast(), false).unwrap();
        let raw = fs::read_to_string(&file).unwrap();
        assert!(raw.contains(FORMAT));
        assert!(!raw.contains("signing_seed") && !raw.contains("peer") && !raw.contains("laptop"));

        assert!(matches!(
            read_backup(&file, "wrong"),
            Err(VaultError::WrongPassphrase)
        ));
        let payload = read_backup(&file, "backup pass").unwrap();
        assert_eq!(payload.contacts.len(), 1);
        assert!(payload.history.is_empty(), "history only when asked for");
        // The pre-signed revocation travels with the identity.
        let backed_up = payload.revocation.clone().expect("revocation in backup");
        assert_eq!(backed_up.identity, identity.user_id());
        assert!(backed_up.verify().is_ok());

        let target_dir = tempfile::tempdir().unwrap();
        let target = Store::open(target_dir.path()).unwrap();
        import_backup(&target, payload, false).unwrap();
        let (restored, created) = target.load_or_create_identity().unwrap();
        assert!(!created);
        assert_eq!(restored.user_id(), identity.user_id());
        // The restored store carries the same certificate, so a key lost
        // after this restore can still be revoked.
        let restored_rev = target.revocation().unwrap().expect("restored revocation");
        assert_eq!(restored_rev, backed_up);
        let contacts = target.load_contacts().unwrap();
        assert_eq!(contacts[0].alias.as_deref(), Some("peer"));
        assert_eq!(contacts[0].sent_seq, 0);
        assert_eq!(
            contacts[0].send_epoch, None,
            "numbering starts again under the installation's fresh epoch"
        );
        // The device list is back, so the restored primary publishes it
        // again; nothing says this is a linked device.
        assert_eq!(target.load_devices().unwrap(), devices);
        assert!(target.load_linked().unwrap().is_none());

        // A second import needs --force.
        let payload = read_backup(&file, "backup pass").unwrap();
        assert!(import_backup(&target, payload, false).is_err());
        let payload = read_backup(&file, "backup pass").unwrap();
        import_backup(&target, payload, true).unwrap();
    }

    #[test]
    fn history_comes_along_when_asked_for_and_only_what_should() {
        use crate::store::{Direction, HistoryEntry};
        let source_dir = tempfile::tempdir().unwrap();
        let source = Store::open(source_dir.path()).unwrap();
        source.load_or_create_identity().unwrap();
        let peer = Identity::generate().user_id();
        source.save_contacts(&[Contact::new(peer)]).unwrap();
        let now = now_ms();
        let mut said = HistoryEntry::new("m1", Direction::Sent, now - 5000, "hello");
        said.saved = None;
        source.append_history(&peer, &said).unwrap();
        source
            .append_receipt(&peer, ReceiptKind::Read, &["m1".to_owned()], now - 4000)
            .unwrap();
        let mut got = HistoryEntry::new("m2", Direction::Received, now - 3000, "a file");
        got.saved = Some("/home/someone/Downloads/a.txt".into());
        source.append_history(&peer, &got).unwrap();
        // Gone by its timer: stays behind.
        let mut gone = HistoryEntry::new("m3", Direction::Sent, now - 60_000, "secret");
        gone.expire_after_s = 1;
        source.append_history(&peer, &gone).unwrap();

        let file = source_dir.path().join("backup.json");
        let lines = export_backup_with(&source, &file, "pass", Kdf::fast(), true).unwrap();
        assert_eq!(lines, 2);
        assert!(
            !fs::read_to_string(&file).unwrap().contains("hello"),
            "encrypted"
        );

        let target_dir = tempfile::tempdir().unwrap();
        let target = Store::open(target_dir.path()).unwrap();
        let payload = read_backup(&file, "pass").unwrap();
        assert_eq!(import_backup(&target, payload, false).unwrap(), 2);
        let restored = target.load_history(&peer).unwrap();
        let texts: Vec<&str> = restored.iter().map(|e| e.text.as_str()).collect();
        assert_eq!(texts, ["hello", "a file"]);
        assert_eq!(restored[0].receipt, Some(ReceiptKind::Read));
        assert_eq!(restored[1].saved, None, "a path on the other computer");

        // Restored again over itself: nothing doubles.
        let payload = read_backup(&file, "pass").unwrap();
        assert_eq!(import_backup(&target, payload, true).unwrap(), 0);
        assert_eq!(target.load_history(&peer).unwrap().len(), 2);
    }

    #[test]
    fn a_linked_device_backs_up_and_restores_its_link() {
        let alice = Identity::generate();
        let source_dir = tempfile::tempdir().unwrap();
        let source = Store::open(source_dir.path()).unwrap();
        let (laptop, _) = source.load_or_create_identity().unwrap();
        let linked = Linked {
            account: alice.user_id(),
            certificate: alice
                .certify_device(&laptop.user_id(), "laptop", 1)
                .unwrap(),
        };
        source.save_linked(Some(&linked)).unwrap();
        let file = source_dir.path().join("backup.json");
        export_backup_with(&source, &file, "pass", Kdf::fast(), false).unwrap();

        let target_dir = tempfile::tempdir().unwrap();
        let target = Store::open(target_dir.path()).unwrap();
        let payload = read_backup(&file, "pass").unwrap();
        assert_eq!(payload.linked, Some(linked.clone()));
        import_backup(&target, payload, false).unwrap();
        assert_eq!(target.load_linked().unwrap(), Some(linked));
        assert_eq!(
            target.load_or_create_identity().unwrap().0.user_id(),
            laptop.user_id()
        );
        // A link for another key, however it got into a backup, is not
        // restored.
        let mut payload = read_backup(&file, "pass").unwrap();
        payload.linked = Some(Linked {
            account: alice.user_id(),
            certificate: alice
                .certify_device(&Identity::generate().user_id(), "other", 1)
                .unwrap(),
        });
        import_backup(&target, payload, true).unwrap();
        assert!(target.load_linked().unwrap().is_none());
    }

    #[test]
    fn block_list_settings_and_declined_come_back() {
        let source_dir = tempfile::tempdir().unwrap();
        let source = Store::open(source_dir.path()).unwrap();
        source.load_or_create_identity().unwrap();
        let pest = Identity::generate().user_id();
        let stranger = Identity::generate().user_id();
        source.save_blocked(&[pest]).unwrap();
        source
            .save_declined(&[Declined {
                user: stranger,
                at_ms: 5,
            }])
            .unwrap();
        let mut config = source.load_config().unwrap();
        config.relay_url = Some("wss://relay.example.org/ws".into());
        config.read_receipts = false;
        config.theme = "light".into();
        config
            .relay_features
            .insert("relay.example.org".into(), vec!["addresses".into()]);
        config.send_epoch = Some(77);
        source.save_config(&config).unwrap();

        let file = source_dir.path().join("backup.json");
        export_backup_with(&source, &file, "pass", Kdf::fast(), false).unwrap();
        let payload = read_backup(&file, "pass").unwrap();
        assert!(payload.groups.is_empty());

        let target_dir = tempfile::tempdir().unwrap();
        let target = Store::open(target_dir.path()).unwrap();
        // Already blocked here stays blocked; nothing is unblocked.
        let other = Identity::generate().user_id();
        target.save_blocked(&[other]).unwrap();
        import_backup(&target, payload, false).unwrap();
        let blocked = target.load_blocked().unwrap();
        assert!(blocked.contains(&pest) && blocked.contains(&other));
        assert_eq!(target.load_declined().unwrap()[0].user, stranger);
        let restored = target.load_config().unwrap();
        assert_eq!(
            restored.relay_url.as_deref(),
            Some("wss://relay.example.org/ws")
        );
        assert!(!restored.read_receipts);
        assert_eq!(restored.theme, "light");
        assert_eq!(
            restored.relay_features["relay.example.org"],
            vec!["addresses".to_owned()]
        );
        assert_eq!(restored.send_epoch, None, "numbering starts afresh");
        assert!(restored.backup.is_none(), "a plan is this computer's");
    }

    /// Someone who reached the relay only through Tor is not brought back
    /// to it directly by a restore: the setting and the bridges travel,
    /// the transport program's path (this computer's) does not.
    #[test]
    fn built_in_tor_survives_a_restore() {
        let source_dir = tempfile::tempdir().unwrap();
        let source = Store::open(source_dir.path()).unwrap();
        source.load_or_create_identity().unwrap();
        let mut config = source.load_config().unwrap();
        config.tor = true;
        config.tor_settings.bridges = vec!["192.0.2.1:443 0123456789ABCDEF".into()];
        config.tor_settings.transport = Some("/usr/bin/lyrebird".into());
        source.save_config(&config).unwrap();
        let file = source_dir.path().join("backup.json");
        export_backup_with(&source, &file, "pass", Kdf::fast(), false).unwrap();

        let target_dir = tempfile::tempdir().unwrap();
        let target = Store::open(target_dir.path()).unwrap();
        let mut here = target.load_config().unwrap();
        here.proxy = Some("http://proxy.example:3128".into());
        target.save_config(&here).unwrap();
        import_backup(&target, read_backup(&file, "pass").unwrap(), false).unwrap();
        let restored = target.load_config().unwrap();
        assert!(restored.tor);
        assert_eq!(restored.proxy, None, "Tor is the one route");
        assert_eq!(restored.tor_settings.bridges, config.tor_settings.bridges);
        assert_eq!(restored.tor_settings.transport, None);
    }

    #[test]
    fn recovery_words_open_however_they_are_typed() {
        let source_dir = tempfile::tempdir().unwrap();
        let source = Store::open(source_dir.path()).unwrap();
        let (identity, _) = source.load_or_create_identity().unwrap();
        let words = new_recovery_words();
        assert_eq!(words.split(' ').count(), 12);
        let file = source_dir.path().join("backup.json");
        export_backup_with(&source, &file, &words, Kdf::fast(), false).unwrap();
        let sloppy: Vec<String> = words
            .split(' ')
            .map(|w| w.chars().take(4).collect::<String>().to_ascii_uppercase())
            .collect();
        let payload = read_backup(&file, &format!("  {}\n", sloppy.join("   "))).unwrap();
        assert_eq!(
            Identity::from_secrets(&payload.identity).user_id(),
            identity.user_id()
        );
        assert!(matches!(
            read_backup(&file, &new_recovery_words()),
            Err(VaultError::WrongPassphrase)
        ));
    }

    #[test]
    fn planned_backups_open_with_the_words_and_keep_three() {
        let source_dir = tempfile::tempdir().unwrap();
        let source = Store::open(source_dir.path()).unwrap();
        source.load_or_create_identity().unwrap();
        let words = new_recovery_words();
        let folder = source_dir.path().join("backups");
        let plan = BackupPlan {
            folder: folder.clone(),
            every: Every::Day,
            history: false,
            key: BackupKey::derive_with(&words, Kdf::fast()).unwrap(),
        };
        // Someone else's file in the folder is left alone.
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("notes.txt"), "mine").unwrap();
        let mut written = Vec::new();
        for _ in 0..5 {
            written.push(write_planned_backup(&source, &plan).unwrap().0);
        }
        let mut names: Vec<String> = fs::read_dir(&folder)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names.len(), KEEP + 1, "{names:?}");
        assert!(names.contains(&"notes.txt".to_owned()));
        let newest = written.last().unwrap();
        assert!(newest.exists());
        assert!(read_backup(newest, &words).is_ok());
        // Due by the schedule.
        assert!(plan.due(None, 10));
        assert!(!plan.due(Some(10), 10 + 1000));
        assert!(plan.due(Some(10), 10 + Every::Day.ms().unwrap()));
        let never = BackupPlan {
            every: Every::Never,
            ..plan.clone()
        };
        assert!(!never.due(None, 10));
        // The key never prints.
        assert!(!format!("{:?}", plan.key).contains(&format!("{:?}", plan.key.key)));
    }

    /// 1.0 and 1.1 read version 1 and ignore fields they do not know, so
    /// a 1.2 backup restores there with what they understand of it.
    #[test]
    fn an_older_reader_takes_a_newer_payload() {
        #[derive(Deserialize)]
        #[allow(dead_code)]
        struct OlderPayload {
            created_at_ms: u64,
            identity: IdentitySecrets,
            contacts: Vec<Contact>,
            #[serde(default)]
            revocation: Option<Revocation>,
            #[serde(default)]
            linked: Option<Linked>,
            #[serde(default)]
            devices: Option<DevicesFile>,
            #[serde(default)]
            history: BTreeMap<UserId, Vec<SnapshotEntry>>,
        }
        let source_dir = tempfile::tempdir().unwrap();
        let source = Store::open(source_dir.path()).unwrap();
        let (identity, _) = source.load_or_create_identity().unwrap();
        let mut contact = Contact::new(Identity::generate().user_id());
        contact.set_verified(true);
        source.save_contacts(&[contact]).unwrap();
        source
            .save_blocked(&[Identity::generate().user_id()])
            .unwrap();
        let (payload, _) = payload(&source, false).unwrap();
        let json = serde_json::to_vec(&payload).unwrap();
        let older: OlderPayload = serde_json::from_slice(&json).unwrap();
        assert_eq!(
            Identity::from_secrets(&older.identity).user_id(),
            identity.user_id()
        );
        assert!(older.contacts[0].verified);
    }
}
