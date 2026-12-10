//! Private mailbox addresses (`docs/PROTOCOL.md` sections 4.8 and 7.6,
//! `docs/design/addresses.md`).
//!
//! This device gives each device of each contact a mailbox address of its
//! own, made on the relay over the anonymous connection, and reads them
//! there; contacts' devices seal what they send this device with `to` set
//! to the address they were given rather than this device's id, so the
//! relay stores their mail under a value that names nobody. The book keeps
//! both halves:
//!
//! * **mine**: the addresses this device made, each with the index its
//!   fetch key is derived at from the device's one address seed, and the
//!   contact device it was given to;
//! * **theirs**: the address each contact device gave this one.
//!
//! The seed and the book are a file of the data directory, through the
//! store's bound writes, so they get the encryption at rest and the
//! rollback protection every other file has. Neither goes into a backup: a
//! restored client starts new sessions, its contacts drop the addresses
//! they held from it when they see that, and both sides hand out new ones
//! (`docs/design/addresses.md`, "Backups and restore").

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use anyhow::Context;
use serde::{Deserialize, Serialize};
use silver_protocol::UserId;
use silver_protocol::address::{AddressSeed, FetchKey, new_address};
use silver_protocol::encoding::b64_array;
use tracing::warn;
use zeroize::Zeroize;

use crate::store::Store;

const FILE: &str = "addresses.json";
const VERSION: u32 = 1;

/// Most addresses one device keeps: one per device of every contact, with
/// room to spare. A contact cannot make this client create addresses
/// beyond its own devices, and a stranger none at all.
pub const MAX_ADDRESSES: usize = 8192;

/// How long after asking a device for an address this client asks again,
/// should none have come.
const ASK_AGAIN_MS: u64 = 24 * 60 * 60 * 1000;

pub type SharedAddresses = Arc<Mutex<AddressBook>>;

/// Where an address this device made stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    /// Asked of the relay, not yet confirmed; asked again on every
    /// connection until it is (a repeated create is harmless).
    Creating,
    /// On the relay and read by this device.
    Live,
    /// To be deleted on the relay (its contact was blocked); asked on
    /// every connection until the relay confirms or says it is gone.
    Deleting,
}

/// An address this device made for one contact device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mine {
    pub addr: UserId,
    /// Where its fetch key is derived from the seed.
    pub index: u32,
    /// The contact device it is for, and that device's account.
    pub device: UserId,
    pub account: UserId,
    pub state: State,
    pub created_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
    #[serde(with = "b64_array")]
    seed: [u8; 32],
    next_index: u32,
    #[serde(default)]
    mine: Vec<Mine>,
    /// Device -> the address it gave this one.
    #[serde(default)]
    theirs: BTreeMap<UserId, UserId>,
}

/// The addresses this device made and those it was given.
pub struct AddressBook {
    seed: AddressSeed,
    next_index: u32,
    mine: Vec<Mine>,
    theirs: BTreeMap<UserId, UserId>,
    /// When each device was last asked for an address; this run only.
    asked: HashMap<UserId, u64>,
    store: Option<Store>,
}

impl AddressBook {
    /// The book in the store's directory, made (with a fresh seed) the
    /// first time.
    pub fn load(store: &Store) -> anyhow::Result<Self> {
        let mut book = match store
            .read_private_file(FILE)
            .context("reading the mailbox addresses")?
        {
            Some(mut bytes) => {
                let parsed: Result<File, _> = serde_json::from_slice(&bytes);
                bytes.zeroize();
                let mut file = parsed.context("parsing the mailbox addresses")?;
                anyhow::ensure!(
                    file.version <= VERSION,
                    "the mailbox addresses were written by a newer client (version {})",
                    file.version
                );
                let book = Self {
                    seed: AddressSeed::from_bytes(file.seed),
                    next_index: file.next_index,
                    mine: std::mem::take(&mut file.mine),
                    theirs: std::mem::take(&mut file.theirs),
                    asked: HashMap::new(),
                    store: Some(store.clone()),
                };
                file.seed.zeroize();
                book
            }
            None => {
                let book = Self {
                    store: Some(store.clone()),
                    ..Self::in_memory()
                };
                book.persist()?;
                book
            }
        };
        book.store = Some(store.clone());
        Ok(book)
    }

    /// A book kept in memory only, with a fresh seed.
    pub fn in_memory() -> Self {
        Self {
            seed: AddressSeed::generate(),
            next_index: 0,
            mine: Vec::new(),
            theirs: BTreeMap::new(),
            asked: HashMap::new(),
            store: None,
        }
    }

    pub fn shared(self) -> SharedAddresses {
        Arc::new(Mutex::new(self))
    }

    fn persist(&self) -> anyhow::Result<()> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let mut file = File {
            version: VERSION,
            seed: self.seed.to_bytes(),
            next_index: self.next_index,
            mine: self.mine.clone(),
            theirs: self.theirs.clone(),
        };
        let bytes = serde_json::to_vec(&file);
        file.seed.zeroize();
        let mut bytes = bytes.context("encoding the mailbox addresses")?;
        let written = store.write_private_file(FILE, &bytes);
        bytes.zeroize();
        written.context("writing the mailbox addresses")
    }

    /// Persist, and say so in the log if that failed: the change stands in
    /// memory for this run either way.
    fn save(&self) {
        if let Err(e) = self.persist() {
            warn!("could not save the mailbox addresses: {e:#}");
        }
    }

    /// Whether `addr` is one this device made (in any state: mail may
    /// still arrive at one being deleted).
    pub fn owns(&self, addr: &UserId) -> bool {
        self.mine.iter().any(|m| m.addr == *addr)
    }

    /// The fetch key of an address this device made.
    pub fn fetch_key(&self, addr: &UserId) -> Option<FetchKey> {
        self.mine
            .iter()
            .find(|m| m.addr == *addr)
            .map(|m| self.seed.fetch_key(m.index))
    }

    /// The address this device made for `device` that is on the relay,
    /// or being put there.
    pub fn mine_for(&self, device: &UserId) -> Option<&Mine> {
        self.mine
            .iter()
            .find(|m| m.device == *device && m.state != State::Deleting)
    }

    /// Every address this device made, as they stand.
    pub fn mine(&self) -> &[Mine] {
        &self.mine
    }

    /// Those in `state`.
    pub fn in_state(&self, state: State) -> Vec<UserId> {
        self.mine
            .iter()
            .filter(|m| m.state == state)
            .map(|m| m.addr)
            .collect()
    }

    /// A new address for `device` of `account`, waiting to be created on
    /// the relay, and its fetch key's public half. `None` when the book
    /// is full.
    pub fn begin(
        &mut self,
        device: UserId,
        account: UserId,
        now_ms: u64,
    ) -> Option<(UserId, UserId)> {
        if self.mine.len() >= MAX_ADDRESSES {
            warn!("this device keeps as many mailbox addresses as it will; no new one made");
            return None;
        }
        let index = self.next_index;
        self.next_index = self.next_index.checked_add(1)?;
        let addr = new_address();
        let key = self.seed.fetch_key(index).public();
        self.mine.push(Mine {
            addr,
            index,
            device,
            account,
            state: State::Creating,
            created_at_ms: now_ms,
        });
        self.save();
        Some((addr, key))
    }

    /// The relay confirmed a create or a delete of `addr`, or said it has
    /// no such address. What the address is now, if anything.
    pub fn confirmed(&mut self, addr: &UserId, gone: bool) -> Option<Mine> {
        let at = self.mine.iter().position(|m| m.addr == *addr)?;
        let entry = &mut self.mine[at];
        match (entry.state, gone) {
            (State::Creating, false) => entry.state = State::Live,
            // Deleted, or not there to delete or to read: forgotten. A
            // contact still sending to it is told `not_found` and falls
            // back to this device's id, and is given a new one.
            (State::Deleting, _) | (_, true) => {
                let gone = self.mine.remove(at);
                self.save();
                return Some(gone);
            }
            (State::Live, false) => return Some(entry.clone()),
        }
        let entry = entry.clone();
        self.save();
        Some(entry)
    }

    /// The create of `addr` was refused for good (the value is taken):
    /// forgotten, so the next attempt draws another.
    pub fn refused(&mut self, addr: &UserId) {
        let before = self.mine.len();
        self.mine
            .retain(|m| !(m.addr == *addr && m.state == State::Creating));
        if self.mine.len() != before {
            self.save();
        }
    }

    /// Stop using every address that has to do with `account`: those
    /// made for its devices are to be deleted on the relay (returned),
    /// and those its devices gave are forgotten. For a blocked contact,
    /// whose later mail to them the relay then refuses.
    pub fn drop_account(&mut self, account: &UserId) -> Vec<UserId> {
        let mut dropped = Vec::new();
        for entry in &mut self.mine {
            if entry.account == *account && entry.state != State::Deleting {
                entry.state = State::Deleting;
                dropped.push(entry.addr);
            }
        }
        let devices: Vec<UserId> = self
            .mine
            .iter()
            .filter(|m| m.account == *account)
            .map(|m| m.device)
            .chain(std::iter::once(*account))
            .collect();
        let before = self.theirs.len();
        self.theirs.retain(|device, _| !devices.contains(device));
        if !dropped.is_empty() || self.theirs.len() != before {
            self.save();
        }
        dropped
    }

    /// Stop using every address that has to do with `device`, a device
    /// that was revoked or is gone: the one made for it is to be deleted
    /// on the relay, and the one it gave is forgotten. Whether anything
    /// changed.
    pub fn drop_device(&mut self, device: &UserId) -> bool {
        let mut changed = false;
        for entry in &mut self.mine {
            if entry.device == *device && entry.state != State::Deleting {
                entry.state = State::Deleting;
                changed = true;
            }
        }
        changed |= self.theirs.remove(device).is_some();
        if changed {
            self.save();
        }
        changed
    }

    /// The address `device` gave this one, to seal to instead of its id.
    pub fn theirs(&self, device: &UserId) -> Option<UserId> {
        self.theirs.get(device).copied()
    }

    /// `device` gave this one `addr`, replacing any address before it.
    pub fn set_theirs(&mut self, device: UserId, addr: UserId) {
        if self.theirs.get(&device) != Some(&addr) {
            if !self.theirs.contains_key(&device) && self.theirs.len() >= MAX_ADDRESSES {
                warn!("this device holds as many contacts' addresses as it will; one not kept");
                return;
            }
            self.theirs.insert(device, addr);
            self.save();
        }
        self.asked.remove(&device);
    }

    /// Forget the address `device` gave: its address turned out to be
    /// gone, or it started a fresh session (a reinstall or a restore loses
    /// the addresses a device made, and those are no longer read).
    pub fn forget_theirs(&mut self, device: &UserId) -> bool {
        let forgot = self.theirs.remove(device).is_some();
        if forgot {
            self.save();
        }
        forgot
    }

    /// Forget `addr`, an address a contact device gave, which the relay
    /// says is gone; the device it was from.
    pub fn forget_address(&mut self, addr: &UserId) -> Option<UserId> {
        let device = self
            .theirs
            .iter()
            .find(|(_, a)| *a == addr)
            .map(|(d, _)| *d)?;
        self.forget_theirs(&device);
        Some(device)
    }

    /// The state of `addr`, an address this device made, and what it is for.
    pub fn get(&self, addr: &UserId) -> Option<&Mine> {
        self.mine.iter().find(|m| m.addr == *addr)
    }

    /// Whether to ask `device` for an address now: none is held from it,
    /// and it was not asked within the last day.
    pub fn should_ask(&self, device: &UserId, now_ms: u64) -> bool {
        !self.theirs.contains_key(device)
            && self
                .asked
                .get(device)
                .is_none_or(|at| now_ms.saturating_sub(*at) >= ASK_AGAIN_MS)
    }

    pub fn note_asked(&mut self, device: UserId, now_ms: u64) {
        self.asked.insert(device, now_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use silver_protocol::Identity;

    fn id() -> UserId {
        Identity::generate().user_id()
    }

    #[test]
    fn an_address_goes_from_creating_to_live_to_deleted() {
        let mut book = AddressBook::in_memory();
        let (device, account) = (id(), id());
        let (addr, key) = book.begin(device, account, 1).unwrap();
        assert!(book.owns(&addr));
        assert_eq!(book.fetch_key(&addr).unwrap().public(), key);
        assert_eq!(book.mine_for(&device).unwrap().state, State::Creating);
        assert_eq!(book.in_state(State::Creating), vec![addr]);

        book.confirmed(&addr, false);
        assert_eq!(book.mine_for(&device).unwrap().state, State::Live);

        assert_eq!(book.drop_account(&account), vec![addr]);
        assert!(book.mine_for(&device).is_none());
        assert!(
            book.owns(&addr),
            "mail may still arrive while it is deleted"
        );
        assert_eq!(book.in_state(State::Deleting), vec![addr]);

        book.confirmed(&addr, false);
        assert!(!book.owns(&addr));
    }

    #[test]
    fn each_address_has_its_own_key_and_a_refused_one_is_forgotten() {
        let mut book = AddressBook::in_memory();
        let (a, ka) = book.begin(id(), id(), 1).unwrap();
        let (b, kb) = book.begin(id(), id(), 1).unwrap();
        assert_ne!(a, b);
        assert_ne!(ka, kb);
        book.refused(&a);
        assert!(!book.owns(&a));
        assert!(book.owns(&b));
        // An address the relay no longer has is forgotten whatever its state.
        book.confirmed(&b, false);
        book.confirmed(&b, true);
        assert!(!book.owns(&b));
    }

    #[test]
    fn theirs_are_replaced_forgotten_and_asked_for_once_a_day() {
        let mut book = AddressBook::in_memory();
        let (device, first, second) = (id(), id(), id());
        assert!(book.should_ask(&device, 0));
        book.note_asked(device, 0);
        assert!(!book.should_ask(&device, ASK_AGAIN_MS - 1));
        assert!(book.should_ask(&device, ASK_AGAIN_MS));
        book.set_theirs(device, first);
        book.set_theirs(device, second);
        assert_eq!(book.theirs(&device), Some(second));
        assert!(!book.should_ask(&device, ASK_AGAIN_MS * 3));
        assert!(book.forget_theirs(&device));
        assert_eq!(book.theirs(&device), None);
    }

    #[test]
    fn a_revoked_device_loses_both_halves() {
        let mut book = AddressBook::in_memory();
        let (account, laptop) = (id(), id());
        let (to_laptop, _) = book.begin(laptop, account, 1).unwrap();
        let (to_primary, _) = book.begin(account, account, 1).unwrap();
        book.set_theirs(laptop, id());
        assert!(book.drop_device(&laptop));
        assert!(!book.drop_device(&laptop));
        assert_eq!(book.in_state(State::Deleting), vec![to_laptop]);
        assert!(book.theirs(&laptop).is_none());
        assert_eq!(book.mine_for(&account).unwrap().addr, to_primary);
    }

    #[test]
    fn blocking_an_account_drops_both_halves_for_all_its_devices() {
        let mut book = AddressBook::in_memory();
        let account = id();
        let laptop = id();
        let other = id();
        let (to_primary, _) = book.begin(account, account, 1).unwrap();
        let (to_laptop, _) = book.begin(laptop, account, 1).unwrap();
        let (kept, _) = book.begin(other, other, 1).unwrap();
        book.set_theirs(account, id());
        book.set_theirs(laptop, id());
        book.set_theirs(other, id());
        let mut dropped = book.drop_account(&account);
        dropped.sort();
        let mut expected = vec![to_primary, to_laptop];
        expected.sort();
        assert_eq!(dropped, expected);
        assert!(book.theirs(&account).is_none());
        assert!(book.theirs(&laptop).is_none());
        assert!(book.theirs(&other).is_some());
        assert_eq!(book.mine_for(&other).unwrap().addr, kept);
    }
}
