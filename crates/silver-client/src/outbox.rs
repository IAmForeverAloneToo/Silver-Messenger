//! Envelopes handed to us that the relay has not yet accepted.
//!
//! Sending never fails for lack of a connection: the envelope goes into the
//! outbox, is written to the data directory when the connection has one,
//! and is (re)sent on every connection until the relay answers `Sent` or
//! `Rejected`. The relay ignores duplicates by envelope id, so resending is
//! safe.
//!
//! An envelope sealed to a mailbox address a contact gave
//! (`docs/PROTOCOL.md` section 7.6) is queued with a twin sealed to the
//! contact's device id under the same envelope id: should the relay say
//! the address is gone, the twin is sent in its place. The twins are a
//! file of their own, so the outbox file reads as it always has.

use std::collections::{HashMap, VecDeque};

use anyhow::Context;
use silver_protocol::{Envelope, UserId};
use tracing::warn;

use crate::store::Store;

const OUTBOX_NAME: &str = "outbox.json";
const FALLBACK_NAME: &str = "outbox-fallback.json";

#[derive(Debug, Default)]
pub(crate) struct Outbox {
    entries: VecDeque<Envelope>,
    /// For an entry sealed to a contact's mailbox address: the same
    /// message sealed to the contact's device id, by envelope id.
    fallbacks: HashMap<String, Envelope>,
    /// The directory the outbox is kept in, through whose bound writes
    /// the file is encrypted and bound to a generation like every other
    /// file there (`docs/design/format-changes.md` section 5.7). `None`
    /// keeps the outbox in memory only.
    store: Option<Store>,
}

impl Outbox {
    /// Load the outbox from the store's directory (a missing file is an
    /// empty outbox). Without a store the outbox lives in memory only.
    pub(crate) fn load(store: Option<Store>) -> anyhow::Result<Self> {
        let entries = match &store {
            Some(store) => match store
                .read_private_file(OUTBOX_NAME)
                .context("reading the outbox")?
            {
                Some(bytes) => serde_json::from_slice(&bytes).context("parsing outbox.json")?,
                None => VecDeque::new(),
            },
            None => VecDeque::new(),
        };
        let mut fallbacks: HashMap<String, Envelope> = match &store {
            Some(store) => match store
                .read_private_file(FALLBACK_NAME)
                .context("reading the outbox")?
            {
                Some(bytes) => {
                    serde_json::from_slice(&bytes).context("parsing outbox-fallback.json")?
                }
                None => HashMap::new(),
            },
            None => HashMap::new(),
        };
        fallbacks.retain(|id, _| entries.iter().any(|e: &Envelope| e.id == *id));
        Ok(Self {
            entries,
            fallbacks,
            store,
        })
    }

    #[cfg(test)]
    pub(crate) fn push(&mut self, envelope: Envelope) {
        self.push_with_fallback(envelope, None);
    }

    /// Queue `envelope`, and, when it is sealed to a mailbox address,
    /// the twin to send instead should the address be gone.
    pub(crate) fn push_with_fallback(&mut self, envelope: Envelope, fallback: Option<Envelope>) {
        if self.entries.iter().any(|e| e.id == envelope.id) {
            return;
        }
        if let Some(fallback) = fallback.filter(|f| f.id == envelope.id) {
            self.fallbacks.insert(envelope.id.clone(), fallback);
            self.persist_fallbacks();
        }
        self.entries.push_back(envelope);
        self.persist();
    }

    /// Forget the envelope with this id. Returns whether it was queued.
    pub(crate) fn remove(&mut self, id: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.id != id);
        let removed = self.entries.len() != before;
        if removed {
            self.persist();
        }
        if self.fallbacks.remove(id).is_some() {
            self.persist_fallbacks();
        }
        removed
    }

    /// The relay said the address envelope `id` was sealed to is gone:
    /// put its twin in its place, keeping its place in the queue. The
    /// address it was sealed to, and the twin to send now; `None` when
    /// it has no twin.
    pub(crate) fn fall_back(&mut self, id: &str) -> Option<(UserId, Envelope)> {
        let fallback = self.fallbacks.remove(id)?;
        self.persist_fallbacks();
        let entry = self.entries.iter_mut().find(|e| e.id == id)?;
        let address = entry.to;
        *entry = fallback.clone();
        self.persist();
        Some((address, fallback))
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Envelope> {
        self.entries.iter()
    }

    pub(crate) fn ids(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.id.clone()).collect()
    }

    fn persist(&self) {
        let Some(store) = &self.store else {
            return;
        };
        // Synced by the store's write: the outbox holds sealed envelopes
        // waiting to go, and a power loss must not leave the name pointing
        // at an empty file.
        let written = serde_json::to_vec(&self.entries)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| store.write_private_file(OUTBOX_NAME, &bytes));
        if let Err(e) = written {
            warn!("could not save the outbox: {e:#}");
        }
    }

    fn persist_fallbacks(&self) {
        let Some(store) = &self.store else {
            return;
        };
        let written = serde_json::to_vec(&self.fallbacks)
            .map_err(anyhow::Error::from)
            .and_then(|bytes| store.write_private_file(FALLBACK_NAME, &bytes));
        if let Err(e) = written {
            warn!("could not save the outbox: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use silver_protocol::{Content, Identity, seal};

    fn envelope(text: &str) -> Envelope {
        let (a, b) = (Identity::generate(), Identity::generate());
        seal(&a, &b.key_bundle(), Content::text(text), 0).unwrap()
    }

    #[test]
    fn outbox_round_trips_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (first, second) = (envelope("one"), envelope("two"));
        {
            let mut outbox = Outbox::load(Some(store.clone())).unwrap();
            outbox.push(first.clone());
            outbox.push(second.clone());
            outbox.push(first.clone()); // duplicate, ignored
            assert_eq!(outbox.ids(), vec![first.id.clone(), second.id.clone()]);
        }
        let mut outbox = Outbox::load(Some(store.clone())).unwrap();
        assert_eq!(
            outbox.iter().cloned().collect::<Vec<_>>(),
            vec![first.clone(), second.clone()]
        );
        assert!(outbox.remove(&first.id));
        assert!(!outbox.remove(&first.id));
        let outbox = Outbox::load(Some(store)).unwrap();
        assert_eq!(outbox.ids(), vec![second.id]);
    }

    #[test]
    fn a_twin_survives_a_restart_and_takes_its_envelopes_place() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (first, second) = (envelope("one"), envelope("two"));
        let mut addressed = envelope("three");
        addressed.to = Identity::generate().user_id();
        let mut twin = envelope("three, to the device");
        twin.id = addressed.id.clone();
        {
            let mut outbox = Outbox::load(Some(store.clone())).unwrap();
            outbox.push(first.clone());
            outbox.push_with_fallback(addressed.clone(), Some(twin.clone()));
            outbox.push(second.clone());
        }
        let mut outbox = Outbox::load(Some(store.clone())).unwrap();
        assert!(outbox.fall_back(&first.id).is_none());
        assert_eq!(
            outbox.fall_back(&addressed.id),
            Some((addressed.to, twin.clone()))
        );
        assert!(outbox.fall_back(&addressed.id).is_none(), "used once");
        assert_eq!(
            outbox.iter().cloned().collect::<Vec<_>>(),
            vec![first.clone(), twin.clone(), second.clone()]
        );
        let mut outbox = Outbox::load(Some(store.clone())).unwrap();
        assert_eq!(outbox.ids(), vec![first.id, twin.id.clone(), second.id]);
        // A twin whose envelope went is dropped with it.
        let mut other = envelope("four");
        let mut other_twin = envelope("four, to the device");
        other.to = Identity::generate().user_id();
        other_twin.id = other.id.clone();
        outbox.push_with_fallback(other.clone(), Some(other_twin));
        assert!(outbox.remove(&other.id));
        assert!(Outbox::load(Some(store)).unwrap().fallbacks.is_empty());
    }

    /// Through a protected store the file is under the data key and bound
    /// to a generation like every other, a store that is not unlocked
    /// reads none of it, and an older copy put back is refused rather
    /// than re-queued.
    #[test]
    fn a_protected_store_binds_the_outbox_and_refuses_an_older_copy() {
        crate::keystore::use_mock_store();
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        store.load_or_create_identity().unwrap();
        store.protect_with_keystore().unwrap();
        let env = envelope("secret");
        Outbox::load(Some(store.clone())).unwrap().push(env.clone());
        let path = dir.path().join(OUTBOX_NAME);
        let older = std::fs::read(&path).unwrap();
        assert!(older.starts_with(crate::vault::GENERATION_MAGIC));
        assert!(
            Outbox::load(Some(Store::open(dir.path()).unwrap())).is_err(),
            "a store that is not unlocked should read nothing"
        );
        let mut outbox = Outbox::load(Some(store.clone())).unwrap();
        assert_eq!(outbox.ids(), vec![env.id.clone()]);

        // The envelope went; its older self put back would send it again.
        assert!(outbox.remove(&env.id));
        std::fs::write(&path, &older).unwrap();
        let err = format!("{:#}", Outbox::load(Some(store)).unwrap_err());
        assert!(
            err.contains("not the version this directory last wrote"),
            "an older copy of the outbox was read: {err}"
        );
    }
}
