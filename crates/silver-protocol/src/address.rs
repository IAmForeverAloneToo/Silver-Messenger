//! Private mailbox addresses (`docs/PROTOCOL.md` section 7.6,
//! `docs/design/addresses.md`).
//!
//! A device gives each contact device a mailbox address of its own: a
//! random value that the relay stores mail under instead of the device's
//! id, so the relay's database no longer says who each message is for.
//! Only the device that made an address can read it: the relay holds the
//! public half of a fetch key next to it, and a connection that wants the
//! mail must sign the relay's challenge with the secret half.
//!
//! An address is written the way an id is, as a valid Ed25519 public key,
//! so it travels in an envelope's `to` and decodes wherever an id does. It
//! is the public key of a key pair drawn for the purpose and thrown away at
//! once: random, and owned by nobody. The fetch keys are derived from one
//! seed a device keeps ([`AddressSeed`]), so the device stores only the
//! seed and a table of which index belongs to which contact; the addresses
//! themselves are drawn, not derived, so learning one fetch key says
//! nothing about any other address.

use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use rand::CryptoRng;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::identity::{UserId, domain_tagged};
use crate::rng::OsRng;
use crate::wire::normalize_host;

/// HKDF `info` prefix a fetch key is derived under, followed by the
/// address's index as a big-endian 32-bit integer.
pub const FETCH_KEY_INFO: &[u8] = b"silver-messenger/v1/address-key";
/// Domain of the signature that subscribes a connection to an address.
pub const SUBSCRIBE_DOMAIN: &[u8] = b"silver-messenger/v1/address-subscribe";
/// Domain of the signature that deletes an address.
pub const DELETE_DOMAIN: &[u8] = b"silver-messenger/v1/address-delete";

/// A device's address seed: every fetch key it holds is derived from it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AddressSeed([u8; 32]);

impl AddressSeed {
    /// A fresh random seed.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::Rng::fill_bytes(&mut OsRng, &mut seed);
        Self(seed)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// The fetch key of the address with this index.
    pub fn fetch_key(&self, index: u32) -> FetchKey {
        let hk = Hkdf::<Sha256>::new(None, &self.0);
        let mut seed = [0u8; 32];
        hk.expand(&fetch_key_info(index), &mut seed)
            .expect("32 bytes is a valid HKDF-SHA256 output length");
        let key = FetchKey(SigningKey::from_bytes(&seed));
        seed.zeroize();
        key
    }
}

impl std::fmt::Debug for AddressSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AddressSeed(..)")
    }
}

/// The HKDF `info` for the fetch key with this index.
pub fn fetch_key_info(index: u32) -> Vec<u8> {
    let mut info = FETCH_KEY_INFO.to_vec();
    info.extend_from_slice(&index.to_be_bytes());
    info
}

/// The key that proves ownership of one address to the relay.
pub struct FetchKey(SigningKey);

impl FetchKey {
    /// The public half, which the relay keeps with the address.
    pub fn public(&self) -> UserId {
        UserId::from_bytes(self.0.verifying_key().to_bytes())
            .expect("a derived Ed25519 key is a valid id")
    }

    /// The signature that subscribes a connection to `address`: over the
    /// relay's host as the client reached it, the connection's challenge
    /// nonce, and the address.
    pub fn subscribe(&self, host: &str, nonce: &[u8; 32], address: &UserId) -> [u8; 64] {
        self.sign(SUBSCRIBE_DOMAIN, &proof_message(host, nonce, address))
    }

    /// The signature that deletes `address`, over the same three values.
    pub fn delete(&self, host: &str, nonce: &[u8; 32], address: &UserId) -> [u8; 64] {
        self.sign(DELETE_DOMAIN, &proof_message(host, nonce, address))
    }

    fn sign(&self, domain: &[u8], message: &[u8]) -> [u8; 64] {
        self.0.sign(&domain_tagged(domain, message)).to_bytes()
    }
}

/// What a subscribe or delete signature is over: the normalised host,
/// then the 32-byte nonce, then the 32-byte address. Both of the last two
/// have a fixed length, so nothing can be moved from one field to another.
pub fn proof_message(host: &str, nonce: &[u8; 32], address: &UserId) -> Vec<u8> {
    let mut message = normalize_host(host).into_bytes();
    message.extend_from_slice(nonce);
    message.extend_from_slice(address.as_bytes());
    message
}

/// Check a subscribe signature by `key` for `address`.
pub fn verify_subscribe(
    key: &UserId,
    host: &str,
    nonce: &[u8; 32],
    address: &UserId,
    signature: &[u8; 64],
) -> Result<(), crate::ProtocolError> {
    key.verify(
        SUBSCRIBE_DOMAIN,
        &proof_message(host, nonce, address),
        signature,
    )
}

/// Check a delete signature by `key` for `address`.
pub fn verify_delete(
    key: &UserId,
    host: &str,
    nonce: &[u8; 32],
    address: &UserId,
    signature: &[u8; 64],
) -> Result<(), crate::ProtocolError> {
    key.verify(
        DELETE_DOMAIN,
        &proof_message(host, nonce, address),
        signature,
    )
}

/// A new address: the public key of a key pair drawn here and dropped.
pub fn new_address() -> UserId {
    new_address_with(&mut OsRng)
}

/// [`new_address`] drawing its 32 bytes from `rng`; for the test vectors.
pub fn new_address_with<R: CryptoRng>(rng: &mut R) -> UserId {
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    let key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    UserId::from_bytes(key.verifying_key().to_bytes()).expect("an Ed25519 public key is a valid id")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_keys_are_stable_per_index_and_distinct_across_them() {
        let seed = AddressSeed::from_bytes([7; 32]);
        assert_eq!(seed.fetch_key(3).public(), seed.fetch_key(3).public());
        assert_ne!(seed.fetch_key(3).public(), seed.fetch_key(4).public());
        let other = AddressSeed::from_bytes([8; 32]);
        assert_ne!(seed.fetch_key(3).public(), other.fetch_key(3).public());
    }

    #[test]
    fn a_proof_holds_only_for_its_host_nonce_address_and_purpose() {
        let key = AddressSeed::generate().fetch_key(0);
        let address = new_address();
        let nonce = [1u8; 32];
        let sig = key.subscribe("Relay.Example:443", &nonce, &address);
        let public = key.public();
        assert!(verify_subscribe(&public, "relay.example", &nonce, &address, &sig).is_ok());
        assert!(verify_subscribe(&public, "other.example", &nonce, &address, &sig).is_err());
        assert!(verify_subscribe(&public, "relay.example", &[2; 32], &address, &sig).is_err());
        assert!(verify_subscribe(&public, "relay.example", &nonce, &new_address(), &sig).is_err());
        // A subscription is not a deletion.
        assert!(verify_delete(&public, "relay.example", &nonce, &address, &sig).is_err());
        let del = key.delete("relay.example", &nonce, &address);
        assert!(verify_delete(&public, "relay.example", &nonce, &address, &del).is_ok());
        // Another address's key proves nothing.
        let stranger = AddressSeed::generate().fetch_key(0).public();
        assert!(verify_subscribe(&stranger, "relay.example", &nonce, &address, &sig).is_err());
    }

    #[test]
    fn addresses_are_ids_and_never_repeat() {
        let a = new_address();
        let b = new_address();
        assert_ne!(a, b);
        assert!(UserId::from_bytes(*a.as_bytes()).is_ok());
    }
}
