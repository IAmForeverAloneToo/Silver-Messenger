//! Sealed envelopes as a recipient decodes and opens them, at its id and
//! at a mailbox address it made (section 7.6).

#![no_main]

use libfuzzer_sys::fuzz_target;
use silver_protocol::Identity;
use silver_protocol::envelope::{Envelope, open, open_bytes_at};
use silver_protocol::identity::IdentitySecrets;

fuzz_target!(|data: &[u8]| {
    let me = Identity::from_secrets(&IdentitySecrets {
        signing_seed: [7; 32],
        dh_secret: [8; 32],
        previous_dh: None,
    });
    if let Ok(envelope) = serde_json::from_slice::<Envelope>(data) {
        let _ = open(&me, &envelope);
        // As though whatever it is addressed to were an address of ours.
        let _ = open_bytes_at(&me, &envelope, |_| true);
    }
});
