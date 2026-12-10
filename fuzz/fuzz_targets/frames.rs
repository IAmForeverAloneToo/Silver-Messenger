//! WebSocket frames as the relay and the client parse them, and the
//! mailbox address proofs the relay checks in them.

#![no_main]

use libfuzzer_sys::fuzz_target;
use silver_protocol::address::{AddressSeed, verify_delete, verify_subscribe};
use silver_protocol::wire::{ClientFrame, ServerFrame};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(frame) = ClientFrame::decode(text) {
        let again = frame.encode();
        assert!(ClientFrame::decode(&again).is_ok());
        // What the relay does with the proofs in a frame (section 7.6),
        // against a fetch key of its own: whatever the host and the
        // signature, a check that answers, never a panic.
        let key = AddressSeed::from_bytes([3; 32]).fetch_key(0).public();
        let nonce = [9; 32];
        match &frame {
            ClientFrame::Subscribe { host, addrs } => {
                for proof in addrs {
                    let _ = verify_subscribe(&key, host, &nonce, &proof.addr, &proof.sig);
                }
            }
            ClientFrame::AddrDelete { host, addr, sig } => {
                let _ = verify_delete(&key, host, &nonce, addr, sig);
            }
            _ => {}
        }
    }
    if let Ok(frame) = ServerFrame::decode(text) {
        let again = frame.encode();
        assert!(ServerFrame::decode(&again).is_ok());
    }
});
