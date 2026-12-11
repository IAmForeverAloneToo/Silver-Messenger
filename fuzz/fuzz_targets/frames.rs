//! WebSocket frames as the relay and the client parse them, the mailbox
//! address proofs the relay checks in them, and what a client reads out of
//! a pairing's frames (section 7.7): the messages, the other side's point
//! and its offer, and a typed code.

#![no_main]

use libfuzzer_sys::fuzz_target;
use silver_protocol::address::{AddressSeed, verify_delete, verify_subscribe};
use silver_protocol::pairing::{Code, Exchange, Offer, PairMessage, Role};
use silver_protocol::wire::{ClientFrame, ServerFrame};

/// What a client does with a message from the other side of a pairing.
fn pairing_message(data: &[u8]) {
    match PairMessage::decode(data) {
        Ok(PairMessage::Point(point)) => {
            let code = Code::new(1);
            let _ = Exchange::start(Role::Opener, &code, &[0; 16], "relay.example").finish(&point);
        }
        Ok(PairMessage::Offer(bytes)) => {
            let _ = serde_json::from_slice::<Offer>(&bytes);
        }
        Ok(PairMessage::Confirm(_)) | Err(_) => {}
    }
}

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
            ClientFrame::PairMsg { data } => pairing_message(data),
            _ => {}
        }
    }
    if let Ok(frame) = ServerFrame::decode(text) {
        let again = frame.encode();
        assert!(ServerFrame::decode(&again).is_ok());
        if let ServerFrame::PairData { data } = &frame {
            pairing_message(data);
        }
    }
    // A code as a person types it: parsed, and written back the same.
    if let Ok(code) = text.parse::<Code>() {
        assert_eq!(code.to_string().parse::<Code>().ok(), Some(code));
    }
});
