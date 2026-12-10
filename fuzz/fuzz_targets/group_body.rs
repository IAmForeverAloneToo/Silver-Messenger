//! Group bodies, the group extension, an application message's
//! plaintext and a group mailbox item as a member decodes them.

#![no_main]

use libfuzzer_sys::fuzz_target;
use silver_protocol::envelope::Body;
use silver_protocol::group::{
    GroupId, GroupPlaintext, SilverGroup, decode_seal_key, open_item, seal_item_with_nonce,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(Body::Group(body)) = Body::decode(data) {
        // What decoded passes the shape rules, and encodes again.
        assert!(body.validate().is_ok());
        assert!(Body::Group(body).encode().is_ok());
    }
    if let Ok(group) = SilverGroup::decode(data) {
        assert_eq!(group.encode().unwrap(), data);
    }
    let _ = GroupPlaintext::decode(data);
    let _ = decode_seal_key(data);
    // An item from the relay: whatever it holds, opening it under a key
    // that did not seal it fails without a panic, and one sealed under
    // the key opens to what was sealed.
    let key = [7u8; 32];
    let group = GroupId([1; 32]);
    assert!(open_item(&key, &group, 3, data).is_err());
    if let Ok(item) = seal_item_with_nonce(&key, &[2; 24], &group, 3, data) {
        assert_eq!(open_item(&key, &group, 3, &item).unwrap(), data);
    }
});
