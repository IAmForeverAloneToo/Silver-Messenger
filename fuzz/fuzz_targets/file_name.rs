//! File names as a sender chose them, and what is made of them; and the
//! same bytes as a received file's content, which a preview reads
//! (docs/design/previews.md): its kind, its first lines, its picture, and
//! a picture's details taken out before sending.

#![no_main]

use libfuzzer_sys::fuzz_target;
use silver_client::files::{printable, refuse_to_open, sanitize_name};
use silver_client::preview::{details, picture, sniff, strip_metadata};

fuzz_target!(|data: &[u8]| {
    let text = String::from_utf8_lossy(data);
    let name = sanitize_name(&text);
    assert!(!name.is_empty());
    assert!(name.chars().count() <= 120, "{name:?}");
    assert!(!name.contains(['/', '\\']), "{name:?}");
    assert!(!name.chars().any(|c| c.is_control()), "{name:?}");
    assert!(!name.starts_with('.'), "{name:?}");
    assert!(!name.ends_with(['.', ' ']), "{name:?}");
    assert_eq!(sanitize_name(&name), name, "sanitizing is not idempotent");
    let _ = refuse_to_open(std::path::Path::new(&name));
    let shown = printable(&text, 40);
    assert!(shown.chars().count() <= 40);
    assert!(!shown.chars().any(|c| c.is_control()));

    // The bytes as a file's content. A decoder that panics is a crash
    // here: libfuzzer's hook aborts before the preview's own guard could
    // turn it into an error, which is what the fuzzing is for.
    let seen = details(&name, data);
    for line in &seen.snippet {
        assert!(!line.chars().any(|c| c.is_control()), "{line:?}");
    }
    if let Ok(p) = picture(data, 16, 16) {
        assert!(p.width >= 1 && p.width <= 16 && p.height >= 1 && p.height <= 16);
        assert_eq!(p.rgba.len(), (p.width * p.height * 4) as usize);
    }
    if let Some(clean) = strip_metadata(data) {
        assert_eq!(sniff(&clean), sniff(data));
        assert_eq!(strip_metadata(&clean), None, "stripping is not idempotent");
    }
});
