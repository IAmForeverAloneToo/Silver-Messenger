//! Words for people to write down or read out: the recovery words that
//! open a backup (`docs/design/onboarding.md`).
//!
//! The list is the 2,048-word English list of BIP-39 (MIT licence,
//! `words/english.txt`, SHA-256 `2f5eed53…24dbda`), chosen because its
//! words are common, have no near-duplicates, and differ in their first
//! four letters, so four letters of each are enough to type. Only the
//! list is borrowed: the words here are drawn uniformly and carry no
//! checksum, and they are not a BIP-39 mnemonic.

use std::sync::OnceLock;

use rand::Rng;

use crate::rng::OsRng;

/// How many words there are: each carries 11 bits.
pub const COUNT: usize = 2048;

/// Recovery words for a backup: 12 words, 132 bits.
pub const RECOVERY_WORDS: usize = 12;

const LIST: &str = include_str!("words/english.txt");

/// The word list, in order.
pub fn list() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        let words: Vec<&'static str> = LIST.lines().map(str::trim).collect();
        assert_eq!(words.len(), COUNT, "the word list has {COUNT} words");
        words
    })
}

/// `n` words drawn uniformly from the list, joined by single spaces.
pub fn random(n: usize) -> String {
    let words = list();
    (0..n)
        // 2048 is a power of two, so masking a uniform u32 is uniform.
        .map(|_| words[(OsRng.next_u32() as usize) & (COUNT - 1)])
        .collect::<Vec<_>>()
        .join(" ")
}

/// The word `typed` stands for: the word itself, or its first four or
/// more letters, which no two words share. Case is ignored.
pub fn complete(typed: &str) -> Option<&'static str> {
    let typed = typed.trim().to_ascii_lowercase();
    if typed.len() < 4 || !typed.bytes().all(|b| b.is_ascii_lowercase()) {
        return list().iter().copied().find(|w| *w == typed);
    }
    let mut matches = list().iter().copied().filter(|w| w.starts_with(&typed));
    let first = matches.next()?;
    // Four letters are unique by the list's design; a longer prefix of a
    // word is that word too.
    matches.next().is_none().then_some(first)
}

/// `text` as words of the list in their written form, single-spaced and
/// lower case, when every word in it is one (or the start of one) and
/// there are `n` of them; otherwise `None`.
pub fn normalize(text: &str, n: usize) -> Option<String> {
    let words: Vec<&str> = text
        .split(|c: char| c.is_whitespace() || c == '-' || c == ',')
        .filter(|w| !w.is_empty())
        .collect();
    if words.len() != n {
        return None;
    }
    let full: Option<Vec<&str>> = words.into_iter().map(complete).collect();
    full.map(|w| w.join(" "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn the_list_is_the_one_named() {
        let digest = Sha256::digest(LIST.as_bytes());
        assert_eq!(
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
        assert_eq!(list().len(), COUNT);
    }

    #[test]
    fn four_letters_name_every_word() {
        let mut seen = std::collections::HashSet::new();
        for word in list() {
            let prefix: String = word.chars().take(4).collect();
            assert!(seen.insert(prefix), "{word} shares its first four letters");
            assert_eq!(complete(word), Some(*word));
            assert_eq!(complete(&word.to_ascii_uppercase()), Some(*word));
        }
    }

    #[test]
    fn typed_words_come_back_in_their_written_form() {
        let words = random(RECOVERY_WORDS);
        assert_eq!(words.split(' ').count(), RECOVERY_WORDS);
        let shouty = words.to_ascii_uppercase().replace(' ', "  -  ");
        assert_eq!(
            normalize(&shouty, RECOVERY_WORDS).as_deref(),
            Some(words.as_str())
        );
        let short: Vec<String> = words
            .split(' ')
            .map(|w| w.chars().take(4).collect())
            .collect();
        assert_eq!(
            normalize(&short.join(" "), RECOVERY_WORDS).as_deref(),
            Some(words.as_str())
        );
        assert_eq!(normalize("abandon ability", RECOVERY_WORDS), None);
        assert_eq!(normalize(&"zzzz ".repeat(12), RECOVERY_WORDS), None);
        assert_ne!(random(RECOVERY_WORDS), random(RECOVERY_WORDS));
    }
}
