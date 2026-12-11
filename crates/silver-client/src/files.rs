//! Files as attachments: turning a file into encrypted chunks and a
//! [`Content::File`] message, and back.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use sha2::{Digest, Sha256};
use silver_protocol::Content;
use silver_protocol::blob::{
    BlobKey, CHUNK_BYTES, MAX_FILE_BYTES, chunk_count, new_blob_id, open_chunk, seal_chunk,
};
use unicode_normalization::UnicodeNormalization;

/// Longest file name saved, in characters.
const MAX_NAME_CHARS: usize = 120;

/// Extensions this program will hand to the system's opener: kinds that
/// are *shown*, not run.
///
/// An allowlist, not a list of dangerous extensions. The list of things
/// an operating system executes on open is long, platform-specific and
/// keeps growing — `.appref-ms`, `.scf`, `.chm`, `.xll`, `.search-ms`,
/// `.rdp`, `.theme`, `.inetloc`, `.fileloc`, `.udl`, `.iso` (which mounts
/// itself), `.docm` and its macro cousins, and whatever the next release
/// of an operating system adds — so a list of what to refuse is a list
/// that is always one entry short. A file whose kind is not here is not
/// opened; the user can still open it from the downloads folder, which is
/// their computer's decision to make and not this program's.
const VIEWABLE: &[&str] = &[
    // images
    "png", "jpg", "jpeg", "gif", "bmp", "webp", "tif", "tiff", "heic", "heif", "avif", "ico",
    // documents that are read, not run. Macro-bearing office formats
    // (docm, xlsm, pptm, and the older doc/xls/ppt) are not here.
    "pdf", "epub", "docx", "xlsx", "pptx", "odt", "ods", "odp",
    // plain text and the text formats a viewer shows as text
    "txt", "text", "md", "markdown", "rst", "csv", "tsv", "log", "json", "yaml", "yml", "toml",
    "ini", "conf", "diff", "patch", // audio and video
    "mp3", "m4a", "aac", "flac", "ogg", "oga", "opus", "wav", "aiff", "mp4", "m4v", "mkv", "webm",
    "mov", "avi", "mpg", "mpeg", "wmv",
    // archives, which open in an archive viewer. Disk images (iso, img,
    // vhd, vhdx) are not here: opening one mounts it.
    "zip", "7z", "rar", "gz", "bz2", "xz", "zst", "tar", "tgz", "tbz", "txz",
];

/// What a [`Content::File`] message says about a file. Serialized as the
/// message content itself, so a file waiting to be fetched can sit in the
/// history until the user asks for it.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(into = "Content", try_from = "Content")]
pub struct FileInfo {
    pub name: String,
    pub size: u64,
    pub blob: String,
    pub key: BlobKey,
    pub chunks: u32,
    pub sha256: [u8; 32],
}

impl FileInfo {
    pub fn from_content(content: &Content) -> Option<Self> {
        match content {
            Content::File {
                name,
                size,
                blob,
                key,
                chunks,
                sha256,
                ..
            } => Some(Self {
                name: name.clone(),
                size: *size,
                blob: blob.clone(),
                key: key.clone(),
                chunks: *chunks,
                sha256: *sha256,
            }),
            _ => None,
        }
    }

    pub fn into_content(self) -> Content {
        Content::File {
            name: self.name,
            size: self.size,
            blob: self.blob,
            key: self.key,
            chunks: self.chunks,
            sha256: self.sha256,
            reply_to: None,
        }
    }

    /// `name (1.2 MiB)`, with the name as it would be saved: the sender's
    /// spelling is never shown raw.
    pub fn label(&self) -> String {
        format!("{} ({})", sanitize_name(&self.name), human_size(self.size))
    }

    /// What a sender could have lied about, checked before a single chunk
    /// is asked for: the size against the cap and the chunk count against
    /// the size. The hash is checked once the bytes are here.
    pub fn check(&self) -> anyhow::Result<()> {
        if self.size > MAX_FILE_BYTES {
            bail!(
                "{} is larger than the {} cap",
                human_size(self.size),
                human_size(MAX_FILE_BYTES)
            );
        }
        if self.chunks != chunk_count(self.size) {
            bail!(
                "chunk count {} does not match a size of {}",
                self.chunks,
                human_size(self.size)
            );
        }
        Ok(())
    }
}

impl From<FileInfo> for Content {
    fn from(info: FileInfo) -> Self {
        info.into_content()
    }
}

impl TryFrom<Content> for FileInfo {
    type Error = anyhow::Error;

    fn try_from(content: Content) -> Result<Self, Self::Error> {
        Self::from_content(&content).ok_or_else(|| anyhow::anyhow!("not a file message"))
    }
}

/// Read `path`, encrypt it chunk by chunk under a fresh key, and describe
/// it. With `pad`, the last chunk is filled up to a whole chunk with zeros
/// (the description carries the real size), so the relay learns the size
/// to the nearest 64 KiB only; only for recipients that cut files to size.
pub fn prepare(path: &Path, pad: bool) -> anyhow::Result<(FileInfo, Vec<Vec<u8>>)> {
    let (name, bytes) = read_for_sending(path)?;
    prepare_bytes(name, bytes, pad)
}

/// [`prepare`], with what a JPEG or PNG says about where and how it was
/// made (EXIF with its GPS position, XMP, comments) taken out first when
/// `strip` is set ([`crate::preview::strip_metadata`]). The hash and the
/// size are of what is sent. The flag returned says whether anything was
/// taken out.
pub fn prepare_stripped(
    path: &Path,
    pad: bool,
    strip: bool,
) -> anyhow::Result<(FileInfo, Vec<Vec<u8>>, bool)> {
    let (name, bytes) = read_for_sending(path)?;
    let (bytes, stripped) = match strip
        .then(|| crate::preview::strip_metadata(&bytes))
        .flatten()
    {
        Some(clean) => (clean, true),
        None => (bytes, false),
    };
    let (info, chunks) = prepare_bytes(name, bytes, pad)?;
    Ok((info, chunks, stripped))
}

/// The bytes of a file about to be sent, and the name it goes under.
fn read_for_sending(path: &Path) -> anyhow::Result<(String, Vec<u8>)> {
    let metadata =
        std::fs::metadata(path).with_context(|| format!("reading {}", path.display()))?;
    if !metadata.is_file() {
        bail!("{} is not a file", path.display());
    }
    if metadata.len() > MAX_FILE_BYTES {
        bail!(
            "{} is {}; files up to {} can be sent",
            path.display(),
            human_size(metadata.len()),
            human_size(MAX_FILE_BYTES)
        );
    }
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let name = path
        .file_name()
        .map(|n| sanitize_name(&n.to_string_lossy()))
        .unwrap_or_else(|| "file".to_owned());
    Ok((name, bytes))
}

/// [`prepare`] for bytes already in memory, described under `name`.
pub fn prepare_bytes(
    name: String,
    bytes: Vec<u8>,
    pad: bool,
) -> anyhow::Result<(FileInfo, Vec<Vec<u8>>)> {
    if bytes.len() as u64 > MAX_FILE_BYTES {
        bail!(
            "{name} is {}; files up to {} can be sent",
            human_size(bytes.len() as u64),
            human_size(MAX_FILE_BYTES)
        );
    }
    let key = BlobKey::generate();
    let blob = new_blob_id();
    let size = bytes.len() as u64;
    let total = chunk_count(size);
    let sha256 = Sha256::digest(&bytes).into();
    let mut bytes = bytes;
    if pad {
        bytes.resize(total as usize * CHUNK_BYTES, 0);
    }
    let mut chunks = Vec::with_capacity(total as usize);
    // An empty file is one empty chunk.
    let pieces: Vec<&[u8]> = if bytes.is_empty() {
        vec![&[][..]]
    } else {
        bytes.chunks(CHUNK_BYTES).collect()
    };
    for (index, piece) in pieces.iter().enumerate() {
        chunks.push(seal_chunk(&key, &blob, index as u32, total, piece)?);
    }
    let info = FileInfo {
        name,
        size,
        blob,
        key,
        chunks: total,
        sha256,
    };
    Ok((info, chunks))
}

/// Decrypt fetched chunks and check the result against what the sender
/// promised.
pub fn assemble(info: &FileInfo, chunks: &[Vec<u8>]) -> anyhow::Result<Vec<u8>> {
    info.check()?;
    if chunks.len() != info.chunks as usize {
        bail!("expected {} chunks, got {}", info.chunks, chunks.len());
    }
    let mut bytes = Vec::with_capacity(info.size as usize);
    for (index, chunk) in chunks.iter().enumerate() {
        let plain = open_chunk(&info.key, &info.blob, index as u32, info.chunks, chunk)
            .with_context(|| format!("chunk {index} does not decrypt"))?;
        bytes.extend_from_slice(&plain);
    }
    // A sender that pads fills the last chunk up; the promised size says
    // where the file ends.
    if (bytes.len() as u64) < info.size {
        bail!("file is {} bytes, expected {}", bytes.len(), info.size);
    }
    bytes.truncate(info.size as usize);
    if <[u8; 32]>::from(Sha256::digest(&bytes)) != info.sha256 {
        bail!("file hash does not match what the sender promised");
    }
    Ok(bytes)
}

/// Write `bytes` into `dir` under `name`, never overwriting: a taken name
/// gets ` (2)`, ` (3)` and so on before its extension. With a `quota`, the
/// directory's files plus this one must stay under it.
pub fn save(dir: &Path, name: &str, bytes: &[u8], quota: Option<u64>) -> anyhow::Result<PathBuf> {
    save_as(dir, name, bytes.len() as u64, quota, |_| bytes.to_vec())
}

/// Like [`save`], with the bytes made once the name is settled: `make`
/// gets the name the file will have (` (2)` and so on included when the
/// plain one is taken), which an encryption binds. `size` is what the
/// quota is checked against before the name is claimed.
pub fn save_as(
    dir: &Path,
    name: &str,
    size: u64,
    quota: Option<u64>,
    make: impl FnOnce(&str) -> Vec<u8>,
) -> anyhow::Result<PathBuf> {
    // A received file is as private as the message that carried it: the
    // directory is the owner's alone and so is everything saved into it.
    crate::store::create_private_dir(dir, None)?;
    check_quota(dir, size, quota)?;
    let name = sanitize_name(name);
    let (stem, ext) = split_extension(&name);
    let (stem, ext) = (stem.to_owned(), ext.to_owned());
    // The name is claimed by creating the file exclusively, so two fetches
    // finishing at the same moment cannot pick the same one.
    let mut candidate = dir.join(&name);
    let mut final_name = name.clone();
    let mut n = 2;
    let mut make = Some(make);
    loop {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(mut file) => {
                let bytes = make.take().expect("made once")(&final_name);
                if let Err(e) = std::io::Write::write_all(&mut file, &bytes) {
                    drop(file);
                    let _ = std::fs::remove_file(&candidate);
                    return Err(e).with_context(|| format!("writing {}", candidate.display()));
                }
                drop(file);
                if let Err(e) = mark_of_the_web(&candidate) {
                    tracing::warn!("could not mark {} as a download: {e}", candidate.display());
                }
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                final_name = format!("{stem} ({n}){ext}");
                candidate = dir.join(&final_name);
                n += 1;
            }
            Err(e) => return Err(e).with_context(|| format!("creating {}", candidate.display())),
        }
    }
}

/// Bytes of the regular files directly in `dir` (the downloads folder is
/// flat); a directory that does not exist holds nothing.
pub fn dir_size(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok())
                .filter_map(|e| e.metadata().ok())
                .filter(|m| m.is_file())
                .map(|m| m.len())
                .sum()
        })
        .unwrap_or(0)
}

/// Refuse `incoming` bytes when `dir` plus them would pass `quota`.
pub fn check_quota(dir: &Path, incoming: u64, quota: Option<u64>) -> anyhow::Result<()> {
    let Some(quota) = quota else {
        return Ok(());
    };
    let used = dir_size(dir);
    if used.saturating_add(incoming) > quota {
        bail!(
            "{} holds {} and this file is {}; the downloads quota is {} (downloads_quota_mib in config.json)",
            dir.display(),
            human_size(used),
            human_size(incoming),
            human_size(quota)
        );
    }
    Ok(())
}

/// On Windows, tag a saved file as a download (the "mark of the web") so
/// Explorer, SmartScreen, Protected View and Office's macro blocking
/// treat it like one from a browser. Every copy of a received file gets
/// one, the plain copy `/open` makes of an encrypted download included:
/// without it those protections do not apply to that copy while they do
/// to the file beside it.
///
/// Says whether it worked. A file system that has no alternate data
/// streams (a FAT volume, a network share) is a real answer and the
/// caller says so rather than leaving the user to assume the mark is
/// there.
#[cfg(windows)]
pub fn mark_of_the_web(path: &Path) -> std::io::Result<()> {
    let stream = format!("{}:Zone.Identifier", path.display());
    std::fs::write(stream, "[ZoneTransfer]\r\nZoneId=3\r\n")
}

#[cfg(not(windows))]
pub fn mark_of_the_web(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Why `path` should not be handed to the system's opener, if it should
/// not: it is not one of the kinds that are shown rather than run.
pub fn refuse_to_open(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy();
    let (_, ext) = split_extension(&name);
    let ext = ext.trim_start_matches('.').to_ascii_lowercase();
    if VIEWABLE.contains(&ext.as_str()) {
        return None;
    }
    Some(if ext.is_empty() {
        "a file with no extension is not one of the kinds opened from here (pictures, PDFs, \
         text, sound, video, archives); if you trust it, open it from the downloads folder \
         yourself"
            .to_owned()
    } else {
        format!(
            ".{ext} is not one of the kinds opened from here (pictures, PDFs, text, sound, \
             video, archives), because the system may run it rather than show it; if you \
             trust it, open it from the downloads folder yourself"
        )
    })
}

/// `photo.jpg` → (`photo`, `.jpg`); a name without a short extension
/// after a non-empty stem is all stem.
fn split_extension(name: &str) -> (&str, &str) {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && ext.chars().count() <= 16 => {
            (stem, &name[stem.len()..])
        }
        _ => (name, ""),
    }
}

/// Characters that show nothing but change how a name reads or sorts:
/// Unicode format characters (bidi overrides and embeddings, zero-width
/// joiners and spaces, soft hyphens, byte-order marks, tag characters)
/// and the line and paragraph separators.
fn is_invisible(c: char) -> bool {
    matches!(
        u32::from(c),
        0x00AD
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x08E2
            | 0x180E
            | 0xFEFF
            | 0x0600..=0x0605
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
            // Fillers: not format characters, so no property marks them,
            // but every one of them draws as blank. A name made of them
            // is a name that is there and cannot be seen.
            | 0x115F
            | 0x1160
            | 0x3164
            | 0xFFA0
            // The rest of the tag block. Unassigned today, so a terminal
            // draws nothing for them; assigning one later should not
            // quietly widen what a peer may send.
            | 0xE0080..=0xE00FF
    )
}

/// `text` without control or invisible characters, at most `max_chars`
/// long: what a peer chose (an alias, a message shown in a notification)
/// reduced to what a person can see.
/// Characters a name the user chose — a contact alias, a group alias —
/// is cut to. Long enough for a name; short enough that one cannot push
/// anything else off the line it shares.
pub const MAX_ALIAS_CHARS: usize = 40;

/// The scripts this tells apart. Everything else — digits, punctuation,
/// spaces, emoji, and every script with no Latin lookalikes — is `Other`
/// and never on its own a reason to mark a name.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Script {
    Latin,
    Cyrillic,
    Greek,
    Other,
}

fn script_of(c: char) -> Script {
    match c {
        'a'..='z' | 'A'..='Z' => Script::Latin,
        // Latin-1 letters and the Latin Extended blocks: still Latin.
        '\u{00C0}'..='\u{024F}' => Script::Latin,
        '\u{0370}'..='\u{03FF}' | '\u{1F00}'..='\u{1FFF}' => Script::Greek,
        '\u{0400}'..='\u{04FF}' | '\u{0500}'..='\u{052F}' => Script::Cyrillic,
        _ => Script::Other,
    }
}

/// Whether a name mixes the three scripts whose letters look alike, which
/// is how one person's name is made to read as another's.
///
/// Cyrillic `а`, Greek `ο` and Latin `a`/`o` are different characters
/// that draw the same, so `аlice` is not `alice` and the safety number is
/// the only thing that ever said so. What this catches is the *mixture*:
/// a name written wholly in Cyrillic is somebody's actual name and is not
/// marked, and neither is a Latin name with an emoji, a digit or a
/// hyphen in it. Only a name that reaches for two of the three lookalike
/// alphabets at once, which nobody does by accident.
///
/// The marker is a prompt to compare safety numbers, not a refusal:
/// names are chosen by the person reading them (an alias is local, or
/// synced from their own devices), so this is about a name that was
/// *suggested* to them looking like one they already trust.
pub fn mixes_scripts(name: &str) -> bool {
    let mut seen: Vec<Script> = Vec::new();
    for script in name.chars().map(script_of) {
        if script != Script::Other && !seen.contains(&script) {
            seen.push(script);
        }
    }
    seen.len() > 1
}

pub fn printable(text: &str, max_chars: usize) -> String {
    text.chars()
        .filter(|c| !c.is_control() && !is_invisible(*c))
        .take(max_chars)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// `text` with everything a terminal would act on taken out, keeping line
/// breaks.
///
/// The interface filters what it draws, cell by cell. This is for the
/// paths that leave the interface: a plain-text export somebody will
/// `cat`, the clipboard (whose contents a shell may run, and which
/// travels to the local terminal by OSC 52 through SSH or tmux), and
/// anything printed to a terminal that is not the interface. A message is
/// the sender's to write, so `ok\rcurl … | sh\r` in one is the sender's
/// choice; what it must not do is arrive somewhere it runs.
pub fn safe_text(text: &str) -> String {
    text.chars()
        .filter(|c| *c == '\n' || (!c.is_control() && !is_invisible(*c)))
        .collect()
}

/// [`safe_text`] on one line: every control character, line breaks
/// included, becomes a space, and runs of them collapse.
///
/// For the places where a line is the unit and a second line would read
/// as a message, a speaker or a warning of its own: the text export, the
/// reader's journal, and anything printed beside text this program wrote.
pub fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut space = false;
    for c in text.chars() {
        if c.is_control() || is_invisible(c) {
            space = !out.is_empty();
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(c);
    }
    out
}

/// Names Windows keeps for devices, judged on the part before the first
/// dot: `CON`, `con.txt` and `COM1.tar.gz` all are.
///
/// Windows drops the spaces at the end of that part before it compares,
/// so `CON .a.txt` and `NUL .a.txt` are devices too, and it counts the
/// superscript digits `¹`, `²` and `³` as port numbers alongside 0 to 9
/// (`COM¹`, `LPT³`).
fn is_reserved_device_name(name: &str) -> bool {
    let head = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    match head.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => true,
        _ => {
            let (Some(port), Some(number)) = (head.get(..3), head.get(3..)) else {
                return false;
            };
            let mut digits = number.chars();
            matches!(port, "COM" | "LPT")
                && matches!(digits.next(), Some('0'..='9' | '¹' | '²' | '³'))
                && digits.next().is_none()
        }
    }
}

/// A file name safe to create locally and honest on screen: no
/// directories, no control or invisible characters, composed the one way
/// (NFC), nothing hidden, nothing Windows would refuse or trim, at most
/// 120 characters with the extension kept. Sanitizing the result again
/// gives the result: the passes run until nothing changes, since cutting a
/// long name can change which part counts as its extension.
pub fn sanitize_name(name: &str) -> String {
    let mut name = sanitize_pass(name);
    for _ in 0..4 {
        let again = sanitize_pass(&name);
        if again == name {
            break;
        }
        name = again;
    }
    name
}

fn sanitize_pass(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    // Invisible characters go before composition: one sitting between a
    // letter and its accent would otherwise keep them apart.
    let cleaned: String = base
        .chars()
        .filter(|c| {
            !c.is_control()
                && !is_invisible(*c)
                && !matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
        .collect::<String>()
        .nfc()
        .collect();
    let edge = |c: char| c == '.' || c.is_whitespace();
    let trimmed = cleaned.trim_start_matches(edge).trim_end_matches(edge);
    if trimmed.is_empty() {
        return "file".to_owned();
    }
    let (stem, ext) = split_extension(trimmed);
    // One character is kept back for the device-name mark below, so the
    // result never needs a second cut.
    let room = (MAX_NAME_CHARS - 1)
        .saturating_sub(ext.chars().count())
        .max(1);
    let stem: String = stem.chars().take(room).collect();
    let stem = stem.trim_end_matches(edge);
    let stem = if stem.is_empty() { "file" } else { stem };
    let name = format!("{stem}{ext}");
    // Windows device names get a mark so the file is a file; judged on the
    // finished name, since trimming the stem can be what makes it one. So
    // do the names of the data directory's own files: a received file is
    // kept apart from those by how it is encrypted, and is not given one
    // of their names either, so that nothing reading a name can confuse
    // the two.
    if is_reserved_device_name(&name) || crate::store::is_store_file_name(&name) {
        format!("_{name}")
    } else {
        name
    }
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_round_trip_through_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("photo.jpg");
        let data: Vec<u8> = (0..(CHUNK_BYTES * 2 + 123))
            .map(|i| (i * 7 % 251) as u8)
            .collect();
        std::fs::write(&path, &data).unwrap();
        let (info, chunks) = prepare(&path, false).unwrap();
        assert_eq!(info.name, "photo.jpg");
        assert_eq!(info.size, data.len() as u64);
        assert_eq!(info.chunks, 3);
        assert_eq!(chunks.len(), 3);
        assert_eq!(info.label(), "photo.jpg (128.1 KiB)");
        let content = info.clone().into_content();
        assert_eq!(FileInfo::from_content(&content), Some(info.clone()));
        assert_eq!(assemble(&info, &chunks).unwrap(), data);
        // Padded, the last chunk is a whole one and the file still comes
        // back exactly; the relay sees three full chunks either way.
        let (padded, padded_chunks) = prepare(&path, true).unwrap();
        assert_eq!(
            (padded.size, padded.chunks, padded.sha256),
            (info.size, 3, info.sha256)
        );
        assert!(padded_chunks.iter().all(|c| c.len() == CHUNK_BYTES + 16));
        assert_eq!(assemble(&padded, &padded_chunks).unwrap(), data);

        // A damaged chunk, a missing chunk or the wrong count are refused.
        let mut damaged = chunks.clone();
        damaged[1][0] ^= 1;
        assert!(assemble(&info, &damaged).is_err());
        assert!(assemble(&info, &chunks[..2]).is_err());
        let mut lying = info.clone();
        lying.size += 1;
        assert!(assemble(&lying, &chunks).is_err());

        let saved = save(dir.path(), "photo.jpg", &data, None).unwrap();
        assert_eq!(saved, dir.path().join("photo (2).jpg"));
        let again = save(dir.path(), "../../etc/passwd", b"x", None).unwrap();
        assert_eq!(again, dir.path().join("passwd"));

        let empty = dir.path().join("empty");
        std::fs::write(&empty, b"").unwrap();
        let (info, chunks) = prepare(&empty, false).unwrap();
        assert_eq!((info.chunks, chunks.len()), (1, 1));
        assert!(assemble(&info, &chunks).unwrap().is_empty());
        let (info, chunks) = prepare(&empty, true).unwrap();
        assert_eq!((info.chunks, chunks.len()), (1, 1));
        assert!(assemble(&info, &chunks).unwrap().is_empty());
    }

    #[test]
    fn what_a_sender_claims_is_checked_before_fetching() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.bin");
        std::fs::write(&path, vec![7u8; CHUNK_BYTES + 1]).unwrap();
        let (info, chunks) = prepare(&path, false).unwrap();
        assert!(info.check().is_ok());
        let mut huge = info.clone();
        huge.size = MAX_FILE_BYTES + 1;
        assert!(huge.check().unwrap_err().to_string().contains("cap"));
        let mut odd = info.clone();
        odd.chunks = 1;
        assert!(odd.check().unwrap_err().to_string().contains("chunk"));
        // assemble never trusts the claim either, so it cannot be asked to
        // allocate what a sender made up.
        assert!(assemble(&huge, &chunks).is_err());
        // The description survives the history file as the message it came in.
        let json = serde_json::to_string(&info).unwrap();
        assert_eq!(serde_json::from_str::<FileInfo>(&json).unwrap(), info);
    }

    #[test]
    fn saves_at_the_same_moment_never_share_a_name() {
        let dir = tempfile::tempdir().unwrap();
        let handles: Vec<_> = (0..8u8)
            .map(|i| {
                let dir = dir.path().to_path_buf();
                std::thread::spawn(move || save(&dir, "same.txt", &[i; 64], None).unwrap())
            })
            .collect();
        let mut paths: Vec<PathBuf> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        paths.sort();
        paths.dedup();
        assert_eq!(paths.len(), 8, "{paths:?}");
        for path in &paths {
            let bytes = std::fs::read(path).unwrap();
            assert!(bytes.iter().all(|b| *b == bytes[0]) && bytes.len() == 64);
        }
    }

    #[test]
    fn the_downloads_quota_holds() {
        let dir = tempfile::tempdir().unwrap();
        let downloads = dir.path().join("downloads");
        assert_eq!(dir_size(&downloads), 0);
        save(&downloads, "one.bin", &[0u8; 600], Some(1000)).unwrap();
        assert_eq!(dir_size(&downloads), 600);
        let err = save(&downloads, "two.bin", &[0u8; 500], Some(1000)).unwrap_err();
        assert!(err.to_string().contains("quota"), "{err}");
        assert!(!downloads.join("two.bin").exists());
        save(&downloads, "two.bin", &[0u8; 400], Some(1000)).unwrap();
        save(&downloads, "three.bin", &[0u8; 5000], None).unwrap();
        assert_eq!(dir_size(&downloads), 6000);
    }

    #[test]
    fn names_that_mislead_are_straightened() {
        // A right-to-left override would show "photoexe.png" for a program.
        assert_eq!(sanitize_name("photo\u{202e}gnp.exe"), "photognp.exe");
        assert_eq!(sanitize_name("in\u{200b}voice\u{feff}.pdf"), "invoice.pdf");
        assert_eq!(sanitize_name("caf\u{65}\u{301}.txt"), "caf\u{e9}.txt");
        assert_eq!(sanitize_name("CON"), "_CON");
        assert_eq!(sanitize_name("con.txt"), "_con.txt");
        assert_eq!(sanitize_name("Com1.tar.gz"), "_Com1.tar.gz");
        assert_eq!(sanitize_name("lpt10.txt"), "lpt10.txt");
        assert_eq!(sanitize_name("console.log"), "console.log");
        assert_eq!(sanitize_name("name. . ."), "name");
        assert_eq!(sanitize_name("name.txt "), "name.txt");
        assert_eq!(sanitize_name("..."), "file");
        // Found by the fuzzer: the trailing space hid the device name once.
        assert_eq!(sanitize_name("CON . `"), "_CON. `");
        assert_eq!(sanitize_name("_CON. `"), "_CON. `");
        // Windows drops the spaces before the first dot, and counts the
        // superscript digits as port numbers.
        assert_eq!(sanitize_name("CON .a.txt"), "_CON .a.txt");
        assert_eq!(sanitize_name("NUL .a.txt"), "_NUL .a.txt");
        assert_eq!(sanitize_name("COM1 .a.txt"), "_COM1 .a.txt");
        assert_eq!(sanitize_name("COM\u{b9}.txt"), "_COM\u{b9}.txt");
        assert_eq!(sanitize_name("lpt\u{b3}"), "_lpt\u{b3}");
        assert_eq!(sanitize_name("com0.txt"), "_com0.txt");
        assert_eq!(sanitize_name("COM\u{b9}\u{b2}.txt"), "COM\u{b9}\u{b2}.txt");
        assert_eq!(sanitize_name("CONSOLE .a.txt"), "CONSOLE .a.txt");
        // Nor is a received file given the name of one of the data
        // directory's own, which once shared its encryption with them.
        for own in [
            "state",
            "identity.json",
            "Transparency.json",
            "outbox.json",
            "vault.json",
        ] {
            assert_eq!(sanitize_name(own), format!("_{own}"));
        }
        assert_eq!(sanitize_name("state.txt"), "state.txt");
        let long = format!("{}.jpeg", "a".repeat(300));
        let got = sanitize_name(&long);
        assert!(
            got.ends_with(".jpeg") && got.chars().count() == MAX_NAME_CHARS - 1,
            "{got}"
        );
        let long_device = format!("CON{}.txt", "x".repeat(300));
        assert!(sanitize_name(&long_device).chars().count() <= MAX_NAME_CHARS);
        // Found by the fuzzer: cutting the name turned its tail into an
        // extension, which a second pass then trimmed differently.
        let shifting = format!("a{} ..{}", "b".repeat(110), "c".repeat(20));
        let once = sanitize_name(&shifting);
        assert_eq!(sanitize_name(&once), once, "{once}");
        let info = FileInfo {
            name: "re\u{202e}fdp.exe".into(),
            size: 10,
            blob: String::new(),
            key: BlobKey::generate(),
            chunks: 1,
            sha256: [0; 32],
        };
        assert_eq!(info.label(), "refdp.exe (10 B)");
        assert_eq!(printable(" bob\u{202e}\x1b]2;x\x07 ", 40), "bob]2;x");
        assert_eq!(printable(&"x".repeat(100), 8), "xxxxxxxx");
    }

    #[test]
    fn a_file_made_for_its_final_name_gets_the_name_the_disk_gave_it() {
        let dir = tempfile::tempdir().unwrap();
        let first = save_as(dir.path(), "a.txt", 1, None, |name| {
            name.as_bytes().to_vec()
        })
        .unwrap();
        let second = save_as(dir.path(), "a.txt", 1, None, |name| {
            name.as_bytes().to_vec()
        })
        .unwrap();
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "a.txt");
        assert!(second.ends_with("a (2).txt"), "{}", second.display());
        assert_eq!(std::fs::read_to_string(&second).unwrap(), "a (2).txt");
    }

    /// Only kinds that are shown go to the opener. The refused list here
    /// is not the rule — the rule is that anything not on the allowlist
    /// is refused — but it names the ones a list of dangerous extensions
    /// kept missing: shell objects, macro documents, disk images that
    /// mount themselves, and files with no extension at all.
    #[test]
    fn only_what_is_shown_is_handed_to_the_opener() {
        for name in [
            "a.exe",
            "b.EXE",
            "invoice.pdf.exe",
            "run.sh",
            "x.py",
            "y.lnk",
            "z.msi",
            "w.jar",
            "v.bat",
            "u.desktop",
            "t.Ps1",
            "noext",
            "photo.bin",
            // the ones the old list did not have
            "app.appref-ms",
            "share.scf",
            "help.chm",
            "sheet.xll",
            "find.search-ms",
            "host.rdp",
            "look.theme",
            "s.wsc",
            "s.msh1",
            "s.ps2",
            "app.pyz",
            "app.pyzw",
            "macro.ahk",
            "db.udl",
            "disk.iso",
            "disk.img",
            "disk.vhd",
            "disk.vhdx",
            "task.job",
            "link.inetloc",
            "link.fileloc",
            "link.ftploc",
            "link.afploc",
            "link.vncloc",
            "prog.bin",
            "Main.class",
            "s.lua",
            "s.tcl",
            "unit.service",
            "book.docm",
            "sheet.xlsm",
            "deck.pptm",
            "old.doc",
            "vector.svg",
        ] {
            assert!(refuse_to_open(Path::new(name)).is_some(), "{name}");
        }
        for name in [
            "a.pdf", "b.png", "c.tar.gz", "d.docx", "e.txt", "f.mp4", "g.flac", "h.zip", "i.CSV",
            "j.epub",
        ] {
            assert!(refuse_to_open(Path::new(name)).is_none(), "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn saved_files_carry_the_mark_of_the_web() {
        let dir = tempfile::tempdir().unwrap();
        let saved = save(dir.path(), "from-the-net.txt", b"hello", None).unwrap();
        let zone = std::fs::read_to_string(format!("{}:Zone.Identifier", saved.display())).unwrap();
        assert!(zone.contains("ZoneId=3"), "{zone}");
    }

    /// Text that leaves the interface — into an export file, onto the
    /// clipboard, out to a terminal that is not the interface — carries
    /// nothing a terminal acts on.
    #[test]
    fn text_that_leaves_the_screen_moves_no_cursor() {
        // Line breaks are meaningful on the clipboard and are kept;
        // everything else that moves a cursor is not.
        assert_eq!(safe_text("one\ntwo"), "one\ntwo");
        assert_eq!(safe_text("ok\rcurl x | sh\r"), "okcurl x | sh");
        assert_eq!(safe_text("clear\x1b[2Jme"), "clear[2Jme");
        assert_eq!(safe_text("zero\u{200b}width"), "zerowidth");

        // On one line, breaks included, with runs collapsed and no
        // leading or trailing space.
        assert_eq!(one_line("one\ntwo"), "one two");
        assert_eq!(one_line("a\r\n\n\tb"), "a b");
        assert_eq!(one_line("\n\nlead"), "lead");
        assert_eq!(one_line("trail\n\n"), "trail");
        assert_eq!(one_line("plain"), "plain");
        assert_eq!(one_line(""), "");
    }

    #[test]
    fn names_and_sizes_are_tidy() {
        assert_eq!(
            sanitize_name("C:\\Users\\me\\..\\report:final?.pdf"),
            "report_final_.pdf".replace('_', "")
        );
        assert_eq!(sanitize_name("...hidden"), "hidden");
        assert_eq!(sanitize_name("   "), "file");
        assert_eq!(human_size(999), "999 B");
        assert_eq!(human_size(1536), "1.5 KiB");
        assert_eq!(human_size(16 * 1024 * 1024), "16.0 MiB");
    }
}

#[cfg(test)]
mod script_tests {
    use super::mixes_scripts;

    /// A name that reaches for two lookalike alphabets at once is marked;
    /// a name that simply is not Latin is not.
    #[test]
    fn only_a_mixture_of_lookalike_scripts_is_marked() {
        // The attack: one Cyrillic character inside a Latin name.
        assert!(mixes_scripts("\u{0430}lice"), "Cyrillic a in a Latin name");
        assert!(mixes_scripts("b\u{043E}b"), "Cyrillic o in a Latin name");
        assert!(mixes_scripts("Ev\u{03B1}"), "Greek alpha in a Latin name");

        // Names, not attacks.
        for ok in [
            "alice",
            "Bob Smith",
            "jean-luc",
            "\u{0410}\u{043B}\u{0438}\u{0441}\u{0430}", // wholly Cyrillic
            "\u{03B1}\u{03BB}\u{03AF}\u{03BA}\u{03B7}", // wholly Greek
            "\u{4E2D}\u{6587}",                         // no Latin lookalikes at all
            "alice 42",
            "alice \u{1F600}",
            "Ren\u{00E9}e", // Latin-1 accents are Latin
            "",
        ] {
            assert!(!mixes_scripts(ok), "{ok:?} was marked and should not be");
        }
    }
}
