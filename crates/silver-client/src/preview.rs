//! What a received file is, and a small picture of it
//! (docs/design/previews.md).
//!
//! Everything here reads bytes somebody else chose. The kind of a file is
//! told from its first bytes, never from its name, which is the sender's
//! to write; a picture is decoded only after its size has been read from
//! its header and found within [`MAX_SIDE`] and [`MAX_DECODE_BYTES`], so
//! a small file that claims to be an enormous picture is refused before a
//! pixel is allocated. The decoders are pure Rust, run without their
//! SIMD paths, and are called inside `catch_unwind`, so a decoder bug on a
//! hostile file costs that file's preview and nothing else.
//!
//! [`strip_metadata`] is the sending half: it takes the location, camera
//! and comment data out of a JPEG or PNG before it is sent.

use std::fmt;
use std::io::Cursor;
use std::num::NonZeroU64;

/// Longest side of a picture this module decodes, in pixels.
pub const MAX_SIDE: u32 = 8192;

/// Most a decoded picture may take in memory, in bytes (four per pixel):
/// 64 MiB, a 16-megapixel photo.
pub const MAX_DECODE_BYTES: usize = 64 * 1024 * 1024;

/// How many lines of a text file a preview shows.
pub const SNIPPET_LINES: usize = 3;

/// Characters kept of each of those lines.
const SNIPPET_CHARS: usize = 200;

/// How much of a file is looked at to call it text.
const TEXT_PROBE: usize = 4096;

/// What a file is, from its first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Png,
    Jpeg,
    Gif,
    Webp,
    Bmp,
    Tiff,
    Heic,
    Avif,
    Pdf,
    Zip,
    Gzip,
    SevenZip,
    Rar,
    Xz,
    Zstd,
    Bzip2,
    Audio,
    Video,
    /// A program for this platform or another: what it is for.
    Program(&'static str),
    /// A file that starts with `#!`.
    Script,
    Text,
    Unknown,
}

/// The families [`Kind`]s fall into, for telling a name from its content.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    Picture,
    Document,
    Archive,
    Audio,
    Video,
    Program,
    Text,
    Unknown,
}

impl Kind {
    /// The kind as a reader would say it: `PNG picture`.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Png => "PNG picture",
            Kind::Jpeg => "JPEG picture",
            Kind::Gif => "GIF picture",
            Kind::Webp => "WebP picture",
            Kind::Bmp => "BMP picture",
            Kind::Tiff => "TIFF picture",
            Kind::Heic => "HEIC picture",
            Kind::Avif => "AVIF picture",
            Kind::Pdf => "PDF document",
            Kind::Zip => "zip archive",
            Kind::Gzip => "gzip archive",
            Kind::SevenZip => "7-Zip archive",
            Kind::Rar => "RAR archive",
            Kind::Xz => "xz archive",
            Kind::Zstd => "zstd archive",
            Kind::Bzip2 => "bzip2 archive",
            Kind::Audio => "audio",
            Kind::Video => "video",
            Kind::Program(what) => what,
            Kind::Script => "script",
            Kind::Text => "text",
            Kind::Unknown => "file of unknown kind",
        }
    }

    /// One this module can draw a picture of.
    pub fn is_drawable(self) -> bool {
        matches!(self, Kind::Png | Kind::Jpeg | Kind::Gif | Kind::Webp)
    }

    fn family(self) -> Family {
        match self {
            Kind::Png
            | Kind::Jpeg
            | Kind::Gif
            | Kind::Webp
            | Kind::Bmp
            | Kind::Tiff
            | Kind::Heic
            | Kind::Avif => Family::Picture,
            Kind::Pdf => Family::Document,
            Kind::Zip
            | Kind::Gzip
            | Kind::SevenZip
            | Kind::Rar
            | Kind::Xz
            | Kind::Zstd
            | Kind::Bzip2 => Family::Archive,
            Kind::Audio => Family::Audio,
            Kind::Video => Family::Video,
            Kind::Program(_) | Kind::Script => Family::Program,
            Kind::Text => Family::Text,
            Kind::Unknown => Family::Unknown,
        }
    }
}

/// The kind of a file from its first bytes. Only the start is read, so
/// this is cheap on anything.
pub fn sniff(bytes: &[u8]) -> Kind {
    let starts = |magic: &[u8]| bytes.starts_with(magic);
    let at = |offset: usize, magic: &[u8]| {
        bytes
            .get(offset..offset + magic.len())
            .is_some_and(|b| b == magic)
    };
    if starts(b"\x89PNG\r\n\x1a\n") {
        Kind::Png
    } else if starts(&[0xff, 0xd8, 0xff]) {
        Kind::Jpeg
    } else if starts(b"GIF87a") || starts(b"GIF89a") {
        Kind::Gif
    } else if starts(b"RIFF") && at(8, b"WEBP") {
        Kind::Webp
    } else if starts(b"RIFF") && (at(8, b"WAVE") || at(8, b"AIFF")) {
        Kind::Audio
    } else if starts(b"RIFF") && at(8, b"AVI ") {
        Kind::Video
    } else if starts(b"BM") && bytes.len() >= 26 && at(6, &[0, 0, 0, 0]) {
        Kind::Bmp
    } else if starts(b"II*\0") || starts(b"MM\0*") {
        Kind::Tiff
    } else if at(4, b"ftyp") {
        match bytes.get(8..12) {
            Some(b"heic" | b"heix" | b"heim" | b"heis" | b"mif1" | b"msf1") => Kind::Heic,
            Some(b"avif" | b"avis") => Kind::Avif,
            Some(b"M4A " | b"M4B ") => Kind::Audio,
            _ => Kind::Video,
        }
    } else if starts(b"%PDF-") {
        Kind::Pdf
    } else if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") {
        Kind::Zip
    } else if starts(&[0x1f, 0x8b]) {
        Kind::Gzip
    } else if starts(b"7z\xbc\xaf\x27\x1c") {
        Kind::SevenZip
    } else if starts(b"Rar!\x1a\x07") {
        Kind::Rar
    } else if starts(b"\xfd7zXZ\0") {
        Kind::Xz
    } else if starts(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Kind::Zstd
    } else if starts(b"BZh") {
        Kind::Bzip2
    } else if starts(b"OggS") || starts(b"fLaC") || starts(b"ID3") || starts(b"FORM") {
        Kind::Audio
    } else if starts(&[0x1a, 0x45, 0xdf, 0xa3]) {
        Kind::Video
    } else if starts(b"\x7fELF") {
        Kind::Program("Linux program")
    } else if starts(b"MZ") {
        Kind::Program("Windows program")
    } else if starts(&[0xcf, 0xfa, 0xed, 0xfe])
        || starts(&[0xce, 0xfa, 0xed, 0xfe])
        || starts(&[0xfe, 0xed, 0xfa, 0xcf])
        || starts(&[0xfe, 0xed, 0xfa, 0xce])
    {
        Kind::Program("macOS program")
    } else if starts(&[0xca, 0xfe, 0xba, 0xbe]) {
        Kind::Program("macOS or Java program")
    } else if starts(b"#!") {
        Kind::Script
    } else if looks_like_text(bytes) {
        Kind::Text
    } else {
        Kind::Unknown
    }
}

/// UTF-8 (a byte-order mark allowed) without NUL bytes, and with no more
/// control characters than a text file has.
fn looks_like_text(bytes: &[u8]) -> bool {
    let probe = &bytes[..bytes.len().min(TEXT_PROBE)];
    let probe = probe.strip_prefix(b"\xef\xbb\xbf").unwrap_or(probe);
    // A probe that stops inside a character is cut back to the last whole
    // one.
    let text = match std::str::from_utf8(probe) {
        Ok(text) => text,
        Err(e) if e.error_len().is_none() => {
            std::str::from_utf8(&probe[..e.valid_up_to()]).unwrap_or_default()
        }
        Err(_) => return false,
    };
    let controls = text
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t' | '\x0c'))
        .count();
    !text.contains('\0') && controls * 20 <= text.chars().count()
}

/// The extensions a name can have for each family, as far as a
/// difference between name and content is worth saying.
fn family_of_extension(ext: &str) -> Option<Family> {
    Some(match ext {
        "png" | "jpg" | "jpeg" | "jfif" | "gif" | "webp" | "bmp" | "tif" | "tiff" | "heic"
        | "heif" | "avif" => Family::Picture,
        "pdf" => Family::Document,
        "txt" | "text" | "md" | "markdown" | "csv" | "tsv" | "log" | "json" | "yaml" | "yml"
        | "toml" => Family::Text,
        "mp3" | "m4a" | "aac" | "flac" | "ogg" | "oga" | "opus" | "wav" | "aiff" => Family::Audio,
        "mp4" | "m4v" | "mkv" | "webm" | "mov" | "avi" => Family::Video,
        _ => return None,
    })
}

/// What a received file turned out to be, for the line under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Details {
    pub kind: Kind,
    /// Width and height in pixels, for a picture whose header says.
    pub size: Option<(u32, u32)>,
    /// The first lines of a text file, cleaned of anything a terminal
    /// would act on.
    pub snippet: Vec<String>,
    /// Where the name and the content disagree in a way that matters.
    pub warning: Option<String>,
}

impl Details {
    /// `PNG picture, 1024 × 768`.
    pub fn summary(&self) -> String {
        match self.size {
            Some((w, h)) => format!("{}, {w} × {h}", self.kind.label()),
            None => self.kind.label().to_owned(),
        }
    }
}

/// Look at a received file: its kind, its size if it is a picture, its
/// first lines if it is text, and whether its name misleads.
pub fn details(name: &str, bytes: &[u8]) -> Details {
    let kind = sniff(bytes);
    let size = if kind.is_drawable() {
        guarded(|| header_size(kind, bytes)).ok()
    } else {
        None
    };
    let snippet = if kind == Kind::Text {
        snippet(bytes)
    } else {
        Vec::new()
    };
    Details {
        kind,
        size,
        snippet,
        warning: warning(name, kind),
    }
}

fn extension(name: &str) -> String {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() && ext.len() <= 8 => {
            ext.to_ascii_lowercase()
        }
        _ => String::new(),
    }
}

/// A name that says one thing about a file whose bytes say another.
fn warning(name: &str, kind: Kind) -> Option<String> {
    let ext = extension(name);
    let named = family_of_extension(&ext)?;
    let is = kind.family();
    if is == named {
        return None;
    }
    // Text is the fallback for anything readable; a .csv that is text, or
    // a .json that is, is what its name says, and so is an empty file.
    if is == Family::Text && named == Family::Text {
        return None;
    }
    if is == Family::Program {
        return Some(format!(
            "named .{ext}, but it is a {}: do not run it",
            kind.label()
        ));
    }
    if named == Family::Picture && is != Family::Picture {
        return Some(format!(
            "named .{ext}, but it is not a picture ({})",
            kind.label()
        ));
    }
    None
}

fn snippet(bytes: &[u8]) -> Vec<String> {
    let probe = &bytes[..bytes.len().min(TEXT_PROBE)];
    let probe = probe.strip_prefix(b"\xef\xbb\xbf").unwrap_or(probe);
    let text = String::from_utf8_lossy(probe);
    text.lines()
        .map(|line| crate::files::printable(&line.replace('\t', "    "), SNIPPET_CHARS))
        .filter(|line| !line.is_empty())
        .take(SNIPPET_LINES)
        .collect()
}

/// Why a picture could not be drawn.
#[derive(Debug, PartialEq, Eq)]
pub enum PreviewError {
    /// Not one of the kinds drawn.
    NotDrawable,
    /// Larger than [`MAX_SIDE`] or [`MAX_DECODE_BYTES`] allow.
    TooLarge(u32, u32),
    /// The decoder refused it.
    Malformed(String),
}

impl fmt::Display for PreviewError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PreviewError::NotDrawable => write!(f, "not a picture that is drawn here"),
            PreviewError::TooLarge(w, h) => write!(f, "{w} × {h} is too large to draw"),
            PreviewError::Malformed(why) => write!(f, "could not be read ({why})"),
        }
    }
}

impl std::error::Error for PreviewError {}

fn malformed(e: impl fmt::Display) -> PreviewError {
    PreviewError::Malformed(e.to_string())
}

/// Run a decoder so that a panic in it is an error for that file.
fn guarded<T>(
    f: impl FnOnce() -> Result<T, PreviewError> + std::panic::UnwindSafe,
) -> Result<T, PreviewError> {
    std::panic::catch_unwind(f)
        .unwrap_or_else(|_| Err(PreviewError::Malformed("the decoder gave up".to_owned())))
}

fn check_size(w: u32, h: u32) -> Result<(), PreviewError> {
    let bytes = (w as u64) * (h as u64) * 4;
    if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE || bytes > MAX_DECODE_BYTES as u64 {
        return Err(PreviewError::TooLarge(w, h));
    }
    Ok(())
}

/// Width and height from the header alone.
fn header_size(kind: Kind, bytes: &[u8]) -> Result<(u32, u32), PreviewError> {
    match kind {
        Kind::Png => {
            let mut decoder = png::Decoder::new(Cursor::new(bytes));
            let info = decoder.read_header_info().map_err(malformed)?;
            Ok((info.width, info.height))
        }
        Kind::Jpeg => {
            let mut decoder = jpeg_decoder(bytes);
            decoder.decode_headers().map_err(malformed)?;
            let info = decoder.info().ok_or_else(|| malformed("no header"))?;
            Ok(oriented(
                (info.width as u32, info.height as u32),
                jpeg_orientation(bytes),
            ))
        }
        Kind::Gif => {
            let decoder = gif_options()
                .read_info(Cursor::new(bytes))
                .map_err(malformed)?;
            Ok((decoder.width() as u32, decoder.height() as u32))
        }
        Kind::Webp => {
            let decoder = image_webp::WebPDecoder::new(Cursor::new(bytes)).map_err(malformed)?;
            Ok(decoder.dimensions())
        }
        _ => Err(PreviewError::NotDrawable),
    }
}

fn jpeg_decoder(bytes: &[u8]) -> zune_jpeg::JpegDecoder<zune_core::bytestream::ZCursor<&[u8]>> {
    let options = zune_core::options::DecoderOptions::default()
        .set_max_width(MAX_SIDE as usize)
        .set_max_height(MAX_SIDE as usize)
        .set_use_unsafe(false)
        .jpeg_set_out_colorspace(zune_core::colorspace::ColorSpace::RGB);
    zune_jpeg::JpegDecoder::new_with_options(zune_core::bytestream::ZCursor::new(bytes), options)
}

fn gif_options() -> gif::DecodeOptions {
    let mut options = gif::DecodeOptions::new();
    options.set_color_output(gif::ColorOutput::RGBA);
    options.set_memory_limit(gif::MemoryLimit::Bytes(
        NonZeroU64::new(MAX_DECODE_BYTES as u64).expect("not zero"),
    ));
    options
}

/// A picture made small enough to draw: RGBA, four bytes a pixel, rows
/// top to bottom.
#[derive(Clone, PartialEq, Eq)]
pub struct Picture {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl fmt::Debug for Picture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Picture({} × {})", self.width, self.height)
    }
}

impl Picture {
    /// This picture made small enough to fit `width` × `height` pixels,
    /// keeping its shape; never made larger.
    pub fn fit(&self, width: u32, height: u32) -> Picture {
        shrink(self, width.max(1), height.max(1))
    }

    /// The pixel at `x`, `y` as `[r, g, b, a]`.
    pub fn pixel(&self, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * self.width + x) * 4) as usize;
        [
            self.rgba[i],
            self.rgba[i + 1],
            self.rgba[i + 2],
            self.rgba[i + 3],
        ]
    }
}

/// Decode a picture and scale it down to fit `fit_width` × `fit_height`
/// pixels, keeping its shape; never scaled up. A JPEG is turned the way
/// its camera said it was held.
pub fn picture(bytes: &[u8], fit_width: u32, fit_height: u32) -> Result<Picture, PreviewError> {
    let kind = sniff(bytes);
    if !kind.is_drawable() {
        return Err(PreviewError::NotDrawable);
    }
    let full = guarded(|| decode(kind, bytes))?;
    let full = if kind == Kind::Jpeg {
        orient(full, jpeg_orientation(bytes))
    } else {
        full
    };
    Ok(shrink(&full, fit_width.max(1), fit_height.max(1)))
}

fn decode(kind: Kind, bytes: &[u8]) -> Result<Picture, PreviewError> {
    match kind {
        Kind::Png => decode_png(bytes),
        Kind::Jpeg => decode_jpeg(bytes),
        Kind::Gif => decode_gif(bytes),
        Kind::Webp => decode_webp(bytes),
        _ => Err(PreviewError::NotDrawable),
    }
}

fn decode_png(bytes: &[u8]) -> Result<Picture, PreviewError> {
    let mut decoder = png::Decoder::new_with_limits(
        Cursor::new(bytes),
        png::Limits {
            bytes: MAX_DECODE_BYTES,
        },
    );
    let (w, h) = {
        let info = decoder.read_header_info().map_err(malformed)?;
        (info.width, info.height)
    };
    check_size(w, h)?;
    decoder.set_transformations(png::Transformations::normalize_to_color8());
    let mut reader = decoder.read_info().map_err(malformed)?;
    let size = reader
        .output_buffer_size()
        .filter(|&n| n <= MAX_DECODE_BYTES)
        .ok_or(PreviewError::TooLarge(w, h))?;
    let mut buf = vec![0; size];
    let frame = reader.next_frame(&mut buf).map_err(malformed)?;
    let (w, h) = (frame.width, frame.height);
    check_size(w, h)?;
    let data = &buf[..frame.buffer_size()];
    let rgba = match frame.color_type {
        png::ColorType::Rgba => data.to_vec(),
        png::ColorType::Rgb => expand(data, 3, |p| [p[0], p[1], p[2], 255]),
        png::ColorType::GrayscaleAlpha => expand(data, 2, |p| [p[0], p[0], p[0], p[1]]),
        png::ColorType::Grayscale => expand(data, 1, |p| [p[0], p[0], p[0], 255]),
        png::ColorType::Indexed => return Err(malformed("palette left unexpanded")),
    };
    picture_of(w, h, rgba)
}

fn decode_jpeg(bytes: &[u8]) -> Result<Picture, PreviewError> {
    let mut decoder = jpeg_decoder(bytes);
    decoder.decode_headers().map_err(malformed)?;
    let info = decoder.info().ok_or_else(|| malformed("no header"))?;
    let (w, h) = (info.width as u32, info.height as u32);
    check_size(w, h)?;
    let size = decoder
        .output_buffer_size()
        .filter(|&n| n <= MAX_DECODE_BYTES)
        .ok_or(PreviewError::TooLarge(w, h))?;
    let mut buf = vec![0; size];
    decoder.decode_into(&mut buf).map_err(malformed)?;
    picture_of(w, h, expand(&buf, 3, |p| [p[0], p[1], p[2], 255]))
}

fn decode_gif(bytes: &[u8]) -> Result<Picture, PreviewError> {
    let mut decoder = gif_options()
        .read_info(Cursor::new(bytes))
        .map_err(malformed)?;
    check_size(decoder.width() as u32, decoder.height() as u32)?;
    let frame = decoder
        .read_next_frame()
        .map_err(malformed)?
        .ok_or_else(|| malformed("no frame"))?;
    let (w, h) = (frame.width as u32, frame.height as u32);
    check_size(w, h)?;
    picture_of(w, h, frame.buffer.to_vec())
}

fn decode_webp(bytes: &[u8]) -> Result<Picture, PreviewError> {
    let mut decoder = image_webp::WebPDecoder::new(Cursor::new(bytes)).map_err(malformed)?;
    decoder.set_memory_limit(MAX_DECODE_BYTES);
    let (w, h) = decoder.dimensions();
    check_size(w, h)?;
    let size = decoder
        .output_buffer_size()
        .filter(|&n| n <= MAX_DECODE_BYTES)
        .ok_or(PreviewError::TooLarge(w, h))?;
    let mut buf = vec![0; size];
    decoder.read_image(&mut buf).map_err(malformed)?;
    let rgba = if decoder.has_alpha() {
        buf
    } else {
        expand(&buf, 3, |p| [p[0], p[1], p[2], 255])
    };
    picture_of(w, h, rgba)
}

fn expand(data: &[u8], step: usize, f: impl Fn(&[u8]) -> [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / step * 4);
    for p in data.chunks_exact(step) {
        out.extend_from_slice(&f(p));
    }
    out
}

fn picture_of(width: u32, height: u32, rgba: Vec<u8>) -> Result<Picture, PreviewError> {
    if rgba.len() != (width as usize) * (height as usize) * 4 {
        return Err(malformed("the pixels do not fill the picture"));
    }
    Ok(Picture {
        width,
        height,
        rgba,
    })
}

/// Scale down to fit, each new pixel the average of the old ones it
/// covers (alpha-weighted, so a transparent edge does not darken).
fn shrink(full: &Picture, fit_width: u32, fit_height: u32) -> Picture {
    let scale = f64::min(
        fit_width as f64 / full.width as f64,
        fit_height as f64 / full.height as f64,
    )
    .min(1.0);
    let w = ((full.width as f64 * scale).round() as u32).clamp(1, full.width);
    let h = ((full.height as f64 * scale).round() as u32).clamp(1, full.height);
    if w == full.width && h == full.height {
        return full.clone();
    }
    let mut rgba = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        let y0 = (y as u64 * full.height as u64 / h as u64) as u32;
        let y1 = (((y + 1) as u64 * full.height as u64).div_ceil(h as u64) as u32).max(y0 + 1);
        for x in 0..w {
            let x0 = (x as u64 * full.width as u64 / w as u64) as u32;
            let x1 = (((x + 1) as u64 * full.width as u64).div_ceil(w as u64) as u32).max(x0 + 1);
            let (mut r, mut g, mut b, mut a, mut n) = (0u64, 0u64, 0u64, 0u64, 0u64);
            for sy in y0..y1.min(full.height) {
                for sx in x0..x1.min(full.width) {
                    let [pr, pg, pb, pa] = full.pixel(sx, sy);
                    let pa = pa as u64;
                    r += pr as u64 * pa;
                    g += pg as u64 * pa;
                    b += pb as u64 * pa;
                    a += pa;
                    n += 1;
                }
            }
            match (r.checked_div(a), g.checked_div(a), b.checked_div(a)) {
                (Some(r), Some(g), Some(b)) => {
                    rgba.extend_from_slice(&[r as u8, g as u8, b as u8, (a / n.max(1)) as u8])
                }
                _ => rgba.extend_from_slice(&[0, 0, 0, 0]),
            }
        }
    }
    Picture {
        width: w,
        height: h,
        rgba,
    }
}

/// Width and height after turning by an EXIF orientation.
fn oriented((w, h): (u32, u32), orientation: u16) -> (u32, u32) {
    if (5..=8).contains(&orientation) {
        (h, w)
    } else {
        (w, h)
    }
}

/// Turn and mirror a picture the way EXIF orientation `orientation` says
/// (1 is as stored; 2 to 8 the mirrorings and quarter turns).
fn orient(p: Picture, orientation: u16) -> Picture {
    if !(2..=8).contains(&orientation) {
        return p;
    }
    let (w, h) = (p.width, p.height);
    let (nw, nh) = oriented((w, h), orientation);
    let mut rgba = vec![0; p.rgba.len()];
    for y in 0..h {
        for x in 0..w {
            let (nx, ny) = match orientation {
                2 => (w - 1 - x, y),
                3 => (w - 1 - x, h - 1 - y),
                4 => (x, h - 1 - y),
                5 => (y, x),
                6 => (h - 1 - y, x),
                7 => (h - 1 - y, w - 1 - x),
                _ => (y, w - 1 - x),
            };
            let from = ((y * w + x) * 4) as usize;
            let to = ((ny * nw + nx) * 4) as usize;
            rgba[to..to + 4].copy_from_slice(&p.rgba[from..from + 4]);
        }
    }
    Picture {
        width: nw,
        height: nh,
        rgba,
    }
}

// --- JPEG segments -------------------------------------------------------

/// One marker segment of a JPEG before its picture data: the marker and
/// the whole segment's bytes, marker and length included.
struct Segment<'a> {
    marker: u8,
    bytes: &'a [u8],
}

impl Segment<'_> {
    /// What the segment carries, after its marker and length.
    fn payload(&self) -> &[u8] {
        self.bytes.get(4..).unwrap_or_default()
    }
}

/// The segments of a JPEG up to its first picture data, and where that
/// data starts; `None` when it is not a JPEG laid out as the standard
/// says.
fn jpeg_segments(bytes: &[u8]) -> Option<(Vec<Segment<'_>>, usize)> {
    if !bytes.starts_with(&[0xff, 0xd8]) {
        return None;
    }
    let mut segments = Vec::new();
    let mut at = 2;
    loop {
        // Fill bytes (0xFF) may stand before a marker.
        while bytes.get(at) == Some(&0xff) && bytes.get(at + 1) == Some(&0xff) {
            at += 1;
        }
        if bytes.get(at) != Some(&0xff) {
            return None;
        }
        let marker = *bytes.get(at + 1)?;
        if marker == 0xda || marker == 0xd9 {
            return Some((segments, at));
        }
        if (0xd0..=0xd7).contains(&marker) || marker == 0x01 {
            return None;
        }
        let len = u16::from_be_bytes([*bytes.get(at + 2)?, *bytes.get(at + 3)?]) as usize;
        if len < 2 {
            return None;
        }
        let end = at.checked_add(2 + len)?;
        segments.push(Segment {
            marker,
            bytes: bytes.get(at..end)?,
        });
        at = end;
    }
}

/// The EXIF orientation of a JPEG, 1 when it says none.
pub fn jpeg_orientation(bytes: &[u8]) -> u16 {
    jpeg_segments(bytes)
        .and_then(|(segments, _)| {
            segments
                .iter()
                .filter(|s| s.marker == 0xe1)
                .find_map(|s| exif_orientation(s.payload()))
        })
        .filter(|o| (1..=8).contains(o))
        .unwrap_or(1)
}

/// The Orientation tag of IFD0 in an APP1 `Exif` payload.
fn exif_orientation(payload: &[u8]) -> Option<u16> {
    let tiff = payload.strip_prefix(b"Exif\0\0")?;
    let big = match tiff.get(..4)? {
        b"MM\0*" => true,
        b"II*\0" => false,
        _ => return None,
    };
    let u16_at = |i: usize| -> Option<u16> {
        let b = [*tiff.get(i)?, *tiff.get(i + 1)?];
        Some(if big {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        })
    };
    let u32_at = |i: usize| -> Option<u32> {
        let b = [
            *tiff.get(i)?,
            *tiff.get(i + 1)?,
            *tiff.get(i + 2)?,
            *tiff.get(i + 3)?,
        ];
        Some(if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let ifd = u32_at(4)? as usize;
    let count = u16_at(ifd)? as usize;
    (0..count.min(256)).find_map(|n| {
        let entry = ifd.checked_add(2 + n * 12)?;
        (u16_at(entry)? == 0x0112 && u16_at(entry + 2)? == 3).then(|| u16_at(entry + 8))?
    })
}

/// An APP1 segment holding nothing but an orientation.
fn orientation_segment(orientation: u16) -> Vec<u8> {
    let mut s = vec![0xff, 0xe1, 0x00, 0x22];
    s.extend_from_slice(b"Exif\0\0");
    s.extend_from_slice(b"MM\0*\0\0\0\x08");
    s.extend_from_slice(&[0x00, 0x01]);
    s.extend_from_slice(&[0x01, 0x12, 0x00, 0x03, 0x00, 0x00, 0x00, 0x01]);
    s.extend_from_slice(&orientation.to_be_bytes());
    s.extend_from_slice(&[0x00, 0x00]);
    s.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    s
}

/// Where the picture data of a JPEG ends: just past its EOI marker. The
/// data after each SOS is skipped over (stuffed bytes and restart markers
/// are part of it); the segments between scans of a progressive JPEG are
/// kept.
fn jpeg_end(bytes: &[u8], first_scan: usize) -> Option<usize> {
    let mut at = first_scan;
    loop {
        let marker = *bytes.get(at + 1)?;
        if marker == 0xd9 {
            return Some(at + 2);
        }
        // A segment with a length: SOS, or a table between scans.
        let len = u16::from_be_bytes([*bytes.get(at + 2)?, *bytes.get(at + 3)?]) as usize;
        if len < 2 {
            return None;
        }
        at = at.checked_add(2 + len)?;
        if marker == 0xda {
            // Entropy-coded data until a marker that is not a stuffed zero
            // or a restart.
            loop {
                let b = *bytes.get(at)?;
                if b == 0xff {
                    match *bytes.get(at + 1)? {
                        0x00 | 0xd0..=0xd7 => at += 2,
                        0xff => at += 1,
                        _ => break,
                    }
                } else {
                    at += 1;
                }
            }
        } else if bytes.get(at) != Some(&0xff) {
            return None;
        }
    }
}

/// A JPEG or PNG without what it says about where and how it was made:
/// EXIF (with the GPS position), XMP, IPTC, comments, text chunks, and
/// anything after the end of the picture (a phone's motion clip or second
/// picture). A JPEG keeps its colour profile and, as a minimal EXIF of
/// its own, which way up it goes. `None` when there was nothing to take
/// out, or the file is not one of the two laid out as expected; the file
/// is then sent as it is.
pub fn strip_metadata(bytes: &[u8]) -> Option<Vec<u8>> {
    match sniff(bytes) {
        Kind::Jpeg => strip_jpeg(bytes),
        Kind::Png => strip_png(bytes),
        _ => None,
    }
}

fn strip_jpeg(bytes: &[u8]) -> Option<Vec<u8>> {
    let (segments, scan) = jpeg_segments(bytes)?;
    let end = jpeg_end(bytes, scan)?;
    let orientation = jpeg_orientation(bytes);
    let minimal = orientation_segment(orientation);
    let keep = |s: &Segment| match s.marker {
        // The orientation this function writes, from an earlier pass.
        0xe1 if orientation != 1 && s.bytes == minimal.as_slice() => true,
        // APP0 (JFIF) and APP14 (Adobe, which says how the colours are
        // stored) are needed to show the picture right.
        0xe0 | 0xee => true,
        // APP2 only for the colour profile; MPF and FlashPix go.
        0xe2 => s.payload().starts_with(b"ICC_PROFILE\0"),
        // Every other APPn (EXIF and XMP in APP1, IPTC in APP13) and the
        // comment segment.
        0xe1 | 0xe3..=0xed | 0xef | 0xfe => false,
        _ => true,
    };
    let dropped = segments.iter().any(|s| !keep(s)) || end < bytes.len();
    if !dropped {
        return None;
    }
    let mut out = Vec::with_capacity(end);
    out.extend_from_slice(&bytes[..2]);
    let mut placed = orientation == 1 || segments.iter().any(|s| s.bytes == minimal.as_slice());
    for s in &segments {
        if !placed && s.marker != 0xe0 {
            out.extend_from_slice(&minimal);
            placed = true;
        }
        if keep(s) {
            out.extend_from_slice(s.bytes);
        }
    }
    if !placed {
        out.extend_from_slice(&minimal);
    }
    out.extend_from_slice(&bytes[scan..end]);
    Some(out)
}

fn strip_png(bytes: &[u8]) -> Option<Vec<u8>> {
    const DROP: [&[u8; 4]; 5] = [b"eXIf", b"tEXt", b"zTXt", b"iTXt", b"tIME"];
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(bytes.get(..8)?);
    let mut at = 8;
    let mut dropped = false;
    loop {
        let len = u32::from_be_bytes(bytes.get(at..at + 4)?.try_into().ok()?) as usize;
        let kind: &[u8; 4] = bytes.get(at + 4..at + 8)?.try_into().ok()?;
        let end = at.checked_add(12)?.checked_add(len)?;
        let chunk = bytes.get(at..end)?;
        if DROP.contains(&kind) {
            dropped = true;
        } else {
            out.extend_from_slice(chunk);
        }
        at = end;
        if kind == b"IEND" {
            break;
        }
    }
    if at < bytes.len() {
        dropped = true;
    }
    dropped.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_bytes(w: u32, h: u32, color: png::ColorType, text: bool) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut out, w, h);
            encoder.set_color(color);
            encoder.set_depth(png::BitDepth::Eight);
            if text {
                encoder
                    .add_text_chunk("Comment".into(), "taken at home".into())
                    .unwrap();
            }
            let mut writer = encoder.write_header().unwrap();
            let step = match color {
                png::ColorType::Rgba => 4,
                png::ColorType::Rgb => 3,
                png::ColorType::GrayscaleAlpha => 2,
                _ => 1,
            };
            let mut data = vec![0u8; (w * h) as usize * step];
            for (i, b) in data.iter_mut().enumerate() {
                *b = (i * 37 % 251) as u8;
            }
            writer.write_image_data(&data).unwrap();
        }
        out
    }

    #[test]
    fn kinds_are_told_from_the_bytes() {
        assert_eq!(
            sniff(&png_bytes(1, 1, png::ColorType::Rgb, false)),
            Kind::Png
        );
        assert_eq!(sniff(b"\xff\xd8\xff\xe0rest"), Kind::Jpeg);
        assert_eq!(sniff(b"GIF89a...."), Kind::Gif);
        assert_eq!(sniff(b"RIFF\0\0\0\0WEBPVP8 "), Kind::Webp);
        assert_eq!(sniff(b"%PDF-1.7\n"), Kind::Pdf);
        assert_eq!(sniff(b"PK\x03\x04...."), Kind::Zip);
        assert_eq!(sniff(b"\x7fELF\x02\x01"), Kind::Program("Linux program"));
        assert_eq!(sniff(b"MZ\x90\0"), Kind::Program("Windows program"));
        assert_eq!(sniff(b"#!/bin/sh\nrm -rf ~"), Kind::Script);
        assert_eq!(sniff(b"\0\0\0\x18ftypheic"), Kind::Heic);
        assert_eq!(sniff(b"\0\0\0\x18ftypisom"), Kind::Video);
        assert_eq!(sniff("hello, wörld\nline two\n".as_bytes()), Kind::Text);
        assert_eq!(sniff(b"\x00\x01\x02\x03\x04"), Kind::Unknown);
    }

    #[test]
    fn a_name_that_lies_is_called_out() {
        let exe = details("holiday.jpg", b"MZ\x90\0\x03\0\0\0");
        assert_eq!(exe.kind, Kind::Program("Windows program"));
        assert_eq!(
            exe.warning.as_deref(),
            Some("named .jpg, but it is a Windows program: do not run it")
        );
        let not_picture = details("cat.png", b"%PDF-1.4\n");
        assert_eq!(
            not_picture.warning.as_deref(),
            Some("named .png, but it is not a picture (PDF document)")
        );
        // What it says it is, or a name that says nothing worth checking.
        assert_eq!(details("notes.txt", b"hello\n").warning, None);
        assert_eq!(details("data.csv", b"a,b\n1,2\n").warning, None);
        assert_eq!(details("setup.exe", b"MZ\x90\0").warning, None);
        assert_eq!(details("README", b"MZ\x90\0").warning, None);
    }

    #[test]
    fn a_text_file_shows_its_first_lines_cleaned() {
        let d = details(
            "notes.txt",
            b"\n first line\x1b]52;c;ZXZpbA==\x07\n\nsecond\tline\nthird\nfourth\n",
        );
        assert_eq!(d.kind, Kind::Text);
        assert_eq!(d.snippet.len(), SNIPPET_LINES);
        assert!(d.snippet.iter().all(|l| !l.chars().any(char::is_control)));
        assert_eq!(d.snippet[1], "second    line");
        assert_eq!(d.summary(), "text");
    }

    #[test]
    fn a_picture_is_measured_and_drawn_small() {
        for color in [
            png::ColorType::Rgba,
            png::ColorType::Rgb,
            png::ColorType::Grayscale,
            png::ColorType::GrayscaleAlpha,
        ] {
            let bytes = png_bytes(40, 20, color, false);
            let d = details("a.png", &bytes);
            assert_eq!(d.size, Some((40, 20)));
            assert_eq!(d.summary(), "PNG picture, 40 × 20");
            let p = picture(&bytes, 10, 10).unwrap();
            assert_eq!((p.width, p.height), (10, 5));
            assert_eq!(p.rgba.len(), 10 * 5 * 4);
            // Never made larger than it is.
            let p = picture(&bytes, 400, 400).unwrap();
            assert_eq!((p.width, p.height), (40, 20));
        }
    }

    #[test]
    fn a_picture_that_claims_to_be_huge_is_refused_before_decoding() {
        // A real 1 × 1 PNG whose header is rewritten to say 60000 × 60000
        // (the CRC is fixed up so the header itself is valid).
        let mut bytes = png_bytes(1, 1, png::ColorType::Rgb, false);
        bytes[16..20].copy_from_slice(&60_000u32.to_be_bytes());
        bytes[20..24].copy_from_slice(&60_000u32.to_be_bytes());
        let crc = crc32(&bytes[12..29]);
        bytes[29..33].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(
            picture(&bytes, 10, 10),
            Err(PreviewError::TooLarge(60_000, 60_000))
        );
        // Within MAX_SIDE but past the memory limit.
        bytes[16..20].copy_from_slice(&8000u32.to_be_bytes());
        bytes[20..24].copy_from_slice(&8000u32.to_be_bytes());
        let crc = crc32(&bytes[12..29]);
        bytes[29..33].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(
            picture(&bytes, 10, 10),
            Err(PreviewError::TooLarge(8000, 8000))
        );
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = !0u32;
        for &b in data {
            crc ^= b as u32;
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    #[test]
    fn broken_and_truncated_pictures_are_errors_not_panics() {
        let bytes = png_bytes(16, 16, png::ColorType::Rgb, false);
        for cut in [8, 20, 33, 40, bytes.len() - 13] {
            assert!(picture(&bytes[..cut], 4, 4).is_err(), "cut at {cut}");
        }
        for junk in [
            &b"\xff\xd8\xff\xe0\0\x10JFIF\0"[..],
            b"\xff\xd8\xff\xdb\xff\xff\xff",
            b"GIF89a\xff\xff\xff\xff\0\0\0",
            b"RIFF\x10\0\0\0WEBPVP8X\x0a\0\0\0\x02\0\0\0\xff\xff\xff\xff\xff\xff",
        ] {
            assert!(picture(junk, 4, 4).is_err());
        }
        assert_eq!(picture(b"plain text", 4, 4), Err(PreviewError::NotDrawable));
    }

    /// A JPEG skeleton: SOI, the given segments, a scan with stuffed bytes
    /// and a restart marker, EOI, then whatever trails it.
    fn jpeg_with(segments: &[Vec<u8>], trailer: &[u8]) -> Vec<u8> {
        let mut out = vec![0xff, 0xd8];
        for s in segments {
            out.extend_from_slice(s);
        }
        // DQT, to stand for the tables a real one has.
        out.extend_from_slice(&[0xff, 0xdb, 0x00, 0x04, 0x00, 0x01]);
        // SOS with its header, then entropy data.
        out.extend_from_slice(&[0xff, 0xda, 0x00, 0x04, 0x01, 0x02]);
        out.extend_from_slice(&[0x12, 0xff, 0x00, 0x34, 0xff, 0xd0, 0x56]);
        out.extend_from_slice(&[0xff, 0xd9]);
        out.extend_from_slice(trailer);
        out
    }

    fn segment(marker: u8, payload: &[u8]) -> Vec<u8> {
        let mut s = vec![0xff, marker];
        s.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
        s.extend_from_slice(payload);
        s
    }

    fn exif_with_orientation(orientation: u16, little: bool) -> Vec<u8> {
        let mut p = b"Exif\0\0".to_vec();
        let w16 = |v: u16| {
            if little {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            }
        };
        let w32 = |v: u32| {
            if little {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            }
        };
        p.extend_from_slice(if little { b"II*\0" } else { b"MM\0*" });
        p.extend_from_slice(&w32(8));
        p.extend_from_slice(&w16(2));
        // GPS IFD pointer, then Orientation.
        p.extend_from_slice(&w16(0x8825));
        p.extend_from_slice(&w16(4));
        p.extend_from_slice(&w32(1));
        p.extend_from_slice(&w32(40));
        p.extend_from_slice(&w16(0x0112));
        p.extend_from_slice(&w16(3));
        p.extend_from_slice(&w32(1));
        p.extend_from_slice(&w16(orientation));
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&w32(0));
        p.extend_from_slice(b"GPS 51.5007N 0.1246W");
        p
    }

    #[test]
    fn a_jpeg_loses_its_metadata_and_keeps_its_way_up() {
        for little in [false, true] {
            let jfif = segment(0xe0, b"JFIF\0\x01\x02\0\0\x01\0\x01\0\0");
            let exif = segment(0xe1, &exif_with_orientation(6, little));
            let xmp = segment(0xe1, b"http://ns.adobe.com/xap/1.0/\0<x:xmpmeta/>");
            let icc = segment(0xe2, b"ICC_PROFILE\0\x01\x01profile");
            let mpf = segment(0xe2, b"MPF\0secondary");
            let iptc = segment(0xed, b"Photoshop 3.0\0");
            let comment = segment(0xfe, b"a comment");
            let original = jpeg_with(
                &[jfif.clone(), exif, xmp, icc.clone(), mpf, iptc, comment],
                b"trailing motion clip",
            );
            assert_eq!(jpeg_orientation(&original), 6);
            let stripped = strip_metadata(&original).unwrap();
            let expected = jpeg_with(&[jfif.clone(), orientation_segment(6), icc.clone()], b"");
            assert_eq!(stripped, expected);
            assert_eq!(jpeg_orientation(&stripped), 6);
            let text = String::from_utf8_lossy(&stripped);
            assert!(!text.contains("GPS"));
            assert!(!text.contains("xmpmeta"));
            assert!(!text.contains("comment"));
            assert!(!text.contains("motion"));
            // Stripping again finds nothing to take out.
            assert_eq!(strip_metadata(&stripped), None);
        }
        // Upright: no EXIF is written back at all.
        let original = jpeg_with(&[segment(0xe1, &exif_with_orientation(1, false))], b"");
        assert_eq!(strip_metadata(&original).unwrap(), jpeg_with(&[], b""));
    }

    #[test]
    fn a_progressive_jpeg_keeps_the_tables_between_its_scans() {
        let mut original = vec![0xff, 0xd8];
        original.extend_from_slice(&segment(0xfe, b"comment"));
        original.extend_from_slice(&[0xff, 0xda, 0x00, 0x04, 0x01, 0x02, 0x11, 0x22]);
        original.extend_from_slice(&segment(0xc4, b"\x00table"));
        original.extend_from_slice(&[0xff, 0xda, 0x00, 0x04, 0x01, 0x02, 0x33, 0xff, 0x00]);
        original.extend_from_slice(&[0xff, 0xd9]);
        let stripped = strip_metadata(&original).unwrap();
        assert_eq!(stripped[..2], [0xff, 0xd8]);
        assert_eq!(&stripped[2..], &original[2 + 11..]);
    }

    #[test]
    fn a_png_loses_its_text_and_still_decodes() {
        let original = png_bytes(8, 8, png::ColorType::Rgb, true);
        assert!(String::from_utf8_lossy(&original).contains("taken at home"));
        let stripped = strip_metadata(&original).unwrap();
        assert!(!String::from_utf8_lossy(&stripped).contains("taken at home"));
        assert_eq!(
            picture(&stripped, 8, 8).unwrap(),
            picture(&original, 8, 8).unwrap()
        );
        assert_eq!(strip_metadata(&stripped), None);
        // A plain one has nothing to lose; other kinds are not touched.
        assert_eq!(
            strip_metadata(&png_bytes(2, 2, png::ColorType::Rgb, false)),
            None
        );
        assert_eq!(strip_metadata(b"%PDF-1.4"), None);
    }

    /// Pictures made by another encoder (Pillow), so the decoders are
    /// tried on what real programs write.
    const ROTATED_JPG: &[u8] = include_bytes!("../tests/fixtures/preview/rotated.jpg");
    const PLAIN_GIF: &[u8] = include_bytes!("../tests/fixtures/preview/plain.gif");
    const PLAIN_WEBP: &[u8] = include_bytes!("../tests/fixtures/preview/plain.webp");
    const ALPHA_WEBP: &[u8] = include_bytes!("../tests/fixtures/preview/alpha.webp");

    #[test]
    fn real_jpeg_gif_and_webp_files_are_drawn() {
        // 24 × 12, red on the left half and blue on the right, stored
        // with EXIF orientation 6: shown turned a quarter clockwise, so
        // red on top.
        let d = details("photo.jpg", ROTATED_JPG);
        assert_eq!(d.summary(), "JPEG picture, 12 × 24");
        let p = picture(ROTATED_JPG, 100, 100).unwrap();
        assert_eq!((p.width, p.height), (12, 24));
        let [r, _, b, _] = p.pixel(6, 2);
        assert!(r > 200 && b < 60, "top is red");
        let [r, _, b, _] = p.pixel(6, 21);
        assert!(b > 200 && r < 60, "bottom is blue");
        for bytes in [PLAIN_GIF, PLAIN_WEBP, ALPHA_WEBP] {
            let d = details("x", bytes);
            assert_eq!(d.size, Some((24, 12)), "{}", d.summary());
            let p = picture(bytes, 12, 12).unwrap();
            assert_eq!((p.width, p.height), (12, 6));
            assert!(p.pixel(1, 3)[0] > 200 && p.pixel(10, 3)[2] > 200);
        }
        assert_eq!(picture(ALPHA_WEBP, 24, 12).unwrap().pixel(0, 0)[3], 0);
        // Stripped, the camera maker goes and the way up stays.
        assert!(String::from_utf8_lossy(ROTATED_JPG).contains("PhoneMaker"));
        let stripped = strip_metadata(ROTATED_JPG).unwrap();
        assert!(!String::from_utf8_lossy(&stripped).contains("PhoneMaker"));
        assert_eq!(picture(&stripped, 100, 100).unwrap(), p_of(ROTATED_JPG));
    }

    fn p_of(bytes: &[u8]) -> Picture {
        picture(bytes, 100, 100).unwrap()
    }

    #[test]
    fn orientation_turns_the_picture() {
        // 2 × 1: red then blue.
        let p = Picture {
            width: 2,
            height: 1,
            rgba: vec![255, 0, 0, 255, 0, 0, 255, 255],
        };
        let turned = orient(p.clone(), 6);
        assert_eq!((turned.width, turned.height), (1, 2));
        assert_eq!(turned.pixel(0, 0), [255, 0, 0, 255]);
        assert_eq!(turned.pixel(0, 1), [0, 0, 255, 255]);
        let mirrored = orient(p.clone(), 2);
        assert_eq!(mirrored.pixel(0, 0), [0, 0, 255, 255]);
        assert_eq!(orient(p.clone(), 1), p);
    }
}
