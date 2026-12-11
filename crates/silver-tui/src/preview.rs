//! Previews of received files in the chat (docs/design/previews.md): a
//! line saying what the file is, the first lines of a text file, and a
//! small picture of an image.
//!
//! The picture is drawn one of three ways. Half blocks (`▀` with a
//! foreground and a background colour) are ordinary cells, so they work
//! wherever colours do, scroll with the text and go when the text goes.
//! The kitty graphics protocol and sixel draw real pixels, over rows the
//! layout leaves empty for them; those are escape sequences this module
//! builds from decoded pixels alone, never from the file's own bytes, and
//! they are taken down whenever what is on screen changes.
//!
//! Nothing is decoded for a message request: only files saved from a
//! contact or a group, which were fetched on purpose.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use silver_client::preview::{Details, Picture};

/// Widest a picture is drawn, in columns.
pub const MAX_COLS: u16 = 40;
/// Tallest a picture is drawn, in rows.
pub const MAX_ROWS: u16 = 8;
/// The size pictures are kept at in memory, on the longer side, in
/// pixels, for drawing in pixels: enough for [`MAX_COLS`] × [`MAX_ROWS`]
/// cells of common sizes, at 256 KiB a picture.
pub const KEPT_SIDE: u32 = 256;
/// The same for half blocks, which need a pixel a column and two a row.
pub const KEPT_SIDE_BLOCKS: u32 = 2 * MAX_COLS as u32;
/// How many previews are made at once, each on a thread of its own.
const AT_ONCE: usize = 2;
/// A cell's size in pixels when the terminal does not say.
const DEFAULT_CELL: (u16, u16) = (10, 20);

/// What the user asked for with `/previews`, as kept in the config.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setting {
    /// The best this terminal is known to do.
    Auto,
    Off,
    /// The line saying what the file is, and a text file's first lines.
    Text,
    Blocks,
    Kitty,
    Sixel,
}

impl Setting {
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text.trim().to_ascii_lowercase().as_str() {
            "auto" | "on" => Setting::Auto,
            "off" | "none" => Setting::Off,
            "text" => Setting::Text,
            "blocks" => Setting::Blocks,
            "kitty" => Setting::Kitty,
            "sixel" => Setting::Sixel,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Setting::Auto => "auto",
            Setting::Off => "off",
            Setting::Text => "text",
            Setting::Blocks => "blocks",
            Setting::Kitty => "kitty",
            Setting::Sixel => "sixel",
        }
    }
}

/// How previews are drawn on this terminal now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    Off,
    Text,
    Blocks { truecolor: bool },
    Kitty,
    Sixel,
}

impl Mode {
    /// Pictures are drawn as escape sequences over empty rows.
    pub fn is_graphics(self) -> bool {
        matches!(self, Mode::Kitty | Mode::Sixel)
    }

    pub fn describe(self) -> &'static str {
        match self {
            Mode::Off => "off",
            Mode::Text => "what a file is, without pictures",
            Mode::Blocks { .. } => "pictures in coloured half blocks",
            Mode::Kitty => "pictures through the kitty graphics protocol",
            Mode::Sixel => "pictures as sixels",
        }
    }
}

/// What the environment says about the terminal, read once.
#[derive(Clone, Debug, Default)]
pub struct Terminal {
    pub term: String,
    pub term_program: String,
    pub colorterm: String,
    pub in_tmux: bool,
    pub kitty_window: bool,
    pub no_color: bool,
}

impl Terminal {
    pub fn from_env() -> Self {
        let var = |name: &str| std::env::var(name).unwrap_or_default();
        Self {
            term: var("TERM"),
            term_program: var("TERM_PROGRAM"),
            colorterm: var("COLORTERM"),
            in_tmux: std::env::var_os("TMUX").is_some()
                || var("TERM").starts_with("tmux")
                || var("TERM").starts_with("screen"),
            kitty_window: std::env::var_os("KITTY_WINDOW_ID").is_some(),
            no_color: std::env::var_os("NO_COLOR").is_some(),
        }
    }

    fn truecolor(&self) -> bool {
        let c = self.colorterm.to_ascii_lowercase();
        c == "truecolor" || c == "24bit" || self.kitty_like()
    }

    /// The terminals known to speak the kitty graphics protocol.
    fn kitty_like(&self) -> bool {
        self.kitty_window
            || self.term == "xterm-kitty"
            || self.term == "xterm-ghostty"
            || matches!(self.term_program.as_str(), "WezTerm" | "ghostty")
    }

    /// The terminals known to draw sixels and that say who they are.
    fn sixel_like(&self) -> bool {
        self.term.starts_with("foot") || self.term.starts_with("mlterm")
    }
}

/// How to draw, from the setting, the terminal, and whether the screen
/// has colours and more than ASCII. A terminal multiplexer gets half
/// blocks unless told otherwise: it passes graphics through only when set
/// up to, and draws them in the wrong place when a pane moves.
pub fn mode_for(setting: Setting, terminal: &Terminal, ascii: bool, mono: bool) -> Mode {
    let colours = !ascii && !mono && !terminal.no_color && terminal.term != "linux";
    let blocks = Mode::Blocks {
        truecolor: terminal.truecolor(),
    };
    match setting {
        Setting::Off => Mode::Off,
        Setting::Text => Mode::Text,
        _ if !colours => Mode::Text,
        Setting::Blocks => blocks,
        Setting::Kitty => Mode::Kitty,
        Setting::Sixel => Mode::Sixel,
        Setting::Auto if terminal.in_tmux => blocks,
        Setting::Auto if terminal.kitty_like() => Mode::Kitty,
        Setting::Auto if terminal.sixel_like() => Mode::Sixel,
        Setting::Auto => blocks,
    }
}

/// What was made of one saved file.
#[derive(Debug)]
pub struct Prepared {
    /// Names the picture to the terminal (kitty) and to the row cache.
    pub id: u32,
    pub details: Option<Details>,
    pub picture: Option<Picture>,
    /// Why a picture that should have been drawn was not.
    pub note: Option<String>,
}

/// Read a saved file and make its preview. `plain` decrypts a file kept
/// under the data key. Runs on a blocking thread.
pub fn prepare(
    path: &Path,
    side: u32,
    plain: impl FnOnce(&str, Vec<u8>) -> anyhow::Result<zeroize::Zeroizing<Vec<u8>>>,
) -> (Option<Details>, Option<Picture>, Option<String>) {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    // A saved file is at most the transfer cap; anything larger in the
    // downloads directory was not put there by this client.
    let too_big = std::fs::metadata(path)
        .map(|m| m.len() > silver_protocol::blob::MAX_FILE_BYTES + 4096)
        .unwrap_or(true);
    if too_big {
        return (None, None, None);
    }
    let bytes = match std::fs::read(path).map_err(anyhow::Error::from) {
        Ok(bytes) => match plain(&name, bytes) {
            Ok(bytes) => bytes,
            Err(_) => return (None, None, None),
        },
        Err(_) => return (None, None, None),
    };
    let details = silver_client::preview::details(&name, &bytes);
    let (picture, note) = if details.kind.is_drawable() {
        match silver_client::preview::picture(&bytes, side, side) {
            Ok(picture) => (Some(picture), None),
            Err(e) => (None, Some(format!("no picture: {e}"))),
        }
    } else {
        (None, None)
    };
    (Some(details), picture, note)
}

/// The previews made so far, by saved path, and the ones a frame asked
/// for that are not made yet.
///
/// A preview stays while some line in memory shows its file
/// ([`Previews::retain`]), which the history window bounds; it is not
/// dropped for room, since a conversation laid out whole would then ask
/// for it again on every frame.
#[derive(Default)]
pub struct Previews {
    /// `None` while one is being made.
    entries: HashMap<PathBuf, Option<Arc<Prepared>>>,
    next_id: u32,
    being_made: usize,
    wanted: RefCell<Vec<PathBuf>>,
    /// Pictures dropped from memory, for the terminal to drop too.
    evicted: Vec<u32>,
}

impl Previews {
    /// The preview of `path` if it is made; otherwise it is asked for, and
    /// made after this frame.
    pub fn lookup(&self, path: &Path) -> Option<Arc<Prepared>> {
        match self.entries.get(path) {
            Some(entry) => entry.clone(),
            None => {
                self.wanted.borrow_mut().push(path.to_path_buf());
                None
            }
        }
    }

    /// Of the previews the last frame asked for, as many as may be made
    /// now, latest lines first, marked as being made. The rest are asked
    /// for again by the frame drawn when one is done.
    pub fn take_wanted(&mut self) -> Vec<PathBuf> {
        let asked = std::mem::take(self.wanted.get_mut());
        let mut wanted: Vec<PathBuf> = Vec::new();
        for path in asked.into_iter().rev() {
            if !self.entries.contains_key(&path) && !wanted.contains(&path) {
                wanted.push(path);
            }
        }
        wanted.truncate(AT_ONCE.saturating_sub(self.being_made));
        for path in &wanted {
            self.entries.insert(path.clone(), None);
        }
        self.being_made += wanted.len();
        wanted
    }

    /// A preview is made.
    pub fn ready(
        &mut self,
        path: PathBuf,
        details: Option<Details>,
        picture: Option<Picture>,
        note: Option<String>,
    ) {
        self.being_made = self.being_made.saturating_sub(1);
        // Forgotten while it was being made (its message went).
        if !self.entries.contains_key(&path) {
            return;
        }
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let prepared = Prepared {
            id: self.next_id,
            details,
            picture,
            note,
        };
        self.entries.insert(path, Some(Arc::new(prepared)));
    }

    fn forget(&mut self, path: &Path) {
        if let Some(Some(prepared)) = self.entries.remove(path) {
            self.evicted.push(prepared.id);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Keep only the previews of files some line still shows: a message
    /// that was deleted or ran out takes its picture out of memory.
    pub fn retain(&mut self, shown: &HashSet<&Path>) {
        let gone: Vec<PathBuf> = self
            .entries
            .keys()
            .filter(|p| !shown.contains(p.as_path()))
            .cloned()
            .collect();
        for path in gone {
            self.forget(&path);
        }
    }

    /// Drop every preview, made or being made.
    pub fn clear(&mut self) {
        let paths: Vec<PathBuf> = self.entries.keys().cloned().collect();
        for path in paths {
            self.forget(&path);
        }
        self.wanted.get_mut().clear();
    }

    pub fn take_evicted(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.evicted)
    }

    /// The picture with this id, if it is still kept.
    pub fn picture(&self, id: u32) -> Option<&Picture> {
        self.entries
            .values()
            .flatten()
            .find(|p| p.id == id)
            .and_then(|p| p.picture.as_ref())
    }
}

/// The columns and rows a picture takes, fitted into `max_cols` ×
/// [`MAX_ROWS`] cells of `cell` pixels.
pub fn cells_for(picture: &Picture, cell: (u16, u16), max_cols: u16) -> (u16, u16) {
    let (cw, ch) = (cell.0.max(1) as f64, cell.1.max(1) as f64);
    let (w, h) = (picture.width as f64, picture.height as f64);
    let scale = f64::min(max_cols as f64 * cw / w, MAX_ROWS as f64 * ch / h).min(1.0);
    let cols = ((w * scale) / cw).ceil().max(1.0) as u16;
    let rows = ((h * scale) / ch).ceil().max(1.0) as u16;
    (cols.min(max_cols.max(1)), rows.min(MAX_ROWS))
}

/// A colour for a terminal with 24-bit colour, or the nearest in the 6 ×
/// 6 × 6 cube of the 256-colour palette.
fn colour(rgb: [u8; 3], truecolor: bool) -> Color {
    if truecolor {
        Color::Rgb(rgb[0], rgb[1], rgb[2])
    } else {
        let [r, g, b] = rgb.map(cube_step);
        Color::Indexed(16 + 36 * r + 6 * g + b)
    }
}

fn cube_step(v: u8) -> u8 {
    ((v as u16 * 5 + 127) / 255) as u8
}

/// The picture as rows of half blocks, `indent` before each: the upper
/// half of a cell is one pixel, the lower half the one below it.
/// Transparent pixels show the terminal's own background.
pub fn block_rows(
    picture: &Picture,
    cols: u16,
    rows: u16,
    truecolor: bool,
    indent: &str,
) -> Vec<Line<'static>> {
    let small = picture.fit(cols as u32, rows as u32 * 2);
    let opaque = |x: u32, y: u32| -> Option<[u8; 3]> {
        if y >= small.height {
            return None;
        }
        let [r, g, b, a] = small.pixel(x, y);
        (a >= 128).then_some([r, g, b])
    };
    (0..small.height.div_ceil(2))
        .map(|row| {
            let mut spans = vec![Span::raw(indent.to_owned())];
            for x in 0..small.width {
                let top = opaque(x, row * 2);
                let bottom = opaque(x, row * 2 + 1);
                let span = match (top, bottom) {
                    (Some(t), Some(b)) => Span::styled(
                        "▀",
                        Style::default()
                            .fg(colour(t, truecolor))
                            .bg(colour(b, truecolor)),
                    ),
                    (Some(t), None) => Span::styled("▀", Style::default().fg(colour(t, truecolor))),
                    (None, Some(b)) => Span::styled("▄", Style::default().fg(colour(b, truecolor))),
                    (None, None) => Span::raw(" "),
                };
                spans.push(span);
            }
            Line::from(spans)
        })
        .collect()
}

/// Where a picture goes on the screen this frame, in cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Placement {
    pub id: u32,
    pub x: u16,
    pub y: u16,
    pub cols: u16,
    pub rows: u16,
}

/// What the terminal holds of the pictures drawn by escape sequence.
#[derive(Default)]
pub struct Graphics {
    /// What is on screen now.
    shown: Vec<Placement>,
    /// Pictures the terminal has been sent (kitty keeps them by id).
    sent: HashSet<u32>,
    /// Sixel encodings made, by picture and size in cells.
    sixels: HashMap<(u32, u16, u16), String>,
}

/// The size of a cell in pixels, as the terminal reports it.
pub fn cell_pixels() -> (u16, u16) {
    match ratatui::crossterm::terminal::window_size() {
        Ok(size) if size.columns > 0 && size.rows > 0 && size.width > 0 && size.height > 0 => (
            (size.width / size.columns).max(1),
            (size.height / size.rows).max(1),
        ),
        _ => DEFAULT_CELL,
    }
}

impl Graphics {
    /// Whether this frame's pictures differ from what is on screen.
    pub fn changed(&self, placements: &[Placement]) -> bool {
        self.shown != placements
    }

    /// Put this frame's pictures on screen in place of the last frame's.
    /// The cursor is saved and put back, so the compose box keeps it.
    pub fn draw(
        &mut self,
        mode: Mode,
        placements: &[Placement],
        previews: &Previews,
        out: &mut impl Write,
    ) -> io::Result<()> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x1b7");
        if mode == Mode::Kitty {
            buf.extend_from_slice(KITTY_REMOVE_PLACEMENTS);
        }
        let cell = if mode == Mode::Sixel {
            cell_pixels()
        } else {
            DEFAULT_CELL
        };
        for p in placements {
            let Some(picture) = previews.picture(p.id) else {
                continue;
            };
            buf.extend_from_slice(format!("\x1b[{};{}H", p.y + 1, p.x + 1).as_bytes());
            match mode {
                Mode::Kitty => {
                    if self.sent.insert(p.id) {
                        buf.extend_from_slice(kitty_transmit(p.id, picture).as_bytes());
                    }
                    buf.extend_from_slice(kitty_place(p).as_bytes());
                }
                Mode::Sixel => {
                    let sixel = self
                        .sixels
                        .entry((p.id, p.cols, p.rows))
                        .or_insert_with(|| {
                            let fitted = picture
                                .fit(p.cols as u32 * cell.0 as u32, p.rows as u32 * cell.1 as u32);
                            sixel(&fitted)
                        });
                    buf.extend_from_slice(sixel.as_bytes());
                }
                _ => {}
            }
        }
        buf.extend_from_slice(b"\x1b8");
        out.write_all(&buf)?;
        out.flush()?;
        self.shown = placements.to_vec();
        Ok(())
    }

    /// Let the terminal drop pictures no longer kept.
    pub fn forget(&mut self, mode: Mode, ids: &[u32], out: &mut impl Write) -> io::Result<()> {
        let mut buf = Vec::new();
        for id in ids {
            if self.sent.remove(id) && mode == Mode::Kitty {
                buf.extend_from_slice(format!("\x1b_Ga=d,d=I,i={id},q=2\x1b\\").as_bytes());
            }
            self.sixels.retain(|(i, _, _), _| i != id);
        }
        if !buf.is_empty() {
            out.write_all(&buf)?;
            out.flush()?;
        }
        Ok(())
    }

    /// Take every picture down and out of the terminal's memory: at exit,
    /// on a lock, and when the way of drawing changes.
    pub fn clear(&mut self, out: &mut impl Write) -> io::Result<()> {
        if !self.sent.is_empty() {
            out.write_all(KITTY_DELETE_ALL)?;
            out.flush()?;
        }
        *self = Self::default();
        Ok(())
    }
}

/// Every placement off the screen; the pictures stay in the terminal.
const KITTY_REMOVE_PLACEMENTS: &[u8] = b"\x1b_Ga=d,d=a,q=2\x1b\\";
/// Every placement off the screen and every picture out of memory.
const KITTY_DELETE_ALL: &[u8] = b"\x1b_Ga=d,d=A,q=2\x1b\\";

/// Send `picture` to a kitty-protocol terminal under `id`, as RGBA, in
/// chunks of 4096 base64 characters.
pub fn kitty_transmit(id: u32, picture: &Picture) -> String {
    let data = base64::engine::general_purpose::STANDARD.encode(&picture.rgba);
    let chunks: Vec<&[u8]> = data.as_bytes().chunks(4096).collect();
    let mut out = String::new();
    for (i, chunk) in chunks.iter().enumerate() {
        let more = u8::from(i + 1 < chunks.len());
        let chunk = std::str::from_utf8(chunk).unwrap_or_default();
        if i == 0 {
            out.push_str(&format!(
                "\x1b_Ga=t,f=32,s={},v={},i={id},q=2,m={more};{chunk}\x1b\\",
                picture.width, picture.height
            ));
        } else {
            out.push_str(&format!("\x1b_Gm={more};{chunk}\x1b\\"));
        }
    }
    out
}

/// Show picture `p.id` at the cursor, scaled into `p.cols` × `p.rows`
/// cells, without moving the cursor.
pub fn kitty_place(p: &Placement) -> String {
    format!(
        "\x1b_Ga=p,i={},c={},r={},C=1,q=2\x1b\\",
        p.id, p.cols, p.rows
    )
}

/// `picture` as a sixel image, in the 216 colours of a 6 × 6 × 6 cube,
/// transparent pixels left as the background.
pub fn sixel(picture: &Picture) -> String {
    let index = |x: u32, y: u32| -> Option<u8> {
        let [r, g, b, a] = picture.pixel(x, y);
        (a >= 128).then(|| {
            let [r, g, b] = [r, g, b].map(cube_step);
            36 * r + 6 * g + b
        })
    };
    let mut out = format!("\x1bP0;1;0q\"1;1;{};{}", picture.width, picture.height);
    let mut used = [false; 216];
    for y in 0..picture.height {
        for x in 0..picture.width {
            if let Some(i) = index(x, y) {
                used[i as usize] = true;
            }
        }
    }
    for (i, _) in used.iter().enumerate().filter(|(_, u)| **u) {
        let (r, g, b) = (i / 36, (i / 6) % 6, i % 6);
        out.push_str(&format!("#{i};2;{};{};{}", r * 20, g * 20, b * 20));
    }
    for band in (0..picture.height).step_by(6) {
        let mut colours: Vec<u8> = Vec::new();
        for y in band..(band + 6).min(picture.height) {
            for x in 0..picture.width {
                if let Some(i) = index(x, y)
                    && !colours.contains(&i)
                {
                    colours.push(i);
                }
            }
        }
        for (n, &c) in colours.iter().enumerate() {
            out.push_str(&format!("#{c}"));
            let mut run: Option<(u8, u32)> = None;
            for x in 0..picture.width {
                let mut bits = 0u8;
                for dy in 0..6 {
                    let y = band + dy;
                    if y < picture.height && index(x, y) == Some(c) {
                        bits |= 1 << dy;
                    }
                }
                let ch = 63 + bits;
                run = match run {
                    Some((prev, count)) if prev == ch => Some((prev, count + 1)),
                    Some((prev, count)) => {
                        push_run(&mut out, prev, count);
                        Some((ch, 1))
                    }
                    None => Some((ch, 1)),
                };
            }
            if let Some((prev, count)) = run {
                push_run(&mut out, prev, count);
            }
            if n + 1 < colours.len() {
                out.push('$');
            }
        }
        out.push('-');
    }
    out.push_str("\x1b\\");
    out
}

fn push_run(out: &mut String, ch: u8, count: u32) {
    if count > 3 {
        out.push_str(&format!("!{count}{}", ch as char));
    } else {
        for _ in 0..count {
            out.push(ch as char);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picture(w: u32, h: u32) -> Picture {
        let mut rgba = Vec::new();
        for y in 0..h {
            for x in 0..w {
                if x < w / 2 {
                    rgba.extend_from_slice(&[255, 0, 0, 255]);
                } else if y == 0 {
                    rgba.extend_from_slice(&[0, 0, 0, 0]);
                } else {
                    rgba.extend_from_slice(&[0, 0, 255, 255]);
                }
            }
        }
        Picture {
            width: w,
            height: h,
            rgba,
        }
    }

    fn term(pairs: &[(&str, &str)]) -> Terminal {
        let mut t = Terminal::default();
        for (k, v) in pairs {
            match *k {
                "TERM" => t.term = v.to_string(),
                "TERM_PROGRAM" => t.term_program = v.to_string(),
                "COLORTERM" => t.colorterm = v.to_string(),
                "TMUX" => t.in_tmux = true,
                "KITTY_WINDOW_ID" => t.kitty_window = true,
                "NO_COLOR" => t.no_color = true,
                _ => {}
            }
        }
        t
    }

    #[test]
    fn the_way_of_drawing_follows_the_terminal() {
        let auto = |pairs: &[(&str, &str)]| mode_for(Setting::Auto, &term(pairs), false, false);
        assert_eq!(auto(&[("TERM", "xterm-kitty")]), Mode::Kitty);
        assert_eq!(
            auto(&[("TERM", "xterm-256color"), ("TERM_PROGRAM", "WezTerm")]),
            Mode::Kitty
        );
        assert_eq!(auto(&[("TERM", "foot")]), Mode::Sixel);
        assert_eq!(
            auto(&[("TERM", "xterm-256color"), ("COLORTERM", "truecolor")]),
            Mode::Blocks { truecolor: true }
        );
        assert_eq!(
            auto(&[("TERM", "xterm-256color")]),
            Mode::Blocks { truecolor: false }
        );
        // Inside tmux, half blocks even in kitty.
        assert_eq!(
            auto(&[
                ("TERM", "tmux-256color"),
                ("KITTY_WINDOW_ID", "1"),
                ("TMUX", "x")
            ]),
            Mode::Blocks { truecolor: true }
        );
        // No colours, no pictures; whatever was asked for.
        assert_eq!(auto(&[("TERM", "linux")]), Mode::Text);
        assert_eq!(auto(&[("NO_COLOR", "1")]), Mode::Text);
        let kitty = term(&[("TERM", "xterm-kitty")]);
        assert_eq!(mode_for(Setting::Auto, &kitty, true, false), Mode::Text);
        assert_eq!(mode_for(Setting::Kitty, &kitty, false, true), Mode::Text);
        assert_eq!(mode_for(Setting::Off, &kitty, false, false), Mode::Off);
        assert_eq!(
            mode_for(Setting::Sixel, &term(&[]), false, false),
            Mode::Sixel
        );
        for s in ["auto", "off", "text", "blocks", "kitty", "sixel"] {
            assert_eq!(Setting::parse(s).unwrap().name(), s);
        }
        assert_eq!(Setting::parse("sideways"), None);
    }

    #[test]
    fn a_picture_fits_the_cells_it_is_given() {
        // Half blocks: a cell is one pixel wide and two tall.
        assert_eq!(cells_for(&picture(320, 160), (1, 2), MAX_COLS), (32, 8));
        assert_eq!(cells_for(&picture(24, 12), (1, 2), MAX_COLS), (24, 6));
        assert_eq!(cells_for(&picture(1000, 10), (1, 2), 20), (20, 1));
        // Pixels: 10 × 20 cells.
        assert_eq!(cells_for(&picture(320, 240), (10, 20), MAX_COLS), (22, 8));
    }

    #[test]
    fn half_blocks_carry_two_pixels_a_cell() {
        let rows = block_rows(&picture(4, 4), 4, 2, true, "  ");
        assert_eq!(rows.len(), 2);
        let first = &rows[0].spans;
        assert_eq!(first[0].content, "  ");
        // Red over red on the left; on the right the top row is
        // transparent, so a lower half block in blue.
        assert_eq!(first[1].content, "▀");
        assert_eq!(first[1].style.fg, Some(Color::Rgb(255, 0, 0)));
        assert_eq!(first[1].style.bg, Some(Color::Rgb(255, 0, 0)));
        assert_eq!(first[3].content, "▄");
        assert_eq!(first[3].style.fg, Some(Color::Rgb(0, 0, 255)));
        assert_eq!(first[3].style.bg, None);
        let indexed = block_rows(&picture(4, 4), 4, 2, false, "");
        assert_eq!(indexed[1].spans[1].style.fg, Some(Color::Indexed(196)));
    }

    #[test]
    fn graphics_sequences_are_built_from_pixels_alone() {
        let p = picture(6, 7);
        let kitty = kitty_transmit(9, &p);
        assert!(kitty.starts_with("\x1b_Ga=t,f=32,s=6,v=7,i=9,q=2,m=0;"));
        assert!(kitty.ends_with("\x1b\\"));
        let place = kitty_place(&Placement {
            id: 9,
            x: 3,
            y: 4,
            cols: 5,
            rows: 2,
        });
        assert_eq!(place, "\x1b_Ga=p,i=9,c=5,r=2,C=1,q=2\x1b\\");
        let six = sixel(&p);
        assert!(six.starts_with("\x1bP0;1;0q\"1;1;6;7#"));
        assert!(six.ends_with("-\x1b\\"));
        // Only the characters of the sixel grammar between the start and
        // the end: nothing a sender's bytes could have put there.
        let body = &six[4..six.len() - 2];
        assert!(body.chars().all(|c| c.is_ascii_graphic()));
        assert!(!body.contains('\x1b'));
        // Two bands (seven rows), red then blue in each.
        assert_eq!(six.matches('-').count(), 2);
        // A large transfer is cut into chunks that say more follows.
        let big = picture(64, 64);
        let kitty = kitty_transmit(1, &big);
        assert!(kitty.contains("m=1;"));
        assert!(kitty.contains("\x1b_Gm=0;"));
    }

    #[test]
    fn previews_are_asked_for_once_and_forgotten_with_their_lines() {
        let mut previews = Previews::default();
        let a = PathBuf::from("/d/a.png");
        let b = PathBuf::from("/d/b.png");
        assert!(previews.lookup(&a).is_none());
        assert!(previews.lookup(&a).is_none());
        assert!(previews.lookup(&b).is_none());
        // Latest first, two at a time.
        assert_eq!(previews.take_wanted(), vec![b.clone(), a.clone()]);
        // Being made: not asked for again.
        assert!(previews.lookup(&a).is_none());
        assert!(previews.take_wanted().is_empty());
        previews.ready(a.clone(), None, Some(picture(2, 2)), None);
        let c = PathBuf::from("/d/c.png");
        assert!(previews.lookup(&c).is_none());
        assert_eq!(previews.take_wanted(), vec![c.clone()]);
        let id = previews.lookup(&a).unwrap().id;
        assert!(previews.picture(id).is_some());
        let shown: HashSet<&Path> = [b.as_path()].into_iter().collect();
        previews.retain(&shown);
        assert!(previews.picture(id).is_none());
        assert_eq!(previews.take_evicted(), vec![id]);
        // A preview that finishes after its line went is not kept.
        previews.retain(&HashSet::new());
        previews.ready(b.clone(), None, None, None);
        assert!(previews.entries.is_empty());
    }
}
