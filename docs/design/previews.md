# Design note: previews of received files

Written with the code, as the record of the decisions; what ships is
described in README.md, docs/TERMINALS.md and docs/THREAT_MODEL.md.
Where this note and the code later disagree, the code wins and this note
is corrected. Nothing here touches the wire: protocol v4 is unchanged,
and every 1.x peer and relay works with it as before.

## 1. Decisions

**What a preview is.** Under the line of a file that was fetched and
saved, a dim line saying what the file is (`PNG picture, 1024 × 768`,
`PDF document`, `text`), told from its first bytes and never from its
name; a warning where the name says one thing and the bytes another
(`named .jpg, but it is a Linux program: do not run it`); the first
three lines of a text file; and a small picture of a PNG, JPEG, GIF
(first frame) or WebP, at most 40 columns by 8 rows.

**What gets one.** Only a file saved into `downloads/` from a contact or
a group: one the user fetched with `/get`, or whose sender they allowed
with `/files auto`. A file from a message request is never fetched, so
never previewed. A file waiting for `/get` shows what the sender said
(name and size) and nothing more: the sender's description is not
checked against anything until the bytes are here, and a preview drawn
from it would be the sender's word.

**How the picture is drawn.** Three ways, chosen at start and changed
with `/previews`:

* *Half blocks*, the default: `▀` with the upper pixel as the
  foreground colour and the lower as the background, in 24-bit colour
  where `COLORTERM` says the terminal has it and in the 6 × 6 × 6 cube
  of the 256-colour palette otherwise. Ordinary cells, so they scroll,
  wrap, select and vanish like the text around them.
* *The kitty graphics protocol*, for kitty, WezTerm and Ghostty: the
  picture is sent once under an id and placed over rows the layout
  leaves empty.
* *Sixel*, for foot and mlterm: the picture as sixels over the same
  empty rows.

`auto` picks the protocol for the terminals that say who they are, half
blocks inside tmux or screen (they pass graphics through only when set
up to), and half blocks everywhere else. Without colours (`--theme mono`,
`NO_COLOR`, `TERM=linux`) or Unicode (`--ascii`), only the line saying
what the file is. Reader mode draws no screen and shows none of it.

**Photos lose their details on the way out.** `/send` takes EXIF (with
its GPS position), XMP, IPTC, comments and text chunks out of a JPEG or
PNG before it is encrypted, and anything after the picture's end (a
phone's motion clip, a second picture). A JPEG keeps its colour profile
and, as a minimal EXIF of its own, which way up it goes.
`/send --original` sends the file as it is. Other kinds are sent as
they are; the toast says when something was taken out.

**No sender thumbnails.** A preview before fetching would need a
thumbnail inside the file message: a new optional field, decoded on
arrival with no action from the reader, and a body visibly larger for
pictures than for other files. Considered and set aside: it would be
an addition to the file message under `docs/PROTOCOL.md` section 15.1,
and this note adds nothing to the protocol.

## 2. Decoding someone else's bytes

The client decoded no media before this. A preview decodes pictures a
contact sent, so the decoder is attack surface, and it is held to this:

* Pure Rust decoders, each crate used directly rather than through the
  `image` crate, so only the four formats are in the tree: `png`,
  `zune-jpeg` (its SIMD paths off and `set_use_unsafe(false)`), `gif`
  and `image-webp`.
* The size is read from the header first and refused above 8192 pixels
  a side or 64 MiB decoded (16 megapixels at four bytes a pixel), before
  a pixel is allocated; each decoder's own memory limit is set to the
  same. A file is read only when it is no larger than the transfer cap.
* The decoder runs inside `catch_unwind`, on a blocking thread, two at a
  time; a panic costs that file's preview.
* What is kept is the picture scaled down (256 pixels a side for the
  pixel protocols, 80 for half blocks), in memory only. A file saved
  under the data key (`/files encrypt on`) is decrypted in memory, never
  to disk, and the plain bytes are zeroed when dropped.
* A preview stays while some line in memory shows its file. A message
  deleted or run out by its timer takes its preview with it at the next
  tick, and the terminal is told to drop a picture it was sent.

## 3. What reaches the terminal

Half blocks are cells, drawn through the same filter as any text. The
graphics protocols are escape sequences, so they are built here from
decoded pixels alone: the kitty protocol gets RGBA in base64 and the
placement's numbers; sixel gets the palette and the sixel characters.
Nothing of the file's own bytes is ever written to the terminal, which
is why the kitty protocol is not handed the PNG itself, and a text
file's lines go through `printable` like a message.

A placed picture is taken down whenever the frame's pictures change (a
scroll, another chat, the help over it), at exit, on a lock, and when
the way of drawing changes. Under sixel, which leaves pixels until
something is written over their cells, a change redraws the whole
screen. Pictures are drawn only on the alternate screen, which keeps no
scrollback, and only when every row of them is in view.

## 4. Tests

* `silver-client` (`src/preview.rs`): kinds from bytes, the misleading
  name, a text file's first lines with control characters gone, PNGs of
  every colour type, real JPEG, GIF and WebP files made by another
  encoder (`tests/fixtures/preview/`), an EXIF orientation applied, a
  header claiming 60000 × 60000 and one past the memory limit refused
  before decoding, truncated and broken files as errors, metadata
  stripping of JPEG (baseline and progressive, both byte orders) and
  PNG, idempotent.
* The `file_name` fuzz target also reads its input as a file: kind,
  snippet, picture and stripping, with stripping checked idempotent. (A
  target of its own would mean a line in a workflow file; this keeps the
  coverage without one.)
* `silver-tui`: the way of drawing for each terminal, cells for a
  picture, half blocks' colours, the kitty and sixel sequences containing
  nothing but their grammar, previews asked for once and dropped with
  their lines; the renderer showing a preview in each mode and placing
  nothing under the help.
* `tests/tui/test_previews.py`: two clients through a relay; a PNG's
  location chunk gone on the way and kept with `--original`, the
  picture in half blocks, a text file's lines without the escape it
  held, the warning, `/previews text` and `off`; and in a terminal that
  says it is WezTerm, the picture sent, placed and deleted.
