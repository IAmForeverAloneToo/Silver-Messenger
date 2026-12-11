"""Draw the README's screenshot from the real client.

Starts a relay and two clients the way the tests do, has them talk for
a moment, and writes what alice's terminal shows as an SVG: every cell
as the client drew it, in the colours it chose, inside a window frame.
Nothing on the picture is drawn by hand, so it stays true to the client
when the client changes; run it again after a change to the screen. The
one exception is the relay's address in the status line: the test relay
listens on a local port, and the picture shows an example address in its
place.

    cargo build --workspace
    python3 tests/tui/screenshot.py                # writes docs/images/screenshot.svg
    python3 tests/tui/screenshot.py out.svg

Not a test: tests/tui/run.sh runs only the test_*.py files.
"""

from html import escape

from harness import *

OUT = os.path.join(ROOT, "docs", "images", "screenshot.svg")
COLS, ROWS = 96, 16
CELL_W, CELL_H = 8.4, 18
PAD, BAR = 16, 30

# A dark palette for the colour names and the 16 ANSI colours pyte
# reports; a 256-colour or true-colour cell arrives as hex already.
BG, FG = "#16181d", "#d5d9e0"
NAMED = {
    "black": "#16181d", "red": "#ef6b73", "green": "#8fd18b", "brown": "#e5c07b",
    "blue": "#61afef", "magenta": "#c678dd", "cyan": "#56c8d8", "white": "#d5d9e0",
    "brightblack": "#5c6370", "brightred": "#ff7b84", "brightgreen": "#a6e3a1",
    "brightbrown": "#f2d58f", "brightblue": "#82c0ff", "brightmagenta": "#d79ef0",
    "brightcyan": "#7fdbe8", "brightwhite": "#ffffff",
}


# pyte reports the 16 ANSI colours as xterm's values; draw them softer.
XTERM = {
    "000000": NAMED["black"], "cd0000": NAMED["red"], "00cd00": NAMED["green"],
    "cdcd00": NAMED["brown"], "0000ee": NAMED["blue"], "cd00cd": NAMED["magenta"],
    "00cdcd": NAMED["cyan"], "e5e5e5": NAMED["white"], "7f7f7f": NAMED["brightblack"],
    "ff0000": NAMED["brightred"], "00ff00": NAMED["brightgreen"], "ffff00": NAMED["brightbrown"],
    "5c5cff": NAMED["brightblue"], "ff00ff": NAMED["brightmagenta"], "00ffff": NAMED["brightcyan"],
    "ffffff": NAMED["brightwhite"],
}


def colour(name, default):
    if name in ("default", None):
        return default
    if name in NAMED:
        return NAMED[name]
    if name.lower() in XTERM:
        return XTERM[name.lower()]
    if len(name) == 6 and all(c in "0123456789abcdefABCDEF" for c in name):
        return "#" + name.lower()
    return default


EXAMPLE_RELAY = "wss://example.org/ws"


# Box-drawing characters as lines from the cell's centre, so borders
# join up whatever the font: which of left, right, up, down each reaches.
BOX = {
    "─": "lr", "│": "ud", "┌": "rd", "┐": "ld", "└": "ru", "┘": "lu",
    "├": "udr", "┤": "udl", "┬": "lrd", "┴": "lru", "┼": "lrud",
}


def box(ch, px, py, fg):
    cx, cy = px + CELL_W / 2, py + CELL_H / 2
    ends = {"l": (px, cy), "r": (px + CELL_W, cy), "u": (cx, py), "d": (cx, py + CELL_H)}
    d = " ".join(f"M{cx:.1f} {cy:.1f}L{ends[e][0]:.1f} {ends[e][1]:.1f}" for e in BOX[ch])
    return f'<path d="{d}" stroke="{fg}" stroke-width="1.2" stroke-linecap="square"/>'


def svg(screen, relay_url):
    # The status line names the local test relay; show an example one.
    status = screen.buffer[ROWS - 1]
    line = "".join(status[x].data for x in range(COLS))
    at = line.find(relay_url)
    if at >= 0:
        shown = EXAMPLE_RELAY.ljust(len(relay_url))
        for i, ch in enumerate(shown):
            status[at + i] = status[at + i]._replace(data=ch)
    width = COLS * CELL_W + 2 * PAD
    height = ROWS * CELL_H + 2 * PAD + BAR
    out = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0f}" height="{height:.0f}" '
        f'viewBox="0 0 {width:.0f} {height:.0f}" role="img" aria-label="The Silver Messenger client">',
        f'<rect width="100%" height="100%" rx="10" fill="{BG}"/>',
        f'<rect width="100%" height="{BAR}" rx="10" fill="#22252c"/>',
        f'<rect y="{BAR - 10}" width="100%" height="10" fill="#22252c"/>',
    ]
    for i, c in enumerate(("#ff5f57", "#febc2e", "#28c840")):
        out.append(f'<circle cx="{18 + i * 20}" cy="{BAR / 2}" r="6" fill="{c}"/>')
    out.append(
        f'<text x="{width / 2:.0f}" y="{BAR / 2 + 4}" fill="#8b929e" font-size="12" '
        'text-anchor="middle" font-family="system-ui, sans-serif">silver</text>'
    )
    out.append(
        '<g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, \'DejaVu Sans Mono\', monospace" '
        'font-size="14">'
    )
    top = BAR + PAD
    for y in range(ROWS):
        row = screen.buffer[y]
        # Runs of cells that look the same share a background.
        x = 0
        while x < COLS:
            cell = row[x]
            fg, bg = colour(cell.fg, FG), colour(cell.bg, None)
            if cell.reverse:
                fg, bg = bg or BG, fg
            style = (fg, bg, cell.bold)
            end = x + 1
            while end < COLS:
                nxt = row[end]
                nfg, nbg = colour(nxt.fg, FG), colour(nxt.bg, None)
                if nxt.reverse:
                    nfg, nbg = nbg or BG, nfg
                if (nfg, nbg, nxt.bold) != style:
                    break
                end += 1
            text = "".join(row[i].data for i in range(x, end))
            px, py = PAD + x * CELL_W, top + y * CELL_H
            if bg:
                out.append(
                    f'<rect x="{px:.1f}" y="{py:.1f}" width="{(end - x) * CELL_W:.1f}" '
                    f'height="{CELL_H}" fill="{bg}"/>'
                )
            # Each word at its own column, stretched to exactly its
            # cells, so a font with other widths keeps the grid.
            weight = ' font-weight="bold"' if cell.bold else ""
            for run in re.finditer(r"─+", text):
                # A horizontal run is one line, not a dash per cell.
                x0, x1 = PAD + (x + run.start()) * CELL_W, PAD + (x + run.end()) * CELL_W
                out.append(
                    f'<path d="M{x0:.1f} {py + CELL_H / 2:.1f}H{x1:.1f}" stroke="{fg}" stroke-width="1.2"/>'
                )
            for i, ch in enumerate(text):
                if ch in BOX and ch != "─":
                    out.append(box(ch, PAD + (x + i) * CELL_W, py, fg))
            text = "".join(" " if ch in BOX else ch for ch in text)
            for word in re.finditer(r"\S+", text):
                wx = PAD + (x + word.start()) * CELL_W
                out.append(
                    f'<text x="{wx:.1f}" y="{py + CELL_H - 5:.1f}" fill="{fg}"{weight} '
                    f'textLength="{len(word.group()) * CELL_W:.1f}" lengthAdjust="spacingAndGlyphs">'
                    f"{escape(word.group())}</text>"
                )
            x = end
    out.append("</g></svg>")
    return "\n".join(out) + "\n"


def main():
    pair = Pair("screenshot", cols=COLS, rows=ROWS)
    pair.befriend()
    a, b = pair.alice, pair.bob

    a.type("/group new book-club\r")
    assert a.wait("you are an admin"), "group made"
    time.sleep(0.5)
    a.type("/go bob\r")
    assert a.wait("forward secret"), "back with bob"

    b.type("are we still on for Thursday?\r")
    assert a.wait("still on for Thursday"), "question arrives"
    a.type("/reply yes! 7pm, I'll bring the book\r")
    assert b.wait("bring the book"), "answer arrives"
    b.type("perfect, see you then\r")
    assert a.wait("see you then"), "last line arrives"
    a.type("and your notes on chapter 9, if you made any\r")
    assert b.wait("chapter 9"), "the notes line arrives"
    b.type("I did, three pages of them\r")
    assert a.wait("three pages"), "the answer arrives"
    assert a.wait_marks("chapter 9", G.delivered, timeout=40), "read mark"

    # Let the last receipt and redraw settle before the picture.
    time.sleep(1.5)
    Term.pump_all()
    path = sys.argv[1] if len(sys.argv) > 1 else OUT
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(svg(a.sc, pair.relay.url))
    a.show("screenshot")
    print(f"wrote {path}")
    pair.stop()


if __name__ == "__main__":
    run(main)
