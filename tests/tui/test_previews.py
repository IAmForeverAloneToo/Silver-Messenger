"""Previews of saved files (docs/design/previews.md): what a file is, a
text file's first lines, a picture in half blocks, a warning when the name
misleads; /previews text and off; a picture's text chunks taken out on
/send and kept with /send --original; and, through the kitty protocol, the
picture placed and taken down again."""

import struct
import zlib

from harness import *


def chunk(kind, data):
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))


def png(width, height, text=None):
    """An RGB PNG, red on the left half and blue on the right, with a tEXt
    chunk saying where it was taken."""
    rows = b""
    for _ in range(height):
        rows += b"\x00" + b"".join(
            b"\xff\x00\x00" if x < width // 2 else b"\x00\x00\xff" for x in range(width))
    out = b"\x89PNG\r\n\x1a\n"
    out += chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
    if text:
        out += chunk(b"tEXt", b"Location\x00" + text.encode())
    out += chunk(b"IDAT", zlib.compress(rows))
    out += chunk(b"IEND", b"")
    return out


def main():
    pair = Pair("previews", cols=140, rows=40)
    pair.befriend()
    a, b = pair.alice, pair.bob
    docs = fresh_dir("previews-docs")
    os.makedirs(docs)
    open(os.path.join(docs, "cat.png"), "wb").write(png(16, 8, "51.5007N 0.1246W"))
    open(os.path.join(docs, "kept.png"), "wb").write(png(16, 8, "kept on purpose"))
    open(os.path.join(docs, "notes.txt"), "w").write(
        "\nfirst line\x1b]52;c;ZXZpbA==\x07\nsecond line\nthird line\nfourth line\n")
    open(os.path.join(docs, "holiday.jpg"), "wb").write(b"\x7fELF\x02\x01\x01" + b"\0" * 64)

    b.type("/files auto\r")
    assert b.wait("fetched as they arrive"), "/files auto"

    # A picture loses its location on the way, and alice is told.
    a.type(f"/send {docs}/cat.png\r")
    assert a.wait("without its location and camera details"), "alice told of the stripping"
    assert b.wait("PNG picture, 16 × 8"), "what the picture is"
    saved = open(os.path.join(pair.b_dir, "downloads", "cat.png"), "rb").read()
    assert b"tEXt" not in saved and b"51.5007N" not in saved, "location taken out"
    assert saved.startswith(b"\x89PNG"), "still a PNG"
    if G.ascii:
        # TERM=linux: no colours to draw with, so no picture.
        assert not any("▀" in r for r in b.sc.display), "no half blocks on the console"
    else:
        assert b.wait_for(lambda: sum("▀▀▀▀▀▀▀▀" in r for r in b.sc.display) == 4,
                          what="the picture in four rows of half blocks")

    # --original keeps it as it was.
    a.type(f"/send --original {docs}/kept.png\r")
    assert a.wait("Sent kept.png"), "sent as it is"
    assert b.wait(f"kept.png (") and b.wait_for(
        lambda: os.path.exists(os.path.join(pair.b_dir, "downloads", "kept.png")), what="kept.png saved")
    time.sleep(0.3)
    kept = open(os.path.join(pair.b_dir, "downloads", "kept.png"), "rb").read()
    assert b"kept on purpose" in kept, "--original keeps the text"

    # A text file shows its first lines, with nothing a terminal acts on.
    a.type(f"/send {docs}/notes.txt\r")
    assert b.wait("│ first line" if not G.ascii else "| first line"), "first line"
    assert b.wait("second line") and b.wait("third line"), "three lines"
    assert not b.has("fourth line"), "only three"
    assert b"\x1b]52;" not in b.take_raw(), "no clipboard write reaches the terminal"

    # A program named like a picture is called out.
    a.type(f"/send {docs}/holiday.jpg\r")
    assert b.wait("! named .jpg, but it is a Linux program: do not run it"), "warning"

    # Text only, then nothing.
    b.type("/previews text\r")
    assert b.wait("Previews: what a file is, without pictures"), "/previews text"
    assert b.wait_for(lambda: not any("▀" in r for r in b.sc.display), what="pictures gone")
    assert b.has("PNG picture, 16 × 8"), "the kind stays"
    b.type("/previews off\r")
    assert b.wait("Previews: off"), "/previews off"
    assert b.wait_for(lambda: not b.has("PNG picture"), what="previews gone")
    assert config(pair.b_dir)["previews"] == "off", "remembered"

    # Through the kitty protocol: the picture is sent once and placed, and
    # taken down when previews go off. pyte cannot draw it; the bytes say.
    if not G.ascii:
        b.quit()
        b = Term(pair.b_dir, pair.relay.url, cols=140, rows=40,
                 env=client_env(TERM_PROGRAM="WezTerm"))
        assert b.wait(G.connected + " connected"), "bob back, in a kitty-protocol terminal"
        b.type("/previews auto\r")
        assert b.wait("through the kitty graphics protocol"), "kitty chosen"
        b.key(TAB)
        raw = b""
        deadline = time.time() + 15
        while time.time() < deadline and b"a=p," not in raw:
            b.pump()
            raw += b.take_raw()
            time.sleep(0.1)
        assert b"\x1b_Ga=t,f=32," in raw, "the picture is sent"
        assert b"\x1b_Ga=p," in raw, "and placed"
        b.type("/previews off\r")
        deadline = time.time() + 10
        while time.time() < deadline and b"d=A" not in raw:
            b.pump()
            raw += b.take_raw()
            time.sleep(0.1)
        assert b"\x1b_Ga=d,d=A" in raw, "taken down and out of the terminal's memory"
    pair.stop()


run(main)
