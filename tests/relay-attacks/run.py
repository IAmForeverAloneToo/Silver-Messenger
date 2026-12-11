"""Attacks on a relay, each a regression test for something a review of
the relay in November 2026 found (see the changelog's Security entries).

Starts its own relay on a free port with a fresh data directory, runs every
attack, and fails if any of them works. Run after building:

    cargo build -p silver-relay && python3 tests/relay-attacks/run.py

The relay binary is taken from SILVER_BIN_DIR (default target/debug).
"""

import base64
import os
import resource
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
from wsclient import WS  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.environ.get("SILVER_BIN_DIR") or os.path.join(ROOT, "target", "debug")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Relay:
    def __init__(self, *extra):
        self.dir = tempfile.mkdtemp(prefix="silver-attack-")
        self.port, self.metrics = free_port(), free_port()
        self.p = subprocess.Popen(
            [os.path.join(BIN, "silver-relay"), "--listen", f"127.0.0.1:{self.port}",
             "--data-dir", os.path.join(self.dir, "data"),
             "--metrics-listen", f"127.0.0.1:{self.metrics}", *extra],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
                return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("relay did not start")

    def rss_mb(self):
        with open(f"/proc/{self.p.pid}/status") as f:
            for line in f:
                if line.startswith("VmRSS"):
                    return int(line.split()[1]) // 1024
        return 0

    def metric(self, name):
        body = urllib.request.urlopen(f"http://127.0.0.1:{self.metrics}/metrics", timeout=5).read()
        for line in body.decode().splitlines():
            if line.startswith(name + " "):
                return float(line.split()[1])
        return None

    def stop(self):
        self.p.terminate()
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.p.kill()
        shutil.rmtree(self.dir, ignore_errors=True)


def b64(n=32):
    return base64.b64encode(os.urandom(n)).decode()


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58(data):
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def random_id():
    """32 random bytes written as an id is. About half are not an Ed25519
    point, which the relay refuses to parse; callers draw again."""
    return b58(os.urandom(32))


# --- the attacks ---------------------------------------------------------


def silent_connections_are_closed(relay):
    """A connection that sends nothing, or an HTTP/2 preface and then
    nothing, used to be held for ever below every limit."""
    held = []
    for payload in (b"", b"PRI", b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"):
        s = socket.create_connection(("127.0.0.1", relay.port))
        if payload:
            s.sendall(payload)
        held.append(s)
    time.sleep(13)  # past the 10 s header timeout
    for s in held:
        s.settimeout(2)
        try:
            data = s.recv(4096)
            # Closed (b"") or answered with an error; never left open.
            assert data == b"" or data.startswith(b"HTTP/1.1 4"), data[:40]
        except socket.timeout:
            raise AssertionError("a silent connection is still open after the header timeout")


def ping_flood_does_not_grow_memory(relay):
    """A client that sends pings and reads nothing made the relay buffer a
    pong for each, without bound."""
    w = WS(relay.port)
    w.recv()
    w.send({"type": "blob_get", "blob": os.urandom(16).hex()})
    w.recv()
    before = relay.rss_mb()
    frame = b"\x89" + bytes([0x80 | 125]) + b"\0\0\0\0" + b"A" * 125
    block = frame * 8000
    w.s.settimeout(5)
    sent = 0
    try:
        for _ in range(300):
            w.s.sendall(block)
            sent += len(block)
    except OSError:
        pass  # the relay gave up on the connection, as it should
    grown = relay.rss_mb() - before
    assert grown < 64, f"relay grew {grown} MB after {sent >> 20} MB of pings"


def reconnecting_does_not_reset_limits(relay):
    """Every per-minute limit used to start full on each connection."""
    taken = 0
    for _ in range(6):
        w = WS(relay.port)
        w.recv()
        for _ in range(80):
            w.send({"type": "group_commit", "group": b64(), "epoch": 1, "token": b64(), "next": b64()})
            if w.recv().get("code") == "rate_limited":
                break
            taken += 1
        w.s.close()
    assert taken <= 35, f"{taken} frames over six reconnects against a limit of 30 a minute"


def empty_chunks_count_against_the_cap(relay):
    """Zero-byte file chunks used to cost a row each and count as nothing."""
    w = WS(relay.port)
    w.recv()
    for i in range(50):
        w.send({"type": "blob_put", "blob": os.urandom(16).hex(), "index": 0, "total": 2, "data": ""})
        w.recv()
    counted = relay.metric("silver_relay_blob_bytes")
    assert counted and counted >= 50 * 1024, f"50 empty chunks counted as {counted} bytes"


def forwarded_for_is_not_believed_by_default(relay):
    """Anything connecting from loopback used to choose its own address."""
    held, refused = [], 0
    for i in range(24):
        try:
            w = WS(relay.port, headers=(f"X-Forwarded-For: 203.0.113.{i}",))
            f = w.recv()
            if f.get("type") == "challenge":
                held.append(w)
            else:
                refused += 1
        except (EOFError, OSError):
            refused += 1
    for w in held:
        w.s.close()
    assert len(held) <= 16, f"{len(held)} connections accepted from one address with forged headers"


def address_creations_are_capped_across_reconnects(relay):
    """Mailbox addresses are made on connections that say nothing of who
    makes them, so the cap on making them goes by the client's address
    and must hold across reconnects (the relay here allows 5 an hour)."""
    made = 0
    for _ in range(4):
        w = WS(relay.port)
        w.recv()
        # A first frame that parses, so the connection is kept.
        w.send({"type": "subscribe", "host": "127.0.0.1", "addrs": []})
        w.recv()
        for _ in range(40):
            w.send({"type": "addr_create", "addr": random_id(), "key": random_id()})
            reply = w.recv()
            if reply.get("type") == "addr_ok":
                made += 1
        w.s.close()
    assert made <= 5, f"{made} addresses made against a limit of 5 an hour"
    assert made > 0, "no address could be made at all"
    assert relay.metric("silver_relay_mailbox_addresses") == made


def subscribe_floods_are_throttled(relay):
    """Each address in a subscribe frame costs the relay a signature check,
    so subscribe frames are limited per connection: a burst, then one a
    second."""
    w = WS(relay.port)
    w.recv()
    answered, limited = 0, 0
    for _ in range(40):
        w.send({"type": "subscribe", "host": "127.0.0.1", "addrs": []})
        reply = w.recv()
        if reply.get("type") == "subscribed":
            answered += 1
        elif reply.get("code") == "rate_limited":
            limited += 1
    assert answered <= 15, f"{answered} of 40 subscribe frames answered at once"
    assert limited >= 25, f"only {limited} of 40 subscribe frames refused"


def group_mailbox_fetches_are_throttled(relay):
    """Each group_fetch costs the relay a capability check against the
    store, and a connection that asks for made-up groups pays for it from
    its own fetch budget: a burst, then a few a second."""
    w = WS(relay.port)
    w.recv()
    answered, limited = 0, 0
    for _ in range(400):
        w.send({"type": "group_fetch", "group": b64(), "epoch": 0, "cap": b64(), "since": 0})
        reply = w.recv()
        assert reply.get("type") == "group_fetch_rejected", reply
        if reply.get("code") == "rate_limited":
            limited += 1
        else:
            answered += 1
    assert answered <= 300, f"{answered} of 400 fetches looked up at once"
    assert limited >= 100, f"only {limited} of 400 fetches refused"


def group_mailbox_posts_need_the_capability_and_a_budget(relay):
    """Anyone can name a group; only a member holds its epoch's capability,
    and guessing at it costs a send each. Nothing is filed."""
    w = WS(relay.port)
    w.recv()
    group = b64()
    w.send({"type": "group_create", "group": group, "epoch": 0, "next": b64(), "mailbox": b64()})
    assert w.recv().get("type") == "group_state"
    refused, limited = 0, 0
    for i in range(80):
        w.send({"type": "group_post", "group": group, "epoch": 0, "cap": b64(),
                "id": f"p{i}", "data": b64(24 + 160 + 16)})
        reply = w.recv()
        assert reply.get("type") == "group_post_rejected", reply
        if reply.get("code") == "rate_limited":
            limited += 1
        else:
            assert reply.get("code") == "forbidden", reply
            refused += 1
    assert refused <= 35, f"{refused} guesses at the capability checked against a limit of 30 a minute"
    assert limited > 0, "guessing went on without limit"
    assert relay.metric("silver_relay_group_items") == 0


def pairing_codes_cannot_be_guessed_twice_or_in_bulk(relay):
    """Each join of a pairing is one guess at its code (section 7.7). The
    first join takes the nameplate, right or wrong, so a guesser gets one
    try per nameplate; and opens and joins together come out of one hourly
    budget per address, kept across reconnects (6 an hour here)."""
    opener = WS(relay.port)
    opener.recv()
    opener.send({"type": "pair_open"})
    opened = opener.recv()
    assert opened.get("type") == "pair_opened", opened
    nameplate = opened["nameplate"]
    first = WS(relay.port)
    first.recv()
    first.send({"type": "pair_join", "nameplate": nameplate})
    assert first.recv().get("type") == "pair_opened"
    tries, refused, limited = 0, 0, 0
    for _ in range(20):
        w = WS(relay.port)
        w.recv()
        w.send({"type": "pair_join", "nameplate": nameplate})
        reply = w.recv()
        if reply.get("type") == "pair_opened":
            tries += 1
        elif reply.get("code") == "exists":
            refused += 1
        elif reply.get("code") == "rate_limited":
            limited += 1
        w.s.close()
    assert tries == 0, f"{tries} more joins took a nameplate someone had joined"
    assert refused <= 4, f"{refused} joins answered against a budget of 6 an hour"
    assert limited >= 16, f"only {limited} of 20 joins over the budget refused"
    assert relay.metric("silver_relay_pairings_joined_total") == 1


def pairing_nameplates_cannot_be_squatted_past_the_cap(relay):
    """Opening nameplates and holding them costs the opener's hourly
    budget, and the relay holds a fixed number at most (4 here), so
    squatting is bounded; nothing of a pairing is written to disk."""
    held = []
    for i in range(12):
        w = WS(relay.port, headers=(f"X-Forwarded-For: 198.51.100.{i}",))
        w.recv()
        w.send({"type": "pair_open"})
        reply = w.recv()
        if reply.get("type") == "pair_opened":
            held.append(w)
        else:
            assert reply.get("code") in ("storage_full", "rate_limited"), reply
    assert len(held) <= 4, f"{len(held)} nameplates open against a cap of 4"
    assert relay.metric("silver_relay_pairings_open") == len(held)
    for w in held:
        w.s.close()
    deadline = time.time() + 5
    while relay.metric("silver_relay_pairings_open") and time.time() < deadline:
        time.sleep(0.1)
    assert relay.metric("silver_relay_pairings_open") == 0, "nameplates outlived their openers"


def pairing_connections_carry_nothing_else(relay):
    """A pairing connection never logs in, so it must not be a way to use
    the relay as an identity or to queue mail."""
    w = WS(relay.port)
    w.recv()
    w.send({"type": "pair_open"})
    assert w.recv().get("type") == "pair_opened"
    for frame in (
        {"type": "lookup", "user_id": "11111111111111111111111111111111"},
        {"type": "blob_get", "blob": os.urandom(16).hex()},
        {"type": "pair_open"},
    ):
        w.send(frame)
        reply = w.recv()
        assert reply.get("code") == "malformed", (frame, reply)
    w.send({"type": "pair_msg", "data": b64(64)})
    assert w.recv().get("code") == "not_found", "a message went somewhere before anyone joined"


def a_shared_address_cannot_take_every_place(relay):
    """Tor users share their exit's address, so the relay lets an address
    on the operator's shared list hold more connections than an ordinary
    one (here 40 instead of 16). The cap must still hold, or one client
    behind an exit holds every place the relay has."""
    held, refused = [], 0
    for _ in range(60):
        try:
            w = WS(relay.port)
            f = w.recv()
            if f.get("type") == "challenge":
                held.append(w)
            else:
                refused += 1
        except (EOFError, OSError):
            refused += 1
    for w in held:
        w.s.close()
    assert 16 < len(held) <= 40, f"{len(held)} connections held from one shared address"
    assert relay.metric("silver_relay_shared_addresses") == 1
    counted = relay.metric('silver_relay_shared_refused_total{reason="connection"}')
    assert counted and counted >= 20, f"{counted} shared refusals counted for {refused}"


# Written by main(): the loopback address, which is where every
# connection in these tests comes from, on the shared-address list.
SHARED_FILE = os.path.join(tempfile.gettempdir(), f"silver-attack-shared-{os.getpid()}.txt")

RELAY_ARGS = {
    address_creations_are_capped_across_reconnects: ("--address-creations-per-hour", "5"),
    pairing_codes_cannot_be_guessed_twice_or_in_bulk: ("--pairings-per-hour", "6"),
    pairing_nameplates_cannot_be_squatted_past_the_cap: (
        "--max-pairings", "4", "--trusted-proxy", "127.0.0.1",
    ),
    a_shared_address_cannot_take_every_place: (
        "--shared-addresses", SHARED_FILE, "--shared-connections-per-address", "40",
    ),
}

ATTACKS = [
    silent_connections_are_closed,
    ping_flood_does_not_grow_memory,
    reconnecting_does_not_reset_limits,
    empty_chunks_count_against_the_cap,
    forwarded_for_is_not_believed_by_default,
    address_creations_are_capped_across_reconnects,
    subscribe_floods_are_throttled,
    group_mailbox_fetches_are_throttled,
    group_mailbox_posts_need_the_capability_and_a_budget,
    pairing_codes_cannot_be_guessed_twice_or_in_bulk,
    pairing_nameplates_cannot_be_squatted_past_the_cap,
    pairing_connections_carry_nothing_else,
    a_shared_address_cannot_take_every_place,
]


def main():
    resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
    failed = 0
    with open(SHARED_FILE, "w") as f:
        f.write("# every connection in these tests\n127.0.0.1\n")
    for attack in ATTACKS:
        relay = Relay(*RELAY_ARGS.get(attack, ()))
        try:
            attack(relay)
            print(f"{attack.__name__}: OK")
        except Exception:
            failed += 1
            print(f"{attack.__name__}: FAILED")
            traceback.print_exc()
        finally:
            relay.stop()
    os.remove(SHARED_FILE)
    if failed:
        print(f"{failed} attack(s) still work", file=sys.stderr)
        sys.exit(1)
    print("no attack worked")


if __name__ == "__main__":
    main()
