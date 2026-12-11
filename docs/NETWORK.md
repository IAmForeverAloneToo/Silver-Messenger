# Pins, proxies and Tor

How the client reaches the relay, and how to narrow whom it trusts and
who can see that it does. What each of these hides, and what it does
not, is in [THREAT_MODEL.md](THREAT_MODEL.md). Every option here is
listed in [COMMANDS.md](COMMANDS.md#connecting).

- [Pinning the relay's key](#pinning-the-relays-key)
- [Through a proxy or a Tor you run](#through-a-proxy-or-a-tor-you-run)
- [Built-in Tor](#built-in-tor)
- [Bridges, where Tor is blocked](#bridges-where-tor-is-blocked)

## Pinning the relay's key

To trust one key rather than every certificate authority on the
machine, pin the relay's:

```sh
silver --print-pin                 # the pin of the key the relay presents now, and whether its certificate is trusted
silver --pin sha256:…              # remember it; any other key is refused from then on
```

Compare the pin with what the relay's operator published rather than
trusting the first answer. The pin names the relay's own public key, the
first one `--print-pin` prints, and nothing else in the chain: a renewal
that keeps the key needs no change, and a certificate an inspecting
proxy adds to the chain matches nothing.

When the key does change, connecting fails until the new pin is given
(`--pin` again adds it; the list is `relay_pins` in `config.json`).

## Through a proxy or a Tor you run

With Tor running locally, the client sends both relay connections
through it:

```sh
silver --proxy socks5://127.0.0.1:9050
```

The relay's name is resolved by Tor, and each connection gets its own
circuit, so the relay sees two unrelated exit addresses rather than one
address for the authenticated and the anonymous connection. An HTTP
`CONNECT` proxy (`--proxy http://proxy.corp:3128`, or `HTTPS_PROXY`)
works too.

A relay published as an onion service is reached the same way, over
plain `ws://`, which Tor encrypts end to end:

```sh
silver --relay ws://<address>.onion/ws --proxy socks5://127.0.0.1:9050
```

The client refuses an `.onion` relay any other way, rather than hand
its name to the system's resolver.

## Built-in Tor

The release builds of `silver` also carry Tor themselves (Arti, the Tor
Project's Rust implementation), off until you turn it on: `silver
--tor`, or "built-in Tor" when the first start asks about a proxy.
Nothing needs installing, each connection gets a circuit of its own as
above, and the setting is remembered until `silver --no-tor`.

While it is on, nothing the client does connects any other way: not the
relay, not the release check, not `silver update`. If Tor cannot start
or cannot reach the network, the client connects to nothing and says
why, and the status line says how far Tor has got ("via Tor" once it is
ready).

The first start of Tor takes a few seconds to tens of seconds while it
fetches the directory, which it keeps in a `tor` folder in the data
directory for next time. Built-in Tor and a proxy are one or the other:
with Tor on, a proxy is refused rather than quietly used instead.

A build from source has it only with `--features silver-tui/tor`;
without that, `--tor` says so and connects to nothing.

## Bridges, where Tor is blocked

On a network that blocks Tor, the built-in Tor takes bridges:

1. Get bridge lines from https://bridges.torproject.org (or by mail
   from bridges@torproject.org).
2. Give each with `--tor-bridge '<line>'`.
3. For bridges that need a pluggable transport (`obfs4`, `snowflake`,
   `webtunnel`), install the transport program yourself and name it
   with `--tor-transport`. lyrebird covers all three, and Debian
   packages it as `lyrebird`.

Silver Messenger ships no transport programs. Tor Browser already
carries them: with it running, `--proxy socks5://127.0.0.1:9150` uses
its connection, bridges and all, instead of the built-in Tor.
