<div align="center">

# Silver Messenger

**End-to-end encrypted messaging in your terminal.**

[![CI](https://github.com/IAmForeverAloneToo/Silver-Messenger/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/IAmForeverAloneToo/Silver-Messenger/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/IAmForeverAloneToo/Silver-Messenger?label=release)](https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/latest)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
![Windows, macOS, Linux](https://img.shields.io/badge/runs%20on-Windows%20%7C%20macOS%20%7C%20Linux-informational)

Post-quantum encryption · A relay you host yourself · No accounts, no phone numbers

<img src="docs/images/screenshot.svg" alt="The Silver Messenger client: a chat list on the left, a conversation with check marks on the right" width="820">

</div>

Silver Messenger is a chat program for people who live in a terminal.
Messages are encrypted on your computer and travel through a small
**relay** that you, a friend or your group runs; the relay only ever
stores and forwards sealed envelopes, so it cannot read your messages or
forge them. Your identity is a key made on your computer, not an account
with anyone.

## Highlights

- **Private by design.** Post-quantum forward secrecy (PQXDH and a
  Double Ratchet with ML-KEM), sealed senders, and private mailbox
  addresses, so the relay's database does not say who talks to whom.
- **Groups on MLS.** Group chats run on the MLS standard (RFC 9420),
  and the relay keeps no list of who is in them.
- **Easy to add people.** Read a short code such as `417-maple-walnut`
  to a friend, or share a link or QR code.
- **Everyday features.** Files up to 16 MiB with previews in the chat,
  replies, reactions, edits, disappearing messages, search, read
  receipts and desktop notifications.
- **Several computers, one identity.** Link a laptop to your desktop;
  contacts still see one person.
- **Safe at rest.** Everything on disk is encrypted under your system's
  key store, a passphrase or a FIDO2 security key such as a YubiKey,
  with automatic backups under twelve recovery words.
- **Tor built in, off by default.** `silver --tor` routes everything
  through Tor with nothing to install.
- **Made for terminals.** Mouse and keyboard, themes, a high-contrast
  palette and a reader mode for screen readers. Runs over SSH.

## Install

Every release carries one file per platform on the
[releases page](https://github.com/IAmForeverAloneToo/Silver-Messenger/releases/latest):
download the client for your system and run it. Or use a package
manager:

```sh
# macOS and Linux, with Homebrew
brew tap iamforeveralonetoo/silver https://github.com/IAmForeverAloneToo/Silver-Messenger
brew trust iamforeveralonetoo/silver
brew install silver-messenger

# Debian and Ubuntu, with the .deb from the releases page
sudo apt install ./silver-messenger_<version>_amd64.deb
```

Releases are signed, and `silver update` keeps the client current after
checking each new version against that signature.
[docs/INSTALL.md](docs/INSTALL.md) has the file for each platform,
notes for Windows and macOS, how to verify a download by hand, and how
to build from source.

## Quick start

Point the client at a relay once; it is remembered from then on.

```sh
silver --relay wss://relay.example.org/ws
```

The first start walks you through setting up, then shows your user id.
Inside the client:

```text
/invite code                  # show a code such as 417-maple-walnut to read to a friend
/add code 417-maple-walnut    # ...or type the code a friend reads to you
hello!                        # anything not starting with / is sent to the open chat
/send ~/photo.jpg             # send a file
/group new book-club          # start a group
```

Press `F1` at any time for help. [docs/GUIDE.md](docs/GUIDE.md) walks
through everything, and [docs/COMMANDS.md](docs/COMMANDS.md) lists every
command, key and option.

## Run a relay

A relay is one static binary that needs one open port, runs as an
unprivileged user under a hardened systemd unit, and obtains its own
TLS certificate. A small virtual machine is enough. Pick a way in:

| Way                | In short                                                         |
| ------------------ | ---------------------------------------------------------------- |
| Debian package     | `apt install ./silver-messenger_<version>_<arch>.deb`            |
| Release binary     | One signed file from the releases page                           |
| Installer script   | `deploy/install.sh` builds and sets up everything on the server  |
| Container image    | `ghcr.io/iamforeveralonetoo/silver-relay`, with `deploy/compose.yml` |

```sh
SILVER_DOMAIN=relay.example.org docker compose -f deploy/compose.yml up -d
```

[docs/OPERATING.md](docs/OPERATING.md) is the operator's guide, from the
first install to backups and monitoring, and
[docs/UPGRADING.md](docs/UPGRADING.md) covers moving between versions.

## Security

- [How it works](docs/HOW_IT_WORKS.md): what protects a message, in
  one page.
- [Threat model](docs/THREAT_MODEL.md): what the relay, the network and
  a stolen laptop can and cannot learn.
- [Two independent security reviews](docs/audits/), published whole,
  with an answer to every finding.
- [Reporting a vulnerability](SECURITY.md): privately, please, not in
  the issue tracker.

## Documentation

| Document                                          | What it is for                                       |
| ------------------------------------------------- | ---------------------------------------------------- |
| [FAQ](docs/FAQ.md)                                | Short answers to the questions people ask first      |
| [Installing and updating](docs/INSTALL.md)        | Getting the client, verifying it, keeping it current |
| [Using Silver Messenger](docs/GUIDE.md)           | Contacts, groups, devices, backups, reader mode      |
| [Commands, keys and options](docs/COMMANDS.md)    | Everything the client takes, to look up              |
| [Pins, proxies and Tor](docs/NETWORK.md)          | How the client reaches the relay                     |
| [Terminals](docs/TERMINALS.md)                    | Which terminals work, and how well                   |
| [Operating a relay](docs/OPERATING.md)            | Running your own relay                               |
| [Protocol](docs/PROTOCOL.md)                      | The wire format, for implementers                    |
| [Changelog](CHANGELOG.md) · [Roadmap](ROADMAP.md) | What changed, and what comes next                    |

All of it is indexed in [docs/README.md](docs/README.md).

## Contributing

Bug reports and questions are welcome in the issue tracker.
[CONTRIBUTING.md](CONTRIBUTING.md) says how to build, run the tests
and propose a change.

## License

[AGPL-3.0](LICENSE). You may use, study, share and modify Silver
Messenger freely; if you distribute a modified version, or run a
modified relay for other people over a network, you must offer them its
source under the same terms. The relay serves a link to its source at
`/` for that reason.
