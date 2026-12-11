# Installing and updating

How to get the client onto your computer, check that it is the one the
project published, and keep it up to date. Running a relay is in
[OPERATING.md](OPERATING.md); moving a relay between versions is in
[UPGRADING.md](UPGRADING.md).

- [From the release binaries](#from-the-release-binaries)
- [With a package manager](#with-a-package-manager)
- [Notes per platform](#notes-per-platform)
- [Verifying a release](#verifying-a-release)
- [Updating](#updating)
- [From source](#from-source)

## From the release binaries

The [releases page](https://github.com/IAmForeverAloneToo/Silver-Messenger/releases)
carries the client and the relay as one file each per platform. Take
the client for your system:

| System  | File                                                     |
| ------- | -------------------------------------------------------- |
| Windows | `silver-v<version>-x86_64-pc-windows-msvc.exe`           |
| macOS   | `silver-v<version>-aarch64-apple-darwin` (Apple Silicon) |
| macOS   | `silver-v<version>-x86_64-apple-darwin` (Intel)          |
| Linux   | `silver-v<version>-x86_64-unknown-linux-musl`            |
| Linux   | `silver-v<version>-aarch64-unknown-linux-musl`           |

The Linux files are static, so they run on any distribution. Rename the
file `silver` (`silver.exe` on Windows), make it executable on macOS and
Linux (`chmod +x silver`), and point it at a relay once:

```sh
.\silver.exe --relay wss://relay.example.org/ws     # Windows, in PowerShell or Windows Terminal
./silver --relay wss://relay.example.org/ws         # macOS and Linux
```

The relay is remembered, so from then on `silver` alone is enough (on
Windows, double-clicking `silver.exe` works too). A data directory from
an earlier version is picked up as it is.

## With a package manager

Both install the release binaries by their checksum, so what arrives is
what the release page carries.

```sh
brew tap iamforeveralonetoo/silver https://github.com/IAmForeverAloneToo/Silver-Messenger
brew trust iamforeveralonetoo/silver                      # Homebrew asks this of a tap once
brew install silver-messenger                             # macOS and Linux (Homebrew)
sudo apt install ./silver-messenger_<version>_amd64.deb   # Debian and Ubuntu, amd64 or arm64
```

On Windows, on Arch, and anywhere else, take the one file for your
platform from the release page: that is the whole client.

The Debian package puts `silver` and `silver-relay` in `/usr/bin` and
installs the relay's systemd unit without enabling it;
[OPERATING.md](OPERATING.md) says how to run a relay from it.

## Notes per platform

**Windows.** Use [Windows Terminal](https://aka.ms/terminal)
(preinstalled on Windows 11, in the Microsoft Store on Windows 10)
rather than the classic console window. Its fonts have the check marks,
and selection, copy and paste behave as you expect. In the classic
console the client draws ASCII marks (`v`, `vv`, `x`, `..`) by itself;
`/marks` changes that, and `--no-mouse` hands selection and right-click
paste back to the console.

**macOS.** Until a release is notarised (the release notes say), the
first start may be refused. Right-click `silver` and choose Open once,
or run `xattr -d com.apple.quarantine silver`.

**Every platform.** Which terminals are known to work, and what each
draws, is in [TERMINALS.md](TERMINALS.md).

## Verifying a release

`SHA256SUMS` on the release page carries the project's signature, and
every file carries a build provenance attestation from GitHub. With
`minisign.pub` from the repository root:

```sh
minisign -Vm SHA256SUMS -p minisign.pub           # the list is the project's
sha256sum -c SHA256SUMS --ignore-missing          # the file is what was published
gh attestation verify silver-v* --owner IAmForeverAloneToo   # built by the release workflow, from the tagged commit
```

What each proves, how to rebuild a release and compare, and how a
release is made and signed are in [RELEASES.md](RELEASES.md).

## Updating

Inside the client, `/update` asks the releases page and, when there is
a newer release, downloads and checks it in the background while you go
on using the client. When it is ready the System pane says so, and
`/update` again puts it in place of the program and restarts it, asking
for your unlock as after `/lock`. `silver update` from a shell does the
same without the interface.

| Command                          | What it does                                               |
| -------------------------------- | ---------------------------------------------------------- |
| `/update`, `silver update`       | Fetch, check and install the newest release                |
| `silver update --check`          | Say what is available and change nothing                   |
| `silver update --rollback`       | Put back the version the last update replaced              |
| `silver update --to 0.11.0`      | Install a named version; going backwards needs `--yes` too |

Going backwards needs `--yes` because an older client may not read what
a newer one has written in your data directory.

### What an update checks

Either way the release is fetched for your platform and checked four
ways before anything is replaced:

* against the SHA-256 the releases page reports for that file, which
  comes from a different host than the bytes do;
* against the same hash in `SHA256SUMS`, which is what you would check
  by hand;
* against the project's signature over `SHA256SUMS`, using the key built
  into the client from `minisign.pub`, so what decides whether a binary
  may replace yours comes from the source, not from the network;
* and by running the downloaded file with `--version` and requiring the
  version that was expected.

If any of those disagrees, nothing on disk is touched and the message
says what disagreed with what. The download waits in the data
directory, and the version it replaced is kept there too, so nothing but
the program sits where it was installed.

### When the client checks

Nothing is replaced without your `/update` (or `silver update`). With
the release check on (the first start asks; `update_check` in
`config.json`), the download starts by itself once a day. The check is
off unless you turn it on, because a check on a timer tells the release
host your address, that you run Silver Messenger, and when you use it.

`silver --check-release` is `silver update --check` under its older
name. Both, and the daily check, go through the proxy or the built-in
Tor and the extra roots this data directory remembers, as the relay
connection does, so a client whose traffic is routed through Tor does
not step outside it. A protected directory asks for its passphrase so
that they can be read; `--proxy` on the command line answers the
question without it.

### Package managers and old clients

A client your package manager installed is not replaced: `silver
update` says so and prints that manager's own command, since replacing
it there would break its verification and be undone by its next upgrade.

`silver update` arrived in 0.12.0, and a release can only be installed
by a client that has it: 0.11.0 and earlier have no such command, so
moving from one of those to 0.12.0 is done once by hand, from the
releases page or a package manager. Every release after that is one
command.

## From source

You need a Rust toolchain (https://rustup.rs). From the repository root:

```sh
# 1. Run a relay somewhere both parties can reach (defaults to 0.0.0.0:7777)
cargo run --release --bin silver-relay

# 2. Each person runs the client, pointing it at the relay once
cargo run --release --bin silver -- --relay ws://relay.example.org:7777/ws
```

A build from source carries no built-in Tor unless it is asked for:
`cargo build --release --features silver-tui/tor`.
[CONTRIBUTING.md](../CONTRIBUTING.md) says how to build and test a
change.
