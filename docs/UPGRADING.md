# Upgrading a relay

How to move a relay from one version to the next, roll it back, and move
it to another host, without losing a mailbox. The client updates itself
(`silver update`); this is about the server side. The changes behind
each version are in [CHANGELOG.md](../CHANGELOG.md).

## Before every upgrade

Take a backup and note what you are running:

```sh
silver-relay backup /var/lib/silver-relay/before-0.8.0.backup
silver-relay admin status
```

`silver-relay backup` talks to the running relay through its admin socket
and writes one consistent snapshot of the whole database: identities and
their key bundles, prekeys, queued messages, files on deposit, bans, the
settings changed at runtime, and the counters. The file is written next to
its final name, checked against its own checksum, and only then given the
name, so a file called a backup is a whole one. With the relay stopped the
same command reads the data directory directly (`--data-dir`, which
defaults as it does for the relay).

A backup holds what the database holds: ciphertext, public keys, who is
banned. Keep it as private as the database (the file is created readable
by its owner only) and encrypt it before it leaves the host, with `age`,
`gpg` or the backup tool you already use.

## Upgrading

**With the installer** (a systemd service from `deploy/install.sh`): run
the installer again. It puts the new binary in place, installs the unit file that
came with it, keeps `/etc/silver-relay/relay.env` and adds any setting a
new version needs there, restarts the service and checks that it answers.
Then:

```sh
systemctl status silver-relay
journalctl -u silver-relay -n 50
silver-relay admin status
```

**In a container**: change the image tag in `deploy/compose.yml` (or pull
`latest`) and `docker compose -f deploy/compose.yml up -d`. The database
and the ACME account live on the `data` volume and carry over.

**By hand**: stop the service, replace the binary, install the new
`deploy/silver-relay.service` if it changed (the version notes below say
when), start the service.

Clients keep working across an upgrade: the relay accepts the wire
protocol of older clients, and a client that meets a newer relay uses what
it understands.

## The database and its version

The database is one file, `relay.redb` in the data directory
(`/var/lib/silver-relay` under systemd, `/var/lib/silver-relay` on the
container's volume, `./silver-relay-data` otherwise). From 0.7.0 on it
carries a schema version. At its first start a new relay brings an older
layout up to date in one transaction and says so in the log; a database
from before 0.7.0, which carries no version, is treated as version 0 and
stamped. A relay refuses to open a database stamped with a version newer
than it knows, and says which relay to run instead, rather than misread
it. `silver-relay admin status` shows the version in force.

A backup carries the version it was taken under. A newer relay restores an
older backup and brings it up to date on the way in; a backup taken by a
newer relay is refused with the same message.

## Rolling back

Stop the service, put the previous binary back, and if the previous
version refuses the database (the version notes say when that happens),
restore the backup you took before the upgrade:

```sh
systemctl stop silver-relay
silver-relay restore /var/lib/silver-relay/before-0.8.0.backup \
    --data-dir /var/lib/silver-relay --replace
systemctl start silver-relay
```

`restore` checks the file before it touches anything, moves the database
that was there to `relay.redb.before-restore-<time>` (delete it once the
relay runs as expected), loads the backup into a fresh database, and puts
the old one back if anything goes wrong on the way. It refuses to run
while the relay holds the database, and refuses an existing database
without `--replace`.

Messages that arrived between the backup and the rollback are lost with
the database they were in; their senders' clients keep them and resend
where the protocol allows, but a rollback is a loss to plan for, not a
routine step.

## Moving to another host

1. On the old host: `silver-relay backup relay.backup`, and copy the
   `acme/` directory from the data directory along with it if the relay
   terminates TLS itself. It holds the certificate's private key, which
   clients that pin the relay (`silver --pin`) expect to see again, and
   the ACME account. Copy `/etc/silver-relay/relay.env` too.
2. On the new host: install the same version with the installer (or the
   container), stop it, `silver-relay restore relay.backup --data-dir
   /var/lib/silver-relay --replace`, put `acme/` back in place owned by
   the relay's user, start it.
3. Point the DNS name at the new host. Clients reconnect on their own.

## Version notes

A version not listed here changed nothing for the relay: the same
schema, the same backup format, the same wire. Each note says what the
relay's upgrade changes, then what an operator may be asked about
clients.

| Version | What the relay's upgrade changes |
| --- | --- |
| [1.3.0](#130) | Post-quantum key exchange in the built-in TLS; the schema stays at 3, the backup format at 4 |
| [1.2.0](#120) | Pairing by short code (in memory only), limits for shared addresses; the schema stays at 3, the backup format at 4 |
| [1.1.0](#110) | Group mailboxes: tables of their own, the backup format moves to 4; the schema stays at 3 |
| [1.0.0](#100) | Private mailbox addresses: a table of their own, the backup format moves to 3; the schema stays at 3 |
| [0.25.0](#0250) | axum-server 0.9.2 only; the schema stays at 3 and the backup format at 2 |
| [0.24.1](#0241) | Dependency updates only (axum-server 0.9, redb 4.5); the schema stays at 3 and the backup format at 2 |
| [0.24.0](#0240) | `X-Forwarded-For` is believed only from `--trusted-proxy`; the schema stays at 3 and the backup format at 2 |
| [0.23.1](#0231) | Nothing; the fixes are the client's |
| [0.23.0](#0230) | Nothing; the changes are the client's |
| [0.22.0](#0220) | Dependency updates only; the schema stays at 3 and the backup format at 2 |
| [0.21.0](#0210) | Dependency updates only; the schema stays at 3 and the backup format at 2 |
| [0.20.0](#0200) | Upgrade: TLS and runtime advisories fixed; the Debian package's unit moves to `/usr/lib/systemd/system` |
| [0.19.0](#0190) | A dependency only (rustls); the schema stays at 3 and the backup format at 2 |
| [0.18.1](#0181) | Nothing; on the client, two directories that would not open, open as they are |
| [0.18.0](#0180) | Nothing; `/rekey` on the client republishes a bundle under the same identity |
| [0.17.0](#0170) | One older client it stops taking: a linked device from before 0.16.0 |
| [0.10.1](#0101) | Upgrade: the first review's Critical and High fixes; schema and backup format unchanged |
| [0.10.0](#0100) | Nothing; the everyday features are content inside the envelopes |
| [0.9.0](#090) | The schema moves to 3 and the backup format to 2; rolling back to 0.8.0 needs a restore |
| [0.8.0](#080) | The schema moves to 2, the key transparency log; rolling back to 0.7.0 needs a restore |
| [0.7.0](#070) | TLS in the relay, the admin socket, the schema version (1), metrics and JSON logs, arm64 and a container image |

### 1.3.0

* **Relay: recommended.** The relay's built-in TLS prefers a
  post-quantum key exchange, X25519MLKEM768, and falls back to X25519
  for a client that does not offer it. There is no setting for it, and
  nothing changes on disk: the schema stays at 3, the backup format at
  4, and the certificate, its key and the pins clients hold are the
  same.
* **Relays behind a TLS front.** The front makes the key exchange, so it
  has to offer the post-quantum one itself: Caddy 2.10 or later does,
  and nginx built on OpenSSL 3.5 or later ([OPERATING.md](OPERATING.md)).
  An older front keeps working with the classical one.
* **Clients.** Clients and relays of any version still connect to each
  other. The first TLS message of a client from this version is about
  1,500 bytes instead of 300, which a faulty firewall or proxy on the
  way may drop: a client that connected on 1.2.0 and cannot on 1.3.0,
  from the same network, points there. `silver update --rollback` goes
  back.
* **Building from source** takes longer, for the larger cryptographic
  library, and still needs only a C compiler besides Rust.
* **Rolling back** to 1.2.0 needs no restore. TLS goes back to the
  classical key exchange.

### 1.2.0

* **Relay: recommended.** Pairing by short code
  ([PROTOCOL.md](PROTOCOL.md) section 7.7): the relay offers the
  feature `pairing` and passes a few short messages between two
  connections that never log in. Pairings live in memory only, for ten
  minutes at most, so nothing changes on disk: the schema stays at 3,
  the backup format at 4, and a restart drops the pairings in progress.
  New settings `--pairings-per-hour` and `--max-pairings`, with
  defaults that need no change ([OPERATING.md](OPERATING.md)), and
  metrics for them. Pairing needs anonymous submission; with
  `--anonymous-sends-per-minute 0` or `--pairings-per-hour 0` the relay
  stops offering it.
* **Relays with users over Tor.** `--shared-addresses <FILE>` names
  addresses many people share (Tor exits, or `127.0.0.1` behind an
  onion service), with `--shared-connections-per-address` and
  `--shared-registrations-per-hour` for them. Nothing is shared until
  you name a file; how to fill it is in "Tor users and limits" in
  [OPERATING.md](OPERATING.md). The installer adds none of these to
  `relay.env`, and the unit file is unchanged.
* **What a client may see.** `/invite code` and `/add code` work only
  on a relay that offers `pairing`; on an older one the client says the
  relay does not offer it and points at the invite link. Clients from
  this version can reach the relay through Tor built into them, which
  looks to the relay like any other connection from a Tor exit.
* **Clients.**
  * Built-in Tor is in the release `silver`, off until a person turns
    it on (`--tor`, or "built-in Tor" at the first start's proxy
    question). Going back to 1.1.0 or earlier with it on loses it: an
    older client does not know the setting and connects directly. Turn
    it off first (`silver --no-tor`) and set `--proxy` to a Tor of your
    own, then `silver update --rollback`. Restoring a backup that has
    it on into an older client does the same.
  * A backup made by this version opens in 1.0 and 1.1, which restore
    what they know of it; one under recovery words opens there by typing
    the words as its passphrase. `/backup setup <folder>` plans backups
    that run on their own.
  * A contact removed and added again no longer loses the first
    messages of the return. The fix applies to contacts added from this
    version on; one added before is fixed the next time they are added.
* **Rolling back** to 1.1.0 needs no restore. The relay stops offering
  `pairing`, pairings in progress are dropped, and clients go back to
  invite links. 1.1.0 reads only the variables it knows, so the new
  settings in `relay.env` are ignored rather than refused, and Tor users
  meet the ordinary per-address limits again; give them as variables,
  not as flags on the command line, if a rollback may come.

### 1.1.0

* **Relay: recommended.** Group mailboxes
  ([PROTOCOL.md](PROTOCOL.md) section 13.11). The relay makes tables
  for them at its first start; the schema stays at 3. New settings
  `--no-group-mailbox`, `--max-group-items` and
  `--max-group-mailbox-mib`, with defaults that need no change
  ([OPERATING.md](OPERATING.md)), and metrics for them. Group items
  count toward `--mailbox-storage-mib` with the rest of the mail.
* **Backups** move to format 4, which carries the group mailboxes. This
  version still restores formats 1 to 3; an older relay refuses a
  format 4 backup.
* **What a client may see.** Clients from this version file group
  messages in the group's mailbox and read them there; a member whose
  client is older is sent envelopes as before, so a group moves over
  one member at a time. `--no-group-mailbox` takes the feature away,
  and clients go back to envelopes on their own.
* **Rolling back** to 1.0.0 needs no restore, but the group items are
  left where 1.0.0 cannot reach them, and clients go back to sealing
  group messages to every member. A member who had not yet read a
  commit from the mailbox when the relay rolled back rejoins the group
  ([PROTOCOL.md](PROTOCOL.md) section 13.8).

### 1.0.0

* **Relay: recommended.** Private mailbox addresses
  ([PROTOCOL.md](PROTOCOL.md) sections 4.8 and 7.6). The relay makes a
  table for them at its first start; the schema stays at 3. New settings
  `--address-creations-per-hour`, `--max-addresses`,
  `--max-address-messages` and `--max-address-mib`, with defaults that
  need no change ([OPERATING.md](OPERATING.md)), and metrics for them.
  Mail queued at addresses counts toward the disk the relay needs.
* **Backups** move to format 3, which carries the addresses. This
  version still restores formats 1 and 2; an older relay refuses a
  format 3 backup.
* **What a client may see.** Clients from this version trade addresses
  with their contacts and seal to them; older clients and relays go on
  sending to device ids. `--address-creations-per-hour 0` stops new
  addresses; existing ones are delivered to until they go unused for
  30 days.
* **Rolling back** to 0.25.0 needs no restore, but the addresses and the
  mail queued at them are left where 0.25.0 cannot reach them. Clients
  fall back to sending to device ids as each address turns out to be
  gone, so new mail still arrives; what was queued at an address before
  the rollback is not delivered.

### 0.25.0

* **Relay: optional.** axum-server 0.9.2, in place of the yanked 0.9.1;
  nothing else in it changed.
* **Clients.**
  * A protected data directory moves to a version 3 vault at its first
    unlock. An older client cannot open it afterwards; roll back with
    `silver update --rollback`, which keeps the copy that can.
  * Group invite links made before this version stop working; an admin
    makes a new one with `/group invite`.
  * On Windows 10 without the newer WebAuthn, unlocking with a security
    key refuses to elevate a `silver.exe` kept in a folder its user can
    write to, and asks for the recovery passphrase instead. Move the
    program somewhere only administrators can write (under
    `C:\Program Files`), or have an administrator set
    `AllowSecurityKeyHelperAnywhere` to 1 under
    `HKLM\SOFTWARE\Silver Messenger`. Windows 11 is not affected.

### 0.24.1

* **Relay: optional.** axum-server 0.9 and redb 4.5; nothing else in it
  changed, and the schema and backup format are as they were.
* **Clients.** `/update`. The security key's PIN protocol moves off the
  crypto library with a timing advisory, and the first start shows a
  proxy password as dots.

### 0.24.0

* **Relay: recommended.** The fixes from a security review of the
  relay (see the changelog's `Security` entries).
  Behind a TLS front, check `--trusted-proxy` before upgrading: an empty
  setting no longer means loopback, it means nobody. Running
  `deploy/install.sh` again sets `127.0.0.1,::1` for its own Caddy front
  and clears it for the relay's built-in TLS; a front of your own needs
  `SILVER_RELAY_TRUSTED_PROXY` set to its address in `relay.env`. Leave
  it unset behind Tor or any proxy that does not write the header
  itself.
* **What a client may see.** On a relay with an invite token, a client
  that has not registered is told `invite_required` for lookups until
  it publishes with the token. A `revoke_device` for a device another
  account revoked first is refused until the device claims the account.
* **Rolling back** to 0.23.1 needs nothing: the schema and the backup
  format are unchanged.

### 0.23.1

* **Relay: optional.** Nothing changed in it.
* **Clients.** Fixes to the in-app update's restart, the rollback copy
  and the first start; from 0.23.0, `silver update` from a shell.

### 0.23.0

* **Relay: optional.** Nothing changed in it; the schema stays at 3 and
  the backup format at 2.
* **Clients.** From 0.22.0 or earlier, `silver update` from a shell
  once; from 0.23.0 on, `/update` inside the client. On Windows 10,
  `silver-key.exe` is no longer used and can be deleted.

### 0.22.0

* **Relay: optional.** Dependency updates only (rand, sha2, zbus and
  others), none for an advisory. The schema stays at 3 and the backup
  format at 2, and nothing on the wire changes.
* **Clients.** Nothing to do unless a data directory enrolls a security
  key: its `vault.json` becomes version 2, which 0.21.0 and older refuse
  to read, so every device that opens that directory needs 0.22.0 or
  later first.

### 0.21.0

* **Relay: optional.** Dependency updates only (redb, tokio-rustls,
  hyper-util and others), none for an advisory. The schema stays at 3
  and the backup format at 2, and nothing on the wire changes. The
  "Deploy relay" GitHub workflow is gone; the installer and the
  container image are as they were.
* **Clients.** Nothing to do. Mentions in groups are ordinary text, so
  an older client shows `@` and the start of an id where a newer one
  shows a name.

### 0.20.0

* **Relay: upgrade.** rustls, rustls-webpki, the bundled root
  certificates and tokio move for the advisories the changelog lists,
  among them roots that trusted the distrusted emSign intermediates; a
  relay that terminates TLS itself, or fetches its certificate over
  ACME, carries all of them. The schema stays at 3 and the backup
  format at 2, and nothing on the wire changes.
* **Debian package.** The relay's unit moves from `/lib/systemd/system`
  to `/usr/lib/systemd/system`, and the upgrade moves it; on a merged
  `/usr`, which Debian 12 and Ubuntu 22.04 and later always have, the
  two paths are one and nothing else changes. On
  an older system an enabled relay is linked to the old path: run
  `systemctl reenable silver-relay` after the upgrade, before the next
  boot.
* **Clients.** Nothing to do. The operating system's key store is
  reached a new way on Linux, but every entry is where earlier clients
  filed it, so directories protected that way open as before.

### 0.19.0

* **Relay: a dependency only.** rustls 0.23.45, for RUSTSEC-2026-0285,
  which the changelog describes; the schema stays at 3 and the backup
  format at 2, and nothing on the wire changes.
* **Clients.** The first unlock by this version brings the relay's key
  log as replayed and the outbox into the record of what the directory
  writes, once. A client older than 0.18.1 cannot open the directory
  afterwards, as 0.14.0 could not open one 0.16.0 had written; 0.18.1
  can, and a directory it has been run on is brought in again at the
  next unlock by this version. A user who then sees "not the version
  this directory last wrote" for `transparency.json` or `outbox.json`
  ran 0.18.1 on it without its connecting; `silver
  --reset-rollback-protection` starts the record again from what is on
  disk.

### 0.18.1

* **Relay: nothing.** The schema stays at 3 and the backup format at 2,
  and nothing on the wire changes.
* **Clients.** Two directories that would not open, open as they are: one
  last written by 0.14.0 or earlier that 0.16.0 to 0.18.0 refused with
  "loading the relay's key log: file is not encrypted", and one a client
  older than 0.16.0 was run on after a newer one had opened it, which the
  newer one then refused with "not the version this directory last
  wrote". A client older than 0.16.0 still cannot read such a directory
  and should not be run on it: it stops at `identity.json`, and before
  this version left the directory unreadable for the newer client too.

### 0.18.0

* **Relay: nothing.** The schema stays at 3 and the backup format at 2,
  and nothing on the wire changes: a rekey (`/rekey`) republishes a
  client's bundle with a new key under the same identity, which the
  relay logs and serves as it logs and serves any bundle change. A
  0.17.0 relay serves 0.18.0 clients and the other way round.
* **Clients.** A user still on 0.17.0 who is told a contact's key "is
  not the one pinned" after that contact ran `/rekey`: the older client
  cannot ask which key is published now, and the answer is to update,
  or `/remove` and re-add the contact.

### 0.17.0

* **Relay: one older client it stops taking.** The schema stays at 3
  and the backup format at 2, and nothing about the database changes. A
  linked device from a client older than 0.16.0 publishes its
  certificate without its own signature, which this relay refuses as a
  `bad_signature`, so such a device is unreachable until it updates;
  once it does, it signs its stored certificate on first start and
  publishes again with nothing more to do. Every other client is
  accepted as before. Upgrade the relay first, as ever.
* **Clients.** A primary or an unlinked identity on 0.14.0 registers
  and is served, since what changed for it is inside the encrypted
  body, which the relay never opens; it is that client's *peers* on
  0.17.0 that drop its messages, a message queued before they updated
  included. Tell your users that a client older than 0.16.0 has to
  update to be read.

### 0.10.1

* **Upgrade the relay.** The schema stays at 3 and the backup format at
  2, and nothing on the wire changes, but this release carries the fixes
  for a security review's Critical and High findings, one of which lets
  any identity that can register destroy any other identity's account on
  the relay. Read the `Security` section of
  [CHANGELOG.md](../CHANGELOG.md) before deciding to wait.
* **Name the relay.** A bound login is now checked against the names the
  relay is configured with rather than the `Host` header of the request.
  Those names are the ACME domains, the names in a `--tls-cert`
  certificate, and anything given with `--host` (`SILVER_RELAY_HOST`,
  comma separated). A relay reached under a name it does not otherwise
  know — behind a TLS front, on an onion address, by a bare address —
  must be told that name, or bound logins from its own users fail with
  `bad_signature`. The relay says at start which names it accepts, or
  warns that it knows none and has only the header to go by; the
  installer writes `SILVER_RELAY_HOST` for both TLS routes, so a relay it
  set up needs nothing. Clients from before 0.10.1 are unaffected either
  way, and a 0.10.1 client answers the unbound login only when started
  with `--allow-unbound-login`.
* **Storage.** `--mailbox-storage-mib` (`SILVER_RELAY_MAILBOX_STORAGE_MIB`)
  caps what all mailboxes hold together, 4 GiB by default; the first
  start after the upgrade counts what is already queued, which takes a
  moment on a large database. Envelopes for an identity the relay holds
  no bundle for are refused rather than queued.
* **Device revocations stored under the older rule refuse nothing.** A
  statement is now honoured only while the device's own published bundle
  carries the revoking account's certificate, so what an older relay
  stored is inert without a migration. `silver-relay admin
  unrevoke-device <who>` drops one for good; `admin status` counts them.
* **Clients.** History entries and their update lines gain a `saved`
  field, where a received file was written; a 0.10.0 client ignores it
  and falls back to reading the path out of the line's text, as before.
  Nothing else in the data directory changes. Sending to a contact whose
  bundle carries no forward-secrecy keys is refused rather than sent as
  a plain v1 body, so a contact on a client older than 0.3.0, or one
  behind a relay older than 0.3.0, has to update before you can write to
  them.

### 0.10.0

* **Nothing for the relay.** The schema stays at 3 and the backup format
  at 2; a 0.10.0 relay is a 0.9.0 relay with the same tables, and the
  everyday features (`PROTOCOL.md` section 4.7) are content inside the
  encrypted body the relay never sees. A 0.9.0 relay serves 0.10.0
  clients in full.
* **Clients.** The history files gain update lines (`read`, `edit`,
  `react`, `gone`) after the entries, and a file is rewritten in place
  (atomically, under the same encryption) when a message is removed for
  good by a deletion or a timer. `contacts.json` and `groups.json` gain
  each conversation's timer and `config.json` the encrypted-downloads
  option, all with defaults. Rolling a client back to 0.9.0 is safe: it
  skips the history lines it does not know, keeps them as they are, and
  shows the rest, with edits, reactions and timers unseen until 0.10.0
  runs again; a file received under `/files encrypt on` is ciphertext a
  0.9.0 client cannot open, so turn the option off and `/files decrypt`
  what you need before rolling back. Every 0.10.0 body advertises the
  `edits`, `reactions` and `timers` capabilities and every key package
  and leaf declares the `0xF003` leaf capability; a client refreshes a
  leaf that lacks it at once, so the first start after the upgrade makes
  one commit per active group.

### 0.9.0

* **The schema version moves to 3: key packages, the group sequencer
  and device revocations.** The relay keeps three more kinds of thing
  (`PROTOCOL.md` sections 13 and 14): each identity's MLS key packages
  on deposit, handed out like one-time prekeys; one epoch counter with
  one hash per group, which orders the group's commits and says nothing
  else about it; and each account's signed statements that a linked
  device is no longer its own, served and logged like identity
  revocations. All live in new tables; the migration creates them and
  touches nothing else. **Rolling back to 0.8.0 needs a restore**: 0.8.0
  refuses a version-3 database, as it would leave deposits to go stale,
  every group without its sequencer and every revoked device alive. Take
  the backup before the upgrade.
* **The backup format moves to 2.** A backup taken by 0.9.0 carries the
  new tables; 0.9.0 reads backups in format 1 (0.7.0 and 0.8.0) and 2,
  but 0.8.0 refuses a format-2 backup. So a rollback restores a backup
  taken *before* the upgrade; one taken after it is for 0.9.0 alone.
  Groups whose sequencer moved on since that backup are re-created by
  their members from where they stand (`PROTOCOL.md` section 13), and
  key packages deposited since are deposited again at the next login, so
  a restore costs nothing beyond what it always cost. A device revoked
  since that backup is revoked again by its owner's client, which keeps
  the statement.
* **Devices are served by default.** Every relay on 0.9.0 advertises the
  `devices` feature: it keeps the device list in an account's bundle and
  the certificate in a linked device's, checks the certificate on
  publish, hands a client the linked devices' bundles with the account's,
  takes `revoke_device` from the account and cuts the device off (its
  connection closed, its mailbox and deposits dropped, its logins refused,
  envelopes for it refused). A linked device is one more identity to the
  relay: it counts against `--max-identities`, against the address's
  registrations per hour when it registers, and needs the invite token
  where one is required. There is no switch and no new limit; an account
  lists at most eight devices, and the metrics `silver_relay_devices` and
  `silver_relay_device_revocations_total` say how many there are.
* **Groups are served by default.** Every relay on 0.9.0 advertises the
  `groups` feature; there is no switch, since a group is one small row and
  a key package deposit is a few tens of kilobytes per identity.
  `--max-groups` (default 100 000) caps the sequencer entries, idle ones
  go after 180 days, and the metrics `silver_relay_groups`,
  `silver_relay_key_packages`, `silver_relay_group_commits_total` and
  `silver_relay_group_rejections_total` say how it is going. Clients on
  0.8.0 see none of this and keep working.
* **Clients.** A 0.9.0 client puts MLS key packages on deposit as soon
  as it connects to a relay that serves groups, and advertises `groups`
  in its signed bundle capabilities, so contacts on 0.9.0 can add it to
  groups; against a 0.8.0 relay it does neither and `/group` says the
  relay is too old. Two new files appear in the data directory,
  `groups.json` and `groups.mls`, and group conversations go to
  `history/group-<id>.jsonl`, all encrypted like the rest when the
  directory is protected. Nothing changes for one-to-one messages, and a
  0.9.0 client is never sent a group message by a client that cannot
  see the capability. Rolling a client back to 0.8.0 leaves the three
  files where they are, untouched and unread; the groups in them are
  out of sync by the time 0.9.0 runs again, and their members re-add
  you.
* **Clients and devices.** A 0.9.0 client keeps a device state from its
  first start: `devices.json` in the data directory (the device list it
  publishes and the revocations it issued; on a linked device, the list
  as last synced) and, on a linked device, the account's certificate
  under `linked` in `identity.json`. It advertises `devices` in its
  bundle and in every body, seals each message once per device of the
  recipient's and of its own, and reads the copies its own devices send;
  nothing of this needs a change from the user, and a person with one
  device is what they were. Linking (`silver --link` on the new
  computer, `/devices link` on the old one, or the first-run prompt)
  needs the relay on 0.9.0; a client with devices on an older relay says
  so and works from the primary alone. A contact still on 0.8.0 keeps
  talking to a person with devices: it seals to the account as before,
  and the primary passes the message on. Rolling a client back to 0.8.0
  leaves `devices.json` unread; a primary then publishes a bundle
  without its device list, so contacts on 0.9.0 seal to it alone until
  it is back, while its linked devices keep their certificates and carry
  on when it returns. A linked device cannot be rolled back to 0.8.0
  (0.8.0 does not read the `linked` field and would start as an
  identity of its own); link it again from the primary once it is on
  0.9.0.

### 0.8.0

* **The schema version moves to 2: the key transparency log.** The relay
  now keeps an append-only, hash-chained log of every key bundle change
  and lifecycle statement it serves (`PROTOCOL.md` section 11), in two
  new tables. At its first start 0.8.0 enters one entry for every bundle,
  revocation and succession already in the database, in one transaction,
  and stamps version 2. **Rolling back to 0.7.0 needs a restore**: 0.7.0
  refuses a version-2 database rather than serve key changes it would not
  log, which clients on 0.8.0 would report as the relay hiding entries. So
  take the backup before the upgrade (as always), and restore it if you
  roll back.
* **A restore shortens the log.** A backup carries the log as it stood
  when it was taken. Restoring an older one puts the relay's log back to
  that point; every client that had verified further sees the log go
  backwards, says so ("the relay's key log went backwards"), and replays
  the log from the start. That is the expected consequence of a restore,
  not a fault, but it is one more reason to restore the newest backup you
  have, and to expect clients to mention it once afterwards.
* **Identity lifecycle statements** (revocations and successions) are
  accepted and served; a relay before 0.8.0 drops them, so clients behind
  one learn of a revoked or rotated key only from copies pushed inside
  messages.
* **Clients.** Two clients on 0.8.0 speak protocol v4 to each other (the
  post-quantum ratchet, deniable messages) once each has published a
  bundle through a relay on 0.8.0, and v2 to older peers or through an
  older relay; `/session` says which. `/cover on` is new and off by
  default. Nothing in a client's data directory changes shape; a client
  from 0.7.0 reads and writes the same files, so a downgrade needs no
  restore.

### 0.7.0

* **TLS in the relay.** The relay can obtain and renew its own
  certificate (`--acme-domain`), so Caddy in front is optional. The
  installer keeps an existing Caddy setup unless told `SILVER_TLS=builtin`,
  which stops Caddy and moves the relay to port 443; port 80 is then no
  longer needed. A relay behind Caddy can stay behind Caddy.
* **The admin socket.** `SILVER_RELAY_ADMIN_SOCKET=/run/silver-relay/admin.sock`
  is added to `relay.env` by the installer, and the unit file gains a
  runtime directory and `AF_UNIX` among the allowed address families.
  Installing by hand: copy the new `deploy/silver-relay.service` and
  `systemctl daemon-reload`, or `silver-relay admin` and `silver-relay
  backup` cannot reach the relay.
* **The schema version.** The database is stamped with version 1 at the
  first start. Rolling back to 0.6.0 works without a restore: 0.6.0 does
  not look at the version and ignores the two tables 0.7.0 added (bans and
  runtime settings), so bans and a token set at runtime are simply not
  applied by it.
* **Metrics and JSON logs** are off unless `SILVER_RELAY_METRICS_LISTEN`
  and `SILVER_RELAY_LOG_FORMAT` say otherwise; nothing changes for an
  install that does not set them.
* **Releases carry Linux arm64 binaries and a container image.**
