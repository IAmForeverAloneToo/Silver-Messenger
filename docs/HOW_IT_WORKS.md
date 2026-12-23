# How it works

What protects a message on its way and at rest, and how the code is laid
out. The wire format and every constant are in
[PROTOCOL.md](PROTOCOL.md); what each of these protects against, and
what it does not, is in [THREAT_MODEL.md](THREAT_MODEL.md).

- [The shape of it](#the-shape-of-it)
- [What protects a message](#what-protects-a-message)
- [What it does not do](#what-it-does-not-do)
- [The code](#the-code)

## The shape of it

```mermaid
flowchart LR
    A["Alice's client<br/>encrypts"] -- "sealed envelope" --> R[("Relay<br/>stores and forwards")]
    R -- "sealed envelope" --> B["Bob's client<br/>decrypts"]
```

Every message is encrypted on the sender's computer and decrypted on
the recipient's. In between it waits on a **relay**, a small server
program somebody runs so that messages can wait while you are offline.
The relay stores and forwards sealed blobs: it cannot read them or forge
them. One relay is one network, and everyone you talk to uses the same
one.

## What protects a message

* **Your id is your key.** An Ed25519 identity key, whose public half
  is the user id, and an X25519 key for Diffie–Hellman. Comparing ids
  is comparing keys, and `/verify` shows a safety number two people can
  read to each other.
* **The relay sees an envelope, not a letter.** Every message is sealed
  to the recipient's key; the sender's id is inside the ciphertext, and
  the envelope is submitted on a connection that never logs in. Bodies
  are padded to 160-byte steps, so a receipt and a short message look
  alike.
* **Mailboxes that name nobody.** Contacts hand each other private
  mailbox addresses, one per device of each contact, and seal to those
  instead of each other's ids, so the relay's database, and a backup of
  it, does not say who each message is for. A group has one mailbox,
  opened by a capability only its members can compute, so a group
  message is filed once and the relay holds no membership list.
* **Forward secrecy, post-quantum.** A session starts with a PQXDH
  handshake (X3DH plus ML-KEM-768) against the recipient's published
  prekeys and continues as a Double Ratchet that does an ML-KEM step
  beside every Diffie–Hellman step: a key stolen tomorrow opens nothing
  read today, a compromise heals within a round trip, and a recording
  kept for a quantum computer stays closed. Session messages between
  current clients carry no signature, so nobody can prove to a third
  party who wrote one. `/session` says what a conversation has.
* **The connection, post-quantum too.** TLS to the relay prefers a hybrid
  of X25519 and ML-KEM-768 (X25519MLKEM768), so what encryption between
  people leaves for the relay to see, such as which mailbox a message is
  for, stays closed to somebody who records the network today for a
  quantum computer later. With an older relay or TLS front the connection
  falls back to a classical exchange.
* **Keys you can check.** The relay keeps a hash-chained log of every
  key it serves; clients replay it, refuse a stale or unlogged key, and
  compare log heads inside their messages, so a relay telling two
  people two stories is caught by the next message between them. A
  contact's key change is announced loudly and clears the verified
  mark.
* **Keys you can retire.** `/rekey` replaces your encryption key under
  the same identity; `/rotate` hands over to a new identity with a
  cross-signed succession contacts re-pin to on their own; `/revoke`
  declares an identity dead with a certificate pre-signed on first run
  and kept in the backup, so a lost key can still be retired.
* **Groups on MLS.** A group is an MLS group (RFC 9420) on a hybrid
  post-quantum suite. Admins add and remove, every member checks every
  change, and group messages are signed inside MLS, so they are not
  deniable.
* **Devices.** A linked device has keys of its own, certified by your
  identity key, which never leaves the computer it was made on. Every
  message is sealed once per device, and a device is revoked by a
  signed statement the relay serves and contacts act on.
* **Files, receipts, edits.** A file travels as encrypted chunks under
  a per-file key carried inside the message; receipts, replies, edits,
  deletions, reactions and timers are content inside the encrypted body
  and look to the relay like short messages.
* **At rest.** Everything in the data directory is encrypted under a
  data key wrapped by the operating system's key store, a passphrase
  (Argon2id), or a security key's `hmac-secret` with its PIN and a
  touch; each file is bound to its name and a generation, so an older
  copy put back into a live directory is refused. `/lock` and the idle
  lock take the keys out of memory.
* **Backups.** `/backup setup` writes the identity, the revocation
  certificate, the contacts, the block list, the settings and the list
  of groups into a folder of your choice, daily or weekly, under twelve
  recovery words shown once (132 bits, so a copy in a synced folder is
  useless without them).
* **Cover traffic**, opt-in and mutual (`/cover on`), sends meaningless
  messages between two contacts at random moments while both are
  around, so the relay cannot tell when they really talk.
* **Tor, if you want it.** The release builds carry Tor, off until you
  turn it on; with it on, the relay sees a Tor exit instead of your
  address ([NETWORK.md](NETWORK.md)).
* **Checked against a model and vectors.** The handshake and the
  ratchet are modelled in Verifpal ([`formal/`](../formal/)), and every
  operation has known-answer vectors ([`docs/vectors/`](vectors/)) that
  the test suite replays and a second implementation can check itself
  against.

The code has had two independent adversarial reviews, published whole
in [audits/](audits/), with the answer to every finding in
[design/audit-response.md](design/audit-response.md) and
[design/audit-response-2.md](design/audit-response-2.md). How the code
measures up against the OWASP ASVS controls is in
[SECURITY_ASSESSMENT.md](SECURITY_ASSESSMENT.md).

## What it does not do

There is no client for a phone, and no window to click in: the client
is a terminal program on purpose, and neither exists yet. There are no
voice or video calls. The relay still sees when you connect, from
where (unless you use Tor), and roughly how much you send; the threat
model is the honest list. The ordered plan is in
[ROADMAP.md](../ROADMAP.md).

## The code

The repository is a Cargo workspace with five crates:

| Crate             | What it is                                                              |
| ----------------- | ----------------------------------------------------------------------- |
| `silver-protocol` | Shared types and all cryptography: identities, key bundles, envelopes   |
| `silver-relay`    | The relay server binary (`silver-relay`)                                |
| `silver-client`   | Client core with no UI: the relay connection and the local store        |
| `silver-tui`      | The terminal client binary (`silver`), built on ratatui                 |
| `silver-key`      | Unlocking with a FIDO2 security key, and the Windows 10 helper mode     |

The relay authenticates clients, stores key bundles and queues
envelopes per mailbox. The client core reconnects by itself and keeps
keys, contacts and history. [CONTRIBUTING.md](../CONTRIBUTING.md) says
how to build, test and propose a change.
