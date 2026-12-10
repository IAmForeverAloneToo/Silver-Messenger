# Design note: private mailbox addresses

The record of the decisions behind protocol sections 4.8 and 7.6. Where
this note and the code later disagree, the code wins and this note is
corrected. One-to-one addresses came first, in 1.0.0; a mailbox per group
followed (section 5). Rotation, addresses between one's own devices and
blind tokens come later (see "What is left").

The problem: a relay stores every envelope under its recipient's id, so
its database, and any backup or seized copy of it, says who each message
is for, and together with when each was submitted, who talks to whom.
Sealed sender hides the sender and padding hides the size; the recipient
was left in plain sight.

## 1. What it hides, and what it does not

| What the relay could learn | Before | With addresses, Tor off | With addresses, Tor on |
| --- | --- | --- | --- |
| Who each stored message is for, from its database or a backup | Yes: `to` is the recipient's id | No: `to` is a random address nothing stored ties to an identity | No |
| Who each message is for, live | Yes | Only by matching the network address that reads an address with the one that logs in as an identity | Only by timing |
| Who talks to whom | Yes, from recipients and submission timing | Not from stored data; live, by network address and timing | Mostly no; timing remains |
| When messages are sent and read, and their size | Yes | Yes | Yes |
| A blocked contact's messages | Stored until the recipient drops them | Refused at the address, which the block deleted | The same |

The case this fixes fully is a relay that is seized, ordered to hand over
its data, or backed up and the backup lost. An operator correlating
network addresses in real time is the case only Tor, a VPN or a shared
network fixes, and Tor stays optional and off by default: nothing here
depends on it.

## 2. Decisions

**An address is a throwaway public key.** 32 bytes from an Ed25519 key
pair drawn for the purpose and dropped at once. Being a valid point, it
decodes wherever an id does, so the envelope keeps its shape: `to` holds
an id or an address, and nothing that parses envelopes changes. Being a
key nobody holds, it can never be logged in as.

**The envelope does not change.** Sealing still derives its key from the
recipient device's long-term Diffie–Hellman key, and `to` stays in the
associated data and the signature, so the relay cannot re-address an
envelope to or from an address. The one change on the open side is that
a device opens an envelope whose `to` is one of its own addresses as well
as one whose `to` is its id (`open_bytes_at`); it reports the message as
to its id either way.

**Fetch keys from one seed, addresses drawn.** A device keeps one 32-byte
address seed; the fetch key of the address at index `i` comes from it by
HKDF. The book stores the seed and a table of (address, index, contact
device, contact account, state). The addresses themselves are random, so
anyone who later learns a fetch key learns nothing about the device's
other addresses.

**On the anonymous connection.** Making, reading and deleting an address
happen on the connection that never logs in (7.2); on the logged-in one
the frames are refused, so a client cannot tie its own addresses to its
identity by mistake. Reading is a subscription, proved per connection by
a signature over the relay's host, the challenge nonce and the address,
after which the relay pushes the mail as it does an identity's. A
client that is kept off the anonymous connection (`--submit-authenticated`)
keeps no addresses at all.

**One relay table, one mailbox table.** The relay keeps an `addresses`
table (address to fetch key, made-at and last-used times) and files the
mail at an address in the existing mailbox table under a one-byte prefix,
so quotas, expiry, the total cap and backups work on it unchanged. No
column anywhere ties an address to an identity, a network address or
another address. An address cannot be made under an identity's id, nor
an identity published under an address.

**Per device, per contact device.** Delivery already seals once per
device (14.4). Each device makes one address for each device of each
contact, and seals to each contact device at the address that device
gave it. No address is shared, so the relay can delete on
acknowledgement as it does now.

**Contacts only.** A device makes an address for a contact's device once
a message from that device has advertised `addresses`, and announces it
only after the relay has confirmed it. A stranger is given none: a
request stays on the identity mailbox, where declining and blocking work
as they always have, and an `address` from a stranger is ignored. So
nobody can make a client create addresses on the relay by writing to it.

**`ask` rather than a first-message field.** The design first put the
address in the first message of a session. What shipped hangs it on any
message from a contact device that understands addresses, with an `ask`
flag asking for one back; one message in either direction sets up both.
It needs no change to the session handshake, and it is how an existing
conversation moves over after an upgrade, which the first-message rule
would not have covered.

**A gone address falls back.** Mail to an address the relay no longer
has is refused `not_found`. The sender seals every addressed message
twice from the same body, once to the address and once to the device's
id under the same envelope id, keeps the second in its outbox (on disk,
so a restart does not lose it), and sends it in place of the first when
the relay says the address is gone; then it asks for a new address. So a
lost address costs privacy for a message or two, never the message.

**Blocking deletes.** `/block` deletes on the relay the address made for
each of the blocked account's devices, and forgets theirs. Their next
message to the address is refused; their client falls back to the
device's id, where the block drops it as before. A device that is revoked
or turns out to be gone loses its addresses the same way.

**No rotation yet.** An address lasts as long as the contact. Rotation
limits how long one address gathers history, but a relay watching live
can chain an old address to its successor by timing, so it is hygiene
rather than a guarantee; it comes later.

**Limits move to the address and the client address.** The relay cannot
count per identity on a connection that has none, so: 200 addresses made
an hour per client address (a repeated create costs nothing), 1 000 000
in total, 500 envelopes or 8 MiB queued per address (one person now has
many), 2000 addresses read per connection, `subscribe` frames 10 at once
then one a second, and an address nothing has sent to or read for the
message lifetime (30 days) deleted with what it holds.

## 3. Backups and restore

Neither the seed nor the book goes into a client backup. A restored
client, like a reinstalled one, starts new sessions with its contacts,
and the rule on the other side is: when a contact device starts a session
afresh, forget the address it gave and ask for a new one. Until then mail
for it goes to its device id. The old addresses are no longer read and
expire on the relay after 30 days.

What a contact sent to an old address between the restore and the new
session is lost, as it would be anyway: it was sealed under a session the
restored client no longer has.

On the relay, addresses and the mail at them are in backups (format 3).

## 4. Mixed versions

Each side falls back on its own, as protocol section 15.1 asks:

* A relay without `addresses`: no addresses are made, and clients send
  to device ids as before.
* A contact without the `addresses` capability: never sent an `address`,
  and sent to by device id. A conversation moves over one direction at a
  time as each side upgrades.
* A relay rolled back to a version without addresses refuses mail to
  them as `not_found`, and clients fall back to device ids.

## 5. Group mailboxes

Protocol section 13.11. Fan-out sealed a group message to every member,
so the relay's database said who was in each group as plainly as it had
said who each message was for. Now a group has one mailbox, and a
message goes into it once.

**A capability per epoch, from the exporter.** `cap(e)` and `key(e)`
come from each epoch's MLS exporter under labels of their own. The
relay keeps a hash of `cap(e)` for each epoch and is shown `cap(e)` to
post or read, which every member of the epoch can compute and nobody
else can; it never sees `key(e)`. So the relay keeps no membership list
and needs none: it serves whoever shows the capability, on the
anonymous connection. A member removed at an epoch keeps that epoch's
capability, and the relay shows a reader nothing from a later epoch
than the one its capability is for, so it reads nothing written after
its removal.

**The capability travels with the sequencer.** The committer already
reads `token(e + 1)` from the staged commit; it reads `cap(e + 1)` the
same way and sends its hash with `group_commit`, so the relay learns the
next epoch's capability in the step that makes the epoch. A commit by an
older client brings none, and the first reader refused for it fills it
in with a `group_create` for the epoch it stands at, which only a member
of that epoch can send. That keeps mixed groups working without a
second round trip on every commit.

**Commits are filed by the sequencer, in order.** The commit itself
rides in `group_commit` and is appended under the epoch it leaves in
the same transaction that moves the entry, and a reader is shown
nothing past the first item of a later epoch than its own. So a reader
takes commits strictly in order, and the client's hold queue for
commits from the future (13.6), with its limits and the ways a stranger
could fill it, is not used on this path at all: a handshake from ahead
found in the mailbox is dropped.

**Sealed again, and padded.** An item is the padded group body,
sealed under `key(e)` with the group and epoch as associated data. The
MLS message inside is already encrypted, but its header (group id,
epoch, content type) is not, and the relay would otherwise see which
items are commits and their exact sizes. Items come in the same
160-byte steps as bodies.

**Per leaf, not per group.** A leaf declares `0xF004` when its client
reads the mailbox, and a sender sends envelopes to the leaves that do
not. Nothing is required of the group, so it moves over one member at a
time as clients upgrade, and a member whose relay drops the feature
falls back without the group noticing.

**Falling back.** A refused post becomes the envelopes it replaced; a
commit the relay did not append is sealed to the readers too. The
client remembers the hashes of the last 512 MLS messages it read per
group, so a message that arrives both ways is read once.

**Cursors on the client.** Positions are the relay's, and a client
keeps the last one it read per group and reads from there after every
reconnect, so the relay keeps no per-member state beyond the
connection that is reading. Items expire with mail, after 30 days, and
a group has a cap of its own (10 000 items or 64 MiB, the oldest going
first) inside the relay's total for mail. A member away longer than
that misses a commit and rejoins, as one whose mailbox filled always
did.

**Backups.** Group items and capabilities are in relay backups, which
move to format 4. A relay rolled back to a version without them leaves
them where it cannot reach them, and clients fall back to envelopes.

What it does not hide: which connections, from which network
addresses, read and post to each group, and when. Without Tor, the
readers of a group's mailbox approximate its membership by address
(`THREAT_MODEL.md`). That is less than the per-recipient rows fan-out
left in the database, and the same as what reading a one-to-one
address shows.

## 6. What is left

* **Rotation**, with a `replaces` field.
* **Addresses between one's own devices**, for `sync` copies; linking
  stays on device ids.
* **An invite token on `addr_create`**, for an operator who wants it.
* **Blind tokens**, which would let an identity's budget pay for
  anonymous address creation, and let lookups and key-package fetches
  leave the logged-in connection too.
