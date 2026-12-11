# Design note: safer contact onboarding

The record of the decisions behind three changes in 1.2.0 to the first
minutes with the program: what the safety number does and does not tell
you (section 2), backups that people actually have (section 3), and
adding someone by a short code read aloud (section 4, with its own note
in [pairing.md](pairing.md)). Where this note and the code later
disagree, the code wins and this note is corrected.

## 1. The problem

Adding someone meant copying a 44-character id, or an invite link, from
one screen to another, and then comparing a 60-digit safety number,
which most people never did. The one backup there was, `silver
--export-backup`, was a command-line flag under a passphrase the person
chose, made by nobody who did not go looking for it, and it held the
keys and the contacts but not the block list, the settings or the
groups. And the advice after a key change, "run /verify", was wrong
after a `/rekey`: the safety number is computed from the identity keys
only, so it does not change when the encryption key does, and comparing
it again proved nothing.

## 2. Safety numbers that say what they mean

**What a mark records.** A contact's verified mark now carries when it
was set and how: by comparing the number (`/verify ok`), by one of the
account's other devices (`sync contact`, or a new device's snapshot), or
by a pairing code read in person or on a call (section 4). `/whois`
shows it. All three are optional fields of the contact; a reader from
before 1.2.0 ignores them, and a later way a version may add is read as
verified all the same.

**After a key change.** The mark is cleared, as before, and the moment
is recorded. The notice and `/verify` no longer send the person to
compare the same number again: they say the number has not changed, and
to ask the contact whether they ran `/rekey` or reinstalled, by a
channel other than this chat, before `/verify ok`. `/rekey` itself tells
the person to let their contacts know it was them.

**At the moments that matter.** `/add` says that an id or link received
in person or on a call is already checked; the first message to an
unverified contact says once that they are not verified yet; `/verify`
numbers the three rows of the number and says all three must match.

## 3. Backups

**Recovery words.** A backup is sealed under twelve words drawn from the
2,048-word BIP-39 English list (132 bits; `silver_protocol::words`).
They are typed as the passphrase is, so the file is the same version-1
format and opens in 1.0 and 1.1 given the words. A word can be typed as
its first four letters, in any case, separated by spaces, dashes or
commas. Argon2id (64 MiB, three passes) stays, for people who choose a
passphrase of their own instead.

**Automatic backups.** `/backup setup <folder> [daily|weekly]` draws the
words, shows them once, stretches them once off the interface thread,
and keeps the derived key in the configuration, which is under the data
key with everything else. From then on the client writes
`silver-backup-<time>-<n>.json` into the folder on its own, through a
temporary file and a rename, and keeps the newest three of its own
files. A failure is said in System and tried again an hour later.
`/backup now`, `/backup daily|weekly|off`, `/backup history on|off` and
`/backup forget` change the plan; `/backup` alone says when the last one
was made. A person with contacts or groups and no backup in thirty days
is reminded at start, once a week at most.

The folder is the person's choice and may be synced to a cloud; the copy
there is useless without the words, which is why words are the default.
A folder inside the data directory is refused: a backup kept with what
it backs up survives nothing.

**More in each.** Beside the identity, contacts, devices and history, a
backup now holds the block list, the declined requests, the settings
(the relay, its pins, the proxy, the theme and the rest of what
`/settings` shows) and the groups the account is in with their admins.
Each is an optional field of the same file, so an older client given a
newer backup restores what it knows of it.

**Groups are listed, not rejoined.** The design proposed an automatic
`rejoin` (protocol section 13.8) after a restore. It is not done: a
member's leaf key is replaced every seven days, so the leaf key in a
backup is usually stale, and a rejoin signed with it is refused. A
restore lists each group with the admins to ask instead, naming them by
the alias the restored contacts give them. The group still holds the old
installation's leaf for that identity, so the admin removes it and then
adds the identity again (`/group remove`, `/group add`); a plain
`/group add` says so, and an invite link does nothing for an identity
that is still a member.

**Restore at first start.** The first-start screen offers "Restore from
a backup" beside making a new identity and linking. It opens the file
with the words or the passphrase, checks it before going on, protects
the data directory anew, and says to stop the old installation if it
still runs: two copies of one identity split its mail.
`--import-backup` does the same from the command line, and
`--export-backup --recovery-words` writes a backup under freshly drawn
words.

## 4. Adding someone by a short code

`/invite code` asks the relay for a nameplate and shows a code such as
`417-maple-walnut`; the other person types `/add code 417-maple-walnut`.
When the codes match, each side is shown the other's id and name and
asked whether the code went between them in person or on a call:
`/pair yes` adds them marked verified, `/pair add` adds them without the
mark, `/pair no` adds nobody. The mark is honest only when the code did
not pass through someone else's channel, which is why the person is
asked rather than the mark set always. The exchange, the relay's part
and what they cost are in [pairing.md](pairing.md).

## 5. What was not done

* Webcam QR scanning: a terminal program has no business with the
  camera, and the QR of an invite link already works with phones.
* A QR of a pairing code, and one-time invite tickets: small, and left
  for later.
* A first-start step that pairs: the getting-started lines name
  `/invite code` instead.
