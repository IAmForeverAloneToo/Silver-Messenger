# Silver Messenger protocol

This is the wire format and the cryptography as implemented on `main`. It
is written so that a second implementation could interoperate with this one
without reading the source; where the source and this document disagree,
the source is the bug. Byte encodings, domain strings and constants are
given exactly. From version 1.0 it is frozen as protocol v4, and
section 15 says what a 1.x release may still add.

Five protocol versions coexist, all inside the same envelope, so a relay
cannot tell them apart from the outside. **v1** is the sealed-envelope
format of the first release: a signed plain body. **v2** adds prekeys
and forward-secret sessions inside it. **v3** makes the session
handshake a hybrid of X3DH and ML-KEM-768 (PQXDH-style), which changes
only the bundle's prekeys, the `init` header and the session-key
derivation, so the body stays `v: 2`. **v4** adds an ML-KEM step to
every ratchet step and drops the sealed-layer signature, which makes
the session deniable. **v5** is the group body: one MLS message,
unsigned at the sealed layer as well. A client speaks v4 to a peer whose
bundle carries ML-KEM keys and advertises `pq_ratchet`, and v2 (with the
v3 handshake where the bundle has ML-KEM keys) to any other peer with
prekeys; section 8 says when the plain v1 body is still sent.

Notation: `||` is concatenation, `BE` is big-endian, `b64` is standard
padded base64, `b58` is Bitcoin-alphabet base58. All JSON is UTF-8 text; a
reader must ignore fields it does not know.

## 1. Identities and keys

| Key | Algorithm | Purpose |
| --- | --- | --- |
| Identity key `IK` | Ed25519 | Signs everything below. Its public key **is** the user id, shown as b58 (44 characters). |
| Long-term DH key `IKdh` | X25519 | The sealed-envelope layer and the X3DH handshake. |
| Signed prekey `SPK` | X25519 | Medium-term X3DH key, rotated weekly, signed by `IK`. |
| One-time prekey `OPK` | X25519 | Single-use X3DH key, unsigned, handed out once by the relay. |
| Ephemeral keys | X25519 | Fresh per envelope (`EK_env`) and per handshake (`EK`). |
| Ratchet keys | X25519 | Fresh per Double Ratchet step. |

Every signature is over a domain-separated message:

```text
sign(domain, m) = Ed25519_sign(IK, domain || 0x00 || m)
```

verified with Ed25519 strict verification. Domains are ASCII strings
without the terminating byte.

Every X25519 output is rejected if it is all zero (a non-contributory
low-order point).

A user id and a group id are 32 bytes, so their base58 form is 44
characters at most. A reader refuses longer text as malformed *before*
decoding it: base58 decoding is a big-integer conversion whose cost
grows with the square of the length, and ids are parsed from frame
fields that a relay reads before it has authenticated anybody and that a
client reads from whatever the relay sends.

## 2. Key bundle

What a relay stores for a user and serves on lookup:

```json
{
  "user_id":   "<b58 IK public key>",
  "dh_public": "<b64 IKdh public key>",
  "signature": "<b64 64 bytes>",
  "prekeys": {                              // v2 clients only
    "signed":   { "id": 123, "public": "<b64>", "created_at_ms": 0, "signature": "<b64>" },
    "one_time": [ { "id": 456, "public": "<b64>" } ],
    "pq_signed":   { "id": 789,  "public": "<b64 1184 bytes>", "created_at_ms": 0, "signature": "<b64>" },   // v3 clients only
    "pq_one_time": [ { "id": 1011, "public": "<b64 1184 bytes>", "created_at_ms": 0, "signature": "<b64>" } ]
  }
}
```

* `signature = sign("silver-messenger/v1/key-bundle", dh_public)` (the raw
  32 bytes). This is unchanged from v1 and does not cover `prekeys`, so a v1
  reader verifies a v2 bundle after ignoring the field it does not know.
* An identity may replace `dh_public` without becoming a new identity
  (`docs/design/dh-rotation.md`): it publishes a bundle with the new key
  under a fresh `signature`, and the relay logs the change like any other
  (section 11). A reader that has the identity pinned treats a different
  `dh_public` as a **key change** — sessions with that peer are dropped
  and the person is told — whichever way it learns of it: from a lookup
  before sending, or from a session the peer started (section 5.4). The
  identity key is what the safety number is made of, so it does not move.
* `prekeys.signed.signature = sign("silver-messenger/v2/signed-prekey",
  id (4 BE) || public (32) || created_at_ms (8 BE))`.
* One-time prekeys are not signed. A relay cannot use a substituted one to
  read anything (section 5), only to deny the extra forward secrecy it
  brings.
* `pq_signed` and each entry of `pq_one_time` are ML-KEM-768 encapsulation
  keys (FIPS 203 `ek`, 1184 bytes), with `signature =
  sign("silver-messenger/v3/pq-prekey", id (4 BE) || public (1184) ||
  created_at_ms (8 BE))`. Unlike X25519 one-time keys these *are* signed:
  a substituted ML-KEM key would hand whoever planted it the post-quantum
  half of the secret. A reader rejects a key of any other length before
  checking the signature. `pq_signed` is rotated and retained like
  `signed` (section 8); `pq_one_time` is handled like `one_time`, with at
  most 50 on deposit.
* On a `publish`, `one_time` lists every one-time key the client still
  holds (at most 200). On a `lookup_result` it holds at most one, chosen
  and then forgotten by the relay, and only for clients that themselves
  published prekeys on that connection. `pq_one_time` follows the same
  rule.
* Prekey ids are 32-bit, non-zero, unique per user among live keys of every
  kind; this implementation picks them at random.
* A relay without the `pq_prekeys` feature (7.3) drops `pq_signed` and
  `pq_one_time` when it re-serialises the bundle, so sessions through it
  are v2. Clients show which handshake a session got.
* From 0.8.0 a bundle may also carry a signed capability list:
  ```json
  "caps": ["pq_ratchet"],
  "caps_signature": "<b64 64 bytes>"
  ```
  with `caps_signature = sign("silver-messenger/v4/bundle-caps", dh_public
  (32) || caps.join("\n"))`. A capability name is one or more of
  `[a-z0-9_]`, which is what makes that join unambiguous: no name can hold
  the separator, so `["a", "b"]` and `["a\nb"]` are not two readings of
  one signature, and a bundle whose list carries a name outside the set is
  refused rather than read as advertising nothing. (The names are
  length-prefixed in the transparency leaf already; the signed bytes keep
  the join for the whole of v4, section 15.) `pq_ratchet` says the client
  reads v4 bodies (section 4.2). The signature lets a peer trust the
  advertisement even though the relay serves it; a relay that drops the
  fields only downgrades the session to v3, which the clients show, and
  one that adds them cannot forge the signature. A client publishes
  `pq_ratchet` only when it also publishes ML-KEM keys, since v4 needs the
  post-quantum handshake. A relay older than 0.8.0 drops the two fields
  when it re-serialises the bundle, so the post-quantum ratchet needs a
  relay that keeps them. From 0.9.0 the list may also carry `groups`: the
  client keeps MLS key packages on deposit and reads group bodies (section
  13); a client adds a contact to a group only when the contact's bundle
  says so. And `devices`: the client reads `sync` content from its own
  devices and may be sent to per device (section 14).
* From 0.9.0 a bundle may also carry the account's signed device list
  (`devices`, `devices_signature`) or, on a linked device's bundle, the
  account's certificate for it (`device_of`); section 14 gives them. A
  relay older than 0.9.0 drops the three fields when it re-serialises
  the bundle.

## 3. Envelope (the sealed-sender layer)

What a relay sees and routes:

```json
{ "id": "<uuid>", "to": "<b58 recipient id>",
  "ephemeral_public": "<b64 EK_env public>",
  "nonce": "<b64 24 bytes>", "ciphertext": "<b64>" }
```

Sealing `body` (the bytes of section 4) from `A` to `B`:

```text
EK_env       = fresh X25519 key pair
shared       = X25519(EK_env.secret, IKdh_B)
key          = HKDF-SHA256(salt = none, ikm = shared,
                 info = "silver-messenger/v1/xchacha20poly1305" || EK_env.public || IKdh_B)   -> 32 bytes
nonce        = 24 random bytes
signature    = sign_A("silver-messenger/v1/envelope", to || EK_env.public || nonce || body)
plaintext    = IK_A.public (32) || signature (64) || body
ciphertext   = XChaCha20-Poly1305(key, nonce, plaintext, aad = to (32) || EK_env.public (32))
```

`to` and `IK_A.public` are the raw 32-byte keys. `to` is the recipient
device's id, or a mailbox address that device made and gave the sender
(7.6); the sealing is the same either way, keyed to the device's
`IKdh` whatever `to` says, and the recipient opens an envelope whose `to`
is its own id or one of its own addresses and nothing else. The relay
sees only the 32 bytes, and an address names nobody. The recipient decrypts,
splits off the sender id and signature, verifies the signature with the
sender id, and only then decodes the body. Because the signature covers
`to`, the ephemeral key and the nonce, an envelope cannot be re-addressed or
replayed as a different envelope; because the sender id is inside the
ciphertext, the relay never learns it.

Limits: `body` at most 32 768 bytes; `ciphertext` at most 33 904 bytes;
a WebSocket frame at most 131 072 bytes. The `body` limit is on the bytes
after padding (section 4), which round up to a multiple of 160, so the
most a body can carry before padding is 32 640 bytes; an encoded body
between the two is refused as too large rather than truncated.

A recipient that has replaced its Diffie–Hellman key keeps the old one
for 30 days — the time a relay holds an undelivered message
(`DEFAULT_MESSAGE_TTL`) — and opens an envelope under whichever of the
two the key derivation's binding of the recipient key makes work, so an
envelope a sender sealed to the old key before seeing the change, or
that sat in the mailbox, still opens. The old secret is then erased
(`docs/design/dh-rotation.md` section 5).

## 4. Body

The body is JSON. Its version is the integer field `v`, absent (0) or 1 for
a plain body, 2 for a ratchet body, 4 for a ratchet body that runs the
post-quantum ratchet and is deniable (no sealed-layer signature), and 5
for a group body, which carries one MLS message and is unsigned at the
sealed layer as well (section 13). Other values are rejected. (There is
no v3 body: the post-quantum *handshake* of 0.6.0 kept `v: 2`, since it
changes only what goes into `init`.)

**Padding.** An encoded body is padded with trailing ASCII spaces (0x20)
to a multiple of 160 bytes (clients from 0.6.0). JSON ignores trailing
whitespace, so a padded body decodes like an unpadded one and vice versa,
which is what keeps older and newer clients talking. The ciphertext is the
body plus a fixed 112 bytes, so a relay sees envelope sizes in 160-byte
steps: a medium message and a read receipt for one message are the same
size on the wire, two blocks, and only a text of a dozen characters or
so is a block smaller. (Until 0.16.0 put the message's id inside every
body, a receipt fitted in one block too.) A ratchet body is padded twice,
once as the inner plain body and once around it.

### 4.1 Plain body (v1)

```json
{ "sent_at_ms": 1700000000000, "epoch": 8271, "seq": 12,
  "content": { "type": "text", "body": "hello" },
  "caps": ["receipts", "files"],
  "head": { "index": 4093, "hash": "<b64 32 bytes>" },
  "device": { ... }, "id": "<message id>" }
```

`seq` counts messages from this sender to this recipient from 1; `epoch` is
a random 64-bit value fixed for one installation, so a reinstall (which
restarts `seq`) is distinguishable from a replay. `seq = 0` means the sender
does not number messages. `caps` (absent or empty on clients before 0.4.0)
is described in 4.3. `head` (absent on clients before 0.8.0 and on clients
whose relay keeps no log) is the head of the relay's transparency log as
the sender last verified it, for the recipient to compare with its own
(section 11); inside the encrypted body, the relay can neither read nor
alter it. `device` (absent from a primary and from clients before
0.9.0) is the sender's device certificate when the sender is a linked
device (section 14), and `id` the id the message goes by, required since
0.17.0.

`id` is the message's own name, sealed inside the body where the AEAD
covers it. The envelope's `id` is not: it is chosen after the ciphertext
is made and no signature or AEAD reaches it, so a relay may put any
value there, and a recipient that filed the message under the envelope's
id would leave the sender's later edits, deletions, reactions and
receipts, which all name the sender's id, matching nothing. A sender
mints the id first and puts it in both places; a recipient takes the
body's, and refuses a body without one.

The two ids are equal for a message and *differ by design* for a copy to
one of the sender's own devices (section 14): the body names the message
being copied and the envelope keeps a fresh id of its own, which is what
the relay de-duplicates on. Since 0.17.0 `id` is required; 0.16.0 sent
it and accepted its absence, and clients before 0.16.0 wrote it only on
device copies, so a message from one of those is refused.

`content.type` is one of `text`, `receipt` (4.4), `file` (4.5),
`revocation` and `succession` (section 10), `sync`, `provision` and
`device_revocation` (section 14); unknown types are rejected by this
implementation, which is why a sender uses a kind beyond `text` only
towards peers that advertised the matching capability (4.3), and `sync`
and `provision` only towards devices of its own.

### 4.2 Ratchet body (v2 and v4)

```json
{ "v": 2,
  "session": "<b64 16 bytes>",
  "init": { "identity_dh": "<b64 IKdh_A>", "ephemeral": "<b64 EK_A>",
            "signed_prekey_id": 123, "one_time_prekey_id": 456,
            "pq_prekey_id": 1011, "kem_ciphertext": "<b64 1088 bytes>",     // optional; the pq_ pair is the v3 handshake
            "identity_dh_signature": "<b64 64 bytes>" },                    // v4 only (§4.2.1)
  "message": { "header": { "dh": "<b64>", "pn": 0, "n": 3,
                           "kem": "<b64 1184 bytes>",                       // v4 only (§6.1)
                           "kem_ct": "<b64 1088 bytes>" },                  // v4 only, and not on the first chain of a direction
               "ciphertext": "<b64>" } }
```

`message.ciphertext` decrypts (section 6) to the bytes of a **plain body**
(4.1), so everything a v1 message carries, including `seq` and `epoch`, is
carried unchanged one layer deeper. `init` is present on every message the
initiator sends until it has received a message on the session; a responder
that already has the session ignores it. `pq_prekey_id` and
`kem_ciphertext` are present together or not at all.

A **v2** body is signed at the sealed layer (section 3) like a plain body,
carries no `kem`/`kem_ct`/`identity_dh_signature`, and its handshake is
X3DH or PQXDH. It stays `v: 2` for the post-quantum handshake, since a v2
responder can never be asked to answer one anyway (it publishes no ML-KEM
keys) and nothing else about the body changes.

A **v4** body runs the post-quantum ratchet (section 6.1) and is **not**
signed at the sealed layer (the sealed-sender signature is 64 zero bytes),
which makes it deniable (section 9). Two things make up for the missing
signature: the session's own AEAD, which only the two endpoints can
produce, and `init.identity_dh_signature` (§4.2.1). A client sends v4 only
to a peer whose bundle both publishes ML-KEM keys and advertises the
`pq_ratchet` capability (section 8); otherwise it sends v2 (or v1 to a peer
with no prekeys).

#### 4.2.1 Handshake key-binding (v4)

Because a v4 body is not signed, nothing at the sealed layer ties the
initiator's `identity_dh` to the identity id it claims to be from. So the
v4 `init` carries `identity_dh_signature`: the initiator's identity-key
signature over `identity_dh` under the domain `silver-messenger/v1/key-bundle`
— the very signature its key bundle (section 2) carries. The responder
verifies it against the sender id (the id inside the sealed layer) before
deriving the session, and refuses the handshake if it is missing or wrong.
This is deniable: the signature is over the sender's own public key, is
published in every bundle, and says nothing about who was talked to. It
prevents a third party from substituting its own `identity_dh` (and so its
own DH1) to impersonate the sender while claiming their id.

What it does not prevent, and what the *client* must therefore check:
the signature proves that whoever built the handshake holds the
sender's identity key, not that `identity_dh` is the key that identity
publishes now. Somebody with a copy of the identity key can sign a
fresh `identity_dh` of their own, publish nothing, and start a session
that verifies; somebody with the secret half of a key the identity has
since replaced holds a signature over it that stays valid. Section 5.4
gives the rule a responder applies: a key equal to the pinned one is
taken at once, a key that contradicts the pin is checked against the key
the relay publishes before the message is delivered, and a client with
nothing pinned starts the session, as trust on first use always does.

### 4.3 Capabilities

`caps` lists, inside the encrypted body, what the sending client
understands beyond `text`. A recipient remembers the most recent list per
peer and sends a content type only to peers whose last message carried the
matching capability. The list is protected like the rest of the body, so
the relay does not learn which clients have which features.

| Capability | Meaning |
| --- | --- |
| `receipts` | Understands `receipt` content and wants to be sent it. |
| `files` | Understands `file` content and can fetch blobs (section 7.5). |
| `padded_files` | Cuts a fetched file to its announced `size`, so the sender may pad the last chunk (4.5). |
| `lifecycle` | Understands `revocation` and `succession` content: identity-lifecycle statements pushed inside a message (section 10). |
| `cover` | Understands `cover` content and wants it: the client's user has cover traffic on (4.6). Advertised only while that is so. |
| `devices` | Seals every message to every device of the recipient's it knows of (section 14), so the recipient's primary need not pass it on to its other devices; understands `device_revocation` content; and reads `sync` content from its own devices. Advertised always from 0.9.0. |
| `edits` | Understands `edit` and `delete` content (4.7). Advertised always from 0.10.0. |
| `reactions` | Understands `reaction` content (4.7). Advertised always from 0.10.0. |
| `timers` | Understands `timer` content (4.7). Advertised always from 0.10.0. |
| `addresses` | Understands `address` content and reads its mailbox addresses (4.8, 7.6). Advertised while the client keeps addresses, reads them on the anonymous connection, and its relay offers `addresses` and `anonymous_send`. |

### 4.4 Receipts

```json
{ "type": "receipt", "kind": "delivered", "ids": ["<envelope id>", "..."] }
```

`kind` is `delivered` (the messages with these ids were decrypted and
stored) or `read` (they were shown to the user); `read` implies
`delivered`. `ids` are envelope ids the recipient of the receipt sent. A
receipt is an ordinary body, numbered with `seq` like any other, and is
carried in a session when one exists. This implementation batches ids and
sends one receipt per peer and kind, sends `delivered` for every stored
message and `read` only while the user has not turned read receipts off,
and never sends receipts to a sender it has not accepted as a contact. A
batch waits 400 ms plus a random while (up to 2 s for `delivered`, 2 to
12 s for `read`), so that the moment a receipt leaves does not mark the
moment a message arrived or was looked at. Receipts from strangers are
ignored.

### 4.5 Files

A file travels as encrypted chunks parked on the relay (a *blob*, section
7.5) plus a message that says how to fetch and open them:

```json
{ "type": "file", "name": "photo.jpg", "size": 150000,
  "blob": "<32 hex characters>", "key": { "key": "<b64 32 bytes>", "nonce": "<b64 24 bytes>" },
  "chunks": 3, "sha256": "<b64 32 bytes>" }
```

The sender picks a random 16-byte blob id (shown as 32 lowercase hex
characters), a random 32-byte key and a random 24-byte file nonce, and
splits the plaintext into chunks of 65 536 bytes (`chunks = ceil(size /
65536)`, at least 1; an empty file is one empty chunk). Chunk `i` of `n`
is encrypted as

```text
nonce_i     = nonce with its last four bytes XORed with i (4 BE)
aad_i       = "silver-messenger/v1/blob-chunk" || blob (ASCII) || i (4 BE) || n (4 BE)
ciphertext  = XChaCha20-Poly1305(key, nonce_i, chunk_i, aad = aad_i)
```

so a chunk cannot be moved, reordered or re-counted without the tag
failing. `sha256` is the digest of the whole plaintext; the recipient
verifies it and the announced `size` after decrypting, and rejects the file
otherwise. `name` is the sender's file name with path separators and
control characters removed; recipients must still treat it as untrusted
when choosing where to save. Files are at most 16 MiB (256 chunks). The
key is used for one file only and travels inside the session-encrypted
body, so the relay stores ciphertext it has no key for.

When the recipient advertised `padded_files`, the sender may fill the
last chunk with zero bytes up to the full 65 536 (an empty file becomes
one full chunk); `chunks` and `size` are unchanged, and the recipient
cuts the decrypted bytes to `size` before checking `sha256`. The relay
then sees file sizes in 64 KiB steps only. A recipient without the
capability requires the decrypted length to equal `size` exactly.

### 4.6 Cover traffic

```json
{ "type": "cover", "pad": "<random letters>" }
```

A message that says nothing, sent so that the relay sees traffic between
two people whether or not they are talking. It is an ordinary body in
every other way: numbered with `seq`, carried in a session when one
exists, padded like the rest, so nothing on the wire tells it from a
message. A recipient discards it after decrypting it: no history, no
receipt, no notification; its id still counts for de-duplication and its
`seq` for the sequence check. `pad` is random ASCII letters. This
implementation draws its length so the padded body takes the steps short
and medium messages do: seven in ten add no block to the framing, two in
ten add one, one in ten adds two, each plus a random remainder of a
block.

Cover is opt-in and mutual. A client advertises `cover` only while its
user has it on, and sends cover only to contacts whose last message
advertised it, so both users have agreed to the cost before a single
cover message flows, and a client that does not know the content type is
never sent it. This implementation covers a contact for ten minutes after
each message from them (cover included), at intervals drawn uniformly
from 30 seconds to three minutes, and only while connected, never from
the outbox. Two running clients therefore keep each other covered until
one of them stops, and the other falls silent within ten minutes, so at
most a handful of cover messages ever wait in an offline contact's
mailbox. `THREAT_MODEL.md` says what this hides and what it does not.

### 4.7 Replies, edits, deletions, reactions and timers

All inside the encrypted body, padded like any other, so the relay sees
a reaction as it sees a receipt and cannot tell a deletion from a short
message.

```json
{ "type": "text", "body": "yes, tomorrow", "reply_to": "<message id>" }
{ "type": "file", "name": "...", "...": "...", "reply_to": "<message id>" }
{ "type": "edit", "id": "<message id>", "body": "yes, on Tuesday" }
{ "type": "delete", "ids": [ "<message id>", "..." ] }
{ "type": "reaction", "id": "<message id>", "emoji": "👍" }
{ "type": "reaction", "id": "<message id>", "emoji": "" }
{ "type": "timer", "seconds": 86400 }
```

A message is named by the id it goes by: one-to-one, the id of the
envelope to the contact's primary (14.4); in a group, the application
message id (13.3). Every id named must be a valid message id (section
3); a body naming one that is not is refused when it is encoded and when
it is decoded.

* `reply_to`, optional on `text` and `file`, names the message answered,
  one in the same conversation. The reader shows a quote drawn from its
  own copy of that message and never from anything the sender wrote
  about it, so a reply cannot misquote; a reader that does not have the
  message says so. A client from before 0.10.0 ignores the field and
  shows the text alone, which is why replies need no capability.
* `edit`: the message `id` says `body` from now on. Only its author may
  edit it: a reader applies an edit only when the sealed sender (the MLS
  sender in a group) wrote the message named, and refuses one for a
  message it holds from anyone else. An edit for a message the reader
  does not hold yet (a group's fan-out can cross, a mailbox can deliver
  out of order) is kept for a day and applied when the message arrives,
  under the same check. A file message cannot be edited. The reader
  keeps the earlier text in its history and shows the line as edited.
  `body` is bounded as a text is. This implementation offers an edit
  within 24 hours of sending; a reader does not enforce the window,
  since the sender's clock is the sender's own.
* `delete`: the author asks every reader to remove the messages `ids`,
  one to 64 of them, whatever their age. A reader applies a deletion
  only to messages the sender wrote: the text, the file reference and
  the reactions go, a placeholder saying a message was deleted stays,
  and a file already saved stays. A deletion for a message not held yet
  is kept as a tombstone for a day, and the message, should it arrive
  from that sender, is dropped on arrival. This implementation offers
  the command within 24 hours of sending.
* `reaction`: one short string per sender per message, `emoji` being 1
  to 32 bytes of UTF-8 without control, blank or invisible characters
  (the zero-width joiner of emoji sequences excepted), or empty to take
  the sender's reaction back; a later one replaces the earlier. Any
  party to a conversation may react to any message in it, its own
  included; a reaction to a message not held yet waits for it.
* `timer`: the conversation's disappearing-message setting from now on,
  in seconds: 0 turns it off, otherwise 1 to 31 536 000 (a year). Each
  message sent or received while a timer is set carries that timer for
  good; a later change leaves earlier messages alone. A sent message's
  clock runs from its `sent_at_ms`; a received message's from the moment
  the reader showed it, so a message never read never goes. When the
  clock runs out each device removes the message from its history and
  its screen on its own; nothing is sent, and nothing is asked of the
  other side beyond running this software. One-to-one either side sets
  the timer; in a group only an admin, and members refuse one from
  anyone else (13.3). A timer is not itself subject to the timer.
* None of these kinds gets a receipt, a notification or an unread mark.
  Each is an ordinary body: numbered with `seq`, carried in a session,
  padded, sent to every device of the recipient's and copied to the
  sender's own devices as a text is (14.4, 14.5). This implementation
  sends a reaction one-to-one through the receipt queue with a `read`
  receipt's wait (4.4), so its moment says no more than a receipt's.

What a deletion or a timer promises is stated in `THREAT_MODEL.md`: the
other side's copy goes when the other side's client is this software,
unmodified, on 0.10.0 or later, and running or later started with the
deletion in its mailbox; nothing removes a screenshot, a copy a modified
client kept, an export or a backup taken before, a file already saved,
or what a person remembers. The relay held only ciphertext and does
nothing for either.

**Older clients.** A client that lacks a capability is never sent the
kind: `edits` gates `edit` and `delete`, `reactions` gates `reaction`,
`timers` gates `timer` (4.3), and a sender that would use one towards a
contact whose last message did not advertise it says so to its user
instead. A timer is then set on the sender's side alone, where it still
removes that side's copies on time. In groups the gate is a leaf
capability (13.1).

### 4.8 Mailbox addresses

```json
{ "type": "address", "addr": "<b58 address>", "ask": true }
```

A device hands one device of a contact the mailbox address it made for
it on the relay (7.6): from then on the contact's device seals what it
sends this device with `to` set to `addr` instead of this device's id.
`ask` (absent is `false`) asks the device for its own address in
return, which it sends with its address for this device, making one
first if it has none. Sent only to devices whose last `caps` named
`addresses`, inside a session, unpadded beyond the body's own padding,
and shown to nobody: it is not a message.

* **Who is given one.** Each device of each contact, once a message
  from that device has advertised `addresses`. A stranger is given
  none: a request stays on the identity mailbox, where declining and
  blocking work as before, and the requester is given an address only
  once they are a contact. An `address` from a stranger is ignored.
* **One per device.** A device keeps, per contact device, the address
  it made for it and the address it was given by it. A newer `address`
  from the same device replaces the one held.
* **Making it first.** A device sends `address` only once the relay
  has answered `addr_ok` for it, so a contact never seals to an address
  that is not there yet.
* **When it is gone.** A `rejected` `not_found` for an envelope sealed
  to an address means the address is gone. The sender forgets the
  address, sends the same message to the device's id under the same
  envelope id (it seals both at once and keeps the second until the
  relay has taken the first), and asks the device for a new address.
* **A fresh session.** When a contact device starts a new session with
  this one (5), it may be a reinstall or a restore, which keeps none of
  the addresses it made; the address it gave is forgotten and asked for
  again. A device's address seed and its addresses are not in a backup.
* **Blocking.** Blocking a contact deletes, on the relay, every address
  made for their devices (`addr_delete`), so what they send there is
  refused rather than stored; their client then falls back to the
  device's id, where blocking works as it always has. A device that is
  revoked (14.2) or turns out to be gone loses its addresses the same
  way.

## 5. Session establishment (X3DH, and PQXDH from v3)

`A` starts a session with `B` from `B`'s bundle, which must carry prekeys.

```text
EK      = fresh X25519 key pair
DH1     = X25519(IKdh_A.secret, SPK_B)
DH2     = X25519(EK.secret,     IKdh_B)
DH3     = X25519(EK.secret,     SPK_B)
DH4     = X25519(EK.secret,     OPK_B)            only if the bundle carried one
```

**v2**, when the bundle carries no ML-KEM key:

```text
SK      = HKDF-SHA256(salt = 32 zero bytes,
            ikm  = 0xFF * 32 || DH1 || DH2 || DH3 [|| DH4],
            info = "silver-messenger/v2/x3dh")     -> 32 bytes
```

**v3**, when it does. `PQK_B` is the first entry of `pq_one_time` if the
relay handed one out, otherwise `pq_signed`; its id goes in `pq_prekey_id`
and `CT` in `kem_ciphertext`:

```text
CT, SS  = ML-KEM-768.Encaps(PQK_B)                CT 1088 bytes, SS 32 bytes
SK      = HKDF-SHA256(salt = 32 zero bytes,
            ikm  = 0xFF * 32 || DH1 || DH2 || DH3 [|| DH4] || SS,
            info = "silver-messenger/v3/pqxdh")    -> 32 bytes
```

Both:

```text
AD      = IK_A.public || IKdh_A.public || IK_B.public || IKdh_B.public     (4 × 32 bytes)
session = SHA-256("silver-messenger/v2/session-id" || 0x00 || EK.public || SPK_B)[0..16]
```

`B` computes the same `DH1..DH4` with its private `SPK_B` and `OPK_B` (the
latter looked up by `one_time_prekey_id`, and deleted once the first
message decrypts) and, in v3, `SS = ML-KEM-768.Decaps(dk, CT)` with the
decapsulation key expanded from the 64-byte seed of the key `pq_prekey_id`
names (a one-time ML-KEM key is deleted with the X25519 one); then the
same `SK`, `AD` and `session`. A header naming a one-time key `B` no longer
has, or a signed prekey it has rotated out, is undecryptable; `B` keeps
the previous signed prekeys of both kinds for three weeks after rotating
them. `EK` and `SS` are discarded by `A` after deriving `SK`. A `CT` that
was tampered with decapsulates to a different `SS` (ML-KEM rejects
implicitly), so the first message fails to decrypt and `B` keeps nothing.

Why hybrid: `SK` depends on the X25519 values *and* on `SS`, so breaking
either scheme alone opens nothing. A recording of today's traffic cannot
be read by a future quantum computer, which breaks X25519 but not ML-KEM;
a flaw found in ML-KEM leaves the session as strong as v2. The PQXDH
handshake protects the session's *start*; whether the ratchet after it is
also post-quantum depends on the body version: a v2 body's ratchet is
X25519 only, so an attacker who breaks X25519 *and* learns `SK` later can
follow it, while a v4 body refreshes an ML-KEM secret at every ratchet
step (section 6.1), so it heals against such an attacker within a round
trip. A v4 body also adds `init.identity_dh_signature` (4.2.1), since its
sealed layer is unsigned.

### 5.4 Which of the initiator's keys a responder accepts

A handshake carries the initiator's long-term key (`identity_dh`), and
from v4 a signature over it by the initiator's identity key (4.2.1).
The signature proves whoever built the handshake holds the identity key
that signed that Diffie–Hellman key; it does not prove the key is the
one the identity publishes *now* — a signature over a replaced key stays
valid forever. So a responder that has the initiator pinned compares:

* `identity_dh` equal to the pinned key: the session is taken at once.
* `identity_dh` different from the pinned key: the responder looks the
  initiator up (through the transparency check, section 11) **before**
  delivering the message that came with the handshake, and takes the
  session only if the key the relay publishes is the key the handshake
  claimed — a key change, reported as one. A handshake on any other key
  is refused: the session is dropped, and the message shown with a
  warning that it may not be from the person named. If the relay cannot
  be asked, or its answer fails the transparency check, the pinned key
  alone decides, as it did before this rule.
* No pin: the session is taken, and the person is asked whether to
  answer the stranger, whose key is looked up when they do.

Holding the message back on a contradiction is what keeps a read
receipt from going into a session the check is about to refuse. A
responder that has replaced its own key answers a handshake computed
against the old one under that key while it is held (section 3), since
the handshake's associated data binds the responder's public key and
the wrong one fails cleanly at the first tag.

## 6. Double Ratchet

The construction follows the Signal specification with these functions:

```text
KDF_RK(rk, dh_out) = HKDF-SHA256(salt = rk, ikm = dh_out,
                       info = "silver-messenger/v2/ratchet-root")  -> 64 bytes = rk' (32) || ck (32)
KDF_CK(ck)         = (ck' = HMAC-SHA256(ck, 0x02), mk = HMAC-SHA256(ck, 0x01))
EXPAND(mk)         = HKDF-SHA256(salt = none, ikm = mk,
                       info = "silver-messenger/v2/ratchet-message") -> 56 bytes = key (32) || nonce (24)
ENCRYPT(mk, p, ad) = XChaCha20-Poly1305(key, nonce, p, aad = ad)      with (key, nonce) = EXPAND(mk)
```

Initial state, initiator `A`: `DHs` fresh, `DHr = SPK_B`,
`(RK, CKs) = KDF_RK(SK, X25519(DHs, DHr))`, `CKr = none`, `Ns = Nr = PN = 0`.
Responder `B`: `DHs = SPK_B` key pair, `DHr = none`, `RK = SK`,
`CKs = CKr = none`. `B` cannot send until `A`'s first message arrives.

Each message is encrypted with `mk` from `KDF_CK(CKs)` under associated
data

```text
ad = AD || session (16) || header.dh (32) || header.pn (4 BE) || header.n (4 BE)
```

where `header.dh = DHs.public`, `header.pn` is the length of the previous
sending chain and `header.n` the position in the current one. On receiving
a header whose `dh` differs from `DHr`, the receiver derives the keys for
the `pn - Nr` messages still missing from the old chain, then performs a DH
ratchet step: `PN = Ns; Ns = Nr = 0; DHr = header.dh;
(RK, CKr) = KDF_RK(RK, X25519(DHs, DHr)); DHs = fresh;
(RK, CKs) = KDF_RK(RK, X25519(DHs, DHr))`. Keys for messages skipped within
a chain are stored under `(dh, n)`; a message may be at most 1000 ahead of
the last one received in its chain, and at most 2000 skipped keys are kept
(oldest dropped). A message that fails to authenticate leaves the state
exactly as it was.

### 6.1 Post-quantum ratchet (v4)

The Double Ratchet above heals a compromise against a classical adversary,
because each direction change mixes a fresh X25519 output into the root
key. Against an adversary who can break X25519 it does not: such an
adversary who also learns the root key can follow the ratchet forward. The
post-quantum ratchet closes that by doing an **ML-KEM-768 step beside every
Diffie–Hellman step**, so the root key depends on a fresh ML-KEM secret at
each turn as well, and healing is post-quantum too.

Each side keeps, in addition to its DH ratchet key pair, an ML-KEM ratchet
key pair (`kem_self`) and the peer's latest ML-KEM public key
(`kem_remote`). The root KDF gains the ML-KEM secret:

```text
KDF_RK_PQ(rk, dh_out, ss) = HKDF-SHA256(salt = rk, ikm = dh_out || ss,
                              info = "silver-messenger/v4/ratchet-root")  -> rk' (32) || ck (32)
```

with `ss` the 32-byte ML-KEM shared secret; a step with no ML-KEM secret
(the two bootstrap chains below) omits `ss` from the ikm and uses the same
`info`. Every v4 message header carries the sender's current ML-KEM public
key as `header.kem` (1184 bytes) and, on every chain but the first of a
direction, the ciphertext `header.kem_ct` (1088 bytes) encapsulated to the
peer's `kem_remote`; both are covered by the message's associated data, so
the relay cannot swap them undetected.

A DH+KEM ratchet step, on receiving a header with a new `dh`:

1. **Receiving chain.** If `header.kem_ct` is present, decapsulate it with
   `kem_self` to get `ss_r`; `(RK, CKr) = KDF_RK_PQ(RK, DH(DHs, header.dh), ss_r)`.
   Set `kem_remote = header.kem`, `DHr = header.dh`.
2. **Sending chain.** Fresh `DHs`, fresh `kem_self`; encapsulate to
   `kem_remote` to get `(ct_s, ss_s)`; `(RK, CKs) = KDF_RK_PQ(RK, DH(DHs, DHr), ss_s)`;
   attach `ct_s` to every message of this chain as `header.kem_ct`.

**Bootstrap.** The initiator's first sending chain and the responder's
first receiving chain have no peer ML-KEM key to encapsulate to yet, so
they are Diffie–Hellman-only (`ss` omitted) — exactly as the handshake
already bootstraps the DH ratchet against the signed prekey. The
handshake's own PQXDH secret covers that first exchange; from the first
reply on, every chain is ML-KEM-ratcheted, so a compromise heals within one
round trip against a quantum adversary too. A tampered `kem` or `kem_ct`
yields a different secret (or fails to parse) and the message does not
decrypt, leaving the session untouched, like any other tampering.

A v4 message is about 2.3 KB larger than a v2 one (the two ML-KEM fields).
This is the *dense* variant, one ML-KEM step per DH step; a *sparse*
variant that ratchets less often would shrink that, and can be adopted
later without a format change, since the fields are already per-message
optional. The reference is Signal's Sparse Post-Quantum Ratchet.

## 7. Relay wire protocol

Transport: one WebSocket per connection, path `/ws`, text frames, one JSON
object per frame with a `type` field in `snake_case`. The relay speaks
first.

### Client → relay

| `type` | Fields | Notes |
| --- | --- | --- |
| `auth` | `user_id`, `signature`, `host`? | With `host` (the relay's host name as the client connected to it, lower case, without surrounding whitespace, without a trailing dot, and without port or IPv6 brackets): `signature = sign("silver-messenger/v2/relay-auth", host \|\| nonce)`, the bound login. Without: `sign("silver-messenger/v1/relay-auth", nonce)`, which a hostile relay could collect and present to another; accepted only on a relay started with `--allow-unbound-auth`. |
| `publish` | `bundle`, `invite`? | The client's own bundle (section 2). `invite` is a token for relays that only register invited identities. |
| `lookup` | `user_id` | |
| `send` | `envelope` | |
| `ack` | `id` | The envelope with this id was received and stored; the relay may drop it. |
| `blob_put` | `blob`, `index`, `total`, `data` (b64) | Store chunk `index` of `total` of blob `blob` (section 7.5). |
| `blob_get` | `blob` | Ask for every chunk of a blob. |
| `revoke` | `revocation` | A self-signed revocation (section 10). Accepted without `auth`, since the key may be lost; a one-shot, the connection then closes. |
| `succeed` | `succession` | A cross-signed succession (section 10). Accepted without `auth`; a one-shot. |
| `revoke_device` | `revocation` | A device revocation (section 14) by the connection's own identity, for one of its devices. After `publish`; answered `published`. |
| `log_since` | `index` | The transparency log entries after `index` (section 11), a page at a time; the client asks again from the last index it got until it reaches the head. Rate limited with `lookup`. |
| `key_packages` | `packages`, `last_resort`? | Replace the client's MLS key packages on deposit (section 13.4). Authenticated connections only, after `publish`. |
| `key_package` | `user_id` | Ask for one of `user_id`'s key packages (13.4). Only from a connection that deposited its own; rate limited with `lookup`. |
| `group_create` | `group`, `epoch`, `next`, `mailbox`? | Create the epoch sequencer entry of a group (13.5). On any connection. `mailbox` on a relay advertising `group_mailbox` (13.11). |
| `group_commit` | `group`, `epoch`, `token`, `next`, `mailbox`?, `data`? | Move a group's sequencer entry on by one epoch (13.5). On any connection. `mailbox` and `data` on a relay advertising `group_mailbox` (13.11). |
| `group_post` | `group`, `epoch`, `cap`, `id`, `data` | Append a sealed item to a group's mailbox (13.11). On any connection, on a relay advertising `group_mailbox`. |
| `group_fetch` | `group`, `epoch`, `cap`, `since` | Read a group's mailbox from after position `since`, and go on being sent what arrives (13.11). On any connection, on a relay advertising `group_mailbox`. |
| `addr_create` | `addr`, `key` | Register the mailbox address `addr`, read with the fetch key whose public half is `key` (7.6). Anonymous connections only. |
| `subscribe` | `host`, `addrs` (a list of `{addr, sig}`) | Read these addresses on this connection (7.6); at most 256 a frame. Anonymous connections only. |
| `addr_delete` | `host`, `addr`, `sig` | Delete an address and everything queued at it (7.6). Anonymous connections only. |
| `pair_open` | | Ask for a nameplate to pair by short code (7.7). Only as the first frame of a connection that never logs in, on a relay advertising `pairing`. |
| `pair_join` | `nameplate` | Join the pairing at `nameplate` (7.7). First frame only, as for `pair_open`. |
| `pair_msg` | `data` (b64) | A message for the other side of the connection's pairing (7.7), at most 4096 bytes and 4 per side. |
| `ping` | | |

### Relay → client

| `type` | Fields | Notes |
| --- | --- | --- |
| `challenge` | `nonce` (b64, 32 bytes), `bound`? | First frame on every connection. `bound: true` says the relay takes the bound login; a client that sees it answers with `host`. Relays before 0.6.0 omit it. |
| `auth_ok` | `user_id`, `features`?, `head`? | `features` lists strings from section 7.3; absent on older relays. `head` is the transparency log's head (section 11); absent without the `transparency` feature. |
| `published` | | |
| `prekey_status` | `one_time_remaining`, `consumed`? | After `published`, only to clients whose bundle carried prekeys: how many one-time keys are on deposit and which ids were handed out since they were published. |
| `lookup_result` | `user_id`, `bundle` (or `null`), `revocation`?, `succession`?, `head`?, `logged`?, `device_bundles`?, `device_revocations`? | `revocation` and `succession` carry the lifecycle statements the relay holds for `user_id` (section 10), if any; older relays omit both fields. `head` is the transparency log's head at the time of the answer and `logged` where `user_id` last appears in it (section 11); absent without the `transparency` feature, `logged` also when nothing is logged for the identity. `device_bundles` holds the linked devices' bundles of an account with devices, for a connection whose own bundle advertises `devices`, and `device_revocations` the device revocations the relay holds for `user_id` as an account or as a device (section 14); both absent when empty and on relays before 0.9.0. |
| `log_entries` | `entries`, `head` | In answer to `log_since`: up to 256 entries in order (section 11), and the head the relay stands at. `entries` is empty when the index asked for was the head already. |
| `sent` | `id` | The envelope is queued for delivery. |
| `rejected` | `id`, `code`, `message` | The envelope was not queued. `rate_limited` means try again later; any other code is final. |
| `deliver` | `envelope` | Delivered in mailbox order, up to 16 unacknowledged at a time; acknowledge every one with `ack` (7.1). |
| `blob_ack` | `blob`, `index`, `complete` | The chunk is stored (or was already); `complete` once every chunk is. |
| `blob_rejected` | `blob`, `code`, `message` | A `blob_put` or `blob_get` for this blob failed. `rate_limited` means try again later; `not_found` on a `blob_get` means the blob is unknown, incomplete or expired. |
| `blob_chunk` | `blob`, `index`, `total`, `data` (b64) | One chunk in answer to `blob_get`; `total` says how many to expect. |
| `key_package_status` | `remaining`, `consumed`? | Answers `key_packages`: how many packages are on deposit and which refs were handed out since the last deposit (13.4). |
| `key_package_result` | `user_id`, `package` (or `null`), `last_resort`? | Answers `key_package`: one package, with `last_resort: true` when it is the one handed out again and again (13.4). |
| `group_state` | `group`, `epoch`, `seq`? | Answers `group_create` or `group_commit`: the entry stands at `epoch` (13.5). `seq` is where a `group_commit`'s `data` went in the group mailbox, when it carried one and it was appended (13.11). |
| `group_rejected` | `group`, `code`, `epoch`? | The sequencer refused: `stale` (with the epoch it stands at), `not_found`, `exists` (with the epoch), `forbidden`, `rate_limited` (13.5). |
| `group_posted` | `group`, `id`, `seq` | Answers the `group_post` named `id`: the item is in the mailbox at position `seq` (13.11). |
| `group_post_rejected` | `group`, `id`, `code`, `epoch`?, `message` | Answers the `group_post` named `id`: refused, `not_found`, `forbidden`, `stale` (with the epoch the entry stands at), `too_large`, `storage_full` or `rate_limited` (13.11). |
| `group_items` | `group`, `epoch`, `items`, `stands` | Answers `group_fetch` (possibly with no items), and then carries what arrives: `items` is a list of `{seq, epoch, data}` in mailbox order, `stands` the epoch the sequencer entry stands at (13.11). |
| `group_fetch_rejected` | `group`, `epoch`, `code`, `message` | Answers a `group_fetch` that was refused: `not_found`, `forbidden` or `rate_limited` (13.11). |
| `addr_ok` | `addr` | Answers `addr_create` or `addr_delete`: done (7.6). |
| `addr_rejected` | `addr`, `code`, `message` | Answers an `addr_create`, an `addr_delete` or one entry of a `subscribe` that was refused: `exists`, `not_found`, `bad_signature`, `rate_limited`, `storage_full`, `forbidden` (7.6). |
| `subscribed` | `count` | Answers `subscribe`, after an `addr_rejected` for each entry refused: how many of its addresses the connection now reads (7.6). |
| `pair_opened` | `nameplate`, `session` (b64, 16 bytes) | Answers `pair_open` with the nameplate handed out, and `pair_join` once the join took (7.7). |
| `pair_data` | `data` (b64) | A `pair_msg` from the other side of the pairing, as it was sent (7.7). |
| `pong` | | |
| `error` | `code`, `message` | Answers a frame other than `send`, `blob_put`, `blob_get`, `group_create`, `group_commit`, `group_post`, `group_fetch`, `addr_create` and `addr_delete`, or reports a broken connection state; a `group_post` whose `id` is not 1 to 64 printable ASCII characters is answered `error` `malformed`, since its own answer would echo the id. |

Error codes: `unauthenticated`, `bad_signature`, `malformed`, `too_large`,
`forbidden`, `mailbox_full`, `rate_limited`, `invite_required`,
`not_found`, `storage_full`, `stale`, `exists`, `internal`.

### 7.1 Authenticated connection

`challenge` → `auth` → `auth_ok`, then `publish` → `published`
[→ `prekey_status`]. The relay starts replaying the user's queued
`deliver` frames as soon as `auth` succeeds, so they may arrive before
`published`. A newer connection for the same user replaces the older
one, which is closed.

The replay is paged rather than sent all at once: the relay keeps at
most 16 envelopes delivered and not yet acknowledged on one connection,
and sends the next as each `ack` comes back, in mailbox order. So a
client must acknowledge what it is given to be given the rest — the
reference client acknowledges every `deliver` it receives, whether or
not it could make sense of the body, and a client that does not will
stop receiving after 16. The window is the relay's, not the protocol's:
it bounds what one connection can make the relay hold in memory, and a
relay may choose another size. A frame that has not reached the client
within 30 seconds ends the connection, so a peer that opens a socket and
stops reading does not pin a queue.

With the bound login the relay checks, before verifying the signature,
that `host` is one of the names it answers to, and it takes those names
from its own configuration: the domains it obtains a certificate for, the
names in the certificate it was given, and whatever else the operator
passes (`--host`). The `Host` header of the upgrade request is not a
name the relay knows itself by: whoever connects writes it, so a relay in
the middle can send its own name in the header and have both sides agree
on it. A relay configured with no name at all can only compare with the
header, which leaves the login as good as unbound; it says so at start,
and an operator behind a TLS front, on an onion address, or reached by a
bare address gives `--host` so that a login collected elsewhere is
refused here.

A client answers the older login only when it is told to
(`--allow-unbound-login`). A signature over the nonce alone is worth the
same at every relay, so answering one hands whoever asked a login for
any relay that will take it; only a relay from before 0.6.0 asks. A
relay refuses it unless its operator allows it (`--allow-unbound-auth`,
for a relay that still has clients older than 0.6.0), and says at start
what allowing it costs.

On `publish` with prekeys the relay stores the signed prekey with the
bundle and the one-time keys separately. It keeps, per user, the ids it
has handed out; a handed-out id listed again is not stored again, and an
id no longer listed is forgotten on both sides. Clients top up when
`one_time_remaining` drops below their threshold (this implementation keeps
20 on deposit and tops up below 10).

On `lookup` from a connection that published prekeys, the relay removes one
one-time key from the target's deposit and attaches it to the result.
Lookups from other connections get the bundle with `one_time` empty, and
so do lookups beyond the relay's hand-out rate for that target (30 keys an
hour by default), so nobody can empty a deposit by asking in a loop. A
session started without a one-time key loses nothing but the fourth
Diffie–Hellman term of its first message; there is no separate
last-resort prekey, since the signed prekey already plays that part and
the owner tops the deposit up on its next connection.

### 7.2 Anonymous submission connection

On a relay advertising `anonymous_send`, a connection may answer the
`challenge` with a `send`, `blob_put`, `blob_get`, `group_create` or
`group_commit` frame instead of `auth`, or, on a relay advertising
`addresses`, an `addr_create`, `subscribe` or `addr_delete` (7.6), or,
on one advertising `group_mailbox`, a `group_post` or `group_fetch`
(13.11). The connection then accepts only those and `ping`, and `ack`
for what it was delivered at an address, answered as on an
authenticated connection, under its own rate limits (30 `send` and 600
chunks per minute by default; `group_create`, `group_commit`,
`group_post` and `addr_delete` count as `send`). It never learns who
the sender is.
A client uses one such connection for all its submissions, uploads and
downloads, and its authenticated connection for everything else; for TLS
the submission connection disables session resumption so the two cannot
be linked through a resumed session.

### 7.3 Features

| Feature | Meaning |
| --- | --- |
| `prekeys` | Section 7.1 prekey handling: `prekey_status`, one-time keys on lookup. |
| `anonymous_send` | Section 7.2. |
| `blobs` | Section 7.5: the relay stores encrypted file chunks. Absent when the operator set the largest blob to 0. |
| `pq_prekeys` | The relay keeps `pq_signed` and `pq_one_time` (section 2), hands out one-time ML-KEM keys on lookup and reports them in `prekey_status` (`pq_one_time_remaining`, `pq_consumed`). |
| `lifecycle` | The relay accepts `revoke` and `succeed`, keeps the statements, refuses to publish a revoked identity, and attaches the statements to `lookup_result` (section 10). Absent on relays before 0.8.0; contacts then learn only from the copy pushed inside a message. |
| `transparency` | The relay keeps the hash-chained log of section 11, tells its head in `auth_ok` and `lookup_result`, and answers `log_since`. Absent on relays before 0.8.0; clients then check nothing against a log and send no `head` in their bodies. |
| `groups` | The relay keeps MLS key packages on deposit and hands them out (`key_packages`, `key_package`) and runs the group epoch sequencer (`group_create`, `group_commit`), section 13. Absent on relays before 0.9.0; clients then show groups as unavailable on that relay. |
| `addresses` | The relay keeps mailbox addresses (7.6): `addr_create`, `subscribe` and `addr_delete` on the anonymous connection, and envelopes to an address queued at it. Offered only with `anonymous_send`; absent on older relays and on one whose operator turned addresses off. |
| `group_mailbox` | The relay keeps one mailbox per group (13.11): `group_post` and `group_fetch`, the `mailbox` field of `group_create` and `group_commit`, and a commit's `data` appended in the step that moves the sequencer. Offered only with `groups`; absent on older relays and on one whose operator turned group mailboxes off. |
| `pairing` | The relay hands out nameplates for pairing by short code and passes the exchange between the two sides (7.7), in memory only. Offered only with `anonymous_send`; absent on older relays and on one whose operator turned pairing off. |
| `devices` | The relay keeps the device list and the device certificate in bundles, verifies a device's claim on `publish`, answers `revoke_device` and cuts a revoked device off, and attaches the linked devices' bundles and the device revocations to `lookup_result` (section 14). Absent on relays before 0.9.0, which drop the device fields of a bundle; clients then link no devices. |

A relay without the field is a v1 relay: it stores bundles as v1 (dropping
`prekeys`, since it re-serialises what it parsed), so clients behind it
speak v1 to everyone. A relay with `prekeys` but not `pq_prekeys` drops the
ML-KEM keys the same way, so clients behind it speak v2. `prekey_status`
from such a relay carries no `pq_one_time_remaining`, and a client takes
its absence as "not kept here" rather than "none left".

### 7.4 Limits and abuse controls

The defaults; an operator can change all of them and can require an
invite token for first registrations. On a relay that requires one, a
`lookup`, `log_since` or `key_package` from a key that has no bundle
there is answered `invite_required`: logging in proves only that the
client holds a key, which anyone can make, and the directory is for the
people the relay was opened to. A wrong token costs the address one of
its hourly registrations, so it cannot be guessed at frame speed.

* **Per authenticated connection**: 60 `send`, 30 `lookup`, 600 blob
  chunks (`blob_put` or chunks answered to `blob_get`), 6 `publish` and
  4000 `ack` per minute, as token buckets of that burst size.
* **Per anonymous connection**: 30 `send` and 600 chunks per minute.
* **Per connection**: ten seconds to send its first bytes, ten seconds
  to finish the HTTP request before the WebSocket upgrade, and ten
  seconds to log in after it; a connection that sends nothing for two
  minutes is closed (clients `ping` every 30 seconds), and one that does
  not read what the relay writes is closed once a few frames' worth is
  waiting. The per-minute budgets above belong to the address rather
  than to the socket: a connection that closes hands its budget to the
  next one from the same address, so reconnecting does not refill it.
* **Per recipient**: 1000 queued envelopes or 32 MiB, whichever first;
  unacknowledged envelopes expire after 30 days. An envelope to an
  identity the relay holds no bundle for is refused `not_found`:
  everyone a client seals to has published one, and without the rule a
  stranger could fill the disk with mail for keys nobody holds.
* **Per identity**: 12 entries in the transparency log an hour (section
  11); republishing an unchanged bundle enters nothing.
* **Over every mailbox together**: 4 GiB of queued envelopes, answered
  `storage_full` beyond it.
* **Blobs**: at most 16 MiB of plaintext each (the relay allows 16 MiB
  plus the 256 chunk tags of ciphertext), 1 GiB in total, and each
  expires 30 days after its first chunk arrived, on the same schedule as
  messages. A chunk is charged at least 1 KiB against both, whatever it
  holds, so empty chunks cannot fill the store uncounted.
* **Per client address** (the socket's peer, or what a TLS front the
  operator named as trusted says in `X-Forwarded-For`; nobody's header
  is believed by default): 16 open connections, 20 new identities an
  hour and 256 MiB of `blob_put` data an hour. An IPv6 address counts
  by its /64, which is what one host is normally given.
* **Bundles**: at most 32 capabilities of at most 32 bytes each, and
  16 KiB stored once the one-time prekeys are taken out (`too_large`
  beyond either); every bundle that changes is kept in the log for good.
* **In total**: 4096 connections and 100 000 identities.
* **Groups** (section 13): one `key_packages` deposit per connection per
  minute, 30 packages plus a last-resort one per identity, 4096 bytes
  each; `key_package` counts against the connection's `lookup` budget
  and against the target's hand-out budget of 30 an hour, which it
  shares with one-time prekeys; `group_create` and `group_commit` count
  as `send`, and `group_create` also against the address's 20
  registrations an hour; 100 000 sequencer entries in total, each
  retired after 180 days without a commit and dropped 180 days after
  that (13.5).
* **Mailbox addresses** (7.6): 200 created an hour per client address
  (a repeated `addr_create` for an address with the same key costs
  nothing), 1 000 000 in total (`storage_full` beyond it); 500 queued
  envelopes or 8 MiB per address, against the same 4 GiB over every
  mailbox; an address no `send` or `subscribe` has touched for 30 days
  is deleted with what it holds; 2000 addresses read per connection;
  `subscribe` frames 10 at once and then one a second per connection
  (`error` `rate_limited` beyond it).
* **Group mailboxes** (13.11): `group_post` counts as `send`; an item
  is at most a body of the largest size section 3 allows, sealed
  (32 808 bytes, `too_large` beyond it); 10 000 items or 64 MiB per group, the oldest dropped to
  make room, and every item counted against the same 4 GiB over every
  mailbox (`storage_full` beyond it); items expire with messages, after
  30 days, and go with the group's sequencer entry; 1024 groups read
  per connection, and `group_fetch` frames 256 at once and then four a
  second per connection (`group_fetch_rejected` `rate_limited` beyond
  either).
* **Pairing** (7.7): 30 `pair_open` and `pair_join` together an hour
  per client address, each join being one guess at a code; 1000
  nameplates open at once (`storage_full` beyond it); a nameplate lives
  ten minutes at most; 4 `pair_msg` of at most 4096 bytes per side
  (`rate_limited` and `too_large` beyond them).
* **Devices** (section 14): at most 8 linked devices per account; a
  device registers as an identity, against the address's 20
  registrations an hour and the cap on identities; a `revoke_device`
  costs the address one of those registrations, as `revoke` and
  `succeed` do; a lookup of an account with devices takes one prekey of
  each kind from each device's deposit, under the device's own hand-out
  budget.

The client bounds what it reads as well: a WebSocket message from the
relay is at most ten frames' worth (a lookup answer carries a bundle for
the account and one for each of its devices), and a blob chunk larger
than a chunk can be fails the download. A relay that sends more than
that is talking to the wrong client.

### 7.5 Blob storage

A blob is a sequence of `total` ciphertext chunks (4.5) under a 32-hex-
character id, stored by whoever puts it and served to whoever asks for it
by id: the relay does not know, and does not ask, who either party is. The
id is 128 random bits and travels only inside encrypted messages, so
knowing it is the capability to fetch the ciphertext, which is useless
without the key from the same message.

* The first `blob_put` for an id fixes `total`; a later chunk with a
  different `total`, or `index >= total`, is rejected as `malformed`. Each
  chunk is at most 65 552 bytes.
* A chunk already stored is acknowledged again, not stored twice, so a
  client may resend after a reconnect.
* A chunk that would push the blob past the largest allowed size is
  rejected as `too_large`; one that would push the relay past its total
  storage as `storage_full`; on a relay that stores no blobs at all as
  `forbidden`.
* `blob_get` on a blob whose chunks have not all arrived, or that is
  unknown or expired, answers `not_found`. Otherwise every chunk is sent
  as `blob_chunk` in index order.
* Chunks and the message that names them expire independently; a client
  that fetches late may find the message but not the blob.

### 7.6 Mailbox addresses

A relay advertising `addresses` keeps, beside each identity's mailbox,
mailboxes under addresses that name nobody: a device makes one for each
device of each contact (4.8), on a connection that never logs in, and
reads them there. Envelopes for the device are stored under the
addresses, so the relay's database, and a backup of it, no longer says
who each message is for. What the relay can still learn while it runs,
from the network addresses connections come from and from timing, is in
`THREAT_MODEL.md`.

**An address** is 32 bytes written as an id is, base58: the public key
of an Ed25519 key pair drawn for the purpose and thrown away, so it is
a valid point and travels in `to`, and is owned by no key anyone holds.
Each has a **fetch key**, an Ed25519 key pair, derived from the device's
32-byte address seed for the address's index `i`:

```text
fetch_seed_i = HKDF-SHA256(salt = none, ikm = address_seed,
                 info = "silver-messenger/v1/address-key" || be32(i))   -> 32 bytes
fetch_key_i  = Ed25519 key pair from the seed fetch_seed_i
```

The addresses are drawn rather than derived, so learning one fetch key
says nothing about any other address.

**Proofs.** Reading or deleting an address takes a signature by its
fetch key over the relay's host name as the client reached it
(normalised as for the bound login, 7), the connection's 32-byte
challenge nonce and the address:

```text
message = host || nonce (32) || addr (32)
sig     = sign_fetch_key("silver-messenger/v1/address-subscribe", message)   for subscribe
        = sign_fetch_key("silver-messenger/v1/address-delete", message)      for addr_delete
```

`sign` is the domain-separated signature of section 1. The nonce binds
a proof to one connection and the host to one relay; the domains keep a
subscription from deleting anything.

**Frames**, on the anonymous connection only (on an authenticated one
each is answered `error` `forbidden`):

* `addr_create` registers `addr` with the fetch key's public half
  `key`, answered `addr_ok`. Repeated with the same key it is answered
  `addr_ok` again and charged nothing, so a client whose answer was lost
  asks again. Refused `exists` when another key holds the address or an
  identity has published under that id; `rate_limited` or
  `storage_full` under 7.4; `forbidden` when the relay keeps none.
  Conversely a `publish` of a new identity whose id is an address is
  refused `exists`.
* `subscribe` names up to 256 addresses with their proofs. Each that
  does not verify is answered `addr_rejected` (`not_found`,
  `bad_signature`, or `rate_limited` once the connection reads 2000);
  then `subscribed` says how many the connection now reads. A `host` the
  relay does not answer to fails the whole frame, `error`
  `bad_signature`. The relay then delivers what is queued at each
  address on this connection as `deliver`, in mailbox order, up to 16
  unacknowledged per address and 64 per connection, and what arrives
  later as it arrives; the client acknowledges each with `ack` on the
  same connection. A later connection that proves the same address
  takes it over; the earlier one is simply sent nothing more of it.
  Subscribing counts as using the address.
* `addr_delete` deletes the address and everything queued at it,
  answered `addr_ok`, or `addr_rejected` `not_found` or `bad_signature`.

**Routing.** A `send` whose `to` is an address is queued at it, within
the address's own quota (7.4), and counts as using it; one whose `to` is
neither an address nor an identity with a bundle is refused `not_found`,
as before, and so is one to a deleted address.

### 7.7 Pairing by short code

A relay advertising `pairing` lets two people add each other by a short
code read from one to the other, such as `417-maple-walnut`, instead of
copying a 44-character id. One side asks the relay for a nameplate, a
small number, and draws two words; the other types the three. The two
then run a password-authenticated key exchange (CPace) on the code
through the relay, so the relay, which sees the nameplate but never the
words, learns nothing it could test guesses against offline, and each
guess at the words costs a live join that the relay allows once per
nameplate.

**The code** is the nameplate in decimal (1 to 999 999), then two words
of the 2,048-word list in `crates/silver-protocol/src/words/english.txt`
(the BIP-39 English list), joined by `-`: 22 bits of secret. A reader
takes dashes, spaces or commas between the parts, any case, and a word
as its first four letters or more, which no two words share; it writes
the code back in the canonical form above, and that form is the
password.

**Frames.** On a connection that never logs in and carries nothing
else, the first frame is `pair_open` or `pair_join`; any other frame on
it but `pair_msg` and `ping` is answered `error` `malformed`.

* `pair_open` is answered `pair_opened` with the smallest nameplate not
  in use and a fresh 16-byte `session`; or `error` `rate_limited` or
  `storage_full` (7.4).
* `pair_join` with a nameplate that is open and not yet joined is
  answered `pair_opened` with the same nameplate and session. One the
  relay does not hold is answered `error` `not_found`; one already
  joined, `error` `exists`, whatever code the joiner had in mind. The
  first join takes the nameplate, right or wrong.
* `pair_msg` is passed to the other side as `pair_data`, unread; before
  anyone has joined it is answered `error` `not_found`.
* When either side's connection ends, or ten minutes after `pair_open`,
  the relay forgets the pairing and tells a side still connected
  `error` `not_found` before closing it. Nothing of a pairing is stored
  or logged.

**The exchange** is CPace as draft-irtf-cfrg-cpace-21 defines it, in
its ristretto255 and SHA-512 suite with the string utilities of its
appendix A, the opener as the initiator and the joiner as the
responder, and:

```text
PRS = the code in canonical form, as bytes
CI  = lv_cat("silver-messenger/v1/pairing", "opener", "joiner", host)
sid = the 16-byte session from pair_opened
ADa = "opener", ADb = "joiner"
```

`lv_cat` is the draft's: each part preceded by its length in LEB128.
`host` is the relay's host as the client reached it, normalised as for
the bound login (7.1), so both sides must reach the relay by the same
name. Each side draws its scalar as the draft
recommends, computes its point `Y`, and refuses the other's point when
it does not decode or `K` is the neutral element. Both arrive at
`ISK` and the draft's `sid_output` over the initiator-responder
transcript, and derive

```text
keys = HKDF-SHA512(salt = none, ikm = ISK,
         info = "silver-messenger/v1/pairing-keys", 128 bytes)
confirm_opener = keys[0..32]    confirm_joiner = keys[32..64]
seal_opener    = keys[64..96]   seal_joiner    = keys[96..128]
confirmation_X = HMAC-SHA512(confirm_X, AD_X || sid_output)[0..32]
```

**Messages.** Each `pair_msg` carries one byte of kind and its body:
`0x01` a point (32 bytes), `0x02` a confirmation (32 bytes), `0x03` a
sealed offer (at most 3088 bytes). In order:

1. the joiner sends its point;
2. the opener sends its point, then its confirmation;
3. the joiner checks the opener's confirmation, sends its own whether or
   not it matched, and, if it did, its offer;
4. the opener checks the joiner's confirmation and opens its offer, then
   sends its own offer.

A confirmation that does not match ends the exchange on that side and
tells the person the code did not match: someone typed it wrong, or
someone else joined first with a guess. Neither side sends an offer
before it has a matching confirmation, so a wrong guess learns no id.

**An offer** is a JSON object, at most 3072 bytes, sealed with
ChaCha20-Poly1305 under the sender's seal key, nonce all zero (each key
seals once), associated data `sid_output`:

| Field | Meaning |
| --- | --- |
| `account` | The id to add. |
| `relay` | The relay the sender uses, at most 256 bytes. |
| `name`? | A name the sender suggests for themself, at most 64 bytes; the receiver filters it as an alias and may ignore it. |
| `device`? | For a linked device: its certificate (section 14), counter-signed. |
| `signature` | `sign("silver-messenger/v1/pairing-offer", sid_output \|\| role \|\| account \|\| lv_cat(relay, name or "", the device certificate's encoding or ""))` by the account's key, or by the device's when `device` is present; `role` is one byte, 0 for the opener and 1 for the joiner. |

The receiver checks the signature, and for a device that the
certificate verifies as presented and names `account`. It then adds the
account as it would from an id (section 8): it looks the bundle up on
its own relay and pins it. `docs/vectors/pairing.json` gives every value
of a whole exchange.

## 8. Client behaviour that affects interoperability

* **Choosing the body version.** A client with a session store sends a
  ratchet body when the recipient's bundle carries prekeys, and refuses to
  send at all when it does not (see *Retiring v1*). A client without a
  session store sends a plain v1 body, which is the whole of what it
  speaks. Among ratchet bodies it sends **v4** when the bundle both
  carries `pq_signed` and advertises the `pq_ratchet` capability (section
  2); otherwise **v2**, whose handshake is still PQXDH when the bundle
  carries `pq_signed`. It must accept every kind from anyone, and a
  responder must answer a v2 or a v4 body (an initiator behind an older
  relay, or talking to an older peer, sends the older kind). An existing
  session keeps its version for its lifetime.
* **Retiring v1.** The plain v1 body has no forward secrecy and is signed
  (not deniable). A client with a session store does not send it to a
  peer with no prekeys, who is unreachable until they update; it is
  still sent where a peer's prekeys are too old to start a session
  (*Starting a session*, below) and by a client built without a session
  store. Receiving a v1 body stays supported, for stored history. Since
  prekeys are optional, a bundle stripped of them verifies as well as
  one with them, so a relay could bring the refusal about: a client that
  already holds a bundle with prekeys for that contact keeps it rather
  than the served one, says so, and sends under the keys it knows.
* **Starting a session.** A fresh lookup precedes the first message of a
  session, so the handshake uses a current signed prekey and a one-time key
  that has not been handed out before. A pinned bundle is used only when
  the relay cannot be reached. A signed prekey whose `created_at_ms` is
  more than three weeks old (the time its owner keeps the private half) is
  not used: the message goes as a plain body instead and the user is told
  that it went without forward secrecy, since a relay can serve a bundle
  for as long as it likes but cannot make a session out of it readable.
* **Repeating `init`.** The initiator includes `init` until it decrypts a
  message on that session.
* **Several sessions.** Every session with a peer is kept for receiving;
  one is active for sending. A session the peer starts becomes active on
  its first message, except when this client started one itself within the
  last ten minutes, has not heard back on it, and its own id sorts before
  the peer's: then both sides keep the one started by the lower id. At most
  five sessions per peer are kept; the least recently used go first.
* **Key change.** When a peer's `dh_public` differs from the pinned one,
  all sessions with that peer are dropped and the user is warned; the next
  message starts a new session.
* **Prekey rotation.** The signed prekey is replaced after seven days and
  kept for three weeks; a one-time key's private half is deleted when a
  session uses it or thirty days after the relay reported handing it out.
  The ML-KEM keys follow the same rules: `pq_signed` rotates and is kept
  like `signed`, and one-time ML-KEM keys are deleted like X25519 ones.
  This implementation keeps twenty one-time X25519 keys on deposit,
  topped up when the relay reports fewer than ten, and ten ML-KEM ones,
  topped up below five; a client whose prekey file predates ML-KEM keys
  adds them on its next publish, so an upgrade needs no reinstall.
* **Sequence numbers.** `seq`/`epoch` in the inner plain body are checked
  exactly as for v1 messages.
* **Capabilities.** A client records the `caps` of every message it
  accepts from a contact and sends `receipt` and `file` content only to
  contacts whose last list carried the capability. It advertises its own
  in every body it sends, receipts included.
* **Receipts.** Sent only to accepted contacts; batched for 400 ms plus a
  random delay (4.4); `read` only for messages shown while the window has
  focus, and only while the user allows it. Receipt bodies are not
  themselves acknowledged.
* **Cover traffic.** Off unless the user turns it on; advertised as
  `cover` only while on; sent (4.6) only to contacts whose last message
  advertised it, only while connected, never queued for later; discarded
  on receipt, with no receipt of its own.
* **Files.** Sent only when the recipient advertised `files` and the relay
  advertises `blobs`; padded (4.5) when it advertised `padded_files` too.
  The upload finishes (every chunk acknowledged) before the `file` message
  is sent, so a recipient never asks for an incomplete blob. Up to four
  chunks are in flight; after a reconnect, chunks not yet acknowledged are
  put again. A recipient fetches a file only when the user asks (or has
  asked for that contact's files to be fetched as they arrive), and only
  from accepted contacts; a file announced by a stranger is shown with the
  request and fetched never, so acceptance later means asking the sender
  to send it again. Saved files never overwrite: a name already taken gets
  ` (2)`, ` (3)` and so on before the extension.
* **Devices.** A client with a device state (section 14; every client
  from 0.9.0) seals a text or file once per device of the recipient's
  it knows of and once per other device of its own, a receipt or a
  lifecycle statement once per device of the recipient's, and cover to
  the device the recipient last wrote from. It fetches a contact's device
  list again at most once an hour by itself, and at once when a copy is
  refused for a revoked device or a message arrives from a device it
  holds no bundle for; it starts a session with a device it finds on
  the list before its next message, and drops its sessions with one that
  is gone or revoked. It attributes a body carrying a device certificate
  to the account the certificate names once the certificate verifies for
  the key that sealed the envelope, and drops the body as a forgery
  otherwise; it checks sequence numbers per device; it takes `sync` from
  its own devices only; and, as a primary, it passes on a text or file
  whose sender did not advertise `devices` to its other devices.
* **Transport.** A client that has reached a relay host over `wss://`
  refuses to connect to that host over `ws://` from then on. A client may
  carry pins for the relay's TLS public key (the SHA-256 of the DER
  `SubjectPublicKeyInfo`, as RFC 7469); with pins set, a chain that
  carries none of the pinned keys is refused even when it validates. Both
  connections (7.1, 7.2) may go through an HTTP `CONNECT` or a SOCKS5
  proxy; through SOCKS5 the relay's name is resolved by the proxy, and
  each connection logs in to the proxy with fresh random credentials
  unless the proxy URL carries fixed ones, so that a Tor proxy gives each
  its own circuit.

## 9. What the protocol does not do

**Deniability: done for v4 sessions.** A v4 ratchet body (4.2) carries no
signature at the sealed layer, so a recipient cannot prove to a third party
who wrote it. Nothing is lost by dropping the signature: the Double
Ratchet's AEAD already authenticates the sender to the recipient, since
only the two of them hold the keys; the handshake is deniable (X3DH, and
PQXDH the same way: either party could have computed every value in it);
and the one remaining signature, `init.identity_dh_signature` (4.2.1), is
over the sender's own public key, published in every bundle and reusable,
so it says nothing about who was talked to. Either party could therefore
have produced a whole v4 transcript, which is what deniability means, the
way Signal's messages are deniable.

Two things still carry a signature. A **v1 body** has nothing else to
authenticate it, so it stays signed; it is being retired (section 8), and
the only places it is still sent are a client built without a session
store, which speaks nothing else, and a session whose prekeys are too old
to start one (section 8, *Starting a session*), where the user is told
what the message went without. A
**v2 body** (a session with a peer or relay that predates v4) keeps the
sealed-layer signature too; those sessions are not deniable, and a client
shows which a session is (`/session`). As v1 goes and v4 becomes the norm,
signed session messages disappear.

Sizes are padded to steps
(160 bytes for messages, 64 KiB for files between clients that support
it) rather than to one size, and cover traffic (4.6) flows only between
two contacts who both turned it on and only while both are around, so a
relay or network observer still sees when blobs travel and roughly how
big messages and blobs are, including that a blob is fetched some time
after a message is delivered; between contacts without cover it sees
when messages travel too. Receipts are delayed at random rather than
hidden. Group messages (section 13) are not deniable: MLS signs every one
with the sender's leaf key, which is the identity key.

## 10. Identity lifecycle

An identity key can be retired or replaced without word of mouth, by two
short signed statements. Each carries its own signatures, so it is trusted
however it arrived: served on a `lookup_result`, or pushed inside a message
(the `revocation` and `succession` content types, sent only to peers that
advertised the `lifecycle` capability). A contact acts on a statement only
after checking it against the key it has pinned for that identity.

### 10.1 Revocation

A **revocation** declares an identity dead.

```json
{ "identity": "<user id>", "created_at_ms": 1699999999999,
  "signature": "<b64 64 bytes>" }
```

It is self-signed by the identity it retires:
`signature = sign("silver-messenger/v4/revocation", identity || created_at_ms)`,
with `identity` the 32 raw key bytes and `created_at_ms` eight big-endian
bytes. `verify()` checks that signature. Only the key holder could have
produced a valid one, so anyone may store and relay it.

A client mints its revocation the first time it runs, while the key is
present, and keeps it aside (in the data directory and, encrypted, in the
export backup) for the day the key must be declared dead — the way an
OpenPGP revocation certificate is kept for later. It can therefore be
published even after the private key is lost, which is why the relay takes
a `revoke` frame without a login (7, pre-auth one-shot).

A relay that keeps lifecycle statements stores the revocation, disconnects
the identity if it is online, refuses any later `publish` for it
(`forbidden`, "this identity has been revoked"), and attaches it to every
`lookup_result` for it. The refusal is permanent: removing the user does
not lift it, so a revoked key can never be re-registered. A contact that
sees a valid revocation for a pinned key retires that contact, drops its
sessions, and stops sending to it.

The relay keeps a statement only for an identity registered with it (one
that has published a bundle), so it holds at most one revocation and one
succession per identity it already knows and cannot be filled with
statements about throwaway keys; a statement for an unknown identity is
refused (`forbidden`). Each accepted or refused statement also costs the
sending address one of its hourly new-identity registrations (section
7.4), since a self-authenticating frame is otherwise free to send.

The first revocation of an identity stands. A statement is served to
anyone who looks the identity up, so anyone can send it again: a relay
answers a second revocation of an identity it holds one for with
`published` and stores, logs and disconnects nothing more.

### 10.2 Succession

A **succession** names a successor identity for a planned rotation, while
the old key still works.

```json
{ "old": "<user id>", "new": "<user id>", "created_at_ms": 1699999999999,
  "old_signature": "<b64 64 bytes>", "new_signature": "<b64 64 bytes>" }
```

It is *cross-signed*, the way Matrix cross-signing binds a new device key:
the old key authorises the handover and the new key accepts it, over the
same bytes `old || new || created_at_ms` (raw key bytes and eight
big-endian bytes):

* `old_signature = sign("silver-messenger/v4/succession", message)`
* `new_signature = sign("silver-messenger/v4/succession-accept", message)`

`verify()` checks both and that `old` and `new` differ, so nobody can name
someone else's key as their successor, and a rotation needs both keys'
consent. A relay keeps it under the old identity and attaches it to a
`lookup_result` for the old identity. The same succession sent again
changes nothing, and one whose `created_at_ms` is not later than the one
held is refused (`stale`): otherwise anyone served an earlier handover
could send it again and take a later one back. A contact that sees a valid
succession for its pinned (old) key re-pins the contact to `new`: it moves
the conversation across, clears the pinned bundle and the verified mark,
starts message numbering afresh, and looks the new key up. The safety
number changes, so the two should compare it again, but no out-of-band step
is required to keep talking.

**A revocation is final.** A dead key cannot hand over: the relay refuses
a `succeed` whose `old` (or `new`) is revoked, and once it holds a
revocation for an identity it serves no succession for it, whichever
arrived first. A contact applies the same rule and ignores a succession
for a key it has marked revoked. Without this, whoever held a compromised
key could name their own successor and keep the victim's contacts even
after the victim revoked it. The cost falls on the owner who rotates and
then also revokes the old key: the succession already retires it, and a
contact that sees the revocation before the succession retires the
contact instead of re-pinning and needs the new id by hand. So: rotate a
key you still control, revoke a key you have lost, and do not do both.
A succession already applied is not undone by a later revocation of the
old key (the contact no longer has that key pinned); the two cases are
indistinguishable from the statements alone, and the threat model records
the race.

### 10.3 What it does not do

A revocation is permanent; a key retired by mistake is recovered by making
a new identity, as before. Both statements are entered in the transparency
log (section 11), so a relay that withholds one it holds is caught by the
next contact who tails the log (a contact still learns from the copy pushed
inside a message too, and withholding cannot forge a statement, only delay
it). Lifecycle applies to identities; group membership is separate. An
identity revocation covers the identity's devices, and a succession
moves none of them (section 14).

## 11. Key transparency

The user id is the identity key and every field of a bundle is signed by
it, so a relay cannot substitute an identity or a key: a lookup for X
returns only what X signed. What a relay can still do to one person and
not another is serve a *stale* bundle (an old signed prekey whose private
half may later leak, or a stripped capability list), *withhold* a
revocation or succession, or keep two versions of its state and show each
to different people. Those are failures of freshness and consistency, which
signatures cannot catch and a transparency log can: the relay keeps an
append-only, hash-chained log of every change it serves, clients replay it
and check what they were shown against it, and every message carries the
sender's view of the log head inside its encrypted body, so a relay that
shows two people two different logs is caught by the next message between
them, with nobody reading numbers aloud. CONIKS and Signal's key
transparency are the references; with one relay per network, the clients
are the auditors, and the gossip between them is the essential part.

### 11.1 The log

An entry records one change:

```json
{ "index": 4093, "prev": "<b64 32 bytes>", "subject": "<b64 32 bytes>",
  "kind": "bundle", "leaf": "<b64 32 bytes>", "at_ms": 1700000000000 }
```

* `index` counts from 1. `prev` is the hash of the entry before; the first
  entry's is 32 zero bytes.
* `subject = SHA-256("silver-messenger/v4/transparency-subject" || id)`
  with `id` the 32 raw bytes of the identity key. Ids are random, so a
  reader learns nothing about whom an entry concerns unless it already
  knows the id; a contact computes the subject of the ids it has pinned.
* `kind` is `bundle`, `revocation` or `succession`. A device revocation
  (section 14) is a `revocation` entry whose subject is the device, with
  a leaf of its own (14.8).
* `leaf` is the hash of the bundle or statement (11.2).
* The entry's hash is
  `SHA-256("silver-messenger/v4/transparency-entry" || prev || index || subject || kind || leaf || at_ms)`,
  with `index` and `at_ms` as 8 big-endian bytes and `kind` one byte (1
  bundle, 2 revocation, 3 succession).

The **head** is `{ "index": N, "hash": <hash of entry N> }`; the empty
log's head is index 0 with 32 zero bytes. The head commits to the whole
log: whoever holds the head and replays the entries recomputes it.

### 11.2 Leaves

A **bundle's leaf** hashes everything in it that its owner signed, in a
fixed byte layout, so relay and client compute the same value whatever
version serialised the bundle, and one-time prekeys (which change with
every lookup and are not part of the stored bundle) are left out:

```text
SHA-256("silver-messenger/v4/transparency-bundle"
        || user_id (32) || dh_public (32) || signature (64)
        || prekeys? : 0x00, or 0x01 || signed.id (4 BE) || signed.public (32)
                      || signed.created_at_ms (8 BE) || signed.signature (64)
                      || pq_signed? : 0x00, or 0x01 || pq.id (4 BE)
                                      || len (4 BE) || pq.public
                                      || pq.created_at_ms (8 BE) || pq.signature (64)
        || caps.len (4 BE) || (len (4 BE) || cap)*
        || caps_signature? : 0x00, or 0x01 || caps_signature (64))
```

When the bundle carries a device list or is a linked device's, the
device fields of 14.8 follow `caps_signature` inside the hash; a bundle
without them hashes as above.

A **revocation's leaf** is
`SHA-256("silver-messenger/v4/transparency-revocation" || identity || created_at_ms || signature)`
and a **succession's**
`SHA-256("silver-messenger/v4/transparency-succession" || old || new || created_at_ms || old_signature || new_signature)`,
integers as 8 big-endian bytes. A **device revocation's leaf** is given
in 14.8.

### 11.3 What the relay logs and serves

The relay appends, in the same database transaction as the write it
records: a bundle on `publish` when its leaf differs from the identity's
last logged bundle leaf (a reconnect that republishes the same bundle adds
nothing); every revocation and succession it accepts. An identity may
add at most 12 entries an hour (7.4): a publish that would add a
thirteenth is refused `rate_limited`, since a log that is never pruned
can bound its growth only by refusing to append. Nothing is ever
removed from the log, not even when the identity is removed. A relay that
starts logging with state already in its database enters one entry per
bundle and statement it holds first, so from then on nothing it serves is
missing from the log. Restoring a backup restores the log with it; a
restore of an older backup shortens the log, which clients notice (11.4).

It advertises `transparency` (7.3), tells its head in `auth_ok` and in
every `lookup_result` together with `logged`, where the looked-up identity
last appears (its latest entry's index and leaf), and answers `log_since`
with the entries after an index, up to 256 at a time, under the lookup
rate limit.

### 11.4 What the client checks

A client keeps the head it last verified, the hash at every index of the
last 4096 entries and at every 256th before that (checkpoints), and, per
subject, where that identity last appears and its latest bundle leaf.

**Tailing.** On login, and whenever an answer or a contact's head is ahead
of its own, the client asks `log_since` from its head, page by page, and
replays: every entry must have the head's index plus one and the head's
hash as `prev`; the entry's hash becomes the new head. A page that does not
chain, or a relay that claims a head it will not hand out the entries up
to, is reported (a *fork* or *withholding*) and every answer waiting on the
replay is refused.

**A lookup.** The answer is held until the log is replayed up to the head
it came with, then checked: the bundle's leaf must be the identity's latest
logged bundle leaf (one that was never logged, or is not the latest, is
refused: a stale prekey is the attack); `logged` must be the position the
client replayed; a logged revocation must be in the answer, as must a
logged succession when no revocation is logged, and a statement served must
be the logged one. A refused answer reaches the front end as a refusal
naming the problem, and nothing is sent with the key: a send that asked
for the lookup fails with the refusal rather than falling back to a bundle
it already held. A revocation or a succession carried by a refused answer
is still the owner's own signature, so one that verifies is raised even
though the answer around it was thrown away; a hostile relay does not get
to bury a revocation by making the rest of its answer fail. Whether or
not a log is kept, every answer is also checked before any caller sees
it, the key check of a session a peer started included: the bundle must
be the one asked for and verify, or the answer is taken as none.

**Falling back.** When a send needs a lookup and the relay does not
answer, the client may still seal to a key it already holds (the pin, or
a device's bundle from an earlier lookup), but not past its own replay
of the log: if the log records a revocation or a succession of that
identity, or, with no session running to carry the message, a latest
bundle other than the one held, the send is refused instead (0.25.0). A
held key the log shows superseded is not used without a lookup first.

**Its own entries.** A client notes the leaf of every bundle and
statement it publishes under its own id, and as it replays the log it
reports any entry under that id it did not make (a key logged by somebody
holding a copy of the identity key, or by the relay on nobody's say);
nobody else can tell, since a reader checks only that the key it was
shown is the one logged. Entries logged before a client started keeping
track are not judged, and a linked device does not count its account's
revocation of it against the relay (0.25.0).

**Gossip.** Every body carries the sender's verified head (4.1). On
receipt: at the same index the hashes must match; at a lower index the
hash must match the checkpoint the client holds for it, or, where it
holds none, the chain recomputed from entries fetched from the relay
between the checkpoints on either side, which must arrive at the upper
checkpoint's hash before its hash at the contact's index means anything
(a segment that does not is the relay's own doing and is reported as the
relay's fork); at a higher index the client tails to it, and the chain it
gets must pass through that head. A mismatch is a fork, reported with the
contact's name: the relay showed the two of them different logs. Only a
contact's head is compared (one with a pinned key, or, for a client that
keeps no contact list, a peer it has written to on a session): anybody
can write to anybody, and a stranger's head that is off the chain would
otherwise raise an alarm about the relay at will. A relay whose head is lower than
the client's last verified head has been *rewound* (a restore of an older
backup, or a replaced log); that is reported, and the client replays the
log from the start.

Nothing here changes what a key change means (8): a contact whose key
changes is still warned about loudly, and the safety number (`/verify`) is
still the check that needs no relay at all.

### 11.5 What it does not do

There are no inclusion proofs: the log is a chain, not a tree, and a client
tails it whole, which suits a network of one relay whose log grows by one
entry per prekey rotation or lifecycle event. The relay does not sign its
heads; its word is checked against the clients', not against itself. Two
contacts who never message each other never compare heads, and a relay
that forks its log for exactly one client *and everyone that client talks
to* is caught only when one of them also talks to someone on the other
side. The log's subjects are hashed, but its timing is not: a reader sees
that some identity published at some time.

## 12. Conformance

### 12.1 Test vectors

`docs/vectors/` holds known-answer vectors for every operation in this
document: identities and every signature, the key derivations one by one,
a whole handshake (v2, v3 and v4), two round trips of the ratchet with
late and out-of-order delivery, the sealed layer (signed and deniable),
the padded body encodings, the transparency log's hashes, file chunks,
the group extensions, link keys, join proofs, sequencer token
hashes and a group mailbox item of section 13 (the MLS messages themselves are RFC 9420's, with
its own vectors), and the device certificates, lists and revocations,
the link key, a provisioning message and a certificate as leaf bytes of
section 14, and the mailbox address fetch keys, proofs, an envelope sealed
to an address and the `address` body of sections 4.8 and 7.6. Each case gives its inputs, every intermediate value on the way
(each Diffie–Hellman output, each KDF input and output, each AEAD's
associated data, the exact bytes under each signature) and its outputs.
Where an operation draws randomness the vector fixes it with a seeded
generator and states the order in which the operation consumes it;
`docs/vectors/README.md` has the format, the generator and that order.

`crates/silver-protocol/tests/vectors.rs` replays the vectors against this
implementation on every test run, and re-derives the intermediates by
hand from the byte layouts given here, so the vectors, the code and this
text are checked against one another. A vector that moves is a wire
change: it gets a version, a note here and a changelog entry. A second
implementation that reproduces the files conforms to the parts they
cover; what they do not cover is the client behaviour of section 8.

Two byte layouts the vectors pin that the sections above give in prose:

* The ratchet header as associated data (section 6) is `dh (32) ||
  pn (4 BE) || n (4 BE) || kem (1184, when present) || kem_ct (1088, when
  present)`, a fixed-length concatenation with no separators.
* The capability list is signed (section 2) as `dh_public (32) || caps
  joined by "\n"`, so a capability name never contains a newline.

Both stay as they are for the whole of v4 (section 15).

Known and left as it is: the envelope `id` (section 3) is outside every
AEAD and signature. A relay can rename an envelope, which lets it defeat
de-duplication of that envelope or make a receipt name an id its sender
does not know, and nothing more than dropping the envelope would; the
content and the sender are unaffected. It stays for wire compatibility
and is recorded here so that nothing else comes to rely on it.

### 12.2 Formal models

`formal/` holds Verifpal models of the handshake and the ratchet: the v4
handshake (section 5 with 6.1 and 4.2.1) with and without a one-time
prekey, against an adversary that later obtains every kept key and
against one that breaks X25519 outright, plus one variant without the
key-binding signature that is expected to break; the v2 handshake with
its envelope signature; the v4 ratchet against a passive adversary that
reads both devices between two messages, against one that also breaks
X25519, and against an active one; and the v2 ratchet against the
X25519-breaking adversary, which is expected to fail where v4 holds.
`formal/expected.txt` records the outcome every query must have, the
expected failures included, `formal/check.sh` checks them, and CI runs
it on every push. `formal/README.md` maps each query to the claim in
`THREAT_MODEL.md` it backs, gives the modelling choices (ML-KEM is
Verifpal's KEM; the pinned identity keys are the only guarded values;
constants are left out), and says what the models do not cover:
sealed-sender anonymity and deniability (section 9), the transparency
log (section 11), the client's replay protection (section 8), and
anything beyond Verifpal's bound, which finds attacks within a bounded
number of sessions and proves nothing about what lies past it.

## 13. Groups (MLS)

A group is an MLS group (RFC 9420) run by the members' clients, with the
relay as a dumb delivery service: it keeps members' key packages on
deposit and hands them out like prekeys, orders commits with one counter
per group, and carries every group message inside the ordinary sealed
envelope of section 3, one per member, through that member's own mailbox.
It never parses an MLS message. One-to-one conversations stay on the
Double Ratchet; a group is whatever `/group new` made, at any size. The
reasoning behind each choice is in `docs/design/groups.md`; this section
is what is on the wire. The MLS objects themselves (`KeyPackage`,
`Welcome`, `PrivateMessage`, the tree) are RFC 9420's, TLS-serialised as
`MLSMessage` where the RFC defines that framing.

Groups need clients and a relay on 0.9.0 or later: the relay advertises
`groups` (7.3), and a client's bundle advertises `groups` in its signed
capability list (section 2) once it has key packages on deposit. Nothing
of this section is ever sent to a client that does not advertise it.

### 13.1 Ciphersuite, credentials and extensions

* **Ciphersuite**: `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` of
  draft-ietf-mls-pq-ciphersuites, on the provisional code point OpenMLS
  assigns it, `0x004F`: X-Wing (ML-KEM-768 + X25519) as the HPKE KEM,
  AES-128-GCM, SHA-256, Ed25519 signatures. No other suite is accepted; a
  key package or a Welcome for another is refused. When the RFC assigns
  the final code point, groups are re-created under it.
* **Credential**: `basic`, whose identity is the 32-byte user id (the raw
  Ed25519 verifying key of section 1). The leaf's signature key is that
  same key, or, for a linked device (section 14), the device's key with
  the account's certificate for it in the `silver_device` extension
  below. A leaf whose credential identity is not a valid key, or whose
  signature key is neither the credential's key nor one that extension
  certifies for it, is refused wherever a leaf is seen: a key package
  handed out by the relay, the sender and every member in a Welcome,
  every leaf a commit adds.
* **Leaf node extension `0xF001`** (`silver_seal`, private use): the
  member's sealed-layer X25519 public key (`dh_public` of its bundle), 32
  raw bytes. Every key package and leaf carries it; a leaf without it, or
  one whose key is of small order, is refused. It is what lets a member
  seal envelopes to every other member from the tree alone, without a
  lookup and without the relay in the loop, verified by the identity that
  signed the leaf. A small-order key would make every sealing to that
  member fail, and since one message is sealed to each member, that is
  one member stopping the group from sending; it is refused where the
  leaf is read, so such a member never gets in.
* **Leaf node extension `0xF002`** (`silver_device`, private use): a
  linked device's certificate as bytes (14.1), by which a leaf whose
  signature key is a device key verifies from the tree alone (14.7).
  Absent from a primary's leaf.
* **Group context extension `0xF000`** (`silver_group`, private use):
  the group's metadata, agreed by every member through the group context
  and changed only by a `GroupContextExtensions` proposal an admin
  commits:

  ```text
  version (1 byte, = 1) || name length (1 byte) || name (UTF-8, at most 64 bytes, no control characters; and, when a name is chosen, none of the invisible characters of 4.7)
  || admins length in bytes (2 BE) || admins (32 bytes each, ascending, no duplicates, at least 1, at most 256)
  || invite_key (32 bytes) || created_at_ms (8 BE)
  ```

  Trailing bytes, an unknown version, an unsorted list or an empty one
  make the extension malformed and the group unusable. `invite_key` is
  kept for the encoding but no longer derives invite links: every member
  reads the group context, so a link derived from it could be made by
  any member, and by one removed later (13.7).
* **Leaf capability `0xF003`** (`silver_everyday`, private use): declared
  in the capabilities of every key package and leaf from 0.10.0 and never
  carried as an extension. A leaf that declares it reads the kinds of 4.7
  as application messages (13.3); a client sends one of those to a group
  only when every leaf in the tree declares it, and otherwise names the
  members whose clients are older and sends nothing, since a member
  without it would report an unreadable message. A leaf refresh declares
  what the client reads at that moment rather than what it read when it
  joined, and a client whose own leaf does not declare the type refreshes
  it at once.
* **Leaf capability `0xF004`** (`silver_mailbox`, private use):
  declared from version 1.1.0 by a client whose relay advertises `group_mailbox`
  (7.3), and never carried as an extension. A leaf that declares it
  reads the group mailbox (13.11), so a sender files a message there
  once instead of sealing it to that leaf; a leaf that does not is sent
  envelopes as before, so a group can mix the two for as long as it
  likes. As for `0xF003`, a refresh declares what the client does at
  that moment, and a client whose relay has started offering the
  mailbox refreshes its leaf in every group at once.
* **Required capabilities**: every group's context carries a
  `RequiredCapabilities` extension listing extension types `0xF000` and
  `0xF001`, and every key package and leaf declares capabilities for the
  one ciphersuite, those two extension types and, from 0.9.0, `0xF002`
  (default protocol versions, credential types and proposal types), so a
  leaf that cannot carry them cannot be added. `0xF003` and `0xF004` are
  declared but not required, so a member on 0.9.0 stays a member.
* **Configuration**: the pure-ciphertext wire format policy (handshake
  messages travel as `PrivateMessage`, never `PublicMessage`); the
  ratchet tree travels inside the Welcome (`ratchet_tree` extension), so
  there is no tree service; application messages from the last three
  epochs still decrypt after a commit; a commit carries an update path
  when RFC 9420 requires one, and every member forces a self-update
  commit when its leaf is seven days old, so a compromise heals within
  the week in a quiet group.

### 13.2 The group body (v5)

A body with `v: 5` carries one MLS message for one group to one member:

```json
{ "v": 5, "group": "<b64 32 bytes>", "kind": "<kind>",
  "mls": "<b64 TLS-serialised MLSMessage>",
  "blob": { "blob": "<32 hex>", "key": "<b64 32 bytes>", "chunks": n, "size": n, "sha256": "<b64 32 bytes>" },
  "join": { "proof": "<b64 32 bytes>" },
  "rejoin": { "signature": "<b64 64 bytes>" } }
```

* `group`: the group id, 32 random bytes chosen by the creator; b64 in
  JSON, b58 in links and on screen.
* `kind`: `welcome` (an MLS `Welcome`), `handshake` (a `PrivateMessage`
  carrying a proposal or a commit), `message` (a `PrivateMessage`
  carrying an application message, 13.3), `join` (a `KeyPackage` from
  someone presenting an invite link, with `join`, 13.7), `rejoin` (a
  `KeyPackage` from a member that fell out of sync, 13.8).
* Exactly one of `mls` and `blob` is present. `mls` when the message is
  at most 24 360 bytes; otherwise the message is parked in the blob
  store (7.5) exactly as a padded file is (4.5: a fresh key, 64 KiB
  chunks bound to the blob id, index and count, the last chunk padded to
  a whole one), `size` is its true length, `sha256` its hash, and the
  recipient fetches and opens it before processing. Welcomes to groups
  beyond a handful of members and commits that add many take this path;
  an application message never does. How large a parked message may be
  depends on what it is, since everyone the body reaches downloads it:
  1 MiB for a `welcome` or a `handshake`, which is well above the
  largest either can be (a commit adding 255 members is about 695 KiB,
  13.10), and 64 KiB for every other kind, none of which has any reason
  to be parked at all. A body naming a larger one is refused as
  malformed. A client fetches a parked message once per blob id, and
  only for a group it is in or as a `welcome`, which is how a group
  first arrives. The inline threshold is the sender's, and it is what
  encodes: with base64 and the fixed JSON around it, a body carrying more
  than about 24 411 bytes of message does not fit the pre-padding maximum
  of section 3, and the exact figure depends on the kind's name. A reader
  applies no threshold of its own — the body cap has already bounded what
  reached it — so a message from a sender with an older, higher threshold
  still reads.
* `join` is present exactly when `kind` is `join`. `rejoin` is present
  only when `kind` is `rejoin` (13.8); a client from before it existed
  sends a `rejoin` body without it, which parses and is then refused.
* The body is padded to 160-byte steps like every other (section 4), so
  a short group text is the size of a short one-to-one text.
* The sealed layer (section 3) carries no signature for a v5 body, as
  for v4: the 64 signature bytes are zero and are not checked. Every
  kind is authenticated inside MLS (the sender's leaf signature on a
  `PrivateMessage`, the signature over the `GroupInfo` inside a
  `Welcome`, the key package's own signature for `join`, and for
  `rejoin` the requesting device's identity signature, 13.8), and MLS's
  single-use message keys rule out replay. The sender id in
  the sealed prefix is set truthfully but is a hint: the receiving client
  takes the sender from MLS and ignores the hint.
* A v5 body inside a session (a ratchet body's inner body) is refused.

### 13.3 Application messages

The plaintext of a `message` is JSON:

```json
{ "id": "<random, printable ASCII, 1 to 64 bytes>", "sent_at_ms": n, "content": { ... }, "head": { ... } }
```

`content` is a `text` or a `file` of section 4 or, from 0.10.0, an
`edit`, a `delete`, a `reaction` or a `timer` of 4.7, with the same
rules read from the MLS sender: an edit or a deletion applies to the
sender's own messages only, a reaction to any message, and a `timer` is
the group's setting, applied when the sender is an admin (13.7) and
refused, the sender named, otherwise; a repeat of the standing value,
which a newcomer is sent right after its Welcome, is applied without a
word. A member sends one of those kinds only when every leaf declares
`0xF003` (13.1). Any other kind is ignored by members (receipts,
lifecycle statements and cover traffic are not sent in groups). `head`
is the sender's last verified transparency
log head (section 11), so members compare heads across a group the way
contacts do one-to-one. A head is taken only from a group the reader is
actually in, and not from a blocked sender: comparing one can tell the
user their relay is showing two views of the log, and an invitation
nobody has accepted is a stranger's Welcome. `id` de-duplicates: a member remembers the last
256 ids per group and shows an id once. MLS numbers messages itself, so
there is no `seq`, and every member is a client that reads groups, so
there are no `caps`.

### 13.4 Key packages

An MLS `KeyPackage` for the suite of 13.1 with the leaf extensions and
capabilities of 13.1, a 90-day lifetime, and the credential of its
owner; each device deposits its own under its own id (14.7). A client
keeps twenty on deposit and makes more when fewer than
ten remain or one has expired; it keeps one more marked with the MLS
`last_resort` extension, replaced every 30 days, which the relay hands
out again and again once the others are gone. The private halves stay
with the client; a package's is deleted when a Welcome uses it. A join
or rejoin request makes a package of its own, so the client's list can
outgrow what the relay accepts; it is trimmed to 30 before every
deposit, oldest first and their secrets with them, since the relay
refuses an oversized deposit *whole* and a client that never trimmed
would deposit nothing at all until the surplus expired.

The frames, on the authenticated connection after `publish`:

| `type` | Fields | Notes |
| --- | --- | --- |
| `key_packages` | `packages` (list of `{ref, expires_at_ms, data}`), `last_resort`? (`{ref, expires_at_ms, data}`) | Replaces the deposit: a package on deposit that is not listed is forgotten, one listed that is already there or was handed out is not stored again, as for prekeys. `ref` is the MLS `KeyPackageRef` (b64, 32 bytes), `data` the TLS-serialised `MLSMessage` holding the `KeyPackage` (b64, at most 4096 bytes), `expires_at_ms` the end of its lifetime, after which the relay drops it. At most 30 packages plus the last-resort one; an empty list clears the deposit. One deposit per connection per minute. The relay stores the bytes opaque. |
| `key_package` | `user_id` | One of `user_id`'s packages. Only from a connection that has deposited its own; counts against the connection's `lookup` budget. |

| `type` | Fields | Notes |
| --- | --- | --- |
| `key_package_status` | `remaining`, `consumed` (list of `ref`, absent when empty) | Answers `key_packages`: how many packages (the last-resort one not counted) are on deposit, and which refs were handed out since they were deposited, so the client forgets them. |
| `key_package_result` | `user_id`, `package` (`{ref, expires_at_ms, data}` or `null`), `last_resort` (absent when false) | The oldest package on deposit, removed as it is handed out, while the target's hand-out budget lasts (30 an hour, shared with one-time prekeys, 7.1); the last-resort one, never removed, when the deposit is empty or the budget is spent; `null` when the identity has neither. |

The fetcher verifies what it gets before adding: it parses the message,
checks the leaf (13.1) against the identity it asked for (for a
device's package, the account its certificate names), the ciphersuite,
and that the lifetime has not ended, and refuses to add on
any failure, naming the relay. A relay that hands out a stale package
costs the new member's first epoch some forward secrecy, as a replayed
one-time prekey does, and no more.

### 13.5 The epoch sequencer

MLS needs every member to apply the same commit for each epoch; two
commits built on the same epoch would fork the group. The relay orders
them with one entry per group it knows nothing else about:

```text
group id (32 bytes) -> { epoch (u64), next (32 bytes), created_at_ms, updated_at_ms, retired_at_ms? }
```

`next` is the SHA-256 of a token that only members of the group's
current epoch can produce:

```text
token(e) = MLS-Exporter(label = "silver-messenger/v1/group-sequencer", context = group id (32 bytes), length = 32)
           of epoch e
next     = SHA-256(token(e))
```

The frames, on any connection (a client uses its anonymous connection
while it is up, so the relay does not learn which identity committed):

| `type` | Fields | Notes |
| --- | --- | --- |
| `group_create` | `group`, `epoch`, `next` (b64, 32 bytes), `mailbox`? | Create the entry if there is none: answered `group_state` with `epoch`. Idempotent for the same three values, and the same three values raise a retired entry; an entry with other values answers `exists` with its epoch. Counts as a `send`, and against the address's registrations for the hour (7.4) when it makes an entry. `mailbox` (13.11) is kept for `epoch` when the create stands and none is held for that epoch yet. |
| `group_commit` | `group`, `epoch`, `token`, `next` (b64, 32 bytes each), `mailbox`?, `data`? | If the entry stands at `epoch` and `SHA-256(token)` is what it holds: the entry moves to `epoch + 1` holding `next`, answered `group_state` with the new epoch. Otherwise `group_rejected`: `stale` with the epoch the entry stands at when it is not `epoch`; `forbidden` when the token does not hash to what it holds; `not_found` when there is no entry. Counts as a `send`. `mailbox` is kept for `epoch + 1`, and `data` appended to the group mailbox under `epoch`, in the same step (13.11). |

Answers: `group_state { group, epoch }` and `group_rejected { group,
code, epoch? }`, with `rate_limited` when a budget is spent and
`forbidden` from `group_create` when the relay's cap on entries (100 000
by default) is reached. A live group refreshes its entry with every
commit.

An entry no commit has moved for 180 days is **retired**, not dropped:
`retired_at_ms` is set and it becomes a headstone, keeping the epoch and
the `next` it died at and nothing else. A headstone holds the group id
against everyone but the group. It is raised, and the entry with it, by
either of the two things only a member of the group at that epoch has:

- a `group_create` for exactly the epoch and `next` on the headstone,
  which is what `token(e)` of the group's own current epoch hashes to; or
- a `group_commit` that passes the usual checks — that is, one carrying
  `token(e)` itself.

Anything else is answered `exists` with the headstone's epoch, as a live
entry would be. So a member who was removed cannot wait for a group to
go quiet and then squat its id with values of its own, which would leave
the real members' commits refused for as long as it kept it up: the
removed member does not have the exporter of the epoch the group ended
at. A headstone nobody raises within a further 180 days is dropped, and
the id is free again — as free as an id nobody has ever used. Retired
entries do not count against the relay's cap.

A relay that has never retired an entry behaves exactly as before, and
so does a client: the values `group_create` already sends after a
`not_found` are the values a headstone asks for.

How a client commits: it builds and stages the commit, reads
`token(e)` of its current epoch and `token(e + 1)` from the staged
commit's exporter (OpenMLS exposes the staged commit's secrets before
the merge), sends `group_commit`, and only on `group_state` merges the
commit and fans it out (13.6). On `stale` it discards the staged commit,
takes the winning commit from its mailbox, and rebuilds on top; the
losing side of a race is never sent. On `not_found` (the headstone's
grace period ran out, or the relay was restored from a backup that
predates the group) any member re-creates the entry with `group_create`
for its current epoch.
On `stale` with a *lower* epoch than its own (a restored relay), the
client replays the tokens it kept (the last 64 epochs) from that epoch
forward, one accepted `group_commit` per step, until the entry catches
up. The relay verifies a hash of an exporter output: it learns nothing
that decrypts anything, a removed member cannot move the counter (it
lacks the new epoch's exporter), and a hostile relay can only refuse or
scramble the counter, a denial of service it could always cause by
dropping mail. The creator registers a new group with `group_create` at
epoch 0 before anything else is sent.

### 13.6 Delivery

A group message is one MLS ciphertext. The sender seals it once per
leaf other than its own, its own identity's other devices included
(section 14), to the leaf's `silver_seal` key from the tree, into an
ordinary envelope (section 3) addressed to that leaf's id, and submits
the envelopes as it submits one-to-one messages, on the anonymous
connection where there is one. A commit goes to every leaf of the epoch
it leaves; the Welcome it makes goes to every leaf it adds, alone. Each
device finds the message in its own mailbox, under its own quota and
expiry, and acknowledges it as any other. The relay keeps
no membership list; what fan-out shows it is a burst of envelopes from
one connection to a set of recipients, which the threat model records.
On a relay with group mailboxes, leaves that declare `0xF004` are not
sent envelopes: the message goes into the group's mailbox once, and
they read it there (13.11). The rest of this section is about
envelopes.

Envelopes reach a member in its mailbox's order, which is arrival order
at the relay, so two committers' fan-outs can cross and the commit for
epoch `e + 2` can arrive before the one for `e + 1`. A client holds
handshake messages from a future epoch (at most 16, for at most ten
minutes, and at most 384 KiB of them) and retries them after each merge.
Nothing held has been read yet — the epoch and the content type are
plaintext header fields anyone can write — so only a message that
travelled inside its envelope is held, under the time it first arrived
however often the queue is retried; a parked one (13.2) never is. A
commit further ahead than the queue reaches, one that finds the queue
full by count or by size, or a parked commit from a future epoch is
dropped and changes nothing else: since its header is anyone's to
write, it is only a reason to ask where the group stands. The client
asks the sequencer (13.5) by way of a self-update, at most once an hour
on this ground and two minutes after the hint. If the sequencer refuses
it as stale at an epoch past the client's own, and again two minutes
later with the client still short of that epoch (a lost race clears in
seconds, when the winner's commit arrives), the group is out of sync and
the client asks to rejoin (13.8). An invitation not yet accepted never
goes out of sync.
The group mailbox needs none of this: it hands a member the commits
in the order the sequencer took them, and a handshake from a later
epoch found there is dropped, not held (13.11).
Application messages decrypt for three epochs after the one they were
sent in; older ones are reported as unreadable, as a ratchet that moved
on would. Within an epoch a sender's messages may arrive up to 64
generations out of order and up to 1000 may be skipped, since a mailbox
drains in whatever order it was filled; past that a message is
unreadable. Holding a decryption secret until its message arrives is
what costs forward secrecy inside an epoch, so the window is the
ratchet's (section 8), not a larger one.

### 13.7 Membership: Welcome, invite links, admins

**Add.** An admin fetches one key package of the person to add (13.4),
verifies it, builds a commit with the Add, takes the sequencer step,
merges, fans the commit out and seals the Welcome to the new member.

The added member's client verifies the Welcome before joining: the
sender's leaf (13.1) and that the sender is a member and an admin of the
group's `silver_group` extension, the ciphersuite, that the Welcome's
group id equals the body's `group`, that the extension decodes, and
every member's leaf in the tree. It then joins at once in MLS terms (the
key package's secret is spent by the Welcome, and a joined group stays
in sync while the user decides) and holds the group as *invited*:
nothing of it is shown or sent until the user says yes, and saying no
drops the state, leaving the admin's group with a dead leaf until an
admin notices and removes it.

Who says yes: the client, on the user's behalf, when the sender is a
contact and not blocked, or when the user asked that admin for that
group by link; the user, when the sender is a stranger; nobody, when the
sender is blocked, whose Welcome is declined without a word.

What is refused: a Welcome for a group the client is in already, and
the twenty-first invitation waiting for an answer, until one is
answered, since a Welcome needs no permission from the person it invites
and each one is a tree on disk. A Welcome for a group the client left,
was removed from, that broke or that is out of sync replaces what was
left of the old membership only when it comes from an admin that
membership last knew, or from the client's own account; the Welcome's
own admin list is its author's word, and a group id is no secret. It is
read beside the old state, which stays until every check has passed. A
Welcome from a device the client knows was unlinked (14.6) is refused,
its own account's included. So is a Welcome whose epoch is not newer
than the last one the client knew of the group, kept for 256 groups
after they are forgotten or declined: the last-resort key package
(13.4) is not spent by the Welcome that uses it, so an old Welcome made
from it could otherwise bring a group back.

A client that is an admin only because the Welcome that brought it in
said so does an admin's automatic work (a join, a rejoin) only when the
user asks for it: the extension is written by whoever built the Welcome,
so that is the inviter's word, not the group's.

**Invite links.** `/group invite` prints

```text
silver://group/<group id b58>?via=<admin id b58>&key=<link key b58>[&relay=<percent-encoded url>]
```

with `key = HMAC-SHA256(link_secret, "silver-messenger/v1/group-invite" || group id)[0..16]`,
where `link_secret` is 32 random bytes the admin's device makes the
first time it prints a link for the group and keeps to itself (in
`groups.json`, never in the group). A link therefore works only with the
admin device that made it, which is the device it names, and no member
can derive one from what the group shares. `/group link reset` replaces
that device's secret, without a commit, voiding every link it made
before; another admin's links are that admin's to reset. A device that
stops being an admin drops its secret. Links made before 0.25.0 came from
the group's `invite_key` and no longer work: an admin prints a new one.
Whoever presents the
link looks the named admin up as `/add` does, makes a fresh key package
for the purpose, and sends the admin a `join` body carrying it with

```text
join.proof = HMAC-SHA256(key, "silver-messenger/v1/group-join" || group id || joiner id)
```

The admin's client checks the proof against its own current
`link_secret` in constant time, that it is an admin of an active group,
that the joiner's device is not one it knows was unlinked, that the
joiner is not blocked and not a member — an identity, so a
member's further device asks for nothing here, being brought in by its
own primary (section 14) — and adds the joiner as above; members see "X
joined by link". A joiner this client saw removed from the group is not
added on the link's word: the admin is told, and `/group add` brings
them back if that is the admin's wish. A link is a key rather than a
ticket, so every holder presents the same proof and each valid one
costs the admin a commit and a Welcome to every member: an admin's
client answers at most 32 asks for one link and then says the link
wants resetting, which
`/group link reset` does. The joiner's client remembers
which admin it asked for which group and takes that admin's Welcome as
the answer for seven days; after that a Welcome is an ordinary
invitation. A link names one admin, by the id of the device that made
it (section 14), so the request reaches the device whose owner is
watching; if that admin is gone the link is dead and another admin makes
a new one.

**Admins.** The creator is the first admin; `/group admin add|remove`
is a `GroupContextExtensions` commit changing `admins`. The last admin
cannot be removed and cannot leave a group that still has other members
without appointing another admin first.

**Rules every member checks** before merging a commit, against the
group context of the epoch the commit leaves:

* Add proposals, Remove proposals other than a member's own (13.9), and
  `GroupContextExtensions` proposals are accepted only in a commit whose
  committer is an admin; except that any committer may add and remove
  leaves whose credential identity is its own, which are its devices
  (section 14).
* Every leaf added is valid (13.1). Membership, the admin list and the
  caps below are read as identities: a leaf coming or going for an
  identity that stays a member is a refresh, not an add or a removal.
* Every leaf the commit *replaces* — the committer's own in the update
  path, and any an Update proposal carries — is valid in the same way,
  and still names the account and device it named before: a leaf may be
  refreshed, not handed to another identity or to another device of one.
* The ciphersuite is unchanged, and the required capabilities still list
  `0xF000` and `0xF001`.
* After the commit `admins` is not empty and lists only members, except
  an identity that was already named before the commit and either had
  already left or left by its own Removes in this commit: an admin that
  leaves may stay named until an admin's commit takes it out of the
  extension, and every commit until then is read as valid. An admin's
  commit that carries a leave (or a removal) drops the departing admin
  from `admins` in the same commit, and an admin's settings commit drops
  any departed admin still named; a commit naming anyone else outside the
  group is refused.
* After the commit the group has at most 256 members, at most nine
  leaves for any one identity (the devices an account may link, 14.1),
  and at most 256 × 9 leaves in all: every leaf costs every member a
  sealed envelope per message and a place in every commit and Welcome.
* A proposal sent on its own (by reference) is accepted only when it is
  a member's Remove of its own leaf; every other proposal, and every
  external-join proposal, is refused and not stored.

A commit that breaks a rule is not merged: the member marks the group
*broken*, names the committer, and stops sending and reading it. Every
honest client applies the same rules, so they all stop at the same
epoch while the sequencer, which cannot check policy, has moved on; a
rogue member can wedge a group but cannot get an intruder's keys
accepted. Recovery is a new group made by an admin with the honest
members. The same holds for a tree that cannot be read *after* the
merge: the commit that left it is the fault and its committer is named,
rather than the failure surfacing at whoever commits next. A message
that cannot be processed at all (a replay MLS refuses, an unreadable
message from an epoch too far back) is reported and dropped without
changing anything — except a commit at the reader's own epoch that
OpenMLS decrypted and whose member signature it checked, but that will
not stage (one referencing a proposal the reader never received): the
group moved on without it, and that marks the group out of sync (13.8)
rather than leaving it stuck. A handshake that fails before that point
is anyone's to write and changes nothing.

The sender of an application message is the account the credential of
its sender's leaf names *in the message's own epoch*, the leaf against
which MLS checked the signature, never the leaf at that index in the
current tree: a message from up to three epochs back may come from a
member since removed, whose slot somebody else now holds.

### 13.8 Out of sync and rejoin

A member falls out of sync when it misses a commit for good (a full or
expired mailbox, a lost race whose winning commit never arrived). It
notices as in 13.6 — the sequencer's word, given twice, or a commit at
its own epoch that authenticates and will not stage — marks the group
out of sync, and sends a `rejoin` body (a fresh key package) to every
admin it knows of and to its own identity's other devices (section 14),
with

```text
rejoin.signature = Ed25519(device identity key,
    "silver-messenger/v1/group-rejoin" || group id || key package hash ref (32)
    || leaf HPKE key length (4 BE) || leaf HPKE key)
```

over the HPKE encryption key of its own leaf as it last knew it, signed
as identity signatures are (section 2). A key package is public — the
relay hands it to anyone, and every Add commit carries one — so it says
nothing about who sent the request. A client that receives it checks
the key package (13.1), that the device is a current member and not one
it knows was unlinked, that it may act for it (an admin, or a device of
the same identity), and that the signature verifies under the device's
key for the leaf that device has in the tree now; a request without one
is refused. The leaf's key makes a request good once: after the re-add,
or any refresh, it no longer matches. The client then commits a Remove
of the old leaf and an Add of the new key package in one commit, sending
the Welcome as for an add.
The member keeps its history; the messages between are lost, and the
client says so. `/group rejoin` sends the same
request on demand. A member that stays out of sync asks again and
again, and each answer is a commit and a Welcome, so a client answers
at most four rejoins per member per group in an hour.

### 13.9 Leave and remove

* **Leave.** The member sends a Remove proposal for its own leaf, as a
  `handshake` body to every other leaf, marks the group left, stops
  reading it and deletes its MLS state. A leave is one leaf's: a device
  leaves for itself, and its identity stays a member by its other
  devices until they leave too (section 14). An admin's client that
  receives the proposal commits it at once (a self-update commit that
  carries the pending proposal); until one does, the leaver is still in
  the tree. Committing a leave is an admin's job: a non-admin's own
  refresh commit leaves the stored proposals alone, so a leaver's Remove
  cannot ride along in a weekly self-update nobody asked for and have
  every reader see a non-admin removing a member. An admin's commit that
  carries an admin's leave takes the leaver off `admins` in the same
  commit (13.7). A
  proposal is accepted by reference only from the leaf it removes. The
  last admin of a group with other members cannot leave; the last member
  leaving deletes the group.
* **Remove.** An admin's commit with the Remove. The removed member
  receives that commit, sees it was removed, keeps its history and
  deletes its MLS state; messages sent to the group after the commit are
  not addressed to it, and MLS keys of the new epoch are not derivable
  from what it held.
* Messages that reach a client for a group it left, was removed from or
  that broke are dropped without a word.

### 13.10 Sizes

Measured with OpenMLS 0.9 on the suite of 13.1 (TLS serialisation,
before the envelope). X-Wing public keys are 1216 bytes and its
ciphertexts 1120, which is what makes commits and Welcomes large:

| Object | Size | Path |
| --- | --- | --- |
| Key package | 2680 bytes (last resort 2683) | twenty on deposit is 52 KiB |
| Application message, 11 bytes of text | 156 bytes | envelope; the padded body is 320 bytes, the size of a one-to-one text |
| Application message, 100 bytes | 246 bytes | envelope, 480-byte padded body |
| Commit adding 2, and its Welcome (3 members) | 9.4 KiB, 9.6 KiB | envelope |
| Self-update commit with path, 3 members | 6.4 KiB | envelope |
| Commit adding 15, and its Welcome (16 members) | 46 KiB, 46 KiB | blob |
| Self-update commit with path, 16 members | 15.8 KiB | envelope |
| Commit adding 255, and its Welcome (256 members) | 695 KiB, 684 KiB | blob |
| Self-update commit with path, 256 members, young tree | 161 KiB | blob |

A text to a group of N costs the sender N envelopes of 320 to 480
bytes; a commit that goes through the blob store is uploaded once and
then costs N envelopes of about 500 bytes. The relay's per-recipient
quota is unchanged, so a very active group of 256 fills an absent
member's mailbox in about a thousand messages, after which that member
rejoins on return (13.8).
With the group mailbox (13.11) a text costs the sender one item of the
same size, whatever N is, and each member reads it once.

### 13.11 The group mailbox

From version 1.1.0, on a relay advertising `group_mailbox` (7.3), a group has
one mailbox on the relay, and a message to the group goes into it once
instead of being sealed to every member. The relay stops reading the
membership off a burst of envelopes, and a sender's upload stops
growing with the group. What it does not hide is in `THREAT_MODEL.md`.

**Who reads it.** A member reads the mailbox when its own client does
(its relay offers it) and its leaf declares `0xF004` (13.1). A sender
files a message as one item when it can, and seals it, as in 13.6, to
each leaf that does not declare `0xF004`; a group whose leaves all
declare it sends no envelopes at all. A Welcome always goes by
envelope, to the leaves it adds.

**Keys.** Two values from the MLS exporter of each epoch `e`, under
labels of their own, so neither says anything of the sequencer's token
or of the other:

```text
cap(e) = MLS-Exporter(label = "silver-messenger/v1/group-mailbox",     context = group id (32 bytes), length = 32)
key(e) = MLS-Exporter(label = "silver-messenger/v1/group-mailbox-key", context = group id (32 bytes), length = 32)
```

The relay holds `SHA-256(cap(e))` for each epoch it was told of, and
is shown `cap(e)` to post or read; it never sees `key(e)`. Only a member
of epoch `e` can compute either.

**Items.** An item is a group body of 13.2 (`kind` `message` or
`handshake`, inline or parked in the blob store exactly as 13.2 says),
encoded and padded as every body is (section 4), sealed under the key
of the epoch it is filed under:

```text
aad  = "silver-messenger/v1/group-mailbox-item" || group id (32) || be64(e)
item = nonce (24, random) || XChaCha20-Poly1305(key(e), nonce, aad, padded body)
```

So an item opens only in the group and at the epoch it was filed
under, and items come in the same 160-byte steps as bodies. A reader
refuses an item whose body names another group or is of another kind.

**Capabilities on the sequencer.** A client that commits on a relay
with group mailboxes sends `mailbox = SHA-256(cap(e + 1))` with
`group_commit`, taken from the staged commit as `token(e + 1)` is
(13.5); the creator sends `SHA-256(cap(0))` with `group_create`. A
commit made by a client that sent none leaves the new epoch without a
capability: a reader at that epoch is refused `not_found`, and fills
it in with a `group_create` for its current epoch, `next` and
`mailbox`, which the relay takes when the entry stands at exactly that
epoch and `next` and holds no capability for it yet. That create is
not charged as a registration. A reader does this once per epoch.

**Commits, in order.** A commit is filed with `group_commit` itself:
`data` is the commit as an item, sealed under `key(e)` of the epoch it
leaves, and the relay appends it under `e` in the same step that moves
the entry, answering with its position as `seq` in `group_state`. So
the mailbox holds each epoch's commit after everything filed under
that epoch before it and before anything filed under the next. A
commit the relay did not append (it had no room, or the relay keeps
no mailboxes) is sealed to the readers as well, by envelope, as is a
commit made by a client without the mailbox. A commit parked in the
blob store has its chunks uploaded before the `group_commit`, and an
upload that fails stops the commit there.

**Posting.** `group_post { group, epoch, cap, id, data }` appends an
item under `epoch`, answered `group_posted { group, id, seq }`. `id`
is the client's own, 1 to 64 printable ASCII characters, echoed in the
answer. Refusals, as `group_post_rejected`:

* `not_found`: no live sequencer entry, or no capability held for that
  epoch;
* `forbidden`: `cap` does not hash to what is held, or the relay keeps
  no group mailboxes;
* `stale`, with the epoch the entry stands at: `epoch` is later than
  that, or more than three epochs before it (application messages
  decrypt for three epochs after their own, 13.6, so nothing older is
  any use);
* `too_large`, `storage_full`, `rate_limited` under 7.4.

On any refusal the sender seals the message to the readers by envelope
instead, so a message is never lost to a mailbox that would not take
it. Should the post have gone in after all, the reader sees it once
(below).

**Reading.** `group_fetch { group, epoch, cap, since }` reads the
mailbox as a member of `epoch`, from after position `since`; `cap` is
`cap(epoch)`, and any epoch whose capability the relay still holds
opens it, so a member who was away reads on from where it stopped. The
answer is `group_items { group, epoch, items, stands }`, possibly with
no items, and after it the connection is sent, as more `group_items`,
whatever arrives, until another `group_fetch` for the group replaces
the reading. Each item is `{ seq, epoch, data }`, in mailbox order, at
most 64 and 64 KiB of `data` a frame.
`stands` is the epoch the sequencer entry stands at. A refused fetch
is answered `group_fetch_rejected` (`not_found`, `forbidden`,
`rate_limited`).

The relay shows a reader at `epoch` the items from `epoch` and the
three epochs before it, passes over older ones, and stops before the
first item from a later epoch: that one cannot be opened yet, and the
commit that leads to it comes first. So a reader takes the commits in
the order the sequencer took them, merges each, and asks again with
`group_fetch` at its new epoch and from the last position it read.
Nothing from the mailbox is held for a later epoch (13.6): a handshake
found there from an epoch before the reader's own is passed over
without a word (it is the reader's own commit coming back, or one it
took by envelope), and one from an epoch after it is dropped and is
only a reason to ask the sequencer where the group stands, by a
self-update, as a dropped one is in 13.6. A `stands` past the reader's
own epoch is noted for the next self-update to settle, and never taken
for more: a page can overtake the envelope that carries a commit.

Positions are the relay's, increasing but not contiguous within a
group, and start at 1, so `since = 0` reads from the start. A client
keeps, per group, the last position it read, and reads from there
after every reconnect. A message can reach a reader both as an item
and by envelope (a post that was refused and then went in, a commit
sealed to all); a client remembers the SHA-256 of the last 512 MLS
messages it read in each group and passes a second copy over.

**What the relay keeps.** Per group, the items, each with the epoch it
was filed under and when it arrived, and the capability hashes of the
epochs still in reach. Items expire with messages (30 days by
default), go when the group is over its own cap (the oldest first,
7.4), and go with the group's sequencer entry; a capability goes once
it is older than both the oldest item held and the three epochs before
the current one. A retired entry (13.5) opens nothing. A member that
was away so long that the commit it needed went is in the position of
13.6's: the mailbox stops at the next epoch's first item, the
sequencer stands past it, and it rejoins (13.8).

**Connections.** Both frames go on any connection: a client uses its
anonymous connection while it is up, as for the sequencer, so the
relay does not learn which identity posts or reads. A connection reads
up to 1024 groups at once.

**Mixed versions.** Each side falls back on its own, as 15.1 asks. A
relay without `group_mailbox` gets no `mailbox` or `data` fields and no
`group_post` or `group_fetch`, and its clients declare no `0xF004`. A
relay that drops the feature (its operator turned it off, or it was
rolled back) refuses posts and fetches, and every sender falls back to
envelopes; a client whose relay no longer offers it stops declaring
`0xF004` at its next refresh. Leaves that do not declare it are sent
envelopes for as long as the group has them.

## 14. Devices

An identity may run on several devices. The identity key stays on the
device it was made on, the **primary**; every other device, a **linked
device**, holds a key pair of its own (an Ed25519 signing key and an
X25519 key, made exactly as an identity's are) and a **certificate** by
which the identity key vouches for it. To the relay a linked device is
one more identity: it logs in with its own key and has its own mailbox,
bundle and prekeys, and nothing in routing changes. To a contact a
person is still one user id: they add, verify and message the account,
and the account's signed bundle says which devices to seal to. A
device's id is the b58 of its signing key, 44 characters like a user id;
the primary's device id is the user id. The reasoning behind each choice
is in `docs/design/devices.md`; this section is what is on the wire.

Devices need a relay on 0.9.0 or later, which advertises `devices`
(7.3): a relay without it drops the device fields of a bundle when it
re-serialises it, so a client behind one links nothing, and a client
that has devices and finds itself on one says so and works from the
primary alone. A contact on a client from before 0.9.0 keeps talking to
a person with devices (14.4).

### 14.1 Certificates and the device list

A **device certificate** is the identity key's word that a device key is
its own:

```json
{ "account": "<user id>", "device": "<device id>", "created_at_ms": n,
  "name": "laptop", "signature": "<b64 64 bytes>",
  "device_signature": "<b64 64 bytes>" }
```

with `signature = sign("silver-messenger/v5/device", account (32) ||
device (32) || created_at_ms (8 BE) || name length (1) || name)`, raw
key bytes, and `name` the owner's name for the device: at most 32 bytes
of UTF-8 without control characters, left out of the JSON when empty. A
name is refused when it is chosen if it carries any of the invisible
characters of 4.7 (zero-width spaces, the bidi embeddings and overrides,
word joiners, the byte-order mark), which would otherwise reorder or
hide what is shown around it; a name already certified is read as it was
written, since the signature covers those bytes and refusing it would
cut off a device already linked. The same holds for a group name.
Clients show the name to the owner's own devices only, but it is part
of the certificate, which the bundle's list and every message from the
device carry, so the relay and anyone who fetches the bundle can read
it. A certificate whose `device` is the account's own key is malformed.
It verifies against the keys it names and nothing else — the account's
identity key, and the device's when `device_signature` is there — so a
contact that has the account pinned checks a device without the relay.

`device_signature` is the *device's* signature over the same bytes the
account signed, under `"silver-messenger/v5/device-countersignature"`,
a domain of its own so that neither key's signature over these bytes
can be lifted into the other's place. The account's signature proves
the account meant to enroll a device; it does not prove the device
agreed, because an account can certify any public key it can name. A
device adds its signature when it accepts the provisioning message
(14.6) and presents the counter-signed certificate from then on, so an
account cannot enroll a key its holder never offered. A certificate
that carries a *wrong* device signature is refused wherever it appears.

Where it is required: wherever a device presents a certificate as its
own, which is the `device_of` in its bundle (checked by the relay when
the bundle is published and by every client that looks the device up)
and the `device` in each body it sends (checked by the recipient). A
certificate without it is refused there. It is not required, and cannot
be, on the account's own copies of the certificate (the signed device
list below, the provisioning message, a `sync` of the list), nor in the
MLS leaf, whose encoding never carried it. Since 0.17.0; 0.16.0 sent it
and accepted its absence, and a device from a client older than 0.16.0
presents a certificate without it and is refused until it updates.

The account's signed device list keeps the certificate as the account
minted it, without this half: the account cannot produce it, and its
signature covers the list whole. So a device that takes a synced list
compares it against its own certificate on what the *account* said, the
fields above and the account's signature, and leaves its own signature
in place when only that differs; adopting the copy on that difference
would take the device's word for its own key back off again on the
first sync after linking. When the account did say something new (a
rename, which is a fresh certificate with a later `created_at_ms`), the
bytes the old counter-signature covered have moved, so the device signs
the new certificate before adopting it.

As bytes (for the MLS leaf, 14.7) a certificate is the signed bytes
followed by the account's signature:

```text
account (32) || device (32) || created_at_ms (8 BE) || name length (1) || name || signature (64)
```

The counter-signature is outside that encoding, and a leaf needs none:
the leaf's own MLS signature is made with the device key, and a reader
refuses a leaf whose certificate does not name that same key (13.1), so
the leaf already proves what the counter-signature proves elsewhere —
that the device key's holder took part.

A certificate is never revoked in place: a device goes by a revocation
(14.2) and by leaving the list.

The **device list** is in the account's bundle (section 2):

```json
"devices": [ <certificate>, ... ],
"devices_signature": "<b64 64 bytes>"
```

`devices_signature = sign("silver-messenger/v5/device-list", dh_public
(32) || count (2 BE) || (device (32) || created_at_ms (8 BE))*)` over
the devices in ascending device id order, which is the order the list
is in. The list holds the linked devices only (the primary is the
bundle's owner) and at most 8 of them. A reader refuses a list out of
order or with a duplicate, one longer than 8, one with a certificate
that does not verify or names another account, and one without its
signature. The signature covers each device's id and the time it was
certified — not the name, and not the certificate's own signature — and
is bound to the bundle by its Diffie–Hellman key, so a relay can serve a
stale list but not one with a device left out or one added. Because a
name is outside it, renaming a device issues a certificate with a later
`created_at_ms`, which the list signature and the transparency leaf both
follow; otherwise the old and the new certificate would be
interchangeable under both and a relay could serve either.

A **linked device's bundle** is an ordinary bundle signed by the device
key (its own `dh_public`, prekeys and capabilities) plus

```json
"device_of": <certificate>
```

whose `device` must be the bundle's `user_id` and which must verify; a
bundle with `device_of` lists no devices of its own. Whoever looks the
device up learns whose it is. The relay verifies the certificate on
`publish` (14.3) and clients verify it again.

The bundle capability `devices` (section 2) says the identity's client
reads `sync` content (14.5) and may be sent to per device: a primary on
0.9.0 or later, or a linked device. A sender treats an account whose
bundle lacks it as one device, the bundle's own.

### 14.2 Revocation

A **device revocation** is the identity key's word that a device is no
longer its own:

```json
{ "account": "<user id>", "device": "<device id>", "created_at_ms": n,
  "signature": "<b64 64 bytes>" }
```

`signature = sign("silver-messenger/v5/device-revocation", account (32)
|| device (32) || created_at_ms (8 BE))`; one naming the account's own
key is malformed. It carries its own signature, so it needs no
connection to be trusted and may arrive any way: served in a
`lookup_result` (14.3), pushed inside a message as the
`device_revocation` content kind, or, among the owner's own devices,
inside `sync devices` (14.5).

The signature proves only that *some* key signed about *some* id, which
is not the same as the statement being about that device. A reader acts
on one only for a device it already knows as that account's — by the
certificate in the device's own bundle, or by the account's signed list
it holds — and ignores one from any other account: a stranger can sign a
statement about anybody's device id, and a reader that acted on it would
drop its sessions with that device and lose the messages in flight. A
statement about a device the reader knows nothing of is ignored too; the
device's account serves it again on the next lookup, by which time the
reader knows whose it is.

The primary sends it to the relay in a `revoke_device` frame on its
authenticated connection. The relay takes it only from the account that
signed it, and only for a device it knows as that account's: one whose
own published bundle carries this account's certificate, or one on the
account's published list that has published no bundle at all (the state
a device is in between registering and claiming, 14.6). A key that
published a bundle of its own naming another account, or naming none, is
an identity in its own right and no list makes it otherwise; otherwise
any account could cut any identity off by calling it a device of its own,
and the victim would never log in, publish or receive again.

A relay holds one statement per device. Since a key that has published
nothing can be on more than one account's list, a stranger who read an
account's list could revoke the account's device-to-be first. That
statement binds nothing (below), but if it held the device's place, the
real account's would never be stored and the device could never be
revoked. So the account whose certificate the device's bundle carries
may put its statement in the place of another account's, and the
replacement is logged as any statement is. Any other account's statement
about a device that already has one is refused (`forbidden`), saying so,
rather than answered as though it were held; an account that wants to
cancel a device-to-be that a stranger has revoked first revokes it again
once the device claims it. A relay keeps at most 256 statements from one
account (`too_large` past that).

What the statement does is bound to that claim as well. A device is
refused a login, a publish and delivery only while the bundle it
published carries the certificate of the account that revoked it, so a
statement about an id that claims nobody, or claims somebody else, binds
nothing: it is somebody's word about a key that is not theirs. A relay
that took such a statement before this rule (or restored a database
holding one) refuses nothing on its strength, and its operator can drop
it.

Each statement costs the address one of its
hourly registrations (7.4), as the other lifecycle statements do; one
for a device already revoked is answered `published` again without a
second entry, so a client that lost the reply may repeat itself. Once
stored for a device that claims the account, the device is cut off: its
connection is closed with the reason,
its mailbox and its deposits of prekeys and key packages are dropped,
its later logins and publishes are refused (`forbidden`), an envelope
addressed to it is refused with `not_found`, and it is left out of the
device bundles served with the account. Its bundle stays, as a revoked
identity's does, so a lookup still answers with the bundle the log
covers, and the statement beside it. The statement is logged (14.8),
served on every lookup of the device and of the account, and kept for
good.

A contact that sees a revocation for a device it knows as that account's
drops its sessions with it, forgets the device's bundle and stops
sending to it. It also remembers the statement, beside its sessions, so
that it outlasts a restart, and from then on refuses a body that device
seals in the account's name: a certificate does not expire, and says
only that the device was enrolled, so whoever holds a revoked device's
keys could otherwise go on writing as the account through any relay
connection, the anonymous one included. A body from a linked device the
reader cannot place on its account's list as last looked up waits while
the account is looked up again, and is refused when the device is
revoked or no longer on the account's signed list; a device a reader
holds a bundle for, which it keeps only while the device is listed, goes
through at once, as does the first message of a newly linked device
once the fresh list names it. When the relay does not answer that
lookup the body is taken on its certificate unless a revocation of the
device is remembered (0.25.0). The
primary pushes the statement to contacts whose last message advertised
`devices` (4.3), which know the kind; a client from before 0.9.0 would
refuse the whole body. A device the relay tells it is revoked says so and
stops; it does not erase itself on the relay's word alone, which a
hostile relay could give, and its owner erases it (14.9).

An **identity revocation** (10.1) covers every device: the relay closes
the connections of the account's listed devices whose bundles claim it
when the revocation arrives (a list may name any key, and its owner's
revocation is no reason to close a stranger's connection) and refuses a device of a revoked account at login, and a
contact that retires the account retires its devices with it. A
**succession** (10.2) moves nothing but the identity: the new key links
its devices again.

### 14.3 The relay

| `type` | Fields | Notes |
| --- | --- | --- |
| `revoke_device` | `revocation` | A device revocation (14.2). On the account's authenticated connection, after `publish`; answered `published`. |

`lookup_result` (section 7) gains two fields, both absent when empty.
`device_bundles`, for an account with devices: the bundles of the
devices on its list that have published a bundle claiming the account
and are not revoked, each as the relay would serve it on its own lookup
(a one-time prekey of each kind popped under the rules of 7.1, so a
lookup of an account costs the target's hand-out budget one prekey per
device). They are attached only for a connection whose own published
bundle advertises `devices`, since any other client would not use them
and their prekeys would be wasted; such a client, and anyone else, can
look a device up by its id and get the same bundle. `device_revocations`,
for every client: for an account, every one it has issued; for a device,
its own, if any.

On `publish` the relay verifies `device_of` when present (the
certificate, and that the account is one it holds a bundle for and has
not revoked), refuses a bundle from a device this account revoked
whatever it now says, refuses a list that names a device this account
revoked, and refuses a list that names an identity whose own bundle
claims another account; the list's own signature and its cap are checked
as part of the bundle. A list may name a key that has published nothing,
or a bundle of its own that claims nobody, since that is the state a
device is in until it claims the account (14.6) and the relay cannot
tell it from any other key.
A device registers like any identity: it counts against the address's
registrations for the hour and against the relay's cap on identities,
and needs the invite token where one is required, which the owner passes
to the new device as for any first registration. `auth_ok` lists
`devices` among the features. The metrics `silver_relay_devices` (bundles
that carry `device_of`) and `silver_relay_device_revocations_total` say
how many there are.

### 14.4 Delivery: one message, every device

**Sessions** are per device. A client keeps sessions per peer id
(section 8) and a device id is a peer id: one Double Ratchet session
(or several, under the rules of section 8) with each device of a
contact's, the primary being one, and with each other device of one's
own. A session with a device starts as any session does, from the
device's bundle: a fresh lookup, a one-time prekey, the handshake in the
first message. The initiator rule and the cap on sessions per peer apply
per device.

**Fan-out.** A message to a contact is one plain body sealed once per
session: to every device of the contact's and, as a `sync sent` copy
(14.5), to every other device of one's own. Each becomes an envelope
(section 3) to that device's id, sealed to that device's key and
submitted as any envelope is, and every device finds it in its own
mailbox. Not every content spreads alike:

| Content | Goes to |
| --- | --- |
| `text`, `file` | every device of the recipient's, and a `sync sent` copy to every other device of one's own |
| `receipt`, `revocation`, `succession`, `device_revocation` | every device of the recipient's; none of one's own |
| `cover` | the one device of theirs they last wrote from, or their primary |
| `sync`, `provision` | the one device addressed |

**One id.** The message goes by one id everywhere: the id of the
envelope to the contact's primary. Every other envelope of it is a copy,
and a copy's plain body names the message in the optional field `id`
(printable ASCII, 1 to 64 bytes), absent when the envelope's own id is
the message's. So the recipient's devices store and acknowledge one
message whatever envelope brought it, and the sender's devices, told the
id in the sync copy, mark one line when the receipts come; receipts name
that id and go to every device of the sender's account. The relay sees
envelopes with ids of their own and nothing that ties them together.

**Reporting.** A client reports a message sent once the relay has taken
every envelope of it. The envelope to the contact's primary refused for
good is the message refused. A copy refused with `not_found` is for a
device the relay no longer delivers to: the sender drops its sessions
with that device and fetches the account's list again before its next
message. Any other refused copy is reported without failing the message,
since it reached the person.

**The sender's certificate.** A plain body from a linked device carries
the sender's certificate in the optional field `device` (4.1; in a
ratchet body it is in the inner plain body), so the recipient attributes
the message to the account and verifies the device without a lookup. A
body from a primary carries no `device`. The recipient checks that the
certificate verifies and that its `device` is the key that sealed the
envelope (the sender id of section 3); a body whose certificate fails
either check is dropped as a forgery and reported, not held as a
request. The message is then the account's: it lands in the account's
conversation, one from a device of an account that is not a contact is a
request from that account, and the sequence numbers (4.1) are checked
per device, since each device numbers its own stream. A certificate from
a device the recipient holds no bundle for makes it fetch the account's
list afresh before its next message, so the new device gets its copies
from then on.

**Learning a contact's devices.** A client learns the list from the
account's bundle: on adding the contact, on every fresh lookup before a
session starts, when the user asks, and when a message arrives from a
device it does not know. By itself it fetches a contact's list again at
most once an hour, and the relay says when it is stale by refusing a copy
for a revoked device. A sender that finds a new device on the list
starts a session with it before its next message; one that finds a
device gone, or is served a revocation for it, drops its sessions with
it. The devices' bundles come with the account's lookup (14.3) or from a
lookup of the device, and are kept for the next message.

**Capability.** A client that seals per device advertises `devices` in
the `caps` of every body it sends (4.3); a client from 0.9.0 does so
always. A recipient's primary uses it to tell whether the sender
addressed the account's other devices itself, or whether to pass the
message on to them (14.5).

### 14.5 Sync between one's own devices

What one device of an account does, its other devices are told inside
ordinary bodies, as the `sync` content kind:

```json
{ "type": "sync", "kind": "sent", "peer": "<user id>", "id": "<message id>", "sent_at_ms": n, "content": { ... } }
{ "type": "sync", "kind": "received", "from": "<user id>", "id": "<message id>", "sent_at_ms": n, "content": { ... } }
{ "type": "sync", "kind": "read", "peer": "<user id>", "ids": [ "<message id>", ... ], "at_ms": n }
{ "type": "sync", "kind": "remove", "peer": "<user id>", "ids": [ "<message id>", ... ] }
{ "type": "sync", "kind": "remove", "group": "<group id>", "ids": [ "<message id>", ... ] }
{ "type": "sync", "kind": "contact", "action": "add", "user": "<user id>", "alias": "...", "bundle": { ... } }
{ "type": "sync", "kind": "devices", "devices": [ <certificate>, ... ], "revoked": [ <revocation>, ... ] }
{ "type": "sync", "kind": "leave" }
```

* `sent`: a copy of a `text`, a `file` or, from 0.10.0, an `edit`, a
  `delete`, a `reaction` or a `timer` (4.7) this device sent to `peer`,
  under the message's id; the others show a text or a file as their own
  line in that conversation and mark it as the receipts name it, and
  apply the other kinds as if made on them.
* `received`: a `text` or `file` from `from` that the sender did not
  address to the account's other devices, which is a body that did not
  advertise `devices` (a client before 0.9.0, which seals to the account
  alone). The primary passes such a message on, and only such; one from
  a sender that advertised the capability reached every device by
  itself. Receipts for it leave from the primary alone.
* `read`: messages from `peer` this device showed, so the others need
  not send `read` receipts for them and no longer count them unread;
  `at_ms`, from 0.10.0, is when, from which a received message's timer
  runs on every device alike (4.7). Absent from a device before 0.10.0,
  which the others take as now.
* `remove`: messages this device removed from its own history and
  screen ("delete for me"), from the conversation with `peer` or from
  the `group` (exactly one of the two); the others remove them too, and
  nothing goes to the other side.
* `contact`: a change to the contact list, with `action` one of `add`
  (`user`, `alias`?, `bundle`?), `remove` (`user`), `alias` (`user`,
  `alias`?), `verify` (`user`, `verified`), `block` (`user`), `unblock`
  (`user`) and `files` (`user`, `auto`). Two of these are trust rather
  than bookkeeping: the `bundle` of an `add`, which pins a contact's
  keys where none were pinned (it never replaces a pin), and `verify`,
  which is the owner's word that safety numbers were compared. Both are
  remembered against the device that sent them, and both are undone when
  that device is unlinked — the answer to a device stolen or
  compromised — so the contact's keys are pinned afresh on the next
  lookup and the numbers want comparing again. What the device did on
  its own is untouched.
* `devices`: the account's device list as the primary now publishes it
  and every revocation it has issued. Applied only when the sender is
  the primary; a device revoked by it is dropped with its sessions, and a
  linked device takes its own certificate from it when the primary
  renamed it (14.9).
* `leave`: this device asks to be unlinked; the primary revokes it on
  receipt (14.2) and the other devices ignore it.

`sync` content is accepted only from a device certified for one's own
account (the primary, or a device on the list), is dropped without a
word from anyone else, and is never sent to anyone else. It is numbered
with `seq` like any body and travels in a session. Group messages need
no sync: every leaf gets its own copy (14.7).

### 14.6 Linking

A device is linked by a **link** it prints and the primary takes:

```text
silver://link/<device id b58>?secret=<16 bytes b58>&relay=<percent-encoded url>[&name=<percent-encoded name>]
```

The new device (`silver --link`) makes its keys, registers a bundle with
the relay (without `device_of` yet, and with prekeys, so the primary can
start a session with it), prints the link with a QR code of it, and
waits ten minutes. `secret` is 16 random bytes made for this link, and
the link is good once. The relay named is the one the device registered
with, which must be the primary's.

The primary, handed the link, makes the certificate (`created_at_ms`
now, the name from the link or from the owner), looks the device up,
starts a session with it, and sends one body of the `provision` content
kind:

```json
{ "type": "provision", "nonce": "<b64 24 bytes>", "ciphertext": "<b64>" }
```

```text
link_key    = HKDF-SHA256(salt = none, ikm = secret, info = "silver-messenger/v5/link")   -> 32 bytes
ciphertext  = XChaCha20-Poly1305(link_key, nonce, plaintext,
                                 aad = "silver-messenger/v5/provision" || device (32))
```

with the plaintext at most 8 MiB — a bound the sealing function applies
and nothing reaches, since the whole thing rides inside a plain body
inside a ratchet body, each base64 and each under the 32 KiB body cap of
section 3, so what actually fits is some 18 to 24 KB. JSON:

```json
{ "account": "<user id>", "certificate": <certificate>,
  "devices": [ <certificate>, ... ], "revoked": [ <revocation>, ... ],
  "snapshot": { "type": "file", ... } }
```

the account, its certificate for the device, the device list as it is
published from now on (the new device on it), the newest sixteen of the
revocations it has issued (the rest reach the device with the next list
the primary publishes; sending them all would eventually leave an
account unable to link a device at all), and the reference of the
**snapshot** as a `file` content (4.5), absent when there is nothing to
send. The session already hides the message from the relay; the layer
under the link's secret keeps it from anyone who saw the device id and
sent something under a secret of their own, which the device cannot
open and ignores as it ignores any message it cannot open.

The device checks that the message opens under its link's key, names
the sender as `account`, certifies its own key for that account, and
lists that account's devices and revocations alone. Then, before
anything else, it shows the account it is about to join and asks the
person at the keyboard whether it is theirs: the link carries a key and
a device id, not an account, so whoever sees the QR code within its ten
minutes may answer it with an account of their own, and their
certificate, signed by *their* key, passes every check above; the
device would join the wrong account, every message typed on it would go
there, and the real primary would be told the device belongs to an
account already. Nobody but the person holding both machines can tell
the two apart. `silver --link --account <id>` answers in advance, for a
run nobody is sitting at; without a terminal to ask, the answer is no;
a turned-down answer leaves the link standing until it expires, so the
right primary can still take it.

With a yes, the device keeps the certificate and the list, publishes its
bundle again with `device_of`, and is linked. The primary, once the
relay has confirmed its own publish with the device on the list, tells
its other devices the list (`sync devices`) and adds the device to every
group it is in (14.7). A link the primary never answers expires and the
device says so; a provisioning message for a link that has expired or
was used is ignored.

The snapshot is one JSON document sent as a padded file (4.5) through
the blob store (7.5), under a key of its own that the `file` content
carries:

```json
{ "format": "silver-messenger-snapshot", "version": 1, "created_at_ms": n,
  "contacts": [ { "user": "<user id>", "alias": "...", "bundle": { ... },
                  "verified": true, "auto_files": true, "revoked": true, "caps": [ ... ] }, ... ],
  "blocked": [ "<user id>", ... ],
  "groups": [ { "id": "<group id b64>", "name": "...", "alias": "..." }, ... ],
  "history": { "<user id>": [ <line>, ... ], ... },
  "group_history": { "<group id b64>": [ <line>, ... ], ... } }
```

the contacts with the owner's marks (the pinned bundle among them, and
the fields that are false or empty left out), the blocked ids, the
groups the account is in (which the device holds as expected until
their Welcomes come, 14.7), and the last N days of history with each
contact and group (30 unless the owner says otherwise, 0 for none),
oldest first, each line a history entry as the client keeps it (`id`,
`direction`, `timestamp_ms`, `text`, a `file` reference, `from` in a
group) with the furthest `receipt` it got. A snapshot larger than a file
may be (16 MiB) is cut at its oldest lines, whatever conversation they
are in, until it fits. The device takes the contacts with their sequence
numbers reset, since it numbers its own stream, and the lines it does
not have; a snapshot it cannot fetch leaves it linked with an empty
contact list, and it says so. Nothing syncs history later: from the
moment the device is linked, what happens reaches it as it happens
(14.4, 14.5), and what it misses while off waits in its own mailbox.

### 14.7 Groups

A device is a leaf (section 13). Its credential (13.1) is the account's
user id and its signature key is the device key, and the leaf carries

* **Leaf node extension `0xF002`** (`silver_device`, private use): the
  device's certificate as bytes (14.1). Present in every linked device's
  leaf and absent from a primary's.

A leaf verifies when its credential identity and its signature key are
the same key (a primary), or when it carries a `silver_device` whose
`device` is the signature key, whose `account` is the credential
identity, and whose signature verifies. Every key package and leaf from
0.9.0 declares capability for `0xF002` beside `0xF000` and `0xF001`;
the required capabilities of a group are unchanged. A member of a group
is an identity, and its leaves are its devices, one per device, each
with key packages of its own on deposit under the device's id (13.4). An
admin adding an account fetches its device list and one key package per
device and adds every device in one commit; a device linked later is
added by one of the account's own devices. Messages, commits and
Welcomes go to every leaf, one's own identity's other devices included,
each sealed to the device it is for (13.6).

The rules of 13.7 gain one: a committer, admin or not, may add leaves
whose credential identity is its own and remove leaves whose credential
identity is its own. What a commit does is read as identities, so a
device coming or going is a refresh to everyone else, and an identity's
last leaf going is its removal or its leave. A Welcome is taken without
asking only when it comes from a device of one's own identity, which is
who puts a device of one's own in a group; the list of groups the
primary named at link time (14.6) says which of those to expect and
under what name, and is not a licence for anyone else to send them. A
group id is known to whoever ever held an invite link or was once a
member, and the admin list a Welcome carries is written by whoever built
that Welcome, so a Welcome for an expected group from any other identity
is an ordinary invitation: it waits for the user, under the name its own
author gave, and what the primary promised stays promised. A client
joins as a Welcome arrives so that the group keeps up while the user
decides, which takes the group id: a second Welcome for a group already
joined or already inviting is refused, and declining the invitation is
what makes room for another. Rejoin (13.8) is per leaf: a device out
of sync asks the admins and its identity's other devices, and any of
them re-adds it. Leaving (13.9) is per leaf: one device's leave takes
that leaf out, and the identity stays a member by its other devices. An
invite link's `via` (13.7) names the device that made it.

### 14.8 Transparency

A bundle's leaf (11.2) grows by the device fields, and only when the
bundle has any, so the leaf of a bundle without devices is what it was,
and a relay that drops the fields and a client that keeps them agree on
it:

```text
|| devices.len (2 BE) || (device (32) || created_at_ms (8 BE))*
|| devices_signature? : 0x00, or 0x01 || devices_signature (64)
|| device_of? : 0x00, or 0x01 || len (4 BE) || certificate bytes (14.1)
```

A device revocation is logged as a `revocation` entry (11.1) whose
subject is the device (an identity to the relay), with leaf
`SHA-256("silver-messenger/v5/transparency-device-revocation" ||
account (32) || device (32) || created_at_ms (8 BE) || signature (64))`;
there is no new entry kind, so a client from before devices replays the
log as before. A device's own bundles are logged under the device as an
identity's are. A client applies the checks of 11.4 to device ids as to
any subject: a device's bundle that comes with an account's answer is
checked against the device's latest logged bundle leaf, and a served
device revocation against the one logged under the device; a device
whose answer does not hold up is left out and reported, and the answer
for the account stands.

### 14.9 Names, leaving, and what it does not do

The primary renames a device by certifying the same key again under the
new name, which reaches the device in the next `sync devices` and the
list it is on; there is no way for a device to ask for a name. A linked
device leaves by `sync leave` to the primary, and erases its keys,
contacts and history once the relay has taken the message; the primary
revokes it on receipt.

History is not synced after the link; a device that was off has what
waited in its mailbox. Contacts verify the identity, never a device: the
safety number is the account's, and a linked device's loss changes
nothing a contact has to check once it is revoked. The identity key
stays on the primary: a lost primary is a lost identity key, restored
from the backup (which carries the device list and, on a linked device,
its link), and a linked device can revoke neither the identity nor
another device. A succession moves no devices. A relay cannot add a
device (the list is signed) or make a certificate, and a revoked device
it keeps serving is caught by the log; what it learns of devices, and
what a device's thief gets, `THREAT_MODEL.md` says.

## 15. Stability

From version 1.0 this document is frozen as **protocol v4**, named
for the body two current clients speak to each other: sections 1 to 14
as they stand, the v5 group body and the v1 and v2 bodies of section 8
included. Through every 1.x release nothing in it is removed or changes
meaning, and no byte layout, domain string, constant or vector in
`docs/vectors/` moves; a change that would move one is not a 1.x
change. Any 1.x client works with any 1.x relay and any 1.x peer.
Whatever one side has and the other lacks is negotiated as section
15.1 says and left unused, never a failure.

The two layouts section 12.1 spells out stay as they are for the whole
of v4: the ratchet header's associated data without length prefixes,
and the capability list signed as names joined by `"\n"`. Both were
once marked for "the next domain bump"; the rules that already hold
(the fixed lengths of `kem` and `kem_ct`, and capability names in
`[a-z0-9_]`, section 2) make each encoding unambiguous, so the bump is
not taken.

### 15.1 What a 1.x release may add

Each addition is offered by the side that has it and used only once
the other side has said it understands it.

| Addition | Used only when |
| --- | --- |
| A relay feature (7.3) | The relay lists it in `auth_ok`'s `features`. |
| A client → relay frame | The relay advertises the feature that brings it. |
| A relay → client frame, error code or rejection code | It answers a frame or field the client sent because the relay advertised the feature. |
| An optional field on an existing frame, bundle or body | Always; its absence means what it meant in 1.0. |
| A body capability (4.3) or bundle capability (section 2) | Always; a name in `[a-z0-9_]`. |
| A content type (4.1) | The recipient's last `caps` named the capability that brings it. |
| An MLS leaf capability or leaf extension (13.1) | Every leaf in the group declares it; never added to `RequiredCapabilities`. |
| A further MLS ciphersuite (13.1) | Key packages under it are asked for by name, and a group moves to it only once every leaf declares it. |
| A new value in an existing field | The receiving side created it and handed it out, as an envelope `to` naming a mailbox its recipient registered. |

This rests on what a reader of version 1.0 does with what it does not
know:

* An unknown JSON field is ignored (the notation above), and so are
  unknown feature strings and capability names.
* An unknown content type is refused, which is why a sender waits for
  the capability.
* An unknown relay → client frame type or error code ends the client's
  connection, which is why a relay sends one only in answer.
* An unknown client → relay frame is answered with `error` `malformed`.
  After the first frame the connection stays open, so a client that
  sends one by mistake loses nothing but that frame; as the first
  frame, where `auth` or a frame of 7.2 belongs, it ends the
  connection.

### 15.2 What only a new protocol version may do

Anything else: a new body `v`, a field that becomes required, a value
that becomes refused, a changed domain string, byte layout or constant,
a feature, frame, capability or content type taken out of the
implementation, or a different answer to a frame that version 1.0
knows. That takes a new protocol version, released as version 2.0
under the policy in [SECURITY.md](../SECURITY.md#supported-versions).

One exception keeps a reader safe without waiting for version 2.0: a
1.x release may refuse what an earlier 1.x accepted when no honest 1.x peer
sends it, as the stricter readers of 0.10.1 and 0.11.0 did. Where a
security fix cannot be made that way, it ships anyway, and the
changelog says which older peers it cuts off.
