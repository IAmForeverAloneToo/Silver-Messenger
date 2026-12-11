# Design note: pairing by short code

The record of the decisions behind protocol section 7.7, added in 1.2.0.
Where this note and the code later disagree, the code wins and this note
is corrected. [onboarding.md](onboarding.md) says where it fits among
the other changes of that release.

## 1. What it is for

Two people at terminals, side by side or on a call, add each other in a
few seconds and can mark each other verified, without copying a
44-character id or comparing a 60-digit number. One runs `/invite code`
and reads out `417-maple-walnut`; the other types `/add code
417-maple-walnut`. This is the pattern of magic-wormhole: a
password-authenticated key exchange (PAKE) on a short code, through a
server that sees the code's public half only.

## 2. Decisions

**CPace, written in this tree.** CPace (draft-irtf-cfrg-cpace-21) with
ristretto255 and SHA-512, on curve25519-dalek 5, which ed25519-dalek and
x25519-dalek already bring; about two hundred lines in
`silver-protocol/src/pairing.rs`, checked against the draft's own test
vectors (its appendix B.3) and published with vectors of a whole
exchange in `docs/vectors/pairing.json`. The alternatives were the
`spake2` crate, which has had no audit and pulls in the previous
generation of the curve and random-number crates, and no PAKE at all (a
longer code stretched with Argon2id and an X25519 exchange), which
gives a relay that records the exchange an offline guess at every code.

**Two words.** A code is a nameplate and two words of the 2,048-word
list: 22 bits, one chance in 4,194,304 per guess. The PAKE gives nobody,
the relay included, a way to test guesses offline; each guess is a live
join, the first join takes the nameplate whether it was right or not,
and a wrong one shows both people a failure. So an attacker gets one
guess per pairing, and is seen making it.

**The relay forgets.** Nameplates live in the relay's memory, for ten
minutes at most and until either side leaves: no rows, no log lines
naming one, nothing in a relay backup. A relay restart costs pairings in
progress a new code.

**Each pairing on its own connection.** The two clients meet on
connections that never log in, as the anonymous submission connection
never does, so the relay cannot tie a pairing to an identity by the
connection. It still sees two network addresses meet, and when; that is
already so of their messages without Tor.

**Confirm before telling.** After the points, the opener sends its key
confirmation; the joiner checks it and sends its own whether or not it
matched (so the opener learns of a mismatch rather than only that the
joiner left), and only on a match its offer; the opener checks and
answers with its own. A wrong guess therefore gets no id.

**Offers are signed.** Each side's offer (its account id, its relay, a
suggested name and, from a linked device, the device certificate) is
signed by the key it holds over the exchange's `sid_output` and its
role, so nobody can offer an id whose key they do not have, and an offer
from one exchange is no good in another.

**The person says how the code travelled.** A code read in person or on
a call proves the other side is the person in front of you; one sent by
text, mail or another app proves only that whoever runs that channel
did not change it. So the client asks, and sets the verified mark (with
"by a pairing code" as the way) only on `/pair yes`.

**Same relay only.** The joiner looks the nameplate up on its own relay,
so both must use the same one, as messaging between them does. The host
name is bound into the exchange, so a code from one relay agrees on
nothing at another.

## 3. Abuse

| Threat | What stops it |
| --- | --- |
| Guessing a code online | One join per nameplate; 30 opens and joins an hour per client address (`--pairings-per-hour`), an IPv6 address counting by its /64 |
| Squatting nameplates | The same hourly budget; 1000 open at once (`--max-pairings`); ten minutes each |
| Flooding through a pairing | 4 messages of 4 KiB a side; nothing else on the connection |
| Malformed points or offers | Points must be canonical ristretto255 encodings and not the identity; offers are capped and parsed after authentication only; both are in the `frames` fuzz target |

Pairing being refused, squatted or slow affects pairing only; messaging
never depends on it, and `/add` with an id or a link still works.

## 4. Mixed versions

The feature is `pairing`; a 1.2 client offers `/invite code` only when
its relay lists it, and a relay older than 1.2.0 never sees a pairing
frame. Nothing else in the protocol changes: the contact a pairing adds
is looked up and pinned as `/add` does it.

## 5. What is left

* A QR code of a pairing code, for a phone client one day.
* Pairing across two relays, which waits for federation.
* A formal model: the models in `formal/` have no PAKE primitive, so the
  exchange rests on CPace's published analysis and the vectors.
