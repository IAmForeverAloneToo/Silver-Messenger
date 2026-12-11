# Using Silver Messenger

A walk through the client, from the first start to groups, devices and
backups. Every command and option in one place is
[COMMANDS.md](COMMANDS.md); getting the client is
[INSTALL.md](INSTALL.md).

- [The first start](#the-first-start)
- [Adding a contact](#adding-a-contact)
- [Requests from strangers](#requests-from-strangers)
- [Messages and files](#messages-and-files)
- [Groups](#groups)
- [More than one computer](#more-than-one-computer)
- [Backups](#backups)
- [Notifications](#notifications)
- [Reader mode and accessibility](#reader-mode-and-accessibility)
- [Your data on disk](#your-data-on-disk)

## The first start

The first start at a terminal walks through setting up, full screen (or
one question per line with `--reader`), before anything is written:

1. the colours and marks;
2. a new identity, this computer linked to one you already use, or an
   identity restored from a backup;
3. the relay, and a proxy or the built-in Tor, and the relay's key pin
   if its operator published one;
4. what protects your data at rest: a security key, a passphrase, this
   computer's key store, or nothing;
5. read receipts, cover traffic and the idle lock;
6. notifications;
7. backups, kept in a folder of your choice under recovery words, or
   one file now.

Ctrl-C there leaves the directory as it was, and the next start asks
again. Everything it sets can be changed later. A start driven by a
script (`SILVER_PASSPHRASE` set, or stdin not a terminal) skips it.

## Adding a contact

The client shows your **user id** in the System pane. The id *is* your
public key, so comparing it out of band is the same as verifying a
fingerprint. There are three ways to reach someone:

| Situation                     | You                    | They                                |
| ----------------------------- | ---------------------- | ----------------------------------- |
| Together, or on a call        | `/invite code`         | `/add code 417-maple-walnut`        |
| Apart                         | `/invite` (link and QR) | `/add <link>`                      |
| You have their id already     | `/add <their id> alice` | `/accept` your first message       |

**Pairing codes.** `/invite code` shows a code such as
`417-maple-walnut`. Once the codes match, each of you is asked how the
code travelled: `/pair yes` (read in person or on a call) adds the other
marked verified, `/pair add` adds them without the mark, and `/pair no`
adds nobody. The code works once, for ten minutes, and the relay never
sees the words. It needs a relay on 1.2.0.

**Links.** `/invite` shows your id as a link
(`silver://add/<id>?relay=…`) and as a QR code that a phone can scan, so
nobody has to type 44 characters.

**Checking later.** `/verify` shows a safety number to compare with a
contact, `/verify ok` marks them verified, and `/whois` says when and
how a contact was verified. `/alias <name>` gives a contact a friendly
name.

## Requests from strangers

A message from someone who is not a contact yet is a **request**: an
entry of its own at the bottom of the chat list, marked `?` and named by
the stranger's id, holding everything they sent. Open it and read, then:

| Command    | What happens                                                         |
| ---------- | -------------------------------------------------------------------- |
| `/accept`  | They become a contact and the messages move into a chat              |
| `/decline` | *Not now*: the messages go and the sender is told nothing            |
| `/block`   | Everything from that id is dropped from then on                      |

Typing a reply accepts too. A declined sender who writes again comes
back as a request, without ringing. Each of the three also takes the
number the request was announced with, or enough of the id, from
anywhere; `/requests` lists what waits.

## Messages and files

Anything you type that does not start with `/` goes to the open chat.

```text
hello!                       # sent to the selected chat
/reply sounds good           # answer the selected message, quoting it
/react 👍                    # react to it
/send ~/photo.jpg            # send a file, up to 16 MiB, encrypted like a message
```

Sent messages carry a mark:

| Mark          | Meaning                               |
| ------------- | ------------------------------------- |
| `⋯`           | waiting for the relay                 |
| `✓`           | accepted by the relay                 |
| `✓✓`          | delivered to the contact's device     |
| `✓✓` coloured | read                                  |
| `✗`           | refused                               |

`/edit` and `/delete` change or remove a message of yours for everyone
within a day of sending, and `/timer 1d` (from thirty seconds to a week)
makes messages in a chat disappear on every device.

**Files.** A JPEG or PNG you send loses its location and camera details
unless you send it with `--original`. Received files wait until you
`/get` them (or `/files auto` for a contact), and are saved under their
own name in `<data-dir>/downloads`, never overwriting. `/open` and
`/files decrypt` reach that directory and nothing else, so a message
dressed up to look like a saved file elsewhere opens nothing.

**Previews.** A fetched file from a contact shows in the chat as what it
really is (`PNG picture, 1200 × 800`, `text, 3 lines`), with a warning
when its name says something else, and a picture is drawn in the chat
itself. Nothing is shown for a request, and `/previews off` turns it
off. How each terminal draws pictures is in
[TERMINALS.md](TERMINALS.md).

## Groups

`/group new <name>` makes a group. `/group add <contact>` adds people
who are contacts: their client takes you in at once if you are theirs,
and otherwise lists the invitation in their chat list for them to open.
`/group invite` prints a link and a QR code anyone can join by.

A group is a pane after the contacts, with each line showing who wrote
it. In a group, `@` and the start of a member's name mentions them,
which notifies them even in a group they muted. Groups run on MLS
(RFC 9420) with a post-quantum hybrid suite and need a relay on 0.9.0;
the relay never learns who is in a group.

## More than one computer

One identity can run on several computers.

1. On the new computer, choose "Link to an identity I have" when the
   first start asks (or run `silver --link` on an empty data
   directory). It prints a link and a QR code.
2. On the computer you already use, `/devices link <link>` says what
   that computer would be given, and shows its id to compare against
   the one it printed. Your identity signs a certificate for it, so from
   then until you remove it that computer reads what is sent to you and
   writes in your name.
3. `/devices link confirm`, typed rather than pasted, takes it in.

The new device gets your contacts, your groups and the last thirty days
of history. From then on every message reaches both, what you send on
one shows on the other, and contacts see one person with one id and one
safety number.

`/devices` lists your devices, `/devices remove <n>` cuts one off for
good (a lost laptop, say), and `/devices leave confirm` on a linked
computer erases it. Your identity key stays on the computer it was made
on; a linked device holds keys of its own and a certificate from it.
Devices need a relay on 0.9.0.

## Backups

`/backup setup <folder>` shows twelve recovery words once (write them
down) and from then on writes a backup into that folder on its own,
daily or weekly, keeping the newest three. A backup holds your identity,
the revocation certificate, your contacts, block list, settings and the
list of your groups. The words carry 132 bits, so a copy in a synced
folder is useless without them.

The first start offers "Restore from a backup", which asks for the
words. `silver --export-backup <file>` and `silver --import-backup
<file>` do the same by hand; [COMMANDS.md](COMMANDS.md#backups-and-history)
lists their options.

## Notifications

New messages in chats you are not looking at ring the bell, raise a
desktop notification and put the unread count in the window title.
A notification says `New message` and nothing else, ever: not who
wrote, not what.

The notification goes through the terminal where it raises one itself
(WezTerm, kitty, foot, iTerm2, rxvt-unicode, and over SSH), and through
the operating system everywhere else (Windows Terminal and the Windows
console, Terminal.app, GNOME Terminal and every VTE terminal, Konsole,
Alacritty). `/notify` adjusts that, and `/mute` quietens one chat for
good or for a while.

## Reader mode and accessibility

Reader mode is for a screen reader: `silver --reader` (or `/reader on`,
which remembers it) runs the client as a line-at-a-time program with no
panes, no box drawing, no colours and no mouse. Every event is one line
at the bottom of the terminal's own scrollback:

```text
alice: hello
alice, in team: hello
you: on my way
alice reacted 👍 to: on my way
```

The last line is where you type, its prompt naming the open chat
(`alice> `).
Switching chats reads `Chat: alice, 2 unread.` and the unread lines (or
the last three). `Shift-Up` and `Shift-Down` select a message and say
it, `/history [n]` reads the last lines back with their times, `/unread`
says what waits where, and `F1` prints the help as lines.

`--theme contrast` is a palette for low vision in the full mode: bright
bold text on black, and every colour pair at high contrast. Everything
the mouse does has a key or a command, and below 70 columns the chat
list folds away. [TERMINALS.md](TERMINALS.md) says how each screen
reader was checked, or that it has not been.

## Your data on disk

| System  | Default data directory                          |
| ------- | ----------------------------------------------- |
| Linux   | `~/.local/share/silver-messenger`               |
| macOS   | `~/Library/Application Support/silver-messenger` |
| Windows | `%APPDATA%\silver-messenger\data`               |

Everything in it is encrypted at rest: under a passphrase if you set
one, otherwise under a key kept in this computer's key store (the
Credential Manager on Windows, the Keychain on macOS, the Secret Service
on Linux desktops), so a copied directory is useless elsewhere. Where
there is no key store (a server, a container) the files are plain and
the System pane says so at start.

Received files in `downloads/` are ordinary files, not encrypted at
rest, so other programs can open them, unless `/files encrypt on` keeps
them encrypted too; then `/open` decrypts a private copy for the
program that opens the file.

### Security keys

A security key can take the place of both (`--add-security-key`, on
Linux and Windows): any FIDO2 key with the `hmac-secret` extension, such
as a YubiKey, its PIN and a touch at every start, so that a stolen
computer does not open even with the key still in it. Enrolling the
first key sets a recovery passphrase, to write down and put away, which
opens the directory when no key can; a second key can be enrolled as a
spare.

On Linux the key's device node must be readable by you, which the udev
rule libfido2's packages install sees to. On Windows 11 Windows asks for
the PIN and the touch itself. On Windows 10, whose own API cannot do it,
`silver.exe` starts a copy of itself elevated, after a UAC prompt, which
does it in a window of its own and nothing else, since Windows 10 lets
only an elevated program reach the key.

### Other programs on your computer

The client keeps its keys out of core dumps, and out of reach of another
program running under your account as far as the platform allows: on
Linux the process cannot be traced or read, on Windows it carries an
access list that refuses being opened for reading, and on macOS neither
is available, so a debugger you started yourself can still attach.

None of that defends an unlocked client against a program running as
you, which no software on the same machine can. `/lock` and the idle
lock are what close it, by taking the client down and asking for the
passphrase again. `SILVER_NO_PROCESS_HARDENING=1` turns the process
hardening off if it gets in the way of a debugger or a tool you trust.
The threat model sets this out under "Program running as you".
