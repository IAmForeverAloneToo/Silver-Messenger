# Commands, keys and options

Everything the client takes, for looking one thing up. Inside the
client, `F1` (or `/help`) shows the same commands and keys, and `Tab`
completes them. A walk through the client is [GUIDE.md](GUIDE.md).

- [Commands](#commands): [contacts](#contacts), [requests and
  blocking](#requests-and-blocking), [messages](#messages),
  [files](#files), [groups](#groups), [devices](#devices),
  [your identity](#your-identity), [privacy and
  notifications](#privacy-and-notifications), [the
  screen](#the-screen), [the program](#the-program)
- [Keys and mouse](#keys-and-mouse)
- [Command-line options](#command-line-options): [connecting](#connecting),
  [identity and devices](#identity-and-devices), [protecting your
  data](#protecting-your-data), [backups and
  history](#backups-and-history), [display](#display),
  [updates](#updates), [less common](#less-common)

## Commands

Commands that act on "the selected" contact or message act on the open
chat, or on the message chosen with `Shift-Up` / `Shift-Down`.

### Contacts

| Command                              | Effect                                                          |
| ------------------------------------ | --------------------------------------------------------------- |
| `/add <user-id or link> [alias]`     | Add a contact by id or invite link                              |
| `/invite [copy]`                     | Show your invite link and a QR code; `copy` puts it on the clipboard |
| `/invite code [your name]`           | Show a short pairing code to read to someone                    |
| `/add code <code> [your name]`       | Type the pairing code someone shows you                         |
| `/pair yes\|add\|no\|cancel`         | After a code matched: add them verified, unmarked, nobody, or stop |
| `/whois [who]`                       | A person's id, alias, verification and how messages are protected |
| `/alias <name>`                      | Name the selected contact or group                              |
| `/verify`                            | Show the safety number to compare with the selected contact     |
| `/verify ok` / `/verify no`          | Mark the selected contact verified, or clear the mark           |
| `/refresh`                           | Fetch the selected contact's key again and report any change    |
| `/session`                           | Show how messages with the selected contact are protected      |
| `/log`                               | Where the relay's key log stands, and the selected contact in it |
| `/remove`                            | Forget the selected contact (the history file stays on disk)    |
| `/copy [id [who]\|link]`             | Copy the last message, your id or a contact's, or your invite link |
| `/me`                                | Show your own id and invite link                                |

### Requests and blocking

| Command                    | Effect                                                                 |
| -------------------------- | ---------------------------------------------------------------------- |
| `/accept [n or id]`        | Accept a contact request or group invitation; a typed reply accepts too |
| `/decline [n or id]`       | Not now: nothing is sent, and their next one waits without ringing    |
| `/requests`                | List the requests and invitations waiting, with their numbers         |
| `/block [n, alias or id]`  | Drop everything from that id from now on                              |
| `/unblock <id>`            | Undo a block (enough of the id will do)                               |
| `/blocked`                 | List blocked ids                                                       |

### Messages

| Command                              | Effect                                                          |
| ------------------------------------ | --------------------------------------------------------------- |
| `/reply <text>`                      | Answer the selected message (or the last one received), quoted  |
| `/react <emoji>` / `/react none`     | React to the selected message; `none` takes yours back          |
| `/edit <text>`                       | Replace the text of your selected message, within a day         |
| `/delete`                            | Delete your selected message for everyone, within a day         |
| `/delete me`                         | Remove any message from your devices only                       |
| `/timer <30s\|5m\|1h\|8h\|1d\|1w\|off>` | Messages here disappear that long after being sent or read   |
| `/search <text>`                     | Find messages in this chat, or in all of them from System       |
| `/history [n]`                       | In reader mode, read the last `n` lines with their times        |
| `/unread`                            | Say what waits unread in every chat                             |

In a group only admins may set `/timer`.

### Files

| Command                          | Effect                                                              |
| -------------------------------- | ------------------------------------------------------------------- |
| `/send [--original] <path>`      | Send a file up to 16 MiB (also `/file`, `/attach`)                  |
| `/get [all]`                     | Fetch the newest file waiting in this chat, or all of them          |
| `/open`                          | Open the last file received in this chat                            |
| `/files auto\|ask`               | Fetch this contact's files as they arrive, or wait for `/get`       |
| `/files encrypt on\|off`         | Keep received files encrypted (needs a protected directory)         |
| `/files decrypt`                 | Write a plain copy of the last file received                        |
| `/previews auto\|blocks\|kitty\|sixel\|text\|off` | How received files show in the chat                |

A JPEG or PNG loses its location and camera details unless sent with
`--original`. Double-clicking a file's line fetches or opens it.

### Groups

| Command                                         | Effect                                                    |
| ----------------------------------------------- | --------------------------------------------------------- |
| `/group new <name>`                             | Make a group; its pane opens after the contacts           |
| `/group add <contact>` / `remove <member>`      | Change the membership (admins)                            |
| `/group leave`                                  | Leave the group (anyone)                                  |
| `/group members` / `info`                       | List the members, or describe the group                   |
| `/group rename <name>`                          | Rename the group                                          |
| `/group admin add\|remove <member>`             | Appoint or remove an admin                                |
| `/group invite [copy]` / `link reset`           | Show or copy the group's invite link, or void it          |
| `/group join <link>`                            | Say who learns your id, then `/group join confirm`        |
| `/group rejoin`                                 | Ask the admins to re-add you after a missed change        |
| `/group forget`                                 | Drop a group you left or were removed from                |

### Devices

| Command                              | Effect                                                         |
| ------------------------------------ | -------------------------------------------------------------- |
| `/devices`                           | List your devices: names, when each was linked, which is this  |
| `/devices link <link> [days]`        | Say what that computer would get; then `/devices link confirm` |
| `/devices remove <n>`                | Revoke a device                                                |
| `/devices name <n> <name>`           | Rename a device                                                |
| `/devices join`                      | Add your devices to the groups they are not in yet             |
| `/devices leave confirm`             | On a linked device: be revoked, erase everything, and exit     |

`days` is how much history a linked device gets: 30 by default, 0 for
none. `link`, `remove`, `name` and `join` are done on the primary, the
computer the identity was made on.

### Your identity

| Command                     | Effect                                                                  |
| --------------------------- | ----------------------------------------------------------------------- |
| `/backup`                   | When the last backup was made, and the plan                             |
| `/backup setup <folder> [daily\|weekly]` | Show twelve recovery words once, then back up on its own   |
| `/backup now\|daily\|weekly\|off` | Write one now, or change how often                                |
| `/backup history on\|off`   | Back up the history with each contact, or not                           |
| `/backup forget`            | Drop the backup plan                                                    |
| `/rekey confirm`            | Replace your encryption key, keeping your identity                      |
| `/rotate confirm`           | Move to a new identity; contacts re-pin by themselves                   |
| `/revoke confirm`           | Retire your identity for good; contacts are told it is dead             |
| `/relay <ws-url>`           | Say what moving to another relay costs; `/relay confirm` writes it      |
| `/lock`                     | Forget the keys until the passphrase is typed again                     |

### Privacy and notifications

| Command                                    | Effect                                                       |
| ------------------------------------------ | ------------------------------------------------------------ |
| `/receipts on\|off`                        | Tell contacts when you have read their messages (default on) |
| `/cover on\|off`                           | Cover traffic with contacts who do the same (default off)    |
| `/notify all\|terminal\|desktop\|bell\|off` | Bell and desktop notification, bell only, or nothing        |
| `/mute [30m\|8h\|2d\|1w\|off]`             | Stop the open chat notifying; `/unmute` undoes it            |

An `@` mention still notifies in a muted group.

### The screen

| Command                              | Effect                                                         |
| ------------------------------------ | -------------------------------------------------------------- |
| `/go <name>`                         | Open the chat whose name or id starts with `name`              |
| `/sidebar <12-60>`                   | How many columns the chat list takes; remembered               |
| `/theme dark\|light\|mono\|contrast` | Colours for a dark or light background, none, or high contrast |
| `/marks ascii\|unicode\|auto`        | Draw the marks in ASCII if your terminal shows boxes           |
| `/reader on\|off`                    | Start in reader mode next time                                 |

`/go system` and `/go requests` open those panes.

### The program

| Command            | Effect                                                         |
| ------------------ | -------------------------------------------------------------- |
| `/update`          | Get the newest release ready; once it is, `/update` restarts into it |
| `/help`            | Show the help overlay (`F1` too)                               |
| `/quit`            | Exit                                                           |

## Keys and mouse

| Key                                      | Effect                                                   |
| ---------------------------------------- | -------------------------------------------------------- |
| `Tab` / `Shift-Tab`, `Alt-Up` / `Alt-Down` | Switch chats; a line typed and not sent stays with its chat |
| `Enter`                                  | Send                                                     |
| `Alt-Enter`                              | New line in a message                                    |
| `Up` / `Down`                            | Recall earlier lines                                     |
| `Tab` while typing                       | Complete commands, paths, aliases, group names, `@names` |
| `PgUp` / `PgDn`                          | Scroll                                                   |
| `Ctrl-Home` / `Ctrl-End`                 | Jump to the top or the bottom                            |
| `Shift-Up` / `Shift-Down`                | Select messages for `/reply`, `/react`, `/edit`, `/delete` |
| `Ctrl-C`                                 | Copy the selection; twice with nothing selected quits    |
| `Ctrl-V`, `Shift-Insert`, right click    | Paste from the system clipboard, line breaks kept        |
| `Esc`                                    | Clear the selection, then the input line                 |
| `F1`                                     | Open and close the help                                  |
| `Ctrl-Q`                                 | Quit                                                     |

With the mouse: click a chat, Requests or System in the list to open
it; the wheel scrolls; drag the scrollbar, or the line between the list
and the chat to resize the list. Drag in the chat to select text (double
click selects a word, triple click a whole message), double click a
received file's line to open it, and click a chat's title to copy that
person's id. Copies go to the system clipboard, or to the terminal's
clipboard through OSC 52 over SSH and in tmux.

## Command-line options

Options marked *remembered* are written to `config.json` in the data
directory and need giving only once. Most can also come from an
environment variable, named in the last column.

### Connecting

| Option                    | Effect                                                         | Environment     |
| ------------------------- | -------------------------------------------------------------- | --------------- |
| `--relay <URL>`           | The relay's WebSocket URL; remembered                          | `SILVER_RELAY`  |
| `--proxy <URL>`           | `http://host:port` (CONNECT) or `socks5://host:port`; remembered | `SILVER_PROXY` |
| `--tor` / `--no-tor`      | Use the built-in Tor, or stop; remembered                      |                 |
| `--tor-bridge <LINE>`     | A bridge for the built-in Tor; `none` forgets them; remembered |                 |
| `--tor-transport <PATH>`  | The pluggable transport program the bridges need; remembered   |                 |
| `--pin <PIN>`             | Pin the relay's TLS key (`sha256:<hex>`); remembered           | `SILVER_PIN`    |
| `--print-pin`             | Print the pin of the key the relay presents, and exit          |                 |
| `--ca-cert <PEM>`         | Extra trusted root certificates for `wss://`; remembered       | `SILVER_CA_CERT` |
| `--invite <TOKEN>`        | Invite token for a relay that registers invited identities only | `SILVER_INVITE` |

`--proxy` also falls back to `HTTPS_PROXY` and `ALL_PROXY`. How pins,
proxies and Tor work is in [NETWORK.md](NETWORK.md).

### Identity and devices

| Option                    | Effect                                                         | Environment          |
| ------------------------- | -------------------------------------------------------------- | -------------------- |
| `--data-dir <DIR>`        | Where keys, contacts and history live                          | `SILVER_DATA_DIR`    |
| `--print-id`              | Print your user id and exit                                    |                      |
| `--print-invite`          | Print your invite link and exit                                |                      |
| `--link`                  | Make this empty data directory a device of an identity you have | |
| `--device-name <N>`       | With `--link`: what your devices call this one (32 characters) | `SILVER_DEVICE_NAME` |
| `--account <ID>`          | With `--link`: the account to join, for runs nobody watches    | `SILVER_ACCOUNT`     |

### Protecting your data

| Option                          | Effect                                                          | Environment |
| ------------------------------- | --------------------------------------------------------------- | ----------- |
| `--set-passphrase`              | Encrypt under a passphrase, asked at every start                |             |
| `--remove-passphrase`           | Drop the passphrase; the key store takes over where there is one |            |
| `--no-keystore`                 | Keep the files unencrypted rather than under the key store      |             |
| `--add-security-key [NAME]`     | Unlock with a FIDO2 security key: its PIN and a touch           |             |
| `--remove-security-key <NAME>`  | Take off a key that was lost, stolen or retired                 |             |
| `--keep-passphrase`             | Keep `SILVER_PASSPHRASE` so locks re-open without asking        | `SILVER_KEEP_PASSPHRASE` |
| `--reset-rollback-protection`   | Restart the record of what the directory last wrote             |             |

`SILVER_PASSPHRASE` supplies the passphrase to scripts and tests; it is
used once and then forgotten, so `/lock` asks for it again unless
`--keep-passphrase` is given. Use `--reset-rollback-protection` only on a
directory that refuses to open because that record is damaged: it gives
up telling whether a file was replaced with an older copy before now.

### Backups and history

| Option                          | Effect                                                            |
| ------------------------------- | ----------------------------------------------------------------- |
| `--export-backup <F>`           | Write an encrypted backup to `F`, under a passphrase it asks for  |
| `--with-history`                | With `--export-backup`: include the history with every contact    |
| `--recovery-words`              | With `--export-backup`: seal it under twelve fresh recovery words |
| `--import-backup <F>`           | Restore from `F`, with its passphrase or recovery words           |
| `--force`                       | With `--import-backup`: replace an existing identity              |
| `--export-history <D>`          | Write every conversation to `D`, a file each; nothing overwritten |
| `--format text\|json`           | With `--export-history`: text lines or JSON lines                 |

`SILVER_BACKUP_PASSPHRASE` supplies the backup passphrase to scripts.
A backup holds the identity, contacts, block list, settings and the list
of groups.

### Display

| Option             | Effect                                                         | Environment       |
| ------------------ | -------------------------------------------------------------- | ----------------- |
| `--theme <NAME>`   | `dark` (default), `light`, `mono` or `contrast`               | `SILVER_THEME`    |
| `--ascii`          | Draw marks in ASCII (`v`, `vv`, `x`, `..`)                     | `SILVER_ASCII`    |
| `--reader`         | Reader mode for a screen reader, this once                     | `SILVER_READER`   |
| `--no-mouse`       | Leave the mouse to the terminal                                | `SILVER_NO_MOUSE` |

`NO_COLOR` means `mono`. The classic Windows console gets ASCII marks by
itself.

### Updates

| Option                       | Effect                                                       |
| ---------------------------- | ------------------------------------------------------------ |
| `silver update`              | Replace this binary with the newest release, after checking it |
| `silver update --check`      | Say what is available and change nothing                     |
| `silver update --rollback`   | Put back the binary the last update replaced                 |
| `silver update --to <VER>`   | Install a named version; going backwards also needs `--yes`  |
| `silver --check-release`     | The same as `silver update --check`                          |

What an update checks is in [INSTALL.md](INSTALL.md#updating).

### Less common

| Option                     | Effect                                                         | Environment                   |
| -------------------------- | -------------------------------------------------------------- | ----------------------------- |
| `--submit-authenticated`   | Send on the logged-in connection instead of the anonymous one  | `SILVER_SUBMIT_AUTHENTICATED` |
| `--require-anonymous`      | Send nothing to a relay that refuses anonymous submissions     | `SILVER_REQUIRE_ANONYMOUS`    |
| `--allow-unbound-login`    | Log in to a relay older than 0.6.0                             | `SILVER_ALLOW_UNBOUND_LOGIN`  |

`SILVER_LOG=debug silver` writes logs to `<data-dir>/silver.log` (0600,
not encrypted, rolled at 8 MiB with one earlier file kept). At debug it
records envelope ids, contact ids and the relay's errors, so turn it on
to debug and off after.
