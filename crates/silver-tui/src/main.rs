#![deny(unsafe_code)]
//! Silver Messenger terminal client.

mod app;
mod clipboard;
mod commands;
mod glyphs;
mod link;
mod logfile;
mod notify;
mod onboarding;
mod preview;
mod qr;
mod reader;
mod securitykey;
mod terminal;
mod theme;
mod ui;
mod update;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use std::io::IsTerminal;

use anyhow::{Context, bail};
use clap::Parser;
use silver_client::{
    Client, ConnectOptions, DEFAULT_RELAY_URL, InviteLink, Pin, Protection, Proxy, SessionStore,
    Store, Tor, VaultError, keystore,
};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

use crate::app::{AtRest, Exit};

/// End-to-end encrypted messaging in your terminal.
#[derive(Parser, Debug)]
#[command(name = "silver", version, about)]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,

    /// Relay WebSocket URL, e.g. ws://relay.example.org:7777/ws. Remembered
    /// for later runs.
    #[arg(long, env = "SILVER_RELAY")]
    relay: Option<String>,

    /// PEM file with extra trusted root certificates, for a wss:// relay
    /// behind a private CA. Remembered for later runs.
    #[arg(long, env = "SILVER_CA_CERT")]
    ca_cert: Option<PathBuf>,

    /// Proxy to reach the relay through: http://proxy.corp:3128 (HTTP
    /// CONNECT) or socks5://127.0.0.1:9050 (SOCKS5, e.g. Tor). Remembered.
    /// Defaults to $HTTPS_PROXY, else $ALL_PROXY. A proxy with a password
    /// is better given as SILVER_PROXY: a command line is visible to
    /// every user of the computer.
    #[arg(long, env = "SILVER_PROXY")]
    proxy: Option<String>,

    /// Reach the relay, and the releases page, through the built-in Tor
    /// client: no Tor to install, and a circuit of its own for each
    /// connection. Remembered until --no-tor. With it on nothing connects
    /// any other way, and a build without built-in Tor connects to
    /// nothing.
    #[arg(long, conflicts_with = "no_tor")]
    tor: bool,

    /// Stop using built-in Tor. Remembered.
    #[arg(long)]
    no_tor: bool,

    /// A bridge for built-in Tor, for a network that blocks Tor: a line as
    /// bridges.torproject.org hands them out. Give it once per bridge; the
    /// bridges given replace the remembered ones, and `--tor-bridge none`
    /// forgets them.
    #[arg(long = "tor-bridge", value_name = "LINE")]
    tor_bridges: Vec<String>,

    /// The pluggable transport program the bridges need, installed
    /// separately: lyrebird (obfs4), snowflake-client. Remembered;
    /// `--tor-transport none` forgets it.
    #[arg(long, value_name = "PATH")]
    tor_transport: Option<PathBuf>,

    /// Pin the relay's TLS public key (sha256:<hex>, as --print-pin shows
    /// it): a wss:// connection is refused unless the relay presents a
    /// pinned key. Remembered; give it again to add another.
    #[arg(long, env = "SILVER_PIN", value_name = "PIN")]
    pin: Option<String>,

    /// Connect to the relay once, print the pin of the key it presents and
    /// whether its certificate is trusted, then exit.
    #[arg(long)]
    print_pin: bool,

    /// Invite token, for relays that only register invited identities.
    /// Remembered for later runs. SILVER_INVITE keeps it out of the list
    /// of processes other users can read.
    #[arg(long, env = "SILVER_INVITE")]
    invite: Option<String>,

    /// Directory for keys, contacts and history (default: platform data dir).
    #[arg(long, env = "SILVER_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Print your user id and exit.
    #[arg(long)]
    print_id: bool,

    /// Print your invite link (`silver://add/<id>?relay=...`) and exit.
    #[arg(long)]
    print_invite: bool,

    /// Protect keys, contacts and history with a passphrase (asks for it),
    /// then exit. The passphrase is asked for at every start.
    #[arg(long)]
    set_passphrase: bool,

    /// Remove the passphrase, then exit. The files stay encrypted under a
    /// key in this computer's key store where there is one, and are stored
    /// unencrypted otherwise.
    #[arg(long)]
    remove_passphrase: bool,

    /// Enroll a FIDO2 security key (a YubiKey, say) to unlock keys,
    /// contacts and history: its PIN and a touch at every start. The first
    /// asks for a recovery passphrase too. Then exit.
    #[arg(long, value_name = "NAME", num_args = 0..=1, default_missing_value = "")]
    add_security_key: Option<String>,

    /// Remove the security key enrolled as NAME (lost, stolen or retired),
    /// moving the directory to a fresh key, then exit.
    #[arg(long, value_name = "NAME")]
    remove_security_key: Option<String>,

    /// Keep keys, contacts and history as plain files rather than encrypting
    /// them with a key from this computer's key store. Remembered; a
    /// passphrase still works.
    #[arg(long)]
    no_keystore: bool,

    /// Start the record of what this data directory last wrote again, from
    /// what is on disk. Only for a directory that refuses to open because
    /// that record is damaged: it gives up being able to tell whether any
    /// file was replaced with an older copy of itself before now.
    #[arg(long)]
    reset_rollback_protection: bool,

    /// Write an encrypted backup of your identity and contacts to this file
    /// (asks for a passphrase for the file), then exit.
    #[arg(long, value_name = "FILE")]
    export_backup: Option<PathBuf>,

    /// With --export-backup: put the history with every contact in the
    /// backup too, so a restore brings the chats back (groups are not in a
    /// backup, so neither is their history).
    #[arg(long, requires = "export_backup")]
    with_history: bool,

    /// With --export-backup: seal the backup under twelve recovery words
    /// drawn for you and printed once, instead of a passphrase you choose.
    /// Nobody can guess them; write them down.
    #[arg(long, requires = "export_backup")]
    recovery_words: bool,

    /// Restore identity and contacts from a backup file into the data
    /// directory, then exit. Refuses to replace an existing identity unless
    /// --force is given.
    #[arg(long, value_name = "FILE")]
    import_backup: Option<PathBuf>,

    /// With --import-backup: replace the identity already in the data
    /// directory.
    #[arg(long)]
    force: bool,

    /// Write every conversation into this directory (outside the data
    /// directory), one file per contact or group, then exit. Deleted and
    /// expired messages are not there. Nothing is overwritten.
    #[arg(long, value_name = "DIR")]
    export_history: Option<PathBuf>,

    /// With --export-history: text (one line per message) or json (one
    /// JSON object per message, every field of it).
    #[arg(long, value_name = "FORMAT", default_value = "text")]
    format: String,

    /// Make this data directory a device of an identity you already have
    /// on another computer: register with the relay, print a link and a
    /// QR code for that computer to take in with /devices link, wait for
    /// it, and exit. Needs an empty data directory (--data-dir).
    #[arg(long)]
    link: bool,

    /// With --link: what to call this device, for your own devices' eyes
    /// (up to 32 characters). The primary may name it instead.
    #[arg(long, value_name = "NAME", env = "SILVER_DEVICE_NAME")]
    device_name: Option<String>,

    /// With --link: the id of the account this device is to join. The
    /// link carries no account, so an answer from any other is ignored
    /// rather than put to whoever is at the terminal. For a run nobody is
    /// sitting at; without it the device shows the account that answered
    /// and asks.
    #[arg(long, value_name = "ID", env = "SILVER_ACCOUNT")]
    account: Option<silver_protocol::UserId>,

    /// Ask the releases page once whether a newer version exists, print
    /// the answer, and exit. Never happens by itself: the request shows
    /// GitHub this computer's address. It goes through the proxy and the
    /// extra roots this data directory remembers, as the relay connection
    /// does, unless --proxy is given here; a protected directory asks for
    /// its passphrase so that they can be read. The same as
    /// `silver update --check`.
    #[arg(long)]
    check_release: bool,

    /// Keep the passphrase from SILVER_PASSPHRASE in memory, so that
    /// /lock and the idle lock re-open the directory without asking. For
    /// runs nobody is sitting at; without it the passphrase is used once
    /// and dropped, and a lock asks for it again as it does for a typed
    /// one.
    #[arg(long, env = "SILVER_KEEP_PASSPHRASE")]
    keep_passphrase: bool,

    /// Submit messages on the authenticated relay connection even when the
    /// relay offers a separate anonymous one (which hides the sender from
    /// the relay). Useful behind networks that allow one connection only.
    #[arg(long, env = "SILVER_SUBMIT_AUTHENTICATED")]
    submit_authenticated: bool,

    /// Send nothing at all to a relay that will not take anonymous
    /// submissions. Without this the client falls back to the
    /// authenticated connection, which tells the relay which identity
    /// sent every message; with it, such a relay is disconnected from and
    /// the reason said. Not with --submit-authenticated, which asks for
    /// the opposite.
    #[arg(
        long,
        env = "SILVER_REQUIRE_ANONYMOUS",
        conflicts_with = "submit_authenticated"
    )]
    require_anonymous: bool,

    /// Log in to a relay older than 0.6.0, which asks for a login that
    /// signs the challenge without the relay's name. Such a signature is
    /// worth the same at every relay, so a hostile relay in the middle can
    /// pass another relay's challenge on and log in there as you.
    #[arg(long, env = "SILVER_ALLOW_UNBOUND_LOGIN")]
    allow_unbound_login: bool,

    /// Leave the mouse to the terminal (no wheel scrolling in the chat, but
    /// text can be selected without holding Shift).
    #[arg(long, env = "SILVER_NO_MOUSE")]
    no_mouse: bool,

    /// Reader mode, for a screen reader: one line per event at the bottom
    /// of the terminal, no box drawing, no colours, no alternate screen,
    /// no mouse; the same commands and keys. /reader on makes it the
    /// default.
    #[arg(long, env = "SILVER_READER")]
    reader: bool,

    /// Draw marks in ASCII (v, vv, x, ..) for terminals whose fonts lack
    /// the Unicode ones, such as the classic Windows console. Chosen by
    /// itself where the terminal is known; /marks changes it for good.
    #[arg(long, env = "SILVER_ASCII")]
    ascii: bool,

    /// Colours: dark (default), light for a light background, mono for
    /// none at all (NO_COLOR does the same), or contrast for bright bold
    /// text on black. /theme changes it for good.
    #[arg(long, env = "SILVER_THEME", value_name = "NAME")]
    theme: Option<String>,
}

/// Passphrases handed over in the environment (scripts, tests), taken out
/// of it before anything else runs so that no child process (the file
/// opener, say) and no other reader of the environment sees them.
///
/// The passphrase is used once and then dropped, so `/lock` and the idle
/// lock ask for it as they would for a typed one: a lock that re-opens
/// itself from a copy the program is still holding locks nothing.
/// `--keep-passphrase` says to hold on to it, for a run nobody is sitting
/// at. On Linux the original environment block stays readable through
/// `/proc/<pid>/environ` whatever this does; the non-dumpable flag keeps
/// other users out of it, and root was never kept out.
struct EnvSecrets {
    passphrase: Option<Zeroizing<String>>,
    backup_passphrase: Option<Zeroizing<String>>,
    /// Keep [`Self::passphrase`] after the first unlock.
    keep: bool,
}

/// What `silver` can be asked to do besides open the interface.
#[derive(clap::Subcommand, Debug, Clone)]
enum Command {
    /// Replace this binary with the newest release.
    ///
    /// Downloads the client for this platform, checks it against the
    /// checksum the releases page gives, against SHA256SUMS, and against
    /// the project's signature, makes the downloaded file report the
    /// version expected of it, and only then renames it over this one.
    /// The binary it replaces is kept beside it for --rollback.
    ///
    /// The request goes through the proxy and extra roots this data
    /// directory remembers, as the relay connection does.
    Update {
        /// Say what is available and change nothing.
        #[arg(long)]
        check: bool,

        /// Put back the binary the last update replaced.
        #[arg(long, conflicts_with_all = ["check", "to"])]
        rollback: bool,

        /// Install this version rather than the newest. Going backwards
        /// needs this, and an older client may not read what a newer one
        /// has written in the data directory.
        #[arg(long, value_name = "VERSION")]
        to: Option<String>,

        /// Do it without asking.
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

impl EnvSecrets {
    #[allow(unsafe_code)]
    fn take() -> Self {
        let passphrase = std::env::var("SILVER_PASSPHRASE").ok().map(Zeroizing::new);
        let backup_passphrase = std::env::var("SILVER_BACKUP_PASSPHRASE")
            .ok()
            .map(Zeroizing::new);
        // SAFETY: this runs first thing in `main`, before the runtime and
        // therefore before any other thread exists, so nothing can be
        // reading the environment while it changes.
        unsafe {
            std::env::remove_var("SILVER_PASSPHRASE");
            std::env::remove_var("SILVER_BACKUP_PASSPHRASE");
        }
        Self {
            passphrase,
            backup_passphrase,
            keep: false,
        }
    }

    /// The environment passphrase, spent unless the run asked to keep it.
    fn spend(&mut self) -> Option<Zeroizing<String>> {
        if self.keep {
            self.passphrase.clone()
        } else {
            self.passphrase.take()
        }
    }
}

fn main() -> anyhow::Result<()> {
    // DLLs from System32 only, before anything loads one: a DLL dropped
    // beside this program, in a folder its user can write to, is never
    // picked up in its place (docs/design/security-key.md, section 10).
    let _ = silver_key::harden_dll_search();
    // Windows 10: this same program, started elevated by itself to reach a
    // security key (docs/design/security-key.md, section 5). Decided
    // before anything else runs, and nothing else runs in that mode.
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new(securitykey::HELPER_FLAG))
    {
        securitykey::helper_main();
    }
    // What an update left beside this binary: the old one Windows could
    // not remove while it ran.
    silver_client::update::install::tidy_after_update();
    let secrets = EnvSecrets::take();
    harden_process();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    // What goes wrong is printed here rather than by the runtime's own
    // `Error: …`, which writes the chain as it is. Parts of it can be the
    // relay's words (an error frame during `--link`, a refused
    // registration) or a certificate's names, and this is a plain
    // terminal: nothing in them may act on it.
    runtime
        .block_on(run(secrets))
        .map_err(|e| anyhow::anyhow!(silver_client::files::safe_text(&format!("{e:?}"))))
}

/// Keep the keys in memory out of core dumps and away from other
/// processes of the same user: no core file, on Linux no ptrace, and on
/// Windows a process nobody may open for reading.
///
/// What each platform can manage differs, and the threat model says so
/// rather than promising one thing everywhere. None of it helps against
/// a process that is already attached, or against root or an
/// administrator; it raises the cost of reading the keys out of a
/// running, unlocked client, which is a documented limit and not a
/// promise this program can keep.
fn harden_process() {
    if std::env::var_os("SILVER_NO_PROCESS_HARDENING").is_some() {
        return;
    }
    #[cfg(unix)]
    {
        let _ = rlimit::setrlimit(rlimit::Resource::CORE, 0, 0);
    }
    #[cfg(target_os = "linux")]
    {
        let _ = nix::sys::prctl::set_dumpable(false);
    }
    #[cfg(windows)]
    {
        // Windows has no non-dumpable flag: until 0.16.0 an ordinary
        // process of the same user could open this one with
        // PROCESS_VM_READ and read the keys straight out of memory, no
        // debugger and no administrator token needed. The process object
        // gets a DACL that allows only what a process must leave open --
        // asking its identity, ending it, waiting on it -- so that call
        // is turned away. It is cost, not prevention: the owner of a
        // process may rewrite its DACL, so an attacker who knows to do
        // that first is back where they were.
        let _ = secmem_proc::components::set_default_dacl_winapi();
    }
}

async fn run(secrets: EnvSecrets) -> anyhow::Result<()> {
    let args = Args::parse();
    let mut secrets = secrets;
    secrets.keep = args.keep_passphrase;

    if args.data_dir.is_none() {
        Store::migrate_legacy_dir();
    }
    let data_dir = args
        .data_dir
        .clone()
        .or_else(Store::default_dir)
        .context("could not determine a data directory; pass --data-dir")?;
    // The `.old` copy updates up to 0.22.0 kept beside the program goes
    // into the data directory, where the previous version is kept now.
    silver_client::update::install::adopt_legacy_backup(&data_dir);

    if let Some(Command::Update {
        check,
        rollback,
        to,
        yes,
    }) = args.command.clone()
    {
        return update::run(&args, &data_dir, &mut secrets, check, rollback, to, yes).await;
    }
    if args.check_release {
        return check_release(&args, &data_dir, &mut secrets).await;
    }
    let mut store = Store::open(&data_dir)?;
    open_protected(&mut store, &mut secrets)?;
    if let Some(name) = &args.add_security_key {
        return securitykey::add(&mut store, &mut secrets, Some(name.as_str()));
    }
    if let Some(name) = &args.remove_security_key {
        return securitykey::remove(&mut store, &mut secrets, name);
    }
    if args.set_passphrase && store.protection() == Protection::SecurityKey {
        return securitykey::change_recovery(&mut store, &mut secrets);
    }
    if args.set_passphrase {
        if store.has_passphrase() {
            bail!("a passphrase is already set; run --remove-passphrase first to change it");
        }
        let passphrase = new_passphrase(&mut secrets, "passphrase")?;
        store.set_passphrase(&passphrase)?;
        println!(
            "Keys, contacts and history in {} are now encrypted under your passphrase.",
            data_dir.display()
        );
        return Ok(());
    }
    if args.remove_passphrase {
        if !store.has_passphrase() {
            bail!("no passphrase is set");
        }
        match store.remove_passphrase()? {
            Protection::Keystore => println!(
                "Passphrase removed; files in {} stay encrypted under a key in this computer's key store.",
                data_dir.display()
            ),
            _ => println!(
                "Passphrase removed; files in {} are stored unencrypted again.",
                data_dir.display()
            ),
        }
        return Ok(());
    }

    if args.reset_rollback_protection {
        store.reset_rollback_protection()?;
        println!(
            "The record of what {} last wrote was started again from the files that are there \
             now. Whether any of them was replaced with an older copy of itself before this \
             moment can no longer be told; from here on it can.",
            data_dir.display()
        );
        return Ok(());
    }

    if let Some(path) = args.import_backup {
        let passphrase = backup_passphrase(&secrets, "Backup passphrase or recovery words: ")?;
        let payload = silver_client::read_backup(&path, &passphrase)?;
        let user_id = silver_protocol::Identity::from_secrets(&payload.identity).user_id();
        let groups = payload.groups.clone();
        let lines = silver_client::import_backup(&store, payload, args.force)?;
        println!("Restored identity {user_id} into {}.", data_dir.display());
        if lines > 0 {
            println!("{lines} line(s) of history came back with it.");
        }
        for line in restore_notes(&groups, &store.load_contacts()?) {
            println!("{line}");
        }
        return Ok(());
    }

    if let Some(dir) = args.export_history {
        let format = silver_client::export::Format::parse(&args.format)
            .with_context(|| format!("--format {} is neither text nor json", args.format))?;
        let written =
            silver_client::export::export_history(&store, &dir, format, silver_protocol::now_ms())?;
        println!(
            "Wrote {} conversation(s) to {}.",
            written.len(),
            dir.display()
        );
        for path in &written {
            println!("  {}", path.display());
        }
        return Ok(());
    }

    // A new directory at a terminal: the onboarding asks everything a new
    // installation needs before anything is written (src/onboarding.rs).
    // A script, an explicit --link, or a flag that prints and exits gets
    // the start it always had.
    let scripted = secrets.passphrase.is_some()
        || args.link
        || args.print_id
        || args.print_invite
        || args.export_backup.is_some();
    let onboarded = if onboarding::wanted(&store, scripted) {
        let config = store.load_config()?;
        let ctx = onboarding::Context {
            relay: args
                .relay
                .clone()
                .or_else(|| config.relay_url.clone())
                .unwrap_or_else(|| DEFAULT_RELAY_URL.to_owned()),
            keystore: !args.no_keystore && config.os_keystore && keystore::available(),
            security_key: silver_key::supported(),
            theme: theme::choose(
                args.theme.as_deref(),
                &config.theme,
                std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
            ),
        };
        match onboarding::run(&mut store, &ctx, args.reader)? {
            Some(outcome) => Some(outcome),
            None => {
                println!("Nothing was set up; the next start asks again.");
                return Ok(());
            }
        }
    } else {
        None
    };
    let (mut identity, mut created) = store.load_or_create_identity()?;
    // A previous encryption key past its grace is erased on the way in
    // (`docs/design/dh-rotation.md` section 5).
    if identity.expire_previous_dh(silver_protocol::now_ms()) {
        store.save_identity(&identity)?;
    }
    // A first run may be a second computer: offer to link it rather than
    // start an identity of its own.
    let onboarded_link = onboarded.as_ref().and_then(|o| o.link.clone());
    let mut restore_notes = onboarded
        .as_ref()
        .map(|o| o.notes.clone())
        .unwrap_or_default();
    let link = args.link
        || onboarded_link.is_some()
        || (created && onboarded.is_none() && offer_link(&secrets)?);
    if created && onboarded.is_none() {
        // The key store is offered only where the start below would use it.
        let keystore = !args.no_keystore && store.load_config()?.os_keystore;
        offer_passphrase(&mut store, &secrets, keystore)?;
    }
    if let Some(path) = args.export_backup {
        let passphrase = match &secrets.backup_passphrase {
            _ if args.recovery_words => {
                let words = silver_client::new_recovery_words();
                println!(
                    "Your recovery words. Write them down and keep them apart from this computer; they open this backup and are not shown again:"
                );
                println!();
                println!("    {}", words.as_str());
                println!();
                words
            }
            Some(p) => p.clone(),
            None => {
                println!(
                    "Choose a passphrase for the backup file; it is needed to restore it. (--recovery-words draws twelve words for you instead, which nobody can guess.)"
                );
                new_passphrase(
                    &mut EnvSecrets {
                        passphrase: None,
                        backup_passphrase: None,
                        keep: false,
                    },
                    "passphrase",
                )?
            }
        };
        let lines = silver_client::export_backup(&store, &path, &passphrase, args.with_history)?;
        let mut config = store.load_config()?;
        config.last_backup_ms = Some(silver_protocol::now_ms());
        config.last_backup_path = Some(std::path::absolute(&path).unwrap_or_else(|_| path.clone()));
        store.save_config(&config)?;
        println!(
            "Backup of identity {} and {} contact(s){} written to {}.",
            identity.user_id(),
            store.load_contacts()?.len(),
            if args.with_history {
                format!(", with {lines} line(s) of history,")
            } else {
                String::new()
            },
            path.display()
        );
        return Ok(());
    }
    if args.print_id {
        println!("{}", identity.user_id());
        return Ok(());
    }

    let mut config = store.load_config()?;
    if args.print_invite {
        let relay = args.relay.clone().or_else(|| config.relay_url.clone());
        println!("{}", InviteLink::new(identity.user_id(), relay));
        return Ok(());
    }
    if args.relay.is_some()
        || args.ca_cert.is_some()
        || args.proxy.is_some()
        || args.tor
        || args.no_tor
        || !args.tor_bridges.is_empty()
        || args.tor_transport.is_some()
        || args.pin.is_some()
        || args.invite.is_some()
        || args.no_keystore
    {
        // What the onboarding just asked for stands; the flag was its
        // starting point.
        if let Some(relay) = args.relay.filter(|_| onboarded.is_none()) {
            refuse_downgrade(&config, &relay)?;
            config.relay_url = Some(relay);
        }
        if let Some(ca_cert) = args.ca_cert {
            config.ca_cert = Some(ca_cert);
        }
        if args.no_tor {
            config.tor = false;
        }
        if args.tor {
            // Tor is the route now; a proxy kept alongside would be a
            // second one.
            config.tor = true;
            config.proxy = None;
        }
        if let Some(proxy) = args.proxy {
            // Never a way round Tor: SILVER_PROXY in a shell profile must
            // not quietly turn it off.
            if config.tor {
                bail!(
                    "built-in Tor is on, so no proxy is used: turn Tor off first (--no-tor) \
                     to reach the relay through {}",
                    Proxy::parse(&proxy).map(|p| p.host).unwrap_or_default()
                );
            }
            Proxy::parse(&proxy)?;
            config.proxy = Some(proxy);
        }
        if !args.tor_bridges.is_empty() {
            config.tor_settings.bridges = if args.tor_bridges.iter().any(|b| b == "none") {
                Vec::new()
            } else {
                args.tor_bridges.clone()
            };
        }
        if let Some(path) = args.tor_transport {
            config.tor_settings.transport = (path.as_os_str() != "none").then_some(path);
        }
        config.tor_settings.validate()?;
        if let Some(pin) = args.pin {
            let pin = Pin::parse(&pin)?.to_hex();
            if !config.relay_pins.contains(&pin) {
                config.relay_pins.push(pin);
            }
        }
        if let Some(invite) = args.invite {
            config.invite_token = Some(invite);
        }
        if args.no_keystore {
            config.os_keystore = false;
        }
        store.save_config(&config)?;
    }
    if args.no_keystore && store.protection() == Protection::Keystore {
        store.remove_protection()?;
        println!(
            "Files in {} are stored unencrypted again (--no-keystore).",
            data_dir.display()
        );
    }
    // Protected at rest by default: with no passphrase, the data key goes
    // into this computer's key store.
    let at_rest = match store.protection() {
        Protection::Passphrase => AtRest::Passphrase,
        Protection::SecurityKey => AtRest::SecurityKey,
        Protection::Keystore => AtRest::Keystore,
        Protection::None if !config.os_keystore => {
            AtRest::Plain("os_keystore is off in config.json".into())
        }
        Protection::None if keystore::available() => match store.protect_with_keystore() {
            Ok(()) => AtRest::Keystore,
            Err(e) => AtRest::Plain(format!("the key store could not be used ({e:#})")),
        },
        Protection::None => AtRest::Plain(
            "this computer has no key store the client can use (on Linux that is a Secret \
             Service such as GNOME Keyring or KWallet)"
                .into(),
        ),
    };
    let send_epoch = store.ensure_send_epoch(&mut config)?;
    let relay_url = config
        .relay_url
        .clone()
        .unwrap_or_else(|| DEFAULT_RELAY_URL.to_owned());
    // The config file may have been edited by hand; the rule holds anyway.
    refuse_downgrade(&config, &relay_url)?;
    let pins = config
        .relay_pins
        .iter()
        .map(|p| Pin::parse(p))
        .collect::<anyhow::Result<Vec<_>>>()
        .context("relay_pins in config.json")?;
    // One route for everything this run connects to. With built-in Tor
    // on, neither the remembered proxy nor the environment's is used.
    let (proxy, tor) = if config.tor {
        let tor = Tor::start(
            &silver_client::tor::state_dir(&data_dir),
            &config.tor_settings,
        )
        .context("starting built-in Tor")?;
        (None, Some(tor))
    } else {
        (config.proxy.clone().or_else(Proxy::url_from_env), None)
    };

    if args.print_pin {
        let options = ConnectOptions {
            extra_ca_certs: config.ca_cert.iter().cloned().collect(),
            proxy,
            tor,
            ..Default::default()
        };
        let observed = silver_client::observe_relay(&relay_url, &options).await?;
        println!("{relay_url} presents the key {}", observed.pins[0]);
        match &observed.trusted {
            Ok(()) => println!("Its certificate is trusted by this computer."),
            // The reason can quote the names the certificate presents,
            // which whoever runs the relay chose.
            Err(e) => println!(
                "Its certificate is NOT trusted by this computer: {}",
                silver_client::files::one_line(&e.to_string())
            ),
        }
        for pin in &observed.pins[1..] {
            println!("(Also in its chain, and not a key to pin: {pin})");
        }
        println!(
            "This is what answered right now; compare it with the pin the relay's operator \
             published before trusting it. To pin it: silver --pin {}",
            observed.pins[0]
        );
        return Ok(());
    }

    // The terminal belongs to the UI, so logs go to a file, and only on
    // request; the file is the user's alone.
    if let Ok(filter) = std::env::var("SILVER_LOG") {
        // Bounded: see `logfile`. Left at `debug` this is both a file
        // that fills the disk and a growing record of who this person
        // talks to.
        let file = logfile::CappedLog::open(&data_dir.join(silver_client::LOG_FILE))?;
        tracing_subscriber::fmt()
            .with_env_filter(EnvFilter::new(filter))
            .with_writer(file)
            .with_ansi(false)
            .init();
    }

    let marks = if args.ascii {
        glyphs::Marks::Ascii
    } else {
        glyphs::Marks::parse(&config.marks).unwrap_or(glyphs::Marks::Auto)
    };
    let theme = theme::choose(
        args.theme.as_deref(),
        &config.theme,
        std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()),
    );

    // Everything the connection needs from the data directory and the
    // settings; made afresh after a lock, since a lock drops it all.
    let connect_options = |store: &Store, identity: &silver_protocol::Identity| {
        anyhow::Ok(ConnectOptions {
            extra_ca_certs: config.ca_cert.iter().cloned().collect(),
            proxy: proxy.clone(),
            tor: tor.clone(),
            pins: pins.clone(),
            outbox_store: Some(store.clone()),
            invite_token: config.invite_token.clone(),
            sessions: Some(
                SessionStore::load(store, identity.user_id())
                    .context("loading sessions and prekeys")?
                    .shared(),
            ),
            submit_authenticated: args.submit_authenticated,
            require_anonymous: args.require_anonymous,
            allow_unbound_login: args.allow_unbound_login,
            groups: true,
            transparency: Some(
                silver_client::LogStore::load(store)
                    .context("loading the relay's key log")?
                    .shared(),
            ),
            devices: Some(
                silver_client::DeviceState::load(store, identity)
                    .context("loading the device list")?
                    .shared(),
            ),
            // Set by the caller, which shares it with the front end.
            contact_keys: None,
            addresses: Some(
                silver_client::AddressBook::load(store)
                    .context("loading the mailbox addresses")?
                    .shared(),
            ),
        })
    };

    if link {
        let options = connect_options(&store, &identity)?;
        return link::run(
            store,
            identity,
            relay_url,
            options,
            onboarded_link.flatten().or(args.device_name),
            args.account,
        )
        .await;
    }

    // The once-a-day release check, when it is turned on. Off by
    // default: see Config::update_check for why. It happens here, before
    // the terminal is entered, so a slow answer delays a start rather
    // than appearing over a conversation -- and it is capped short,
    // because nobody turned this on to wait for it.
    let mut newer_release = if config.update_check {
        // The way the relay connection goes, which the flags of this run
        // have already settled.
        let options = ConnectOptions {
            extra_ca_certs: config.ca_cert.iter().cloned().collect(),
            proxy: proxy.clone(),
            tor: tor.clone(),
            ..Default::default()
        };
        let today = jiff::ZonedDateTime::now().strftime("%Y-%m-%d").to_string();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            update::daily_check(&store, &options, &today),
        )
        .await
        .ok()
        .flatten()
    } else {
        None
    };

    // Reader mode for this run, or from the config for good.
    let reader = args.reader || config.reader;
    // A panic leaves the terminal as it was, then prints.
    terminal::install_panic_hook();

    // The client runs until it quits or locks; a lock drops everything that
    // holds keys and starts over from the passphrase.
    loop {
        let mut options = connect_options(&store, &identity)?;
        // The receive path shares this with the front end so it can tell a
        // contact's pinned key from a key it has not seen
        // (`docs/design/dh-rotation.md` section 4.2).
        options.contact_keys = Some(std::sync::Arc::new(std::sync::Mutex::new(
            std::collections::HashMap::new(),
        )));
        let (client, events) = Client::spawn(relay_url.clone(), Arc::new(identity), options)?;
        let mut app = app::App::new(
            store,
            client,
            relay_url.clone(),
            created,
            send_epoch,
            glyphs::Glyphs::for_marks(marks),
            theme::Theme::named(theme),
            at_rest.clone(),
        )?;
        app.tor = tor.clone();
        if let Some(release) = newer_release.take() {
            app.offer_update(release);
        }
        app.note_restore(std::mem::take(&mut restore_notes));

        // Debug builds only: a panic on request, for the terminal test.
        #[cfg(debug_assertions)]
        if let Some(ms) = std::env::var("SILVER_DEBUG_PANIC_AFTER_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
        {
            app.debug_panic_after(std::time::Duration::from_millis(ms));
        }

        let surface = if reader {
            app.enable_reader();
            terminal::enter_reader()?;
            app::Surface::Reader(reader::Reader::new())
        } else {
            app::Surface::Screen(terminal::enter_full(!args.no_mouse)?)
        };
        let result = app.run(surface, events).await;
        terminal::leave();
        match result? {
            Exit::Quit => return Ok(()),
            Exit::Restart(staged) => {
                // Everything that held keys is gone with `app`; the new
                // version asks for the unlock as after /lock.
                let exe = silver_client::update::install::running_binary()?;
                update::apply(&staged, &data_dir).context("installing the update")?;
                println!(
                    "Silver Messenger {} is in place; starting it.",
                    staged.version
                );
                update::relaunch(&exe)?;
                return Ok(());
            }
            Exit::Wiped(word) => {
                println!("{word}");
                return Ok(());
            }
            Exit::Lock => {
                // `app` is gone, and with it the client, the identity, the
                // sessions and the data key.
                println!("Locked. Unlock it again to carry on; Ctrl-C quits.");
                store = Store::open(&data_dir)?;
                open_protected(&mut store, &mut secrets)?;
                identity = store.load_or_create_identity()?.0;
                created = false;
            }
        }
    }
}

/// How a request to the releases page is made: the way the relay
/// connection is made, the remembered proxy included.
///
/// Reaching the release host directly from a machine whose relay traffic
/// is routed through Tor would say plainly, to the host and to anyone on
/// the path, that this address runs Silver Messenger -- which is the one
/// thing the proxy is there to prevent. When the settings name a proxy
/// and the directory cannot be read to find out (it is locked), the
/// request is refused rather than made in the clear.
///
/// Built-in Tor, remembered or asked for with --tor, starts here for the
/// one request and is the only way it goes.
pub(crate) fn release_options(
    args: &Args,
    data_dir: &Path,
    secrets: &mut EnvSecrets,
) -> anyhow::Result<ConnectOptions> {
    let (proxy, ca_cert) = (args.proxy.clone(), args.ca_cert.clone());
    // Reading the settings means opening the data directory, so a
    // protected one asks for its passphrase here as it would anywhere
    // else; --proxy on the command line answers the question without it.
    let (stored_proxy, stored_ca, stored_tor) = if proxy.is_some() && !args.tor {
        (None, None, None)
    } else {
        let mut store = Store::open(data_dir)?;
        open_protected(&mut store, secrets).context(
            "the proxy this data directory remembers cannot be read while it is locked; \
             unlock it, or pass --proxy",
        )?;
        let config = store.load_config()?;
        let tor = (args.tor || (config.tor && !args.no_tor)).then_some(config.tor_settings);
        (config.proxy, config.ca_cert, tor)
    };
    let extra_ca_certs = ca_cert.into_iter().chain(stored_ca).collect();
    if let Some(settings) = stored_tor {
        if proxy.is_some() {
            bail!("built-in Tor is on, so no proxy is used: turn Tor off first (--no-tor)");
        }
        let tor = Tor::start(&silver_client::tor::state_dir(data_dir), &settings)
            .context("starting built-in Tor")?;
        return Ok(ConnectOptions {
            extra_ca_certs,
            tor: Some(tor),
            ..Default::default()
        });
    }
    Ok(ConnectOptions {
        extra_ca_certs,
        proxy: proxy.or(stored_proxy).or_else(Proxy::url_from_env),
        ..Default::default()
    })
}

/// `--check-release`: one request to the releases page, then a line.
///
/// It goes the way the relay connection goes, the remembered proxy
/// included. Reaching GitHub directly from a machine whose relay traffic
/// is routed through Tor would say plainly, to GitHub and to anyone on
/// the path, that this address runs Silver Messenger — which is the one
/// thing the proxy is there to prevent. When the settings name a proxy
/// and the directory cannot be read to find out (it is locked), the
/// check is refused rather than made in the clear.
async fn check_release(
    args: &Args,
    data_dir: &Path,
    secrets: &mut EnvSecrets,
) -> anyhow::Result<()> {
    use silver_client::update::{RELEASES_API, compare, latest_release};
    use std::cmp::Ordering;

    let options = release_options(args, data_dir, secrets)?;
    let current = env!("CARGO_PKG_VERSION");
    let release = latest_release(RELEASES_API, &options)
        .await
        .context("asking the releases page")?;
    // The release's name and address are the releases page's words,
    // printed to a plain terminal.
    let shown = silver_client::files::one_line;
    match compare(release.version(), current) {
        Some(Ordering::Greater) => println!(
            "Silver Messenger {} is available; this is {current}.\n{}",
            shown(release.version()),
            shown(&release.url)
        ),
        Some(Ordering::Equal) => println!("Silver Messenger {current} is the newest release."),
        Some(Ordering::Less) => println!(
            "This is Silver Messenger {current}; the newest release is {}.",
            shown(release.version())
        ),
        None => println!(
            "The newest release is called {}; this is {current}.\n{}",
            shown(&release.tag),
            shown(&release.url)
        ),
    }
    Ok(())
}

/// A relay once reached over `wss://` is not talked to over `ws://`.
fn refuse_downgrade(config: &silver_client::Config, url: &str) -> anyhow::Result<()> {
    match config.downgrade(url) {
        Some(host) => bail!(
            "{host} was reached over wss:// before; refusing to talk to it over plain ws://. \
             Use a wss:// URL, or remove the host from secure_hosts in config.json if the \
             relay really stopped offering TLS."
        ),
        None => Ok(()),
    }
}

/// Unlock the directory by whatever protects it.
fn open_protected(store: &mut Store, secrets: &mut EnvSecrets) -> anyhow::Result<()> {
    match store.protection() {
        Protection::None => Ok(()),
        Protection::Keystore => store.unlock_with_keystore(),
        Protection::Passphrase => unlock(store, secrets),
        Protection::SecurityKey => securitykey::unlock(store, secrets),
    }
}

/// What to say after a restore: the old installation, and the groups,
/// which a backup names but cannot bring back.
pub(crate) fn restore_notes(
    groups: &[silver_client::BackedUpGroup],
    contacts: &[silver_client::Contact],
) -> Vec<String> {
    let mut lines = vec![
        "If the installation this backup came from still runs, stop it and erase it: two copies of one identity split its messages between them. For a second computer, link it instead (silver --link).".to_owned(),
        "Your contacts' clients start new sessions with this one by themselves.".to_owned(),
    ];
    if !groups.is_empty() {
        lines.push(format!(
            "You were in {} group(s). Groups cannot come back from a backup, because their keys move on, and each still holds your old place: ask an admin of each to remove you and add you again (/group remove, then /group add). Its invite link does not let you back in while that place is there.",
            groups.len()
        ));
        for group in groups {
            let admins: Vec<String> = group
                .admins
                .iter()
                .map(|a| match contacts.iter().find(|c| c.user_id == *a) {
                    Some(c) => format!("{} ({a})", c.display_name()),
                    None => a.to_string(),
                })
                .collect();
            lines.push(format!(
                "  {}: {}",
                group.display_name(),
                if admins.is_empty() {
                    "no admin named".to_owned()
                } else {
                    format!("admin(s) {}", admins.join(", "))
                }
            ));
        }
    }
    lines
}

fn backup_passphrase(secrets: &EnvSecrets, prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    match &secrets.backup_passphrase {
        Some(p) => Ok(p.clone()),
        None => Ok(ask(prompt)?),
    }
}

/// A passphrase read from the terminal, held in memory that is wiped when
/// it goes.
fn ask(prompt: &str) -> anyhow::Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

fn unlock(store: &mut Store, secrets: &mut EnvSecrets) -> anyhow::Result<()> {
    if let Some(passphrase) = secrets.spend() {
        return store.unlock(&passphrase).map_err(Into::into);
    }
    for attempt in 1..=3 {
        let passphrase = ask("Passphrase: ")?;
        match store.unlock(&passphrase) {
            Ok(()) => return Ok(()),
            Err(VaultError::WrongPassphrase) if attempt < 3 => {
                eprintln!("Wrong passphrase, try again.");
            }
            Err(e) => return Err(e.into()),
        }
    }
    bail!("too many failed attempts")
}

/// A new passphrase, asked for twice; `what` names it ("passphrase",
/// "recovery passphrase").
fn new_passphrase(secrets: &mut EnvSecrets, what: &str) -> anyhow::Result<Zeroizing<String>> {
    if let Some(passphrase) = secrets.spend() {
        if passphrase.is_empty() {
            bail!("SILVER_PASSPHRASE is set but empty");
        }
        return Ok(passphrase);
    }
    loop {
        let first = ask(&format!("New {what}: "))?;
        if first.is_empty() {
            bail!("the {what} must not be empty");
        }
        let second = ask(&format!("Repeat {what}: "))?;
        if first == second {
            return Ok(first);
        }
        eprintln!("They do not match; try again.");
    }
}

/// Ask a yes-or-no question at the terminal and read the answer as it is
/// typed, in the open: `y` or `yes` in any case is yes, anything else is
/// no, and so is nobody answering (end of input). A passphrase is read
/// hidden; an answer to a question is not, or it looks unanswered.
pub(crate) fn yes_no(prompt: &str) -> anyhow::Result<bool> {
    use std::io::Write;
    print!("{prompt} ");
    std::io::stdout().flush()?;
    yes_no_from(std::io::stdin().lock())
}

/// [`yes_no`] read from `input`, which is what makes it testable.
fn yes_no_from(mut input: impl std::io::BufRead) -> anyhow::Result<bool> {
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Ok(false);
    }
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// First run, at a terminal: ask whether this computer should join an
/// identity kept elsewhere instead of starting one. Scripts and tests,
/// which give no terminal, start one.
fn offer_link(secrets: &EnvSecrets) -> anyhow::Result<bool> {
    if secrets.passphrase.is_some() || !std::io::stdin().is_terminal() {
        return Ok(false);
    }
    println!("This is a new installation. If you already use Silver Messenger on another");
    println!("computer, this one can become a device of that identity: it gets the same");
    println!("contacts, and messages reach both. Otherwise it starts an identity of its own.");
    yes_no("Link this computer to an identity you already have? [y/N]")
}

/// First run: offer to protect the brand-new data directory.
fn offer_passphrase(store: &mut Store, secrets: &EnvSecrets, keystore: bool) -> anyhow::Result<()> {
    if let Some(passphrase) = &secrets.passphrase {
        if !passphrase.is_empty() {
            store.set_passphrase(passphrase)?;
        }
        return Ok(());
    }
    if !std::io::stdin().is_terminal() {
        return Ok(());
    }
    println!("This is a new identity. You can protect your keys, contacts and history");
    println!("with a passphrase that is asked for at every start (or later, with");
    println!("--add-security-key, with a security key such as a YubiKey).");
    let mut keystore = keystore && keystore::available();
    if keystore {
        println!(
            "Leave it empty to encrypt them with a key kept in this computer's key store instead;"
        );
        println!("you can add a passphrase later with --set-passphrase.");
    } else {
        println!("Leave it empty for none; you can add one later with --set-passphrase.");
    }
    let first = loop {
        let first = rpassword::prompt_password("Passphrase (optional): ")?;
        if !first.is_empty() {
            break first;
        }
        if !keystore {
            println!("Stored unencrypted; --set-passphrase protects them later.");
            return Ok(());
        }
        // Tried now, while the answer can still change: a store that
        // answers but cannot keep a key (a Secret Service with no default
        // collection) used to leave the files unencrypted with only a
        // line in System to say so.
        match store.protect_with_keystore() {
            Ok(()) => {
                println!("Encrypted with a key kept in this computer's key store.");
                return Ok(());
            }
            Err(e) => {
                println!("The key store could not keep the key ({e:#}).");
                println!("Choose a passphrase, or leave it empty again to store them unencrypted.");
                keystore = false;
            }
        }
    };
    let second = rpassword::prompt_password("Repeat passphrase: ")?;
    if first != second {
        bail!("the passphrases do not match; start again");
    }
    store.set_passphrase(&first)?;
    println!("Encrypted. Keep the passphrase safe: without it this identity cannot be recovered.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::yes_no_from;

    #[test]
    fn a_yes_is_y_or_yes_in_any_case_and_nothing_else_is() {
        for yes in ["y\n", "Y\n", "yes\n", "YES\r\n", "  yes  \n", "y"] {
            assert!(yes_no_from(yes.as_bytes()).unwrap(), "{yes:?}");
        }
        for no in [
            "n\n", "N\n", "no\n", "\n", "\r\n", " \n", "yeah\n", "ye\n", "y n\n",
        ] {
            assert!(!yes_no_from(no.as_bytes()).unwrap(), "{no:?}");
        }
    }

    #[test]
    fn nobody_answering_is_no() {
        assert!(!yes_no_from("".as_bytes()).unwrap());
    }

    #[test]
    fn the_first_line_is_the_answer() {
        assert!(!yes_no_from("n\ny\n".as_bytes()).unwrap());
        assert!(yes_no_from("y\nn\n".as_bytes()).unwrap());
    }
}
