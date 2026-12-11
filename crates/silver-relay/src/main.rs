#![forbid(unsafe_code)]
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context as _;
use clap::Parser;
use silver_relay::tls::{self, CertStore};
use silver_relay::{
    DEFAULT_LISTEN, DEFAULT_MESSAGE_TTL, Limits, Policy, RelayState, expire_periodically, serve,
};
use tokio::net::TcpListener;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

/// Self-hosted Silver Messenger relay. Stores and forwards encrypted envelopes;
/// never sees plaintext.
#[derive(Parser, Debug)]
#[command(name = "silver-relay", version, about)]
struct Args {
    /// Address to listen on, e.g. 0.0.0.0:7777
    #[arg(long, env = "SILVER_RELAY_LISTEN", default_value = DEFAULT_LISTEN)]
    listen: String,

    /// Directory for the database. Defaults to systemd's STATE_DIRECTORY when
    /// set, otherwise ./silver-relay-data.
    #[arg(long, env = "SILVER_RELAY_DATA")]
    data_dir: Option<PathBuf>,

    /// Keep everything in memory only (lost on exit).
    #[arg(long, env = "SILVER_RELAY_EPHEMERAL")]
    ephemeral: bool,

    /// Days an unacknowledged message is kept before it is deleted.
    #[arg(long, env = "SILVER_RELAY_TTL_DAYS", default_value_t = DEFAULT_MESSAGE_TTL.as_secs() / 86_400)]
    message_ttl_days: u64,

    /// Maximum queued messages per recipient.
    #[arg(long, env = "SILVER_RELAY_MAX_MESSAGES", default_value_t = Limits::default().max_messages)]
    max_mailbox_messages: u64,

    /// Maximum queued bytes per recipient, in MiB.
    #[arg(long, env = "SILVER_RELAY_MAX_MIB", default_value_t = Limits::default().max_bytes / (1024 * 1024))]
    max_mailbox_mib: u64,

    /// Queued message bytes to hold in total, in MiB; 0 for no cap.
    /// Mailboxes are freed as recipients acknowledge their mail and by
    /// --message-ttl-days.
    #[arg(long, env = "SILVER_RELAY_MAILBOX_STORAGE_MIB", default_value_t = Limits::default().max_total_bytes / (1024 * 1024))]
    mailbox_storage_mib: u64,

    /// Messages one connection may submit per minute.
    #[arg(long, env = "SILVER_RELAY_SENDS_PER_MINUTE", default_value_t = Policy::default().sends_per_minute)]
    sends_per_minute: u32,

    /// Key lookups one connection may make per minute.
    #[arg(long, env = "SILVER_RELAY_LOOKUPS_PER_MINUTE", default_value_t = Policy::default().lookups_per_minute)]
    lookups_per_minute: u32,

    /// Only register new identities that present this invite token
    /// (clients pass it with --invite). Existing identities are unaffected.
    #[arg(long, env = "SILVER_RELAY_INVITE_TOKEN")]
    invite_token: Option<String>,

    /// Messages a connection that never authenticates may submit per
    /// minute. Such connections let senders stay unknown to the relay;
    /// 0 turns them off.
    #[arg(long, env = "SILVER_RELAY_ANONYMOUS_SENDS_PER_MINUTE", default_value_t = Policy::default().anonymous_sends_per_minute)]
    anonymous_sends_per_minute: u32,

    /// Largest encrypted file to store, in MiB; 0 turns file transfer off.
    #[arg(long, env = "SILVER_RELAY_MAX_BLOB_MIB", default_value_t = Policy::default().max_blob_mib)]
    max_blob_mib: u32,

    /// Encrypted file bytes to keep in total, in MiB. Files expire with
    /// messages after --message-ttl-days.
    #[arg(long, env = "SILVER_RELAY_BLOB_STORAGE_MIB", default_value_t = Policy::default().blob_storage_mib)]
    blob_storage_mib: u32,

    /// Open connections one client address may hold at once.
    #[arg(long, env = "SILVER_RELAY_CONNECTIONS_PER_ADDRESS", default_value_t = Policy::default().connections_per_address)]
    connections_per_address: u32,

    /// A file of client addresses that many people share, one to a line
    /// (`#` starts a comment): Tor exit addresses, or 127.0.0.1 when the
    /// relay is an onion service. They get the caps below instead of the
    /// per-address ones. The relay reads the file again within a minute
    /// of a change and fetches nothing itself; fill it from a cron job.
    #[arg(long, env = "SILVER_RELAY_SHARED_ADDRESSES")]
    shared_addresses: Option<PathBuf>,

    /// Open connections one shared address may hold at once. Its upload,
    /// mailbox address and pairing budgets grow in step with it.
    #[arg(long, env = "SILVER_RELAY_SHARED_CONNECTIONS_PER_ADDRESS", default_value_t = Policy::default().connections_per_shared_address)]
    shared_connections_per_address: u32,

    /// New identities all shared addresses together may register per hour.
    #[arg(long, env = "SILVER_RELAY_SHARED_REGISTRATIONS_PER_HOUR", default_value_t = Policy::default().shared_registrations_per_hour)]
    shared_registrations_per_hour: u32,

    /// Open connections in total.
    #[arg(long, env = "SILVER_RELAY_MAX_CONNECTIONS", default_value_t = Policy::default().max_connections)]
    max_connections: u32,

    /// Seconds a connection may stay silent before it is closed. Clients
    /// ping every 30 seconds.
    #[arg(long, env = "SILVER_RELAY_IDLE_TIMEOUT_SECS", default_value_t = Policy::default().idle_timeout.as_secs())]
    idle_timeout_secs: u64,

    /// New identities one address may register per hour.
    #[arg(long, env = "SILVER_RELAY_REGISTRATIONS_PER_HOUR", default_value_t = Policy::default().registrations_per_hour)]
    registrations_per_hour: u32,

    /// Identities the relay keeps at most; 0 for no cap.
    #[arg(long, env = "SILVER_RELAY_MAX_IDENTITIES", default_value_t = Policy::default().max_identities)]
    max_identities: u64,

    /// File bytes one address may upload per hour, in MiB.
    #[arg(long, env = "SILVER_RELAY_BLOB_MIB_PER_ADDRESS_PER_HOUR", default_value_t = Policy::default().blob_mib_per_address_per_hour)]
    blob_mib_per_address_per_hour: u32,

    /// Addresses of TLS fronts (Caddy, nginx) whose X-Forwarded-For header
    /// names the real client, comma separated. By default nobody's: every
    /// connection counts under the address it came from. A front on this
    /// host is `127.0.0.1,::1`, which the installer sets for Caddy; a
    /// front that passes the client's own header through (Tor, a stream
    /// proxy) must not be named.
    #[arg(long, env = "SILVER_RELAY_TRUSTED_PROXY", value_delimiter = ',')]
    trusted_proxy: Vec<IpAddr>,

    /// Write user ids into the log as they are. Without this the log names
    /// clients by a pseudonym that holds for one run of the relay, so the
    /// journal is not a record of who used it.
    #[arg(long, env = "SILVER_RELAY_LOG_IDS")]
    log_ids: bool,

    /// Accept the older login that signs the challenge alone, as well as
    /// the bound one.
    ///
    /// Clients have signed the relay's host since 0.6.0, which is what
    /// stops a hostile relay collecting a login from one of its users and
    /// presenting it here as them. Accepting the unbound login leaves
    /// that open, and it was the default for nine releases while clients
    /// caught up; from 0.16.0 the bound login is required unless this
    /// says otherwise. Only useful for a relay that still has clients
    /// older than 0.6.0.
    #[arg(long, env = "SILVER_RELAY_ALLOW_UNBOUND_AUTH")]
    allow_unbound_auth: bool,

    /// A name clients reach this relay by, for the bound login: the
    /// signature must name one of these. May be given more than once, or
    /// comma-separated. The ACME domains and the names in --tls-cert are
    /// added on their own, so this is for anything else the relay answers
    /// to: the name in front of a TLS front, an onion address, an
    /// address clients use literally. With no name known the relay can
    /// only compare with the request's own Host header, which whoever
    /// connects writes, and says so at start.
    #[arg(long, env = "SILVER_RELAY_HOST", value_delimiter = ',')]
    host: Vec<String>,

    /// One-time prekeys handed out for one user per hour, at most; lookups
    /// beyond that get the bundle without one.
    #[arg(long, env = "SILVER_RELAY_ONE_TIME_PREKEYS_PER_USER_PER_HOUR", default_value_t = Policy::default().one_time_prekeys_per_user_per_hour)]
    one_time_prekeys_per_user_per_hour: u32,
    /// Key changes one identity may write into the transparency log per
    /// hour; 0 for no cap. The log is append-only and kept for good, so
    /// this is the only place its growth can be bounded. A client
    /// publishing an unchanged bundle never touches it.
    #[arg(long, env = "SILVER_RELAY_LOG_ENTRIES_PER_USER_PER_HOUR", default_value_t = Policy::default().log_entries_per_user_per_hour)]
    log_entries_per_user_per_hour: u32,
    /// Group sequencer entries kept at most; 0 for no cap. A group's
    /// entry is one counter and one hash, and goes when no commit has
    /// moved it for 180 days.
    #[arg(long, env = "SILVER_RELAY_MAX_GROUPS", default_value_t = Policy::default().max_groups)]
    max_groups: u64,

    /// Private mailbox addresses one client address may create per hour
    /// (a client makes one for each device of each contact); 0 turns
    /// addresses off. They need anonymous submission, so they are off
    /// with --anonymous-sends-per-minute 0 too.
    #[arg(long, env = "SILVER_RELAY_ADDRESS_CREATIONS_PER_HOUR", default_value_t = Policy::default().address_creations_per_hour)]
    address_creations_per_hour: u32,
    /// Mailbox addresses kept at most; 0 for no cap. One unused for
    /// --message-ttl-days goes, with what it holds.
    #[arg(long, env = "SILVER_RELAY_MAX_ADDRESSES", default_value_t = Policy::default().max_addresses)]
    max_addresses: u64,
    /// Maximum queued messages per mailbox address.
    #[arg(long, env = "SILVER_RELAY_MAX_ADDRESS_MESSAGES", default_value_t = Policy::default().address_mailbox_messages)]
    max_address_messages: u64,
    /// Maximum queued bytes per mailbox address, in MiB.
    #[arg(long, env = "SILVER_RELAY_MAX_ADDRESS_MIB", default_value_t = Policy::default().address_mailbox_mib)]
    max_address_mib: u64,

    /// Pairings by short code one client address may open or join per
    /// hour, together; each join is one guess at a code. 0 turns pairing
    /// off. It needs anonymous submission, so it is off with
    /// --anonymous-sends-per-minute 0 too.
    #[arg(long, env = "SILVER_RELAY_PAIRINGS_PER_HOUR", default_value_t = Policy::default().pairings_per_hour)]
    pairings_per_hour: u32,
    /// Pairings open at once, at most; each lives ten minutes at most and
    /// only in memory.
    #[arg(long, env = "SILVER_RELAY_MAX_PAIRINGS", default_value_t = Policy::default().max_pairings)]
    max_pairings: u32,

    /// Keep no group mailboxes: clients then seal every group message to
    /// every member, and the relay sees who is in each group again.
    #[arg(long, env = "SILVER_RELAY_NO_GROUP_MAILBOX")]
    no_group_mailbox: bool,
    /// Items one group mailbox holds at most, the oldest dropped to make
    /// room; 0 for no cap. Items also go after --message-ttl-days.
    #[arg(long, env = "SILVER_RELAY_MAX_GROUP_ITEMS", default_value_t = Policy::default().group_mailbox_items)]
    max_group_items: u64,
    /// Bytes one group mailbox holds at most, in MiB, the oldest items
    /// dropped to make room; 0 for no cap.
    #[arg(long, env = "SILVER_RELAY_MAX_GROUP_MAILBOX_MIB", default_value_t = Policy::default().group_mailbox_mib)]
    max_group_mailbox_mib: u64,

    /// Serve TLS on --listen with this certificate chain (PEM); the files
    /// are re-read when they change, so a renewal needs no restart.
    #[arg(
        long,
        env = "SILVER_RELAY_TLS_CERT",
        requires = "tls_key",
        conflicts_with = "acme_domain"
    )]
    tls_cert: Option<PathBuf>,
    /// The PEM private key belonging to --tls-cert.
    #[arg(long, env = "SILVER_RELAY_TLS_KEY", requires = "tls_cert")]
    tls_key: Option<PathBuf>,
    /// Obtain and renew a certificate for this name from an ACME certificate
    /// authority (Let's Encrypt unless --acme-directory says otherwise) and
    /// serve TLS on --listen, which must be reachable at the name on port
    /// 443. Using the authority means agreeing to its terms. May be given
    /// more than once, or comma-separated.
    #[arg(long, env = "SILVER_RELAY_ACME_DOMAIN", value_delimiter = ',')]
    acme_domain: Vec<String>,
    /// An address the certificate authority may write to about the
    /// certificate (expiry warnings), for --acme-domain.
    #[arg(long, env = "SILVER_RELAY_ACME_EMAIL")]
    acme_email: Option<String>,
    /// The ACME directory to use. Let's Encrypt's staging directory,
    /// https://acme-staging-v02.api.letsencrypt.org/directory, issues
    /// untrusted certificates without rate limits, for trying things out.
    #[arg(long, env = "SILVER_RELAY_ACME_DIRECTORY", default_value = silver_relay::acme::DEFAULT_DIRECTORY)]
    acme_directory: String,
    /// Where the ACME account, the certificate key and the certificate are
    /// kept (default: acme/ under the data directory). Required with
    /// --ephemeral, since the key must outlive a restart for the
    /// certificate to stay valid.
    #[arg(long, env = "SILVER_RELAY_ACME_CACHE")]
    acme_cache: Option<PathBuf>,
    /// A root certificate (PEM) to trust for the ACME directory, for a
    /// private certificate authority.
    #[arg(long, env = "SILVER_RELAY_ACME_ROOT")]
    acme_root: Option<PathBuf>,

    /// Serve Prometheus metrics at /metrics on this address, e.g.
    /// 127.0.0.1:9107. For loopback or a private network only: the
    /// numbers describe how the relay is used.
    #[arg(long, env = "SILVER_RELAY_METRICS_LISTEN")]
    metrics_listen: Option<String>,

    /// Log lines as text, or as one JSON object per line for a log
    /// collector.
    #[arg(long, env = "SILVER_RELAY_LOG_FORMAT", value_enum, default_value_t = LogFormat::Text)]
    log_format: LogFormat,

    /// Answer `silver-relay admin` on this Unix socket, created readable by
    /// the relay's user only. Off unless given.
    #[arg(long, env = "SILVER_RELAY_ADMIN_SOCKET")]
    admin_socket: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(clap::Subcommand, Debug)]
enum Command {
    /// Ask or tell a running relay something over its admin socket.
    Admin {
        /// The socket the relay was started with (--admin-socket).
        #[arg(long, default_value = silver_relay::admin::DEFAULT_SOCKET)]
        socket: PathBuf,
        #[command(subcommand)]
        action: AdminAction,
    },
    /// Write a backup of the whole database to FILE: through the admin
    /// socket while the relay runs, or straight from the data directory
    /// while it is stopped. The file is checked before it gets its name.
    /// It holds what the database holds, so keep it as private.
    Backup {
        /// Where to write the backup; created readable by its owner only.
        file: PathBuf,
        /// The running relay's admin socket. Without this flag the default
        /// socket is used when it exists, and the database is read directly
        /// otherwise.
        #[arg(long)]
        socket: Option<PathBuf>,
        /// The data directory, for a backup with the relay stopped.
        /// Defaults as for the relay itself.
        #[arg(long, env = "SILVER_RELAY_DATA")]
        data_dir: Option<PathBuf>,
    },
    /// Load a backup into the data directory, with the relay stopped. The
    /// file is checked first; a database already there is refused unless
    /// --replace moves it aside.
    Restore {
        /// The backup to load, as `silver-relay backup` wrote it.
        file: PathBuf,
        /// The data directory. Defaults as for the relay itself.
        #[arg(long, env = "SILVER_RELAY_DATA")]
        data_dir: Option<PathBuf>,
        /// Move an existing database aside (to relay.redb.before-restore-<time>)
        /// and restore over it.
        #[arg(long)]
        replace: bool,
    },
}

/// The data directory as the relay resolves it: the flag, else systemd's
/// STATE_DIRECTORY, else ./silver-relay-data.
fn data_dir(given: Option<PathBuf>) -> PathBuf {
    given
        .or_else(|| std::env::var_os("STATE_DIRECTORY").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("./silver-relay-data"))
}

#[cfg(unix)]
async fn live_backup(
    socket: &std::path::Path,
    file: &std::path::Path,
) -> anyhow::Result<(silver_relay::backup::Header, silver_relay::backup::Summary)> {
    silver_relay::admin::download(socket, file).await
}

#[cfg(not(unix))]
async fn live_backup(
    socket: &std::path::Path,
    _file: &std::path::Path,
) -> anyhow::Result<(silver_relay::backup::Header, silver_relay::backup::Summary)> {
    anyhow::bail!(
        "{} is a Unix socket, which this system has none of; stop the relay and back up its data directory",
        socket.display()
    )
}

async fn run_backup(
    file: PathBuf,
    socket: Option<PathBuf>,
    data_dir_flag: Option<PathBuf>,
) -> anyhow::Result<()> {
    let explicit = socket.is_some();
    let socket = socket.unwrap_or_else(|| PathBuf::from(silver_relay::admin::DEFAULT_SOCKET));
    let (header, summary, source) = if socket.exists() {
        let (header, summary) = live_backup(&socket, &file).await?;
        (
            header,
            summary,
            format!("the relay at {}", socket.display()),
        )
    } else if explicit {
        anyhow::bail!(
            "no relay is answering at {}; without --socket the database is read directly, which needs the relay stopped",
            socket.display()
        );
    } else {
        let dir = data_dir(data_dir_flag);
        let source = format!("the database in {}", dir.display());
        let dest = file.clone();
        let (header, summary) = tokio::task::spawn_blocking(move || {
            silver_relay::backup::offline(&dir, &dest, silver_protocol::now_ms())
        })
        .await??;
        (header, summary, source)
    };
    println!(
        "backup written to {}: {} identities, {} messages, {} files in {} records ({}), from {source}, schema version {}",
        file.display(),
        summary.identities,
        summary.messages,
        summary.blobs,
        summary.records,
        bytes_text(summary.bytes),
        header.schema
    );
    Ok(())
}

fn run_restore(file: PathBuf, data_dir_flag: Option<PathBuf>, replace: bool) -> anyhow::Result<()> {
    let dir = data_dir(data_dir_flag);
    let restored =
        silver_relay::backup::restore(&dir, &file, replace, silver_protocol::now_ms() / 1000)?;
    println!(
        "restored {} into {}: {} identities, {} messages, {} files in {} records; taken {} by silver-relay {}, schema version {}",
        file.display(),
        dir.display(),
        restored.summary.identities,
        restored.summary.messages,
        restored.summary.blobs,
        restored.summary.records,
        ms_text(restored.header.taken_at_ms),
        // Whatever the file says, escaped: a backup is not trusted to
        // write control sequences to the operator's terminal.
        restored.header.relay.escape_debug(),
        restored.header.schema
    );
    if let Some(aside) = restored.replaced {
        println!(
            "the database that was there is at {}; delete it once the relay runs as expected",
            aside.display()
        );
    }
    println!("start the relay to serve it");
    Ok(())
}

#[derive(clap::Subcommand, Debug)]
enum AdminAction {
    /// Counters, store numbers, the certificate, the invite policy.
    Status,
    /// Every identity by its log pseudonym, largest mailbox first.
    Identities,
    /// Delete an identity's bundle, prekeys and mailbox and disconnect it.
    /// WHO is a pseudonym from the listing or a full id.
    Evict { who: String },
    /// Refuse an address (an IP) or an identity (a pseudonym or an id)
    /// from now on, across restarts.
    Ban {
        target: String,
        /// Why, for the listing.
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Lift a ban.
    Unban { target: String },
    /// Drop the device revocation held for an id, so it may publish, log
    /// in and receive again: for putting right a revocation that should
    /// not have been taken. WHO is a pseudonym from the listing or a full
    /// id. The log entry stays; clients read it against the statement the
    /// relay serves, and there is none afterwards.
    UnrevokeDevice { who: String },
    /// The bans in force.
    Bans,
    /// Require this token from new identities from now on, or a fresh
    /// random one when none is given; printed, and kept across restarts.
    InviteSet { token: Option<String> },
    /// Require no token from now on, kept across restarts.
    InviteOff,
    /// Forget the runtime choice; the token from the command line or the
    /// environment applies again.
    InviteReset,
}

fn ms_text(ms: u64) -> String {
    let secs = ms / 1000;
    let now = silver_protocol::now_ms() / 1000;
    let ago = now.saturating_sub(secs);
    match ago {
        0..=119 => format!("{ago}s ago"),
        120..=7199 => format!("{}m ago", ago / 60),
        7200..=172_799 => format!("{}h ago", ago / 3600),
        _ => format!("{}d ago", ago / 86_400),
    }
}

fn bytes_text(bytes: u64) -> String {
    match bytes {
        0..=1023 => format!("{bytes} B"),
        1024..=1_048_575 => format!("{:.1} KiB", bytes as f64 / 1024.0),
        _ => format!("{:.1} MiB", bytes as f64 / 1_048_576.0),
    }
}

/// Run one admin action against the socket and print the answer.
async fn run_admin(socket: PathBuf, action: AdminAction) -> anyhow::Result<()> {
    use silver_relay::admin::{Evicted, InviteToken, Status, request};
    use silver_relay::{BanRow, IdentityRow};
    let ban_path = |target: &str| {
        if target.parse::<IpAddr>().is_ok() {
            format!("/bans/address/{target}")
        } else {
            format!("/bans/identity/{target}")
        }
    };
    let (status, body) = match &action {
        AdminAction::Status => request(&socket, "GET", "/status", "").await?,
        AdminAction::Identities => request(&socket, "GET", "/identities", "").await?,
        AdminAction::Evict { who } => {
            request(&socket, "POST", &format!("/evict/{who}"), "").await?
        }
        AdminAction::Ban { target, note } => {
            request(&socket, "POST", &ban_path(target), note).await?
        }
        AdminAction::Unban { target } => request(&socket, "DELETE", &ban_path(target), "").await?,
        AdminAction::UnrevokeDevice { who } => {
            request(&socket, "DELETE", &format!("/devices/{who}/revocation"), "").await?
        }
        AdminAction::Bans => request(&socket, "GET", "/bans", "").await?,
        AdminAction::InviteSet { token } => {
            request(&socket, "POST", "/invite", token.as_deref().unwrap_or("")).await?
        }
        AdminAction::InviteOff => request(&socket, "DELETE", "/invite", "").await?,
        AdminAction::InviteReset => request(&socket, "POST", "/invite/reset", "").await?,
    };
    if !(200..300).contains(&status) {
        let text = match &body {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        anyhow::bail!("the relay answered {status}: {text}");
    }
    match action {
        AdminAction::Status => {
            let s: Status = serde_json::from_value(body)?;
            println!(
                "silver-relay {} up {}h{:02}m",
                s.version,
                s.uptime_secs / 3600,
                (s.uptime_secs % 3600) / 60
            );
            println!(
                "connections: {} open from {} addresses; {} identities online",
                s.counters.open_connections, s.counters.addresses, s.online
            );
            println!(
                "refused: {} connections, {} registrations, {} uploads, {} logins; {} closed idle, {} closed for not reading; {} anonymous submissions",
                s.counters.refused_connections,
                s.counters.refused_registrations,
                s.counters.refused_uploads,
                s.auth_failures,
                s.counters.idle_closed,
                s.counters.slow_closed,
                s.anonymous_submissions
            );
            if s.counters.shared_addresses > 0 {
                println!(
                    "shared addresses: {}; refused there: {} connections, {} registrations",
                    s.counters.shared_addresses,
                    s.counters.refused_shared_connections,
                    s.counters.refused_shared_registrations
                );
            }
            println!(
                "store: {} identities ({} linked devices, {} revoked), {} messages in {} mailboxes ({}), {} files ({})",
                s.stats.bundles,
                s.stats.devices,
                s.stats.device_revocations,
                s.stats.messages,
                s.stats.mailboxes,
                bytes_text(s.stats.bytes),
                s.stats.blobs,
                bytes_text(s.stats.blob_bytes)
            );
            println!(
                "registration: {}",
                if s.invite_required {
                    "invite token required"
                } else {
                    "open"
                }
            );
            if let Some(tls) = s.tls {
                match tls.certificate_expires_at_ms {
                    Some(at) => println!(
                        "certificate: expires in {}d; {} failed renewals",
                        (at / 1000).saturating_sub(silver_protocol::now_ms() / 1000) / 86_400,
                        tls.acme_failures
                    ),
                    None => println!(
                        "certificate: none yet; {} failed attempts",
                        tls.acme_failures
                    ),
                }
            }
        }
        AdminAction::Identities => {
            let rows: Vec<IdentityRow> = serde_json::from_value(body)?;
            if rows.is_empty() {
                println!("no identities");
                return Ok(());
            }
            println!(
                "{:<14} {:<7} {:>8} {:>10} {:>9} {:>6} {:<12} flags",
                "who", "online", "messages", "bytes", "prekeys", "pq", "published"
            );
            for r in rows {
                println!(
                    "{:<14} {:<7} {:>8} {:>10} {:>9} {:>6} {:<12} {}",
                    r.who,
                    if r.online { "yes" } else { "no" },
                    r.messages,
                    bytes_text(r.bytes),
                    r.one_time_prekeys,
                    r.pq_one_time_prekeys,
                    r.signed_prekey_at_ms
                        .map(ms_text)
                        .unwrap_or_else(|| "never".into()),
                    [(r.post_quantum, "post-quantum"), (r.banned, "banned")]
                        .into_iter()
                        .filter(|(on, _)| *on)
                        .map(|(_, flag)| flag)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
        AdminAction::Evict { .. } => {
            let e: Evicted = serde_json::from_value(body)?;
            println!(
                "evicted {}: {} messages ({}), {} prekeys, {} key packages, bundle {}",
                e.who,
                e.removed.messages,
                bytes_text(e.removed.bytes),
                e.removed.prekeys,
                e.removed.key_packages,
                if e.removed.had_bundle {
                    "removed"
                } else {
                    "was not there"
                }
            );
        }
        AdminAction::Ban { target, .. } => println!("banned {target}"),
        AdminAction::Unban { target } => println!("unbanned {target}"),
        AdminAction::UnrevokeDevice { who } => {
            println!("the device revocation held for {who} is dropped")
        }
        AdminAction::Bans => {
            let rows: Vec<BanRow> = serde_json::from_value(body)?;
            if rows.is_empty() {
                println!("no bans");
            }
            for r in rows {
                println!("{:<40} {:<10} {}", r.target, ms_text(r.since_ms), r.note);
            }
        }
        AdminAction::InviteSet { .. } => {
            let t: InviteToken = serde_json::from_value(body)?;
            println!(
                "new identities must now present: {}",
                t.token.unwrap_or_default()
            );
        }
        AdminAction::InviteOff => println!("new identities need no invite token now"),
        AdminAction::InviteReset => {
            let t: InviteToken = serde_json::from_value(body)?;
            println!(
                "runtime choice forgotten; {}",
                match t.token {
                    Some(_) => "the configured token applies",
                    None => "no token is configured, so registration is open",
                }
            );
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum LogFormat {
    Text,
    Json,
}

/// The names this relay answers to, for the bound login (`--host`, the
/// ACME domains, the names in a certificate given as files), normalised
/// the way a login's host is and deduplicated. A certificate that will
/// not load contributes nothing here; serving it fails later with the
/// error.
fn relay_hosts(args: &Args, transport: &Transport) -> Vec<String> {
    use silver_protocol::wire::normalize_host;
    let mut names: Vec<String> = args.host.iter().map(|h| normalize_host(h)).collect();
    match transport {
        Transport::Plain => {}
        Transport::Files { cert, key } => {
            if let Ok(loaded) = tls::load_pem(cert, key)
                && let Some(leaf) = loaded.cert.first()
            {
                names.extend(tls::dns_names(leaf).iter().map(|n| normalize_host(n)));
            }
        }
        Transport::Acme(config) => {
            names.extend(config.domains.iter().map(|d| normalize_host(d)));
        }
    }
    names.retain(|h| !h.is_empty());
    names.sort();
    names.dedup();
    names
}

/// How the relay's listener is protected.
enum Transport {
    Plain,
    Files { cert: PathBuf, key: PathBuf },
    Acme(silver_relay::acme::AcmeConfig),
}

impl Transport {
    fn from_args(args: &Args, data_dir: Option<&PathBuf>) -> anyhow::Result<Self> {
        if let (Some(cert), Some(key)) = (&args.tls_cert, &args.tls_key) {
            return Ok(Self::Files {
                cert: cert.clone(),
                key: key.clone(),
            });
        }
        if args.acme_domain.is_empty() {
            return Ok(Self::Plain);
        }
        let cache = match (&args.acme_cache, data_dir) {
            (Some(cache), _) => cache.clone(),
            (None, Some(dir)) => dir.join("acme"),
            (None, None) => anyhow::bail!(
                "--acme-domain with --ephemeral needs --acme-cache: the certificate key and the ACME account must survive a restart"
            ),
        };
        Ok(Self::Acme(silver_relay::acme::AcmeConfig {
            domains: args
                .acme_domain
                .iter()
                .map(|d| d.trim().to_ascii_lowercase())
                .filter(|d| !d.is_empty())
                .collect(),
            directory: args.acme_directory.clone(),
            // An empty SILVER_RELAY_ACME_EMAIL (a container's unset
            // variable) means none.
            contact: args
                .acme_email
                .clone()
                .filter(|email| !email.trim().is_empty()),
            cache,
            root: args.acme_root.clone(),
        }))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = Args::parse();
    // The subcommands: one line on stderr and a failing exit status when
    // they fail, as a command-line tool should; not the debug rendering a
    // crashed relay gets.
    let outcome = match args.command.take() {
        Some(Command::Admin { socket, action }) => Some(run_admin(socket, action).await),
        Some(Command::Backup {
            file,
            socket,
            data_dir,
        }) => Some(run_backup(file, socket, data_dir).await),
        Some(Command::Restore {
            file,
            data_dir,
            replace,
        }) => Some(run_restore(file, data_dir, replace)),
        None => None,
    };
    if let Some(outcome) = outcome {
        if let Err(e) = outcome {
            eprintln!("error: {e:#}");
            std::process::exit(1);
        }
        return Ok(());
    }
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match args.log_format {
        LogFormat::Text => tracing_subscriber::fmt().with_env_filter(filter).init(),
        LogFormat::Json => tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init(),
    }
    let limits = Limits {
        max_messages: args.max_mailbox_messages,
        max_bytes: args.max_mailbox_mib.saturating_mul(1024 * 1024),
        max_total_bytes: args.mailbox_storage_mib.saturating_mul(1024 * 1024),
    };
    // Before the policy: the transport says which names this relay
    // answers to, which the bound login is checked against.
    let data_dir = (!args.ephemeral).then(|| data_dir(args.data_dir.clone()));
    let transport = Transport::from_args(&args, data_dir.as_ref())?;
    let policy = Policy {
        sends_per_minute: args.sends_per_minute,
        lookups_per_minute: args.lookups_per_minute,
        invite_token: args.invite_token.clone().filter(|t| !t.trim().is_empty()),
        anonymous_sends_per_minute: args.anonymous_sends_per_minute,
        max_blob_mib: args.max_blob_mib,
        blob_storage_mib: args.blob_storage_mib,
        connections_per_address: args.connections_per_address,
        max_connections: args.max_connections,
        idle_timeout: Duration::from_secs(args.idle_timeout_secs.max(1)),
        registrations_per_hour: args.registrations_per_hour,
        max_identities: args.max_identities,
        blob_mib_per_address_per_hour: args.blob_mib_per_address_per_hour,
        trusted_proxies: args.trusted_proxy.clone(),
        log_ids: args.log_ids,
        require_bound_auth: !args.allow_unbound_auth,
        hosts: relay_hosts(&args, &transport),
        one_time_prekeys_per_user_per_hour: args.one_time_prekeys_per_user_per_hour,
        log_entries_per_user_per_hour: args.log_entries_per_user_per_hour,
        max_groups: args.max_groups,
        address_creations_per_hour: args.address_creations_per_hour,
        max_addresses: args.max_addresses,
        address_mailbox_messages: args.max_address_messages,
        address_mailbox_mib: args.max_address_mib,
        group_mailbox: !args.no_group_mailbox,
        group_mailbox_items: args.max_group_items,
        group_mailbox_mib: args.max_group_mailbox_mib,
        pairings_per_hour: args.pairings_per_hour,
        max_pairings: args.max_pairings,
        shared_addresses: args.shared_addresses.clone(),
        connections_per_shared_address: args.shared_connections_per_address,
        shared_registrations_per_hour: args.shared_registrations_per_hour,
        ..Policy::default()
    };
    if policy.require_bound_auth {
        info!("only the bound login is accepted; clients before 0.6.0 cannot connect");
    } else {
        warn!(
            "--allow-unbound-auth: this relay accepts the login that signs the challenge alone, \
             so another relay can collect one of its users' logins and present it here as them; \
             drop the flag once every client is 0.6.0 or newer"
        );
    }
    if policy.hosts.is_empty() {
        info!(
            "no host name is known for this relay, so a bound login is checked against the request's own Host header: pass --host <name> (or use --acme-domain or --tls-cert) so a login collected by another relay cannot be used here"
        );
    } else {
        info!("bound logins are accepted for {}", policy.hosts.join(", "));
    }
    if policy.log_ids {
        info!("user ids are written to the log as they are (--log-ids)");
    }
    info!(
        "limits: {} connections per address, {} in total, idle after {}s, {} registrations per address per hour, {} identities at most, {} MiB of uploads per address per hour",
        policy.connections_per_address,
        policy.max_connections,
        policy.idle_timeout.as_secs(),
        policy.registrations_per_hour,
        policy.max_identities,
        policy.blob_mib_per_address_per_hour
    );
    if policy.anonymous_sends_per_minute == 0 {
        info!("anonymous submission is off; senders submit on their own connection");
    }
    if policy.addresses() {
        info!(
            "mailbox addresses: {} per address per hour, {} at most, {} messages or {} MiB each",
            policy.address_creations_per_hour,
            policy.max_addresses,
            policy.address_mailbox_messages,
            policy.address_mailbox_mib
        );
    } else {
        info!("mailbox addresses are off; mail is stored under each recipient's id");
    }
    if policy.group_mailbox {
        info!(
            "group mailboxes: {} items or {} MiB each",
            policy.group_mailbox_items, policy.group_mailbox_mib
        );
    } else {
        info!("group mailboxes are off; group messages go to each member by envelope");
    }
    if policy.pairing() {
        info!(
            "pairing by short code: {} per address per hour, {} open at most",
            policy.pairings_per_hour, policy.max_pairings
        );
    } else {
        info!("pairing by short code is off");
    }
    let state = if args.ephemeral {
        info!("running with in-memory state; nothing is persisted");
        RelayState::with_store_and_policy(silver_relay::Store::in_memory()?, limits, policy.clone())
    } else {
        let dir = data_dir.clone().expect("a data directory unless ephemeral");
        let path = silver_relay::backup::database_path(&dir);
        let state = RelayState::open_with(&path, limits, policy.clone())?;
        let stats = state.stats();
        info!(
            "database {} (schema version {}; {} bundles, {} messages in {} mailboxes)",
            path.display(),
            silver_relay::SCHEMA_VERSION,
            stats.bundles,
            stats.messages,
            stats.mailboxes
        );
        state
    };
    // A bad file stops the relay here rather than running with no shared
    // addresses: an operator who named one expects its caps to hold.
    if let Some(path) = &policy.shared_addresses {
        let count = state.reload_shared_addresses()?.unwrap_or_default();
        info!(
            "shared addresses: {count} from {}; {} connections each, {} registrations an hour between them",
            path.display(),
            policy.connections_per_shared_address,
            policy.shared_registrations_per_hour
        );
        tokio::spawn(silver_relay::watch_shared_addresses(
            state.clone(),
            Duration::from_secs(60),
        ));
    }

    // After the store is open, so this is the policy in force and not the
    // one the command line asked for: an operator can set or clear the
    // token at runtime (`admin invite`), and that is what the relay obeys.
    if state.invite_token().is_some() {
        info!("registration requires an invite token");
    } else {
        info!("registration is open");
    }

    // Days to seconds, without the multiplication panicking under overflow
    // checks on a number an operator typed.
    let ttl = Duration::from_secs(args.message_ttl_days.saturating_mul(86_400));
    tokio::spawn(expire_periodically(
        state.clone(),
        ttl,
        Duration::from_secs(3600),
    ));

    // One certificate store for the TLS listener and the metrics, which
    // report the certificate's expiry.
    let cert_store = match transport {
        Transport::Plain => None,
        _ => Some(CertStore::new()),
    };
    if let Some(socket) = &args.admin_socket {
        #[cfg(unix)]
        {
            info!("administration on {}", socket.display());
            let admin =
                silver_relay::admin::serve_unix(socket.clone(), state.clone(), cert_store.clone());
            tokio::spawn(async move {
                if let Err(e) = admin.await {
                    tracing::error!("admin socket: {e:#}");
                }
            });
        }
        #[cfg(not(unix))]
        anyhow::bail!(
            "--admin-socket {} needs a Unix socket, which this system has none of",
            socket.display()
        );
    }
    if let Some(metrics_addr) = &args.metrics_listen {
        let metrics_listener = TcpListener::bind(metrics_addr)
            .await
            .with_context(|| format!("binding the metrics listener {metrics_addr}"))?;
        info!(
            "metrics at http://{}/metrics",
            metrics_listener.local_addr()?
        );
        tokio::spawn(silver_relay::metrics::serve(
            metrics_listener,
            state.clone(),
            cert_store.clone(),
        ));
    }

    let listener = TcpListener::bind(&args.listen).await?;
    let addr = listener.local_addr()?;
    // Interrupted at the terminal, or stopped by the service manager:
    // either way, connections are closed and the database shut cleanly
    // rather than the process killed in the middle of a write.
    let shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            match signal(SignalKind::terminate()) {
                Ok(mut term) => {
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = term.recv() => {}
                    }
                }
                Err(_) => {
                    let _ = tokio::signal::ctrl_c().await;
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        info!("shutting down");
    };
    let path = silver_protocol::wire::WS_PATH;
    match transport {
        Transport::Plain => {
            info!("relay listening on ws://{addr}{path}");
            serve(listener, state, shutdown).await
        }
        Transport::Files { cert, key } => {
            let store = cert_store
                .clone()
                .expect("a certificate store whenever TLS is on");
            let loaded = tls::load_pem(&cert, &key)?;
            info!(
                "relay listening on wss://{addr}{path} with the certificate for {} from {}, valid until {}",
                tls::dns_names(&loaded.cert[0]).join(", "),
                cert.display(),
                tls::expiry_text(&loaded.cert[0])
            );
            store.set_current(loaded);
            tokio::spawn(tls::watch_files(
                store.clone(),
                cert,
                key,
                tls::FILE_CHECK_EVERY,
            ));
            let config = tls::server_config(store)?;
            tls::serve_tls(listener.into_std()?, config, state, shutdown).await
        }
        Transport::Acme(acme) => {
            let store = cert_store
                .clone()
                .expect("a certificate store whenever TLS is on");
            info!(
                "relay listening on wss://{addr}{path}; certificate for {} from {}, kept in {}",
                acme.domains.join(", "),
                acme.directory,
                acme.cache.display()
            );
            // The listener must be up before the order: validation connects
            // to it. Until the first certificate arrives, handshakes fail.
            let config = tls::server_config(store.clone())?;
            tokio::spawn(silver_relay::acme::run(acme, store));
            tls::serve_tls(listener.into_std()?, config, state, shutdown).await
        }
    }
}
