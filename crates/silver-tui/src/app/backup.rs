//! Backups from inside the client (`docs/design/onboarding.md` section 3):
//! `/backup` says when the last one was made and what the plan is;
//! `/backup setup <folder>` draws twelve recovery words, shows them once,
//! and from then on the client writes a backup into that folder on its
//! own, daily or weekly, keeping the newest three.
//!
//! The words are stretched once, off the interface thread, and the key
//! kept in the configuration; nothing asks for them again until a
//! restore. A backup under a passphrase of one's own is still
//! `silver --export-backup`.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use silver_client::backup::{BackupKey, BackupPlan, Every};

use super::*;

/// How long after a planned backup failed the next try is made.
const RETRY_AFTER: Duration = Duration::from_secs(60 * 60);

/// A backup older than this, or none, is mentioned at start.
const REMIND_AFTER_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// And mentioned once a week at most.
const REMIND_EVERY_MS: u64 = 7 * 24 * 60 * 60 * 1000;

const USAGE: &str = "Usage: /backup, /backup setup <folder> [daily|weekly], /backup now, /backup daily|weekly|off, /backup history on|off, /backup forget";

/// What the background work on a backup came back with.
pub(super) enum BackupOutcome {
    /// The words were stretched for a new plan; the first backup follows.
    Planned(Result<BackupPlan, String>),
    /// A backup was written, or not.
    Written {
        automatic: bool,
        result: Result<(PathBuf, usize), String>,
    },
}

impl App {
    pub(super) fn cmd_backup(&mut self, args: &[&str]) {
        let config = self.store.load_config().unwrap_or_default();
        match args.first().map(|a| a.to_ascii_lowercase()).as_deref() {
            None | Some("status") => self.backup_status(&config),
            Some("setup") => {
                let Some(folder) = args.get(1) else {
                    self.toast("Usage: /backup setup <folder> [daily|weekly]");
                    return;
                };
                let every = match args.get(2).map(|a| a.to_ascii_lowercase()).as_deref() {
                    None | Some("daily") | Some("day") => Every::Day,
                    Some("weekly") | Some("week") => Every::Week,
                    Some(_) => {
                        self.toast("Usage: /backup setup <folder> [daily|weekly]");
                        return;
                    }
                };
                self.setup_backups(commands::expand_home(folder), every, &config);
            }
            Some("now") => match config.backup {
                Some(plan) => self.write_backup(plan, false),
                None => self.toast(
                    "No backup folder yet: /backup setup <folder>, or silver --export-backup <file> for one under a passphrase.",
                ),
            },
            Some(word @ ("daily" | "weekly" | "off")) => {
                let every = match word {
                    "daily" => Every::Day,
                    "weekly" => Every::Week,
                    _ => Every::Never,
                };
                self.change_plan(|plan| plan.every = every, |plan| {
                    format!(
                        "Backups into {}: {}.",
                        plan.folder.display(),
                        plan.every.word()
                    )
                });
            }
            Some("history") => {
                let on = match args.get(1).map(|a| a.to_ascii_lowercase()).as_deref() {
                    Some("on") => true,
                    Some("off") => false,
                    _ => {
                        self.toast("Usage: /backup history on|off");
                        return;
                    }
                };
                self.change_plan(|plan| plan.history = on, |plan| {
                    if plan.history {
                        "Backups now hold the history with every contact too.".to_owned()
                    } else {
                        "Backups now hold no history: identity, contacts, groups and settings."
                            .to_owned()
                    }
                });
            }
            Some("forget") => {
                let mut config = config;
                let Some(plan) = config.backup.take() else {
                    self.toast("There is no backup plan to forget.");
                    return;
                };
                if let Err(e) = self.store.save_config(&config) {
                    self.toast(format!("Could not save config: {e}"));
                    return;
                }
                self.system(
                    Level::Info,
                    format!(
                        "No more backups are written by themselves. The ones in {} stay, and open with the recovery words they were made with.",
                        plan.folder.display()
                    ),
                );
            }
            Some(_) => self.toast(USAGE),
        }
    }

    fn backup_status(&mut self, config: &silver_client::Config) {
        let last = match (config.last_backup_ms, &config.last_backup_path) {
            (Some(at), Some(path)) => {
                format!("Last backup: {}, {}.", ui::stamp(at), path.display())
            }
            (Some(at), None) => format!("Last backup: {}.", ui::stamp(at)),
            _ => "No backup has been made from this directory yet.".to_owned(),
        };
        self.system(Level::Info, last);
        match &config.backup {
            Some(plan) => self.system(
                Level::Info,
                format!(
                    "Planned backups into {}: {}, {}, the newest {} kept, under the recovery words shown at /backup setup.",
                    plan.folder.display(),
                    plan.every.word(),
                    if plan.history {
                        "with history"
                    } else {
                        "without history"
                    },
                    silver_client::backup::KEEP
                ),
            ),
            None => self.system(
                Level::Info,
                "No planned backups. /backup setup <folder> writes one now and then daily on its own, under twelve recovery words you write down.",
            ),
        }
        self.system(
            Level::Info,
            "A backup holds your identity, contacts, devices, block list, settings and the names of your groups; with history, every chat with a contact too. Groups themselves cannot be restored: their admins add you again.",
        );
        self.select(0);
    }

    fn setup_backups(&mut self, folder: PathBuf, every: Every, config: &silver_client::Config) {
        if self.backup_running {
            self.toast("A backup is being written; try again in a moment.");
            return;
        }
        if folder.as_os_str().is_empty() {
            self.toast("Usage: /backup setup <folder> [daily|weekly]");
            return;
        }
        // Inside the data directory a backup would be lost with it, and
        // copied into every backup after it.
        if let (Ok(root), Ok(target)) = (
            self.store.root().canonicalize(),
            std::fs::create_dir_all(&folder).and_then(|()| folder.canonicalize()),
        ) && target.starts_with(&root)
        {
            self.toast(
                "Pick a folder outside the data directory: a backup is for when it is lost.",
            );
            return;
        }
        let words = silver_client::new_recovery_words();
        let history = config.backup.as_ref().is_some_and(|p| p.history);
        // Shown once, here, and kept nowhere: the key they stretch to is
        // what the client keeps.
        self.system(
            Level::Warn,
            "Your recovery words. Write them down on paper now and keep them apart from this computer: they are the only way to open these backups, and they are not shown again.",
        );
        self.system(Level::Code, format!("    {}", words.as_str()));
        self.system(
            Level::Info,
            format!(
                "Backups go into {}, {}. To restore, start silver on the new computer, choose \"Restore from a backup\", and type the words (the first four letters of each are enough).",
                folder.display(),
                every.word()
            ),
        );
        self.select(0);
        self.backup_running = true;
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                BackupKey::derive(&words)
                    .map(|key| BackupPlan {
                        folder,
                        every,
                        history,
                        key,
                    })
                    .map_err(|e| e.to_string())
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            let _ = tx
                .send(Internal::Backup(BackupOutcome::Planned(result)))
                .await;
        });
    }

    /// Change the plan with `edit`, save it, and say `said` of it.
    fn change_plan(
        &mut self,
        edit: impl FnOnce(&mut BackupPlan),
        said: impl FnOnce(&BackupPlan) -> String,
    ) {
        let mut config = self.store.load_config().unwrap_or_default();
        let Some(plan) = config.backup.as_mut() else {
            self.toast("No backup folder yet: /backup setup <folder> first.");
            return;
        };
        edit(plan);
        let line = said(plan);
        if let Err(e) = self.store.save_config(&config) {
            self.toast(format!("Could not save config: {e}"));
            return;
        }
        self.system(Level::Info, line);
        self.select(0);
    }

    /// Write a backup under `plan` in the background.
    fn write_backup(&mut self, plan: BackupPlan, automatic: bool) {
        if self.backup_running {
            if !automatic {
                self.toast("A backup is being written already.");
            }
            return;
        }
        self.backup_running = true;
        if !automatic {
            self.toast("Writing a backup…");
        }
        let store = self.store.clone();
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                silver_client::write_planned_backup(&store, &plan).map_err(|e| format!("{e:#}"))
            })
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
            let _ = tx
                .send(Internal::Backup(BackupOutcome::Written {
                    automatic,
                    result,
                }))
                .await;
        });
    }

    pub(super) fn on_backup(&mut self, outcome: BackupOutcome) {
        self.backup_running = false;
        match outcome {
            BackupOutcome::Planned(Err(e)) => {
                self.system(
                    Level::Warn,
                    format!("Could not set up backups: {e}. Nothing was saved; the words above open nothing."),
                );
            }
            BackupOutcome::Planned(Ok(plan)) => {
                let mut config = self.store.load_config().unwrap_or_default();
                config.backup = Some(plan.clone());
                if let Err(e) = self.store.save_config(&config) {
                    self.system(
                        Level::Warn,
                        format!(
                            "Could not save the backup plan: {e}. The words above open nothing yet."
                        ),
                    );
                    return;
                }
                self.write_backup(plan, false);
            }
            BackupOutcome::Written { automatic, result } => match result {
                Ok((path, lines)) => {
                    self.backup_retry_at = None;
                    let mut config = self.store.load_config().unwrap_or_default();
                    config.last_backup_ms = Some(now_ms());
                    config.last_backup_path = Some(path.clone());
                    if let Err(e) = self.store.save_config(&config) {
                        self.toast(format!("Could not save config: {e}"));
                    }
                    if !automatic {
                        let history = if lines > 0 {
                            format!(" with {lines} line(s) of history")
                        } else {
                            String::new()
                        };
                        self.system(
                            Level::Info,
                            format!("Backup written{history}: {}", path.display()),
                        );
                        self.toast("Backup written.");
                    }
                }
                Err(e) => {
                    self.backup_retry_at = Some(Instant::now() + RETRY_AFTER);
                    self.system(
                        Level::Warn,
                        format!(
                            "Could not write a backup: {e}.{}",
                            if automatic {
                                " Trying again in an hour; /backup now tries at once."
                            } else {
                                ""
                            }
                        ),
                    );
                }
            },
        }
    }

    /// On the tick: write a planned backup when one is due.
    pub(super) fn backup_if_due(&mut self) {
        if self.backup_running
            || self.backup_retry_at.is_some_and(|at| Instant::now() < at)
            || self.last_backup_check.elapsed() < Duration::from_secs(60)
        {
            return;
        }
        self.last_backup_check = Instant::now();
        let Ok(config) = self.store.load_config() else {
            return;
        };
        if let Some(plan) = config.backup
            && plan.due(config.last_backup_ms, now_ms())
        {
            self.write_backup(plan, true);
        }
    }

    /// After a restore at first start: what it brought back, and whom to
    /// ask about the groups it could not.
    pub fn note_restore(&mut self, lines: Vec<String>) {
        if lines.is_empty() {
            return;
        }
        for (i, line) in lines.into_iter().enumerate() {
            self.system(if i == 1 { Level::Warn } else { Level::Info }, line);
        }
        self.select(0);
    }

    /// At start: say so when there is no recent backup and nothing will
    /// make one, once a week at most.
    pub(super) fn remind_backup(&mut self) {
        let Ok(mut config) = self.store.load_config() else {
            return;
        };
        let now = now_ms();
        if config.backup.is_some()
            || (self.contacts.is_empty() && self.group_list.is_empty())
            || config
                .last_backup_ms
                .is_some_and(|at| at.saturating_add(REMIND_AFTER_MS) > now)
            || config
                .backup_reminded_ms
                .is_some_and(|at| at.saturating_add(REMIND_EVERY_MS) > now)
        {
            return;
        }
        let since = match config.last_backup_ms {
            Some(at) => format!("The last backup was on {}.", ui::day(at)),
            None => "There is no backup of this identity yet.".to_owned(),
        };
        self.system(
            Level::Info,
            format!(
                "{since} If this computer is lost, so are your identity and contacts: /backup setup <folder> keeps one up to date on its own."
            ),
        );
        config.backup_reminded_ms = Some(now);
        let _ = self.store.save_config(&config);
    }
}
