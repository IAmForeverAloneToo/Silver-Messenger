//! Pairing by short code from the interface (`docs/design/pairing.md`):
//! `/invite code` shows a code such as `417-maple-walnut` for the other
//! person to type into `/add code`. When the codes match, each side is
//! shown who the other is and asked whether the code went between them in
//! person or on a call; `/pair yes` adds them marked verified, `/pair add`
//! adds them without the mark, `/pair no` adds nobody.

use silver_client::pairing::{PairEvent, PairStart};
use silver_protocol::pairing::{Code, Offer};

use super::*;

/// How long an offer waits for `/pair yes`, `/pair add` or `/pair no`.
const OFFER_PATIENCE: Duration = Duration::from_secs(10 * 60);

const ANSWERS: &str = "/pair yes adds them marked verified; /pair add adds them without the mark; /pair no adds nobody.";

/// Where a pairing stands.
pub(super) enum Pairing {
    /// Talking to the relay: the task forwarding the pairing's events,
    /// which ends the pairing when aborted.
    Running { _task: Task, code: Option<String> },
    /// The other side's offer is in; waiting for the person's answer.
    Offered { offer: Box<Offer>, at: Instant },
}

/// The task that forwards a pairing's events; dropping it ends the
/// pairing, since the pairing stops once nobody reads its events.
pub(super) struct Task(tokio::task::JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl App {
    /// `/invite code [your name]`.
    pub(super) fn cmd_invite_code(&mut self, name: &[&str]) {
        self.start_pairing(PairStart::Open, name);
    }

    /// `/add code <code> [your name]`.
    pub(super) fn cmd_add_code(&mut self, args: &[&str]) {
        // The code may have been typed with spaces between its parts; the
        // name, if any, follows its two words.
        let (code, name) = if args.len() >= 3 && args[0].bytes().all(|b| b.is_ascii_digit()) {
            (args[..3].join(" "), &args[3..])
        } else if let Some((first, rest)) = args.split_first() {
            (first.to_string(), rest)
        } else {
            self.toast("Usage: /add code <code> [your name], with the code the other person shows, such as 417-maple-walnut");
            return;
        };
        match code.parse::<Code>() {
            Ok(code) => self.start_pairing(PairStart::Join(code), name),
            Err(e) => self.toast(format!("That is not a pairing code: {e}.")),
        }
    }

    fn start_pairing(&mut self, start: PairStart, name: &[&str]) {
        if !self.client.can_pair() {
            self.system(
                Level::Warn,
                "Your relay does not offer pairing by code (it needs a relay from 1.2.0 on). Use /invite and /add with the invite link instead.",
            );
            self.select(0);
            return;
        }
        if let Some(Pairing::Running { .. }) = &self.pairing {
            self.toast("A pairing is already running; /pair cancel ends it.");
            return;
        }
        let name = silver_client::files::printable(&name.join(" "), 64);
        let mut offer = Offer::new(
            self.account,
            self.relay_url.clone(),
            (!name.trim().is_empty()).then(|| name.trim().to_owned()),
        );
        if self.me != self.account {
            offer.device = self.client.devices().and_then(|shared| {
                let devices = shared.lock().unwrap_or_else(|e| e.into_inner());
                devices.certificate().cloned()
            });
        }
        let opener = matches!(start, PairStart::Open);
        let mut events = self.client.pair(start, offer);
        let tx = self.internal_tx.clone();
        let task = tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                if tx.send(Internal::Pair(event)).await.is_err() {
                    return;
                }
            }
        });
        self.pairing = Some(Pairing::Running {
            _task: Task(task),
            code: None,
        });
        if opener {
            self.toast("Asking the relay for a code…");
        } else {
            self.toast("Joining the pairing…");
        }
    }

    pub(super) fn on_pair(&mut self, event: PairEvent) {
        match event {
            PairEvent::Code(code) => {
                let text = code.to_string();
                if let Some(Pairing::Running { code, .. }) = &mut self.pairing {
                    *code = Some(text.clone());
                }
                self.system(Level::Info, "Your pairing code:");
                self.system(Level::Code, format!("    {text}"));
                self.system(
                    Level::Info,
                    format!(
                        "Read it to them in person or on a call; they type /add code {text}. It works once, for ten minutes. /pair cancel ends it."
                    ),
                );
                self.toast(format!("Pairing code: {text}"));
                self.select(0);
            }
            PairEvent::Failed(why) => {
                self.pairing = None;
                self.system(Level::Warn, format!("Pairing ended: {why}"));
                self.toast("Pairing ended; see System.");
                self.select(0);
            }
            PairEvent::Offer(offer) => self.on_pair_offer(offer),
        }
    }

    fn on_pair_offer(&mut self, mut offer: Box<Offer>) {
        if offer.account == self.me || offer.account == self.account {
            self.pairing = None;
            self.system(
                Level::Warn,
                "Pairing ended: the other side is your own account. Link a computer with /devices link instead.",
            );
            self.select(0);
            return;
        }
        // Whoever is on the other side chose these; they are shown, and the
        // name may become an alias, so they are kept to what one can be.
        offer.name = offer
            .name
            .as_deref()
            .map(|n| silver_client::files::printable(n, 64).trim().to_owned())
            .filter(|n| !n.is_empty());
        let who = match &offer.name {
            Some(name) => format!("{name} ({})", offer.account),
            None => offer.account.to_string(),
        };
        self.system(
            Level::Info,
            format!("The code matched: the other side is {who}."),
        );
        if offer.relay != self.relay_url {
            let relay = silver_client::files::one_line(&offer.relay);
            self.system(
                Level::Warn,
                format!(
                    "They say they use the relay {relay}, but you paired on {}: messages only reach them if you both use the same one.",
                    self.relay_url
                ),
            );
        }
        self.system(
            Level::Info,
            format!("Did you read the code to each other in person or on a call? {ANSWERS}"),
        );
        self.toast("The code matched: /pair yes, /pair add or /pair no");
        self.pairing = Some(Pairing::Offered {
            offer,
            at: Instant::now(),
        });
        self.select(0);
    }

    /// `/pair yes|add|no|cancel`, and `/pair` alone for where it stands.
    pub(super) fn cmd_pair(&mut self, args: &[&str]) {
        if let Some(Pairing::Offered { at, .. }) = &self.pairing
            && at.elapsed() > OFFER_PATIENCE
        {
            self.pairing = None;
        }
        match args.first().map(|a| a.to_ascii_lowercase()).as_deref() {
            None => {
                let text = match &self.pairing {
                    None => "No pairing is running. /invite code shows a code to read to someone; /add code <code> takes theirs.".to_owned(),
                    Some(Pairing::Running { code: Some(code), .. }) => {
                        format!("Waiting for them to type /add code {code}. /pair cancel ends it.")
                    }
                    Some(Pairing::Running { code: None, .. }) => {
                        "Talking to the relay. /pair cancel ends it.".to_owned()
                    }
                    Some(Pairing::Offered { offer, .. }) => {
                        format!("{} matched your code. {ANSWERS}", offer.account)
                    }
                };
                self.system(Level::Info, text);
                self.select(0);
            }
            Some("cancel") | Some("stop") => {
                if self.pairing.take().is_some() {
                    self.toast("Pairing ended.");
                } else {
                    self.toast("No pairing is running.");
                }
            }
            Some(answer @ ("yes" | "add" | "no")) => {
                let Some(Pairing::Offered { .. }) = &self.pairing else {
                    self.toast("Nothing to answer: no code has matched.");
                    return;
                };
                // Like /verify ok, the mark says the person vouches for
                // how the code travelled; a pasted line is someone else
                // saying so.
                if answer == "yes" && !self.typed_it_themselves("marking a contact verified") {
                    return;
                }
                let Some(Pairing::Offered { offer, .. }) = self.pairing.take() else {
                    return;
                };
                if answer == "no" {
                    self.toast("Not added.");
                    return;
                }
                let mark = (answer == "yes").then_some(silver_client::VerifiedHow::Code);
                let user_id = offer.account;
                let alias = match self.contact_index(&user_id) {
                    Some(i) => {
                        self.select(i + 1);
                        None
                    }
                    None => offer.name.clone(),
                };
                self.adding = Some((user_id, self.selected_pane()));
                self.lookup_contact_marked(user_id, alias, mark);
            }
            Some(_) => self.toast("Usage: /pair, /pair yes, /pair add, /pair no, /pair cancel"),
        }
    }
}
