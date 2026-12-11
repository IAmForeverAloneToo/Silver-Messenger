//! Groups in the terminal client: the panes, the commands, and the flows
//! between the groups engine (synchronous, owned by the app) and the relay
//! (asynchronous, through the client). Anything that commits goes: stage
//! in the engine, ask the sequencer in a task, then merge or discard when
//! the answer comes back as an [`Internal`] event.

use std::path::PathBuf;

use silver_client::groups::{
    Change, Created, GroupEvent, GroupLink, GroupState, Groups, Outgoing, Staged,
};
use silver_client::{ClientError, GroupError, KeyPackageStatus, PostAnswer, SequencerAnswer};
use silver_protocol::bundle::capability as bundle_capability;
use silver_protocol::group::{GroupBody, GroupId, GroupKind};
use silver_protocol::wire::feature;

use super::*;

/// Why a commit was staged: what to say when the sequencer answers.
#[derive(Clone, Debug)]
pub(super) enum Purpose {
    Create,
    Add(Vec<UserId>),
    /// An add for someone who presented a valid invite link.
    Join(UserId),
    Remove(Vec<UserId>),
    /// A commit taking a member who left out of the tree.
    Leave(UserId),
    Rename(String),
    Admin {
        user: UserId,
        admin: bool,
    },
    Refresh,
    Rejoin(UserId),
    /// A device of this identity's added to, or taken out of, the group:
    /// nothing to say in the group, since its members are identities.
    Device(UserId),
    /// The group mailbox capability of the epoch the group stands at,
    /// filled in after a commit from an older client (section 13.11).
    Mailbox,
}

/// A change to the group mailboxes read, for the connection.
pub(super) enum WatchOp {
    Watch(silver_client::MailboxWatch),
    Unwatch(GroupId),
}

/// Key package deposits wait this long after the relay said the deposit
/// ran low, since a relay takes one deposit a minute.
const REDEPOSIT_AFTER: Duration = Duration::from_secs(61);
/// How often groups due for a self-update are looked for.
const MAINTENANCE_EVERY: Duration = Duration::from_secs(60);

impl App {
    // --- panes ---------------------------------------------------------------

    /// The group whose pane is selected, if a group's is.
    pub fn selected_group(&self) -> Option<GroupId> {
        match self.selected_pane() {
            super::Pane::Group(group) => Some(group),
            _ => None,
        }
    }

    /// The pane index of `group`, if it is listed.
    fn group_pane(&self, group: &GroupId) -> Option<usize> {
        self.pane_index(super::Pane::Group(*group))
    }

    /// The groups the chat list shows: everything but invitations, oldest
    /// first. The selection follows its pane through the change; one
    /// whose pane went lands on the last entry.
    pub(super) fn refresh_group_list(&mut self) {
        let before = self.selected_pane();
        let mut groups: Vec<(u64, GroupId)> = self
            .groups
            .list()
            .filter(|(_, r)| !matches!(r.state, GroupState::Invited { .. }))
            .map(|(id, r)| (r.created_at_ms, *id))
            .collect();
        groups.sort();
        self.group_list = groups.into_iter().map(|(_, id)| id).collect();
        for group in &self.group_list {
            self.group_threads.entry(*group).or_default();
        }
        self.number_waiting();
        self.selected = self
            .pane_index(before)
            .unwrap_or_else(|| self.selected.min(self.pane_count() - 1));
    }

    pub fn group_name(&self, group: &GroupId) -> String {
        self.groups
            .get(group)
            .map(|r| r.display_name())
            .unwrap_or_else(|| format!("group {}…", group.short()))
    }

    /// What a group's row and title say after the name.
    pub fn group_state_label(&self, group: &GroupId) -> Option<&'static str> {
        match self.groups.get(group)?.state {
            GroupState::Active => None,
            GroupState::Invited { .. } => Some("invited"),
            GroupState::Left => Some("left"),
            GroupState::Removed { .. } => Some("removed"),
            GroupState::Broken { .. } => Some("broken"),
            GroupState::OutOfSync { .. } => Some("out of sync"),
        }
    }

    /// Members of a group as shown: the count and whether we are an admin.
    pub fn group_title(&self, group: &GroupId) -> String {
        let name = self.group_name(group);
        let Some(record) = self.groups.get(group) else {
            return format!(" # {name} ");
        };
        let mut parts = vec![
            format!("# {name}"),
            format!("{} members", record.identities().len()),
        ];
        if record.is_admin(&self.account) {
            parts.push("you are an admin".into());
        }
        if let Some(state) = self.group_state_label(group) {
            parts.push(state.into());
        }
        if self.has_older_lines(&Conversation::Group(*group)) {
            parts.push("older lines in the file".into());
        }
        format!(" {} ", parts.join(" · "))
    }

    /// A member's name as the group pane shows it.
    pub fn member_name(&self, user: &UserId) -> String {
        if *user == self.account || *user == self.me {
            "you".into()
        } else {
            self.contact_name(user)
        }
    }

    /// Group invitations waiting for a yes or a no, each an entry of the
    /// chat list (`docs/design/requests.md`).
    pub fn invitations(&self) -> Vec<silver_client::HeldWelcome> {
        self.groups.invitations()
    }

    // --- commands ------------------------------------------------------------

    pub(super) fn cmd_group(&mut self, args: &[&str]) {
        let usage = "Usage: /group new <name> · add <contact> · remove <member> · leave · members · invite [copy] · join <link> · link reset · admin add|remove <member> · rename <name> · info · rejoin · forget";
        let Some(sub) = args.first().map(|s| s.to_ascii_lowercase()) else {
            self.toast(usage);
            return;
        };
        let rest = &args[1..];
        match sub.as_str() {
            "new" | "create" => self.group_new(&rest.join(" ")),
            "add" => self.group_add(rest),
            "remove" | "kick" => self.group_remove(rest),
            "leave" => self.group_leave(),
            "members" | "who" => self.group_members(),
            "invite" | "link"
                if rest
                    .first()
                    .is_some_and(|a| a.eq_ignore_ascii_case("reset")) =>
            {
                self.group_link_reset()
            }
            "invite" | "link" if rest.first().is_some_and(|a| a.eq_ignore_ascii_case("copy")) => {
                self.group_invite_copy()
            }
            "invite" | "link" => self.group_invite(),
            "join" => self.group_join(rest),
            "admin" => self.group_admin(rest),
            "rename" | "name" => self.group_rename(&rest.join(" ")),
            "info" => self.group_info(),
            "rejoin" | "resync" => self.group_rejoin(),
            "forget" => self.group_forget(),
            _ => self.toast(usage),
        }
    }

    /// The selected group, or a toast saying to select one.
    fn group_here(&mut self) -> Option<GroupId> {
        let group = self.selected_group();
        if group.is_none() {
            self.toast("Select a group first (or /group new <name> to make one).");
        }
        group
    }

    fn relay_serves_groups(&mut self) -> bool {
        if self.client.relay_supports(feature::GROUPS) {
            return true;
        }
        if self.connection != Connection::Connected {
            self.toast("Not connected; groups need the relay.");
        } else {
            self.system(
                Level::Warn,
                "This relay does not serve groups; it needs Silver Messenger 0.9.0 or later.",
            );
            self.toast("The relay is too old for groups; see System.");
        }
        false
    }

    fn group_new(&mut self, name: &str) {
        let name = name.trim();
        if name.is_empty() {
            self.toast("Usage: /group new <name>");
            return;
        }
        if !self.relay_serves_groups() {
            return;
        }
        match self.groups.create(name, now_ms()) {
            Ok(created) => {
                self.refresh_group_list();
                self.run_create(created);
            }
            Err(e) => self.toast(format!("Could not create the group: {e}")),
        }
    }

    /// A contact by alias, id or unique id prefix, through the one
    /// resolver every command that names a person uses; the reason when
    /// none.
    fn resolve_contact(&self, who: &str) -> Result<usize, String> {
        let id = self.resolve_person(who, super::People::Contacts)?;
        self.contact_index(&id)
            .ok_or_else(|| "No such contact; /add them first.".to_owned())
    }

    /// A member of `group` by alias, id or unique id prefix.
    fn resolve_member(&self, group: &GroupId, who: &str) -> Option<UserId> {
        let record = self.groups.get(group)?;
        let who = who.trim();
        let by_alias = self
            .contacts
            .iter()
            .find(|c| {
                c.alias
                    .as_deref()
                    .is_some_and(|a| a.eq_ignore_ascii_case(who))
            })
            .map(|c| c.user_id)
            .filter(|id| record.members.iter().any(|m| m.user == *id));
        if by_alias.is_some() {
            return by_alias;
        }
        if let Ok(id) = who.parse::<UserId>() {
            return record.is_member(&id).then_some(id);
        }
        let matches: Vec<UserId> = record
            .identities()
            .into_iter()
            .filter(|u| u.to_string().starts_with(who))
            .collect();
        match matches.as_slice() {
            [one] => Some(*one),
            _ => None,
        }
    }

    fn group_add(&mut self, args: &[&str]) {
        let Some(group) = self.group_here() else {
            return;
        };
        if args.is_empty() {
            self.toast("Usage: /group add <contact alias or id>");
            return;
        }
        if !self.relay_serves_groups() {
            return;
        }
        let index = match self.resolve_contact(&args.join(" ")) {
            Ok(index) => index,
            Err(why) => {
                self.toast(why);
                return;
            }
        };
        let contact = &self.contacts[index];
        let name = contact.display_name();
        let user = contact.user_id;
        if contact.revoked {
            self.toast(format!("{name}'s identity is revoked."));
            return;
        }
        if !contact
            .bundle
            .as_ref()
            .is_some_and(|b| b.advertises(bundle_capability::GROUPS))
        {
            self.system(
                Level::Warn,
                format!(
                    "{name}'s client has not shown that it takes part in groups: it needs Silver Messenger 0.9.0 or later, and to have connected since updating. /refresh asks the relay again."
                ),
            );
            self.toast(format!("{name} cannot be added to groups yet; see System."));
            return;
        }
        if self.groups.has_staged(&group) {
            self.toast("A change to this group is on its way; try again in a moment.");
            return;
        }
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        self.toast(format!("Asking the relay for {name}'s key packages…"));
        tokio::spawn(async move {
            // Every device of theirs gets a leaf of its own: the list
            // comes with their bundle, and each device deposits its own
            // key packages under its own id.
            let devices: Vec<UserId> = match client.lookup_full(user).await {
                Ok(lookup) => lookup
                    .bundle
                    .map(|b| b.devices.iter().map(|d| d.device).collect())
                    .unwrap_or_default(),
                Err(_) => Vec::new(),
            };
            let mut packages = Vec::new();
            for id in std::iter::once(user).chain(devices) {
                let result = client.key_package_for(id).await.map_err(|e| e.to_string());
                packages.push((id, result));
            }
            let _ = tx
                .send(Internal::KeyPackagesFor {
                    group,
                    user,
                    packages,
                })
                .await;
        });
    }

    /// The relay answered for `user` and each device of theirs, in that
    /// order. Their own key package is a must; a device's may be missing,
    /// in which case the rest are added and the device is left for one of
    /// theirs to add.
    pub(super) fn on_key_packages_for(
        &mut self,
        group: GroupId,
        user: UserId,
        packages: Vec<(UserId, KeyPackageAnswer)>,
    ) {
        let name = self.contact_name(&user);
        let mut verified = Vec::new();
        let mut left_out = 0;
        for (id, result) in packages {
            let primary = id == user;
            let package = match result {
                Ok(Some((package, _))) => package,
                Ok(None) if primary => {
                    self.toast(format!(
                        "{name} has no key package on the relay; they need to connect once with a client that takes part in groups."
                    ));
                    return;
                }
                Err(e) if primary => {
                    self.toast(format!("Could not get {name}'s key package: {e}"));
                    return;
                }
                Ok(None) | Err(_) => {
                    left_out += 1;
                    continue;
                }
            };
            match self
                .groups
                .verify_key_package(&user, &package.data, now_ms())
            {
                Ok(bytes) => verified.push(bytes),
                Err(e) if primary => {
                    self.system(
                        Level::Warn,
                        format!(
                            "The relay handed out a key package for {name} that does not check out ({e}); nobody was added."
                        ),
                    );
                    self.toast(format!("{name}'s key package is not valid; see System."));
                    return;
                }
                Err(e) => {
                    self.system(
                        Level::Warn,
                        format!(
                            "The relay handed out a key package for a device of {name}'s ({}…) that does not check out ({e}); the device was left out.",
                            id.short()
                        ),
                    );
                    left_out += 1;
                }
            }
        }
        if left_out > 0 {
            self.system(
                Level::Info,
                format!(
                    "{left_out} device(s) of {name}'s had no usable key package on the relay and were left out; one of their devices can add them later."
                ),
            );
        }
        match self.groups.stage_add(&group, &verified) {
            Ok(staged) => self.run_staged(staged, Purpose::Add(vec![user])),
            Err(GroupError::AlreadyAMember(_)) => {
                // The usual way here: they restored a backup or set this
                // computer up again, and ask to be added back. Their old
                // place in the group is still there and no longer reaches
                // them; only taking it away lets the new one in.
                let group_name = self.group_name(&group);
                self.system(
                    Level::Info,
                    format!(
                        "{name} is in {group_name} already. If they restored a backup or set their computer up again, that place no longer reaches them: /group remove {name}, then /group add {name}, brings them back in."
                    ),
                );
                self.toast(format!("{name} is a member already; see System."));
            }
            Err(e) => self.toast(format!("Could not add {name}: {e}")),
        }
    }

    fn group_remove(&mut self, args: &[&str]) {
        let Some(group) = self.group_here() else {
            return;
        };
        if args.is_empty() {
            self.toast("Usage: /group remove <member>");
            return;
        }
        let Some(user) = self.resolve_member(&group, &args.join(" ")) else {
            self.toast("No such member; /group members lists them.");
            return;
        };
        match self.groups.stage_remove(&group, &[user]) {
            Ok(staged) => self.run_staged(staged, Purpose::Remove(vec![user])),
            Err(e) => self.toast(format!("Could not remove {}: {e}", self.member_name(&user))),
        }
    }

    fn group_leave(&mut self) {
        let Some(group) = self.group_here() else {
            return;
        };
        let name = self.group_name(&group);
        match self.groups.leave(&group) {
            Ok(outgoing) => {
                self.note_in_group(
                    group,
                    "you left; an admin's next change takes you out of the tree",
                );
                self.fan_out(group, outgoing, None, None, None);
                self.toast(format!(
                    "Left {name}. /group forget removes it from the list."
                ));
            }
            Err(e) => self.toast(format!("Could not leave: {e}")),
        }
    }

    fn group_members(&mut self) {
        let Some(group) = self.group_here() else {
            return;
        };
        let Some(record) = self.groups.get(&group).cloned() else {
            return;
        };
        let name = self.group_name(&group);
        let members = record.identities();
        self.system(Level::Info, format!("{name}: {} member(s)", members.len()));
        for user in &members {
            let who = self.member_name(user);
            let verified = self
                .contact_index(user)
                .is_some_and(|i| self.contacts[i].verified);
            let mut notes = Vec::new();
            if record.is_admin(user) {
                notes.push("admin".to_owned());
            }
            if verified {
                notes.push("verified".to_owned());
            }
            let devices = record.devices_of(user).len();
            if devices > 1 {
                notes.push(format!("{devices} devices"));
            }
            let notes = if notes.is_empty() {
                String::new()
            } else {
                format!(" ({})", notes.join(", "))
            };
            self.system(Level::Info, format!("  {who}{notes}  {user}"));
        }
        self.select(0);
    }

    fn group_invite(&mut self) {
        let Some(group) = self.group_here() else {
            return;
        };
        match self
            .groups
            .invite_link(&group, Some(self.relay_url.clone()))
        {
            Ok(link) => {
                let text = link.to_string();
                let name = self.group_name(&group);
                self.system(
                    Level::Info,
                    format!("Invite link for {name} (anyone with it can ask you to add them; /group link reset voids it): {text}"),
                );
                match crate::qr::render(&text) {
                    Ok(rows) => {
                        for row in rows {
                            self.system(Level::Code, row);
                        }
                    }
                    Err(e) => self.system(Level::Warn, format!("No QR code: {e}")),
                }
                self.select(0);
            }
            Err(GroupError::NotAdmin) => self.toast("Only an admin can make an invite link."),
            Err(e) => self.toast(format!("No link: {e}")),
        }
    }

    /// `/group invite copy`: the link on the clipboard instead of the screen.
    fn group_invite_copy(&mut self) {
        let Some(group) = self.group_here() else {
            return;
        };
        match self
            .groups
            .invite_link(&group, Some(self.relay_url.clone()))
        {
            Ok(link) => {
                let name = self.group_name(&group);
                self.copy_text(&link.to_string(), &format!("the invite link for {name}"));
            }
            Err(GroupError::NotAdmin) => self.toast("Only an admin can make an invite link."),
            Err(e) => self.toast(format!("No link: {e}")),
        }
    }

    /// `/group link reset`: a new link secret on this device. No commit:
    /// a link works only with the admin device that made it, so the
    /// links this device handed out stop working and nobody else's
    /// change.
    fn group_link_reset(&mut self) {
        let Some(group) = self.group_here() else {
            return;
        };
        match self.groups.reset_link(&group, Some(self.relay_url.clone())) {
            Ok(link) => {
                self.note_in_group(
                    group,
                    "you reset the invite link; links made before are void",
                );
                self.system(Level::Info, format!("The new invite link: {link}"));
                self.select(0);
            }
            Err(GroupError::NotAdmin) => self.toast("Only an admin can reset the invite link."),
            Err(e) => self.toast(format!("Could not reset the link: {e}")),
        }
    }

    /// `/group join <link>`: say who the link would tell about this
    /// identity, and stop. `/group join confirm` asks to be let in.
    ///
    /// A group link is pasted, so the paste guard alone would only make
    /// the command unusable. What is worth a second look is the
    /// disclosure: the id goes to whoever the link names, and to the
    /// members if they let it in.
    fn group_join(&mut self, args: &[&str]) {
        if args
            .first()
            .is_some_and(|a| a.eq_ignore_ascii_case("confirm") || a.eq_ignore_ascii_case("yes"))
        {
            if let Some(Pending::JoinGroup(link)) =
                self.confirm("joining a group", "/group join <link>", |p| {
                    matches!(p, Pending::JoinGroup(_))
                })
            {
                self.group_join_now(*link);
            }
            return;
        }
        let Some(text) = args.first() else {
            self.toast("Usage: /group join <link>");
            return;
        };
        let link: GroupLink = match text.parse() {
            Ok(link) => link,
            Err(e) => {
                self.toast(format!("Not a group link: {e}"));
                return;
            }
        };
        if !self.relay_serves_groups() {
            return;
        }
        if self.groups.get(&link.group).is_some() {
            self.toast("You are in this group already (or were; /group forget it first).");
            return;
        }
        if let Some(relay) = &link.relay
            && silver_protocol::wire::url_host(relay)
                != silver_protocol::wire::url_host(&self.relay_url)
        {
            self.system(
                Level::Warn,
                format!("The link names another relay ({relay}). Relays do not talk to each other, so the admin has to be on yours."),
            );
        }
        self.system(
            Level::Warn,
            "Asking to join tells the admin your id, whether or not they let you in, and if they do, every member sees it and can write to you.",
        );
        self.system(
            Level::Info,
            format!("  admin    {} ({})", self.contact_name(&link.via), link.via),
        );
        self.confirm_step(Pending::JoinGroup(Box::new(link)), "/group join confirm");
    }

    fn group_join_now(&mut self, link: GroupLink) {
        if !self.relay_serves_groups() {
            return;
        }
        if self.groups.get(&link.group).is_some() {
            self.toast("You are in this group already (or were; /group forget it first).");
            return;
        }
        let via = link.via;
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        self.toast("Looking the admin up…");
        tokio::spawn(async move {
            let result = client.lookup(via).await.map_err(|e| e.to_string());
            let _ = tx.send(Internal::GroupJoinLookup { link, result }).await;
        });
    }

    pub(super) fn on_group_join_lookup(
        &mut self,
        link: GroupLink,
        result: Result<Option<KeyBundle>, String>,
    ) {
        let bundle = match result {
            Ok(Some(bundle)) => bundle,
            Ok(None) => {
                self.toast("The admin the link names has no key on this relay.");
                return;
            }
            Err(e) => {
                self.toast(format!("Could not look the admin up: {e}"));
                return;
            }
        };
        match self
            .groups
            .join_request(&link, (link.via, bundle.dh_public), now_ms())
        {
            Ok(outgoing) => {
                self.fan_out(link.group, outgoing, None, None, None);
                self.system(
                    Level::Info,
                    format!(
                        "Asked {} to add you to the group; their client answers when it is running.",
                        self.contact_name(&link.via)
                    ),
                );
                self.toast("Join request sent.");
            }
            Err(e) => self.toast(format!("Could not ask to join: {e}")),
        }
    }

    fn group_admin(&mut self, args: &[&str]) {
        let Some(group) = self.group_here() else {
            return;
        };
        let (admin, who) = match args {
            [verb, who @ ..] if !who.is_empty() && verb.eq_ignore_ascii_case("add") => {
                (true, who.join(" "))
            }
            [verb, who @ ..] if !who.is_empty() && verb.eq_ignore_ascii_case("remove") => {
                (false, who.join(" "))
            }
            _ => {
                self.toast("Usage: /group admin add|remove <member>");
                return;
            }
        };
        let Some(user) = self.resolve_member(&group, &who) else {
            self.toast("No such member; /group members lists them.");
            return;
        };
        match self.groups.stage_admin(&group, user, admin) {
            Ok(staged) => self.run_staged(staged, Purpose::Admin { user, admin }),
            Err(e) => self.toast(format!("Could not change admins: {e}")),
        }
    }

    fn group_rename(&mut self, name: &str) {
        let Some(group) = self.group_here() else {
            return;
        };
        let name = name.trim();
        if name.is_empty() {
            self.toast("Usage: /group rename <name>");
            return;
        }
        match self.groups.stage_rename(&group, name) {
            Ok(staged) => self.run_staged(staged, Purpose::Rename(name.to_owned())),
            Err(e) => self.toast(format!("Could not rename: {e}")),
        }
    }

    fn group_info(&mut self) {
        let Some(group) = self.group_here() else {
            return;
        };
        let Some(record) = self.groups.get(&group).cloned() else {
            return;
        };
        let name = self.group_name(&group);
        let state = self.group_state_label(&group).unwrap_or("active");
        let admins: Vec<String> = record
            .admins()
            .iter()
            .map(|a| self.member_name(a))
            .collect();
        self.system(
            Level::Info,
            format!(
                "{name}: id {group}, {} member(s) on {} device(s), admin(s) {}, {state}. Messages are encrypted with MLS on the ML-KEM-768 + X25519 hybrid suite; every member's client checks every change against the group's rules.",
                record.identities().len(),
                record.members.len(),
                admins.join(", ")
            ),
        );
        self.select(0);
    }

    fn group_rejoin(&mut self) {
        let Some(group) = self.group_here() else {
            return;
        };
        match self.groups.rejoin_request(&group, now_ms()) {
            Ok(outgoing) => {
                self.note_in_group(group, "asked the admins to remove and re-add you");
                self.fan_out(group, outgoing, None, None, None);
            }
            Err(e) => self.toast(format!("Could not ask to rejoin: {e}")),
        }
    }

    fn group_forget(&mut self) {
        let Some(group) = self.group_here() else {
            return;
        };
        let name = self.group_name(&group);
        match self.groups.forget(&group) {
            Ok(()) => {
                self.group_threads.remove(&group);
                self.group_unread.remove(&group);
                self.refresh_group_list();
                self.select(0);
                self.toast(format!("Forgot {name}; its history stays on disk."));
            }
            Err(e) => self.toast(format!("Cannot forget it: {e}")),
        }
    }

    /// Say yes to the invitation to `group`: join it, and open its pane.
    pub(super) fn accept_invitation_of(&mut self, group: GroupId) {
        let Some(held) = self.invitations().into_iter().find(|h| h.group == group) else {
            self.toast("That invitation is no longer waiting; /requests lists what is.");
            return;
        };
        match self.groups.accept_welcome(&held.group) {
            Ok(()) => {
                self.forget_declined(&held.from);
                self.refresh_group_list();
                self.note_in_group(
                    held.group,
                    &format!("{} added you", self.member_name(&held.from)),
                );
                if let Some(pane) = self.group_pane(&held.group) {
                    self.select(pane);
                }
                self.system(
                    Level::Info,
                    format!("Joined {} ({} members).", held.name, held.members.len()),
                );
            }
            Err(e) => self.toast(format!("Could not join: {e}")),
        }
    }

    /// Say no to the invitation to `group`: *not now*. Nothing is sent,
    /// and the inviter's next one waits without ringing.
    pub(super) fn decline_invitation_of(&mut self, group: GroupId) {
        let Some(held) = self.invitations().into_iter().find(|h| h.group == group) else {
            self.toast("That invitation is no longer waiting; /requests lists what is.");
            return;
        };
        match self.groups.decline_welcome(&held.group) {
            Ok(()) => {
                self.note_declined(held.from);
                self.refresh_group_list();
                self.select(0);
                self.system(
                    Level::Info,
                    format!(
                        "Declined the invitation to {} from {}… ({}); nothing was sent. Their next one waits without ringing; /block {} would drop it unseen.",
                        held.name,
                        held.from.short(),
                        held.from,
                        held.from
                    ),
                );
            }
            Err(e) => self.toast(format!("Could not decline: {e}")),
        }
    }

    // --- flows ---------------------------------------------------------------

    fn run_create(&mut self, created: Created) {
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let answer = client
                .group_create(created)
                .await
                .map_err(|e| e.to_string());
            let _ = tx
                .send(Internal::GroupSequenced {
                    group: created.group,
                    purpose: Purpose::Create,
                    answer,
                    appended: false,
                })
                .await;
        });
    }

    /// Whether this account is an admin of `group` only because the
    /// Welcome that brought it in said so.
    ///
    /// That extension is written by whoever built the Welcome, so it is
    /// the inviter's word, not the group's. A client does no admin work
    /// by itself in such a group: the user asks for it or it does not
    /// happen (SM-G-06).
    fn admin_by_someone_elses_word(&self, group: &GroupId) -> bool {
        self.groups.get(group).is_some_and(|r| r.conferred_admin)
    }

    /// Whether to answer a rejoin request from `member` now: at most
    /// [`REJOINS_PER_HOUR`] answers per member per group in an hour.
    fn rejoin_allowed(&mut self, group: GroupId, member: UserId) -> bool {
        const REJOINS_PER_HOUR: usize = 4;
        let hour = std::time::Duration::from_secs(3600);
        let now = Instant::now();
        let seen = self.rejoins.entry((group, member)).or_default();
        seen.retain(|at| now.duration_since(*at) < hour);
        if seen.len() >= REJOINS_PER_HOUR {
            return false;
        }
        seen.push(now);
        true
    }

    /// Put a sequencer entry back that the relay has lost.
    fn recreate_entry(&mut self, created: silver_client::groups::Created) {
        self.send_entry(created, Purpose::Refresh);
    }

    /// Ask the sequencer for `created`, for `purpose`.
    fn send_entry(&mut self, created: silver_client::groups::Created, purpose: Purpose) {
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let answer = client
                .group_create(created)
                .await
                .map_err(|e| e.to_string());
            let _ = tx
                .send(Internal::GroupSequenced {
                    group: created.group,
                    purpose,
                    answer,
                    appended: false,
                })
                .await;
        });
    }

    pub(super) fn run_staged(&mut self, staged: Staged, purpose: Purpose) {
        // The commit goes into the group mailbox as the sequencer moves,
        // so a reader may fetch it at once: whatever it names in the blob
        // store goes up first, and a commit whose blob did not go up does
        // not go to the sequencer either.
        let item = if self.client.relay_keeps_group_mailboxes() {
            self.groups.take_staged_item(&staged.group)
        } else {
            None
        };
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let mut data = None;
            let mut failed = None;
            if let Some((item, uploads)) = item {
                for upload in uploads {
                    if let Err(e) = client.upload_chunks(upload.blob, upload.chunks).await {
                        failed = Some(format!("the commit could not be uploaded: {e}"));
                        break;
                    }
                }
                data = Some(item);
            }
            let (answer, appended) = match failed {
                Some(e) => (Err(e), false),
                None => match client.group_commit_with(staged, data).await {
                    Ok((answer, seq)) => (Ok(answer), seq.is_some()),
                    Err(e) => (Err(e.to_string()), false),
                },
            };
            let _ = tx
                .send(Internal::GroupSequenced {
                    group: staged.group,
                    purpose,
                    answer,
                    appended,
                })
                .await;
        });
    }

    /// Upload what needs uploading, post to the group mailbox, then queue
    /// every envelope, and the mailbox readers' too if the post did not
    /// go in; the outcome comes back as [`Internal::GroupSent`].
    pub(super) fn fan_out(
        &mut self,
        group: GroupId,
        outgoing: Outgoing,
        id: Option<String>,
        text: Option<String>,
        reply_to: Option<String>,
    ) {
        // The readers' envelopes count until the post is known to have
        // gone in; then they are taken off again (`on_group_sent`).
        let envelope_ids: Vec<String> = outgoing
            .envelopes
            .iter()
            .chain(&outgoing.fallback)
            .map(|e| e.id.clone())
            .collect();
        let fallback_ids: Vec<String> = outgoing.fallback.iter().map(|e| e.id.clone()).collect();
        if let Some(message) = &id {
            for envelope in &envelope_ids {
                self.group_envelopes
                    .insert(envelope.clone(), (group, message.clone()));
            }
            self.group_outstanding
                .insert(message.clone(), envelope_ids.len());
        }
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let mut result: Result<(), ClientError> = Ok(());
            let mut unused = Vec::new();
            for upload in outgoing.uploads {
                if let Err(e) = client.upload_chunks(upload.blob, upload.chunks).await {
                    result = Err(e);
                    break;
                }
            }
            let mut envelopes = outgoing.envelopes;
            if result.is_ok() {
                match outgoing.post {
                    Some(post) => match client.group_post(post).await {
                        Ok(PostAnswer::Posted(_)) => unused = fallback_ids,
                        refused => {
                            tracing::debug!(
                                "the group mailbox did not take a post ({refused:?}); sending envelopes"
                            );
                            envelopes.extend(outgoing.fallback);
                        }
                    },
                    None => envelopes.extend(outgoing.fallback),
                }
                for envelope in envelopes {
                    if let Err(e) = client.submit_envelope(envelope).await {
                        result = Err(e);
                        break;
                    }
                }
            }
            let _ = tx
                .send(Internal::GroupSent {
                    group,
                    id,
                    text,
                    reply_to,
                    result: result.map_err(|e| e.to_string()),
                    unused,
                })
                .await;
        });
    }

    pub(super) fn on_group_sequenced(
        &mut self,
        group: GroupId,
        purpose: Purpose,
        answer: Result<SequencerAnswer, String>,
        appended: bool,
    ) {
        let name = self.group_name(&group);
        match (purpose, answer) {
            // The capability is in: the mailbox is asked for again.
            (Purpose::Mailbox, Ok(SequencerAnswer::Stands(_))) => {
                self.mailbox_watched.remove(&group);
                self.mailbox_retry.remove(&group);
                self.sync_group_watches();
            }
            (Purpose::Mailbox, answer) => {
                tracing::debug!(
                    "the group mailbox capability for {name} was not filled in: {}",
                    describe_answer(&answer)
                );
            }
            (Purpose::Create, Ok(SequencerAnswer::Stands(_))) => {
                if let Some(pane) = self.group_pane(&group) {
                    self.select(pane);
                }
                self.sync_group_watches();
                self.system(
                    Level::Info,
                    format!(
                        "Created {name}. /group add <contact> adds people, /group invite makes a link."
                    ),
                );
                self.toast(format!("Created {name}."));
            }
            (Purpose::Create, answer) => {
                let _ = self.groups.abandon(&group);
                self.group_threads.remove(&group);
                self.refresh_group_list();
                self.toast(format!(
                    "The relay refused the group: {}",
                    describe_answer(&answer)
                ));
            }
            (purpose, Ok(SequencerAnswer::Stands(_))) => {
                match self.groups.commit_staged_with(&group, now_ms(), appended) {
                    Ok(outgoing) => {
                        let note = match &purpose {
                            Purpose::Add(users) => format!("you added {}", self.names(users)),
                            Purpose::Join(user) => {
                                format!("{} joined by link", self.member_name(user))
                            }
                            Purpose::Remove(users) => format!("you removed {}", self.names(users)),
                            Purpose::Leave(user) => format!("{} left", self.member_name(user)),
                            Purpose::Rename(new) => format!("you renamed the group to {new}"),
                            Purpose::Admin { user, admin: true } => {
                                format!("you made {} an admin", self.member_name(user))
                            }
                            Purpose::Admin { user, admin: false } => {
                                format!("{} is no longer an admin", self.member_name(user))
                            }
                            Purpose::Refresh | Purpose::Device(_) => String::new(),
                            Purpose::Rejoin(user) => {
                                format!("you re-added {}", self.member_name(user))
                            }
                            Purpose::Create | Purpose::Mailbox => unreachable!("handled above"),
                        };
                        if !note.is_empty() {
                            self.note_in_group(group, &note);
                        }
                        self.fan_out(group, outgoing, None, None, None);
                        self.sync_group_watches();
                        if matches!(
                            purpose,
                            Purpose::Add(_) | Purpose::Join(_) | Purpose::Rejoin(_)
                        ) {
                            self.tell_newcomers_the_timer(group);
                        }
                    }
                    Err(e) => self.toast(format!("Could not apply the change to {name}: {e}")),
                }
            }
            // The relay lost the entry (its headstone's grace period ran
            // out, or it was restored from a backup older than the
            // group). Any member re-creates it from what the group itself
            // knows: its epoch and the hash of that epoch's token, which
            // is exactly what a headstone asks for
            // (`docs/PROTOCOL.md` 13.5). Before 0.11.0 this path existed
            // in the engine with no caller and the answer was "try
            // again" (SM-G-09).
            (_, Ok(SequencerAnswer::NotFound)) => {
                let _ = self.groups.discard_staged(&group);
                match self.groups.sequencer_entry(&group) {
                    Ok(entry) => {
                        self.system(
                            Level::Warn,
                            format!(
                                "The relay has no sequencer entry for {name}; putting it back at epoch {}. Try the change again once it is there.",
                                entry.epoch
                            ),
                        );
                        self.recreate_entry(entry);
                    }
                    Err(e) => self.toast(format!(
                        "{name}: the relay lost the group, and it cannot be put back: {e}"
                    )),
                }
            }
            // The relay is behind the group: it was restored from a
            // backup taken while the group was younger. The tokens of the
            // epochs since are replayed, one accepted commit per step,
            // until the entry catches up.
            (purpose, Ok(SequencerAnswer::Stale(theirs)))
                if self
                    .groups
                    .catch_up(&group, theirs)
                    .is_ok_and(|steps| !steps.is_empty()) =>
            {
                let _ = self.groups.discard_staged(&group);
                let _ = purpose;
                // The guard settled that there are steps to replay;
                // `catch_up` only reads the tokens the record keeps. A
                // relay so far behind that those are gone falls to the
                // arm below, and `/group rejoin` starts again.
                let steps = self.groups.catch_up(&group, theirs).unwrap_or_default();
                self.system(
                    Level::Warn,
                    format!(
                        "The relay has {name} at epoch {theirs}, behind the group; catching it up over {} step(s). Try the change again afterwards.",
                        steps.len()
                    ),
                );
                for staged in steps {
                    self.run_staged(staged, Purpose::Refresh);
                }
            }
            (purpose, answer) => {
                let _ = self.groups.discard_staged(&group);
                // The sequencer's word on where the group stands is how a
                // group falls out of sync: a handshake from a later epoch
                // is anyone's to write, and only prompts a self-update
                // whose answer this is.
                if let Ok(SequencerAnswer::Stale(theirs)) = &answer {
                    match self.groups.sequencer_ahead(&group, *theirs, now_ms()) {
                        Ok(events) => self.apply_group_events(events),
                        Err(e) => tracing::warn!("noting where the sequencer stands: {e}"),
                    }
                }
                let what = match &purpose {
                    // Quiet: a self-update is tried again later, and a
                    // leaver is taken out by whichever admin's commit won.
                    Purpose::Refresh | Purpose::Leave(_) | Purpose::Mailbox => return,
                    // A device that lost the race is added or taken out
                    // again by /devices join or the next unlink.
                    Purpose::Device(device) => {
                        tracing::warn!(
                            "a change for the device {}… to {name} lost a commit race",
                            device.short()
                        );
                        return;
                    }
                    Purpose::Join(user) | Purpose::Rejoin(user) => {
                        format!("adding {}", self.member_name(user))
                    }
                    _ => "the change".to_owned(),
                };
                self.toast(format!(
                    "{name}: {what} did not go through ({}); the group moved on, try again.",
                    describe_answer(&answer)
                ));
            }
        }
    }

    /// A member added now was not there when the timer was set: the
    /// group's current one goes out right after the Welcome, if any is
    /// set, and the others take the repeat silently.
    fn tell_newcomers_the_timer(&mut self, group: GroupId) {
        let seconds = self.groups.get(&group).map_or(0, |r| r.expire_after_s);
        if seconds == 0 {
            return;
        }
        let head = self.client.gossip_head();
        match self
            .groups
            .send(&group, Content::Timer { seconds }, head, now_ms())
        {
            Ok(outgoing) => {
                let id = outgoing.id.clone();
                self.fan_out(group, outgoing, id, None, None);
            }
            Err(e) => self.toast(format!(
                "The group's timer could not be sent to the new member: {e}"
            )),
        }
    }

    fn names(&self, users: &[UserId]) -> String {
        users
            .iter()
            .map(|u| self.member_name(u))
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub(super) fn on_group_sent(
        &mut self,
        group: GroupId,
        id: Option<String>,
        text: Option<String>,
        reply_to: Option<String>,
        result: Result<(), String>,
        unused: Vec<String>,
    ) {
        for envelope in unused {
            if let Some((_, message)) = self.group_envelopes.remove(&envelope)
                && let Some(n) = self.group_outstanding.get_mut(&message)
            {
                *n = n.saturating_sub(1);
            }
        }
        match result {
            Ok(()) => {
                if let (Some(id), Some(text)) = (id, text) {
                    let delivered = self.group_outstanding.get(&id).is_none_or(|n| *n == 0);
                    let line = self.timed(
                        &Conversation::Group(group),
                        ChatLine {
                            delivered,
                            reply_to,
                            ..ChatLine::new(id, Direction::Sent, now_ms(), text)
                        },
                    );
                    self.record_group(group, line);
                    self.scroll = 0;
                }
            }
            Err(e) => {
                let name = self.group_name(&group);
                self.toast(format!("Not sent to {name}: {e}"));
                self.system(Level::Warn, format!("Message to {name} not sent: {e}"));
            }
        }
    }

    /// One envelope of a group message was accepted by the relay.
    pub(super) fn on_group_envelope_done(&mut self, envelope_id: &str, accepted: bool) -> bool {
        let Some((group, message)) = self.group_envelopes.remove(envelope_id) else {
            return false;
        };
        let done = match self.group_outstanding.get_mut(&message) {
            Some(n) => {
                *n = n.saturating_sub(1);
                *n == 0
            }
            None => true,
        };
        if !accepted {
            let name = self.group_name(&group);
            self.system(
                Level::Warn,
                format!("One member of {name} could not be reached by the relay; the others got the message."),
            );
        }
        if done {
            self.group_outstanding.remove(&message);
            if let Some(line) = self.group_line_mut(&group, &message) {
                line.delivered = true;
            }
        }
        true
    }

    // --- sending -------------------------------------------------------------

    pub(super) fn send_group_text(&mut self, group: GroupId, text: String) {
        let text = self.encode_mentions(&group, &text);
        self.send_group_content(group, Content::text(text.clone()), text);
    }

    /// The members a mention can name, with the name this side knows
    /// each by, longest first so that "@ann marie" wins over "@ann".
    fn mentionable(&self, group: &GroupId) -> Vec<(String, UserId)> {
        let mut out: Vec<(String, UserId)> = self
            .groups
            .get(group)
            .map(|r| r.identities())
            .unwrap_or_default()
            .into_iter()
            .filter(|u| *u != self.account && *u != self.me)
            .map(|u| (self.member_name(&u), u))
            .collect();
        out.sort_by_key(|(name, _)| std::cmp::Reverse(name.chars().count()));
        out
    }

    /// `@name` as typed, with the name this side knows a member by, goes
    /// out as `@` and the start of their id: names are each reader's own
    /// (aliases), so only the id means the same person to everyone.
    /// Each reader's client shows it under its own name for them again
    /// ([`Self::decode_mentions`]); an older one shows the id.
    pub(super) fn encode_mentions(&self, group: &GroupId, text: &str) -> String {
        let members = self.mentionable(group);
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(at) = rest.find('@') {
            out.push_str(&rest[..at]);
            let after = &rest[at + 1..];
            let hit = members.iter().find(|(name, _)| {
                after.len() >= name.len()
                    && after.is_char_boundary(name.len())
                    && after[..name.len()].eq_ignore_ascii_case(name)
                    && !after[name.len()..]
                        .chars()
                        .next()
                        .is_some_and(|c| c.is_alphanumeric())
            });
            match hit {
                Some((name, user)) => {
                    out.push('@');
                    out.push_str(&user.short());
                    rest = &after[name.len()..];
                }
                None => {
                    out.push('@');
                    rest = after;
                }
            }
        }
        out.push_str(rest);
        out
    }

    /// A group line as shown: `@` and the start of a member's id becomes
    /// `@` and the name this side knows them by ("you" for this user).
    pub fn decode_mentions(&self, group: &GroupId, text: &str) -> String {
        if !text.contains('@') {
            return text.to_owned();
        }
        let mut members = self
            .groups
            .get(group)
            .map(|r| r.identities())
            .unwrap_or_default();
        members.push(self.account);
        let mut out = text.to_owned();
        for user in members {
            let token = format!("@{}", user.short());
            if out.contains(&token) {
                out = out.replace(&token, &format!("@{}", self.member_name(&user)));
            }
        }
        out
    }

    /// Whether a group line names this user.
    pub(super) fn mentions_me(&self, text: &str) -> bool {
        text.contains(&format!("@{}", self.account.short()))
            || text.contains(&format!("@{}", self.me.short()))
    }

    /// Tab after `@` in a group's line: the members whose name starts
    /// like what follows the `@`.
    pub(super) fn mention_candidates(&self, group: &GroupId, partial: &str) -> Vec<String> {
        let wanted = partial.to_lowercase();
        let mut names: Vec<String> = self
            .mentionable(group)
            .into_iter()
            .map(|(name, _)| name)
            .filter(|name| name.to_lowercase().starts_with(&wanted))
            .map(|name| format!("@{name} "))
            .collect();
        names.sort();
        names.dedup();
        names
    }

    pub(super) fn send_group_content(&mut self, group: GroupId, content: Content, shown: String) {
        let head = self.client.gossip_head();
        let reply_to = content.reply_to().map(str::to_owned);
        match self.groups.send(&group, content, head, now_ms()) {
            Ok(outgoing) => {
                let id = outgoing.id.clone();
                self.group_new_marker = None;
                self.fan_out(group, outgoing, id, Some(shown), reply_to);
            }
            Err(e) => {
                let name = self.group_name(&group);
                self.toast(format!("Not sent to {name}: {e}"));
            }
        }
    }

    /// `/send <path>` in a group pane.
    pub(super) fn send_group_file(&mut self, group: GroupId, args: &[&str]) {
        let (original, args) = commands::split_original(args);
        if args.is_empty() {
            self.toast("Usage: /send [--original] <path to file>");
            return;
        }
        if !self.client.relay_supports(feature::BLOBS) {
            self.toast("The relay does not store files.");
            return;
        }
        if self
            .groups
            .get(&group)
            .is_none_or(|r| r.state != GroupState::Active)
        {
            self.toast("This group is not active.");
            return;
        }
        let path = commands::expand_home(&args.join(" "));
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        let (ptx, prx) = mpsc::channel::<Progress>(16);
        self.toast(format!("Sending {}…", path.display()));
        tokio::spawn(async move {
            let result = with_progress(
                &tx,
                prx,
                &format!("Sending {}", path.display()),
                client.upload_file_stripped(&path, true, !original, Some(ptx)),
            )
            .await
            .map_err(|e| e.to_string());
            let _ = tx.send(Internal::GroupUploaded { group, result }).await;
        });
    }

    pub(super) fn on_group_uploaded(
        &mut self,
        group: GroupId,
        result: Result<(FileInfo, bool), String>,
    ) {
        match result {
            Ok((info, stripped)) => {
                if stripped {
                    self.toast(super::sent_note(&info, stripped));
                }
                let shown = format!("[file] {}", info.label());
                self.send_group_content(group, info.into_content(), shown);
            }
            Err(e) => self.toast(format!("File not sent: {e}")),
        }
    }

    /// `/get [all]` in a group pane.
    pub(super) fn group_get(&mut self, group: GroupId, all: bool) {
        let waiting: Vec<(String, FileInfo)> = self
            .group_threads
            .get(&group)
            .map(|lines| {
                lines
                    .iter()
                    .rev()
                    .filter_map(|l| l.pending.clone().map(|p| (l.id.clone(), p)))
                    .collect()
            })
            .unwrap_or_default();
        if waiting.is_empty() {
            self.toast("No file is waiting in this group.");
            return;
        }
        let chosen = if all { waiting.len() } else { 1 };
        for (id, info) in waiting.into_iter().take(chosen) {
            self.start_group_download(group, id, info);
        }
    }

    fn start_group_download(&mut self, group: GroupId, id: String, info: FileInfo) {
        let label = info.label();
        if let Some(line) = self.group_line_mut(&group, &id) {
            line.pending = None;
            line.text = format!("[file] {label} · receiving…");
        }
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        let dir = self.store.downloads_dir();
        let quota = self.downloads_quota;
        let encrypt = self.download_cipher();
        let encrypted = encrypt.is_some();
        let (ptx, prx) = mpsc::channel::<Progress>(16);
        tokio::spawn(async move {
            let result = with_progress(
                &tx,
                prx,
                &format!("Receiving {label}"),
                client.download_file(&info, &dir, quota, Some(ptx), encrypt),
            )
            .await
            .map_err(|e| e.to_string());
            let _ = tx
                .send(Internal::GroupDownloaded {
                    group,
                    id,
                    info,
                    result,
                    encrypted,
                })
                .await;
        });
    }

    pub(super) fn on_group_downloaded(
        &mut self,
        group: GroupId,
        id: String,
        info: FileInfo,
        result: Result<PathBuf, String>,
        encrypted: bool,
    ) {
        let label = info.label();
        let text = match &result {
            Ok(path) => format!(
                "[file] {label} {} {}{}",
                self.glyphs.arrow,
                path.display(),
                if encrypted { ENCRYPTED_MARK } else { "" }
            ),
            Err(e) => format!(
                "[file] {label} {} {e} · /get tries again",
                self.glyphs.failed
            ),
        };
        if let Some(line) = self.group_line_mut(&group, &id) {
            line.text = text.clone();
            match &result {
                Ok(path) => {
                    line.file = Some(path.clone());
                    line.pending = None;
                }
                Err(_) => line.pending = Some(info),
            }
        }
        if let Err(e) = self.store.append_group_text(
            &group,
            &id,
            &text,
            result.as_ref().ok().map(std::path::PathBuf::as_path),
        ) {
            self.toast(format!("Could not save history: {e}"));
        }
        match result {
            Ok(path) => self.toast(format!("Saved {}. /open opens it.", path.display())),
            Err(e) => self.toast(format!("Could not fetch {label}: {e}")),
        }
    }

    // --- receiving -----------------------------------------------------------

    /// A group body arrived (as [`ClientEvent::Group`]).
    pub(super) fn on_group_body(&mut self, from: UserId, id: String, body: Box<GroupBody>) {
        if self.known_ids.contains(&id) {
            return; // re-delivered
        }
        self.known_ids.insert(id);
        // A blocked sender's Welcome is declined unread, so a parked one
        // is not fetched either: the download is a cost they could
        // otherwise keep imposing. Their commits in a group already shared
        // are still read, or the group would fall out of step.
        if body.kind == GroupKind::Welcome && self.blocked.contains(&from) {
            return;
        }
        match (&body.mls, &body.blob) {
            (Some(mls), _) => {
                let mls = mls.clone();
                self.take_group_message(from, &body, &mls);
            }
            (None, Some(reference)) => {
                // A parked message costs a download, and the envelope
                // naming it is cheap to repeat and cheap to address to a
                // group id anyone can learn. So each blob is fetched at
                // most once, and only where a parked message can belong:
                // a group this client is in, or a Welcome, which is how a
                // group first arrives.
                let known =
                    self.groups.get(&body.group).is_some() || body.kind == GroupKind::Welcome;
                if !known || self.fetched_blobs.contains(&reference.blob) {
                    return;
                }
                self.fetched_blobs.insert(reference.blob.clone());
                let client = self.client.clone();
                let tx = self.internal_tx.clone();
                let reference = reference.clone();
                tokio::spawn(async move {
                    let chunks = client
                        .download_chunks(reference.blob.clone(), reference.chunks)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx
                        .send(Internal::GroupParked {
                            from,
                            body,
                            chunks,
                            mailbox: false,
                        })
                        .await;
                });
            }
            _ => {}
        }
    }

    pub(super) fn on_group_parked(
        &mut self,
        from: UserId,
        body: Box<GroupBody>,
        chunks: Result<Vec<Vec<u8>>, String>,
        mailbox: bool,
    ) {
        let Some(reference) = &body.blob else {
            return;
        };
        let opened: Result<Vec<u8>, GroupError> = match chunks {
            Ok(chunks) => Groups::open_parked(reference, &chunks),
            Err(e) => Err(GroupError::Mls(e)),
        };
        let mls = match opened {
            Ok(mls) => mls,
            Err(e) => {
                let name = self.group_name(&body.group);
                self.system(
                    Level::Warn,
                    format!("A large message for {name} could not be fetched from the relay: {e}"),
                );
                return;
            }
        };
        if mailbox {
            self.take_group_item(&body, &mls);
        } else {
            self.take_group_message(from, &body, &mls);
        }
    }

    // --- the group mailbox ---------------------------------------------------

    /// Ask the connection for every group mailbox this client reads, at
    /// the epoch it stands at, where that changed since it last asked;
    /// and stop reading those of groups it is no longer in.
    pub(super) fn sync_group_watches(&mut self) {
        let watches = self.groups.mailbox_watches();
        let mut ops = Vec::new();
        let live: HashSet<GroupId> = watches.iter().map(|w| w.group).collect();
        for watch in watches {
            if self.mailbox_watched.get(&watch.group) != Some(&watch.epoch) {
                self.mailbox_watched.insert(watch.group, watch.epoch);
                ops.push(WatchOp::Watch(watch));
            }
        }
        let gone: Vec<GroupId> = self
            .mailbox_watched
            .keys()
            .filter(|g| !live.contains(g))
            .copied()
            .collect();
        for group in gone {
            self.mailbox_watched.remove(&group);
            ops.push(WatchOp::Unwatch(group));
        }
        if ops.is_empty() {
            return;
        }
        // One task hands them over in order, so a later epoch's read is
        // never overtaken by an earlier one's.
        let tx = self.mailbox_tx.get_or_insert_with(|| {
            let (tx, mut rx) = mpsc::unbounded_channel::<WatchOp>();
            let client = self.client.clone();
            tokio::spawn(async move {
                while let Some(op) = rx.recv().await {
                    let sent = match op {
                        WatchOp::Watch(watch) => client.group_watch(watch).await,
                        WatchOp::Unwatch(group) => client.group_unwatch(group).await,
                    };
                    if sent.is_err() {
                        break;
                    }
                }
            });
            tx
        });
        for op in ops {
            let _ = tx.send(op);
        }
    }

    /// Items arrived from `group`'s mailbox (as [`ClientEvent::GroupItems`]).
    pub(super) fn on_group_items(
        &mut self,
        group: GroupId,
        epoch: u64,
        items: Vec<silver_protocol::wire::GroupItem>,
        stands: u64,
    ) {
        let _ = epoch;
        let me = self.groups.account();
        let mut last = None;
        for item in &items {
            last = Some(item.seq);
            let body = match self.groups.open_item(&group, item) {
                Ok(Some(body)) => body,
                Ok(None) => continue,
                // Only a member can seal an item; one that does not open
                // is the relay's doing or a member's, and says nothing
                // the user can act on.
                Err(e) => {
                    tracing::warn!("a group mailbox item could not be opened: {e}");
                    continue;
                }
            };
            match (&body.mls, &body.blob) {
                (Some(mls), _) => {
                    let mls = mls.clone();
                    self.take_group_item(&body, &mls);
                }
                (None, Some(reference)) => {
                    if self.fetched_blobs.contains(&reference.blob) {
                        continue;
                    }
                    self.fetched_blobs.insert(reference.blob.clone());
                    let client = self.client.clone();
                    let tx = self.internal_tx.clone();
                    let reference = reference.clone();
                    let body = Box::new(body);
                    tokio::spawn(async move {
                        let chunks = client
                            .download_chunks(reference.blob.clone(), reference.chunks)
                            .await
                            .map_err(|e| e.to_string());
                        let _ = tx
                            .send(Internal::GroupParked {
                                from: me,
                                body,
                                chunks,
                                mailbox: true,
                            })
                            .await;
                    });
                }
                _ => {}
            }
        }
        if let Some(seq) = last
            && let Err(e) = self.groups.note_mailbox_read(&group, seq)
        {
            tracing::warn!("noting where the group mailbox was read to: {e}");
        }
        // The sequencer stands past us, and nothing here took us there:
        // noted, to be asked again once the commits between have had time
        // to arrive by envelope.
        if let Err(e) = self.groups.note_stands(&group, stands, now_ms()) {
            tracing::warn!("noting where the group stands: {e}");
        }
        self.sync_group_watches();
    }

    /// The relay would not let this client read `group`'s mailbox as of
    /// `epoch`. Where it holds no capability for the epoch (a commit
    /// from a client that does not use the mailbox moved the group
    /// there), this client fills it in, once.
    pub(super) fn on_group_fetch_refused(
        &mut self,
        group: GroupId,
        epoch: u64,
        code: silver_protocol::wire::ErrorCode,
        message: String,
    ) {
        tracing::debug!("the relay would not let us read a group mailbox: {message} ({code:?})");
        if self.mailbox_watched.get(&group) != Some(&epoch) {
            return; // asked for afresh since
        }
        self.mailbox_retry.insert(group);
        if code == silver_protocol::wire::ErrorCode::NotFound
            && self.mailbox_filled.insert((group, epoch))
            && let Ok(entry) = self.groups.sequencer_entry(&group)
            && entry.epoch == epoch
            && entry.mailbox.is_some()
        {
            self.send_entry(entry, Purpose::Mailbox);
        }
    }

    fn take_group_item(&mut self, body: &GroupBody, mls: &[u8]) {
        match self.groups.receive_item(body, mls, now_ms()) {
            Ok(events) => self.apply_group_events(events),
            Err(e) => {
                let name = self.group_name(&body.group);
                self.system(
                    Level::Warn,
                    format!("A group message for {name} could not be handled: {e}"),
                );
            }
        }
    }

    fn take_group_message(&mut self, from: UserId, body: &GroupBody, mls: &[u8]) {
        match self.groups.receive(from, body, mls, now_ms()) {
            Ok(events) => self.apply_group_events(events),
            Err(e) => {
                let name = self.group_name(&body.group);
                self.system(
                    Level::Warn,
                    format!("A group message for {name} could not be handled: {e}"),
                );
            }
        }
    }

    fn apply_group_events(&mut self, events: Vec<GroupEvent>) {
        if events.is_empty() {
            return;
        }
        self.apply_each_group_event(events);
        // A commit, a Welcome or a removal moves what is read where.
        self.sync_group_watches();
    }

    fn apply_each_group_event(&mut self, events: Vec<GroupEvent>) {
        for event in events {
            match event {
                GroupEvent::Message {
                    group,
                    from,
                    id,
                    sent_at_ms,
                    content,
                } => {
                    if self.blocked.contains(&from) {
                        continue;
                    }
                    if !self.group_list.contains(&group) {
                        continue; // an invitation not accepted yet
                    }
                    let conversation = Conversation::Group(group);
                    let (text, pending, reply_to) = match content {
                        Content::Text { body, reply_to } => (body, None, reply_to),
                        Content::File { .. } => {
                            let info = FileInfo::from_content(&content).expect("file content");
                            let reply_to = content.reply_to().map(str::to_owned);
                            match info.check() {
                                Ok(()) => (
                                    format!("[file] {} · /get to fetch", info.label()),
                                    Some(info),
                                    reply_to,
                                ),
                                Err(e) => (
                                    format!("[file] {} · refused: {e}", info.label()),
                                    None,
                                    reply_to,
                                ),
                            }
                        }
                        // The sender's word on a message: applied by the
                        // rules of section 13.3, no line of its own.
                        Content::Edit { .. }
                        | Content::Delete { .. }
                        | Content::Reaction { .. } => {
                            self.apply_everyday(
                                conversation,
                                Some(from),
                                &id,
                                claimed_time(sent_at_ms),
                                content,
                            );
                            continue;
                        }
                        _ => continue,
                    };
                    let mentioned = self.mentions_me(&text);
                    if self.arrived_deleted(&conversation, &id, Some(from)) {
                        continue;
                    }
                    let shown = self.selected_group() == Some(group) && self.focused;
                    let line = self.timed(
                        &conversation,
                        ChatLine {
                            delivered: true,
                            pending,
                            sender: Some(from),
                            reply_to,
                            ..ChatLine::new(
                                id.clone(),
                                Direction::Received,
                                claimed_time(sent_at_ms),
                                text,
                            )
                        },
                    );
                    self.record_group(group, line);
                    self.apply_late(&conversation, &id);
                    if shown {
                        self.note_read(&conversation, std::slice::from_ref(&id), now_ms());
                    } else {
                        self.announce_for(super::Pane::Group(group), mentioned);
                        self.group_unread.entry(group).or_default().push(id);
                    }
                }
                GroupEvent::Head { from, head } => {
                    if self.blocked.contains(&from) {
                        continue;
                    }
                    let client = self.client.clone();
                    tokio::spawn(async move {
                        let _ = client.note_peer_head(from, head).await;
                    });
                }
                GroupEvent::Changed { group, by, change } => {
                    let text = self.describe_change(&by, &change);
                    self.note_in_group(group, &text);
                }
                GroupEvent::Joined { group } => {
                    self.refresh_group_list();
                    self.note_in_group(group, "you joined by the link");
                    let name = self.group_name(&group);
                    let members = self.groups.get(&group).map_or(0, |r| r.identities().len());
                    self.system(Level::Info, format!("Joined {name} ({members} members)."));
                    self.group_unread
                        .entry(group)
                        .or_default()
                        .push(String::new());
                }
                GroupEvent::Invited { held } => {
                    let inviter = self.member_name(&held.from);
                    let trusted = self.contact_index(&held.from).is_some()
                        && !self.blocked.contains(&held.from);
                    if trusted {
                        match self.groups.accept_welcome(&held.group) {
                            Ok(()) => {
                                self.refresh_group_list();
                                self.note_in_group(held.group, &format!("{inviter} added you"));
                                // Being added rings nothing: only a message
                                // does (docs/design/requests.md).
                                self.system(
                                    Level::Info,
                                    format!(
                                        "{inviter} added you to the group {} ({} members).",
                                        held.name,
                                        held.members.len()
                                    ),
                                );
                                self.group_unread
                                    .entry(held.group)
                                    .or_default()
                                    .push(String::new());
                            }
                            Err(e) => self.toast(format!("Could not join {}: {e}", held.name)),
                        }
                    } else if self.blocked.contains(&held.from) {
                        let _ = self.groups.decline_welcome(&held.group);
                    } else {
                        // An invitation waits as an entry of the chat list
                        // and rings nothing, whoever sent it.
                        self.number_waiting();
                        let n = self
                            .number_of(super::Pane::Invitation(held.group))
                            .unwrap_or(0);
                        self.system(
                            Level::Info,
                            format!(
                                "{inviter} ({}) invites you to the group {} ({} members), number {n}: it is in the chat list; open it, or /accept {n} or /decline {n}.",
                                held.from,
                                held.name,
                                held.members.len()
                            ),
                        );
                    }
                }
                GroupEvent::Removed { group, by } => {
                    let text = format!("{} removed you", self.member_name(&by));
                    self.note_in_group(group, &text);
                    let name = self.group_name(&group);
                    self.system(Level::Info, format!("You were removed from {name}."));
                }
                GroupEvent::Broken { group, by, reason } => {
                    let who = self.member_name(&by);
                    self.note_in_group(group, &format!("broken: {reason}; nothing is sent or read until an admin makes the group anew"));
                    let name = self.group_name(&group);
                    self.system(
                        Level::Warn,
                        format!("{name} is broken: {who}'s client sent a change that breaks the group's rules ({reason}). The honest members stopped at the same point; an admin has to make the group anew and add everyone but {who}."),
                    );
                    self.toast(format!("{name} is broken; see System."));
                }
                GroupEvent::JoinRequest {
                    group,
                    joiner,
                    key_package,
                    removed_before,
                } => {
                    if self.blocked.contains(&joiner) {
                        continue;
                    }
                    // Someone removed them from this group; a link they
                    // kept from before is not the group changing its mind.
                    if removed_before {
                        self.system(
                            Level::Warn,
                            format!(
                                "{}, who was removed from {}, asked to join again by its invite link. They are not added on the link's word: /group add {} if you want them back.",
                                self.member_name(&joiner),
                                self.group_name(&group),
                                joiner.short()
                            ),
                        );
                        continue;
                    }
                    if self.groups.has_staged(&group) {
                        self.toast(format!(
                            "{} asked to join {} while a change was on its way; they will have to ask again.",
                            self.member_name(&joiner),
                            self.group_name(&group)
                        ));
                        continue;
                    }
                    if self.admin_by_someone_elses_word(&group) {
                        self.system(
                            Level::Warn,
                            format!(
                                "{} asked to join {}, where you were made an admin by whoever invited you rather than by the group. Adding them is a commit and a Welcome sealed to every member, so it is not done on their say-so: /group add {} if you want them in.",
                                self.member_name(&joiner),
                                self.group_name(&group),
                                joiner.short()
                            ),
                        );
                        continue;
                    }
                    match self.groups.stage_add(&group, &[key_package]) {
                        Ok(staged) => self.run_staged(staged, Purpose::Join(joiner)),
                        Err(e) => {
                            self.toast(format!("Could not add {}: {e}", self.member_name(&joiner)))
                        }
                    }
                }
                GroupEvent::TimerSet {
                    group,
                    by,
                    seconds,
                    changed,
                } => {
                    if !changed || !self.group_list.contains(&group) {
                        continue;
                    }
                    let who = self.member_name(&by);
                    self.note_in_group(group, &super::everyday::timer_note(&who, seconds));
                }
                GroupEvent::LeaveProposed { group, member } => {
                    // An admin takes the leaver out at once; the commit
                    // carries the pending proposal. Others hear of it
                    // from that commit.
                    let admin = self
                        .groups
                        .get(&group)
                        .is_some_and(|r| r.is_admin(&self.account));
                    if !admin || self.groups.has_staged(&group) {
                        continue;
                    }
                    match self.groups.stage_self_update(&group) {
                        Ok(staged) => self.run_staged(staged, Purpose::Leave(member)),
                        Err(e) => tracing::warn!("committing a leave: {e}"),
                    }
                }
                GroupEvent::RejoinRequest {
                    group,
                    member,
                    key_package,
                } => {
                    if self.groups.has_staged(&group) || self.admin_by_someone_elses_word(&group) {
                        continue;
                    }
                    // A member out of sync asks again and again while it
                    // stays out of sync, and each answer is a commit and
                    // a Welcome; a member that never comes back would
                    // have this client doing that work for ever.
                    if !self.rejoin_allowed(group, member) {
                        tracing::warn!(
                            "{}… has asked to rejoin too often; not answering for now",
                            member.short()
                        );
                        continue;
                    }
                    match self.groups.stage_rejoin(&group, member, &key_package) {
                        Ok(staged) => self.run_staged(staged, Purpose::Rejoin(member)),
                        Err(e) => self.toast(format!(
                            "Could not re-add {}: {e}",
                            self.member_name(&member)
                        )),
                    }
                }
                GroupEvent::OutOfSync { group } => {
                    self.note_in_group(
                        group,
                        "out of sync: a change was missed; asking the admins to re-add you",
                    );
                    match self.groups.rejoin_request(&group, now_ms()) {
                        Ok(outgoing) => self.fan_out(group, outgoing, None, None, None),
                        Err(e) => self.toast(format!("Could not ask to rejoin: {e}")),
                    }
                }
                GroupEvent::Refused { group, reason } => {
                    let name = self.group_name(&group);
                    self.system(Level::Warn, format!("{name}: {reason}"));
                }
            }
        }
    }

    fn describe_change(&self, by: &UserId, change: &Change) -> String {
        let who = self.member_name(by);
        match change {
            Change::Added(users) => format!("{who} added {}", self.names(users)),
            Change::Removed(users) => format!("{who} removed {}", self.names(users)),
            Change::Left(users) => format!("{} left", self.names(users)),
            Change::Renamed(name) => format!("{who} renamed the group to {name}"),
            Change::Admins(admins) => format!("{who} set the admins to {}", self.names(admins)),
            Change::LinkReset => format!("{who} reset the invite link"),
            Change::Updated => format!("{who} refreshed their keys"),
        }
    }

    /// A note in a group's conversation about the group itself.
    pub(super) fn note_in_group(&mut self, group: GroupId, text: &str) {
        self.record_group(
            group,
            ChatLine {
                delivered: true,
                note: Some(true),
                ..ChatLine::new(
                    uuid::Uuid::new_v4().to_string(),
                    Direction::Received,
                    now_ms(),
                    format!("· {text}"),
                )
            },
        );
    }

    fn record_group(&mut self, group: GroupId, line: ChatLine) {
        let entry = HistoryEntry {
            file: line.pending.clone(),
            from: line.sender,
            note: line.note,
            reply_to: line.reply_to.clone(),
            expire_after_s: line.expire_after_s,
            ..HistoryEntry::new(
                line.id.clone(),
                line.direction,
                line.timestamp_ms,
                line.text.clone(),
            )
        };
        if let Err(e) = self.store.append_group_history(&group, &entry) {
            self.toast(format!("Could not save history: {e}"));
        }
        if line.expire_after_s > 0 {
            self.expiry_dirty = true;
        }
        self.say_line(&Conversation::Group(group), &line);
        self.known_ids.insert(line.id.clone());
        self.group_threads.entry(group).or_default().push(line);
        self.trim_window(&Conversation::Group(group));
    }

    pub(super) fn group_line_mut(&mut self, group: &GroupId, id: &str) -> Option<&mut ChatLine> {
        self.group_threads
            .get_mut(group)
            .and_then(|lines| lines.iter_mut().rev().find(|l| l.id == id))
    }

    // --- upkeep --------------------------------------------------------------

    /// Put key packages on deposit (after connecting, and again when the
    /// relay said they ran low).
    pub(super) fn deposit_key_packages(&mut self) {
        if !self.client.relay_supports(feature::GROUPS) {
            return;
        }
        self.key_packages_due = None;
        let (packages, last_resort) = match self.groups.deposit(now_ms()) {
            Ok(deposit) => deposit,
            Err(e) => {
                self.system(Level::Warn, format!("Could not make key packages: {e}"));
                return;
            }
        };
        let client = self.client.clone();
        let tx = self.internal_tx.clone();
        tokio::spawn(async move {
            let result = client
                .deposit_key_packages(packages, last_resort)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(Internal::KeyPackages { result }).await;
        });
    }

    pub(super) fn on_key_packages(&mut self, result: Result<KeyPackageStatus, String>) {
        match result {
            Ok(status) => match self.groups.apply_status(&status.consumed) {
                Ok(true) => self.key_packages_due = Some(Instant::now() + REDEPOSIT_AFTER),
                Ok(false) => {}
                Err(e) => self.toast(format!("Could not record key packages: {e}")),
            },
            Err(e) => {
                tracing::warn!("key package deposit refused: {e}");
                self.key_packages_due = Some(Instant::now() + REDEPOSIT_AFTER);
            }
        }
    }

    /// Once a tick: a deposit that fell due, and one self-update that is.
    /// Run the maintenance pass now rather than at its next interval:
    /// after a rekey, so the leaves marked stale for it are refreshed
    /// without waiting (`docs/design/dh-rotation.md` section 6).
    pub(super) fn maintain_groups_now(&mut self) {
        self.last_group_maintenance = Instant::now()
            .checked_sub(MAINTENANCE_EVERY)
            .unwrap_or_else(Instant::now);
        self.maintain_groups();
    }

    pub(super) fn maintain_groups(&mut self) {
        if self.connection != Connection::Connected {
            return;
        }
        if self.key_packages_due.is_some_and(|at| Instant::now() >= at) {
            self.deposit_key_packages();
        }
        if self.last_group_maintenance.elapsed() < MAINTENANCE_EVERY {
            return;
        }
        self.last_group_maintenance = Instant::now();
        // Mailboxes the relay would not let us read are asked for again:
        // another member may have filled the capability in since.
        for group in std::mem::take(&mut self.mailbox_retry) {
            self.mailbox_watched.remove(&group);
        }
        self.sync_group_watches();
        // The account's unlinked devices: the engine refuses their
        // Welcomes and requests, and their leaves are taken out of every
        // group this client may take them out of, one per pass, until none
        // is left — a removal that lost a commit race, or was skipped
        // because another change was staged, is tried again here.
        let revoked: Vec<UserId> = self
            .with_devices(|d| d.revoked().iter().map(|r| r.device).collect())
            .unwrap_or_default();
        if let Err(e) = self.groups.note_revoked_devices(revoked) {
            tracing::warn!("noting unlinked devices for the groups: {e}");
        }
        if let Some((group, device)) = self
            .groups
            .revoked_leaves()
            .into_iter()
            .find(|(g, _)| !self.groups.has_staged(g))
        {
            match self.groups.stage_remove_device(&group, &device) {
                Ok(staged) => {
                    self.run_staged(staged, Purpose::Device(device));
                    return;
                }
                Err(e) => tracing::warn!("taking an unlinked device out of a group: {e}"),
            }
        }
        let due = self.groups.self_updates_due(now_ms());
        if let Some(group) = due.into_iter().find(|g| !self.groups.has_staged(g))
            && let Ok(staged) = self.groups.stage_self_update(&group)
        {
            self.run_staged(staged, Purpose::Refresh);
        }
    }
}

fn describe_answer(answer: &Result<SequencerAnswer, String>) -> String {
    match answer {
        Ok(SequencerAnswer::Stands(e)) => format!("it stands at epoch {e}"),
        Ok(SequencerAnswer::Stale(e)) => format!("the relay has it at epoch {e}"),
        Ok(SequencerAnswer::Exists(e)) => format!("the relay knows it at epoch {e}"),
        Ok(SequencerAnswer::NotFound) => "the relay does not know the group".into(),
        Ok(SequencerAnswer::Forbidden) => "the relay refused".into(),
        Ok(SequencerAnswer::RateLimited) => "too many changes at once".into(),
        Ok(SequencerAnswer::Other(what)) => what.clone(),
        Err(e) => e.clone(),
    }
}
