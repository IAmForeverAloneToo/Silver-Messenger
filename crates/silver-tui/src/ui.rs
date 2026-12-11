//! Rendering. Pure function of [`App`] state, except that it records the
//! message pane's scroll range so key handling can clamp to it.

use std::collections::HashMap;
use std::hash::{DefaultHasher, Hash, Hasher};

use jiff::civil::Date;
use jiff::tz::TimeZone;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Position, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState};
use silver_client::Direction;
use silver_protocol::UserId;
use silver_protocol::envelope::ReceiptKind;
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::app::{App, ChatLine, Connection, Level, Pane, View, ViewRow};

/// Rows the compose box may grow to before it scrolls.
const INPUT_MAX_ROWS: u16 = 6;

/// One row of the message pane before it is drawn: the styled line and
/// which entry of the pane's list it came from.
type Row = (Line<'static>, Option<usize>);

/// Below this many columns the chat list is folded away and the chat
/// title says which pane this is.
const NARROW_WIDTH: u16 = 70;

/// The rows each line of the open conversation was laid out as, kept from
/// one frame to the next.
///
/// A frame is drawn for every key, and laying out a long conversation —
/// wrapping every message, measuring every character — on each one is
/// what made a long paste or a long history slow to type into. A line's
/// rows depend only on what [`line_print`] hashes, so a line whose print
/// is unchanged is drawn from here. The print covers everything the rows
/// are made of, so what is drawn is what laying the line out afresh
/// would draw; a stale entry costs a lookup, never a wrong row.
#[derive(Default)]
pub struct RowCache {
    pane: Option<Pane>,
    lines: HashMap<String, (u64, Vec<Line<'static>>, Option<Slot>)>,
    /// Where the pictures drawn by escape sequence sit among the rows of
    /// the pane last laid out: the row index and the slot.
    slots: Vec<(usize, Slot)>,
}

/// Rows a line leaves empty for a picture drawn by escape sequence:
/// where among its rows they start, the columns before the picture, and
/// its size in cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slot {
    offset: usize,
    indent: u16,
    cols: u16,
    rows: u16,
    id: u32,
}

pub fn draw(frame: &mut Frame, app: &mut App) {
    // The ground: the terminal's own colours, or the palette's when it
    // sets them (contrast).
    frame.render_widget(Block::new().style(app.theme.text), frame.area());
    let [main, status] =
        Layout::vertical([Constraint::Min(3), Constraint::Length(1)]).areas(frame.area());
    app.narrow = frame.area().width < NARROW_WIDTH;
    let sidebar_width = if app.narrow { 0 } else { app.sidebar_width };
    let [sidebar, chat] =
        Layout::horizontal([Constraint::Length(sidebar_width), Constraint::Min(20)]).areas(main);
    let input_rows = (app.input.split('\n').count() as u16).clamp(1, INPUT_MAX_ROWS);
    let [messages, input] =
        Layout::vertical([Constraint::Min(3), Constraint::Length(input_rows + 2)]).areas(chat);

    if app.narrow {
        app.view.sidebar_rows.clear();
    } else {
        draw_sidebar(frame, app, sidebar);
    }
    draw_messages(frame, app, messages);
    draw_input(frame, app, input);
    draw_status(frame, app, status);
    app.view.sidebar = sidebar;
    app.view.input = input;
    app.view.status = status;
    if app.help_open {
        // Nothing drawn by escape sequence over the help.
        app.view.placements.clear();
        draw_help(frame, app, main);
    }
}

/// The help overlay: every command and key, over the middle of the screen,
/// scrolling when the terminal is too short for all of it.
fn draw_help(frame: &mut Frame, app: &mut App, area: Rect) {
    // On a clear ground: the panes' edges showing either side of the box
    // read as stray letters. The status line below stays, with the keys
    // the help takes.
    frame.render_widget(Clear, area);
    frame.render_widget(Block::new().style(app.theme.text), area);
    let width = area.width.saturating_sub(4).clamp(20, 108).min(area.width);
    let inner_width = width.saturating_sub(2) as usize;
    let heading =
        |t: &str| Line::styled(t.to_owned(), Style::default().add_modifier(Modifier::BOLD));
    let mut text: Vec<Line> = vec![heading("Commands")];
    for c in crate::commands::COMMANDS {
        let head = if c.args.is_empty() {
            format!("/{}", c.name)
        } else {
            format!("/{} {}", c.name, c.args)
        };
        // The description wraps under itself, not under the command.
        text.extend(wrap_message(
            vec![Span::styled(format!("  {head:<28} "), Style::default())],
            c.help,
            app.theme.dim,
            inner_width,
        ));
    }
    text.push(Line::from(""));
    text.push(heading("Keys"));
    for k in crate::commands::KEY_HELP {
        text.extend(wrap_message(
            vec![Span::raw("  ")],
            k,
            Style::default(),
            inner_width,
        ));
    }
    let total = text.len();
    let height = (total as u16 + 2)
        .clamp(3, area.height.saturating_sub(2).max(3))
        .min(area.height);
    let visible = height.saturating_sub(2) as usize;
    app.help_scroll = app.help_scroll.min(total.saturating_sub(visible));
    let rect = Rect::new(
        area.width.saturating_sub(width) / 2,
        area.height.saturating_sub(height) / 2,
        width,
        height,
    );
    frame.render_widget(Clear, rect);
    let mut block = Block::bordered().title(" Help · any other key closes ");
    let below = total.saturating_sub(app.help_scroll + visible);
    if below > 0 {
        block = block.title_bottom(Line::styled(
            format!(" {} {below} more (PgDn) ", app.glyphs.more_below),
            app.theme.dim,
        ));
    }
    let shown: Vec<Line> = text
        .into_iter()
        .skip(app.help_scroll)
        .take(visible)
        .collect();
    frame.render_widget(
        Paragraph::new(shown).block(block).style(app.theme.text),
        rect,
    );
}

fn draw_sidebar(frame: &mut Frame, app: &mut App, area: Rect) {
    let inner_width = area.width.saturating_sub(2) as usize;
    let inner_height = area.height.saturating_sub(2) as usize;
    let (lines, panes) = sidebar_lines(app, inner_width);
    // Scrolled so the selected entry is always on screen.
    let selected_row = panes
        .iter()
        .position(|p| *p == Some(app.selected))
        .unwrap_or(0);
    if selected_row < app.sidebar_scroll {
        app.sidebar_scroll = selected_row;
    }
    if inner_height > 0 && selected_row >= app.sidebar_scroll + inner_height {
        app.sidebar_scroll = selected_row + 1 - inner_height;
    }
    app.sidebar_scroll = app
        .sidebar_scroll
        .min(lines.len().saturating_sub(inner_height));
    let shown: Vec<Line> = lines
        .into_iter()
        .skip(app.sidebar_scroll)
        .take(inner_height)
        .collect();
    app.view.sidebar_rows = panes
        .into_iter()
        .skip(app.sidebar_scroll)
        .take(inner_height)
        .collect();
    let block = Block::bordered().title(" Chats ");
    frame.render_widget(Paragraph::new(shown).block(block), area);
}

/// A chat's label with what it holds that is not on screen: that it is
/// muted, and a line typed and not sent.
fn marked(app: &App, pane: Pane, mut label: String) -> String {
    if app.is_muted(pane) {
        label = format!("{label} {}", app.glyphs.muted);
    }
    if app.has_draft(pane) {
        label = format!("{label} {}", app.glyphs.draft);
    }
    label
}

/// The chat list's rows, and the pane each one opens (`None` for a
/// divider or a hint): System, contacts, groups, then a divider and what
/// waits -- strangers marked `?`, drawn dim, named by id alone.
fn sidebar_lines(app: &App, inner_width: usize) -> (Vec<Line<'static>>, Vec<Option<usize>>) {
    let mut lines: Vec<Line<'static>> = Vec::new();
    let mut panes: Vec<Option<usize>> = Vec::new();

    let row = |label: String, badge: Option<usize>, selected: bool, dim: bool| -> Line<'static> {
        let badge = badge.map(|n| format!(" {n} ")).unwrap_or_default();
        let room = inner_width.saturating_sub(badge.width() + 1);
        let label = truncate(&label, room);
        let pad = inner_width.saturating_sub(label.width() + badge.width());
        let style = if selected {
            app.theme.selected
        } else if dim {
            app.theme.dim
        } else {
            Style::default()
        };
        let badge_style = if selected { style } else { app.theme.badge };
        Line::from(vec![
            Span::styled(
                format!(" {label}{}", " ".repeat(pad.saturating_sub(1))),
                style,
            ),
            Span::styled(badge, badge_style),
        ])
    };

    let mut divided = false;
    for (index, pane) in app.panes().into_iter().enumerate() {
        let selected = app.selected == index;
        let line = match pane {
            Pane::System => row("System".into(), None, selected, false),
            Pane::Thread(id) => {
                let Some(contact) = app.contacts.iter().find(|c| c.user_id == id) else {
                    continue;
                };
                let unread = app.unread.get(&id).map(|ids| ids.len()).filter(|n| *n > 0);
                let label = if contact.revoked {
                    format!("{} (revoked)", contact.display_name())
                } else if contact.verified {
                    format!("{} {}", app.glyphs.verified, contact.display_name())
                } else {
                    contact.display_name()
                };
                row(marked(app, pane, label), unread, selected, false)
            }
            Pane::Group(group) => {
                let unread = app
                    .group_unread
                    .get(&group)
                    .map(|ids| ids.len())
                    .filter(|n| *n > 0);
                let label = match app.group_state_label(&group) {
                    Some(state) => format!("# {} ({state})", app.group_name(&group)),
                    None => format!("# {}", app.group_name(&group)),
                };
                row(marked(app, pane, label), unread, selected, false)
            }
            Pane::Request(_) | Pane::Invitation(_) => {
                if !divided {
                    divided = true;
                    lines.push(separator(" requests ", inner_width, app.theme.dim));
                    panes.push(None);
                }
                match pane {
                    Pane::Request(from) => {
                        let held = app
                            .requests
                            .iter()
                            .find(|r| r.from == from)
                            .map_or(0, |r| r.messages.len());
                        row(
                            format!("? {}…", from.short()),
                            Some(held).filter(|n| *n > 0),
                            selected,
                            true,
                        )
                    }
                    _ => {
                        let Pane::Invitation(group) = pane else {
                            continue;
                        };
                        let name = app
                            .invitations()
                            .into_iter()
                            .find(|h| h.group == group)
                            .map(|h| h.name)
                            .unwrap_or_default();
                        row(format!("? invitation · {name}"), None, selected, true)
                    }
                }
            }
        };
        lines.push(line);
        panes.push(Some(index));
    }
    if app.contacts.is_empty() && !app.has_waiting() {
        for line in [
            Line::from(""),
            Line::styled(" no contacts yet", app.theme.dim),
            Line::styled(" /add <user-id>", app.theme.dim),
        ] {
            lines.push(line);
            panes.push(None);
        }
    }
    (lines, panes)
}

fn draw_messages(frame: &mut Frame, app: &mut App, area: Rect) {
    let width = area.width.saturating_sub(2) as usize;
    let height = area.height.saturating_sub(2) as usize;

    let pane = app.selected_pane();
    let mut cache = std::mem::take(&mut app.row_cache);
    if cache.pane != Some(pane) {
        cache.lines.clear();
        cache.pane = Some(pane);
    }
    cache.slots.clear();
    let (title, rows) = match pane {
        Pane::Group(group) => (
            app.group_title(&group),
            group_rows(app, &group, width, &mut cache),
        ),
        Pane::System => (" System ".to_owned(), system_rows(app, width)),
        Pane::Request(from) => (
            request_title(app, from, width),
            request_rows(app, from, width, &mut cache),
        ),
        Pane::Invitation(group) => (
            invitation_title(app, group),
            invitation_rows(app, group, width),
        ),
        Pane::Thread(id) => match app.contacts.iter().find(|c| c.user_id == id) {
            Some(contact) => (
                fit_id(
                    width,
                    |shown| {
                        format!(
                            " {}{}{shown}{}{}{} ",
                            if contact.verified && !contact.revoked {
                                format!("{} ", app.glyphs.verified)
                            } else {
                                String::new()
                            },
                            // Without an alias the name is the id's start,
                            // which the id beside it already shows.
                            if contact.alias.as_deref().is_some_and(|a| !a.is_empty()) {
                                format!("{} · ", contact.display_name())
                            } else {
                                String::new()
                            },
                            if contact.revoked { " · revoked" } else { "" },
                            app.encryption_label(contact)
                                .map(|l| format!(" · {l}"))
                                .unwrap_or_default(),
                            if app.has_older_lines(&silver_client::Conversation::Contact(id)) {
                                " · older lines in the file"
                            } else {
                                ""
                            }
                        )
                    },
                    &id,
                ),
                thread_rows(app, &id, width, &mut cache),
            ),
            None => (" System ".to_owned(), system_rows(app, width)),
        },
    };
    let slots = std::mem::take(&mut cache.slots);
    app.row_cache = cache;

    let total = rows.len();
    app.max_scroll = total.saturating_sub(height);
    app.scroll = app.scroll.min(app.max_scroll);
    let end = total.saturating_sub(app.scroll);
    let start = end.saturating_sub(height);
    let inner = Rect::new(
        area.x + 1,
        area.y + 1,
        area.width.saturating_sub(2),
        area.height.saturating_sub(2),
    );
    // A pane drawn at another width lays its rows out differently, so a
    // selection made before no longer names the same text.
    if app.view.messages.width != inner.width || app.view.pane != pane {
        app.selection = None;
    }
    let (visible, recorded): (Vec<Line>, Vec<ViewRow>) = rows
        .into_iter()
        .map(|(line, source)| {
            let text: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
            (line, ViewRow { text, source })
        })
        .unzip();
    let visible: Vec<Line> = visible.into_iter().skip(start).take(end - start).collect();

    // Without the chat list, the title says where in it this pane sits.
    let title = if app.narrow {
        format!("{}{}/{} ", title, app.selected + 1, app.pane_count())
    } else {
        title
    };
    // The pane with a selection has the keyboard's attention; otherwise
    // the compose box does, and its border says so.
    let mut block = Block::bordered().title(truncate(&title, width));
    if app.selection.is_some() {
        block = block.border_style(app.theme.accent);
    }
    if app.scroll > 0 {
        block = block.title_bottom(Line::styled(
            format!(" {} {} more ", app.glyphs.more_below, app.scroll),
            app.theme.dim,
        ));
    }
    frame.render_widget(Paragraph::new(visible).block(block), area);
    if total > height && height > 0 {
        // On the right border, between the corners; clicks and drags on
        // it scroll (see App::on_scrollbar).
        let mut state = ScrollbarState::new(total.saturating_sub(height)).position(start);
        let track = Rect::new(
            area.x,
            area.y + 1,
            area.width,
            area.height.saturating_sub(2),
        );
        frame.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None),
            track,
            &mut state,
        );
    }
    // A picture is put on screen only when every row of it is in view;
    // a part-hidden one shows its rows empty until scrolled to.
    let placements = slots
        .into_iter()
        .filter(|(row, slot)| *row >= start && row + slot.rows as usize <= end)
        .map(|(row, slot)| crate::preview::Placement {
            id: slot.id,
            x: inner.x + slot.indent,
            y: inner.y + (row - start) as u16,
            cols: slot.cols,
            rows: slot.rows,
        })
        .collect();
    app.view = View {
        pane,
        messages: inner,
        rows: recorded,
        start,
        sidebar: app.view.sidebar,
        sidebar_rows: std::mem::take(&mut app.view.sidebar_rows),
        input: app.view.input,
        status: app.view.status,
        placements,
    };
    highlight_selection(frame, app, inner, start, end);
}

/// Draw the selection over the rows just rendered, by reversing the cells
/// it covers.
fn highlight_selection(frame: &mut Frame, app: &App, inner: Rect, start: usize, end: usize) {
    let Some(selection) = app.selection else {
        return;
    };
    let ((r0, c0), (r1, c1)) = selection.bounds();
    let reversed = Style::default().add_modifier(Modifier::REVERSED);
    let buf = frame.buffer_mut();
    for row in r0.max(start)..=r1.min(end.saturating_sub(1)) {
        if row < start {
            continue;
        }
        let y = inner.y + (row - start) as u16;
        let (from, to) = if selection.rows_only {
            (0, inner.width as usize)
        } else {
            let from = if row == r0 { c0 } else { 0 };
            let to = if row == r1 {
                c1.saturating_add(1).min(inner.width as usize)
            } else {
                inner.width as usize
            };
            (from, to)
        };
        for col in from..to {
            if let Some(cell) = buf.cell_mut((inner.x + col as u16, y)) {
                cell.set_style(reversed);
            }
        }
    }
}

fn system_rows(app: &App, width: usize) -> Vec<Row> {
    let mut rows = Vec::new();
    let mut last_clock = None;
    for (i, line) in app.system.iter().enumerate() {
        let (style, mark) = match line.level {
            Level::Info => (Style::default(), "  "),
            // Marked as well as coloured, so a warning stands out among
            // the notices without colour too.
            Level::Warn => (app.theme.warn, "! "),
            Level::Code => {
                // Dark modules on a light ground whatever the theme, so a
                // phone camera reads it.
                rows.push((
                    Line::styled(truncate(&line.text, width), app.theme.code),
                    Some(i),
                ));
                continue;
            }
        };
        // The time once for lines written in the same minute, as a
        // block of them usually is (the welcome, /whois, /help).
        let now = clock(line.timestamp_ms);
        let shown = if last_clock.as_ref() == Some(&now) {
            " ".repeat(now.width())
        } else {
            now.clone()
        };
        last_clock = Some(now);
        let prefix = vec![
            Span::styled(format!("{shown} "), app.theme.dim),
            Span::styled(mark, style),
        ];
        // A row that carries a line on is marked as one, in the column
        // the level mark takes. Lines written in the same minute leave
        // the clock blank, so an unmarked continuation — text that some
        // peer had a hand in, padded to wrap just so — would start where
        // a fresh notice starts, and read as one this program wrote.
        let continued = Span::styled(app.glyphs.continued, app.theme.dim);
        rows.extend(
            wrap_continued(prefix, &line.text, style, width, Some(continued))
                .into_iter()
                .map(|l| (l, Some(i))),
        );
    }
    rows
}

/// The title of a request's pane: its number, that the writer is not a
/// contact, their id, and how much waits. The label comes before the id
/// so that a narrow pane, which cuts the title's end, never cuts it.
fn request_title(app: &App, from: UserId, width: usize) -> String {
    let n = app.number_of(Pane::Request(from)).unwrap_or(0);
    let count = app
        .requests
        .iter()
        .find(|r| r.from == from)
        .map_or(0, |r| r.messages.len());
    // Wide enough, the title has the whole id; else the start of it, and
    // a click on the title or /whois gives the rest.
    fit_id(
        width,
        |shown| {
            format!(
                " request {n} · not a contact · {shown} · {count} message{} ",
                if count == 1 { "" } else { "s" }
            )
        },
        &from,
    )
}

/// A title naming a person by id: with the whole id when it fits in
/// `width`, else with its first characters, so the rest of the title (how
/// the chat is protected, chiefly) is not what the border cuts off. A
/// click on the title copies the whole id either way.
fn fit_id(width: usize, title: impl Fn(&str) -> String, id: &UserId) -> String {
    let full = title(&id.to_string());
    if full.chars().count() <= width {
        full
    } else {
        title(&format!("{}…", id.short()))
    }
}

/// A stranger's held messages, laid out as a chat: every one, with its
/// time, under the stranger's id; nothing was sent, so no marks.
fn request_rows(app: &App, from: UserId, width: usize, cache: &mut RowCache) -> Vec<Row> {
    let Some(request) = app.requests.iter().find(|r| r.from == from) else {
        return Vec::new();
    };
    let lines: Vec<ChatLine> = request
        .messages
        .iter()
        .map(|held| ChatLine {
            delivered: true,
            ..ChatLine::new(
                held.id.clone(),
                Direction::Received,
                held.timestamp_ms,
                held.text.clone(),
            )
        })
        .collect();
    let name = format!("{}…", from.short());
    lines_rows(
        app,
        &lines,
        &|_| name.clone(),
        &|_| name.clone(),
        &|text: &str| text.to_owned(),
        None,
        false,
        width,
        cache,
    )
}

/// The title of an invitation's pane: its number, the group's name (the
/// inviter's word), who invited, how many are in it, and when it came.
fn invitation_title(app: &App, group: silver_protocol::group::GroupId) -> String {
    let n = app.number_of(Pane::Invitation(group)).unwrap_or(0);
    match app.invitations().into_iter().find(|h| h.group == group) {
        Some(held) => format!(
            " invitation {n} · {} · from {}… · {} members · {} ",
            held.name,
            held.from.short(),
            held.members.len(),
            clock(held.received_at_ms)
        ),
        None => " invitation ".to_owned(),
    }
}

/// What the client knows of a group before joining it, and what the
/// three answers do.
fn invitation_rows(app: &App, group: silver_protocol::group::GroupId, width: usize) -> Vec<Row> {
    let Some(held) = app.invitations().into_iter().find(|h| h.group == group) else {
        return Vec::new();
    };
    let mut rows: Vec<Row> = Vec::new();
    let text = format!(
        "{}… ({}) invites you to the group {}, {} members, at {}.",
        held.from.short(),
        held.from,
        held.name,
        held.members.len(),
        clock(held.received_at_ms)
    );
    rows.extend(
        wrap_message(vec![], &text, Style::default(), width)
            .into_iter()
            .map(|l| (l, None)),
    );
    rows.push((Line::from(""), None));
    rows.extend(
        wrap_message(
            vec![],
            "The name is the inviter's word, and the client knows nothing else of the group until you join. /accept joins it. /decline turns it down and tells nobody; their next invitation waits without ringing. /block drops everything of theirs from now on.",
            app.theme.dim,
            width,
        )
        .into_iter()
        .map(|l| (l, None)),
    );
    rows
}

fn thread_rows(app: &App, peer: &UserId, width: usize, cache: &mut RowCache) -> Vec<Row> {
    let Some(lines) = app.threads.get(peer) else {
        return Vec::new();
    };
    let peer_name = app
        .contacts
        .iter()
        .find(|c| c.user_id == *peer)
        .map(|c| c.display_name())
        .unwrap_or_default();
    let marker = app
        .new_marker
        .as_ref()
        .filter(|(p, _)| p == peer)
        .map(|(_, id)| id.as_str());
    lines_rows(
        app,
        lines,
        &|_| peer_name.clone(),
        &|_| peer_name.clone(),
        &|text: &str| text.to_owned(),
        marker,
        true,
        width,
        cache,
    )
}

fn group_rows(
    app: &App,
    group: &silver_protocol::group::GroupId,
    width: usize,
    cache: &mut RowCache,
) -> Vec<Row> {
    let Some(lines) = app.group_threads.get(group) else {
        return Vec::new();
    };
    let marker = app
        .group_new_marker
        .as_ref()
        .filter(|(g, _)| g == group)
        .map(|(_, id)| id.as_str());
    lines_rows(
        app,
        lines,
        &|line: &ChatLine| match line.sender {
            Some(sender) => app.member_name(&sender),
            None => String::new(),
        },
        &|user: &UserId| app.member_name(user),
        &|text: &str| app.decode_mentions(group, text),
        marker,
        true,
        width,
        cache,
    )
}

/// The rows of a conversation: date rules, the "new messages" rule, and
/// each line with its clock, name, mark and text, the quote of what it
/// answers above it and the reactions to it below. `name_of` names the
/// writer of a received line (an empty name is a note about the chat);
/// `who` names whoever reacted.
///
/// What each line needs is worked out here, cheaply, and its rows come
/// from `cache` when that is unchanged; see [`RowCache`].
#[allow(clippy::too_many_arguments)]
fn lines_rows(
    app: &App,
    lines: &[ChatLine],
    name_of: &dyn Fn(&ChatLine) -> String,
    who: &dyn Fn(&UserId) -> String,
    shown: &dyn Fn(&str) -> String,
    marker: Option<&str>,
    previews: bool,
    width: usize,
    cache: &mut RowCache,
) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();
    let zone = TimeZone::system();
    let mut last_day: Option<Date> = None;
    let today = jiff::Timestamp::now()
        .to_zoned_datetime(zone.clone())
        .date();
    // The message a reply answers, found by id once per frame rather than
    // by a search through the conversation per reply. The first line with
    // an id is the one meant, as a search from the top would find.
    let mut by_id: HashMap<&str, &ChatLine> = HashMap::with_capacity(lines.len());
    for line in lines {
        by_id.entry(line.id.as_str()).or_insert(line);
    }
    // What every line's rows depend on alike.
    let frame_print = {
        let mut h = DefaultHasher::new();
        width.hash(&mut h);
        app.glyphs.ascii.hash(&mut h);
        format!("{:?}", app.theme).hash(&mut h);
        if previews {
            app.preview_mode.hash(&mut h);
            if app.preview_mode.is_graphics() {
                crate::preview::cell_pixels().hash(&mut h);
            }
        }
        h.finish()
    };
    let previews = previews && app.preview_mode != crate::preview::Mode::Off;
    let mut kept: HashMap<String, (u64, Vec<Line<'static>>, Option<Slot>)> =
        HashMap::with_capacity(lines.len());
    for (i, line) in lines.iter().enumerate() {
        // A separator whenever the calendar day changes.
        let day = local(line.timestamp_ms, &zone).map(|t| t.date());
        if day != last_day {
            if let Some(day) = day {
                rows.push((
                    separator(&day_label(day, today), width, app.theme.dim),
                    None,
                ));
            }
            last_day = day;
        }
        // A rule above what arrived while this chat was not open.
        if marker == Some(line.id.as_str()) {
            rows.push((separator(" new messages ", width, app.theme.accent), None));
        }
        let mut parts = LineParts::of(line, &by_id, name_of, who, shown);
        // A saved file's preview: only files received and still there.
        if previews && !line.deleted && line.direction == Direction::Received {
            parts.preview = line.file.as_deref().and_then(|p| app.previews.lookup(p));
        }
        let print = line_print(frame_print, line, &parts);
        let (laid, slot) = match cache.lines.remove(&line.id) {
            Some((was, laid, slot)) if was == print => (laid, slot),
            _ => line_rows(app, line, parts, width),
        };
        if let Some(slot) = slot {
            cache.slots.push((rows.len() + slot.offset, slot));
        }
        rows.extend(laid.iter().cloned().map(|l| (l, Some(i))));
        kept.insert(line.id.clone(), (print, laid, slot));
    }
    cache.lines = kept;
    rows
}

/// What a line's rows show that does not come from the line itself: the
/// names, the text as shown, the quote of what it answers.
struct LineParts {
    name: String,
    quote: Option<String>,
    text: String,
    reactions: Vec<(String, String)>,
    /// What the saved file behind the line is, once looked at.
    preview: Option<std::sync::Arc<crate::preview::Prepared>>,
}

impl LineParts {
    fn of(
        line: &ChatLine,
        by_id: &HashMap<&str, &ChatLine>,
        name_of: &dyn Fn(&ChatLine) -> String,
        who: &dyn Fn(&UserId) -> String,
        shown: &dyn Fn(&str) -> String,
    ) -> Self {
        let name = match line.direction {
            Direction::Sent => "you".to_owned(),
            Direction::Received => name_of(line),
        };
        if line.deleted {
            return Self {
                name,
                quote: None,
                text: String::new(),
                reactions: Vec::new(),
                preview: None,
            };
        }
        // The message answered, quoted from this side's own copy of it.
        let quote = line
            .reply_to
            .as_ref()
            .map(|target| match by_id.get(target.as_str()) {
                Some(t) if t.deleted => "a deleted message".to_owned(),
                Some(t) => {
                    let author = match t.direction {
                        Direction::Sent => "you".to_owned(),
                        Direction::Received => name_of(t),
                    };
                    let text = shown(&t.text);
                    let first = text.lines().next().unwrap_or_default();
                    format!("{author}: {first}")
                }
                None => "a message you do not have".to_owned(),
            });
        let text = if line.edited {
            format!("{} (edited)", shown(&line.text))
        } else {
            shown(&line.text)
        };
        let reactions = line
            .reactions
            .iter()
            .map(|reaction| {
                let name = match reaction.from {
                    None => "you".to_owned(),
                    Some(user) => who(&user),
                };
                (reaction.emoji.clone(), name)
            })
            .collect();
        Self {
            name,
            quote,
            text,
            reactions,
            preview: None,
        }
    }
}

/// A hash of everything [`line_rows`] reads, for [`RowCache`].
fn line_print(frame_print: u64, line: &ChatLine, parts: &LineParts) -> u64 {
    let mut h = DefaultHasher::new();
    frame_print.hash(&mut h);
    line.timestamp_ms.hash(&mut h);
    matches!(line.direction, Direction::Sent).hash(&mut h);
    line.deleted.hash(&mut h);
    line.failed.hash(&mut h);
    line.delivered.hash(&mut h);
    line.receipt
        .map(|r| matches!(r, ReceiptKind::Read))
        .hash(&mut h);
    (line.expire_after_s > 0).hash(&mut h);
    line.is_note().hash(&mut h);
    parts.name.hash(&mut h);
    parts.quote.hash(&mut h);
    parts.text.hash(&mut h);
    parts.reactions.hash(&mut h);
    parts.preview.as_ref().map(|p| p.id).hash(&mut h);
    h.finish()
}

/// The rows of one line of a conversation, without the rules above it,
/// and the rows it leaves for a picture drawn by escape sequence.
fn line_rows(
    app: &App,
    line: &ChatLine,
    parts: LineParts,
    width: usize,
) -> (Vec<Line<'static>>, Option<Slot>) {
    let g = app.glyphs;
    let mut rows: Vec<Line<'static>> = Vec::new();
    let LineParts {
        name,
        quote,
        text,
        reactions,
        preview,
    } = parts;
    let name_style = match line.direction {
        Direction::Sent => app.theme.you,
        Direction::Received => app.theme.peer,
    };
    let stamp = format!("{} ", clock(line.timestamp_ms));
    let indent = " ".repeat(stamp.width().min(width / 2));
    // Deleted for everyone by its author: a placeholder, dim.
    if line.deleted {
        let text = format!("· {name} deleted a message");
        let rows = wrap_message(
            vec![Span::styled(stamp, app.theme.dim)],
            &text,
            app.theme.dim,
            width,
        );
        return (rows, None);
    }
    if let Some(quote) = quote {
        let room = width.saturating_sub(indent.width()).max(1);
        rows.push(Line::from(vec![
            Span::raw(indent.clone()),
            Span::styled(
                truncate(&format!("{} {quote}", g.reply), room),
                app.theme.dim,
            ),
        ]));
    }
    // ⋯ waiting for the relay, ✓ accepted by the relay, ✓✓ delivered to
    // their device, ✓✓ in colour read, ✗ refused for good (or their
    // ASCII stand-ins).
    let (mark, mark_style) = match line.direction {
        Direction::Sent if line.failed => (g.failed, app.theme.error),
        Direction::Sent if !line.delivered => (g.pending, app.theme.dim),
        Direction::Sent => match line.receipt {
            Some(ReceiptKind::Read) => (g.delivered, app.theme.read),
            Some(ReceiptKind::Delivered) => (g.delivered, app.theme.dim),
            None => (g.accepted, app.theme.dim),
        },
        Direction::Received => ("", Style::default()),
    };
    let mark = if mark.is_empty() {
        String::new()
    } else {
        format!(" {mark}")
    };
    // A line with a timer carries the hourglass, so what will go is
    // told from what stays.
    let timer = if line.expire_after_s > 0 {
        format!(" {}", g.timer)
    } else {
        String::new()
    };
    let prefix = if name.is_empty() {
        vec![Span::styled(stamp, app.theme.dim)]
    } else {
        vec![
            Span::styled(stamp, app.theme.dim),
            Span::styled(name, name_style.add_modifier(Modifier::BOLD)),
            Span::styled(mark, mark_style),
            Span::styled(timer, app.theme.dim),
            Span::raw(": "),
        ]
    };
    // Dimmed only when this client wrote it: a received message that
    // began with the note prefix used to be dimmed like one, which
    // let a sender dress a message up as the conversation's own voice.
    let style = if line.is_note() {
        app.theme.dim
    } else {
        Style::default()
    };
    rows.extend(wrap_message(prefix, &text, style, width));
    let slot = preview
        .as_deref()
        .and_then(|p| preview_rows(app, p, &indent, width, &mut rows));
    // The reactions, by reaction, with the names of those who gave it.
    if !reactions.is_empty() {
        let mut given: Vec<(&str, Vec<&str>)> = Vec::new();
        for (emoji, name) in &reactions {
            match given.iter_mut().find(|(e, _)| e == emoji) {
                Some((_, names)) => names.push(name),
                None => given.push((emoji.as_str(), vec![name.as_str()])),
            }
        }
        let text = given
            .iter()
            .map(|(emoji, names)| format!("{emoji} {}", names.join(", ")))
            .collect::<Vec<_>>()
            .join(" · ");
        let room = width.saturating_sub(indent.width()).max(1);
        rows.push(Line::from(vec![
            Span::raw(indent.clone()),
            Span::styled(truncate(&text, room), app.theme.dim),
        ]));
    }
    (rows, slot)
}

/// The rows under a saved file: what it is, a warning where its name
/// misleads, the first lines of a text file, and its picture. Half
/// blocks are rows of their own; a picture drawn by escape sequence gets
/// empty rows, and the slot that says where they are.
fn preview_rows(
    app: &App,
    preview: &crate::preview::Prepared,
    indent: &str,
    width: usize,
    rows: &mut Vec<Line<'static>>,
) -> Option<Slot> {
    use crate::preview::{Mode, block_rows, cell_pixels, cells_for};
    let room = width.saturating_sub(indent.width()).max(1);
    let row = |text: String, style: Style| {
        Line::from(vec![
            Span::raw(indent.to_owned()),
            Span::styled(truncate(&text, room), style),
        ])
    };
    if let Some(details) = &preview.details {
        rows.push(row(details.summary(), app.theme.dim));
        if let Some(warning) = &details.warning {
            rows.push(row(format!("! {warning}"), app.theme.warn));
        }
        let bar = if app.glyphs.ascii { "|" } else { "│" };
        for text in &details.snippet {
            rows.push(row(format!("{bar} {text}"), app.theme.dim));
        }
    }
    if let Some(note) = &preview.note {
        rows.push(row(note.clone(), app.theme.dim));
    }
    let picture = preview.picture.as_ref()?;
    let max_cols = (room as u16).min(crate::preview::MAX_COLS);
    match app.preview_mode {
        Mode::Blocks { truecolor } => {
            let (cols, height) = cells_for(picture, (1, 2), max_cols);
            rows.extend(block_rows(picture, cols, height, truecolor, indent));
            None
        }
        Mode::Kitty | Mode::Sixel => {
            let (cols, height) = cells_for(picture, cell_pixels(), max_cols);
            let slot = Slot {
                offset: rows.len(),
                indent: indent.width() as u16,
                cols,
                rows: height,
                id: preview.id,
            };
            rows.push(row("(picture)".to_owned(), app.theme.dim));
            for _ in 1..height {
                rows.push(Line::from(""));
            }
            Some(slot)
        }
        Mode::Text | Mode::Off => None,
    }
}

/// The text of `text` between display columns `from` and `to` (inclusive),
/// as a terminal would select it.
pub fn slice_columns(text: &str, from: usize, to: usize) -> String {
    let mut out = String::new();
    let mut col = 0;
    for ch in text.chars() {
        let w = ch.width().unwrap_or(0);
        if col > to {
            break;
        }
        if col >= from {
            out.push(ch);
        }
        col += w;
    }
    out
}

/// The word (run of non-blank characters) under display column `col`, as
/// its first and last column.
pub fn word_at(text: &str, col: usize) -> Option<(usize, usize)> {
    let mut start = None;
    let mut cursor = 0;
    for ch in text.chars() {
        let w = ch.width().unwrap_or(0).max(1);
        if ch.is_whitespace() {
            if let Some(s) = start.take()
                && col < cursor
            {
                return Some((s, cursor - 1));
            }
        } else if start.is_none() {
            start = Some(cursor);
        }
        cursor += w;
    }
    match start {
        Some(s) if col >= s && col < cursor => Some((s, cursor - 1)),
        _ => None,
    }
}

fn draw_input(frame: &mut Frame, app: &App, area: Rect) {
    let inner_width = area.width.saturating_sub(2) as usize;
    let inner_height = area.height.saturating_sub(2) as usize;
    let title = if app.input.starts_with('/') {
        " Command "
    } else if app.input.contains('\n') {
        " Message (Alt-Enter for a new line, Enter sends) "
    } else {
        " Message "
    };

    // Keep the cursor visible: scroll the box vertically to its line and
    // that line horizontally to its column.
    let lines: Vec<&str> = app.input.split('\n').collect();
    let (cursor_line, cursor_chars) = app.cursor_line_col();
    let top = (cursor_line + 1).saturating_sub(inner_height.max(1));
    let cursor_col: usize = lines[cursor_line]
        .chars()
        .take(cursor_chars)
        .map(|c| c.width().unwrap_or(0))
        .sum();
    let offset = cursor_col.saturating_sub(inner_width.saturating_sub(1));
    let shown: Vec<Line> = lines
        .iter()
        .enumerate()
        .skip(top)
        .take(inner_height.max(1))
        .map(|(i, text)| {
            if i == cursor_line {
                Line::from(skip_width(text, offset))
            } else {
                Line::from((*text).to_owned())
            }
        })
        .collect();

    frame.render_widget(
        Paragraph::new(shown).block(Block::bordered().title(title).border_style(
            if app.selection.is_none() && !app.help_open {
                app.theme.accent
            } else {
                Style::default()
            },
        )),
        area,
    );
    let x = area.x + 1 + (cursor_col - offset).min(inner_width.saturating_sub(1)) as u16;
    let y = area.y + 1 + (cursor_line - top) as u16;
    frame.set_cursor_position(Position::new(x, y));
}

fn draw_status(frame: &mut Frame, app: &App, area: Rect) {
    let g = app.glyphs;
    let (dot, label, style) = match app.connection {
        Connection::Connecting => (g.connecting, "connecting", app.theme.warn),
        Connection::Connected => (g.connected, "connected", app.theme.good),
        Connection::Disconnected => (g.disconnected, "disconnected", app.theme.error),
    };
    let mut spans = vec![
        Span::styled(format!(" {dot} {label} "), style),
        Span::styled(app.relay_url.clone(), app.theme.dim),
    ];
    // Built-in Tor: where it stands until it is ready, then a plain mark
    // that the route is Tor.
    if let Some(tor) = &app.tor {
        match tor.progress() {
            silver_client::TorProgress::Ready => {
                spans.push(Span::styled("  via Tor", app.theme.dim));
            }
            progress => spans.push(Span::styled(format!("  {progress}"), app.theme.warn)),
        }
    }
    if let Some(name) = &app.device_name {
        spans.push(Span::styled(
            format!("  device {}", silver_client::files::printable(name, 32)),
            app.theme.dim,
        ));
    }
    // Only when it is *not* anonymous: the relay learning who sent each
    // message is the state worth a mark, and the other is the default.
    if app.anonymous_submission == Some(false) {
        spans.push(Span::styled("  sender seen", app.theme.warn));
    }
    let pending = app.pending_count();
    if pending > 0 {
        spans.push(Span::styled(format!("  {pending} queued"), app.theme.warn));
    }
    let (message, style) = match &app.toast {
        Some((text, _)) => (text.clone(), app.theme.toast),
        None => (app.status_hint(), app.theme.dim),
    };
    // The message is what the line is for; the relay's address is the
    // first thing to give way to it, and what still does not fit ends in
    // an ellipsis rather than mid-word at the window's edge.
    let width = area.width as usize;
    let used = |spans: &[Span]| spans.iter().map(|s| s.content.width()).sum::<usize>();
    if used(&spans) + 2 + message.width() > width {
        spans.remove(1);
    }
    let room = width.saturating_sub(used(&spans) + 2);
    if room > 0 {
        spans.push(Span::raw("  "));
        spans.push(Span::styled(truncate(&message, room), style));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

// --- text helpers ----------------------------------------------------------

/// `timestamp_ms` in `zone`, or nothing for a time no calendar holds.
fn local(timestamp_ms: u64, zone: &TimeZone) -> Option<jiff::ZonedDateTime> {
    let ms = i64::try_from(timestamp_ms).ok()?;
    Some(
        jiff::Timestamp::from_millisecond(ms)
            .ok()?
            .to_zoned_datetime(zone.clone()),
    )
}

pub fn clock(timestamp_ms: u64) -> String {
    local(timestamp_ms, &TimeZone::system())
        .map(|t| t.strftime("%H:%M").to_string())
        .unwrap_or_else(|| "--:--".into())
}

/// Date and time, for lines shown outside their conversation.
pub fn stamp(timestamp_ms: u64) -> String {
    local(timestamp_ms, &TimeZone::system())
        .map(|t| t.strftime("%-d %b %H:%M").to_string())
        .unwrap_or_else(|| "--:--".into())
}

/// A day, for saying when something was done: `3 Dec 2026`.
pub fn day(timestamp_ms: u64) -> String {
    local(timestamp_ms, &TimeZone::system())
        .map(|t| t.strftime("%-d %b %Y").to_string())
        .unwrap_or_else(|| "an unknown day".into())
}

/// The date rule's text: today and yesterday by name, the rest in full.
fn day_label(day: Date, today: Date) -> String {
    let full = day.strftime("%A %-d %B %Y");
    if day == today {
        format!(" Today, {full} ")
    } else if today.yesterday().ok() == Some(day) {
        format!(" Yesterday, {full} ")
    } else {
        format!(" {full} ")
    }
}

/// A rule with `text` in the middle, `width` columns wide.
fn separator(text: &str, width: usize, style: Style) -> Line<'static> {
    let text_width = text.width().min(width);
    let left = width.saturating_sub(text_width) / 2;
    let right = width.saturating_sub(text_width + left);
    Line::styled(
        format!(
            "{}{}{}",
            "─".repeat(left),
            truncate(text, width),
            "─".repeat(right)
        ),
        style,
    )
}

/// Lay out `prefix` followed by word-wrapped `text`; continuation rows are
/// indented to the prefix width.
fn wrap_message(
    prefix: Vec<Span<'static>>,
    text: &str,
    style: Style,
    width: usize,
) -> Vec<Line<'static>> {
    wrap_continued(prefix, text, style, width, None)
}

/// [`wrap_message`], with `continued` (when given) at the end of each
/// continuation row's indent, followed by a space.
fn wrap_continued(
    prefix: Vec<Span<'static>>,
    text: &str,
    style: Style,
    width: usize,
    continued: Option<Span<'static>>,
) -> Vec<Line<'static>> {
    let width = width.max(8);
    let prefix_width: usize = prefix.iter().map(|s| s.content.width()).sum();
    let indent = prefix_width.min(width / 2);
    let mut rows = Vec::new();
    let mut first = true;
    for chunk in wrap_text(text, width.saturating_sub(indent).max(1)) {
        if first {
            let mut spans = prefix.clone();
            spans.push(Span::styled(chunk, style));
            rows.push(Line::from(spans));
            first = false;
        } else {
            let mut spans = Vec::with_capacity(4);
            match &continued {
                Some(mark) if indent > mark.content.width() => {
                    let pad = indent - mark.content.width() - 1;
                    spans.push(Span::raw(" ".repeat(pad)));
                    spans.push(mark.clone());
                    spans.push(Span::raw(" "));
                }
                _ => spans.push(Span::raw(" ".repeat(indent))),
            }
            spans.push(Span::styled(chunk, style));
            rows.push(Line::from(spans));
        }
    }
    if rows.is_empty() {
        rows.push(Line::from(prefix));
    }
    rows
}

/// Greedy word wrap on display width; over-long words are split hard.
fn wrap_text(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for para in text.split('\n') {
        let mut current = String::new();
        let mut current_width = 0;
        for word in para.split(' ') {
            let word_width = word.width();
            if word_width > width {
                if !current.is_empty() {
                    lines.push(std::mem::take(&mut current));
                }
                let mut piece = String::new();
                let mut piece_width = 0;
                for ch in word.chars() {
                    let w = ch.width().unwrap_or(0);
                    if piece_width + w > width && !piece.is_empty() {
                        lines.push(std::mem::take(&mut piece));
                        piece_width = 0;
                    }
                    piece.push(ch);
                    piece_width += w;
                }
                current = piece;
                current_width = piece_width;
            } else if current.is_empty() {
                current.push_str(word);
                current_width = word_width;
            } else if current_width + 1 + word_width <= width {
                current.push(' ');
                current.push_str(word);
                current_width += 1 + word_width;
            } else {
                lines.push(std::mem::replace(&mut current, word.to_owned()));
                current_width = word_width;
            }
        }
        lines.push(current);
    }
    lines
}

/// Cut `text` to at most `width` columns, with an ellipsis if shortened.
fn truncate(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_owned();
    }
    let mut out = String::new();
    let mut used = 0;
    for ch in text.chars() {
        let w = ch.width().unwrap_or(0);
        if used + w + 1 > width {
            break;
        }
        out.push(ch);
        used += w;
    }
    out.push('…');
    out
}

/// Drop leading characters until `columns` display columns have been skipped.
fn skip_width(text: &str, columns: usize) -> String {
    let mut skipped = 0;
    text.chars()
        .skip_while(|c| {
            if skipped >= columns {
                return false;
            }
            skipped += c.width().unwrap_or(0);
            true
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_on_words_and_splits_long_ones() {
        assert_eq!(
            wrap_text("the quick brown fox", 9),
            ["the quick", "brown fox"]
        );
        assert_eq!(wrap_text("abcdefghij", 4), ["abcd", "efgh", "ij"]);
        assert_eq!(wrap_text("a\nb", 10), ["a", "b"]);
        assert_eq!(wrap_text("", 10), [""]);
    }

    #[test]
    fn truncates_with_ellipsis() {
        assert_eq!(truncate("hello", 10), "hello");
        assert_eq!(truncate("hello world", 6), "hello…");
    }

    /// Replace what varies between runs (clocks, ids) so the screen can be
    /// compared with a stored snapshot.
    fn mask(screen: &str) -> String {
        const BASE58: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
        let is_id = |t: &str| t.len() >= 40 && t.chars().all(|c| BASE58.contains(c));
        let is_short = |t: &str| {
            t.ends_with('…')
                && t.chars().count() == 9
                && t.chars().take(8).all(|c| BASE58.contains(c))
        };
        // Clocks depend on the time zone: "12:00" becomes "hh:mm" wherever
        // it appears, borders and all.
        let mut chars: Vec<char> = screen.chars().collect();
        let mut i = 0;
        while i + 5 <= chars.len() {
            let window = &chars[i..i + 5];
            let clock = window[2] == ':'
                && [0, 1, 3, 4].iter().all(|&j| window[j].is_ascii_digit())
                && (i == 0 || !chars[i - 1].is_ascii_digit())
                && (i + 5 == chars.len() || !chars[i + 5].is_ascii_digit());
            if clock {
                chars[i..i + 5].copy_from_slice(&['h', 'h', ':', 'm', 'm']);
                i += 5;
            } else {
                i += 1;
            }
        }
        let screen: String = chars.into_iter().collect();
        screen
            .lines()
            .map(|line| {
                line.split(' ')
                    .map(|t| {
                        if is_id(t) {
                            "<id>"
                        } else if is_short(t) {
                            "<short>…"
                        } else {
                            t
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn test_app() -> (App, tempfile::TempDir) {
        use silver_client::{Client, ConnectOptions, Store};
        use std::sync::Arc;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (identity, _) = store.load_or_create_identity().unwrap();
        let url = "ws://127.0.0.1:1/ws".to_owned();
        let (client, _events) =
            Client::spawn(url.clone(), Arc::new(identity), ConnectOptions::default()).unwrap();
        let app = App::new(
            store,
            client,
            url,
            false,
            1,
            crate::glyphs::UNICODE,
            crate::theme::Theme::dark(),
            crate::app::AtRest::Passphrase,
        )
        .unwrap();
        (app, dir)
    }

    fn screen(app: &mut App, width: u16, height: u16) -> String {
        use ratatui::{Terminal, backend::TestBackend};
        let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| draw(f, app)).unwrap();
        let buf = terminal.backend().buffer();
        let mut got = String::new();
        for y in 0..buf.area.height {
            let line: String = (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect();
            got.push_str(line.trim_end());
            got.push('\n');
        }
        got
    }

    /// A saved file shows what it is under its line: the kind and size,
    /// a warning where the name misleads, and a picture in half blocks;
    /// in text mode no picture, and with a graphics protocol empty rows
    /// and a placement for them.
    #[tokio::test]
    async fn a_saved_file_shows_its_preview() {
        use crate::app::ChatLine;
        use crate::preview::Mode;
        use silver_client::Contact;
        use silver_client::preview::{Details, Kind, Picture};
        use silver_protocol::Identity;

        let (mut app, dir) = test_app();
        let peer = Identity::generate().user_id();
        app.contacts.push(Contact::new(peer));
        let saved = dir.path().join("downloads").join("cat.png");
        app.threads.insert(
            peer,
            vec![ChatLine {
                delivered: true,
                file: Some(saved.clone()),
                ..ChatLine::new(
                    "1",
                    Direction::Received,
                    1_735_732_800_000,
                    "[file] cat.png",
                )
            }],
        );
        app.selected = 1;
        app.preview_mode = Mode::Blocks { truecolor: true };
        // The first frame asks for the preview; it is made in between.
        let before = screen(&mut app, 80, 24);
        assert!(!before.contains("PNG picture"));
        assert_eq!(app.previews.take_wanted(), vec![saved.clone()]);
        let picture = Picture {
            width: 8,
            height: 8,
            rgba: [200u8, 10, 10, 255].repeat(64),
        };
        app.previews.ready(
            saved.clone(),
            Some(Details {
                kind: Kind::Png,
                size: Some((640, 640)),
                snippet: Vec::new(),
                warning: Some("named .png, but it is a Linux program: do not run it".into()),
            }),
            Some(picture),
            None,
        );
        let shown = screen(&mut app, 80, 24);
        assert!(shown.contains("PNG picture, 640 × 640"), "{shown}");
        assert!(shown.contains("! named .png, but it is a Linux program"));
        assert_eq!(shown.matches("▀▀▀▀▀▀▀▀").count(), 4, "{shown}");

        app.preview_mode = Mode::Text;
        let text = screen(&mut app, 80, 24);
        assert!(text.contains("PNG picture, 640 × 640"));
        assert!(!text.contains('▀'));

        app.preview_mode = Mode::Kitty;
        let kitty = screen(&mut app, 80, 24);
        assert!(kitty.contains("(picture)"));
        assert_eq!(app.view.placements.len(), 1);
        let placed = app.view.placements[0];
        assert!(placed.cols >= 1 && placed.rows >= 1);
        // Under the help, nothing is placed.
        app.help_open = true;
        screen(&mut app, 80, 24);
        assert!(app.view.placements.is_empty());
        app.help_open = false;

        // Off: nothing at all, and nothing asked for.
        app.preview_mode = Mode::Off;
        let off = screen(&mut app, 80, 24);
        assert!(!off.contains("PNG picture"));
        assert!(app.view.placements.is_empty());
    }

    /// Rows kept from the last frame are the rows laying the line out
    /// again would give: after a receipt, an edit, a reaction, a renamed
    /// contact and a deleted quote, the screen drawn through the cache is
    /// the screen drawn without one.
    #[tokio::test]
    async fn the_row_cache_draws_what_laying_out_afresh_would() {
        use silver_client::Contact;
        use silver_protocol::Identity;
        let (mut app, _dir) = test_app();
        let bob = Identity::generate().user_id();
        let mut contact = Contact::new(bob);
        contact.alias = Some("bob".into());
        app.contacts.push(contact);
        let at = 1_735_732_800_000;
        let mut lines = vec![
            ChatLine {
                delivered: true,
                ..ChatLine::new("1", Direction::Sent, at, "hello bob")
            },
            ChatLine::new(
                "2",
                Direction::Received,
                at + 60_000,
                "a longer message that has to wrap onto a second row so the indent shows",
            ),
        ];
        lines.push(ChatLine {
            reply_to: Some("2".into()),
            ..ChatLine::new("3", Direction::Sent, at + 120_000, "answering that")
        });
        app.threads.insert(bob, lines);
        app.select_pane(Pane::Thread(bob));
        let first = screen(&mut app, 80, 20);
        assert_eq!(
            screen(&mut app, 80, 20),
            first,
            "unchanged, drawn from the cache"
        );

        let thread = app.threads.get_mut(&bob).unwrap();
        thread[0].receipt = Some(ReceiptKind::Read);
        thread[1].text = "changed".into();
        thread[1].edited = true;
        thread[0].reactions.push(silver_client::Reaction {
            from: Some(bob),
            emoji: "+1".into(),
        });
        app.contacts[0].alias = Some("robert".into());
        let cached = screen(&mut app, 80, 20);
        assert!(cached.contains("robert: changed (edited)"), "{cached}");
        assert!(
            cached.contains("robert: changed"),
            "the quote follows the edit"
        );
        app.row_cache = RowCache::default();
        assert_eq!(screen(&mut app, 80, 20), cached);

        app.threads.get_mut(&bob).unwrap()[1].deleted = true;
        let cached = screen(&mut app, 60, 20);
        app.row_cache = RowCache::default();
        assert_eq!(screen(&mut app, 60, 20), cached, "and at another width");
        assert!(cached.contains("a deleted message"));
    }

    /// A System line that wraps marks its continuation rows, so text
    /// padded to wrap just so cannot pass for a notice of its own.
    #[tokio::test]
    async fn a_wrapped_system_line_is_marked_as_carrying_on() {
        let (mut app, _dir) = test_app();
        app.system(
            Level::Info,
            format!("Lookup failed: {}Connected to the relay.", " ".repeat(150)),
        );
        let shown = screen(&mut app, 100, 30);
        let row = shown
            .lines()
            .find(|l| l.contains("Connected to the relay."))
            .unwrap();
        assert!(row.contains("┆ Connected"), "{row:?}");
    }

    /// The main screen, drawn into a test backend and compared with
    /// `tests/snapshots/main.txt`. Run with `UPDATE_SNAPSHOTS=1` to accept
    /// a changed layout after looking at it.
    #[tokio::test]
    async fn the_main_screen_matches_its_snapshot() {
        use crate::app::{ChatLine, Connection};
        use ratatui::{Terminal, backend::TestBackend};
        use silver_client::{Client, ConnectOptions, Contact, ContactRequest, HeldMessage, Store};
        use silver_protocol::{Identity, Sequence};
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (identity, _) = store.load_or_create_identity().unwrap();
        let url = "ws://127.0.0.1:1/ws".to_owned();
        let (client, _events) =
            Client::spawn(url.clone(), Arc::new(identity), ConnectOptions::default()).unwrap();
        let mut app = App::new(
            store,
            client,
            url,
            false,
            1,
            crate::glyphs::UNICODE,
            crate::theme::Theme::dark(),
            crate::app::AtRest::Passphrase,
        )
        .unwrap();
        app.connection = Connection::Connected;
        // Fixed identities, so the ids (and the title's width) do not vary.
        let fixed = |seed: u8| {
            Identity::from_secrets(&silver_protocol::identity::IdentitySecrets {
                signing_seed: [seed; 32],
                dh_secret: [seed; 32],
                previous_dh: None,
            })
            .user_id()
        };
        let bob = fixed(1);
        let carol = fixed(2);
        let mut contact = Contact::new(bob);
        contact.alias = Some("bob".into());
        contact.verified = true;
        app.contacts.push(contact);
        app.contacts.push(Contact::new(carol));
        // Noon UTC on a fixed day, so the date rule reads the same in any zone.
        let at = 1_735_732_800_000;
        app.threads.insert(
            bob,
            vec![
                ChatLine {
                    delivered: true,
                    receipt: Some(ReceiptKind::Read),
                    ..ChatLine::new("1", Direction::Sent, at, "hello bob")
                },
                ChatLine {
                    delivered: true,
                    ..ChatLine::new(
                        "2",
                        Direction::Received,
                        at + 60_000,
                        "hi alice, this is a longer message that has to wrap onto a second row so the hanging indent shows",
                    )
                },
                ChatLine::new(
                    "3",
                    Direction::Sent,
                    at + 120_000,
                    "[file] photo.jpg (1.2 MiB)",
                ),
            ],
        );
        app.unread.insert(carol, vec!["9".into()]);
        app.requests.push(ContactRequest {
            from: fixed(3),
            first_seen_ms: at,
            messages: vec![HeldMessage {
                id: "r1".into(),
                timestamp_ms: at,
                text: "can we talk?".into(),
                sequence: Sequence::default(),
                file: None,
                caps: Vec::new(),
            }],
        });
        app.selected = 1;
        app.input = "/se".into();
        app.cursor = 3;

        let mut terminal = Terminal::new(TestBackend::new(100, 24)).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let buf = terminal.backend().buffer();
        let mut got = String::new();
        for y in 0..buf.area.height {
            let line: String = (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect();
            got.push_str(line.trim_end());
            got.push('\n');
        }
        let got = mask(&got);
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/snapshots/main.txt");
        if std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
            std::fs::create_dir_all(std::path::Path::new(path).parent().unwrap()).unwrap();
            std::fs::write(path, &got).unwrap();
        }
        // A checkout with CRLF line endings (git on Windows) must not count.
        let want = std::fs::read_to_string(path)
            .unwrap_or_default()
            .replace('\r', "");
        if got != want {
            let first_difference = got
                .lines()
                .zip(want.lines())
                .position(|(g, w)| g != w)
                .map(|i| {
                    format!(
                        "first difference on row {}:\n{}\n{}",
                        i + 1,
                        got.lines().nth(i).unwrap_or(""),
                        want.lines().nth(i).unwrap_or("")
                    )
                })
                .unwrap_or_else(|| "the row count differs".to_owned());
            panic!(
                "the screen changed; look at it and run with UPDATE_SNAPSHOTS=1 to accept:\n{got}\n{first_difference}"
            );
        }
    }

    /// Everything a peer controls that reaches the screen (message text,
    /// an alias, a held request, a file name) is drawn through the cell
    /// buffer, which drops control characters, escape sequences and bidi
    /// overrides. This pins that down against the real terminal backend.
    #[tokio::test]
    async fn nothing_a_peer_sends_reaches_the_terminal_raw() {
        use crate::app::{ChatLine, Connection};
        use ratatui::{
            Terminal, TerminalOptions, Viewport, backend::CrosstermBackend, layout::Rect,
        };
        use silver_client::{Client, ConnectOptions, Contact, ContactRequest, HeldMessage, Store};
        use silver_protocol::{Identity, Sequence};
        use std::io::Write;
        use std::sync::{Arc, Mutex};

        #[derive(Clone)]
        struct Shared(Arc<Mutex<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        const NASTY: &str = "x\x1b]2;pwned\x07y\x1b]52;c;cHduZWQ=\x07z\x1b[31mred\r\n\x08\u{202e}gnp.exe\u{200b}\t\x1b\\";
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let (identity, _) = store.load_or_create_identity().unwrap();
        let url = "ws://127.0.0.1:1/ws".to_owned();
        let (client, _events) =
            Client::spawn(url.clone(), Arc::new(identity), ConnectOptions::default()).unwrap();
        let mut app = App::new(
            store,
            client,
            url,
            false,
            1,
            crate::glyphs::UNICODE,
            crate::theme::Theme::dark(),
            crate::app::AtRest::Passphrase,
        )
        .unwrap();
        app.connection = Connection::Connected;
        let peer = Identity::generate().user_id();
        let mut contact = Contact::new(peer);
        contact.alias = Some(NASTY.to_owned());
        app.contacts.push(contact);
        app.threads.insert(
            peer,
            vec![ChatLine {
                delivered: true,
                ..ChatLine::new("1", Direction::Received, 1_735_732_800_000, NASTY)
            }],
        );
        app.requests.push(ContactRequest {
            from: Identity::generate().user_id(),
            first_seen_ms: 1_735_732_800_000,
            messages: vec![HeldMessage {
                id: "r1".into(),
                timestamp_ms: 1_735_732_800_000,
                text: NASTY.to_owned(),
                sequence: Sequence::default(),
                file: None,
                caps: Vec::new(),
            }],
        });
        app.input = NASTY.to_owned();

        let shared = Shared(Arc::new(Mutex::new(Vec::new())));
        // A fixed viewport, so drawing never asks the real terminal for its
        // size (there is no controlling tty in CI, and querying one would
        // fail); the crossterm backend still emits the escapes we inspect.
        let mut terminal = Terminal::with_options(
            CrosstermBackend::new(shared.clone()),
            TerminalOptions {
                viewport: Viewport::Fixed(Rect::new(0, 0, 100, 24)),
            },
        )
        .unwrap();
        for pane in [1, 2, 0] {
            app.selected = pane;
            terminal.draw(|f| draw(f, &mut app)).unwrap();
        }
        app.help_open = true;
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let out = String::from_utf8_lossy(&shared.0.lock().unwrap()).into_owned();
        assert!(
            out.contains("pwned") && out.contains("red"),
            "the text itself is shown"
        );
        for forbidden in [
            "\x1b]2;", "\x1b]52;", "\x07", "\x1b[31m", "\r", "\x08", "\x1b\\",
        ] {
            assert!(
                !out.contains(forbidden),
                "{forbidden:?} reached the terminal"
            );
        }
        for forbidden in ['\u{202e}', '\u{200b}', '\t'] {
            let near = out.find(forbidden).map(|i| {
                let start = out[..i].char_indices().rev().nth(30).map_or(0, |(j, _)| j);
                let end = out[i..]
                    .char_indices()
                    .nth(30)
                    .map_or(out.len(), |(j, _)| i + j);
                out[start..end].to_owned()
            });
            assert!(
                !out.contains(forbidden),
                "{forbidden:?} reached the terminal near {near:?}"
            );
        }
    }

    #[test]
    fn date_rules_name_today_and_yesterday() {
        let today = jiff::civil::date(2026, 9, 4);
        assert_eq!(day_label(today, today), " Today, Friday 4 September 2026 ");
        let yesterday = jiff::civil::date(2026, 9, 3);
        assert_eq!(
            day_label(yesterday, today),
            " Yesterday, Thursday 3 September 2026 "
        );
        let earlier = jiff::civil::date(2026, 1, 1);
        assert_eq!(day_label(earlier, today), " Thursday 1 January 2026 ");
    }

    #[test]
    fn selection_helpers_work_in_columns() {
        assert_eq!(slice_columns("hello world", 6, 10), "world");
        assert_eq!(slice_columns("hello world", 0, 4), "hello");
        assert_eq!(slice_columns("hello", 3, 99), "lo");
        // A wide character occupies two columns.
        assert_eq!(slice_columns("a日b", 1, 2), "日");
        assert_eq!(word_at("hello world", 7), Some((6, 10)));
        assert_eq!(word_at("hello world", 0), Some((0, 4)));
        assert_eq!(word_at("hello world", 5), None);
        assert_eq!(word_at("hello", 9), None);
        assert_eq!(word_at("  x", 2), Some((2, 2)));
    }
}
