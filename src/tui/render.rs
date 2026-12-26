//! Builds the dashboard widget tree from `&App` and draws it to a ratatui frame. Every drawn
//! string is a constant, a number, `FindingView` text, a `SafeFields` pane line or the target
//! label.

use std::time::Duration;

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};

use crate::config::OperatingMode;
use crate::core::display::{display_width, elide_middle, human_size, truncate_end};
use crate::logging::LogRouter;
use crate::pipeline::{ScanHeader, StatsSnapshot};
use crate::tui::app::{App, Focus, RunPhase};
use crate::tui::reporter::TallySnapshot;
use crate::tui::summary::done_headline;
use crate::tui::text::fmt_clock;
use crate::tui::theme::Theme;
use crate::tui::view::{Detail, FindingView};

const SEVERITY_COLS: usize = 6;
const RULE_COLS: usize = 28;
const DETAIL_ROWS: u16 = 3;
/// Log lines shown while the feed has the focus.
const LOG_ROWS: u16 = 5;

/// Built once per frame and shared by the layout and the draw.
pub(crate) struct PhaseRow {
    pub label: &'static str,
    pub value: String,
}

pub(crate) fn phase_rows(header: &ScanHeader, s: &StatsSnapshot) -> Vec<PhaseRow> {
    let mut rows = Vec::new();
    if header.local_roots.is_empty() {
        rows.push(PhaseRow {
            label: "Discovery",
            value: format!(
                "{}/{} hosts \u{b7} {} with NFS \u{b7} {} exports ({} queued, {} denied, {} skipped) \
                 \u{b7} {} misconfigs",
                s.hosts_probed,
                s.hosts_targeted,
                s.hosts_with_nfs,
                s.exports_found,
                s.exports_queued,
                s.exports_mount_denied,
                s.exports_skipped,
                s.misconfigs_found
            ),
        });
    }
    if !header.local_roots.is_empty() {
        let n = header.local_roots.len();
        rows.push(PhaseRow {
            label: "Local",
            value: format!("{n} path{}", if n == 1 { "" } else { "s" }),
        });
    }
    if header.mode.runs_walker() {
        let mut value = format!("{} dirs \u{b7} {} files", s.dirs_walked, s.files_discovered);
        if s.dirs_denied > 0 {
            value.push_str(&format!(" \u{b7} {} denied", s.dirs_denied));
        }
        rows.push(PhaseRow {
            label: "Walking",
            value,
        });
    }
    if header.mode.runs_content_scan() {
        rows.push(PhaseRow {
            label: "Scanning",
            value: format!(
                "{}/{} files \u{b7} {} read \u{b7} {}",
                s.files_done(),
                s.files_discovered,
                s.files_content_scanned,
                human_size(s.bytes_read)
            ),
        });
    }
    rows
}

pub(crate) struct Areas {
    pub header: Rect,
    pub phases: Rect,
    pub feed: Rect,
    pub detail: Rect,
    pub log: Rect,
    pub footer: Rect,
}

impl Areas {
    /// Feed rows below its title border.
    pub(crate) fn feed_rows(&self) -> usize {
        usize::from(self.feed.height.saturating_sub(1))
    }

    pub(crate) fn log_rows(&self) -> usize {
        usize::from(self.log.height.saturating_sub(1))
    }
}

/// The one layout: the render loop sizes the page from it and draws into it.
pub(crate) fn layout(area: Rect, app: &App, rows: &[PhaseRow]) -> Areas {
    let phases = u16::try_from(rows.len())
        .unwrap_or(u16::MAX)
        .saturating_add(1);
    let log = match app.focus {
        Focus::Feed => Constraint::Length(LOG_ROWS + 1),
        Focus::Log => Constraint::Percentage(50),
    };
    let [header, phases, feed, detail, log, footer] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(phases),
        Constraint::Min(3),
        Constraint::Length(DETAIL_ROWS),
        log,
        Constraint::Length(1),
    ])
    .areas(area);
    Areas {
        header,
        phases,
        feed,
        detail,
        log,
        footer,
    }
}

pub(crate) struct FrameCtx<'a> {
    pub app: &'a App,
    pub mode: OperatingMode,
    pub rows: &'a [PhaseRow],
    pub tally: TallySnapshot,
    pub logs: &'a LogRouter,
    pub elapsed: Duration,
    pub target_label: &'a str,
}

pub(crate) fn draw(f: &mut Frame, areas: &Areas, ctx: &FrameCtx, theme: Theme) {
    draw_header(f, areas.header, ctx, theme);
    draw_phases(f, areas.phases, ctx.rows);
    draw_feed(f, areas.feed, ctx.app, &ctx.tally, theme);
    draw_detail(f, areas.detail, ctx.app, theme);
    draw_log(f, areas.log, ctx.app, ctx.logs, theme);
    draw_footer(f, areas.footer, ctx.app, theme);
    drop_emoji_selectors(f);
}

/// Terminals disagree on the width of a character followed by U+FE0F, and ratatui 0.30 misplaces
/// the cells behind it on those that draw it wide.
fn drop_emoji_selectors(f: &mut Frame) {
    for cell in &mut f.buffer_mut().content {
        if cell.symbol().contains('\u{fe0f}') {
            let bare = cell.symbol().replace('\u{fe0f}', "");
            cell.set_symbol(&bare);
        }
    }
}

const SPINNER: [&str; 4] = ["\u{280b}", "\u{2819}", "\u{2839}", "\u{2838}"];

fn cols(area: Rect) -> usize {
    usize::from(area.width)
}

/// The clock and counts are drawn in their own right-aligned area, so they keep their place
/// whatever the label's width.
fn draw_header(f: &mut Frame, area: Rect, ctx: &FrameCtx, theme: Theme) {
    let logs = ctx.logs.totals();
    let clock = fmt_clock(ctx.elapsed);
    let right = if ctx.app.done_since().is_some() {
        format!(
            "\u{26a0} {}  \u{2716} {}  {clock} ",
            logs.warnings, logs.errors
        )
    } else {
        let spinner = SPINNER[usize::try_from(ctx.elapsed.as_millis() / 120 % 4).unwrap_or(0)];
        format!(
            "\u{26a0} {}  \u{2716} {}  {clock} {spinner} ",
            logs.warnings, logs.errors
        )
    };
    let right_cols = u16::try_from(display_width(&right)).unwrap_or(u16::MAX);
    let [left_area, right_area] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(right_cols)]).areas(area);
    let left = format!(" niffler \u{b7} {} \u{b7} {}", ctx.mode, ctx.target_label);
    let left = truncate_end(&left, cols(left_area)).into_owned();
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(left, theme.bold()))),
        left_area,
    );
    f.render_widget(
        Paragraph::new(Line::from(right)).alignment(Alignment::Right),
        right_area,
    );
}

fn draw_phases(f: &mut Frame, area: Rect, rows: &[PhaseRow]) {
    let mut lines = vec![Line::default()];
    lines.extend(
        rows.iter()
            .map(|r| Line::from(format!("  {:<10}  {}", r.label, r.value))),
    );
    f.render_widget(Paragraph::new(lines), area);
}

fn tally_title(tally: &TallySnapshot, theme: Theme) -> Line<'static> {
    use crate::core::Triage::{Black, Green, Red, Yellow};
    let t = &tally.findings;
    let mut spans = vec![Span::raw(format!(" Findings {} \u{2014} ", t.total()))];
    for (i, (tri, n, word)) in [
        (Black, t.black, "black"),
        (Red, t.red, "red"),
        (Yellow, t.yellow, "yellow"),
        (Green, t.green, "green"),
    ]
    .into_iter()
    .enumerate()
    {
        if i > 0 {
            spans.push(Span::raw(" \u{b7} "));
        }
        spans.push(Span::styled("\u{25a0}", theme.triage(tri)));
        spans.push(Span::raw(format!(" {n} {word}")));
    }
    let misconfigs = tally.misconfigs.total();
    if misconfigs > 0 {
        spans.push(Span::raw(format!(" \u{b7} {misconfigs} misconfigs")));
    }
    if tally.not_shown_live > 0 {
        spans.push(Span::styled(
            format!(" ({} not shown live)", tally.not_shown_live),
            theme.dim(),
        ));
    }
    spans.push(Span::raw(" "));
    Line::from(spans)
}

/// `{SEVERITY} {location}  {rule}`, the rule right-aligned in `rule_cols`.
fn feed_row(
    v: &FindingView,
    width: usize,
    rule_cols: usize,
    selected: bool,
    theme: Theme,
) -> Line<'static> {
    let rule = truncate_end(&v.label, rule_cols);
    let room = width.saturating_sub(SEVERITY_COLS + 1 + 2 + rule_cols);
    let location = elide_middle(&v.location, room);
    let gap = room.saturating_sub(display_width(&location))
        + 2
        + rule_cols.saturating_sub(display_width(&rule));
    Line::from(vec![
        Span::styled(
            format!("{:<SEVERITY_COLS$}", v.triage.label()),
            theme.triage(v.triage),
        ),
        Span::raw(" "),
        Span::raw(location.into_owned()),
        Span::raw(" ".repeat(gap)),
        // The colour theme's dim foreground is the selection background.
        Span::styled(
            rule.into_owned(),
            if selected { Style::new() } else { theme.dim() },
        ),
    ])
}

fn draw_feed(f: &mut Frame, area: Rect, app: &App, tally: &TallySnapshot, theme: Theme) {
    let block = Block::default()
        .borders(Borders::TOP)
        .border_style(theme.border())
        .title(tally_title(tally, theme));
    let inner = block.inner(area);
    f.render_widget(block, area);
    let window = app.window();
    let rule_cols = window
        .rows
        .iter()
        .map(|v| display_width(&v.label))
        .max()
        .unwrap_or(0)
        .min(RULE_COLS);
    let lines: Vec<Line> = window
        .rows
        .iter()
        .map(|v| {
            let selected = window.selected == Some(v.seq);
            let line = feed_row(v, cols(inner), rule_cols, selected, theme);
            if selected {
                line.style(theme.selected())
            } else {
                line
            }
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

/// The attributes the feed row has no room for.
fn detail_line(v: &FindingView) -> String {
    match &v.detail {
        Detail::File { meta: Some(m), .. } => format!(
            "{} \u{b7} {} \u{b7} mode {} \u{b7} uid {} \u{b7} {}",
            v.label,
            m.size,
            m.mode,
            m.uid,
            m.mtime.as_deref().unwrap_or("mtime unknown")
        ),
        Detail::File { meta: None, .. } => format!("{} \u{b7} no attributes", v.label),
        Detail::Export { status, .. } => format!("misconfiguration \u{b7} {status}"),
    }
}

fn draw_detail(f: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let title = if app.is_live() {
        " Latest "
    } else {
        " Selected "
    };
    let block = Block::default()
        .borders(Borders::TOP)
        .border_style(theme.border())
        .title(title);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let Some(v) = app.selected() else {
        return;
    };
    let width = cols(inner);
    let lines = vec![
        Line::from(truncate_end(&detail_line(v), width).into_owned()),
        Line::from(Span::styled(
            truncate_end(v.context().unwrap_or(""), width).into_owned(),
            theme.dim(),
        )),
    ];
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_log(f: &mut Frame, area: Rect, app: &App, logs: &LogRouter, theme: Theme) {
    let totals = logs.totals();
    let hint = match app.focus {
        Focus::Feed => "l expand",
        Focus::Log => "l shrink \u{b7} \u{2191}\u{2193} scroll",
    };
    let block = Block::default()
        .borders(Borders::TOP)
        .border_style(theme.border())
        .title(format!(
            " Log  \u{26a0} {} \u{2716} {}  ({hint}) ",
            totals.warnings, totals.errors
        ));
    let inner = block.inner(area);
    f.render_widget(block, area);
    let lines: Vec<Line> = logs
        .pane_window(app.log_back(), usize::from(inner.height))
        .into_iter()
        .map(|l| {
            let (tag, style) = theme.level(l.level);
            Line::from(vec![
                Span::styled(tag, style),
                Span::raw(" "),
                Span::raw(l.text),
            ])
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_footer(f: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let (text, style) = match app.phase {
        RunPhase::Done {
            kind,
            abandoned_hosts,
            ..
        } => {
            let headline = done_headline(kind, abandoned_hosts);
            (
                format!(
                    " {headline} \u{2014} q/Enter to exit \u{b7} \u{2191}\u{2193} browse \u{b7} \
                     closes after 10 min idle"
                ),
                theme.bold(),
            )
        }
        RunPhase::Stopping => (
            " Stopping\u{2026} finishing in-flight work \u{b7} Ctrl-C again to force quit"
                .to_owned(),
            theme.bold(),
        ),
        RunPhase::Running if app.quit_armed() => (
            " Press q again to stop the scan (Esc to cancel)".to_owned(),
            theme.bold(),
        ),
        RunPhase::Running => (
            format!(
                " q quit \u{b7} \u{2191}\u{2193} select \u{b7} f filter:{} \u{b7} p {} \u{b7} \
                 l log \u{b7} ^Z suspend",
                app.filter.label(),
                if app.is_live() { "live" } else { "paused" }
            ),
            theme.dim(),
        ),
    };
    f.render_widget(Paragraph::new(Line::from(Span::styled(text, style))), area);
}
