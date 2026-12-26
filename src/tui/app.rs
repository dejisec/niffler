//! Pure and terminal-free, so it can be unit-tested and rendered against a `TestBackend`.

use std::collections::VecDeque;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use crate::core::Triage;
use crate::tui::reporter::Item;
use crate::tui::session::DoneBanner;
use crate::tui::summary::SummaryOutcomeKind;
use crate::tui::view::FindingView;

/// Older rows drop; SQLite keeps all.
pub(crate) const FEED_CAP: usize = 10_000;
/// A lingering Done dashboard closes after this long without a key.
pub(crate) const LINGER_IDLE: Duration = Duration::from_secs(600);
const QUIT_CONFIRM: Duration = Duration::from_secs(3);
/// Items taken from the feed channel per loop turn, so keys stay responsive in a flood.
const FEED_BURST: usize = 2048;
/// Page size until the first layout reports the real one.
const DEFAULT_PAGE: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FeedFilter {
    All,
    AtLeastYellow,
    AtLeastRed,
    Black,
}

impl FeedFilter {
    const fn next(self) -> Self {
        match self {
            Self::All => Self::AtLeastYellow,
            Self::AtLeastYellow => Self::AtLeastRed,
            Self::AtLeastRed => Self::Black,
            Self::Black => Self::All,
        }
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::AtLeastYellow => "\u{2265}yellow",
            Self::AtLeastRed => "\u{2265}red",
            Self::Black => "black",
        }
    }

    fn passes(self, v: &FindingView) -> bool {
        match self {
            Self::All => true,
            Self::AtLeastYellow => v.triage >= Triage::Yellow,
            Self::AtLeastRed => v.triage >= Triage::Red,
            Self::Black => v.triage == Triage::Black,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Focus {
    Feed,
    Log,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunPhase {
    Running,
    Stopping,
    /// The scan is over and the dashboard lingers until a close key, a signal or `LINGER_IDLE`.
    Done {
        kind: SummaryOutcomeKind,
        abandoned_hosts: u64,
        since: Instant,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    None,
    Redraw,
    /// A stop request on the shared `Shutdown`; a second one forces the exit (main's job).
    RequestStop,
    /// Raw mode and the screen again, then a full redraw (Ctrl-L).
    Repaint,
    /// Hand the terminal back and stop the job (Ctrl+Z).
    Suspend,
    Close,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PhaseStep {
    Unchanged,
    Changed,
    Close,
}

/// The rows to draw, oldest first. `selected` is set only when the view is anchored.
pub(crate) struct FeedWindow<'a> {
    pub rows: Vec<&'a FindingView>,
    pub selected: Option<u64>,
}

/// Feed seqs are contiguous: `feed[i].seq == front_seq + i`.
pub(crate) struct App {
    feed: VecDeque<FindingView>,
    cap: usize,
    next_seq: u64,
    pub(crate) filter: FeedFilter,
    /// `None` follows the newest row; `Some(seq)` holds the view on that row.
    anchor: Option<u64>,
    page: usize,
    pub(crate) focus: Focus,
    /// Log lines scrolled back from the newest.
    log_back: usize,
    log_max_back: usize,
    log_page: usize,
    pub(crate) phase: RunPhase,
    quit_armed: Option<Instant>,
    last_key: Instant,
}

impl App {
    pub(crate) fn new(now: Instant) -> Self {
        Self::with_cap(FEED_CAP, now)
    }

    pub(crate) fn with_cap(cap: usize, now: Instant) -> Self {
        Self {
            feed: VecDeque::with_capacity(cap.min(1024)),
            cap: cap.max(1),
            next_seq: 1,
            filter: FeedFilter::All,
            anchor: None,
            page: DEFAULT_PAGE,
            focus: Focus::Feed,
            log_back: 0,
            log_max_back: 0,
            log_page: DEFAULT_PAGE,
            phase: RunPhase::Running,
            quit_armed: None,
            last_key: now,
        }
    }

    pub(crate) fn ingest(&mut self, rx: &Receiver<Item>) -> bool {
        let mut any = false;
        for item in rx.try_iter().take(FEED_BURST) {
            self.push(item.view(0));
            any = true;
        }
        any
    }

    /// Counts live in `DisplayCounters`.
    pub(crate) fn push(&mut self, mut v: FindingView) {
        v.seq = self.next_seq;
        self.next_seq += 1;
        self.feed.push_back(v);
        while self.feed.len() > self.cap {
            self.feed.pop_front();
        }
        // Eviction only clamps the anchor; arrivals never move it.
        if let Some(a) = self.anchor {
            self.anchor = Some(a.max(self.front_seq()));
        }
    }

    fn front_seq(&self) -> u64 {
        self.feed.front().map_or(self.next_seq, |v| v.seq)
    }

    fn index_of(&self, seq: u64) -> Option<usize> {
        let i = usize::try_from(seq.checked_sub(self.front_seq())?).ok()?;
        (i < self.feed.len()).then_some(i)
    }

    pub(crate) const fn is_live(&self) -> bool {
        self.anchor.is_none()
    }

    pub(crate) fn set_page(&mut self, rows: usize) {
        self.page = rows.max(1);
    }

    /// The pane holds `lines`, `rows` of them visible.
    pub(crate) fn set_log_bounds(&mut self, lines: usize, rows: usize) {
        self.log_max_back = lines.saturating_sub(rows);
        self.log_page = rows.max(1);
        self.log_back = self.log_back.min(self.log_max_back);
    }

    pub(crate) const fn log_back(&self) -> usize {
        self.log_back
    }

    pub(crate) const fn quit_armed(&self) -> bool {
        self.quit_armed.is_some()
    }

    pub(crate) const fn done_since(&self) -> Option<Instant> {
        match self.phase {
            RunPhase::Done { since, .. } => Some(since),
            _ => None,
        }
    }

    /// The passing row the view is on: the newest when live; otherwise the nearest at or before
    /// the anchor, else the first after it.
    fn selected_index(&self) -> Option<usize> {
        let f = self.filter;
        match self.anchor {
            None => self.feed.iter().rposition(|v| f.passes(v)),
            Some(a) => {
                let idx = self.index_of(a)?;
                self.feed
                    .range(..=idx)
                    .rposition(|v| f.passes(v))
                    .or_else(|| {
                        self.feed
                            .range(idx + 1..)
                            .position(|v| f.passes(v))
                            .map(|i| idx + 1 + i)
                    })
            }
        }
    }

    pub(crate) fn selected(&self) -> Option<&FindingView> {
        self.selected_index().map(|i| &self.feed[i])
    }

    /// O(page) plus the rows the filter skips. A full page shows whenever that many rows pass.
    pub(crate) fn window(&self) -> FeedWindow<'_> {
        let f = self.filter;
        let Some(sel) = self.selected_index() else {
            return FeedWindow {
                rows: Vec::new(),
                selected: None,
            };
        };
        let mut rows: Vec<&FindingView> = self
            .feed
            .range(..=sel)
            .rev()
            .filter(|v| f.passes(v))
            .take(self.page)
            .collect();
        rows.reverse();
        if self.anchor.is_some() && rows.len() < self.page {
            let more = self.page - rows.len();
            rows.extend(
                self.feed
                    .range(sel + 1..)
                    .filter(|v| f.passes(v))
                    .take(more),
            );
        }
        FeedWindow {
            rows,
            selected: self.anchor.map(|_| self.feed[sel].seq),
        }
    }

    fn scroll_up(&mut self, n: usize) {
        let Some(sel) = self.selected_index() else {
            return;
        };
        let f = self.filter;
        let mut target = sel;
        let mut left = n;
        for i in (0..sel).rev() {
            if left == 0 {
                break;
            }
            if f.passes(&self.feed[i]) {
                target = i;
                left -= 1;
            }
        }
        self.anchor = Some(self.feed[target].seq);
    }

    /// Reaching the newest passing row returns to live.
    fn scroll_down(&mut self, n: usize) {
        if self.anchor.is_none() {
            return;
        }
        let Some(sel) = self.selected_index() else {
            self.anchor = None;
            return;
        };
        let f = self.filter;
        let feed = &self.feed;
        let mut after = (sel + 1..feed.len()).filter(|&i| f.passes(&feed[i]));
        let target = after.by_ref().take(n).last().unwrap_or(sel);
        let more = after.next().is_some();
        self.anchor = more.then(|| feed[target].seq);
    }

    fn scroll_to_oldest(&mut self) {
        let f = self.filter;
        if let Some(v) = self.feed.iter().find(|v| f.passes(v)) {
            self.anchor = Some(v.seq);
        }
    }

    fn toggle_pause(&mut self) {
        self.anchor = match self.anchor {
            Some(_) => None,
            None => self.selected().map(|v| v.seq),
        };
    }

    fn scroll(&mut self, up: bool, n: usize) {
        match (self.focus, up) {
            (Focus::Feed, true) => self.scroll_up(n),
            (Focus::Feed, false) => self.scroll_down(n),
            (Focus::Log, true) => {
                self.log_back = self.log_back.saturating_add(n).min(self.log_max_back);
            }
            (Focus::Log, false) => self.log_back = self.log_back.saturating_sub(n),
        }
    }

    fn jump(&mut self, oldest: bool) {
        match (self.focus, oldest) {
            (Focus::Feed, true) => self.scroll_to_oldest(),
            (Focus::Feed, false) => self.anchor = None,
            (Focus::Log, true) => self.log_back = self.log_max_back,
            (Focus::Log, false) => self.log_back = 0,
        }
    }

    const fn page_size(&self) -> usize {
        match self.focus {
            Focus::Feed => self.page,
            Focus::Log => self.log_page,
        }
    }

    /// Running + requested -> Stopping. `done` -> Done, or Close at once without a linger.
    /// Done + requested -> Close (a linger only starts for a completed run, so any request
    /// seen then was sent to close the dashboard). Done + `LINGER_IDLE` without a key -> Close.
    pub(crate) fn set_phase(
        &mut self,
        done: Option<&DoneBanner>,
        shutdown_requested: bool,
        now: Instant,
    ) -> PhaseStep {
        let mut step = PhaseStep::Unchanged;
        if self
            .quit_armed
            .is_some_and(|t| now.saturating_duration_since(t) >= QUIT_CONFIRM)
        {
            self.quit_armed = None;
            step = PhaseStep::Changed;
        }
        if let RunPhase::Done { since, .. } = self.phase {
            let idle = now.saturating_duration_since(since.max(self.last_key));
            return if shutdown_requested || idle >= LINGER_IDLE {
                PhaseStep::Close
            } else {
                step
            };
        }
        if let Some(b) = done {
            if !b.linger {
                return PhaseStep::Close;
            }
            self.phase = RunPhase::Done {
                kind: b.kind,
                abandoned_hosts: b.abandoned_hosts,
                since: now,
            };
            self.quit_armed = None;
            return PhaseStep::Changed;
        }
        if shutdown_requested && self.phase == RunPhase::Running {
            self.phase = RunPhase::Stopping;
            return PhaseStep::Changed;
        }
        step
    }

    /// Raw mode turns off ISIG, so Ctrl-C, Ctrl-\ and Ctrl+Z arrive here as keys.
    pub(crate) fn handle_key(&mut self, key: KeyEvent, now: Instant) -> Action {
        if key.kind != KeyEventKind::Press {
            return Action::None;
        }
        self.last_key = now;
        let done = matches!(self.phase, RunPhase::Done { .. });
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            return match key.code {
                KeyCode::Char('c' | '\\') if done => Action::Close,
                KeyCode::Char('c' | '\\') => Action::RequestStop,
                KeyCode::Char('z') => Action::Suspend,
                KeyCode::Char('l') => Action::Repaint,
                _ => Action::None,
            };
        }
        match key.code {
            KeyCode::Char('q') => return self.quit(now),
            KeyCode::Enter | KeyCode::Esc if done => return Action::Close,
            KeyCode::Esc => return self.escape(),
            KeyCode::Char('f') => self.filter = self.filter.next(),
            KeyCode::Char('p' | ' ') => self.toggle_pause(),
            KeyCode::Char('l') => {
                self.focus = match self.focus {
                    Focus::Feed => Focus::Log,
                    Focus::Log => Focus::Feed,
                };
            }
            KeyCode::Up | KeyCode::Char('k') => self.scroll(true, 1),
            KeyCode::Down | KeyCode::Char('j') => self.scroll(false, 1),
            KeyCode::PageUp => self.scroll(true, self.page_size()),
            KeyCode::PageDown => self.scroll(false, self.page_size()),
            KeyCode::Home | KeyCode::Char('g') => self.jump(true),
            KeyCode::End | KeyCode::Char('G') => self.jump(false),
            _ => return Action::None,
        }
        Action::Redraw
    }

    /// One stray `q` never stops a scan: the first arms a confirmation.
    fn quit(&mut self, now: Instant) -> Action {
        match self.phase {
            RunPhase::Done { .. } => Action::Close,
            RunPhase::Stopping => Action::None,
            RunPhase::Running => {
                if self
                    .quit_armed
                    .take()
                    .is_some_and(|t| now.saturating_duration_since(t) < QUIT_CONFIRM)
                {
                    Action::RequestStop
                } else {
                    self.quit_armed = Some(now);
                    Action::Redraw
                }
            }
        }
    }

    fn escape(&mut self) -> Action {
        let disarmed = self.quit_armed.take().is_some();
        let left_log = self.focus == Focus::Log;
        self.focus = Focus::Feed;
        if disarmed || left_log {
            Action::Redraw
        } else {
            Action::None
        }
    }

    /// Findings only, by severity, newest first.
    pub(crate) fn digest(&self, n: usize) -> Vec<FindingView> {
        let mut rows: Vec<&FindingView> = self.feed.iter().filter(|v| !v.misconfig).collect();
        rows.sort_unstable_by(|a, b| b.triage.cmp(&a.triage).then(b.seq.cmp(&a.seq)));
        rows.into_iter().take(n).cloned().collect()
    }
}
