//! Helpers of the display tests, and the dashboard as a user sees it: keys in, screen out.

use std::io::{self, Write};
use std::sync::mpsc::sync_channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::KeyCode::{
    self, Char, Down, End, Enter, Esc, Home, PageDown, PageUp, Up,
};
use ratatui::crossterm::event::{KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::Rect;
use ratatui::style::Color;

use super::app::{Action, App, FEED_CAP, LINGER_IDLE, PhaseStep};
use super::render::{FrameCtx, draw, layout, phase_rows};
use super::reporter::{Item, TallySnapshot};
use super::session::DoneBanner;
use super::summary::{SummaryOutcomeKind, target_label};
use super::theme::Theme;
use super::view::FindingView;
use crate::config::OperatingMode;
use crate::core::display::{display_width, is_unsafe_char};
use crate::core::{
    CheckStatus, Evidence, FileRef, Finding, MisconfigKind, MisconfigRecord, ServerPath, Triage,
};
use crate::logging::{LogRouter, LogSetup, build};
use crate::pipeline::{ScanHeader, StatsSnapshot};
use crate::store::ScanId;

/// File names a server may send, and how each is shown.
pub(super) const HOSTILE: [(&str, &[u8], &str); 9] = [
    (
        "escape sequences",
        b"a\x1b]0;pwn\x07\x1b[2Jb",
        r"a\x1b]0;pwn\x07\x1b[2Jb",
    ),
    ("a C1 control", b"\xc2\x9b31m", r"\u{9b}31m"),
    (
        "a forged line",
        b"x\r\nBLACK   nfs01:/forged\tz",
        r"x\x0d\x0aBLACK   nfs01:/forged\x09z",
    ),
    (
        "bidi and invisible characters",
        b"\xe2\x80\xaegpj\xe2\x80\x8b.exe",
        r"\u{202e}gpj\u{200b}.exe",
    ),
    ("a line separator", b"a\xe2\x80\xa8b", r"a\u{2028}b"),
    ("not UTF-8", b"caf\xe9\xff", r"caf\xe9\xff"),
    ("a literal escape", br"a\x1bb", r"a\\x1bb"),
    (
        "wide characters",
        "\u{65e5}\u{672c}\u{1f511}.env".as_bytes(),
        "\u{65e5}\u{672c}\u{1f511}.env",
    ),
    (
        "combining characters",
        "e\u{301}e\u{301}.env".as_bytes(),
        "e\u{301}e\u{301}.env",
    ),
];
/// Text for the fields that are no path; shown by `escape` as `SPITE_SHOWN`.
pub(super) const SPITE: &str = "s\x1b[31m\u{202e}\u{7f}";
pub(super) const SPITE_SHOWN: &str = r"s\x1b[31m\u{202e}\x7f";

pub(super) fn named(host: &str, name: &[u8], triage: Triage) -> Finding {
    Finding {
        file: FileRef::from_export_relative(host, ServerPath::from_raw_str("/e"), name),
        rule: "Rule".into(),
        triage,
        matched_pattern: "m".into(),
        evidence: None,
        meta: None,
        found_at: chrono::Utc::now(),
    }
}

pub(super) fn finding(host: &str, name: &str, triage: Triage) -> Finding {
    named(host, name.as_bytes(), triage)
}

/// Red when confirmed; not worth a line when not detected.
pub(super) fn misconfig(host: &str, status: CheckStatus, evidence: &str) -> MisconfigRecord {
    MisconfigRecord {
        host: host.into(),
        export: ServerPath::from_raw_str("/e"),
        kind: MisconfigKind::NoRootSquash,
        status,
        evidence: evidence.into(),
    }
}

pub(super) fn view(f: &Finding) -> FindingView {
    FindingView::from_finding(f, 0)
}

pub(super) fn header(mode: OperatingMode, targets: &[&str], local: &[&str]) -> ScanHeader {
    ScanHeader {
        mode,
        targets: targets.iter().map(|t| (*t).to_owned()).collect(),
        local_roots: local.iter().map(Into::into).collect(),
        scan_id: ScanId(1),
        rules: 1,
    }
}

/// What a scan logs in `f` while a dashboard hides the console.
pub(super) fn logged(f: impl FnOnce()) -> LogRouter {
    crate::nfs::probe::scripted::share_callsite_interest();
    let setup = LogSetup {
        directives: "info".into(),
        stderr_ansi: false,
        timestamps: false,
        file: None,
    };
    let nowhere = tracing_subscriber::fmt::writer::BoxMakeWriter::new(io::sink);
    let (subscriber, logs) = build(setup, nowhere);
    logs.set_capture(true);
    tracing::subscriber::with_default(subscriber, f);
    logs
}

#[track_caller]
pub(super) fn assert_safe(case: &str, text: &str) {
    let bad = text.chars().find(|&c| is_unsafe_char(c));
    assert_eq!(bad, None, "{case}: {text:?}");
}

/// Everything written, or an error once `room` writes went through.
#[derive(Clone)]
pub(super) struct Out(Arc<Mutex<(Vec<u8>, usize)>>);

impl Out {
    pub(super) fn new() -> Self {
        Self::closing_after(usize::MAX)
    }

    pub(super) fn closing_after(writes: usize) -> Self {
        Self(Arc::new(Mutex::new((Vec::new(), writes))))
    }

    pub(super) fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().0.clone()).unwrap()
    }
}

impl Write for Out {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut out = self.0.lock().unwrap();
        out.1 = out.1.checked_sub(1).ok_or(io::ErrorKind::BrokenPipe)?;
        out.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) fn wait_for(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

struct Screen {
    app: App,
    now: Instant,
    size: (u16, u16),
    header: ScanHeader,
    stats: StatsSnapshot,
    tally: TallySnapshot,
    logs: LogRouter,
    theme: Theme,
}

impl Screen {
    fn new(width: u16, height: u16) -> Self {
        let now = Instant::now();
        Self {
            app: App::new(now),
            now,
            size: (width, height),
            header: header(OperatingMode::Scan, &["10.0.0.0/24"], &[]),
            stats: StatsSnapshot::default(),
            tally: TallySnapshot::default(),
            logs: LogRouter::new(),
            theme: Theme::new(false),
        }
    }

    /// Five rows of findings and five log lines.
    fn small() -> Self {
        Self::new(80, 21)
    }

    fn find(&mut self, first: usize, triages: impl IntoIterator<Item = Triage>) {
        for (i, t) in triages.into_iter().enumerate() {
            let name = format!("f{}", first + i);
            self.app.push(view(&finding("h", &name, t)));
        }
    }

    fn key(&mut self, code: KeyCode) -> Action {
        self.draw();
        self.app.handle_key(code.into(), self.now)
    }

    /// As the render loop does it.
    fn draw(&mut self) -> Buffer {
        let rows = phase_rows(&self.header, &self.stats);
        let areas = layout(Rect::new(0, 0, self.size.0, self.size.1), &self.app, &rows);
        self.app.set_page(areas.feed_rows());
        self.app
            .set_log_bounds(self.logs.pane_len(), areas.log_rows());
        let frame = FrameCtx {
            app: &self.app,
            mode: self.header.mode,
            rows: &rows,
            tally: self.tally.clone(),
            logs: &self.logs,
            elapsed: Duration::from_secs(64),
            target_label: &target_label(&self.header),
        };
        let mut term = Terminal::new(TestBackend::new(self.size.0, self.size.1)).unwrap();
        term.draw(|f| draw(f, &areas, &frame, self.theme)).unwrap();
        term.backend().buffer().clone()
    }

    fn rows(&mut self) -> Vec<String> {
        text_rows(&self.draw())
    }

    fn footer(&mut self) -> String {
        self.rows().pop().unwrap()
    }

    /// The findings shown and the one the detail strip describes, `None` when it is just the
    /// latest.
    fn feed(&mut self) -> (Vec<usize>, Option<usize>) {
        let number = |row: &String| {
            let name = row.split("h:/e/f").nth(1)?;
            name.split(' ').next()?.parse().ok()
        };
        let rows = self.rows();
        let shown = rows.iter().filter_map(number).collect();
        let anchored = rows.iter().any(|r| r.starts_with(" Selected"));
        let at = self.app.window().selected.map(|seq| {
            let row = self.app.selected().unwrap();
            assert_eq!(row.seq, seq);
            number(&row.location.clone()).unwrap()
        });
        assert_eq!(anchored, at.is_some(), "{rows:#?}");
        (shown, at)
    }
}

/// The columns after a wide character belong to it.
fn text_rows(buf: &Buffer) -> Vec<String> {
    let width = usize::from(buf.area.width).max(1);
    let row = |cells: &[ratatui::buffer::Cell]| {
        let (mut text, mut x) = (String::new(), 0);
        while x < cells.len() {
            text.push_str(cells[x].symbol());
            x += display_width(cells[x].symbol()).max(1);
        }
        text
    };
    buf.content.chunks(width).map(row).collect()
}

fn by_turns(n: usize) -> impl Iterator<Item = Triage> {
    use Triage::*;
    [Green, Yellow, Red, Black].into_iter().cycle().take(n)
}

#[test]
fn the_keys_move_and_filter_the_feed_and_the_log() {
    const F: KeyCode = Char('f');
    // Keys pressed with twelve findings and room for five, the rows then shown, and the row
    // the view is held on.
    type Move = (&'static str, &'static [KeyCode], [usize; 5], Option<usize>);
    let cases: &[Move] = &[
        ("no key follows the newest", &[], [8, 9, 10, 11, 12], None),
        ("up", &[Up], [7, 8, 9, 10, 11], Some(11)),
        ("k is up", &[Char('k')], [7, 8, 9, 10, 11], Some(11)),
        ("down", &[Up, Up, Down], [7, 8, 9, 10, 11], Some(11)),
        (
            "j is down",
            &[Up, Up, Char('j')],
            [7, 8, 9, 10, 11],
            Some(11),
        ),
        ("back at the newest", &[Up, Down], [8, 9, 10, 11, 12], None),
        ("down follows on", &[Down], [8, 9, 10, 11, 12], None),
        ("page up", &[PageUp], [3, 4, 5, 6, 7], Some(7)),
        ("page down", &[Home, PageDown], [2, 3, 4, 5, 6], Some(6)),
        ("home shows a full page", &[Home], [1, 2, 3, 4, 5], Some(1)),
        ("up at the oldest", &[Home, Up], [1, 2, 3, 4, 5], Some(1)),
        ("g is home", &[Char('g'), Down], [1, 2, 3, 4, 5], Some(2)),
        ("end", &[Home, End], [8, 9, 10, 11, 12], None),
        ("G is end", &[Home, Char('G')], [8, 9, 10, 11, 12], None),
        (
            "p holds the view",
            &[Char('p')],
            [8, 9, 10, 11, 12],
            Some(12),
        ),
        ("space too", &[Char(' ')], [8, 9, 10, 11, 12], Some(12)),
        ("p again", &[Char('p'), Char('p')], [8, 9, 10, 11, 12], None),
        ("from yellow", &[F], [7, 8, 10, 11, 12], None),
        ("from red", &[F, F], [4, 7, 8, 11, 12], None),
        ("everything again", &[F, F, F, F], [8, 9, 10, 11, 12], None),
        (
            "up skips filtered rows",
            &[F, F, Up, Up],
            [3, 4, 7, 8, 11],
            Some(8),
        ),
        (
            "a filter moves back",
            &[Up, Up, F, F],
            [3, 4, 7, 8, 11],
            Some(8),
        ),
        ("or on", &[Home, F, F], [3, 4, 7, 8, 11], Some(3)),
        (
            "and keeps the place",
            &[Home, F, F, F, F],
            [1, 2, 3, 4, 5],
            Some(1),
        ),
        (
            "other keys do nothing",
            &[Up, Char('x'), Enter, Esc],
            [7, 8, 9, 10, 11],
            Some(11),
        ),
    ];
    for &(case, keys, shown, held) in cases {
        let mut s = Screen::small();
        s.find(1, by_turns(12));
        for &k in keys {
            s.key(k);
        }
        assert_eq!(s.feed(), (shown.to_vec(), held), "{case}");
        s.find(13, [Triage::Black, Triage::Green, Triage::Black]);
        let (after, now_held) = s.feed();
        assert_eq!(now_held, held, "{case}: after more findings");
        match held {
            Some(_) => assert_eq!(after, shown, "{case}: moved by new findings"),
            None => assert_eq!(after.last(), Some(&15), "{case}: does not follow"),
        }
    }

    let mut s = Screen::small();
    s.find(1, by_turns(12));
    for _ in 0..3 {
        s.key(F);
    }
    assert_eq!(s.feed(), (vec![4, 8, 12], None), "black only");
    assert!(s.footer().contains("filter:black"), "{}", s.footer());

    // The log: the last line shown after these keys, one after the other.
    let mut s = Screen::new(80, 30);
    s.find(1, by_turns(12));
    s.logs = logged(|| (0..40).for_each(|i| tracing::info!("line {i:02}")));
    let page = 14;
    let l = Char('l');
    for (case, key, last) in [
        ("l", l, 39),
        ("up", Up, 38),
        ("page up", PageUp, 38 - page),
        ("page down", PageDown, 38),
        ("home", Home, page - 1),
        ("up at the oldest", Up, page - 1),
        ("end", End, 39),
        ("down at the newest", Down, 39),
        ("escape leaves the log", Esc, 39),
        ("back in the log", l, 39),
        ("l leaves it as well", l, 39),
    ] {
        assert_eq!(s.key(key), Action::Redraw, "{case}");
        let rows = s.rows();
        let shown = rows.iter().rfind(|r| r.starts_with("INF line "));
        let want = format!("INF line {last:02}");
        assert_eq!(shown.map(|r| r.trim_end()), Some(&*want), "{case}");
        assert_eq!(s.feed().1, None, "{case}: the feed moved");
    }
    s.key(Up);
    assert_eq!(s.feed().1, Some(11), "the arrows are the feed's again");
}

#[test]
fn stopping_takes_two_keys_and_a_finished_dashboard_closes_with_one() {
    #[derive(Debug)]
    enum Do {
        Press(KeyCode, Action),
        Ctrl(char, Action),
        /// One turn of the render loop: whether a stop was requested, whether the scan is
        /// over (and the dashboard may stay open).
        Turn(bool, Option<bool>, PhaseStep),
        Says(&'static str),
    }
    use Action::{Close, None as Ignored, Redraw, Repaint, RequestStop, Suspend};
    use Do::*;
    use PhaseStep::{Changed, Close as End, Unchanged};
    let q = Char('q');
    let idle = LINGER_IDLE.as_secs();
    let done = || (0, Turn(false, Some(true), Changed));
    // Seconds since the start, then what happens and what comes of it.
    let mut cases: Vec<(&str, Vec<(u64, Do)>)> = vec![
        (
            "q twice",
            vec![
                (0, Says(" q quit")),
                (0, Press(q, Redraw)),
                (0, Says("q again to stop the scan")),
                (2, Turn(false, None, Unchanged)),
                (2, Press(q, RequestStop)),
                (2, Turn(true, None, Changed)),
                (2, Says("Stopping")),
                (2, Says("Ctrl-C again to force quit")),
                (2, Press(q, Ignored)),
                (2, Turn(true, None, Unchanged)),
                (2, Ctrl('c', RequestStop)),
                (3, Turn(true, Some(false), End)),
            ],
        ),
        (
            "a stray q is forgotten",
            vec![
                (0, Press(q, Redraw)),
                (3, Turn(false, None, Changed)),
                (3, Says(" q quit")),
                (3, Press(q, Redraw)),
                (6, Press(q, Redraw)),
                (6, Press(Esc, Redraw)),
                (6, Says(" q quit")),
                (6, Press(q, Redraw)),
            ],
        ),
        (
            "control keys",
            vec![
                (0, Ctrl('c', RequestStop)),
                (0, Ctrl('\\', RequestStop)),
                (0, Ctrl('z', Suspend)),
                (0, Ctrl('l', Repaint)),
                (0, Ctrl('q', Ignored)),
                (0, Press(Char('c'), Ignored)),
            ],
        ),
        (
            "a scan that ends without a wait",
            vec![
                (0, Turn(false, None, Unchanged)),
                (0, Turn(false, Some(false), End)),
            ],
        ),
        (
            "a stop request closes a finished dashboard",
            vec![
                done(),
                (0, Turn(false, Some(true), Unchanged)),
                (0, Ctrl('z', Suspend)),
                (0, Turn(true, Some(true), End)),
            ],
        ),
        (
            "an idle finished dashboard closes itself",
            vec![
                done(),
                (idle - 1, Turn(false, Some(true), Unchanged)),
                (idle - 1, Press(Down, Redraw)),
                (idle, Turn(false, Some(true), Unchanged)),
                (2 * idle - 2, Turn(false, Some(true), Unchanged)),
                (2 * idle - 1, Turn(false, Some(true), End)),
            ],
        ),
    ];
    for (case, close) in [
        ("done, q", Press(q, Close)),
        ("done, enter", Press(Enter, Close)),
        ("done, escape", Press(Esc, Close)),
        ("done, Ctrl-C", Ctrl('c', Close)),
        ("done, Ctrl-\\", Ctrl('\\', Close)),
    ] {
        let browse = (1, Press(Up, Redraw));
        let says = (1, Says("q/Enter to exit"));
        cases.push((case, vec![done(), browse, says, (1, close)]));
    }
    for (case, script) in cases {
        let mut s = Screen::small();
        s.find(1, by_turns(3));
        let start = s.now;
        for (i, (at, what)) in script.into_iter().enumerate() {
            s.now = start + Duration::from_secs(at);
            let at = format!("{case}, step {i}: {what:?}");
            match what {
                Press(code, want) => assert_eq!(s.key(code), want, "{at}"),
                Ctrl(c, want) => {
                    let mut key = KeyEvent::new(Char(c), KeyModifiers::CONTROL);
                    assert_eq!(s.app.handle_key(key, s.now), want, "{at}");
                    key.kind = KeyEventKind::Release;
                    let released = s.app.handle_key(key, s.now);
                    assert_eq!(released, Ignored, "{at}: counted twice");
                }
                Turn(stop, over, want) => {
                    let banner = over.map(|linger| DoneBanner {
                        kind: SummaryOutcomeKind::Completed,
                        abandoned_hosts: 0,
                        linger,
                    });
                    let step = s.app.set_phase(banner.as_ref(), stop, s.now);
                    assert_eq!(step, want, "{at}");
                }
                Says(words) => assert!(s.footer().contains(words), "{at}: {}", s.footer()),
            }
        }
    }
}

#[test]
fn the_feed_keeps_only_the_newest_findings() {
    let mut s = Screen::small();
    let (tx, rx) = sync_channel(4 * FEED_CAP);
    let send = |range: std::ops::RangeInclusive<usize>| {
        for i in range {
            let t = if i % 5_000 == 1 {
                Triage::Black
            } else {
                Triage::Green
            };
            let item = Item::Finding(Arc::new(finding("h", &format!("f{i}"), t)));
            tx.send(item).unwrap();
        }
    };
    send(1..=FEED_CAP);
    tx.send(Item::Misconfig(Arc::new(misconfig(
        "h",
        CheckStatus::Confirmed,
        "",
    ))))
    .unwrap();
    assert!(s.app.ingest(&rx));
    assert!(s.app.ingest(&rx), "a flood is taken in turns, between keys");
    while s.app.ingest(&rx) {}
    s.key(Home);
    assert_eq!(s.feed(), (vec![2, 3, 4, 5, 6], Some(2)));

    send(FEED_CAP + 1..=FEED_CAP + 2);
    while s.app.ingest(&rx) {}
    let held = (vec![4, 5, 6, 7, 8], Some(4));
    assert_eq!(
        s.feed(),
        held,
        "the held row is gone, the oldest kept is next"
    );
    s.key(End);
    s.key(Up);
    let last = FEED_CAP + 1;
    send(last + 2..=2 * FEED_CAP);
    while s.app.ingest(&rx) {}
    assert_eq!(s.feed().1, Some(last), "a kept row stays where it is");
    s.key(End);
    let newest = (2 * FEED_CAP - 4..=2 * FEED_CAP).collect();
    assert_eq!(s.feed(), (newest, None));

    let digest = s.app.digest(3);
    let names: Vec<_> = digest.iter().map(|v| v.location.as_str()).collect();
    assert_eq!(names, ["h:/e/f15001", "h:/e/f10001", "h:/e/f20000"]);
}

fn busy(theme: Theme) -> Screen {
    let mut s = Screen::small();
    s.theme = theme;
    let wide = "\u{65e5}\u{672c}\u{8a9e}".repeat(40);
    s.header = header(OperatingMode::Scan, &[&wide, "b"], &["/data"]);
    let n = 1_000_000_000_000;
    s.stats.hosts_targeted = n;
    s.stats.files_discovered = n;
    s.stats.dirs_denied = n;
    s.stats.bytes_read = u64::MAX;
    s.tally.findings.black = n;
    s.tally.misconfigs.red = n;
    s.tally.not_shown_live = n;
    s.logs = logged(|| (0..30).for_each(|i| tracing::warn!("{i} {wide}")));
    for (_, name, _) in HOSTILE {
        let mut f = named(&wide, name, Triage::Red);
        f.rule = wide.clone();
        f.evidence = Some(Evidence::new(wide.repeat(9), None));
        s.app.push(view(&f));
    }
    let m = misconfig(SPITE, CheckStatus::Confirmed, &wide);
    s.app.push(FindingView::from_misconfig(&m, 0));
    s
}

#[test]
fn no_size_makes_the_dashboard_panic() {
    let done = DoneBanner {
        kind: SummaryOutcomeKind::Failed,
        abandoned_hosts: 0,
        linger: true,
    };
    for mut s in [Screen::small(), busy(Theme::new(true))] {
        for phase in 0..4 {
            match phase {
                0 => {}
                1 => drop(s.key(Char('q'))),
                2 => drop(s.app.set_phase(None, true, s.now)),
                _ => drop(s.app.set_phase(Some(&done), false, s.now)),
            }
            s.key(if phase % 2 == 0 { Char('l') } else { Up });
            for width in [0, 1, 2, 3, 7, 19, 40, 80, 200] {
                for height in [0, 1, 2, 3, 4, 5, 6, 9, 12, 16, 20, 60] {
                    s.size = (width, height);
                    let drawn = s.draw();
                    assert_eq!(drawn.area, Rect::new(0, 0, width, height));
                }
            }
            s.size = (80, 21);
        }
    }
}

#[test]
fn an_emoji_selector_never_reaches_the_terminal() {
    let mut s = Screen::small();
    let name = "\u{2764}\u{fe0f}.env";
    s.app.push(view(&finding("h", name, Triage::Red)));
    let rows = s.rows().join("\n");
    assert!(rows.contains("h:/e/\u{2764} .env"), "{rows}");
    assert!(!rows.contains('\u{fe0f}'), "{rows}");
}

#[test]
fn hostile_names_stay_on_one_aligned_row_of_the_dashboard() {
    const WIDTH: u16 = 110;
    let long = format!("{}id_ed25519", "deep/".repeat(2000));
    let wide = "\u{65e5}\u{672c}".repeat(300);
    let mut items: Vec<(&str, FindingView, String, &str)> = HOSTILE
        .iter()
        .map(|(case, name, shown)| {
            let mut f = named(SPITE, name, Triage::Red);
            f.rule = SPITE.into();
            f.evidence = Some(Evidence::new(format!("{SPITE}\r\nBLACK  forged"), None));
            let location = format!("{SPITE_SHOWN}:/e/{shown}");
            (*case, view(&f), location, SPITE_SHOWN)
        })
        .collect();
    let m = misconfig(
        SPITE,
        CheckStatus::Confirmed,
        &format!("{SPITE}\nBLACK  forged"),
    );
    let m = FindingView::from_misconfig(&m, 0);
    let location = format!("{SPITE_SHOWN}:/e");
    items.push((
        "a misconfiguration",
        m,
        location,
        "misconfig:no_root_squash",
    ));
    let short = (view(&finding("h", "a", Triage::Red)), "h:/e/a".into());
    items.push(("a plain name", short.0, short.1, "Rule"));
    let logs = logged(|| tracing::warn!(host = %SPITE, "cleared{SPITE}\nBLACK  forged"));

    for color in [false, true] {
        let mut s = Screen::new(WIDTH, 32);
        s.theme = Theme::new(color);
        s.logs = logs.clone();
        s.header = header(OperatingMode::Scan, &[&format!("{SPITE}{wide}")], &[]);
        for (_, v, ..) in &items {
            s.app.push(v.clone());
        }
        for (i, (case, _, location, rule)) in items.iter().enumerate().rev() {
            let case = format!("{case}, color {color}");
            if i + 1 < items.len() {
                s.key(Up);
            }
            let buf = s.draw();
            let rows = text_rows(&buf);
            for (y, row) in rows.iter().enumerate() {
                assert_safe(&case, row);
                assert_eq!(display_width(row), usize::from(WIDTH), "{case}, row {y}");
            }
            let feed: Vec<_> = rows.iter().filter(|r| r.starts_with("RED")).collect();
            assert_eq!(feed.len(), items.len(), "{case}: one row each {rows:#?}");
            assert!(!rows.iter().any(|r| r.starts_with("BLACK")), "{case}");
            let gap = usize::from(WIDTH) - 7 - display_width(location) - display_width(rule);
            let want = format!("RED    {location}{}{rule}", " ".repeat(gap));
            assert_eq!(*feed[i], want, "{case}");

            assert!(
                rows[0].contains("\u{26a0} 1  \u{2716} 0  01:04"),
                "{case}: {}",
                rows[0]
            );
            let says = format!("WRN cleared{SPITE_SHOWN}");
            assert!(
                rows.iter().any(|r| r.starts_with(&says)),
                "{case}: {rows:#?}"
            );
            let colored = |c: &ratatui::buffer::Cell| (c.fg, c.bg) != (Color::Reset, Color::Reset);
            assert_eq!(buf.content.iter().any(colored), color, "{case}");
            let y = u16::try_from(rows.iter().position(|r| *r == want).unwrap()).unwrap();
            let rule_end = &buf[(WIDTH - 1, y)];
            assert!(!color || rule_end.fg != rule_end.bg, "{case}: unreadable");
        }
    }

    let mut s = Screen::new(80, 21);
    s.app.push(view(&finding("nfs01", &long, Triage::Black)));
    s.app.push(view(&finding(&wide, &wide, Triage::Green)));
    let rows = s.rows();
    let row = |word| rows.iter().find(|r| r.starts_with(word)).unwrap();
    assert!(
        row("BLACK").starts_with("BLACK  nfs01:/e/deep/"),
        "{rows:#?}"
    );
    assert!(row("BLACK").ends_with("/id_ed25519  Rule"), "{rows:#?}");
    assert!(row("GREEN").ends_with(" Rule"), "{rows:#?}");
    assert!(rows.iter().all(|r| display_width(r) == 80), "{rows:#?}");
}
