use std::sync::{Condvar, Mutex};

use chrono::{TimeZone, Utc};

use super::*;
use crate::core::{CheckStatus, Evidence, FileStat, Finding, Triage};
use crate::shutdown::Shutdown;
use crate::tui::tests::{
    HOSTILE, Out, SPITE, SPITE_SHOWN, assert_safe, finding, misconfig, named, view, wait_for,
};

const LONG: Duration = Duration::from_secs(60);

fn red(name: &str) -> Finding {
    finding("nfs01", name, Triage::Red)
}

fn item(i: usize) -> Item {
    Item::Finding(Arc::new(red(&format!("f{i}"))))
}

fn lines(items: impl IntoIterator<Item = usize>) -> String {
    let line = |i| format!("RED     nfs01:/e/f{i}  [Rule]\n");
    items.into_iter().map(line).collect()
}

fn writer(out: impl Write + Send + 'static, room: usize) -> (LineWriter, Arc<DisplayCounters>) {
    let counters = Arc::new(DisplayCounters::default());
    let w = LineWriter::spawn_with(Box::new(out), false, Arc::clone(&counters), room).unwrap();
    (w, counters)
}

fn tally(c: &DisplayCounters) -> (u64, u64, bool) {
    let t = c.snapshot();
    (t.printed, t.not_printed, t.stdout_failed)
}

#[test]
fn every_item_is_one_safe_line_whatever_its_names_hold() {
    let with = |change: &dyn Fn(&mut Finding)| {
        let mut f = red("a.env");
        change(&mut f);
        view(&f)
    };
    let stat = |mtime| FileStat {
        size: 1741,
        mode: 0o104_640,
        uid: 1001,
        gid: 7,
        mtime,
    };
    let context = |text: &str| Some(Evidence::new(text.into(), None));
    let check = |evidence: &str| {
        FindingView::from_misconfig(&misconfig(SPITE, CheckStatus::Confirmed, evidence), 0)
    };
    let day = Utc.with_ymd_and_hms(2025, 11, 3, 4, 5, 6).single();
    let mut cases: Vec<(&str, FindingView, String)> = vec![
        (
            "every attribute",
            with(&|f| {
                f.triage = Triage::Yellow;
                f.meta = Some(stat(day));
                f.evidence = context("DB=x");
            }),
            "YELLOW  nfs01:/e/a.env  [Rule]  (1.7 KiB, mode 4640, uid 1001, 2025-11-03 04:05 UTC)  DB=x"
                .into(),
        ),
        (
            "no time given",
            with(&|f| f.meta = Some(stat(None))),
            "RED     nfs01:/e/a.env  [Rule]  (1.7 KiB, mode 4640, uid 1001, mtime unknown)".into(),
        ),
        (
            "blank context",
            with(&|f| f.evidence = context(" \r\n\t ")),
            "RED     nfs01:/e/a.env  [Rule]".into(),
        ),
        (
            "a forged line in the context",
            with(&|f| f.evidence = context("a\r\nBLACK   nfs01:/x\t[R]\u{2028}\x1b[1A\u{202e}\\b")),
            r"RED     nfs01:/e/a.env  [Rule]  a BLACK nfs01:/x [R] \x1b[1A\u{202e}\b".into(),
        ),
        (
            "a very long wide context",
            with(&|f| f.evidence = context(&"\u{65e5}".repeat(500))),
            format!(
                "RED     nfs01:/e/a.env  [Rule]  {}\u{2026}",
                "\u{65e5}".repeat(79)
            ),
        ),
        (
            "host and rule",
            with(&|f| {
                f.file.host = SPITE.into();
                f.rule = SPITE.into();
            }),
            format!("RED     {SPITE_SHOWN}:/e/a.env  [{SPITE_SHOWN}]"),
        ),
        (
            "a misconfiguration",
            check("read as\nuid 0 \x1b[2J"),
            format!(
                r"RED     {SPITE_SHOWN}:/e  [misconfig:no_root_squash confirmed]  read as uid 0 \x1b[2J"
            ),
        ),
        (
            "a misconfiguration without evidence",
            check(""),
            format!("RED     {SPITE_SHOWN}:/e  [misconfig:no_root_squash confirmed]"),
        ),
    ];
    for (case, name, shown) in HOSTILE {
        let line = format!("BLACK   nfs01:/e/{shown}  [Rule]");
        cases.push((case, view(&named("nfs01", name, Triage::Black)), line));
    }
    for (case, v, want) in cases {
        let plain = format_line(&v, false);
        assert_eq!(plain, want, "{case}");
        assert_safe(case, &plain);

        let colored = format_line(&v, true);
        let (severity, rest) = colored.split_once("\x1b[0m").expect(case);
        assert_eq!(rest, &want[6..], "{case}: only the severity is colored");
        assert!(severity.starts_with("\x1b["), "{case}: {colored:?}");
        assert!(severity.ends_with(&want[..6]), "{case}: {colored:?}");
    }
}

#[test]
fn a_closed_stdout_loses_only_the_lines_and_counts_them() {
    for open_for in [0, 1] {
        let out = Out::closing_after(open_for);
        let (w, counters) = writer(out.clone(), LINE_CHAN);
        let h = w.handle();
        h.send(item(0));
        wait_for("the first line", || {
            let (printed, _, failed) = tally(&counters);
            printed == 1 || failed
        });
        let printed = open_for as u64;
        h.send(item(1));
        h.send(item(2));
        wait_for("the closed pipe", || tally(&counters).2);
        h.send(item(3));
        assert_eq!(w.close_bounded(LONG), CloseOutcome::Drained);
        h.send(item(4));
        let want = (printed, 5 - printed, true);
        assert_eq!(tally(&counters), want, "open for {open_for} writes");
        assert_eq!(out.text(), lines(0..open_for), "open for {open_for} writes");
    }
}

/// A stdout nobody reads until `read`.
#[derive(Clone)]
struct Stalled {
    /// Whether a write waits, whether it may go on.
    state: Arc<(Mutex<(bool, bool)>, Condvar)>,
    out: Out,
}

impl Stalled {
    fn new() -> Self {
        Self {
            state: Arc::default(),
            out: Out::new(),
        }
    }

    fn read(&self) {
        self.state.0.lock().unwrap().1 = true;
        self.state.1.notify_all();
    }
}

impl Write for Stalled {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut state = self.state.0.lock().unwrap();
        state.0 = true;
        drop(self.state.1.wait_while(state, |s| !s.1).unwrap());
        self.out.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A writer stuck in its first line, with room for three more, that was sent six.
fn stalled() -> (LineWriter, Arc<DisplayCounters>, Stalled) {
    let out = Stalled::new();
    let (w, counters) = writer(out.clone(), 3);
    let h = w.handle();
    h.send(item(0));
    wait_for("a stalled write", || out.state.0.lock().unwrap().0);
    (1..6).for_each(|i| h.send(item(i)));
    assert_eq!(tally(&counters), (0, 2, false), "what does not fit");
    (w, counters, out)
}

#[tokio::test(start_paused = true)]
async fn a_stalled_stdout_never_holds_up_the_scan_and_every_line_is_printed_or_counted() {
    // Slow but alive: waited for without a limit.
    let (w, counters, out) = stalled();
    let shutdown = Shutdown::new();
    shutdown.request();
    let mut closing = std::pin::pin!(w.close(shutdown.next_request()));
    let day = Duration::from_secs(86_400);
    let waited = tokio::time::timeout(day, &mut closing).await;
    assert!(waited.is_err(), "a slow reader has no time limit");
    out.read();
    assert_eq!(closing.await, CloseOutcome::Drained);
    assert_eq!(tally(&counters), (4, 2, false));
    assert_eq!(out.out.text(), lines(0..4));

    // Given up: after another stop request, or on the way out of a failed scan.
    for asked in [true, false] {
        let (w, counters, out) = stalled();
        let h = w.handle();
        let shutdown = Shutdown::new();
        let abort = shutdown.next_request();
        shutdown.request();
        let lost = if asked {
            w.close(abort).await
        } else {
            w.close_bounded(Duration::from_millis(1))
        };
        assert_eq!(lost, CloseOutcome::Detached { lost: 4 }, "asked: {asked}");
        h.send(item(6));
        out.read();
        wait_for("the late write", || !out.out.text().is_empty());
        assert_eq!(tally(&counters), (0, 7, false), "asked: {asked}");
    }
}
