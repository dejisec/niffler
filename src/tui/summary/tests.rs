use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use super::*;
use crate::core::display::display_width;
use crate::output::{SinkCountsSnapshot, SinkReport};
use crate::pipeline::{Phase, PhaseError, PhaseFailure};
use crate::tui::render::phase_rows;
use crate::tui::reporter::DisplayCounters;
use crate::tui::tests::{SPITE, SPITE_SHOWN, assert_safe, finding, header, view};

fn report(status: RunStatus, stats: StatsSnapshot) -> RunReport {
    RunReport {
        status,
        phase_errors: Vec::new(),
        follow_on_errors: 0,
        stats,
        sink: Some(SinkReport::default()),
        elapsed: Duration::from_secs(64),
        exports_queued: 0,
        exports_walked: None,
        found: None,
    }
}

fn panicked(message: &str) -> PhaseFailure {
    PhaseFailure {
        phase: Phase::Walker,
        error: PhaseError::Panicked {
            message: message.into(),
        },
    }
}

fn card(r: &RunReport, h: &ScanHeader, t: &TallySnapshot, logs: LogTotals, db: &Path) -> String {
    format_summary(&ScanSummary::build(r, h, t.clone(), logs, db), false)
}

#[test]
fn the_card_says_plainly_how_the_scan_ended_and_what_was_lost() {
    struct Case {
        name: &'static str,
        status: RunStatus,
        phases: usize,
        logged_errors: u64,
        abandoned: u64,
        lost: u64,
        saved: bool,
        /// The card's first line, without the target and the time, and the dashboard's footer.
        headline: [&'static str; 3],
        says: &'static [&'static str],
    }
    let fine = || Case {
        name: "complete",
        status: RunStatus::Completed,
        phases: 0,
        logged_errors: 0,
        abandoned: 0,
        lost: 0,
        saved: true,
        headline: ["✓ Scan complete", "", "✓ Scan complete"],
        says: &["→ niffler serve --db n.db"],
    };
    let interrupted = [
        "⚠ Scan interrupted",
        " (partial results)",
        "⚠ Scan interrupted",
    ];
    let phases = || RunStatus::Failed(FailReason::Phases);
    let cases = [
        fine(),
        Case {
            name: "errors on the way",
            logged_errors: 2,
            headline: ["⚠ Scan finished with 2 errors", "", "✓ Scan complete"],
            says: &["2 errors logged"],
            ..fine()
        },
        Case {
            name: "interrupted",
            status: RunStatus::Interrupted,
            logged_errors: 1,
            headline: interrupted,
            ..fine()
        },
        Case {
            name: "one phase failed",
            status: phases(),
            phases: 1,
            headline: ["✖ Scan failed · 1 phase failed", "", "✖ Scan failed"],
            says: &["  Phases     walker phase failed: panicked: e0\n"],
            ..fine()
        },
        Case {
            name: "many phases failed",
            status: phases(),
            phases: 7,
            headline: ["✖ Scan failed · 7 phases failed", "", "✖ Scan failed"],
            says: &[
                "panicked: e0\n",
                "panicked: e4\n             + 2 more · 7 follow-on\n",
            ],
            ..fine()
        },
        Case {
            name: "nothing reachable",
            status: RunStatus::Failed(FailReason::NothingReachable { exports: 3 }),
            headline: [
                "✖ Scan failed · none of the 3 queued exports could be walked",
                "",
                "✖ Scan failed",
            ],
            ..fine()
        },
        Case {
            name: "hosts given up",
            abandoned: 2,
            headline: [
                "⚠ Scan complete",
                " · 2 hosts abandoned",
                "⚠ Scan complete · 2 hosts abandoned",
            ],
            says: &["2 hosts given up", "9 files not scanned"],
            ..fine()
        },
        Case {
            name: "interrupted after giving up a host",
            status: RunStatus::Interrupted,
            abandoned: 1,
            headline: interrupted,
            says: &["1 host given up", "9 files not scanned"],
            ..fine()
        },
        Case {
            name: "findings lost",
            status: RunStatus::Interrupted,
            lost: 5,
            headline: interrupted,
            says: &["Lost     5 findings not saved to the database\n"],
            ..fine()
        },
        Case {
            name: "nothing saved",
            saved: false,
            says: &["results were NOT saved to n.db"],
            ..fine()
        },
    ];
    for c in cases {
        let name = c.name;
        let mut stats = StatsSnapshot {
            hosts_unavailable: c.abandoned,
            files_host_unavailable: 9 * c.abandoned.min(1),
            ..StatsSnapshot::default()
        };
        stats.sink.dropped = c.lost;
        let mut r = report(c.status, stats);
        r.phase_errors = (0..c.phases).map(|i| panicked(&format!("e{i}"))).collect();
        r.follow_on_errors = c.phases;
        if !c.saved {
            r.sink = None;
        }
        let logs = LogTotals {
            warnings: 0,
            errors: c.logged_errors,
        };
        let h = header(OperatingMode::Scan, &["host"], &[]);
        let text = card(&r, &h, &TallySnapshot::default(), logs, Path::new("n.db"));
        let [what, suffix, footer] = c.headline;
        let first = format!("{what} · host · 1m04s{suffix}");
        assert_eq!(text.lines().next(), Some(&*first), "{name}");
        for s in c.says {
            assert!(text.contains(s), "{name}: no {s:?} in\n{text}");
        }
        // No alarm without a reason.
        for (word, reason) in [
            ("Lost", c.lost > 0),
            ("NOT saved", !c.saved),
            ("niffler serve", c.saved),
            ("bandoned", c.abandoned > 0),
            ("Phases", c.phases > 0),
            ("logged", c.logged_errors > 0),
        ] {
            assert_eq!(text.contains(word), reason, "{name}: {word}\n{text}");
        }
        let kind = SummaryOutcome::of(&r.status, c.phases, c.logged_errors).kind();
        assert_eq!(done_headline(kind, c.abandoned), footer, "{name}");
    }
}

#[test]
fn the_card_the_heartbeat_and_the_dashboard_count_what_the_mode_did() {
    let mut stats = StatsSnapshot {
        hosts_targeted: 254,
        hosts_probed: 82,
        hosts_with_nfs: 14,
        hosts_with_exports: 12,
        hosts_failed: 2,
        exports_found: 30,
        exports_skipped: 1,
        exports_mount_denied: 3,
        exports_queued: 26,
        exports_walked: 20,
        exports_partial: 4,
        exports_covered: 5,
        exports_failed: 6,
        exports_denied: 5,
        misconfigs_found: 5,
        dirs_walked: 1203,
        dirs_denied: 7,
        dirs_failed: 8,
        dirs_vanished: 1,
        dirs_discarded: 10,
        dirs_truncated: 11,
        dirs_depth_truncated: 13,
        dirs_budget_skipped: 15,
        dirs_skipped_cycle: 16,
        files_discovered: 6000,
        files_content_scanned: 3410,
        files_name_only: 1500,
        files_discarded: 180,
        files_denied: 17,
        files_failed: 4,
        files_timed_out: 5,
        files_vanished: 9,
        files_host_unavailable: 3,
        files_truncated: 308,
        files_binary: 104,
        files_utf16: 19,
        bytes_read: 12 << 20,
        errors_connection: 21,
        retries: 22,
        host_cooldowns: 1,
        panics: 1,
        discovery_panics: 23,
        ..StatsSnapshot::default()
    };
    stats.sink = SinkCountsSnapshot {
        repeats: 25,
        observer_dropped: 2,
        misconfigs: 3,
        ..SinkCountsSnapshot::default()
    };
    let shown = DisplayCounters::default();
    for (host, triage, n) in [
        ("a", Triage::Black, 3),
        ("b", Triage::Red, 4),
        ("b", Triage::Yellow, 1),
        ("c", Triage::Green, 3),
        ("d", Triage::Green, 2),
        ("e", Triage::Yellow, 1),
        ("f\x1b", Triage::Red, 9),
    ] {
        (0..n).for_each(|_| shown.count_finding(host, triage));
    }
    (0..3).for_each(|_| shown.count_misconfig("e", Triage::Red));
    let mut tally = shown.snapshot();
    tally.not_shown_live = 10;
    tally.not_printed = 26;
    let logs = LogTotals {
        warnings: 27,
        errors: 0,
    };

    let findings = "  Findings   23  ■ 3 black · ■ 13 red · ■ 2 yellow · ■ 5 green · 25 already known \
                    · 12 not shown live · 26 not printed\n";
    let misconfigs = "  Misconfigs 3  ■ 3 red  (2 below min severity)\n";
    let network = "  Hosts      82/254 probed · 14 with NFS · 12 with exports · 2 failed \
                   · 6 with findings\n  \
                   Exports    30 found · 1 skipped · 3 denied at mount · 26 queued \
                   · 20 walked (4 partial · 5 covered) · 6 failed (2 denied)\n";
    let dirs = "  Dirs       1203 walked · 7 denied · 9 failed · 10 discarded · 11 incomplete \
                · 13 at depth limit · 15 over budget · 16 cycles\n";
    let read = "  Files      3410 read of 6000 found · 1500 name-only · 180 discarded · 17 denied \
                · 18 failed · 3 host unavailable\n             308 truncated · 104 binary · 19 UTF-16\n";
    let listed = "  Files      6000 enumerated · 180 discarded · 17 denied · 18 failed \
                  · 3 host unavailable  [content not read]\n";
    let end = "  Issues     21 connection errors · 22 retries · 1 cooldown · 24 panics · 27 warnings logged\n  \
               Output     n.db   → niffler serve --db n.db\n  \
               Top hits   f\\x1b (9) · b (5) · e (4) · a (3) · c (3)\n";
    let discovery = "82/254 hosts · 14 with NFS · 30 exports (26 queued, 3 denied, 1 skipped) \
                     · 5 misconfigs";
    let walking = "1203 dirs · 6000 files · 7 denied";
    let scanning = "5128/6000 files · 3410 read · 12.0 MiB";

    let net: &[&str] = &["10.0.0.0/24", "!10.0.0.9"];
    let cases = [
        (
            header(OperatingMode::Scan, net, &[]),
            "10.0.0.0/24",
            [findings, misconfigs, network, dirs, read, end].concat(),
            "hosts 82/254 · exports 20 · dirs 1203 · files 3410/6000 · 12.0 MiB · findings 23 \
             · misconfigs 3 · 4 abandoned",
            vec![
                ("Discovery", discovery),
                ("Walking", walking),
                ("Scanning", scanning),
            ],
        ),
        (
            header(OperatingMode::Enumerate, &["file:hosts.txt"], &[]),
            "-T hosts.txt",
            [findings, misconfigs, network, dirs, listed, end].concat(),
            "hosts 82/254 · exports 20 · dirs 1203 · files 6000 found · findings 23 \
             · misconfigs 3 · 4 abandoned",
            vec![("Discovery", discovery), ("Walking", walking)],
        ),
        (
            header(OperatingMode::Recon, &["10.0.0.5", "b", "c", "!d"], &[]),
            "10.0.0.5 +2 more",
            [findings, misconfigs, network, end].concat(),
            "hosts 82/254 · exports 30 · misconfigs 3 · 4 abandoned",
            vec![("Discovery", discovery)],
        ),
        (
            header(OperatingMode::Scan, &["data", "/srv"], &["/data", "/srv"]),
            "/data +1 more",
            [
                findings,
                misconfigs,
                "  Paths      2 local paths\n",
                dirs,
                read,
                end,
            ]
            .concat(),
            "paths 2 · dirs 1203 · files 3410/6000 · 12.0 MiB · findings 23 · misconfigs 3 \
             · 4 abandoned",
            vec![
                ("Local", "2 paths"),
                ("Walking", walking),
                ("Scanning", scanning),
            ],
        ),
    ];
    for (h, label, rows, progress, phases) in cases {
        let r = report(RunStatus::Completed, stats);
        let text = card(&r, &h, &tally, logs, Path::new("n.db"));
        assert_eq!(text, format!("✓ Scan complete · {label} · 1m04s\n\n{rows}"));

        let late = StatsSnapshot {
            hosts_unavailable: 4,
            ..stats
        };
        let line = format_heartbeat(&late, &tally, Duration::from_secs(3724), &h);
        assert_eq!(line, format!("[1:02:04] {progress}"), "{label}");

        let drawn = phase_rows(&h, &stats);
        let drawn: Vec<_> = drawn.iter().map(|p| (p.label, p.value.as_str())).collect();
        assert_eq!(drawn, phases, "{label}");
    }

    // A scan that found nothing has no row of zeros.
    let mut r = report(RunStatus::Completed, StatsSnapshot::default());
    r.elapsed = Duration::from_secs(4512);
    let h = header(OperatingMode::Recon, &["h"], &[]);
    let quiet = LogTotals::default();
    let text = card(&r, &h, &TallySnapshot::default(), quiet, Path::new("n.db"));
    let rows: Vec<&str> = text.lines().collect();
    let output = "  Output     n.db   → niffler serve --db n.db";
    assert_eq!(rows, ["✓ Scan complete · h · 1h15m12s", "", output]);

    // An explicit export is probed as a host, but not for NFS.
    for (with_nfs, skipped, exports, says) in [
        (0, 0, 0, true),
        (1, 0, 0, false),
        (0, 1, 0, false),
        (0, 0, 1, false),
    ] {
        r.stats = StatsSnapshot {
            hosts_targeted: 2,
            hosts_probed: 2,
            hosts_with_nfs: with_nfs,
            hosts_skipped: skipped,
            exports_found: exports,
            ..StatsSnapshot::default()
        };
        let text = card(&r, &h, &TallySnapshot::default(), quiet, Path::new("n.db"));
        assert_eq!(text.contains("no NFS servers found"), says, "{text}");
    }
}

/// The words a POSIX shell makes of `line`; panics at anything it would expand or act on.
fn shell_words(line: &str) -> Vec<String> {
    let mut words = vec![String::new()];
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        let word = words.last_mut().unwrap();
        match c {
            ' ' => words.push(String::new()),
            '\'' => word.extend(chars.by_ref().take_while(|&c| c != '\'')),
            '\\' => word.extend(chars.next()),
            c if "\"$`&|;<>()*?[]{}!#~\n\t".contains(c) => panic!("unquoted {c:?} in {line}"),
            c => word.push(c),
        }
    }
    words
}

fn unpainted(text: &str) -> String {
    regex::Regex::new("\x1b\\[[0-9]+m")
        .unwrap()
        .replace_all(text, "")
        .into_owned()
}

#[test]
fn hostile_text_is_safe_on_the_card_and_the_serve_command_pastes_unchanged() {
    let rows = [view(&finding("h", "a", Triage::Red))];
    let r = report(RunStatus::Completed, StatsSnapshot::default());
    let h = header(OperatingMode::Scan, &["h"], &[]);
    let (tally, logs) = (TallySnapshot::default(), LogTotals::default());
    let commands = |db: &Path| {
        let text = card(&r, &h, &tally, logs, db);
        let digest = format_digest(&rows, DigestSource::Store, 1, db, false);
        for (what, text) in [("card", &text), ("digest", &digest)] {
            assert_safe(what, &text.replace('\n', ""));
        }
        let hint = text.lines().find_map(|l| l.split_once("→ ")).unwrap().1;
        let title = digest.lines().next().unwrap();
        [hint, title.split_once("all: ").unwrap().1].map(shell_words)
    };
    for db in [
        "niffler.db",
        "/var/db/n-1.db",
        "./my scans/it's.db",
        "$(reboot);`id`&|<x>*?[a]{b}!#.db",
        "~/n.db",
        r"scans\q1.db",
        "'';\"q\"\\'.db",
        "caf\u{e9} \u{65e5}\u{672c}.db",
    ] {
        for words in commands(Path::new(db)) {
            assert_eq!(words, ["niffler", "serve", "--db", db]);
        }
    }
    // Not the bytes of the name, but still a single harmless word: one that clap would take for
    // an option gets a directory, and what no shell takes back is shown escaped.
    let spite = format!("{SPITE}\n'; reboot.db");
    let raw = OsStr::from_bytes(b"n\xff; reboot.db");
    for (db, shown) in [
        (
            OsStr::new(&spite),
            format!(r"{SPITE_SHOWN}\x0a'; reboot.db"),
        ),
        (raw, "n\u{fffd}; reboot.db".into()),
        (OsStr::new("-x.db"), "./-x.db".into()),
        (OsStr::new("-my scan.db"), "./-my scan.db".into()),
    ] {
        for words in commands(Path::new(db)) {
            assert_eq!(words, ["niffler", "serve", "--db", &*shown]);
        }
    }

    // The same card twice, once with harmless names: same rows, nothing unsafe.
    let build = |text: &str, targets: &[&str], local: &[&str]| {
        let shown = DisplayCounters::default();
        shown.count_finding(text, Triage::Red);
        let mut r = report(
            RunStatus::Failed(FailReason::Phases),
            StatsSnapshot::default(),
        );
        r.phase_errors = vec![panicked(text), panicked(text)];
        let h = header(OperatingMode::Scan, targets, local);
        ScanSummary::build(&r, &h, shown.snapshot(), logs, Path::new(text))
    };
    let wide = "\u{65e5}".repeat(300);
    let evil = format!("{SPITE}\r\nTop hits   forged\u{2028}{wide}");
    let file = format!("file:{evil}");
    for (case, targets, local) in [
        ("target", vec![&*evil], vec![]),
        ("target file", vec![&*file, "b"], vec![]),
        ("local path", vec![], vec![&*evil, "/b"]),
    ] {
        let hostile = build(&evil, &targets, &local);
        let harmless = build("x", &targets, &local);
        let text = format_summary(&hostile, false);
        assert_safe(case, &text.replace('\n', ""));
        let rows = format_summary(&harmless, false).lines().count();
        assert_eq!(text.lines().count(), rows, "{case}:\n{text}");
        assert!(display_width(&hostile.target_label) <= 60, "{case}: {text}");
        assert!(text.contains(SPITE_SHOWN), "{case}: {text}");
        assert!(hostile.phase_errors.iter().all(|e| display_width(e) <= 160));
        let painted = format_summary(&hostile, true);
        assert_ne!(painted, text, "{case}");
        assert_eq!(unpainted(&painted), text, "{case}");
    }
}
