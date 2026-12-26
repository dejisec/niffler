use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anstyle::{AnsiColor, Style};
use bytesize::ByteSize;
use tracing::Level;
use tracing::level_filters::LevelFilter;

use crate::config::OperatingMode;
use crate::core::Triage;
use crate::core::display::{escape, one_line, truncate_end};
use crate::core::term::{paint, triage_ansi};
use crate::logging::{Alerts, LogLine, LogTotals};
use crate::pipeline::{FailReason, RunReport, RunStatus, ScanHeader, StatsSnapshot};
use crate::tui::line::format_line;
use crate::tui::reporter::{TallySnapshot, TriageCounts};
use crate::tui::text::{fmt_clock, fmt_duration, serve_db_arg};
use crate::tui::view::FindingView;

/// Rows of the digest printed after a dashboard run.
pub(crate) const DIGEST_ROWS: usize = 10;
/// Phase failures listed on the card; the rest are counted.
const PHASES_SHOWN: usize = 5;
const PHASE_COLS: usize = 160;
const LABEL_COLS: usize = 60;
/// Where a card row's value starts: two spaces, the label padded to ten, one space.
const CONT: &str = "             ";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SummaryOutcome {
    Completed,
    /// Completed, but errors were logged on the way.
    CompletedWithErrors {
        errors: u64,
    },
    Interrupted,
    Failed {
        reason: String,
    },
}

/// What the dashboard's Done footer and the linger follow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SummaryOutcomeKind {
    Completed,
    Interrupted,
    Failed,
}

impl SummaryOutcome {
    pub(crate) fn of(status: &RunStatus, failures: usize, logged_errors: u64) -> Self {
        match status {
            RunStatus::Completed if logged_errors > 0 => Self::CompletedWithErrors {
                errors: logged_errors,
            },
            RunStatus::Completed => Self::Completed,
            RunStatus::Interrupted => Self::Interrupted,
            RunStatus::Failed(FailReason::Phases) => Self::Failed {
                reason: match failures {
                    0 => "a scan phase failed".to_owned(),
                    1 => "1 phase failed".to_owned(),
                    n => format!("{n} phases failed"),
                },
            },
            RunStatus::Failed(FailReason::NothingReachable { exports }) => Self::Failed {
                reason: format!("none of the {exports} queued exports could be walked"),
            },
        }
    }

    pub(crate) const fn kind(&self) -> SummaryOutcomeKind {
        match self {
            Self::Completed | Self::CompletedWithErrors { .. } => SummaryOutcomeKind::Completed,
            Self::Interrupted => SummaryOutcomeKind::Interrupted,
            Self::Failed { .. } => SummaryOutcomeKind::Failed,
        }
    }
}

/// Taken once the writers are closed.
pub(crate) struct ScanSummary {
    pub target_label: String,
    pub header: ScanHeader,
    pub duration: Duration,
    pub outcome: SummaryOutcome,
    /// Root-cause phase failures, one sanitized line each.
    pub phase_errors: Vec<String>,
    /// Phase errors that followed a failure or the stop, counted only.
    pub secondary_errors: usize,
    pub stats: StatsSnapshot,
    pub tally: TallySnapshot,
    pub logs: LogTotals,
    pub db_path: PathBuf,
    /// The sink saved everything it was given (`RunReport::sink` is set).
    pub persisted: bool,
    /// Hosts given up after `health.max_down_secs` down.
    pub abandoned_hosts: u64,
}

impl ScanSummary {
    /// The one place a `RunReport` and the counter names are mapped to what the card says.
    #[must_use]
    pub(crate) fn build(
        r: &RunReport,
        header: &ScanHeader,
        tally: TallySnapshot,
        logs: LogTotals,
        db: &Path,
    ) -> Self {
        Self {
            target_label: target_label(header),
            header: header.clone(),
            duration: r.elapsed,
            outcome: SummaryOutcome::of(&r.status, r.phase_errors.len(), logs.errors),
            phase_errors: r
                .phase_errors
                .iter()
                .map(|f| truncate_end(&one_line(&f.to_string()), PHASE_COLS).into_owned())
                .collect(),
            secondary_errors: r.follow_on_errors,
            stats: r.stats,
            tally,
            logs,
            db_path: db.to_owned(),
            persisted: r.sink.is_some(),
            abandoned_hosts: r.stats.hosts_unavailable,
        }
    }
}

/// The scan's targets in at most 60 columns: `10.0.0.0/24`, `10.0.0.5 +3 more`, `-T hosts.txt`,
/// `/data +1 more`, `no targets`. Exclusions are left out.
#[must_use]
pub(crate) fn target_label(header: &ScanHeader) -> String {
    fn first_and_more(mut items: impl ExactSizeIterator<Item = String>) -> Option<String> {
        let n = items.len();
        let first = items.next()?;
        let first = escape(&first);
        if n == 1 {
            return Some(truncate_end(&first, LABEL_COLS).into_owned());
        }
        let more = format!(" +{} more", n - 1);
        let first = truncate_end(&first, LABEL_COLS.saturating_sub(more.len()));
        Some(format!("{first}{more}"))
    }
    // A local scan's targets only repeat its paths; local paths and NFS targets never mix.
    let label = if header.local_roots.is_empty() {
        let remote: Vec<String> = header
            .targets
            .iter()
            .filter(|t| !t.starts_with('!'))
            .map(|t| match t.strip_prefix("file:") {
                Some(path) => format!("-T {path}"),
                None => t.clone(),
            })
            .collect();
        first_and_more(remote.into_iter())
    } else {
        first_and_more(
            header
                .local_roots
                .iter()
                .map(|p| p.to_string_lossy().into_owned()),
        )
    };
    label.unwrap_or_else(|| "no targets".to_owned())
}

/// The Done footer's headline, with the abandoned-hosts suffix the card header also carries.
pub(crate) fn done_headline(kind: SummaryOutcomeKind, abandoned_hosts: u64) -> String {
    match kind {
        SummaryOutcomeKind::Completed if abandoned_hosts > 0 => format!(
            "\u{26a0} Scan complete \u{b7} {}",
            abandoned(abandoned_hosts)
        ),
        SummaryOutcomeKind::Completed => "\u{2713} Scan complete".to_owned(),
        SummaryOutcomeKind::Interrupted => "\u{26a0} Scan interrupted".to_owned(),
        SummaryOutcomeKind::Failed => "\u{2716} Scan failed".to_owned(),
    }
}

fn abandoned(n: u64) -> String {
    format!("{} abandoned", count(n, "host", "hosts"))
}

const fn bold(c: AnsiColor) -> Style {
    Style::new().fg_color(Some(anstyle::Color::Ansi(c))).bold()
}

fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The non-zero parts, joined with ` · `.
fn parts<const N: usize>(items: [(u64, &str); N]) -> String {
    items
        .into_iter()
        .filter(|&(n, _)| n > 0)
        .map(|(n, what)| format!("{n} {what}"))
        .collect::<Vec<_>>()
        .join(" \u{b7} ")
}

fn join(items: impl IntoIterator<Item = String>) -> String {
    items
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" \u{b7} ")
}

fn row(out: &mut String, label: &str, value: &str) {
    let _ = writeln!(out, "  {label:<10} {value}");
}

/// `■ 3 black · ■ 11 red`, levels with no item left out.
fn triage_parts(c: &TriageCounts, color: bool) -> String {
    let levels = [
        (Triage::Black, c.black),
        (Triage::Red, c.red),
        (Triage::Yellow, c.yellow),
        (Triage::Green, c.green),
    ];
    join(levels.into_iter().filter(|&(_, n)| n > 0).map(|(t, n)| {
        format!(
            "{} {n} {}",
            paint("\u{25a0}", triage_ansi(t), color),
            t.as_str()
        )
    }))
}

fn header_line(s: &ScanSummary) -> (String, Style) {
    let (warn, label, dur) = (
        bold(AnsiColor::Yellow),
        &s.target_label,
        fmt_duration(s.duration),
    );
    let abandoned = (s.abandoned_hosts > 0 && s.outcome.kind() == SummaryOutcomeKind::Completed)
        .then(|| abandoned(s.abandoned_hosts));
    let (icon, what, style) = match &s.outcome {
        SummaryOutcome::Completed if abandoned.is_some() => {
            ("\u{26a0}", "Scan complete".to_owned(), warn)
        }
        SummaryOutcome::Completed => (
            "\u{2713}",
            "Scan complete".to_owned(),
            bold(AnsiColor::Green),
        ),
        SummaryOutcome::CompletedWithErrors { errors } => (
            "\u{26a0}",
            format!("Scan finished with {}", count(*errors, "error", "errors")),
            warn,
        ),
        SummaryOutcome::Interrupted => ("\u{26a0}", "Scan interrupted".to_owned(), warn),
        SummaryOutcome::Failed { reason } => (
            "\u{2716}",
            format!("Scan failed \u{b7} {reason}"),
            bold(AnsiColor::Red),
        ),
    };
    let mut text = format!("{icon} {what} \u{b7} {label} \u{b7} {dur}");
    if s.outcome == SummaryOutcome::Interrupted {
        text.push_str(" (partial results)");
    }
    if let Some(a) = abandoned {
        let _ = write!(text, " \u{b7} {a}");
    }
    (text, style)
}

/// The end-of-scan card. Rows with nothing to count, and zero parts of a row, are left out.
#[must_use]
pub(crate) fn format_summary(s: &ScanSummary, color: bool) -> String {
    let st = &s.stats;
    let t = &s.tally;
    let mode = s.header.mode;
    let local = !s.header.local_roots.is_empty();
    let mut out = String::new();

    let (header, style) = header_line(s);
    let _ = writeln!(out, "{}\n", paint(&header, style, color));

    if s.abandoned_hosts > 0 {
        let value = join([
            format!(
                "{} given up after no answer for too long (--health-max-down)",
                count(s.abandoned_hosts, "host", "hosts")
            ),
            match st.files_host_unavailable {
                0 => String::new(),
                n => count(n, "file not scanned", "files not scanned"),
            },
            "a warning names each host".to_owned(),
        ]);
        let mut line = String::new();
        row(&mut line, "\u{26a0} Abandoned", &value);
        out.push_str(&paint(line.trim_end(), bold(AnsiColor::Yellow), color));
        out.push('\n');
    }

    if mode != OperatingMode::Recon || t.findings.total() > 0 {
        let value = join([
            format!(
                "{}  {}",
                t.findings.total(),
                triage_parts(&t.findings, color)
            )
            .trim_end()
            .to_owned(),
            parts([
                (st.sink.repeats, "already known"),
                (
                    t.not_shown_live + st.sink.observer_dropped,
                    "not shown live",
                ),
                (t.not_printed, "not printed"),
            ]),
        ]);
        row(&mut out, "Findings", &value);
    }

    let below_min = st.misconfigs_found.saturating_sub(st.sink.misconfigs);
    if t.misconfigs.total() > 0 || below_min > 0 {
        let mut value = format!(
            "{}  {}",
            t.misconfigs.total(),
            triage_parts(&t.misconfigs, color)
        )
        .trim_end()
        .to_owned();
        if below_min > 0 {
            let _ = write!(value, "  ({below_min} below min severity)");
        }
        row(&mut out, "Misconfigs", &value);
    }

    if local {
        let n = s.header.local_roots.len() as u64;
        row(&mut out, "Paths", &count(n, "local path", "local paths"));
    } else {
        let probed = if st.hosts_targeted > 0 {
            format!("{}/{} probed", st.hosts_probed, st.hosts_targeted)
        } else {
            String::new()
        };
        // An explicit HOST:/EXPORT is not probed for NFS, but its export counts as found.
        let no_nfs = s.outcome.kind() == SummaryOutcomeKind::Completed
            && st.hosts_probed > 0
            && st.hosts_with_nfs + st.hosts_skipped + st.exports_found == 0;
        let value = join([
            probed,
            parts([
                (st.hosts_with_nfs, "with NFS"),
                (st.hosts_with_exports, "with exports"),
                (st.hosts_failed, "failed"),
                (t.hosts_with_findings as u64, "with findings"),
            ]),
            if no_nfs {
                "no NFS servers found".to_owned()
            } else {
                String::new()
            },
        ]);
        if !value.is_empty() {
            row(&mut out, "Hosts", &value);
        }
        if no_nfs {
            let _ = writeln!(
                out,
                "{CONT}check the targets, the proxy if you use one, and ports 111 and 2049"
            );
        }
        let value = exports_value(st);
        if !value.is_empty() {
            row(&mut out, "Exports", &value);
        }
    }

    if mode.runs_walker() {
        let dirs = parts([
            (st.dirs_walked, "walked"),
            (st.dirs_denied, "denied"),
            (st.dirs_failed + st.dirs_vanished, "failed"),
            (st.dirs_discarded, "discarded"),
            (st.dirs_truncated, "incomplete"),
            (st.dirs_depth_truncated, "at depth limit"),
            (st.dirs_budget_skipped, "over budget"),
        ]);
        let cycles = match st.dirs_skipped_cycle {
            0 => String::new(),
            n => count(n, "cycle", "cycles"),
        };
        let dirs = join([dirs, cycles]);
        if !dirs.is_empty() {
            row(&mut out, "Dirs", &dirs);
        }
        files_rows(&mut out, st, mode);
    }

    let logged = parts([
        (
            st.errors_connection,
            if st.errors_connection == 1 {
                "connection error"
            } else {
                "connection errors"
            },
        ),
        (
            st.retries,
            if st.retries == 1 { "retry" } else { "retries" },
        ),
        (
            st.host_cooldowns,
            if st.host_cooldowns == 1 {
                "cooldown"
            } else {
                "cooldowns"
            },
        ),
        (
            st.panics + st.discovery_panics,
            if st.panics + st.discovery_panics == 1 {
                "panic"
            } else {
                "panics"
            },
        ),
    ]);
    let log_parts = parts([
        (
            s.logs.warnings,
            if s.logs.warnings == 1 {
                "warning"
            } else {
                "warnings"
            },
        ),
        (
            s.logs.errors,
            if s.logs.errors == 1 {
                "error"
            } else {
                "errors"
            },
        ),
    ]);
    let log_parts = if log_parts.is_empty() {
        log_parts
    } else {
        format!("{log_parts} logged")
    };
    let issues = join([logged, log_parts]);
    if !issues.is_empty() {
        row(&mut out, "Issues", &issues);
    }

    if st.sink.dropped > 0 {
        let mut line = String::new();
        let lost = count(st.sink.dropped, "finding", "findings");
        row(
            &mut line,
            "\u{26a0} Lost",
            &format!("{lost} not saved to the database"),
        );
        out.push_str(&paint(line.trim_end(), bold(AnsiColor::Red), color));
        out.push('\n');
    }

    if let Some((first, rest)) = s.phase_errors.split_first() {
        row(&mut out, "Phases", first);
        let shown = rest.iter().take(PHASES_SHOWN - 1);
        for e in shown {
            let _ = writeln!(out, "{CONT}{e}");
        }
        let hidden = s.phase_errors.len().saturating_sub(PHASES_SHOWN) as u64;
        let more = parts([(hidden, "more"), (s.secondary_errors as u64, "follow-on")]);
        if !more.is_empty() {
            let _ = writeln!(out, "{CONT}+ {more}");
        }
    }

    let raw_db = s.db_path.to_string_lossy();
    let db = escape(&raw_db).into_owned();
    if s.persisted {
        row(
            &mut out,
            "Output",
            &format!(
                "{db}   \u{2192} niffler serve --db {}",
                serve_db_arg(&raw_db)
            ),
        );
    } else {
        let mut line = String::new();
        row(
            &mut line,
            "Output",
            &format!("\u{2716} results were NOT saved to {db}; see the log messages"),
        );
        out.push_str(&paint(line.trim_end(), bold(AnsiColor::Red), color));
        out.push('\n');
    }

    if !t.top_hosts.is_empty() {
        let joined = join(t.top_hosts.iter().map(|(h, c)| format!("{h} ({c})")));
        row(&mut out, "Top hits", &joined);
    }

    out
}

/// Found, skipped and denied at mount come from discovery; walked, partial, covered and failed
/// from the walker, whose denied roots are among its failures.
fn exports_value(st: &StatsSnapshot) -> String {
    let sub = |n: u64, what: &str, inner: String| match (n, inner.is_empty()) {
        (0, _) => String::new(),
        (n, true) => format!("{n} {what}"),
        (n, false) => format!("{n} {what} ({inner})"),
    };
    let walker_denied = st.exports_denied.saturating_sub(st.exports_mount_denied);
    join([
        parts([
            (st.exports_found, "found"),
            (st.exports_skipped, "skipped"),
            (st.exports_mount_denied, "denied at mount"),
            (st.exports_queued, "queued"),
        ]),
        sub(
            st.exports_walked,
            "walked",
            parts([
                (st.exports_partial, "partial"),
                (st.exports_covered, "covered"),
            ]),
        ),
        sub(
            st.exports_failed,
            "failed",
            parts([(walker_denied, "denied")]),
        ),
    ])
}

/// Truncated, binary and UTF-16 are details of files that were read, never skips.
fn files_rows(out: &mut String, st: &StatsSnapshot, mode: OperatingMode) {
    let ends = parts([
        (st.files_discarded, "discarded"),
        (st.files_denied, "denied"),
        (
            st.files_failed + st.files_timed_out + st.files_vanished,
            "failed",
        ),
        (st.files_host_unavailable, "host unavailable"),
    ]);
    if !mode.runs_content_scan() {
        let value = join([format!("{} enumerated", st.files_discovered), ends]);
        row(out, "Files", &format!("{value}  [content not read]"));
        return;
    }
    let value = join([
        format!(
            "{} read of {} found",
            st.files_content_scanned, st.files_discovered
        ),
        parts([(st.files_name_only, "name-only")]),
        ends,
    ]);
    row(out, "Files", &value);
    let details = parts([
        (st.files_truncated, "truncated"),
        (st.files_binary, "binary"),
        (st.files_utf16, "UTF-16"),
    ]);
    if !details.is_empty() {
        let _ = writeln!(out, "{CONT}{details}");
    }
}

/// The warnings and errors a dashboard kept off the console, those `max` allows, for stderr
/// once the terminal is restored. Empty when there is nothing to list.
pub(crate) fn format_log_replay(
    a: &Alerts,
    totals: LogTotals,
    max: LevelFilter,
    color: bool,
) -> String {
    let allowed = |l: &&LogLine| l.level <= max;
    let head: Vec<&LogLine> = a.head.iter().filter(allowed).collect();
    let tail: Vec<&LogLine> = a.tail.iter().filter(allowed).collect();
    if head.is_empty() && tail.is_empty() {
        return String::new();
    }
    let plural = |n: u64, what: &str| format!("{n} {what}{}", if n == 1 { "" } else { "s" });
    let mut out = format!(
        "Warnings and errors during the scan ({}, {}):\n",
        plural(totals.warnings, "warning"),
        plural(totals.errors, "error")
    );
    for l in head {
        replay_row(&mut out, l, color);
    }
    if a.omitted > 0 {
        let _ = writeln!(
            out,
            "  \u{2026} {} more not shown (first 10 and last 20 are listed; --log-file keeps all of them)",
            a.omitted
        );
    }
    for l in tail {
        replay_row(&mut out, l, color);
    }
    out.push('\n');
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DigestSource {
    Store,
    /// What the dashboard feed still held (the database could not be read).
    Live,
}

/// The top findings after a dashboard run, one plain line each. Empty without rows.
pub(crate) fn format_digest(
    rows: &[FindingView],
    source: DigestSource,
    total: u64,
    db: &Path,
    color: bool,
) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let n = rows.len();
    let mut out = match source {
        DigestSource::Store => format!(
            "Top findings ({n} of {total}) \u{2014} all: niffler serve --db {}\n",
            serve_db_arg(&db.to_string_lossy())
        ),
        DigestSource::Live => format!("Top findings shown live ({n} of {total})\n"),
    };
    for v in rows {
        let _ = writeln!(out, "  {}", format_line(v, color));
    }
    out.push('\n');
    out
}

fn replay_row(out: &mut String, l: &LogLine, color: bool) {
    let (word, pad, style) = match l.level {
        Level::ERROR => ("ERROR", "", bold(AnsiColor::Red)),
        _ => (
            "WARN",
            " ",
            Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Yellow))),
        ),
    };
    let _ = writeln!(out, "  {}{pad} {}", paint(word, style, color), l.text);
}

/// The finding count is the tally the card shows.
pub(crate) fn format_heartbeat(
    st: &StatsSnapshot,
    tally: &TallySnapshot,
    elapsed: Duration,
    header: &ScanHeader,
) -> String {
    let mode = header.mode;
    let mut items = Vec::new();
    if header.local_roots.is_empty() {
        if st.hosts_targeted > 0 {
            items.push(format!("hosts {}/{}", st.hosts_probed, st.hosts_targeted));
        }
        let exports = if mode.runs_walker() {
            st.exports_walked
        } else {
            st.exports_found
        };
        items.push(format!("exports {exports}"));
    } else {
        items.push(format!("paths {}", header.local_roots.len()));
    }
    if mode.runs_walker() {
        items.push(format!("dirs {}", st.dirs_walked));
        if mode.runs_content_scan() {
            items.push(format!(
                "files {}/{}",
                st.files_content_scanned, st.files_discovered
            ));
            items.push(ByteSize::b(st.bytes_read).to_string());
        } else {
            items.push(format!("files {} found", st.files_discovered));
        }
        items.push(format!("findings {}", tally.findings.total()));
    }
    let misconfigs = tally.misconfigs.total();
    if misconfigs > 0 || mode == OperatingMode::Recon {
        items.push(format!("misconfigs {misconfigs}"));
    }
    if st.hosts_unavailable > 0 {
        items.push(format!("{} abandoned", st.hosts_unavailable));
    }
    format!("[{}] {}", fmt_clock(elapsed), items.join(" \u{b7} "))
}

#[cfg(test)]
mod tests;
