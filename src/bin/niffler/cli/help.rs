//! Styles, examples and the notes below the options, and the parts of `--help` that come from
//! code: value lists and numeric ranges.

use std::fmt::Write as _;
use std::ops::RangeInclusive;

use clap::builder::styling::{AnsiColor, Style, Styles};
use clap::builder::{PossibleValue, StyledStr};
use clap::{Arg, ArgAction, ValueEnum};
use niffler::config::limits;
use niffler::core::size::format_size;
use niffler::output::export::ExportFormat;

pub const GLOBAL: &str = "Global options";
pub const MAX_WIDTH: usize = 100;

const HEADING: Style = Style::new().bold();
const LITERAL: Style = AnsiColor::Cyan.on_default();

pub const STYLES: Styles = Styles::styled()
    .header(HEADING)
    .usage(HEADING)
    .literal(LITERAL)
    .placeholder(Style::new())
    .valid(LITERAL)
    .context(Style::new().dimmed())
    .context_value(Style::new().dimmed());

/// Rows of a block below the options: a literal and what it means.
type Rows = &'static [(&'static str, &'static str)];

pub const TOP_EXAMPLES: Rows = &[
    ("sudo niffler scan 10.0.0.0/24", "Scan a network"),
    ("niffler serve", "Review the results"),
    (
        "niffler export -f csv -o findings.csv",
        "Save them to a file",
    ),
    ("sudo niffler shell 10.0.0.5:/srv", "Look around one export"),
];

pub const SCAN_EXAMPLES: Rows = &[
    ("sudo niffler scan 10.0.0.0/24", "Scan a network"),
    ("sudo niffler scan 10.0.0.5:/srv/home", "Scan one export"),
    ("niffler scan -i /mnt/share", "Scan a local folder"),
    (
        "sudo niffler scan 10.0.0.0/24 -m enumerate",
        "Match names and metadata only",
    ),
    (
        "niffler scan -i . --plain --fail-on red",
        "Fail a CI job on red or black",
    ),
];

pub const SERVE_EXAMPLES: Rows = &[
    ("niffler serve", "Review niffler.db"),
    (
        "niffler serve -d client.db --port 9000",
        "Another database and port",
    ),
    (
        "niffler serve --read-only",
        "Look without changing anything",
    ),
];

pub const EXPORT_EXAMPLES: Rows = &[
    (
        "niffler export -f csv -o findings.csv",
        "All findings, as a CSV file",
    ),
    (
        "niffler export -f markdown -b red --scan latest",
        "Red and black, latest scan",
    ),
    (
        "niffler export -f json --table misconfigs",
        "Misconfigured exports",
    ),
];

pub const SHELL_EXAMPLES: Rows = &[
    (
        "sudo niffler shell 10.0.0.5:/srv",
        "Open a server and mount an export",
    ),
    (
        "sudo niffler shell 10.0.0.5 -c exports",
        "Run one command and exit",
    ),
    ("niffler shell -c help", "List the shell commands"),
];

pub const COMPLETIONS_EXAMPLES: &[&str] = &[
    "niffler completions bash > ~/.local/share/bash-completion/completions/niffler",
    "niffler completions zsh > ~/.zfunc/_niffler",
    "niffler completions fish > ~/.config/fish/completions/niffler.fish",
];

pub const MAN_EXAMPLES: Rows = &[
    ("niffler man man1", "Write the pages to ./man1"),
    (
        "niffler man /usr/local/share/man/man1",
        "Install them, as root",
    ),
];

const COLOR: Rows = &[
    ("NO_COLOR", "Set it to turn color off"),
    (
        "CLICOLOR_FORCE",
        "1 forces color, even with NO_COLOR or in a file",
    ),
];
const RUST_LOG: Rows = &[(
    "RUST_LOG",
    "Log filter such as niffler=debug; replaces -v and -q",
)];

/// Text below the options, in the colors of the rest of the help.
struct Notes(String);

impl Notes {
    fn new() -> Self {
        Self(String::new())
    }

    fn heading(&mut self, title: &str) {
        if !self.0.is_empty() {
            self.0.push_str("\n\n");
        }
        let _ = write!(self.0, "{HEADING}{title}:{HEADING:#}");
    }

    fn rows(mut self, title: &str, rows: &[Rows]) -> Self {
        self.heading(title);
        let width = rows
            .iter()
            .flat_map(|r| r.iter())
            .map(|(left, _)| left.len())
            .max()
            .unwrap_or(0);
        for (left, right) in rows.iter().flat_map(|r| r.iter()) {
            let _ = write!(self.0, "\n  {LITERAL}{left:width$}{LITERAL:#}  {right}");
        }
        self
    }

    fn lines(mut self, title: &str, lines: &[&str]) -> Self {
        self.heading(title);
        for line in lines {
            let _ = write!(self.0, "\n  {line}");
        }
        self
    }

    fn end(mut self, text: &str) -> StyledStr {
        if !text.is_empty() {
            let _ = write!(self.0, "\n\n{text}");
        }
        self.0.into()
    }
}

pub fn top() -> StyledStr {
    Notes::new().rows("Examples", &[TOP_EXAMPLES]).end(
        "Results are stored in niffler.db in the current directory.\n\
         Only scan systems you are authorized to test.",
    )
}

pub const SCAN_USAGE: &str = "niffler scan [OPTIONS] <TARGET>...
       niffler scan [OPTIONS] --target-file <FILE>
       niffler scan [OPTIONS] --local-path <PATH>...";

pub fn scan_short() -> StyledStr {
    Notes::new()
        .rows("Examples", &[SCAN_EXAMPLES])
        .end("Tuning options (timeouts, concurrency, limits, retries): niffler scan --help")
}

pub fn scan_long() -> StyledStr {
    Notes::new()
        .rows("Examples", &[SCAN_EXAMPLES])
        .lines(
            "Partial exports",
            &[
                "An export is marked partial when a limit is reached, or when some of its",
                "directories cannot be read in full. This does not change the exit code.",
            ],
        )
        .rows(
            "Log messages",
            &[&[
                ("-v, -vv", "Add debug messages, then trace messages"),
                (
                    "-q",
                    "Only warnings and errors, and no progress line with --plain",
                ),
                (
                    "-qq, -qqq",
                    "Only errors, then no messages from Niffler itself",
                ),
            ]],
        )
        .rows("Environment", &[RUST_LOG, COLOR])
        .rows(
            "Exit codes",
            &[&[
                (
                    "0",
                    "The scan completed, even if a local path could not be read",
                ),
                (
                    "1",
                    "The scan failed, or no export it tried to walk could be read",
                ),
                (
                    "2",
                    "Wrong options, targets or configuration, or not a Niffler database",
                ),
                ("3", "--fail-on found something"),
                ("130", "The scan was interrupted"),
            ]],
        )
        .end("")
}

pub fn serve() -> StyledStr {
    Notes::new()
        .rows("Examples", &[SERVE_EXAMPLES])
        .rows("Environment", &[RUST_LOG, COLOR])
        .rows(
            "Exit codes",
            &[&[
                ("0", "Stopped with Ctrl-C or SIGTERM"),
                ("1", "Failed, for example because the port is taken"),
                ("2", "Wrong options, or not a Niffler database"),
                ("130", "Stopped at once by a second Ctrl-C"),
            ]],
        )
        .end("")
}

pub fn export() -> StyledStr {
    let formats: Vec<(String, String)> = ExportFormat::value_variants()
        .iter()
        .filter_map(ValueEnum::to_possible_value)
        .map(|v| (v.get_name().to_owned(), value_help(&v)))
        .collect();
    let mut notes = Notes::new().rows("Examples", &[EXPORT_EXAMPLES]);
    notes.heading("Formats");
    let _ = write!(notes.0, "\n{}", value_rows(&formats));
    notes
        .lines(
            "Notes",
            &[
                "Severities include changes made in niffler serve.",
                "latest is the newest scan that has ended, or a running one if none has.",
                "Recon scans and shell sessions count only if there is no other.",
                "--table misconfigs leaves out checks that found nothing.",
            ],
        )
        .rows("Environment", &[RUST_LOG, COLOR])
        .rows(
            "Exit codes",
            &[&[
                ("0", "Exported, also when nothing matched"),
                ("1", "Failed, for example because the disk is full"),
                (
                    "2",
                    "Wrong options, not a Niffler database, or the output file cannot be opened",
                ),
            ]],
        )
        .end("")
}

pub fn completions() -> StyledStr {
    Notes::new()
        .lines("Examples", COMPLETIONS_EXAMPLES)
        .end("zsh needs this line in ~/.zshrc before compinit: fpath=(~/.zfunc $fpath)")
}

pub fn man() -> StyledStr {
    Notes::new().rows("Examples", &[MAN_EXAMPLES]).end("")
}

pub fn shell_short() -> StyledStr {
    Notes::new()
        .rows("Examples", &[SHELL_EXAMPLES])
        .end("Tuning options (timeouts, limits): niffler shell --help")
}

pub fn shell_long() -> StyledStr {
    Notes::new()
        .rows("Examples", &[SHELL_EXAMPLES])
        .rows("Environment", &[RUST_LOG, COLOR])
        .rows(
            "Exit codes",
            &[&[
                ("0", "Every command succeeded, or you left the prompt"),
                (
                    "1",
                    "A script command, or opening TARGET for a script, failed",
                ),
                ("2", "Wrong options, rules, configuration or script syntax"),
                ("130", "Interrupted"),
            ]],
        )
        .end("")
}

/// Replaces clap's `-h`, to put it under [`GLOBAL`].
pub fn help_arg() -> Arg {
    Arg::new("help")
        .short('h')
        .long("help")
        .action(ArgAction::Help)
        .global(true)
        .help_heading(GLOBAL)
        .help("Show help")
}

pub fn version_arg() -> Arg {
    Arg::new("version")
        .short('V')
        .long("version")
        .action(ArgAction::Version)
        .help_heading(GLOBAL)
        .help("Show the version")
}

/// Completes the `--help` text of one argument: what each value means, unless clap lists the
/// values itself, and the range of a number.
pub fn details(arg: Arg) -> Arg {
    let Some(text) = arg.get_long_help().or_else(|| arg.get_help()) else {
        return arg;
    };
    let mut long = text.to_string();
    if let Some(range) = range(arg.get_id().as_str()) {
        let shown = |n| match arg.get_value_names() {
            Some([name]) if name == "BYTES" => format_size(n),
            _ => n.to_string(),
        };
        let stop = if long.ends_with('.') { "" } else { "." };
        let (min, max) = (shown(*range.start()), shown(*range.end()));
        let _ = write!(long, "{stop} Takes {min} to {max}.");
    } else if arg.is_hide_possible_values_set() {
        let values: Vec<(String, String)> = arg
            .get_possible_values()
            .iter()
            .map(|v| (v.get_name().to_owned(), value_help(v)))
            .collect();
        if values.iter().all(|(_, help)| help.is_empty()) {
            return arg;
        }
        let _ = write!(long, "\n\n{}", value_rows(&values));
    } else {
        return arg;
    }
    arg.long_help(long)
}

fn value_help(v: &PossibleValue) -> String {
    v.get_help().map(ToString::to_string).unwrap_or_default()
}

fn value_rows(values: &[(String, String)]) -> String {
    let width = values.iter().map(|(n, _)| n.len()).max().unwrap_or(0);
    values
        .iter()
        .map(|(name, help)| format!("  {LITERAL}{name:width$}{LITERAL:#}  {help}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The limits the parser of each numeric argument applies.
fn range(id: &str) -> Option<RangeInclusive<u64>> {
    Some(match id {
        "connect_timeout" => limits::CONNECT_TIMEOUT_SECS,
        "rpc_timeout" => limits::RPC_TIMEOUT_SECS,
        "dir_timeout" => limits::DIR_TIMEOUT_SECS,
        "max_dir_entries" => limits::MAX_DIR_ENTRIES,
        "max_reply_bytes" => limits::MAX_REPLY_BYTES,
        "max_connections_per_host" => limits::MAX_CONNECTIONS_PER_HOST,
        "max_uid_attempts" => limits::MAX_UID_ATTEMPTS,
        "discovery_tasks" => limits::DISCOVERY_TASKS,
        "discovery_timeout" => limits::DISCOVERY_TIMEOUT_SECS,
        "max_targets" => limits::MAX_TARGETS,
        "probe_concurrency" => limits::PROBE_CONCURRENCY,
        "probe_timeout" => limits::PROBE_TIMEOUT_MS,
        "walker_tasks" => limits::WALKER_TASKS,
        "max_depth" => limits::MAX_DEPTH,
        "parallel_dirs" => limits::PARALLEL_DIRS,
        "walk_retries" | "scan_retries" => limits::RETRIES,
        "walk_retry_delay" | "scan_retry_delay" => limits::RETRY_DELAY_MS,
        "max_dirs_per_export" => limits::MAX_DIRS_PER_EXPORT,
        "max_files_per_export" => limits::MAX_FILES_PER_EXPORT,
        "max_queued_dirs" => limits::MAX_QUEUED_DIRS,
        "max_export_time" => limits::MAX_EXPORT_SECS,
        "scanner_tasks" => limits::SCANNER_TASKS,
        "max_scan_size" => limits::MAX_SCAN_SIZE,
        "read_chunk_size" => limits::READ_CHUNK_SIZE,
        "task_timeout" => limits::TASK_TIMEOUT_SECS,
        "health_min_samples" => limits::HEALTH_MIN_SAMPLES,
        "health_cooldown" => limits::COOLDOWN_SECS,
        "health_max_down" => limits::MAX_DOWN_SECS,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use clap::{ArgMatches, CommandFactory};

    use super::*;
    use crate::cli::{Cli, parse_from};

    fn matches(args: &str) -> Result<ArgMatches, clap::Error> {
        let argv = args.split_whitespace().map(Into::into);
        parse_from(argv).map(|(_, m)| m)
    }

    #[test]
    fn every_example_in_the_help_parses() {
        for (command, _) in [
            TOP_EXAMPLES,
            SCAN_EXAMPLES,
            SERVE_EXAMPLES,
            EXPORT_EXAMPLES,
            SHELL_EXAMPLES,
            MAN_EXAMPLES,
        ]
        .into_iter()
        .flatten()
        .copied()
        .chain(COMPLETIONS_EXAMPLES.iter().map(|c| (*c, "")))
        {
            let args = command.trim_start_matches("sudo ");
            let args = args.split(" > ").next().unwrap();
            assert!(args.starts_with("niffler "), "{command}");
            if let Err(e) = matches(args) {
                panic!("{command}: {e}");
            }
        }
    }

    #[test]
    fn no_row_or_note_is_wrapped_in_an_80_column_terminal() {
        let mut cmd = Cli::command();
        cmd.build();
        for sub in cmd.get_subcommands() {
            let notes = [sub.get_after_help(), sub.get_after_long_help()];
            let details = sub
                .get_arguments()
                .filter(|a| a.is_hide_possible_values_set())
                .filter_map(|a| Some((10, a.get_long_help()?.to_string())));
            let notes = notes.into_iter().flatten().map(|n| (0, n.to_string()));
            for (indent, text) in notes.chain(details) {
                // The value lists of an option are its only indented lines.
                for line in text.lines().filter(|l| indent == 0 || l.starts_with(' ')) {
                    let width = indent + line.chars().count();
                    assert!(width <= 80, "{}: {width} columns: {line}", sub.get_name());
                }
            }
        }
    }

    #[test]
    fn the_range_shown_for_a_number_is_the_one_its_parser_accepts() {
        let mut cmd = Cli::command();
        cmd.build();
        for sub in ["scan", "shell"] {
            for arg in cmd.find_subcommand(sub).unwrap().get_arguments() {
                let id = arg.get_id().as_str();
                let number = arg
                    .get_value_names()
                    .is_some_and(|names| ["N", "SECS", "MS", "BYTES"].contains(&names[0].as_str()));
                assert_eq!(range(id).is_some(), number, "{sub} {id}");
                let Some(range) = range(id) else { continue };
                let flag = arg.get_long().unwrap();
                let help = arg.get_long_help().unwrap().to_string();
                let shown = help.rsplit_once("Takes ").and_then(|(_, r)| {
                    let (min, max) = r.trim_end_matches('.').split_once(" to ")?;
                    let size = |s| niffler::core::size::parse_size(s).ok();
                    Some(size(min)?..=size(max)?)
                });
                assert_eq!(shown.as_ref(), Some(&range), "{sub} --{flag}: {help}");
                let accepts = |n: u64| matches(&format!("niffler {sub} --{flag} {n}")).is_ok();
                let (min, max) = (*range.start(), *range.end());
                assert!(accepts(min) && accepts(max), "{sub} --{flag} {range:?}");
                assert!(!accepts(max + 1), "{sub} --{flag} {range:?}");
                assert!(min == 0 || !accepts(min - 1), "{sub} --{flag} {range:?}");
            }
        }
    }
}
