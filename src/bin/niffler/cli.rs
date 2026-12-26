pub mod help;
mod removed;

use std::ffi::OsString;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::LazyLock;

use clap::builder::{PossibleValuesParser, RangedU64ValueParser, TypedValueParser};
use clap::{
    ArgAction, ArgMatches, Args, Command, CommandFactory, FromArgMatches, Parser, Subcommand,
};

use niffler::config::{
    DisplayMode, ListSource, NfsVersionPref, OperatingMode, PrivilegedPort, ProxyConfig, defaults,
    limits,
};
use niffler::core::Triage;
use niffler::core::size::{format_size, parse_size};
use niffler::nfs::options::valid_client_name;
use niffler::output::export::{ExportFormat, ExportTable};
use niffler::store::ScanSelector;
use tracing::Level;

/// `Cli::command()` with our words for the `help` subcommand, which clap adds only while building.
pub fn command() -> Command {
    built(Cli::command()).mut_subcommand("help", |c| c.about("Show help for a command"))
}

/// The command line for man pages, where `help` has none.
pub fn command_without_help() -> Command {
    built(Cli::command().disable_help_subcommand(true))
}

/// Hides the logging options where nothing is logged.
fn built(mut cmd: Command) -> Command {
    cmd.build();
    for name in ["completions", "man"] {
        cmd = cmd.mut_subcommand(name, |c| {
            c.mut_args(|a| {
                let logs = matches!(a.get_id().as_str(), "verbose" | "quiet" | "log_file");
                a.hide(logs)
            })
        });
    }
    cmd
}

/// Parses a command line, program name included, and explains spellings that no longer work.
pub fn parse_from(argv: impl Iterator<Item = OsString>) -> Result<(Cli, ArgMatches), clap::Error> {
    let argv: Vec<OsString> = argv.collect();
    let text: Vec<String> = argv
        .iter()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let mut cmd = command();
    removed::refuse_level(&mut cmd, &text)?;
    let matches = cmd
        .try_get_matches_from(argv)
        .map_err(|e| removed::explain(e, &text))?;
    Ok((Cli::from_arg_matches(&matches)?, matches))
}

#[derive(Parser)]
#[command(
    name = "niffler",
    about = "Find credentials, keys and other secrets on NFS servers.",
    version,
    long_version = long_version(),
    styles = help::STYLES,
    max_term_width = help::MAX_WIDTH,
    disable_help_flag = true,
    disable_version_flag = true,
    arg = help::help_arg(),
    arg = help::version_arg(),
    after_help = help::top()
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: NifflerCommand,

    #[command(flatten)]
    pub global: GlobalArgs,
}

#[derive(Args, Debug)]
#[command(next_help_heading = help::GLOBAL)]
pub struct GlobalArgs {
    /// Show more log messages (repeat for more)
    #[arg(short, long, action = ArgAction::Count, global = true)]
    pub verbose: u8,

    /// Show fewer log messages (repeat for fewer)
    #[arg(short, long, action = ArgAction::Count, global = true)]
    pub quiet: u8,

    /// Also append log messages to FILE
    #[arg(long, value_name = "FILE", global = true)]
    pub log_file: Option<PathBuf>,
}

impl GlobalArgs {
    pub fn quiet(&self) -> bool {
        self.quiet > 0
    }
}

pub fn long_version() -> &'static str {
    static LONG: LazyLock<String> = LazyLock::new(|| {
        format!(
            "{}\ncommit: {}\n{}",
            env!("CARGO_PKG_VERSION"),
            env!("NIFFLER_GIT_SHA"),
            niffler::nfs::backend_info()
        )
    });
    &LONG
}

#[derive(Subcommand, Debug)]
pub enum NifflerCommand {
    /// Scan NFS servers or local folders for secrets
    Scan(Box<ScanArgs>),
    /// Review findings in your browser
    Serve(ServeArgs),
    /// Write findings to JSON, CSV, TSV or Markdown
    Export(ExportArgs),
    /// Browse an NFS server interactively
    Shell(Box<ShellArgs>),
    #[command(flatten)]
    Docs(DocsCommand),
}

/// Commands that only write text about the others.
#[derive(Subcommand, Debug)]
pub enum DocsCommand {
    /// Print a completion script for your shell
    #[command(after_help = help::completions())]
    Completions {
        /// bash, elvish, fish, powershell or zsh
        #[arg(value_name = "SHELL", value_enum, hide_possible_values = true)]
        shell: clap_complete::Shell,
    },
    /// Write the man pages to a folder
    #[command(after_help = help::man())]
    Man {
        /// Folder to write to, created if needed; replaces pages already in it
        #[arg(value_name = "DIR")]
        dir: PathBuf,
    },
}

#[derive(Args, Debug)]
#[command(after_help = help::serve())]
pub struct ServeArgs {
    /// Database to review, written by niffler scan
    #[arg(
        short,
        long,
        value_name = "FILE",
        default_value = defaults::DB_FILE,
        help_heading = "Database"
    )]
    pub db: PathBuf,

    /// Turn off stars, review marks, notes and severity changes
    #[arg(long, help_heading = "Database")]
    pub read_only: bool,

    /// Address to listen on; anything but loopback needs --allow-remote
    #[arg(
        long,
        value_name = "IP",
        default_value_t = defaults::SERVE_BIND,
        help_heading = "Listening"
    )]
    pub bind: IpAddr,

    /// Port to listen on; 0 picks a free one
    #[arg(
        long,
        value_name = "PORT",
        default_value_t = defaults::SERVE_PORT,
        help_heading = "Listening"
    )]
    pub port: u16,

    /// Allow a --bind address that other machines can reach. Traffic, token included, is plain
    /// HTTP; an SSH tunnel is safer
    #[arg(long, help_heading = "Listening")]
    pub allow_remote: bool,

    /// Also accept requests for this host name (repeatable); addresses and localhost always work
    #[arg(long = "allow-host", value_name = "NAME", help_heading = "Listening")]
    pub allow_host: Vec<String>,

    /// Access token to use instead of a random one: 32 to 256 letters, digits or . _ ~ -. Other
    /// local users can see it on the command line, but not in the variable
    #[arg(
        long,
        value_name = "TOKEN",
        env = "NIFFLER_TOKEN",
        hide_env_values = true,
        help_heading = "Access"
    )]
    pub token: Option<String>,

    /// Serve without an access token; not with --allow-remote, --token or NIFFLER_TOKEN
    #[arg(long, help_heading = "Access")]
    pub no_auth: bool,
}

#[derive(Args, Debug)]
#[command(after_help = help::export())]
pub struct ExportArgs {
    /// Database to read, written by niffler scan
    #[arg(
        short,
        long,
        value_name = "FILE",
        default_value = defaults::DB_FILE,
        help_heading = "Selection"
    )]
    pub db: PathBuf,

    /// all, latest or a scan ID
    #[arg(
        long,
        value_name = "SCAN",
        default_value = "all",
        help_heading = "Selection"
    )]
    pub scan: ScanSelector,

    /// findings or misconfigs
    #[arg(
        long,
        value_name = "TABLE",
        value_enum,
        default_value_t = ExportTable::Findings,
        hide_possible_values = true,
        help_heading = "Selection"
    )]
    pub table: ExportTable,

    /// Lowest severity to export: green, yellow, red or black
    #[arg(
        short = 'b',
        long,
        value_name = "LEVEL",
        ignore_case = true,
        value_parser = triage_parser(),
        hide_possible_values = true,
        help_heading = "Selection"
    )]
    pub min_severity: Option<Triage>,

    /// Only this host, written exactly as in the results
    #[arg(long, value_name = "HOST", help_heading = "Selection")]
    pub host: Option<String>,

    /// Only findings of this rule, by its exact name
    #[arg(long, value_name = "RULE", help_heading = "Selection")]
    pub rule: Option<String>,

    /// json, jsonl, csv, tsv or markdown
    #[arg(
        short = 'f',
        long,
        value_name = "FORMAT",
        value_enum,
        hide_possible_values = true,
        help_heading = "Output"
    )]
    pub format: ExportFormat,

    /// Write to FILE instead of stdout, replacing an existing file
    #[arg(short, long, value_name = "FILE", help_heading = "Output")]
    pub output: Option<PathBuf>,

    /// Write CSV cells exactly as stored; a spreadsheet may run them as formulas
    #[arg(long, help_heading = "Output")]
    pub raw: bool,
}

impl NifflerCommand {
    /// The level `-v`/`-q` count from: scan and serve narrate at INFO; the shell and export
    /// keep stderr quiet for the prompt and the exported data.
    pub fn base_level(&self) -> Level {
        match self {
            Self::Scan(_) | Self::Serve(_) => Level::INFO,
            Self::Shell(_) | Self::Export(_) | Self::Docs(_) => Level::WARN,
        }
    }

    pub fn timestamps(&self) -> bool {
        matches!(self, Self::Scan(_) | Self::Serve(_))
    }
}

#[derive(Args, Debug)]
#[command(next_help_heading = "Identity and connection")]
pub struct AuthArgs {
    /// UID to present to the server
    #[arg(long, value_name = "UID", default_value_t = defaults::UID)]
    pub uid: u32,

    /// GID to present to the server
    #[arg(long, value_name = "GID", default_value_t = defaults::GID)]
    pub gid: u32,
}

#[derive(Args, Debug)]
#[command(next_help_heading = "Identity and connection")]
pub struct NfsArgs {
    /// auto, 3 or 4
    ///
    /// With auto, the shell tries NFSv4 when an export is refused over NFSv3; a scan does not.
    #[arg(
        long,
        value_name = "VER",
        value_enum,
        default_value_t = NfsVersionPref::Auto,
        hide_possible_values = true
    )]
    pub nfs_version: NfsVersionPref,

    /// Send all NFS traffic through a SOCKS5 proxy
    ///
    /// socks5://HOST:PORT looks up server names on this machine. socks5h://HOST:PORT and a plain
    /// HOST:PORT leave that to the proxy. User names and passwords are not supported.
    #[arg(long, value_name = "URL")]
    pub proxy: Option<ProxyConfig>,

    /// Connect from a port below 1024: auto, always or never
    #[arg(
        long,
        value_name = "WHEN",
        value_enum,
        default_value_t = PrivilegedPort::Auto,
        hide_possible_values = true,
        hide_short_help = true
    )]
    pub privileged_port: PrivilegedPort,

    /// Seconds to wait for each TCP connection
    ///
    /// Includes the name lookup and the proxy. Mounting an export can take several connections.
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = defaults::CONNECT_TIMEOUT_SECS,
        value_parser = ranged::<u64>(limits::CONNECT_TIMEOUT_SECS),
        hide_short_help = true
    )]
    pub connect_timeout: u64,

    /// Seconds to wait for each server reply
    ///
    /// One NFSv4 operation can need several replies.
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = defaults::RPC_TIMEOUT_SECS,
        value_parser = ranged::<u64>(limits::RPC_TIMEOUT_SECS),
        hide_short_help = true
    )]
    pub rpc_timeout: u64,

    /// Seconds to list one directory
    ///
    /// Over NFSv3 the entries read until then are kept. Over NFSv4 the listing fails.
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = defaults::DIR_TIMEOUT_SECS,
        value_parser = ranged::<u64>(limits::DIR_TIMEOUT_SECS),
        hide_short_help = true
    )]
    pub dir_timeout: u64,

    /// Entries to read per directory; the rest are skipped
    ///
    /// Over NFSv4 a listing may also use at most 256 bytes of replies per entry, between 1M and
    /// 32M in total. A larger one fails.
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::MAX_DIR_ENTRIES,
        value_parser = ranged::<usize>(limits::MAX_DIR_ENTRIES),
        hide_short_help = true
    )]
    pub max_dir_entries: usize,

    /// Largest server reply to accept
    ///
    /// Protects memory from a hostile server. A read request is always at least 4k smaller. An
    /// NFSv4 operation that needs several replies may use this much for each.
    #[arg(
        long,
        value_name = "BYTES",
        default_value = "4M",
        value_parser = sized::<u32>(limits::MAX_REPLY_BYTES),
        hide_short_help = true
    )]
    pub max_reply_bytes: u32,

    /// Client host name to send to the server
    ///
    /// 1 to 64 letters, digits, dots, underscores or hyphens. The server may log it.
    #[arg(
        long,
        value_name = "NAME",
        default_value = defaults::CLIENT_NAME,
        value_parser = client_name,
        hide_short_help = true
    )]
    pub client_name: String,
}

fn client_name(s: &str) -> Result<String, String> {
    if valid_client_name(s) {
        Ok(s.to_owned())
    } else {
        Err("must be 1-64 characters of [A-Za-z0-9._-]".to_owned())
    }
}

#[derive(Args, Debug)]
#[command(
    override_usage = help::SCAN_USAGE,
    after_help = help::scan_short(),
    after_long_help = help::scan_long(),
    mut_args = help::details
)]
pub struct ScanArgs {
    /// Address, host name, CIDR, range or HOST:/EXPORT
    ///
    /// For example 10.0.0.5, nfs01.corp, 10.0.0.0/24, 10.0.0.1-50, [2001:db8::5] or
    /// nfs01:/srv/home. An export named this way is scanned even if the server does not list it,
    /// unless a rule skips its path, as the built-in rules do for /usr/share and .snapshot.
    ///
    /// Put targets before options that take several values, such as -x, or use -t.
    #[arg(value_name = "TARGET", display_order = 0, help_heading = "Targets")]
    pub targets: Vec<String>,

    /// Same as TARGET, for use after options that take several values
    #[arg(
        short = 't',
        long = "target",
        value_name = "TARGET",
        num_args = 1..,
        display_order = 1,
        hide_short_help = true,
        help_heading = "Targets"
    )]
    pub target_flag: Vec<String>,

    /// Read targets from FILE, one per line (- for stdin)
    ///
    /// # starts a comment. A file without any target is an error. TARGET can be given as well.
    /// Only one list can come from stdin.
    #[arg(short = 'T', long, value_name = "FILE", help_heading = "Targets")]
    pub target_file: Option<ListSource>,

    /// Never scan these hosts
    ///
    /// Takes addresses, host names, CIDRs and ranges, but not single exports. Exclusions always
    /// win. A host name also excludes the addresses it resolves to, and the scan stops if it does
    /// not resolve. With --proxy, names are only compared with the names of targets.
    #[arg(short = 'x', long, value_name = "HOST", num_args = 1.., help_heading = "Targets")]
    pub exclude: Option<Vec<String>>,

    /// Read hosts to exclude from FILE (- for stdin)
    ///
    /// One per line; # starts a comment. A file that names no host is an error. Can be given more
    /// than once.
    #[arg(
        short = 'X',
        long,
        value_name = "FILE",
        action = ArgAction::Append,
        help_heading = "Targets"
    )]
    pub exclude_file: Vec<ListSource>,

    /// Scan local files or folders instead of NFS
    ///
    /// Reads them as the current user. Cannot be combined with targets or with --mode recon. NFS
    /// options have no effect, and of the tuning options only --max-depth, --max-files-per-export,
    /// --scanner-tasks and --max-scan-size apply.
    #[arg(
        short = 'i',
        long,
        value_name = "PATH",
        num_args = 1..,
        conflicts_with_all = ["targets", "target_flag", "target_file"],
        help_heading = "Targets"
    )]
    pub local_path: Option<Vec<PathBuf>>,

    /// recon, enumerate or scan
    #[arg(
        short = 'm',
        long,
        value_name = "MODE",
        value_enum,
        default_value_t = OperatingMode::Scan,
        hide_possible_values = true,
        help_heading = "What to look for"
    )]
    pub mode: OperatingMode,

    /// Lowest severity to report
    ///
    /// green, yellow, red or black. Findings below it are not recorded. Misconfigurations below it
    /// are recorded but not shown.
    #[arg(
        short = 'b',
        long,
        value_name = "LEVEL",
        default_value = "green",
        ignore_case = true,
        value_parser = triage_parser(),
        hide_possible_values = true,
        help_heading = "What to look for"
    )]
    pub min_severity: Triage,

    /// Use the rules in DIR instead of the built-in ones
    ///
    /// Reads every .toml file in DIR and its subfolders.
    #[arg(
        short = 'r',
        long,
        value_name = "DIR",
        help_heading = "What to look for"
    )]
    pub rules_dir: Option<PathBuf>,

    /// Add the rules in DIR
    ///
    /// Adds them to the built-in rules, or to those of --rules-dir. A rule with the name of an
    /// existing one replaces it.
    #[arg(
        short = 'R',
        long,
        value_name = "DIR",
        help_heading = "What to look for"
    )]
    pub extra_rules: Option<PathBuf>,

    /// Database to record into
    ///
    /// Created if it does not exist. New results are added to an existing one.
    #[arg(
        short,
        long,
        value_name = "FILE",
        default_value = defaults::DB_FILE,
        help_heading = "Output"
    )]
    pub db: PathBuf,

    /// auto, tui (the dashboard) or plain (lines)
    #[arg(
        long,
        value_name = "MODE",
        value_enum,
        default_value_t = DisplayMode::Auto,
        conflicts_with = "plain",
        hide_possible_values = true,
        hide_short_help = true,
        help_heading = "Output"
    )]
    pub display: DisplayMode,

    /// Print lines instead of the dashboard
    ///
    /// Same as --display plain.
    #[arg(long, help_heading = "Output")]
    pub plain: bool,

    /// Close the dashboard as soon as the scan ends
    ///
    /// Without this option a completed scan stays on screen until you press q, Enter, Esc or
    /// Ctrl-C, or press no key for 10 minutes. --linger overrides a config file.
    #[arg(
        long,
        overrides_with = "linger",
        hide_short_help = true,
        help_heading = "Output"
    )]
    pub no_linger: bool,

    /// Keep the dashboard open after a completed scan
    #[arg(
        long,
        overrides_with = "no_linger",
        hide = true,
        help_heading = "Output"
    )]
    pub linger: bool,

    /// Exit 3 if a finding at LEVEL or higher is recorded
    ///
    /// green, yellow, red or black; none cancels a level set in a config file. Counts the findings
    /// of this scan at their current severity, which niffler serve can change. Misconfigurations
    /// do not count. A scan that fails or is interrupted keeps its own exit code.
    #[arg(
        long,
        value_name = "LEVEL",
        ignore_case = true,
        value_parser = fail_on_parser(),
        hide_possible_values = true,
        help_heading = "Output"
    )]
    pub fail_on: Option<FailOnArg>,

    #[command(flatten)]
    pub auth: AuthArgs,

    /// Walk and read only as --uid and --gid
    ///
    /// Without this option a denied file or directory is tried again as its owner, then as other
    /// UIDs seen in the top directory of the export. Even with it, discovery may list the root of an export as its owner,
    /// and the check for no_root_squash uses uid 0 and nobody. --uid-cycle overrides a config file.
    #[arg(
        long,
        overrides_with = "uid_cycle",
        hide_short_help = true,
        help_heading = "Identity and connection"
    )]
    pub no_uid_cycle: bool,

    /// Try other UIDs when access is denied
    #[arg(
        long,
        overrides_with = "no_uid_cycle",
        hide = true,
        help_heading = "Identity and connection"
    )]
    pub uid_cycle: bool,

    /// Identities to try per file or directory
    ///
    /// Counts --uid and the owner. No effect with --no-uid-cycle.
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::MAX_UID_ATTEMPTS,
        value_parser = ranged::<usize>(limits::MAX_UID_ATTEMPTS),
        hide_short_help = true,
        help_heading = "Identity and connection"
    )]
    pub max_uid_attempts: usize,

    #[command(flatten)]
    pub nfs: NfsArgs,

    /// NFS connections per host, shared by walking and reading
    ///
    /// The open-file limit (ulimit -n) also caps the connections of the whole scan, and with
    /// source ports below 1024 there are never more than 340.
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::MAX_CONNECTIONS_PER_HOST,
        value_parser = ranged::<usize>(limits::MAX_CONNECTIONS_PER_HOST),
        hide_short_help = true,
        help_heading = "Identity and connection"
    )]
    pub max_connections_per_host: usize,

    /// Refuse targets that expand to more than N addresses
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::MAX_TARGETS,
        value_parser = ranged::<u64>(limits::MAX_TARGETS),
        hide_short_help = true,
        help_heading = "Discovery"
    )]
    pub max_targets: u64,

    /// Addresses to probe for NFS at once, on ports 111 and 2049
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::PROBE_CONCURRENCY,
        value_parser = ranged::<usize>(limits::PROBE_CONCURRENCY),
        hide_short_help = true,
        help_heading = "Discovery"
    )]
    pub probe_concurrency: usize,

    /// Milliseconds to wait for each TCP connection while probing
    ///
    /// Also applies when fetching the export list. Never longer than --connect-timeout.
    #[arg(
        long,
        value_name = "MS",
        default_value_t = defaults::PROBE_TIMEOUT_MS,
        value_parser = ranged::<u64>(limits::PROBE_TIMEOUT_MS),
        hide_short_help = true,
        help_heading = "Discovery"
    )]
    pub probe_timeout: u64,

    /// NFS servers to list and check at once
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::DISCOVERY_TASKS,
        value_parser = ranged::<usize>(limits::DISCOVERY_TASKS),
        hide_short_help = true,
        help_heading = "Discovery"
    )]
    pub discovery_tasks: usize,

    /// Seconds for each name lookup, portmapper query or export list
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = defaults::DISCOVERY_TIMEOUT_SECS,
        value_parser = ranged::<u64>(limits::DISCOVERY_TIMEOUT_SECS),
        hide_short_help = true,
        help_heading = "Discovery"
    )]
    pub discovery_timeout: u64,

    /// Scan named targets with --proxy even if an excluded address could be among them
    ///
    /// With --proxy, target names are not compared with excluded addresses, so a scan that has both
    /// is refused without this option. --no-unchecked-proxy-names overrides a config file.
    #[arg(
        long,
        overrides_with = "no_unchecked_proxy_names",
        hide_short_help = true,
        help_heading = "Discovery"
    )]
    pub unchecked_proxy_names: bool,

    /// Refuse named targets with --proxy when addresses are excluded
    #[arg(
        long,
        overrides_with = "unchecked_proxy_names",
        hide = true,
        help_heading = "Discovery"
    )]
    pub no_unchecked_proxy_names: bool,

    /// Skip the check for no_root_squash
    ///
    /// The check asks the server what uid 0 and nobody may do. It changes nothing but can show up
    /// in server logs. Retries as the owner of a file can still use uid 0. --root-squash-probe
    /// overrides a config file.
    #[arg(
        long,
        overrides_with = "root_squash_probe",
        hide_short_help = true,
        help_heading = "Discovery"
    )]
    pub no_root_squash_probe: bool,

    /// Check for no_root_squash
    #[arg(
        long,
        overrides_with = "no_root_squash_probe",
        hide = true,
        help_heading = "Discovery"
    )]
    pub root_squash_probe: bool,

    /// Test whether a client can leave an export and reach the rest of its filesystem
    ///
    /// Works with Linux servers over NFSv3. --no-check-subtree-escape overrides a config file.
    #[arg(
        long,
        overrides_with = "no_check_subtree_escape",
        hide_short_help = true,
        help_heading = "Discovery"
    )]
    pub check_subtree_escape: bool,

    /// Skip the subtree escape test
    #[arg(
        long,
        overrides_with = "check_subtree_escape",
        hide = true,
        help_heading = "Discovery"
    )]
    pub no_check_subtree_escape: bool,

    /// Exports to walk at once, across all hosts
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::WALKER_TASKS,
        value_parser = ranged::<usize>(limits::WALKER_TASKS),
        hide_short_help = true,
        help_heading = "Walking"
    )]
    pub walker_tasks: usize,

    /// Directories to list at once per export
    ///
    /// Never more than --max-connections-per-host, or 4 over NFSv4. To walk several exports of one
    /// host at once, set this to half of --max-connections-per-host or less.
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::PARALLEL_DIRS,
        value_parser = ranged::<usize>(limits::PARALLEL_DIRS),
        hide_short_help = true,
        help_heading = "Walking"
    )]
    pub parallel_dirs: usize,

    /// Directory levels to list per export; 1 lists only its root
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::MAX_DEPTH,
        value_parser = ranged::<usize>(limits::MAX_DEPTH),
        hide_short_help = true,
        help_heading = "Walking"
    )]
    pub max_depth: usize,

    /// Stop walking an export after finding N directories
    ///
    /// Directories found but not listed yet are skipped.
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::MAX_DIRS_PER_EXPORT,
        value_parser = ranged::<u64>(limits::MAX_DIRS_PER_EXPORT),
        hide_short_help = true,
        help_heading = "Walking"
    )]
    pub max_dirs_per_export: u64,

    /// Stop walking an export after finding N files
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::MAX_FILES_PER_EXPORT,
        value_parser = ranged::<u64>(limits::MAX_FILES_PER_EXPORT),
        hide_short_help = true,
        help_heading = "Walking"
    )]
    pub max_files_per_export: u64,

    /// Stop walking an export after this many seconds
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = defaults::MAX_EXPORT_SECS,
        value_parser = ranged::<u64>(limits::MAX_EXPORT_SECS),
        hide_short_help = true,
        help_heading = "Walking"
    )]
    pub max_export_time: u64,

    /// Directories that can wait to be listed per export
    ///
    /// While that many wait, newly found directories are skipped and the walk goes on.
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::MAX_QUEUED_DIRS,
        value_parser = ranged::<usize>(limits::MAX_QUEUED_DIRS),
        hide_short_help = true,
        help_heading = "Walking"
    )]
    pub max_queued_dirs: usize,

    /// Retries per directory after a timeout, lost connection or temporary server error
    ///
    /// Each identity gets its own retries. Attempts cut short by a host outage do not count.
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::WALK_RETRIES,
        value_parser = ranged::<usize>(limits::RETRIES),
        hide_short_help = true,
        help_heading = "Walking"
    )]
    pub walk_retries: usize,

    /// Longest wait before the first of these retries, in milliseconds
    ///
    /// Doubles for each further retry, up to 30 seconds. The actual wait is random.
    #[arg(
        long,
        value_name = "MS",
        default_value_t = defaults::WALK_RETRY_DELAY_MS,
        value_parser = ranged::<u64>(limits::RETRY_DELAY_MS),
        hide_short_help = true,
        help_heading = "Walking"
    )]
    pub walk_retry_delay: u64,

    /// Files to read at once, across all hosts
    ///
    /// For one host, --max-connections-per-host is the limit.
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::SCANNER_TASKS,
        value_parser = ranged::<usize>(limits::SCANNER_TASKS),
        hide_short_help = true,
        help_heading = "Reading files"
    )]
    pub scanner_tasks: usize,

    /// Bytes to read per file; larger files are scanned up to this size
    #[arg(
        long,
        value_name = "BYTES",
        default_value = "1M",
        value_parser = sized::<u64>(limits::MAX_SCAN_SIZE),
        hide_short_help = true,
        help_heading = "Reading files"
    )]
    pub max_scan_size: u64,

    /// Largest read request
    ///
    /// More than 1M has no effect. The server and --max-reply-bytes can lower it.
    #[arg(
        long,
        value_name = "BYTES",
        default_value = "1M",
        value_parser = sized::<u32>(limits::READ_CHUNK_SIZE),
        hide_short_help = true,
        help_heading = "Reading files"
    )]
    pub read_chunk_size: u32,

    /// Seconds to spend reading one file
    ///
    /// Adds up all its retries, but not the wait for a connection.
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = defaults::TASK_TIMEOUT_SECS,
        value_parser = ranged::<u64>(limits::TASK_TIMEOUT_SECS),
        hide_short_help = true,
        help_heading = "Reading files"
    )]
    pub task_timeout: u64,

    /// Retries per file after a timeout, lost connection or temporary server error
    ///
    /// Each identity gets its own retries. Attempts cut short by a host outage do not count.
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::SCAN_RETRIES,
        value_parser = ranged::<usize>(limits::RETRIES),
        hide_short_help = true,
        help_heading = "Reading files"
    )]
    pub scan_retries: usize,

    /// Longest wait before the first of these retries, in milliseconds
    ///
    /// Doubles for each further retry, up to 30 seconds. The actual wait is random.
    #[arg(
        long,
        value_name = "MS",
        default_value_t = defaults::SCAN_RETRY_DELAY_MS,
        value_parser = ranged::<u64>(limits::RETRY_DELAY_MS),
        hide_short_help = true,
        help_heading = "Reading files"
    )]
    pub scan_retry_delay: u64,

    /// Operations needed before a host can be paused
    ///
    /// A host is paused when at least 80% of its operations in the last minute got no answer.
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::HEALTH_MIN_SAMPLES,
        value_parser = ranged::<u32>(limits::HEALTH_MIN_SAMPLES),
        hide_short_help = true,
        help_heading = "Hosts that stop answering"
    )]
    pub health_min_samples: u32,

    /// Seconds to pause a host before trying it again
    ///
    /// Doubles after each failed try, up to 64 times this value.
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = defaults::COOLDOWN_SECS,
        value_parser = ranged::<u64>(limits::COOLDOWN_SECS),
        hide_short_help = true,
        help_heading = "Hosts that stop answering"
    )]
    pub health_cooldown: u64,

    /// Give up on a host at the first failed try after this many seconds
    ///
    /// Its remaining files are skipped and counted in the summary.
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = defaults::MAX_DOWN_SECS,
        value_parser = ranged::<u64>(limits::MAX_DOWN_SECS),
        hide_short_help = true,
        help_heading = "Hosts that stop answering"
    )]
    pub health_max_down: u64,

    /// Load settings from a TOML file
    ///
    /// Options on the command line override it. Targets and -i replace the targets in the file; -x
    /// and -X add to its exclusions. Relative paths in the file start at its own folder.
    #[arg(short = 'c', long, value_name = "FILE", help_heading = "Configuration")]
    pub config: Option<PathBuf>,

    /// Print the current settings as a TOML file and exit
    ///
    /// Lists and explains every setting, with the values of the options you add.
    #[arg(long, help_heading = "Configuration")]
    pub print_config: bool,
}

#[derive(Args, Debug)]
#[command(
    after_help = help::shell_short(),
    after_long_help = help::shell_long(),
    mut_args = help::details
)]
pub struct ShellArgs {
    /// Server to open: HOST, or HOST:/EXPORT to mount an export too
    ///
    /// The open and mount commands do the same later on.
    #[arg(value_name = "TARGET", display_order = 0, help_heading = "Server")]
    pub target: Option<String>,

    /// Same as TARGET
    #[arg(
        short = 't',
        long = "target",
        value_name = "TARGET",
        conflicts_with = "target",
        display_order = 1,
        hide_short_help = true,
        help_heading = "Server"
    )]
    pub target_flag: Option<String>,

    /// Export to mount, if TARGET names only the host
    #[arg(short, long, value_name = "PATH", help_heading = "Server")]
    pub export: Option<String>,

    /// Run these commands and exit; separate them with ; or a new line
    ///
    /// Without -c, commands piped to stdin run the same way. The syntax of all of
    /// them is checked first, and a mistake in one stops the script before anything runs.
    #[arg(short = 'c', long, value_name = "COMMANDS", help_heading = "Scripts")]
    pub command: Option<String>,

    /// Go on after a command in a script fails
    ///
    /// The exit code is still 1. If TARGET cannot be opened or mounted, no command runs.
    #[arg(long, help_heading = "Scripts")]
    pub keep_going: bool,

    #[command(flatten)]
    pub auth: AuthArgs,

    /// Try a denied read again as the owner, then as harvested UIDs
    ///
    /// Same as starting with the command uid auto on. --no-uid-cycle overrides a config file.
    #[arg(
        long,
        overrides_with = "no_uid_cycle",
        hide_short_help = true,
        help_heading = "Identity and connection"
    )]
    pub uid_cycle: bool,

    /// Use only --uid and --gid
    #[arg(
        long,
        overrides_with = "uid_cycle",
        hide = true,
        help_heading = "Identity and connection"
    )]
    pub no_uid_cycle: bool,

    /// Identities to try per denied read
    ///
    /// Counts --uid and the owner. No effect unless --uid-cycle or uid auto is on.
    #[arg(
        long,
        value_name = "N",
        default_value_t = defaults::MAX_UID_ATTEMPTS,
        value_parser = ranged::<usize>(limits::MAX_UID_ATTEMPTS),
        hide_short_help = true,
        help_heading = "Identity and connection"
    )]
    pub max_uid_attempts: usize,

    #[command(flatten)]
    pub nfs: NfsArgs,

    /// Database that scan -r and snaffle record into
    ///
    /// Created the first time one of them runs.
    #[arg(
        short,
        long,
        value_name = "FILE",
        default_value = defaults::DB_FILE,
        help_heading = "Rules and recording"
    )]
    pub db: PathBuf,

    /// Use the rules in DIR instead of the built-in ones
    ///
    /// Reads every .toml file in DIR and its subfolders.
    #[arg(
        short = 'r',
        long,
        value_name = "DIR",
        help_heading = "Rules and recording"
    )]
    pub rules_dir: Option<PathBuf>,

    /// Add the rules in DIR
    ///
    /// Adds them to the built-in rules, or to those of --rules-dir. A rule with the name of an
    /// existing one replaces it.
    #[arg(
        short = 'R',
        long,
        value_name = "DIR",
        help_heading = "Rules and recording"
    )]
    pub extra_rules: Option<PathBuf>,

    /// Load settings from a TOML file
    ///
    /// Options on the command line override it. Settings that only concern scans, such as [scope]
    /// and [discovery], have no effect. auto_cycle in [shell] stands for --uid-cycle.
    #[arg(long, value_name = "FILE", help_heading = "Configuration")]
    pub config: Option<PathBuf>,
}

/// `--fail-on`: `Some(triage)`, or `None` for `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailOnArg(pub Option<Triage>);

fn ranged<T>(range: RangeInclusive<u64>) -> RangedU64ValueParser<T>
where
    T: TryFrom<u64> + Clone + Send + Sync + 'static,
    <T as TryFrom<u64>>::Error: std::error::Error + Send + Sync + 'static,
{
    RangedU64ValueParser::<T>::new().range(range)
}

/// A byte count such as `4096`, `4k` or `2M`.
fn sized<T>(
    range: RangeInclusive<u64>,
) -> impl Fn(&str) -> Result<T, String> + Clone + Send + Sync + 'static
where
    T: TryFrom<u64>,
{
    move |s| {
        let outside = || {
            let (min, max) = (format_size(*range.start()), format_size(*range.end()));
            format!("{s} is not in {min}..={max}")
        };
        let n = parse_size(s)?;
        if !range.contains(&n) {
            return Err(outside());
        }
        T::try_from(n).map_err(|_| outside())
    }
}

fn triage_parser() -> impl TypedValueParser<Value = Triage> {
    PossibleValuesParser::new(["green", "yellow", "red", "black"]).try_map(|s| s.parse::<Triage>())
}

fn fail_on_parser() -> impl TypedValueParser<Value = FailOnArg> {
    PossibleValuesParser::new(["green", "yellow", "red", "black", "none"]).try_map(|s| {
        if s == "none" {
            Ok(FailOnArg(None))
        } else {
            s.parse::<Triage>().map(|t| FailOnArg(Some(t)))
        }
    })
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;
    use tracing_subscriber::filter::LevelFilter;

    use super::*;
    use crate::logging::level_for;

    fn try_parse(args: &str) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(["niffler"].into_iter().chain(args.split_whitespace()))
    }

    fn parse(args: &str) -> Cli {
        try_parse(args).unwrap_or_else(|e| panic!("{args}: {e}"))
    }

    #[test]
    fn a_wrong_command_line_is_refused_with_status_2() {
        use ErrorKind::{
            ArgumentConflict, DisplayHelpOnMissingArgumentOrSubcommand, InvalidSubcommand,
            InvalidValue, MissingRequiredArgument, UnknownArgument, ValueValidation,
        };
        const TRIAGES: &str = "[possible values: green, yellow, red, black";
        for (args, kind, why) in [
            ("", DisplayHelpOnMissingArgumentOrSubcommand, "Usage: "),
            ("debug scan", InvalidSubcommand, "'debug'"),
            ("scan --live", UnknownArgument, "'--live'"),
            ("scan -t a -i /x", ArgumentConflict, "--local-path"),
            ("scan -T f -i /x", ArgumentConflict, "--local-path"),
            ("scan a -i /x", ArgumentConflict, "--local-path"),
            ("scan --display tui --plain", ArgumentConflict, "--plain"),
            ("scan --nfs-version 2", InvalidValue, "auto, 3, 4"),
            ("scan -b purple", InvalidValue, TRIAGES),
            ("scan -b none", InvalidValue, TRIAGES),
            ("scan --fail-on bogus", InvalidValue, "black, none]"),
            (
                "scan --client-name a/b",
                ValueValidation,
                "must be 1-64 characters of [A-Za-z0-9._-]",
            ),
            (
                "shell --proxy socks5h://u:p@proxy:1080",
                ValueValidation,
                "proxy credentials are not supported",
            ),
            ("scan --scanner-tasks 0", ValueValidation, "1..=4096"),
            ("scan --scanner-tasks 4097", ValueValidation, "1..=4096"),
            ("scan --max-reply-bytes 65535", ValueValidation, "64k..=64M"),
            ("scan --read-chunk-size 1T", ValueValidation, "number"),
            ("shell --max-dir-entries 0", ValueValidation, "1..="),
            ("shell a -t b", ArgumentConflict, "--target"),
            ("serve --bind localhost", ValueValidation, "--bind"),
            ("serve --bind 127.0.0.1:80", ValueValidation, "--bind"),
            ("serve --port 65536", ValueValidation, "--port"),
            ("export", MissingRequiredArgument, "--format"),
            ("export -f xml", InvalidValue, "jsonl"),
            ("export -f csv --scan newest", ValueValidation, "newest"),
        ] {
            let Err(e) = try_parse(args) else {
                panic!("accepted: {args}")
            };
            assert_eq!((e.kind(), e.exit_code()), (kind, 2), "{args}: {e}");
            assert!(e.to_string().contains(why), "{args}: {e}");
        }
    }

    #[test]
    fn verbosity_counts_from_the_subcommand_level_wherever_it_stands() {
        for (args, want) in [
            ("scan", LevelFilter::INFO),
            ("serve", LevelFilter::INFO),
            ("shell", LevelFilter::WARN),
            ("export -f csv", LevelFilter::WARN),
            ("-vv scan", LevelFilter::TRACE),
            ("scan -v -v -q", LevelFilter::DEBUG),
            ("shell -vvvvvvv", LevelFilter::TRACE),
            ("scan -qq", LevelFilter::ERROR),
            ("scan -qqq", LevelFilter::OFF),
            ("export -f csv -qqqqqqq", LevelFilter::OFF),
        ] {
            let Cli { command, global } = parse(args);
            assert_eq!(
                level_for(command.base_level(), global.verbose, global.quiet),
                want,
                "{args}"
            );
            assert_eq!(global.quiet(), args.contains("-q"), "{args}");
        }
        for args in ["--log-file a scan", "scan --log-file a"] {
            assert_eq!(parse(args).global.log_file, Some("a".into()), "{args}");
        }
    }

    #[test]
    fn the_version_names_the_commit_and_the_backends() {
        for args in ["--version", "-V"] {
            let e = try_parse(args).err().expect(args);
            assert_eq!((e.kind(), e.exit_code()), (ErrorKind::DisplayVersion, 0));
            assert!(e.to_string().contains(env!("CARGO_PKG_VERSION")), "{args}");
        }
        let long = try_parse("--version").err().unwrap().to_string();
        assert!(
            long.contains("\ncommit: ") && long.contains("nfs4: "),
            "{long}"
        );
    }

    #[test]
    fn an_export_covers_every_scan_of_the_default_database_unless_told_otherwise() {
        use niffler::store::ScanId;
        for (args, db, scan, triage, table) in [
            (
                "",
                "niffler.db",
                ScanSelector::All,
                None,
                ExportTable::Findings,
            ),
            (
                "-d x.db --scan latest -b BLACK --table misconfigs",
                "x.db",
                ScanSelector::Latest,
                Some(Triage::Black),
                ExportTable::Misconfigs,
            ),
            (
                "--scan 7",
                "niffler.db",
                ScanSelector::Id(ScanId(7)),
                None,
                ExportTable::Findings,
            ),
        ] {
            let NifflerCommand::Export(a) = parse(&format!("export -f md {args}")).command else {
                panic!("not an export")
            };
            assert_eq!(a.format, ExportFormat::Markdown, "{args}");
            assert_eq!(a.db, PathBuf::from(db), "{args}");
            assert_eq!(
                (a.scan, a.min_severity, a.table),
                (scan, triage, table),
                "{args}"
            );
        }
    }
}
