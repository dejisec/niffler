use std::path::PathBuf;

use clap::ArgMatches;
use clap::parser::ValueSource;
use niffler::config::{AuthConfig, DisplayMode, ListSource, NfsConfig, NifflerConfig};

use crate::cli::{AuthArgs, NfsArgs, ScanArgs, ShellArgs};

fn explicit(m: &ArgMatches, id: &str) -> bool {
    matches!(
        m.value_source(id),
        Some(ValueSource::CommandLine | ValueSource::EnvVariable)
    )
}

fn from_command_line(m: &ArgMatches, id: &str) -> bool {
    m.value_source(id) == Some(ValueSource::CommandLine)
}

/// Layers explicit scan flags over `cfg` (the `-c` file, or defaults).
///
/// Plain keys: an explicit flag replaces the file value. Targets, `-T` and `-i` replace the file's
/// whole scope; `-x`/`-X` add to its exclusions. In a bool pair the last flag given wins.
/// Paths given on the command line become absolute so `--print-config` output works from any directory.
pub fn apply_scan(cfg: &mut NifflerConfig, a: &ScanArgs, m: &ArgMatches) {
    apply_scan_with(cfg, a, |id| explicit(m, id));
    absolutize_cli_paths(cfg, m);
}

pub(crate) fn apply_scan_with(
    cfg: &mut NifflerConfig,
    a: &ScanArgs,
    is_explicit: impl Fn(&str) -> bool,
) {
    let e = &is_explicit;

    if e("targets") || e("target_flag") || e("target_file") || e("local_path") {
        cfg.scope.targets = [a.targets.as_slice(), &a.target_flag].concat();
        cfg.scope.target_file = a.target_file.clone();
        cfg.scope.local_paths = a.local_path.clone().unwrap_or_default();
    }
    if e("exclude")
        && let Some(x) = &a.exclude
    {
        cfg.scope.exclude.extend(x.iter().cloned());
    }
    if e("exclude_file") {
        cfg.scope
            .exclude_file
            .extend(a.exclude_file.iter().cloned());
    }

    if e("mode") {
        cfg.mode = a.mode;
    }
    if e("rules_dir") {
        cfg.rules.dir = a.rules_dir.clone();
    }
    if e("extra_rules") {
        cfg.rules.extra = a.extra_rules.clone();
    }

    if e("db") {
        cfg.output.db_path = a.db.clone();
    }
    if e("min_severity") {
        cfg.output.min_severity = a.min_severity;
    }
    if e("display") {
        cfg.output.display = a.display;
    }
    if e("plain") && a.plain {
        cfg.output.display = DisplayMode::Plain;
    }
    if e("linger") && a.linger {
        cfg.output.linger = true;
    }
    if e("no_linger") && a.no_linger {
        cfg.output.linger = false;
    }
    if e("fail_on") {
        cfg.output.fail_on = a.fail_on.and_then(|f| f.0);
    }

    apply_auth(&mut cfg.auth, &a.auth, e);
    apply_uid_cycle(&mut cfg.auth, a.uid_cycle, a.no_uid_cycle, e);
    if e("max_uid_attempts") {
        cfg.auth.max_uid_attempts = a.max_uid_attempts;
    }

    apply_nfs(&mut cfg.nfs, &a.nfs, e);
    if e("max_connections_per_host") {
        cfg.nfs.max_connections_per_host = a.max_connections_per_host;
    }

    let d = &mut cfg.discovery;
    if e("discovery_tasks") {
        d.tasks = a.discovery_tasks;
    }
    if e("discovery_timeout") {
        d.timeout_secs = a.discovery_timeout;
    }
    if e("check_subtree_escape") && a.check_subtree_escape {
        d.check_subtree_escape = true;
    }
    if e("no_check_subtree_escape") && a.no_check_subtree_escape {
        d.check_subtree_escape = false;
    }
    if e("root_squash_probe") && a.root_squash_probe {
        d.root_squash_probe = true;
    }
    if e("no_root_squash_probe") && a.no_root_squash_probe {
        d.root_squash_probe = false;
    }
    if e("max_targets") {
        d.max_targets = a.max_targets;
    }
    if e("unchecked_proxy_names") && a.unchecked_proxy_names {
        d.unchecked_proxy_names = true;
    }
    if e("no_unchecked_proxy_names") && a.no_unchecked_proxy_names {
        d.unchecked_proxy_names = false;
    }
    if e("probe_concurrency") {
        d.probe_concurrency = a.probe_concurrency;
    }
    if e("probe_timeout") {
        d.probe_timeout_ms = a.probe_timeout;
    }

    let w = &mut cfg.walker;
    if e("walker_tasks") {
        w.tasks = a.walker_tasks;
    }
    if e("max_depth") {
        w.max_depth = a.max_depth;
    }
    if e("parallel_dirs") {
        w.parallel_dirs = a.parallel_dirs;
    }
    if e("walk_retries") {
        w.retries = a.walk_retries;
    }
    if e("walk_retry_delay") {
        w.retry_delay_ms = a.walk_retry_delay;
    }
    if e("max_dirs_per_export") {
        w.max_dirs_per_export = a.max_dirs_per_export;
    }
    if e("max_files_per_export") {
        w.max_files_per_export = a.max_files_per_export;
    }
    if e("max_queued_dirs") {
        w.max_queued_dirs = a.max_queued_dirs;
    }
    if e("max_export_time") {
        w.max_export_secs = a.max_export_time;
    }

    let s = &mut cfg.scanner;
    if e("scanner_tasks") {
        s.tasks = a.scanner_tasks;
    }
    if e("max_scan_size") {
        s.max_scan_size = a.max_scan_size;
    }
    if e("read_chunk_size") {
        s.read_chunk_size = a.read_chunk_size;
    }
    if e("task_timeout") {
        s.task_timeout_secs = a.task_timeout;
    }
    if e("scan_retries") {
        s.retries = a.scan_retries;
    }
    if e("scan_retry_delay") {
        s.retry_delay_ms = a.scan_retry_delay;
    }

    if e("health_min_samples") {
        cfg.health.min_samples = a.health_min_samples;
    }
    if e("health_cooldown") {
        cfg.health.cooldown_secs = a.health_cooldown;
    }
    if e("health_max_down") {
        cfg.health.max_down_secs = a.health_max_down;
    }
}

/// Makes paths typed on the command line absolute; defaulted and file values are left alone.
pub(crate) fn absolutize_cli_paths(cfg: &mut NifflerConfig, m: &ArgMatches) {
    let cli = |id| from_command_line(m, id);
    if cli("db") {
        absolutize(&mut cfg.output.db_path);
    }
    if cli("rules_dir")
        && let Some(p) = &mut cfg.rules.dir
    {
        absolutize(p);
    }
    if cli("extra_rules")
        && let Some(p) = &mut cfg.rules.extra
    {
        absolutize(p);
    }
    if cli("local_path") {
        cfg.scope.local_paths.iter_mut().for_each(absolutize);
    }
    if cli("target_file")
        && let Some(ListSource::File(p)) = &mut cfg.scope.target_file
    {
        absolutize(p);
    }
    if cli("exclude_file") {
        for source in &mut cfg.scope.exclude_file {
            if let ListSource::File(p) = source {
                absolutize(p);
            }
        }
    }
}

fn absolutize(p: &mut PathBuf) {
    if let Ok(abs) = std::path::absolute(&*p) {
        *p = abs;
    }
}

pub fn apply_nfs(cfg: &mut NfsConfig, a: &NfsArgs, is_explicit: &impl Fn(&str) -> bool) {
    let e = is_explicit;
    if e("nfs_version") {
        cfg.version = a.nfs_version;
    }
    if e("privileged_port") {
        cfg.privileged_port = a.privileged_port;
    }
    if e("proxy") {
        cfg.proxy = a.proxy.clone();
    }
    if e("connect_timeout") {
        cfg.connect_timeout_secs = a.connect_timeout;
    }
    if e("rpc_timeout") {
        cfg.rpc_timeout_secs = a.rpc_timeout;
    }
    if e("dir_timeout") {
        cfg.dir_timeout_secs = a.dir_timeout;
    }
    if e("max_dir_entries") {
        cfg.max_dir_entries = a.max_dir_entries;
    }
    if e("max_reply_bytes") {
        cfg.max_reply_bytes = a.max_reply_bytes;
    }
    if e("client_name") {
        cfg.client_name.clone_from(&a.client_name);
    }
}

pub fn apply_auth(cfg: &mut AuthConfig, a: &AuthArgs, is_explicit: &impl Fn(&str) -> bool) {
    if is_explicit("uid") {
        cfg.uid = a.uid;
    }
    if is_explicit("gid") {
        cfg.gid = a.gid;
    }
}

fn apply_uid_cycle(cfg: &mut AuthConfig, on: bool, off: bool, is_explicit: &impl Fn(&str) -> bool) {
    if is_explicit("uid_cycle") && on {
        cfg.uid_cycle = true;
    }
    if is_explicit("no_uid_cycle") && off {
        cfg.uid_cycle = false;
    }
}

/// Layers explicit shell flags over `cfg`; the shell reads `[nfs]`, `[auth]`, `[rules]`,
/// `[shell]` and `output.db_path`. `--uid-cycle`/`--no-uid-cycle` set `shell.auto_cycle`:
/// `auth.uid_cycle` is for scans.
pub fn apply_shell(cfg: &mut NifflerConfig, a: &ShellArgs, m: &ArgMatches) {
    apply_shell_with(cfg, a, |id| explicit(m, id));
    if from_command_line(m, "db") {
        absolutize(&mut cfg.output.db_path);
    }
    for (id, path) in [
        ("rules_dir", &mut cfg.rules.dir),
        ("extra_rules", &mut cfg.rules.extra),
    ] {
        if from_command_line(m, id)
            && let Some(p) = path
        {
            absolutize(p);
        }
    }
}

pub(crate) fn apply_shell_with(
    cfg: &mut NifflerConfig,
    a: &ShellArgs,
    is_explicit: impl Fn(&str) -> bool,
) {
    let e = &is_explicit;
    apply_auth(&mut cfg.auth, &a.auth, e);
    if e("uid_cycle") && a.uid_cycle {
        cfg.shell.auto_cycle = true;
    }
    if e("no_uid_cycle") && a.no_uid_cycle {
        cfg.shell.auto_cycle = false;
    }
    if e("max_uid_attempts") {
        cfg.auth.max_uid_attempts = a.max_uid_attempts;
    }
    apply_nfs(&mut cfg.nfs, &a.nfs, e);
    if e("db") {
        cfg.output.db_path = a.db.clone();
    }
    if e("rules_dir") {
        cfg.rules.dir = a.rules_dir.clone();
    }
    if e("extra_rules") {
        cfg.rules.extra = a.extra_rules.clone();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use clap::{Command, CommandFactory, FromArgMatches};
    use niffler::core::Triage;

    use super::*;
    use crate::cli::{Cli, NifflerCommand};

    /// Values that neither the defaults nor any row below use.
    const BUSY: &str = r#"
        mode = "recon"
        nfs = { version = "4", privileged_port = "always", proxy = "socks5://f:1", connect_timeout_secs = 99, rpc_timeout_secs = 99, dir_timeout_secs = 99, max_dir_entries = 99, max_reply_bytes = 99999, client_name = "file", max_connections_per_host = 99 }
        auth = { uid = 99, gid = 99, uid_cycle = false, max_uid_attempts = 99 }
        discovery = { tasks = 99, timeout_secs = 99, check_subtree_escape = true, root_squash_probe = false, max_targets = 99, unchecked_proxy_names = true, probe_concurrency = 99, probe_timeout_ms = 999 }
        walker = { tasks = 99, max_depth = 99, parallel_dirs = 99, retries = 9, retry_delay_ms = 99, max_dirs_per_export = 99, max_files_per_export = 99, max_queued_dirs = 9999, max_export_secs = 99 }
        scanner = { tasks = 99, max_scan_size = 99, read_chunk_size = 9999, task_timeout_secs = 99, retries = 9, retry_delay_ms = 99 }
        health = { min_samples = 99, cooldown_secs = 99, max_down_secs = 99 }
        rules = { dir = "/file/rules", extra = "/file/extra" }
        output = { db_path = "/file.db", min_severity = "yellow", display = "auto", linger = false, fail_on = "yellow" }
        shell = { history = false, op_timeout_secs = 999, auto_cycle = true }
    "#;

    const SHARED: &[(&str, &str)] = &[
        ("--uid 1000", "auth.uid = 1000"),
        ("--gid 1001", "auth.gid = 1001"),
        ("--max-uid-attempts 7", "auth.max_uid_attempts = 7"),
        ("--nfs-version 3", "nfs.version = \"3\""),
        ("--privileged-port never", "nfs.privileged_port = \"never\""),
        ("--proxy socks5h://p:9", "nfs.proxy = \"socks5h://p:9\""),
        ("--connect-timeout 11", "nfs.connect_timeout_secs = 11"),
        ("--rpc-timeout 31", "nfs.rpc_timeout_secs = 31"),
        ("--dir-timeout 120", "nfs.dir_timeout_secs = 120"),
        ("--max-dir-entries 500", "nfs.max_dir_entries = 500"),
        ("--max-reply-bytes 64k", "nfs.max_reply_bytes = 65536"),
        (
            "--client-name ws-01.corp",
            "nfs.client_name = \"ws-01.corp\"",
        ),
        ("-r /rules", "rules.dir = \"/rules\""),
        ("-R /extra", "rules.extra = \"/extra\""),
        ("-d /out.db", "output.db_path = \"/out.db\""),
    ];

    const SCAN: &[(&str, &str)] = &[
        ("h1 h2:/x", "scope.targets = [\"h1\", \"h2:/x\"]"),
        (
            "-t h2:/x h3 -t h4",
            "scope.targets = [\"h2:/x\", \"h3\", \"h4\"]",
        ),
        ("-T /t.txt", "scope.target_file = \"/t.txt\""),
        ("-T -", "scope.target_file = \"-\""),
        ("-x h1 h2", "scope.exclude = [\"h1\", \"h2\"]"),
        ("-X /x.txt -X -", "scope.exclude_file = [\"/x.txt\", \"-\"]"),
        ("-i /a /b", "scope.local_paths = [\"/a\", \"/b\"]"),
        ("-m enum", "mode = \"enumerate\""),
        ("-b RED", "output.min_severity = \"red\""),
        ("--display tui", "output.display = \"tui\""),
        ("--plain", "output.display = \"plain\""),
        ("--linger", "output.linger = true"),
        ("--no-linger", "output.linger = false"),
        ("--fail-on Black", "output.fail_on = \"black\""),
        ("--uid-cycle", "auth.uid_cycle = true"),
        ("--no-uid-cycle", "auth.uid_cycle = false"),
        (
            "--max-connections-per-host 4",
            "nfs.max_connections_per_host = 4",
        ),
        ("--discovery-tasks 9", "discovery.tasks = 9"),
        ("--discovery-timeout 6", "discovery.timeout_secs = 6"),
        (
            "--check-subtree-escape",
            "discovery.check_subtree_escape = true",
        ),
        (
            "--no-check-subtree-escape",
            "discovery.check_subtree_escape = false",
        ),
        ("--root-squash-probe", "discovery.root_squash_probe = true"),
        (
            "--no-root-squash-probe",
            "discovery.root_squash_probe = false",
        ),
        ("--max-targets 65536", "discovery.max_targets = 65536"),
        (
            "--unchecked-proxy-names",
            "discovery.unchecked_proxy_names = true",
        ),
        (
            "--no-unchecked-proxy-names",
            "discovery.unchecked_proxy_names = false",
        ),
        ("--probe-concurrency 64", "discovery.probe_concurrency = 64"),
        ("--probe-timeout 750", "discovery.probe_timeout_ms = 750"),
        ("--walker-tasks 3", "walker.tasks = 3"),
        ("--max-depth 12", "walker.max_depth = 12"),
        ("--parallel-dirs 2", "walker.parallel_dirs = 2"),
        ("--walk-retries 4", "walker.retries = 4"),
        ("--walk-retry-delay 100", "walker.retry_delay_ms = 100"),
        (
            "--max-dirs-per-export 500",
            "walker.max_dirs_per_export = 500",
        ),
        (
            "--max-files-per-export 600",
            "walker.max_files_per_export = 600",
        ),
        ("--max-queued-dirs 2000", "walker.max_queued_dirs = 2000"),
        ("--max-export-time 3600", "walker.max_export_secs = 3600"),
        ("--scanner-tasks 13", "scanner.tasks = 13"),
        ("--max-scan-size 4096", "scanner.max_scan_size = 4096"),
        ("--read-chunk-size 8k", "scanner.read_chunk_size = 8192"),
        ("--task-timeout 60", "scanner.task_timeout_secs = 60"),
        ("--scan-retries 1", "scanner.retries = 1"),
        ("--scan-retry-delay 50", "scanner.retry_delay_ms = 50"),
        ("--health-min-samples 20", "health.min_samples = 20"),
        ("--health-cooldown 30", "health.cooldown_secs = 30"),
        ("--health-max-down 120", "health.max_down_secs = 120"),
    ];

    /// `auth.uid_cycle` belongs to scans: the shell's pair must leave it alone.
    const SHELL: &[(&str, &str)] = &[
        ("--uid-cycle", "shell.auto_cycle = true"),
        ("--no-uid-cycle", "shell.auto_cycle = false"),
    ];

    fn config(base: &str, set: &str) -> NifflerConfig {
        let mut table: toml::Table = base.parse().unwrap();
        for (name, value) in set.parse::<toml::Table>().unwrap() {
            match (table.get_mut(&name), value) {
                (Some(toml::Value::Table(old)), toml::Value::Table(new)) => old.extend(new),
                (_, value) => {
                    table.insert(name, value);
                }
            }
        }
        NifflerConfig::from_toml_str(&table.to_string(), None).unwrap()
    }

    fn matches(sub: &str, args: &str) -> (NifflerCommand, ArgMatches) {
        let argv = ["niffler", sub].into_iter().chain(args.split_whitespace());
        let mut m = Cli::command()
            .try_get_matches_from(argv)
            .unwrap_or_else(|e| panic!("{sub} {args}: {e}"));
        let command = Cli::from_arg_matches(&m).unwrap().command;
        (command, m.remove_subcommand().unwrap().1)
    }

    fn apply(mut cfg: NifflerConfig, command: &NifflerCommand, m: &ArgMatches) -> NifflerConfig {
        match command {
            NifflerCommand::Scan(a) => apply_scan(&mut cfg, a, m),
            NifflerCommand::Shell(a) => apply_shell(&mut cfg, a, m),
            other => panic!("{other:?} has no configuration"),
        }
        cfg
    }

    fn overlaid(sub: &str, cfg: NifflerConfig, args: &str) -> NifflerConfig {
        let (command, m) = matches(sub, args);
        apply(cfg, &command, &m)
    }

    fn subcommand(name: &str) -> Command {
        let mut cmd = Cli::command();
        cmd.build();
        cmd.find_subcommand(name).unwrap().clone()
    }

    /// Every argument of `sub` with the configuration key it sets, checked row by row over the
    /// defaults and over a file that sets everything else.
    fn check_rows(
        sub: &str,
        rows: &[&[(&str, &str)]],
        elsewhere: &[&str],
    ) -> BTreeMap<String, String> {
        const GLOBAL: [&str; 5] = ["verbose", "quiet", "log_file", "help", "version"];
        let ids: BTreeSet<String> = subcommand(sub)
            .get_arguments()
            .map(|a| a.get_id().to_string())
            .filter(|id| !GLOBAL.contains(&id.as_str()))
            .collect();
        let bases = ["", BUSY].map(|base| (base, config(base, "")));
        let mut key_of = BTreeMap::new();
        for (args, set) in rows.iter().copied().flatten() {
            let (command, m) = matches(sub, args);
            for (base, cfg) in &bases {
                assert_eq!(
                    apply(cfg.clone(), &command, &m),
                    config(base, set),
                    "{sub} {args} over {base:?}"
                );
            }
            let key = set.split_once(" = ").unwrap().0;
            for id in ids.iter().filter(|id| from_command_line(&m, id)) {
                key_of.insert(id.clone(), key.to_owned());
            }
        }
        let unmapped: Vec<&String> = ids.iter().filter(|id| !key_of.contains_key(*id)).collect();
        assert_eq!(unmapped, elsewhere, "{sub} arguments that set no key");
        key_of
    }

    #[test]
    fn every_scan_flag_overrides_its_own_key_and_the_template_names_it() {
        let key_of = check_rows("scan", &[SHARED, SCAN], &["config", "print_config"]);

        let scan = subcommand("scan");
        let template = NifflerConfig::default().to_template().unwrap();
        let (mut section, mut flags) = ("", "");
        // Other spellings of a documented flag.
        let mut named: BTreeSet<&str> = ["plain", "targets"].into();
        for line in template.lines() {
            if let Some(name) = line.strip_prefix('[') {
                section = name.trim_end_matches(']');
            } else if let Some((_, f)) = line.rsplit_once(" (-") {
                flags = f.trim_end_matches(')');
            } else if let Some((key, _)) = line.split_once(" = ")
                && !flags.is_empty()
            {
                let key = key.trim_start_matches("# ").trim_start_matches("e.g. ");
                let key = format!("{section}.{key}");
                for flag in std::mem::take(&mut flags).split('/') {
                    let flag = flag.trim_start_matches('-');
                    let arg = scan
                        .get_arguments()
                        .find(|a| {
                            a.get_long() == Some(flag)
                                || a.get_short().is_some_and(|s| s.to_string() == flag)
                        })
                        .unwrap_or_else(|| panic!("{key}: no flag {flag}"));
                    assert_eq!(
                        key_of[arg.get_id().as_str()],
                        key.trim_start_matches('.'),
                        "{flag}"
                    );
                    named.insert(arg.get_id().as_str());
                }
            }
        }
        assert!(named.into_iter().eq(key_of.keys().map(String::as_str)));
    }

    #[test]
    fn every_shell_flag_overrides_its_own_key() {
        let own = [
            "command",
            "config",
            "export",
            "keep_going",
            "target",
            "target_flag",
        ];
        check_rows("shell", &[SHARED, SHELL], &own);
    }

    #[test]
    fn the_defaults_shown_in_help_are_the_real_ones() {
        let default = NifflerConfig::default();
        let mut cfg = default.clone();
        let (NifflerCommand::Scan(a), _) = matches("scan", "") else {
            unreachable!()
        };
        apply_scan_with(&mut cfg, &a, |_| true);
        assert_eq!(cfg, default);
        let (NifflerCommand::Shell(a), _) = matches("shell", "") else {
            unreachable!()
        };
        apply_shell_with(&mut cfg, &a, |_| true);
        assert_eq!(cfg, default);
    }

    #[test]
    fn command_line_targets_replace_the_file_scope_but_exclusions_add_up() {
        const FILE: &str = "scope = { targets = [\"f\"], target_file = \"/f\", \
                            exclude = [\"x\"], exclude_file = \"/x\" }";
        const LOCAL: &str = "scope.local_paths = [\"/f\"]";
        const KEPT: &str = "exclude = [\"x\"], exclude_file = \"/x\"";
        for (file, args, want) in [
            (FILE, "", FILE.to_owned()),
            (
                FILE,
                "-t c",
                format!("scope = {{ targets = [\"c\"], {KEPT} }}"),
            ),
            (
                FILE,
                "-T /c",
                format!("scope = {{ target_file = \"/c\", {KEPT} }}"),
            ),
            (
                FILE,
                "-i /c",
                format!("scope = {{ local_paths = [\"/c\"], {KEPT} }}"),
            ),
            (LOCAL, "-t c", "scope.targets = [\"c\"]".to_owned()),
            (LOCAL, "c", "scope.targets = [\"c\"]".to_owned()),
            (
                LOCAL,
                "c -x y -t d",
                "scope = { targets = [\"c\", \"d\"], exclude = [\"y\"] }".to_owned(),
            ),
            (
                FILE,
                "-x y -X /y",
                "scope = { targets = [\"f\"], target_file = \"/f\", \
                 exclude = [\"x\", \"y\"], exclude_file = [\"/x\", \"/y\"] }"
                    .to_owned(),
            ),
        ] {
            assert_eq!(
                overlaid("scan", config(file, ""), args),
                config(&want, ""),
                "{args} over {file}"
            );
        }
    }

    #[test]
    fn the_last_flag_of_a_pair_wins_and_none_clears_fail_on() {
        for (sub, on, off) in [
            ("scan", "--linger", "--no-linger"),
            ("scan", "--uid-cycle", "--no-uid-cycle"),
            (
                "scan",
                "--check-subtree-escape",
                "--no-check-subtree-escape",
            ),
            ("scan", "--root-squash-probe", "--no-root-squash-probe"),
            (
                "scan",
                "--unchecked-proxy-names",
                "--no-unchecked-proxy-names",
            ),
            ("shell", "--uid-cycle", "--no-uid-cycle"),
        ] {
            for (first, last) in [(on, off), (off, on)] {
                for base in ["", BUSY] {
                    assert_eq!(
                        overlaid(sub, config(base, ""), &format!("{first} {last}")),
                        overlaid(sub, config(base, ""), last),
                        "{sub} {first} {last}"
                    );
                }
            }
        }
        let cfg = overlaid("scan", config(BUSY, ""), "--fail-on none");
        assert_eq!(config(BUSY, "").output.fail_on, Some(Triage::Yellow));
        assert_eq!(cfg.output.fail_on, None);
    }

    #[test]
    fn typed_relative_paths_become_absolute_and_defaults_stay_relative() {
        let here = |name: &str| std::path::absolute(name).unwrap();
        let list = |name: &str| ListSource::File(here(name));
        let mut want = NifflerConfig::default();
        want.output.db_path = here("o.db");
        want.rules.dir = Some(here("r"));
        want.rules.extra = Some(here("e"));
        assert_eq!(
            overlaid("shell", NifflerConfig::default(), "-d o.db -r r -R e"),
            want
        );
        want.scope.target_file = Some(list("t"));
        want.scope.exclude_file = vec![list("x"), ListSource::Stdin];
        assert_eq!(
            overlaid(
                "scan",
                NifflerConfig::default(),
                "-d o.db -r r -R e -T t -X x -X -"
            ),
            want
        );
        let local = overlaid("scan", NifflerConfig::default(), "-i a /b");
        assert_eq!(local.scope.local_paths, [here("a"), PathBuf::from("/b")]);
        for sub in ["scan", "shell"] {
            let cfg = overlaid(sub, NifflerConfig::default(), "");
            assert_eq!(cfg.output.db_path, PathBuf::from("niffler.db"), "{sub}");
        }
    }
}
