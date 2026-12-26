use std::ops::RangeInclusive;

use super::error::{ConfigError, Problem};
use super::model::{NifflerConfig, OperatingMode, ScopeKind};
use super::template::flag_for;
use super::{defaults, limits};
use crate::nfs::options::{PrivilegedPort, valid_client_name};

fn named(key: &str) -> String {
    format!("{key} ({})", flag_for(key))
}

impl NifflerConfig {
    /// Collects every problem before failing, so code downstream of a validated config may
    /// rely on the ranges in `config::limits`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut p = Vec::new();
        self.check_ranges(&mut p);
        self.check_rules(&mut p);
        if p.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(p))
        }
    }

    /// Raises the default `shell.op_timeout_secs` to what a long `--rpc-timeout` needs. A value
    /// other than the default is the user's own, and `validate_shell` judges it, as it does an
    /// RPC timeout that is out of range.
    pub fn fit_default_op_timeout(&mut self) {
        if self.shell.op_timeout_secs == defaults::OP_TIMEOUT_SECS
            && limits::RPC_TIMEOUT_SECS.contains(&self.nfs.rpc_timeout_secs)
        {
            self.shell.op_timeout_secs = self.shell.op_timeout_secs.max(self.op_timeout_floor());
        }
    }

    fn op_timeout_floor(&self) -> u64 {
        self.nfs
            .rpc_timeout_secs
            .saturating_mul(2)
            .saturating_add(1)
    }

    /// `validate` plus the shell's own cross-field rule. Kept out of `validate` so a scan with
    /// a long `--rpc-timeout` is not refused over a shell setting it never reads.
    pub fn validate_shell(&self) -> Result<(), ConfigError> {
        let mut p = match self.validate() {
            Ok(()) => Vec::new(),
            Err(ConfigError::Invalid(p)) => p,
            Err(e) => return Err(e),
        };
        let op = self.shell.op_timeout_secs;
        let floor = self.op_timeout_floor();
        if limits::OP_TIMEOUT_SECS.contains(&op) && op < floor {
            p.push(Problem {
                key: "shell.op_timeout_secs",
                message: format!(
                    "must be at least 2 x nfs.rpc_timeout_secs + 1 = {floor}, got {op} (raise it \
                     in the --config file or lower --rpc-timeout)"
                ),
            });
        }
        if p.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(p))
        }
    }

    pub fn require_scope(&self) -> Result<ScopeKind, ConfigError> {
        self.scope.kind().ok_or(ConfigError::NoTargets)
    }

    /// Settings that are allowed but probably not what the user meant.
    #[must_use]
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        let local = self.scope.kind() == Some(ScopeKind::Local);
        if self.scanner.task_timeout_secs < self.nfs.rpc_timeout_secs {
            w.push(format!(
                "{} is {}, below {} at {}; one slow read then fails the whole file",
                named("scanner.task_timeout_secs"),
                self.scanner.task_timeout_secs,
                named("nfs.rpc_timeout_secs"),
                self.nfs.rpc_timeout_secs
            ));
        }
        if self.nfs.dir_timeout_secs < self.nfs.rpc_timeout_secs {
            w.push(format!(
                "{} is {}, below {} at {}; one slow reply then ends the listing",
                named("nfs.dir_timeout_secs"),
                self.nfs.dir_timeout_secs,
                named("nfs.rpc_timeout_secs"),
                self.nfs.rpc_timeout_secs
            ));
        }
        if local && (!self.scope.exclude.is_empty() || !self.scope.exclude_file.is_empty()) {
            w.push("host exclusions have no effect on a local-path scan".to_owned());
        }
        if local && self.nfs.proxy.is_some() {
            w.push(format!(
                "{} has no effect on a local-path scan",
                named("nfs.proxy")
            ));
        }
        if let Some(f) = self.output.fail_on {
            let m = self.output.min_severity;
            let fail_on = named("output.fail_on");
            if f < m {
                let (f, m) = (f.as_str(), m.as_str());
                w.push(format!(
                    "{fail_on} is {f}, below {} at {m}; findings below {m} are not recorded, so \
                     {f} acts like {m}",
                    named("output.min_severity")
                ));
            }
            if self.mode == OperatingMode::Recon {
                w.push(format!(
                    "{fail_on} has no effect in recon mode, which records no findings; \
                     misconfigurations do not count"
                ));
            }
        }
        w
    }

    fn check_ranges(&self, p: &mut Vec<Problem>) {
        let n = &self.nfs;
        let (d, wk, s, h) = (&self.discovery, &self.walker, &self.scanner, &self.health);
        let sh = &self.shell;
        let checks: [(&'static str, u64, RangeInclusive<u64>); 33] = [
            (
                "nfs.connect_timeout_secs",
                n.connect_timeout_secs,
                limits::CONNECT_TIMEOUT_SECS,
            ),
            (
                "nfs.rpc_timeout_secs",
                n.rpc_timeout_secs,
                limits::RPC_TIMEOUT_SECS,
            ),
            (
                "nfs.dir_timeout_secs",
                n.dir_timeout_secs,
                limits::DIR_TIMEOUT_SECS,
            ),
            (
                "nfs.max_dir_entries",
                n.max_dir_entries as u64,
                limits::MAX_DIR_ENTRIES,
            ),
            (
                "nfs.max_reply_bytes",
                u64::from(n.max_reply_bytes),
                limits::MAX_REPLY_BYTES,
            ),
            (
                "nfs.max_connections_per_host",
                n.max_connections_per_host as u64,
                limits::MAX_CONNECTIONS_PER_HOST,
            ),
            (
                "auth.max_uid_attempts",
                self.auth.max_uid_attempts as u64,
                limits::MAX_UID_ATTEMPTS,
            ),
            ("discovery.tasks", d.tasks as u64, limits::DISCOVERY_TASKS),
            (
                "discovery.timeout_secs",
                d.timeout_secs,
                limits::DISCOVERY_TIMEOUT_SECS,
            ),
            ("discovery.max_targets", d.max_targets, limits::MAX_TARGETS),
            (
                "discovery.probe_concurrency",
                d.probe_concurrency as u64,
                limits::PROBE_CONCURRENCY,
            ),
            (
                "discovery.probe_timeout_ms",
                d.probe_timeout_ms,
                limits::PROBE_TIMEOUT_MS,
            ),
            ("walker.tasks", wk.tasks as u64, limits::WALKER_TASKS),
            ("walker.max_depth", wk.max_depth as u64, limits::MAX_DEPTH),
            (
                "walker.parallel_dirs",
                wk.parallel_dirs as u64,
                limits::PARALLEL_DIRS,
            ),
            ("walker.retries", wk.retries as u64, limits::RETRIES),
            (
                "walker.retry_delay_ms",
                wk.retry_delay_ms,
                limits::RETRY_DELAY_MS,
            ),
            (
                "walker.max_dirs_per_export",
                wk.max_dirs_per_export,
                limits::MAX_DIRS_PER_EXPORT,
            ),
            (
                "walker.max_files_per_export",
                wk.max_files_per_export,
                limits::MAX_FILES_PER_EXPORT,
            ),
            (
                "walker.max_queued_dirs",
                wk.max_queued_dirs as u64,
                limits::MAX_QUEUED_DIRS,
            ),
            (
                "walker.max_export_secs",
                wk.max_export_secs,
                limits::MAX_EXPORT_SECS,
            ),
            ("scanner.tasks", s.tasks as u64, limits::SCANNER_TASKS),
            (
                "scanner.max_scan_size",
                s.max_scan_size,
                limits::MAX_SCAN_SIZE,
            ),
            (
                "scanner.read_chunk_size",
                u64::from(s.read_chunk_size),
                limits::READ_CHUNK_SIZE,
            ),
            (
                "scanner.task_timeout_secs",
                s.task_timeout_secs,
                limits::TASK_TIMEOUT_SECS,
            ),
            ("scanner.retries", s.retries as u64, limits::RETRIES),
            (
                "scanner.retry_delay_ms",
                s.retry_delay_ms,
                limits::RETRY_DELAY_MS,
            ),
            (
                "health.min_samples",
                u64::from(h.min_samples),
                limits::HEALTH_MIN_SAMPLES,
            ),
            (
                "health.cooldown_secs",
                h.cooldown_secs,
                limits::COOLDOWN_SECS,
            ),
            (
                "health.max_down_secs",
                h.max_down_secs,
                limits::MAX_DOWN_SECS,
            ),
            (
                "shell.op_timeout_secs",
                sh.op_timeout_secs,
                limits::OP_TIMEOUT_SECS,
            ),
            (
                "shell.cat_max_bytes",
                sh.cat_max_bytes,
                limits::CAT_MAX_BYTES,
            ),
            (
                "shell.completion_timeout_ms",
                sh.completion_timeout_ms,
                limits::COMPLETION_TIMEOUT_MS,
            ),
        ];
        for (key, value, range) in checks {
            if !range.contains(&value) {
                p.push(Problem {
                    key,
                    message: format!(
                        "must be between {} and {}, got {value}",
                        range.start(),
                        range.end()
                    ),
                });
            }
        }
    }

    fn check_rules(&self, p: &mut Vec<Problem>) {
        let mut add = |key, message: &str| {
            p.push(Problem {
                key,
                message: message.to_owned(),
            });
        };
        let scope = &self.scope;
        let remote = !scope.targets.is_empty() || scope.target_file.is_some();
        if !scope.local_paths.is_empty() {
            if remote {
                add(
                    "scope.local_paths",
                    "local paths cannot be combined with NFS targets; run two scans",
                );
            }
            if self.mode == OperatingMode::Recon {
                add(
                    "mode",
                    "recon only runs NFS discovery; use enumerate or scan for local paths",
                );
            }
        }
        if scope.stdin_uses() > 1 {
            add(
                "scope.exclude_file",
                "only one of --target-file/--exclude-file may read stdin ('-')",
            );
        }
        if self.nfs.proxy.is_some() && self.nfs.privileged_port == PrivilegedPort::Always {
            add(
                "nfs.privileged_port",
                "a SOCKS proxy picks the source port; privileged_port = \"always\" cannot be honored",
            );
        }
        if !valid_client_name(&self.nfs.client_name) {
            add(
                "nfs.client_name",
                "must be 1-64 characters of [A-Za-z0-9._-]",
            );
        }
        if scope.targets.iter().any(|t| t.trim().is_empty()) {
            add("scope.targets", "contains an empty target");
        }
        if scope.exclude.iter().any(|t| t.trim().is_empty()) {
            add("scope.exclude", "contains an empty exclusion");
        }
        if self.output.db_path.as_os_str().is_empty() {
            add("output.db_path", "must not be empty");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    fn parse(text: &str) -> NifflerConfig {
        NifflerConfig::from_toml_str(text, None).unwrap_or_else(|e| panic!("{text}: {e}"))
    }

    fn refusal(r: Result<(), ConfigError>) -> String {
        match r {
            Ok(()) => String::new(),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn every_numeric_setting_is_bounded_at_both_ends() {
        let rows = [
            ("nfs.connect_timeout_secs", limits::CONNECT_TIMEOUT_SECS),
            ("nfs.rpc_timeout_secs", limits::RPC_TIMEOUT_SECS),
            ("nfs.dir_timeout_secs", limits::DIR_TIMEOUT_SECS),
            ("nfs.max_dir_entries", limits::MAX_DIR_ENTRIES),
            ("nfs.max_reply_bytes", limits::MAX_REPLY_BYTES),
            (
                "nfs.max_connections_per_host",
                limits::MAX_CONNECTIONS_PER_HOST,
            ),
            ("auth.max_uid_attempts", limits::MAX_UID_ATTEMPTS),
            ("discovery.tasks", limits::DISCOVERY_TASKS),
            ("discovery.timeout_secs", limits::DISCOVERY_TIMEOUT_SECS),
            ("discovery.max_targets", limits::MAX_TARGETS),
            ("discovery.probe_concurrency", limits::PROBE_CONCURRENCY),
            ("discovery.probe_timeout_ms", limits::PROBE_TIMEOUT_MS),
            ("walker.tasks", limits::WALKER_TASKS),
            ("walker.max_depth", limits::MAX_DEPTH),
            ("walker.parallel_dirs", limits::PARALLEL_DIRS),
            ("walker.retries", limits::RETRIES),
            ("walker.retry_delay_ms", limits::RETRY_DELAY_MS),
            ("walker.max_dirs_per_export", limits::MAX_DIRS_PER_EXPORT),
            ("walker.max_files_per_export", limits::MAX_FILES_PER_EXPORT),
            ("walker.max_queued_dirs", limits::MAX_QUEUED_DIRS),
            ("walker.max_export_secs", limits::MAX_EXPORT_SECS),
            ("scanner.tasks", limits::SCANNER_TASKS),
            ("scanner.max_scan_size", limits::MAX_SCAN_SIZE),
            ("scanner.read_chunk_size", limits::READ_CHUNK_SIZE),
            ("scanner.task_timeout_secs", limits::TASK_TIMEOUT_SECS),
            ("scanner.retries", limits::RETRIES),
            ("scanner.retry_delay_ms", limits::RETRY_DELAY_MS),
            ("health.min_samples", limits::HEALTH_MIN_SAMPLES),
            ("health.cooldown_secs", limits::COOLDOWN_SECS),
            ("health.max_down_secs", limits::MAX_DOWN_SECS),
            ("shell.op_timeout_secs", limits::OP_TIMEOUT_SECS),
            ("shell.cat_max_bytes", limits::CAT_MAX_BYTES),
            ("shell.completion_timeout_ms", limits::COMPLETION_TIMEOUT_MS),
        ];
        for (key, range) in &rows {
            let (lo, hi) = (*range.start(), *range.end());
            let flag = match super::super::template::flag_for(key) {
                "" => String::new(),
                flag => format!(" ({flag})"),
            };
            let bad = [lo.checked_sub(1), Some(hi + 1)].into_iter().flatten();
            for v in bad {
                assert_eq!(
                    refusal(parse(&format!("{key} = {v}")).validate()),
                    format!(
                        "invalid configuration:\n  {key}{flag}: must be between {lo} and {hi}, got {v}"
                    )
                );
            }
            for v in [lo, hi] {
                let verdict = parse(&format!("{key} = {v}")).validate();
                assert_eq!(refusal(verdict), "", "{key} = {v}");
            }
        }

        let toml = toml::Table::try_from(NifflerConfig::default()).unwrap();
        let numeric: BTreeSet<String> = toml
            .iter()
            .filter_map(|(section, v)| Some((section, v.as_table()?)))
            .flat_map(|(section, keys)| {
                keys.iter()
                    .filter(|(_, v)| v.is_integer())
                    .map(move |(k, _)| format!("{section}.{k}"))
            })
            .filter(|k| k != "auth.uid" && k != "auth.gid")
            .collect();
        let bounded: BTreeSet<String> = rows.iter().map(|(k, _)| (*k).to_owned()).collect();
        assert_eq!(numeric, bounded, "a numeric setting without bounds");
    }

    #[test]
    fn settings_that_make_no_sense_are_refused_under_their_key() {
        const TWO_SCANS: &str = "scope.local_paths (-i/--local-path): local paths cannot be \
                                 combined with NFS targets; run two scans";
        const CLIENT: &str =
            "nfs.client_name (--client-name): must be 1-64 characters of [A-Za-z0-9._-]";
        const PORT: &str = "nfs.privileged_port (--privileged-port): a SOCKS proxy picks the \
                            source port; privileged_port = \"always\" cannot be honored";
        const STDIN: &str = "scope.exclude_file (-X/--exclude-file): only one of \
                             --target-file/--exclude-file may read stdin ('-')";
        let long_name = |n| format!("nfs.client_name = \"{}\"", "x".repeat(n));
        for (text, want) in [
            ("", ""),
            ("scope.local_paths = [\"/d\"]", ""),
            (
                "scope = { local_paths = [\"/d\"], targets = [\"h\"] }",
                TWO_SCANS,
            ),
            (
                "scope = { local_paths = [\"/d\"], target_file = \"t\" }",
                TWO_SCANS,
            ),
            (
                "mode = \"recon\"\nscope.local_paths = [\"/d\"]",
                "mode (-m/--mode): recon only runs NFS discovery; use enumerate or scan for \
                 local paths",
            ),
            ("mode = \"recon\"\nscope.targets = [\"h\"]", ""),
            (
                "scope = { target_file = \"-\", exclude_file = \"-\" }",
                STDIN,
            ),
            ("scope.exclude_file = [\"-\", \"-\"]", STDIN),
            ("scope = { target_file = \"-\", exclude_file = \"x\" }", ""),
            (
                "scope.targets = [\"h\", \" \"]",
                "scope.targets (-t/--target): contains an empty target",
            ),
            (
                "scope.exclude = [\"\"]",
                "scope.exclude (-x/--exclude): contains an empty exclusion",
            ),
            (
                "nfs = { proxy = \"socks5://127.0.0.1:1\", privileged_port = \"always\" }",
                PORT,
            ),
            (
                "nfs = { proxy = \"socks5://127.0.0.1:1\", version = 4 }",
                "",
            ),
            ("nfs.client_name = \"\"", CLIENT),
            ("nfs.client_name = \"two words\"", CLIENT),
            (&long_name(65), CLIENT),
            (&long_name(64), ""),
            (
                "output.db_path = \"\"",
                "output.db_path (-d/--db): must not be empty",
            ),
        ] {
            let want = match want {
                "" => String::new(),
                problem => format!("invalid configuration:\n  {problem}"),
            };
            assert_eq!(refusal(parse(text).validate()), want, "{text}");
        }
        assert!(matches!(
            NifflerConfig::default().require_scope(),
            Err(ConfigError::NoTargets)
        ));
    }

    #[test]
    fn every_problem_is_reported_at_once() {
        let cfg = parse("walker.tasks = 0\nscanner.read_chunk_size = 0\noutput.db_path = \"\"");
        assert_eq!(
            refusal(cfg.validate()),
            "invalid configuration:\n  \
             walker.tasks (--walker-tasks): must be between 1 and 1024, got 0\n  \
             scanner.read_chunk_size (--read-chunk-size): must be between 4096 and 16777216, got 0\n  \
             output.db_path (-d/--db): must not be empty"
        );
    }

    #[test]
    fn a_shell_operation_must_outlast_two_rpcs() {
        let cfg = |rpc: u64, op: u64| {
            parse(&format!(
                "nfs.rpc_timeout_secs = {rpc}\nshell.op_timeout_secs = {op}"
            ))
        };
        assert_eq!(refusal(cfg(60, 121).validate_shell()), "");
        assert_eq!(refusal(cfg(60, 120).validate()), "", "scans never read it");
        assert_eq!(
            refusal(cfg(60, 120).validate_shell()),
            "invalid configuration:\n  shell.op_timeout_secs: must be at least \
             2 x nfs.rpc_timeout_secs + 1 = 121, got 120 (raise it in the --config file or \
             lower --rpc-timeout)"
        );
        assert_eq!(
            refusal(cfg(60, 0).validate_shell()),
            "invalid configuration:\n  shell.op_timeout_secs: must be between 1 and 86400, got 0",
            "reported once"
        );
    }

    #[test]
    fn only_the_default_operation_limit_grows_with_the_rpc_timeout() {
        for (rpc, op, want) in [
            (59, 120, 120),
            (60, 120, 121),
            (3600, 120, 7201),
            (60, 119, 119),
        ] {
            let mut cfg = parse(&format!(
                "nfs.rpc_timeout_secs = {rpc}\nshell.op_timeout_secs = {op}"
            ));
            cfg.fit_default_op_timeout();
            assert_eq!(cfg.shell.op_timeout_secs, want, "{rpc} {op}");
            assert_eq!(cfg.validate_shell().is_ok(), op == 120, "{rpc} {op}");
        }
    }

    #[test]
    fn settings_without_the_expected_effect_are_warned_about() {
        const EXCLUDE: &str = "host exclusions have no effect on a local-path scan";
        for (text, want) in [
            ("", vec![]),
            (
                "scanner.task_timeout_secs = 29",
                vec![
                    "scanner.task_timeout_secs (--task-timeout) is 29, below nfs.rpc_timeout_secs",
                ],
            ),
            ("scanner.task_timeout_secs = 30", vec![]),
            (
                "nfs.dir_timeout_secs = 29",
                vec!["nfs.dir_timeout_secs (--dir-timeout) is 29, below nfs.rpc_timeout_secs"],
            ),
            ("nfs.dir_timeout_secs = 30", vec![]),
            (
                "scope = { local_paths = [\"/x\"], exclude = [\"h\"] }\n\
                 nfs.proxy = \"socks5://127.0.0.1:1\"",
                vec![EXCLUDE, "nfs.proxy (--proxy) has no effect"],
            ),
            (
                "scope = { local_paths = [\"/x\"], exclude_file = \"f\" }",
                vec![EXCLUDE],
            ),
            (
                "scope = { targets = [\"h\"], exclude = [\"i\"] }\n\
                 nfs.proxy = \"socks5://127.0.0.1:1\"",
                vec![],
            ),
            (
                "output = { fail_on = \"yellow\", min_severity = \"red\" }",
                vec!["output.fail_on (--fail-on) is yellow, below output.min_severity"],
            ),
            (
                "output = { fail_on = \"red\", min_severity = \"red\" }",
                vec![],
            ),
            (
                "mode = \"recon\"\noutput.fail_on = \"red\"",
                vec!["output.fail_on (--fail-on) has no effect in recon mode"],
            ),
        ] {
            let got = parse(text).warnings();
            assert_eq!(got.len(), want.len(), "{text}: {got:?}");
            for (got, want) in got.iter().zip(want) {
                assert!(got.starts_with(want), "{text}: {got}");
            }
        }
    }
}
