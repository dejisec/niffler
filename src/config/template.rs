//! The `scan --print-config` template: every key, its flag and a one-line doc, in the TOML layout.

use std::fmt::Write as _;

use super::defaults;
use super::error::ConfigError;
use super::model::NifflerConfig;

pub(crate) struct KeyDoc {
    pub section: &'static str,
    pub key: &'static str,
    pub flag: &'static str,
    pub doc: &'static str,
    pub example: Option<&'static str>,
}

const fn k(
    section: &'static str,
    key: &'static str,
    flag: &'static str,
    doc: &'static str,
    example: Option<&'static str>,
) -> KeyDoc {
    KeyDoc {
        section,
        key,
        flag,
        doc,
        example,
    }
}

pub(crate) const SECTIONS: &[&str] = &[
    "scope",
    "nfs",
    "auth",
    "discovery",
    "walker",
    "scanner",
    "health",
    "rules",
    "output",
    "shell",
];

pub(crate) const KEYS: &[KeyDoc] = &[
    k(
        "",
        "mode",
        "-m/--mode",
        "recon (list and check exports) | enumerate (also walk them and match names and metadata) | scan (also read files)",
        None,
    ),
    k(
        "scope",
        "targets",
        "-t/--target",
        "addresses, host names, CIDRs, ranges, or single exports as HOST:/EXPORT",
        Some(r#"["10.0.0.0/24", "10.0.1.5-20", "nfs01.corp", "nfs02:/vol/data"]"#),
    ),
    k(
        "scope",
        "target_file",
        "-T/--target-file",
        "file with one target per line (\"-\" reads stdin)",
        Some(r#""targets.txt""#),
    ),
    k(
        "scope",
        "exclude",
        "-x/--exclude",
        "hosts never to scan: addresses, host names, CIDRs or ranges",
        Some(r#"["10.0.0.1"]"#),
    ),
    k(
        "scope",
        "exclude_file",
        "-X/--exclude-file",
        "files with one excluded host per line (\"-\" reads stdin)",
        Some(r#"["exclude.txt"]"#),
    ),
    k(
        "scope",
        "local_paths",
        "-i/--local-path",
        "scan local files or folders instead of NFS targets",
        Some(r#"["/mnt/share"]"#),
    ),
    k(
        "nfs",
        "version",
        "--nfs-version",
        "auto (NFSv3 where offered, otherwise NFSv4) | 3 | 4",
        None,
    ),
    k(
        "nfs",
        "privileged_port",
        "--privileged-port",
        "connect from a port below 1024: auto (as root, or on Linux with CAP_NET_BIND_SERVICE) | always | never",
        None,
    ),
    k(
        "nfs",
        "proxy",
        "--proxy",
        "SOCKS5 proxy for all NFS traffic: socks5://HOST:PORT looks up names here; socks5h://HOST:PORT and a plain HOST:PORT leave that to the proxy; no user names or passwords",
        Some(r#""socks5://127.0.0.1:1080""#),
    ),
    k(
        "nfs",
        "connect_timeout_secs",
        "--connect-timeout",
        "seconds to wait for each TCP connection, name lookup and proxy included",
        None,
    ),
    k(
        "nfs",
        "rpc_timeout_secs",
        "--rpc-timeout",
        "seconds to wait for each server reply",
        None,
    ),
    k(
        "nfs",
        "dir_timeout_secs",
        "--dir-timeout",
        "seconds to list one directory",
        None,
    ),
    k(
        "nfs",
        "max_dir_entries",
        "--max-dir-entries",
        "entries to read per directory; the rest are skipped",
        None,
    ),
    k(
        "nfs",
        "max_reply_bytes",
        "--max-reply-bytes",
        "largest server reply to accept, in bytes; protects memory from a hostile server",
        None,
    ),
    k(
        "nfs",
        "client_name",
        "--client-name",
        "client host name to send to the server; the server may log it",
        None,
    ),
    k(
        "nfs",
        "max_connections_per_host",
        "--max-connections-per-host",
        "NFS connections per host, shared by walking and reading",
        None,
    ),
    k("auth", "uid", "--uid", "UID to present to the server", None),
    k("auth", "gid", "--gid", "GID to present to the server", None),
    k(
        "auth",
        "uid_cycle",
        "--uid-cycle/--no-uid-cycle",
        "scans only: try a denied file or directory again as its owner, then as other UIDs seen in the top directory of the export (the shell uses auto_cycle in [shell])",
        None,
    ),
    k(
        "auth",
        "max_uid_attempts",
        "--max-uid-attempts",
        "identities to try per file or directory, counting uid and the owner",
        None,
    ),
    k(
        "discovery",
        "tasks",
        "--discovery-tasks",
        "NFS servers to list and check at once",
        None,
    ),
    k(
        "discovery",
        "timeout_secs",
        "--discovery-timeout",
        "seconds for each name lookup, portmapper query or export list",
        None,
    ),
    k(
        "discovery",
        "check_subtree_escape",
        "--check-subtree-escape/--no-check-subtree-escape",
        "test whether a client can leave an export and reach the rest of its filesystem (Linux servers, NFSv3)",
        None,
    ),
    k(
        "discovery",
        "root_squash_probe",
        "--root-squash-probe/--no-root-squash-probe",
        "check for no_root_squash by asking what uid 0 and nobody may do; changes nothing on the server but can show up in its logs",
        None,
    ),
    k(
        "discovery",
        "max_targets",
        "--max-targets",
        "refuse targets that expand to more addresses than this",
        None,
    ),
    k(
        "discovery",
        "unchecked_proxy_names",
        "--unchecked-proxy-names/--no-unchecked-proxy-names",
        "with a proxy, scan named targets even if an excluded address could be among them",
        None,
    ),
    k(
        "discovery",
        "probe_concurrency",
        "--probe-concurrency",
        "addresses to probe for NFS at once, on ports 111 and 2049",
        None,
    ),
    k(
        "discovery",
        "probe_timeout_ms",
        "--probe-timeout",
        "milliseconds to wait for each TCP connection while probing and fetching the export list",
        None,
    ),
    k(
        "walker",
        "tasks",
        "--walker-tasks",
        "exports to walk at once, across all hosts",
        None,
    ),
    k(
        "walker",
        "max_depth",
        "--max-depth",
        "directory levels to list per export; 1 lists only its root",
        None,
    ),
    k(
        "walker",
        "parallel_dirs",
        "--parallel-dirs",
        "directories to list at once per export, at most nfs.max_connections_per_host",
        None,
    ),
    k(
        "walker",
        "retries",
        "--walk-retries",
        "retries per directory after a timeout, lost connection or temporary server error",
        None,
    ),
    k(
        "walker",
        "retry_delay_ms",
        "--walk-retry-delay",
        "longest wait before the first of these retries, in milliseconds; doubles each time, up to 30 s",
        None,
    ),
    k(
        "walker",
        "max_dirs_per_export",
        "--max-dirs-per-export",
        "stop walking an export after finding this many directories; it is then marked partial",
        None,
    ),
    k(
        "walker",
        "max_files_per_export",
        "--max-files-per-export",
        "stop walking an export after finding this many files; it is then marked partial",
        None,
    ),
    k(
        "walker",
        "max_queued_dirs",
        "--max-queued-dirs",
        "directories that can wait to be listed per export; while full, newly found ones are skipped and the export is marked partial",
        None,
    ),
    k(
        "walker",
        "max_export_secs",
        "--max-export-time",
        "stop walking an export after this many seconds; it is then marked partial",
        None,
    ),
    k(
        "scanner",
        "tasks",
        "--scanner-tasks",
        "files to read at once, across all hosts",
        None,
    ),
    k(
        "scanner",
        "max_scan_size",
        "--max-scan-size",
        "bytes to read per file; larger files are scanned up to this size",
        None,
    ),
    k(
        "scanner",
        "read_chunk_size",
        "--read-chunk-size",
        "largest read request, in bytes; more than 1048576 has no effect",
        None,
    ),
    k(
        "scanner",
        "task_timeout_secs",
        "--task-timeout",
        "seconds to spend reading one file, retries included; waiting for a connection does not count",
        None,
    ),
    k(
        "scanner",
        "retries",
        "--scan-retries",
        "retries per file after a timeout, lost connection or temporary server error",
        None,
    ),
    k(
        "scanner",
        "retry_delay_ms",
        "--scan-retry-delay",
        "longest wait before the first of these retries, in milliseconds; doubles each time, up to 30 s",
        None,
    ),
    k(
        "health",
        "min_samples",
        "--health-min-samples",
        "operations needed before a host can be paused; it is paused when 80% of them in the last minute got no answer",
        None,
    ),
    k(
        "health",
        "cooldown_secs",
        "--health-cooldown",
        "seconds to pause a host before trying it again; doubles after each failed try, up to 64 times this value",
        None,
    ),
    k(
        "health",
        "max_down_secs",
        "--health-max-down",
        "give up on a host at the first failed try after this many seconds; its remaining files are skipped and counted",
        None,
    ),
    k(
        "rules",
        "dir",
        "-r/--rules-dir",
        "use the rules in this directory instead of the built-in ones",
        Some(r#""/opt/niffler/rules""#),
    ),
    k(
        "rules",
        "extra",
        "-R/--extra-rules",
        "add the rules in this directory to the built-in ones, or to those of dir; a rule with the same name is replaced",
        Some(r#""extra-rules""#),
    ),
    k(
        "output",
        "db_path",
        "-d/--db",
        "database to record into",
        None,
    ),
    k(
        "output",
        "min_severity",
        "-b/--min-severity",
        "lowest severity to report: green | yellow | red | black",
        None,
    ),
    k(
        "output",
        "display",
        "--display",
        "auto (dashboard on a terminal, otherwise lines) | tui | plain",
        None,
    ),
    k(
        "output",
        "linger",
        "--linger/--no-linger",
        "keep the dashboard open after a completed scan until you press q, Enter, Esc or Ctrl-C, or press no key for 10 minutes",
        None,
    ),
    k(
        "output",
        "fail_on",
        "--fail-on",
        "exit 3 if this scan records a finding at this severity or higher: green | yellow | red | black; leave it out to turn this off",
        Some(r#""red""#),
    ),
    k(
        "shell",
        "history",
        "",
        "keep the shell's command history",
        None,
    ),
    k(
        "shell",
        "history_file",
        "",
        "history file; unset = $HOME/.niffler_history (no history when HOME is unset)",
        Some(r#""shell_history""#),
    ),
    k(
        "shell",
        "op_timeout_secs",
        "",
        "seconds one shell operation may take in total; at least 2 x nfs.rpc_timeout_secs + 1, which the default follows",
        None,
    ),
    k(
        "shell",
        "cat_max_bytes",
        "",
        "bytes cat prints before it stops (0 = no limit; cat -m overrides)",
        None,
    ),
    k(
        "shell",
        "auto_cycle",
        "shell --uid-cycle/--no-uid-cycle",
        "start with uid auto on: try a denied read again as the owner, then as harvested UIDs",
        None,
    ),
    k(
        "shell",
        "complete_remote",
        "",
        "tab-complete remote names (one listing per directory, cached 30 s)",
        None,
    ),
    k(
        "shell",
        "completion_timeout_ms",
        "",
        "milliseconds before a remote completion gives up",
        None,
    ),
];

/// The flag for a TOML key path such as `scanner.tasks`, or `""` when it has none.
pub(crate) fn flag_for(key_path: &str) -> &'static str {
    let (section, key) = key_path.split_once('.').unwrap_or(("", key_path));
    KEYS.iter()
        .find(|d| d.section == section && d.key == key)
        .map_or("", |d| d.flag)
}

/// Fails when a value has no TOML form (a non-UTF-8 path).
pub(crate) fn render(cfg: &NifflerConfig) -> Result<String, ConfigError> {
    let mut out = format!(
        "# Niffler {} configuration\n\
         # Load with: niffler scan -c <file>  or  niffler shell --config <file>\n\
         # (flags on the command line override values here; -x and -X add to the exclusions)\n\
         # Relative paths in this file are resolved against this file's directory.\n\
         # Without an output.db_path line the database is niffler.db in the current directory.\n",
        env!("CARGO_PKG_VERSION")
    );
    let table = match toml::Value::try_from(cfg) {
        Ok(toml::Value::Table(t)) => t,
        Ok(_) => return Err(ConfigError::Template("not a TOML table".to_owned())),
        Err(e) => return Err(ConfigError::Template(e.to_string())),
    };
    for section in std::iter::once("").chain(SECTIONS.iter().copied()) {
        let values = if section.is_empty() {
            Some(&table)
        } else {
            let _ = write!(out, "\n[{section}]\n");
            table.get(section).and_then(toml::Value::as_table)
        };
        for doc in KEYS.iter().filter(|d| d.section == section) {
            let _ = match doc.flag {
                "" => writeln!(out, "\n# {}", doc.doc),
                flag => writeln!(out, "\n# {} ({flag})", doc.doc),
            };
            let value = values.and_then(|v| v.get(doc.key));
            match (value, doc.example) {
                (Some(v), _) if is_default_db_path(doc, v) => {
                    let _ = writeln!(out, "# {} = {v}", doc.key);
                }
                (Some(toml::Value::Array(a)), Some(example)) if a.is_empty() => {
                    let _ = writeln!(out, "# e.g. {} = {example}\n{} = []", doc.key, doc.key);
                }
                (Some(v), _) => {
                    let _ = writeln!(out, "{} = {v}", doc.key);
                }
                (None, example) => {
                    let _ = writeln!(out, "# {} = {}", doc.key, example.unwrap_or("\"\""));
                }
            }
        }
    }
    Ok(out)
}

fn is_default_db_path(doc: &KeyDoc, v: &toml::Value) -> bool {
    doc.section == "output" && doc.key == "db_path" && v.as_str() == Some(defaults::DB_FILE)
}

impl NifflerConfig {
    pub fn to_template(&self) -> Result<String, ConfigError> {
        render(self)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::*;

    /// Every key, each away from its default.
    const EVERY_KEY: &str = r#"
mode = "enumerate"
[scope]
targets = ["10.0.0.0/30", "nfs01"]
target_file = "/t/targets \"1\".txt"
exclude = ["10.0.0.1"]
exclude_file = ["-", "/t/x.txt"]
local_paths = ["/mnt/é"]
[nfs]
version = "3"
privileged_port = "never"
proxy = "socks5h://proxy.corp:1080"
connect_timeout_secs = 3
rpc_timeout_secs = 7
dir_timeout_secs = 60
max_dir_entries = 10
max_reply_bytes = 65536
client_name = "ws01"
max_connections_per_host = 2
[auth]
uid = 1000
gid = 1001
uid_cycle = false
max_uid_attempts = 9
[discovery]
tasks = 4
timeout_secs = 2
check_subtree_escape = true
root_squash_probe = false
max_targets = 4096
unchecked_proxy_names = true
probe_concurrency = 16
probe_timeout_ms = 500
[walker]
tasks = 3
max_depth = 4
parallel_dirs = 2
retries = 0
retry_delay_ms = 1
max_dirs_per_export = 10
max_files_per_export = 20
max_queued_dirs = 1000
max_export_secs = 60
[scanner]
tasks = 6
max_scan_size = 100
read_chunk_size = 8192
task_timeout_secs = 9
retries = 1
retry_delay_ms = 2
[health]
min_samples = 3
cooldown_secs = 5
max_down_secs = 600
[rules]
dir = "/r"
extra = "/e"
[output]
db_path = "/x/y.db"
min_severity = "yellow"
display = "plain"
linger = false
fail_on = "black"
[shell]
history = false
history_file = "/h/history"
op_timeout_secs = 300
cat_max_bytes = 0
auto_cycle = true
complete_remote = false
completion_timeout_ms = 100
"#;

    fn parse(text: &str) -> NifflerConfig {
        NifflerConfig::from_toml_str(text, None).unwrap_or_else(|e| panic!("{e}\n{text}"))
    }

    fn values(cfg: &NifflerConfig) -> Vec<(String, toml::Value)> {
        let mut out = Vec::new();
        for (name, v) in toml::Table::try_from(cfg).unwrap() {
            match v {
                toml::Value::Table(keys) => {
                    out.extend(keys.into_iter().map(|(k, v)| (format!("{name}.{k}"), v)));
                }
                v => out.push((name, v)),
            }
        }
        out
    }

    #[test]
    fn a_template_loads_back_as_the_same_configuration() {
        let full = parse(EVERY_KEY);
        let default = NifflerConfig::default();
        for pair in values(&full) {
            assert!(!values(&default).contains(&pair), "{pair:?} is a default");
        }
        for cfg in [default, full] {
            let text = cfg.to_template().unwrap();
            assert_eq!(parse(&text), cfg, "{text}");
        }
    }

    #[test]
    fn every_key_is_documented_once_with_a_value_that_loads() {
        let keys: BTreeSet<String> = values(&parse(EVERY_KEY))
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let path = |d: &KeyDoc| format!("{}.{}", d.section, d.key);
        let documented: Vec<String> = KEYS
            .iter()
            .map(|d| path(d).trim_start_matches('.').to_owned())
            .collect();
        assert_eq!(documented.len(), keys.len(), "a key is documented twice");
        assert_eq!(documented.into_iter().collect::<BTreeSet<_>>(), keys);

        let text = NifflerConfig::default().to_template().unwrap();
        for d in KEYS {
            assert!(text.contains(&format!("\n# {}", d.doc)), "{}", path(d));
            let Some(example) = d.example else {
                continue;
            };
            let shown = format!("{} = {example}\n", d.key);
            assert!(text.contains(&shown), "{} shows no example", path(d));
            parse(&format!("[{}]\n{shown}", d.section));
        }
    }

    #[test]
    fn a_default_template_leaves_the_database_in_the_working_directory() {
        let text = NifflerConfig::default().to_template().unwrap();
        let cfg = NifflerConfig::from_toml_str(&text, Some(Path::new("/etc/niffler"))).unwrap();
        assert_eq!(cfg, NifflerConfig::default());
    }

    #[test]
    fn a_path_toml_cannot_hold_is_an_error() {
        let mut cfg = NifflerConfig::default();
        let path = Path::new(std::ffi::OsStr::from_bytes(b"x\xffy"));
        cfg.scope.local_paths = vec![path.to_owned()];
        assert!(matches!(cfg.to_template(), Err(ConfigError::Template(_))));
    }
}
