//! Faults the binary injects for the PTY tests (`tests/e2e/terminal.rs`). `NIFFLER_TEST_FAILPOINT`
//! is a comma list of names, read once per process.

use std::sync::OnceLock;

pub const FAILPOINT_VAR: &str = "NIFFLER_TEST_FAILPOINT";
pub const PIDFILE_VAR: &str = "NIFFLER_TEST_PIDFILE";

#[must_use]
pub fn hit(name: &str) -> bool {
    static ACTIVE: OnceLock<Vec<String>> = OnceLock::new();
    ACTIVE
        .get_or_init(|| parse(&std::env::var(FAILPOINT_VAR).unwrap_or_default()))
        .iter()
        .any(|n| n == name)
}

pub fn write_pidfile() {
    if let Some(path) = std::env::var_os(PIDFILE_VAR) {
        let _ = std::fs::write(path, std::process::id().to_string());
    }
}

fn parse(list: &str) -> Vec<String> {
    list.split(',')
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
        .collect()
}
