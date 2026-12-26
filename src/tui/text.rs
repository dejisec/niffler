use std::time::Duration;

use crate::core::display::{escape, is_unsafe_char};

/// `04:07` below one hour, `1:15:12` from one hour up.
pub(crate) fn fmt_clock(d: Duration) -> String {
    let s = d.as_secs();
    if s < 3600 {
        format!("{:02}:{:02}", s / 60, s % 60)
    } else {
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    }
}

/// `4s`, `1m04s`, `1h15m12s`.
pub(crate) fn fmt_duration(d: Duration) -> String {
    let s = d.as_secs();
    match (s / 3600, s / 60 % 60, s % 60) {
        (0, 0, sec) => format!("{sec}s"),
        (0, m, sec) => format!("{m}m{sec:02}s"),
        (h, m, sec) => format!("{h}h{m:02}m{sec:02}s"),
    }
}

/// The argument bare when it is only `[A-Za-z0-9_./+:,@%=-]`, otherwise in single quotes.
pub(crate) fn shell_quote(s: &str) -> String {
    let bare = |c: char| c.is_ascii_alphanumeric() || "_./+:,@%=-".contains(c);
    if !s.is_empty() && s.chars().all(bare) {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

/// The `--db` argument of a pasteable `niffler serve` hint. A path a terminal may show is quoted
/// as it is; one with unsafe characters can only be shown escaped, which no shell reverses. A
/// leading `-` would make it an option, quoted or not.
pub(crate) fn serve_db_arg(path: &str) -> String {
    let dir = if path.starts_with('-') { "./" } else { "" };
    if path.contains(is_unsafe_char) {
        shell_quote(&format!("{dir}{}", escape(path)))
    } else {
        shell_quote(&format!("{dir}{path}"))
    }
}
