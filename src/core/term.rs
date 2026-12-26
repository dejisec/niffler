//! Per-stream color decisions and ANSI styling for plain terminal output.

use std::ffi::OsStr;
use std::io::IsTerminal;

use anstyle::{AnsiColor, Style};

use super::Triage;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Colors {
    pub stdout: bool,
    pub stderr: bool,
}

impl Colors {
    #[must_use]
    pub fn detect() -> Self {
        Self {
            stdout: color_enabled(std::io::stdout().is_terminal()),
            stderr: color_enabled(std::io::stderr().is_terminal()),
        }
    }
}

#[must_use]
pub fn color_enabled(stream_is_tty: bool) -> bool {
    color_enabled_from(
        stream_is_tty,
        std::env::var_os("TERM").as_deref(),
        std::env::var_os("NO_COLOR").as_deref(),
        std::env::var_os("CLICOLOR_FORCE").as_deref(),
    )
}

/// `CLICOLOR_FORCE` (non-empty, not `0`) forces color; a non-empty `NO_COLOR` disables it (an
/// empty one does not, per no-color.org); otherwise the stream must be a terminal with a `TERM`
/// that is set, non-empty and not `dumb`.
#[must_use]
pub fn color_enabled_from(
    stream_is_tty: bool,
    term: Option<&OsStr>,
    no_color: Option<&OsStr>,
    force: Option<&OsStr>,
) -> bool {
    if force.is_some_and(|f| !f.is_empty() && f != "0") {
        return true;
    }
    if no_color.is_some_and(|v| !v.is_empty()) {
        return false;
    }
    stream_is_tty && term.is_some_and(|t| !t.is_empty() && t != "dumb")
}

#[must_use]
pub const fn triage_ansi(t: Triage) -> Style {
    let red = Some(anstyle::Color::Ansi(AnsiColor::Red));
    match t {
        Triage::Black => Style::new().fg_color(red).bold().invert(),
        Triage::Red => Style::new().fg_color(red).bold(),
        Triage::Yellow => Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Yellow))),
        Triage::Green => Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Green))),
    }
}

#[must_use]
pub fn paint(text: &str, style: Style, enabled: bool) -> String {
    if !enabled || style == Style::new() {
        return text.to_owned();
    }
    format!("{}{text}{}", style.render(), style.render_reset())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn color_needs_a_capable_terminal_unless_the_environment_decides() {
        let xterm = Some("xterm-256color");
        for (tty, term, no_color, force, want) in [
            (true, xterm, None, None, true),
            (false, xterm, None, None, false),
            (true, None, None, None, false),
            (true, Some(""), None, None, false),
            (true, Some("dumb"), None, None, false),
            (true, xterm, Some("1"), None, false),
            (true, xterm, Some(""), None, true),
            (false, None, Some("1"), Some("1"), true),
            (true, xterm, Some("1"), Some("0"), false),
            (false, xterm, None, Some("0"), false),
            (false, xterm, None, Some(""), false),
        ] {
            let [t, n, f] = [term, no_color, force].map(|v| v.map(OsStr::new));
            assert_eq!(
                color_enabled_from(tty, t, n, f),
                want,
                "tty={tty} TERM={term:?} NO_COLOR={no_color:?} CLICOLOR_FORCE={force:?}"
            );
        }
    }

    #[test]
    fn painted_text_resets_its_style_and_unpainted_text_has_no_escape() {
        let red = triage_ansi(Triage::Red);
        assert_eq!(paint("RED", red, true), "\x1b[1m\x1b[31mRED\x1b[0m");
        assert_eq!(paint("RED", red, false), "RED");
    }
}
