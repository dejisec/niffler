//! Pure: the binary probes the terminal.

use crate::config::DisplayMode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectiveDisplay {
    Tui,
    Line,
}

/// Below this size `auto` uses line output.
pub(crate) const MIN_TUI_COLS: u16 = 80;
pub(crate) const MIN_TUI_ROWS: u16 = 20;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TtyProbe {
    pub stdout_tty: bool,
    pub stderr_tty: bool,
    /// The dashboard reads keys from stdin if it is a terminal, otherwise from `/dev/tty`.
    pub input_tty: bool,
    /// `TERM` unset, empty or `dumb`.
    pub term_dumb: bool,
    /// Whether this process group owns the input terminal; `None` if that cannot be told.
    pub foreground: Option<bool>,
    /// Columns and rows of stderr; only probed when stderr and input are terminals.
    pub size: Option<(u16, u16)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayResolution {
    pub display: EffectiveDisplay,
    /// A forced dashboard with stdout redirected also streams plain lines to stdout.
    pub tee_stdout: bool,
    /// Why a forced `--display tui` was not honored.
    pub fallback: Option<&'static str>,
}

impl DisplayResolution {
    const LINE: Self = Self {
        display: EffectiveDisplay::Line,
        tee_stdout: false,
        fallback: None,
    };
}

/// `auto` needs every stream on a terminal, a usable `TERM`, the foreground process group and
/// room. A forced `--display tui` needs stderr and keyboard input on a terminal and must not be
/// known to run in the background.
#[must_use]
pub fn resolve_display(mode: DisplayMode, p: &TtyProbe) -> DisplayResolution {
    match mode {
        DisplayMode::Plain => DisplayResolution::LINE,
        DisplayMode::Auto => {
            let fits = p
                .size
                .is_some_and(|(c, r)| c >= MIN_TUI_COLS && r >= MIN_TUI_ROWS);
            let tui = p.stdout_tty
                && p.stderr_tty
                && p.input_tty
                && !p.term_dumb
                && p.foreground == Some(true)
                && fits;
            if tui {
                DisplayResolution {
                    display: EffectiveDisplay::Tui,
                    ..DisplayResolution::LINE
                }
            } else {
                DisplayResolution::LINE
            }
        }
        DisplayMode::Tui => {
            let refused = if !p.stderr_tty {
                Some("stderr is not a terminal")
            } else if !p.input_tty {
                Some("no terminal for keyboard input")
            } else if p.foreground == Some(false) {
                Some("running in a background process group")
            } else {
                None
            };
            match refused {
                Some(why) => DisplayResolution {
                    fallback: Some(why),
                    ..DisplayResolution::LINE
                },
                None => DisplayResolution {
                    display: EffectiveDisplay::Tui,
                    tee_stdout: !p.stdout_tty,
                    fallback: None,
                },
            }
        }
    }
}

#[cfg(test)]
mod tests;
