//! The only source of dashboard styles. Without color no fg or bg is set anywhere, so every cell
//! keeps `Color::Reset` and crossterm never emits the `SetColors` reset that would wipe the
//! modifiers.

use ratatui::style::{Color, Modifier, Style};
use tracing::Level;

use crate::core::Triage;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Theme {
    color: bool,
}

impl Theme {
    pub(crate) const fn new(color: bool) -> Self {
        Self { color }
    }

    fn fg(self, c: Color) -> Style {
        if self.color {
            Style::new().fg(c)
        } else {
            Style::new()
        }
    }

    pub(crate) fn triage(self, t: Triage) -> Style {
        match (t, self.color) {
            (Triage::Black, _) => self
                .fg(Color::Red)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED),
            (Triage::Red, _) => self.fg(Color::Red).add_modifier(Modifier::BOLD),
            (Triage::Yellow, true) => self.fg(Color::Yellow),
            (Triage::Yellow, false) => Style::new().add_modifier(Modifier::UNDERLINED),
            (Triage::Green, _) => self.fg(Color::Green),
        }
    }

    pub(crate) fn level(self, l: Level) -> (&'static str, Style) {
        match l {
            Level::ERROR => ("ERR", self.fg(Color::Red).add_modifier(Modifier::BOLD)),
            Level::WARN if self.color => ("WRN", self.fg(Color::Yellow)),
            Level::WARN => ("WRN", Style::new().add_modifier(Modifier::UNDERLINED)),
            Level::INFO => ("INF", Style::new()),
            Level::DEBUG => ("DBG", self.dim()),
            _ => ("TRC", self.dim()),
        }
    }

    pub(crate) fn dim(self) -> Style {
        if self.color {
            Style::new().fg(Color::DarkGray)
        } else {
            Style::new().add_modifier(Modifier::DIM)
        }
    }

    pub(crate) fn bold(self) -> Style {
        Style::new().add_modifier(Modifier::BOLD)
    }

    pub(crate) fn border(self) -> Style {
        self.dim()
    }

    /// The row the paused or scrolled feed is on.
    pub(crate) fn selected(self) -> Style {
        if self.color {
            Style::new().bg(Color::DarkGray)
        } else {
            Style::new().add_modifier(Modifier::REVERSED)
        }
    }
}
