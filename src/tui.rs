//! A live ratatui dashboard with a plain line-mode fallback for non-interactive contexts.

mod app;
mod display;
mod keys;
mod line;
mod render;
mod reporter;
mod session;
mod summary;
mod terminal;
mod text;
mod theme;
mod view;

#[cfg(test)]
mod tests;

pub use display::{DisplayResolution, EffectiveDisplay, TtyProbe, resolve_display};
pub use reporter::{Reporter, ReporterIo, ReporterOptions, TallySnapshot, TriageCounts};
pub use terminal::{restore_terminal, stderr_size};
