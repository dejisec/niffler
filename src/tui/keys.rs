//! What a terminal in raw mode sends, as keys. Covers what the dashboard acts on; other known keys
//! come out as `KeyCode::Null`, and mouse, focus and other reports as nothing.

use std::time::Duration;

use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

/// Quiet for this long ends a sequence that was cut off, and tells Esc from the start of one.
const SEQUENCE_WAIT: Duration = Duration::from_millis(50);
/// The same for a marked paste without its end marker.
const PASTE_WAIT: Duration = Duration::from_secs(1);
/// A longer sequence is no key.
const MAX_PARAMS: usize = 32;

#[derive(Debug, Default)]
pub(crate) struct KeyParser {
    state: State,
    /// Inside a marked paste, whose text is not typed.
    pasting: bool,
}

#[derive(Debug, Default)]
enum State {
    #[default]
    Ground,
    Esc,
    Csi(Vec<u8>),
    Ss3,
    Skip(u8),
}

impl KeyParser {
    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Vec<KeyEvent> {
        let mut keys = Vec::new();
        for &b in bytes {
            let key = self.step(b);
            if !self.pasting {
                keys.extend(key);
            }
        }
        keys
    }

    /// How long the terminal must be quiet before `flush` is due; `None` when nothing is unfinished.
    pub(crate) fn patience(&self) -> Option<Duration> {
        match self.state {
            _ if self.pasting => Some(PASTE_WAIT),
            State::Ground => None,
            _ => Some(SEQUENCE_WAIT),
        }
    }

    /// Gives up on what is unfinished: a lone ESC was the Esc key, the rest was no key.
    pub(crate) fn flush(&mut self) -> Option<KeyEvent> {
        let was = std::mem::take(self);
        (matches!(was.state, State::Esc) && !was.pasting).then(|| KeyCode::Esc.into())
    }

    fn step(&mut self, b: u8) -> Option<KeyEvent> {
        match std::mem::take(&mut self.state) {
            State::Ground => self.ground(b),
            State::Esc => match b {
                b'[' => self.to(State::Csi(Vec::new())),
                b'O' => self.to(State::Ss3),
                0x1b => {
                    self.state = State::Esc;
                    Some(KeyCode::Esc.into())
                }
                _ => self.ground(b).map(|mut key| {
                    key.modifiers |= KeyModifiers::ALT;
                    key
                }),
            },
            State::Csi(mut params) => match b {
                0x20..=0x3f => {
                    if params.len() <= MAX_PARAMS {
                        params.push(b);
                    }
                    self.to(State::Csi(params))
                }
                0x40..=0x7e => self.csi(&params, b),
                _ => self.ground(b),
            },
            State::Ss3 => match b {
                0x20..=0x7e => letter(b).map(Into::into),
                _ => self.ground(b),
            },
            State::Skip(n) => {
                if n > 1 {
                    self.state = State::Skip(n - 1);
                }
                None
            }
        }
    }

    fn to(&mut self, state: State) -> Option<KeyEvent> {
        self.state = state;
        None
    }

    /// A control byte is never swallowed by a sequence it interrupts, so Ctrl-C always works.
    fn ground(&mut self, b: u8) -> Option<KeyEvent> {
        let ctrl = |c| Some(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
        match b {
            0x1b => self.to(State::Esc),
            b'\r' => Some(KeyCode::Enter.into()),
            b'\t' => Some(KeyCode::Tab.into()),
            0x00 => ctrl(' '),
            0x01..=0x1a => ctrl(char::from(b'a' + b - 1)),
            0x1c => ctrl('\\'),
            0x20..=0x7e => Some(KeyCode::Char(char::from(b)).into()),
            // Backspace, or the first byte of a character outside ASCII.
            0x7f | 0xc0..=0xff => Some(KeyCode::Null.into()),
            0x1d..=0x1f | 0x80..=0xbf => None,
        }
    }

    fn csi(&mut self, params: &[u8], last: u8) -> Option<KeyEvent> {
        if params.len() > MAX_PARAMS || matches!(params.first(), Some(b'<'..=b'?')) {
            return None;
        }
        if last == b'M' && params.is_empty() {
            // An old-style mouse report: three bytes of any value follow.
            return self.to(State::Skip(3));
        }
        let params = std::str::from_utf8(params).ok()?;
        let mut fields = params.split(';').map(|field| field.split(':'));
        let mut number = || {
            let mut parts = fields.next()?.map(|n| n.parse::<u32>().ok());
            Some((parts.next()?, parts.next().flatten()))
        };
        let code = number().and_then(|(code, _)| code);
        let (bits, kind) = number().unwrap_or_default();
        let bits = bits.unwrap_or(1).saturating_sub(1);
        let mut modifiers = KeyModifiers::NONE;
        for (bit, modifier) in [
            (1, KeyModifiers::SHIFT),
            (2, KeyModifiers::ALT),
            (4, KeyModifiers::CONTROL),
        ] {
            modifiers.set(modifier, bits & bit != 0);
        }
        let kind = match kind {
            Some(2) => KeyEventKind::Repeat,
            Some(3) => KeyEventKind::Release,
            _ => KeyEventKind::Press,
        };
        let key = match (last, code) {
            (b'~', Some(200 | 201)) => {
                self.pasting = code == Some(200);
                return None;
            }
            (b'~', Some(1 | 7)) => KeyCode::Home,
            (b'~', Some(4 | 8)) => KeyCode::End,
            (b'~', Some(5)) => KeyCode::PageUp,
            (b'~', Some(6)) => KeyCode::PageDown,
            (b'~', _) => KeyCode::Null,
            (b'u', Some(27)) => KeyCode::Esc,
            (b'u', Some(13)) => KeyCode::Enter,
            // Function, keypad and modifier keys.
            (b'u', Some(0xe000..=0xf8ff)) => KeyCode::Null,
            (b'u', Some(code)) => {
                let c = char::from_u32(code)?;
                let upper = modifiers.contains(KeyModifiers::SHIFT)
                    && !modifiers.contains(KeyModifiers::CONTROL);
                KeyCode::Char(if upper { c.to_ascii_uppercase() } else { c })
            }
            (b'R', _) => return None,
            _ => letter(last)?,
        };
        Some(KeyEvent::new_with_kind(key, modifiers, kind))
    }
}

/// The last byte of a cursor or function key sequence.
const fn letter(b: u8) -> Option<KeyCode> {
    Some(match b {
        b'A' => KeyCode::Up,
        b'B' => KeyCode::Down,
        b'H' => KeyCode::Home,
        b'F' => KeyCode::End,
        b'C' | b'D' | b'P'..=b'S' | b'Z' => KeyCode::Null,
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
