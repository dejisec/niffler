//! The single display/escape grammar.
//!
//! | Input | Form |
//! |---|---|
//! | `\` (only in `escape`/`escape_bytes`) | `\\` |
//! | C0 and DEL | `\xNN` (two lowercase hex digits, always below `\x80`) |
//! | a byte outside valid UTF-8 (only `escape_bytes`) | `\xNN` (always `\x80` or above) |
//! | every other unsafe char | `\u{h…}` (lowercase hex, no padding) |
//!
//! C1 controls use `\u{…}` so they never collide with raw bytes, which keeps `escape_bytes`
//! reversible through `unescape`.

use std::borrow::Cow;
use std::fmt::Write as _;

use chrono::{DateTime, SecondsFormat, Utc};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

/// C0, DEL, C1, U+00AD, U+0600–0605, U+061C, U+06DD, U+070F, U+0890–0891, U+08E2, U+180E,
/// U+200B–200F, U+2028–202E, U+2060–2064, U+2066–206F, U+FEFF, U+FFF9–FFFB, U+110BD, U+110CD,
/// U+13430–1343F, U+1BCA0–1BCA3, U+1D173–1D17A, U+E0001, U+E0020–E007F.
#[must_use]
pub const fn is_unsafe_char(c: char) -> bool {
    matches!(
        c,
        '\u{0}'..='\u{1f}'
            | '\u{7f}'..='\u{9f}'
            | '\u{ad}'
            | '\u{600}'..='\u{605}'
            | '\u{61c}'
            | '\u{6dd}'
            | '\u{70f}'
            | '\u{890}'..='\u{891}'
            | '\u{8e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

fn push_unsafe(out: &mut String, c: char) {
    if c <= '\u{1f}' || c == '\u{7f}' {
        let _ = write!(out, "\\x{:02x}", u32::from(c));
    } else {
        out.extend(c.escape_unicode());
    }
}

fn sanitize_with(s: &str, pass: fn(char) -> bool) -> Cow<'_, str> {
    let hit = |c: char| is_unsafe_char(c) && !pass(c);
    let Some(first) = s.find(hit) else {
        return Cow::Borrowed(s);
    };
    let mut out = String::with_capacity(s.len() + 8);
    out.push_str(&s[..first]);
    for c in s[first..].chars() {
        if hit(c) {
            push_unsafe(&mut out, c);
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// One line for display: every unsafe char escaped; `\` untouched (readable, not reversible).
#[must_use]
pub fn sanitize(s: &str) -> Cow<'_, str> {
    sanitize_with(s, |_| false)
}

/// As [`sanitize`], but `\n` and `\t` pass through (CSV cells, Markdown code blocks, `<pre>`).
#[must_use]
pub fn sanitize_multiline(s: &str) -> Cow<'_, str> {
    sanitize_with(s, |c| c == '\n' || c == '\t')
}

/// Collapses each run of whitespace (including `\n`, `\r`, `\t`, U+0085, U+2028, U+2029) to
/// one space, then sanitizes.
#[must_use]
pub fn one_line(s: &str) -> Cow<'_, str> {
    let mut prev_ws = false;
    let collapses = s.chars().any(|c| {
        let ws = c.is_whitespace();
        let hit = ws && (c != ' ' || prev_ws);
        prev_ws = ws;
        hit
    });
    if !collapses {
        return sanitize(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut in_ws = false;
    for c in s.chars() {
        if c.is_whitespace() {
            if !in_ws {
                out.push(' ');
            }
            in_ws = true;
        } else {
            in_ws = false;
            out.push(c);
        }
    }
    match sanitize(&out) {
        Cow::Borrowed(_) => Cow::Owned(out),
        Cow::Owned(escaped) => Cow::Owned(escaped),
    }
}

/// Reversible display/identifier form of text: `escape_bytes(s.as_bytes())`.
#[must_use]
pub fn escape(s: &str) -> Cow<'_, str> {
    escape_bytes(s.as_bytes())
}

/// Reversible form of arbitrary bytes (non-UTF-8 names, binary excerpts).
#[must_use]
pub fn escape_bytes(b: &[u8]) -> Cow<'_, str> {
    let needs = |c: char| c == '\\' || is_unsafe_char(c);
    if let Ok(s) = std::str::from_utf8(b)
        && !s.contains(needs)
    {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(b.len() + 8);
    escape_bytes_into(&mut out, b);
    Cow::Owned(out)
}

pub fn escape_bytes_into(out: &mut String, b: &[u8]) {
    for chunk in b.utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                out.push_str("\\\\");
            } else if is_unsafe_char(c) {
                push_unsafe(out, c);
            } else {
                out.push(c);
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid escape at byte {at}")]
pub struct UnescapeError {
    pub at: usize,
}

const fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Inverse of [`escape_bytes`]: accepts `\\`, `\xNN` and `\u{h…}`; any other `\` sequence is
/// an error at the byte offset of its backslash.
pub fn unescape(s: &str) -> Result<Vec<u8>, UnescapeError> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        let err = UnescapeError { at: i };
        match b.get(i + 1) {
            Some(b'\\') => {
                out.push(b'\\');
                i += 2;
            }
            Some(b'x') => {
                let (hi, lo) = match b.get(i + 2..i + 4) {
                    Some(&[hi, lo]) => (hex_digit(hi).ok_or(err)?, hex_digit(lo).ok_or(err)?),
                    _ => return Err(err),
                };
                out.push((hi << 4) | lo);
                i += 4;
            }
            Some(b'u') if b.get(i + 2) == Some(&b'{') => {
                let digits_at = i + 3;
                let len = b[digits_at..]
                    .iter()
                    .take(7)
                    .position(|&c| c == b'}')
                    .ok_or(err)?;
                if len == 0 || len > 6 {
                    return Err(err);
                }
                let mut v = 0u32;
                for &d in &b[digits_at..digits_at + len] {
                    v = (v << 4) | u32::from(hex_digit(d).ok_or(err)?);
                }
                let c = char::from_u32(v).ok_or(err)?;
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                i = digits_at + len + 1;
            }
            _ => return Err(err),
        }
    }
    Ok(out)
}

/// Prefixes `'` when the first char is one of `= + - @ \t \r` (spreadsheet formula injection).
#[must_use]
pub fn neutralize_formula(s: &str) -> Cow<'_, str> {
    if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        Cow::Owned(format!("'{s}"))
    } else {
        Cow::Borrowed(s)
    }
}

/// Binary units with one decimal: `"512 B"`, `"1.7 KiB"`.
#[must_use]
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    // 1023.95 would print as "1024.0"; promote it to the next unit instead.
    while value >= 1023.95 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[must_use]
pub fn mode_octal(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

/// `ls`-style permission string (9 chars, with `s`/`S`/`t`/`T`).
#[must_use]
pub fn mode_string(mode: u32) -> String {
    let bit = |m: u32, c: char| if mode & m != 0 { c } else { '-' };
    let exec =
        |x: u32, special: u32, set: char, unset: char| match (mode & x != 0, mode & special != 0) {
            (true, true) => set,
            (false, true) => unset,
            (true, false) => 'x',
            (false, false) => '-',
        };
    [
        bit(0o400, 'r'),
        bit(0o200, 'w'),
        exec(0o100, 0o4000, 's', 'S'),
        bit(0o040, 'r'),
        bit(0o020, 'w'),
        exec(0o010, 0o2000, 's', 'S'),
        bit(0o004, 'r'),
        bit(0o002, 'w'),
        exec(0o001, 0o1000, 't', 'T'),
    ]
    .iter()
    .collect()
}

#[must_use]
pub fn utc_datetime(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M UTC").to_string()
}

#[must_use]
pub fn utc_date(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d").to_string()
}

/// `"2014-04-10T00:22:05Z"`.
#[must_use]
pub fn rfc3339(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

const ELLIPSIS: char = '…';

fn debug_assert_safe(s: &str) {
    debug_assert!(
        !s.chars().any(is_unsafe_char),
        "width helpers take display-safe text: {s:?}"
    );
}

/// Terminal columns of display-safe text.
#[must_use]
pub fn display_width(s: &str) -> usize {
    debug_assert_safe(s);
    UnicodeWidthStr::width(s)
}

/// The longest prefix of `s` that fits in `cols` columns, cut at a char boundary.
fn fit_prefix(s: &str, cols: usize) -> &str {
    let mut used = 0;
    let mut end = 0;
    for (i, c) in s.char_indices() {
        used += c.width().unwrap_or(0);
        if used > cols {
            break;
        }
        end = i + c.len_utf8();
    }
    // Per-char widths can undercount a sequence (a variation selector widens its base char).
    let mut head = &s[..end];
    while UnicodeWidthStr::width(head) > cols {
        let Some((i, _)) = head.char_indices().next_back() else {
            break;
        };
        head = &head[..i];
    }
    head
}

/// The longest suffix of `s` that fits in `cols` columns, cut at a char boundary and without the
/// accents of a letter that was cut off.
fn fit_suffix(s: &str, cols: usize) -> &str {
    let mut used = 0;
    let mut start = s.len();
    for (i, c) in s.char_indices().rev() {
        used += c.width().unwrap_or(0);
        if used > cols {
            break;
        }
        start = i;
    }
    let accent = |c: char| c.width() == Some(0);
    let mut tail = s[start..].trim_start_matches(accent);
    while UnicodeWidthStr::width(tail) > cols {
        let Some(c) = tail.chars().next() else {
            break;
        };
        tail = tail[c.len_utf8()..].trim_start_matches(accent);
    }
    tail
}

/// Cut at a char boundary so the result plus '…' is <= `max_cols` columns.
#[must_use]
pub fn truncate_end(s: &str, max_cols: usize) -> Cow<'_, str> {
    if display_width(s) <= max_cols {
        return Cow::Borrowed(s);
    }
    let Some(cols) = max_cols.checked_sub(1) else {
        return Cow::Borrowed("");
    };
    let mut out = fit_prefix(s, cols).to_owned();
    out.push(ELLIPSIS);
    Cow::Owned(out)
}

/// Keep head and tail with '…' between, result <= `max_cols` columns (keeps the basename visible).
#[must_use]
pub fn elide_middle(s: &str, max_cols: usize) -> Cow<'_, str> {
    if display_width(s) <= max_cols {
        return Cow::Borrowed(s);
    }
    let Some(avail) = max_cols.checked_sub(1) else {
        return Cow::Borrowed("");
    };
    let base = s.rfind('/').map_or(s, |i| &s[i..]);
    let tail_cols = UnicodeWidthStr::width(base).clamp(avail - avail / 2, avail - avail / 4);
    let tail = fit_suffix(s, tail_cols);
    let head = fit_prefix(
        &s[..s.len() - tail.len()],
        avail - UnicodeWidthStr::width(tail),
    );
    Cow::Owned(format!("{head}{ELLIPSIS}{tail}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exactly_the_control_and_invisible_characters_are_unsafe() {
        let all: String = (0..=0x10_ffff).filter_map(char::from_u32).collect();
        let want: Vec<char> = regex::Regex::new(r"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]")
            .unwrap()
            .find_iter(&all)
            .flat_map(|m| m.as_str().chars())
            .collect();
        let got: Vec<char> = all.chars().filter(|&c| is_unsafe_char(c)).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn each_form_escapes_what_it_must_and_keeps_the_rest() {
        // input, sanitize, sanitize_multiline, one_line, escape
        for (s, line, multi, one, reversible) in [
            (
                "é 日本 🔑",
                "é 日本 🔑",
                "é 日本 🔑",
                "é 日本 🔑",
                "é 日本 🔑",
            ),
            (r"a\b", r"a\b", r"a\b", r"a\b", r"a\\b"),
            (
                "a\x1b[2Jb\x07",
                r"a\x1b[2Jb\x07",
                r"a\x1b[2Jb\x07",
                r"a\x1b[2Jb\x07",
                r"a\x1b[2Jb\x07",
            ),
            ("\0\x7f", r"\x00\x7f", r"\x00\x7f", r"\x00\x7f", r"\x00\x7f"),
            (
                "\u{9b}31m",
                r"\u{9b}31m",
                r"\u{9b}31m",
                r"\u{9b}31m",
                r"\u{9b}31m",
            ),
            (
                "gnp\u{202e}exe",
                r"gnp\u{202e}exe",
                r"gnp\u{202e}exe",
                r"gnp\u{202e}exe",
                r"gnp\u{202e}exe",
            ),
            (
                "\u{200b}\u{feff}\u{e0041}",
                r"\u{200b}\u{feff}\u{e0041}",
                r"\u{200b}\u{feff}\u{e0041}",
                r"\u{200b}\u{feff}\u{e0041}",
                r"\u{200b}\u{feff}\u{e0041}",
            ),
            (
                "a\r\n\tb",
                r"a\x0d\x0a\x09b",
                "a\\x0d\n\tb",
                "a b",
                r"a\x0d\x0a\x09b",
            ),
            (
                "a\u{2028}b\u{85}  c",
                r"a\u{2028}b\u{85}  c",
                r"a\u{2028}b\u{85}  c",
                "a b c",
                r"a\u{2028}b\u{85}  c",
            ),
        ] {
            assert_eq!(sanitize(s), line, "sanitize {s:?}");
            assert_eq!(sanitize_multiline(s), multi, "sanitize_multiline {s:?}");
            assert_eq!(one_line(s), one, "one_line {s:?}");
            assert_eq!(escape(s), reversible, "escape {s:?}");
        }
        assert_eq!(escape_bytes(b"a\xffb\xc3"), r"a\xffb\xc3");
        assert_eq!(escape_bytes(b"\xe2\x80\xae\xe2\x80"), r"\u{202e}\xe2\x80");
    }

    #[test]
    fn escaped_bytes_are_display_safe_and_come_back_unchanged() {
        const PIECES: [&[u8]; 10] = [
            b"\\",
            b"\\x",
            b"\\u{",
            "é".as_bytes(),
            "\u{85}".as_bytes(),
            "\u{202e}".as_bytes(),
            "\u{e0041}".as_bytes(),
            b"/",
            b"ff",
            b"\x1b",
        ];
        let mut rng = fastrand::Rng::with_seed(0x4e49_4646);
        for _ in 0..5_000 {
            let mut raw = Vec::new();
            for _ in 0..rng.usize(0..48) {
                if rng.bool() {
                    raw.push(rng.u8(..));
                } else {
                    raw.extend_from_slice(PIECES[rng.usize(..PIECES.len())]);
                }
            }
            let shown = escape_bytes(&raw);
            assert_eq!(unescape(&shown).unwrap(), raw, "{shown:?}");
            assert!(!shown.chars().any(is_unsafe_char), "{shown:?}");
        }
    }

    #[test]
    fn a_malformed_escape_is_refused_at_its_backslash() {
        for (s, at) in [
            (r"\q", 0),
            (r"ab\x", 2),
            (r"\x4", 0),
            (r"\xg0", 0),
            (r"\x+f", 0),
            (r"\\\u{110000}", 2),
            (r"\u{d800}", 0),
            (r"\u{", 0),
            (r"\u{}", 0),
            (r"\u{1234567}", 0),
            (r"\u{+41}", 0),
            (r"\u0041", 0),
            (r"é\", 2),
        ] {
            assert_eq!(unescape(s), Err(UnescapeError { at }), "{s:?}");
        }
        assert_eq!(unescape(r"\xFF\u{1F511}").unwrap(), b"\xff\xf0\x9f\x94\x91");
    }

    #[test]
    fn shortened_text_fits_its_columns_and_keeps_whole_characters() {
        let path = "nfs01:/exports/home/someone/.ssh/id_ed25519";
        for (s, cols, end, middle) in [
            ("abcdef", 6, "abcdef", "abcdef"),
            ("abcdef", 5, "abcd…", "a…def"),
            ("abcdef", 1, "…", "…"),
            ("abcdef", 0, "", ""),
            ("日本語", 6, "日本語", "日本語"),
            ("日本語", 4, "日…", "…語"),
            (path, 20, "nfs01:/exports/home…", "nfs01:/e…/id_ed25519"),
            ("h:/xxxxxxxxxxxxxxx", 9, "h:/xxxxx…", "h:…xxxxxx"),
        ] {
            assert_eq!(truncate_end(s, cols), end, "end of {s:?} in {cols}");
            assert_eq!(elide_middle(s, cols), middle, "middle of {s:?} in {cols}");
        }
        assert_eq!(truncate_end("e\u{301}e\u{301}e\u{301}", 2), "e\u{301}…");
        assert_eq!(elide_middle("e\u{301}e\u{301}e\u{301}", 2), "…e\u{301}");
        // Two-column only as a sequence: the base char alone measures one.
        let hearts = "\u{2764}\u{fe0f}".repeat(6) + "/日本語🔑";
        for cols in 0..=display_width(&hearts) {
            for short in [truncate_end(&hearts, cols), elide_middle(&hearts, cols)] {
                assert!(display_width(&short) <= cols, "{short:?} in {cols}");
                assert!(!short.contains("…\u{fe0f}"), "{short:?} in {cols}");
            }
        }
    }

    #[test]
    fn sizes_and_modes_read_like_ls() {
        for (bytes, want) in [
            (0, "0 B"),
            (1023, "1023 B"),
            (1741, "1.7 KiB"),
            (1024 * 1024 - 1, "1.0 MiB"),
            (u64::MAX, "16.0 EiB"),
        ] {
            assert_eq!(human_size(bytes), want, "{bytes}");
        }
        for (mode, octal, letters) in [
            (0o100_640, "0640", "rw-r-----"),
            (0o4755, "4755", "rwsr-xr-x"),
            (0o2711, "2711", "rwx--s--x"),
            (0o1777, "1777", "rwxrwxrwt"),
            (0o7644, "7644", "rwSr-Sr-T"),
        ] {
            assert_eq!(mode_octal(mode), octal);
            assert_eq!(mode_string(mode), letters, "{octal}");
        }
    }
}
