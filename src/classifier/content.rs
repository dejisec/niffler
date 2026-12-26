//! The crate's single content decoder: BOM and BOM-less UTF-16 detection, a ratio-based
//! binary test that ignores zero-filled holes, and one borrowed-or-owned text per file.

use std::borrow::Cow;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Utf8,
    /// Invalid sequences became U+FFFD (legacy 8-bit text).
    Utf8Lossy,
    Utf16Le,
    Utf16Be,
    /// No text view; only bytes rules run.
    Binary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DecodeHint {
    #[default]
    Auto,
    /// Never `Binary` (vim swap files hold text between NULs).
    Lenient,
}

/// Bytes sniffed for UTF-16 and binary content.
const SNIFF_LEN: usize = 8192;
const MIN_UTF16_SNIFF: usize = 16;
/// A run of at least this many NULs is a hole (a zero-filled block after an unclean shutdown).
const HOLE_RUN: usize = 64;
/// How far the binary sample may extend past holes to collect `SNIFF_LEN` other bytes.
const HOLE_WINDOW: usize = 64 * 1024;

#[derive(Debug)]
pub struct ContentView<'a> {
    raw: &'a [u8],
    text: Option<Cow<'a, str>>,
    encoding: Encoding,
    truncated: bool,
}

impl<'a> ContentView<'a> {
    /// `truncated`: `raw` is a prefix of the file, so a sequence cut at its end is dropped
    /// instead of replaced.
    #[must_use]
    pub fn new(raw: &'a [u8], truncated: bool, hint: DecodeHint) -> Self {
        let (text, encoding) = decode(raw, truncated, hint);
        Self {
            raw,
            text,
            encoding,
            truncated,
        }
    }

    /// The bytes as read, BOM included; `SpanBase::Raw` offsets index this.
    #[must_use]
    pub const fn raw(&self) -> &'a [u8] {
        self.raw
    }

    /// The decoded text, BOM stripped; `SpanBase::Text` offsets index this. `None` iff binary.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        self.text.as_deref()
    }

    #[must_use]
    pub const fn encoding(&self) -> Encoding {
        self.encoding
    }

    #[must_use]
    pub const fn truncated(&self) -> bool {
        self.truncated
    }
}

fn decode(raw: &[u8], truncated: bool, hint: DecodeHint) -> (Option<Cow<'_, str>>, Encoding) {
    if let Some(rest) = raw.strip_prefix(b"\xEF\xBB\xBF") {
        return utf8(rest, truncated);
    }
    if let Some(rest) = raw.strip_prefix(b"\xFF\xFE") {
        return (Some(utf16(rest, truncated, false)), Encoding::Utf16Le);
    }
    if let Some(rest) = raw.strip_prefix(b"\xFE\xFF") {
        return (Some(utf16(rest, truncated, true)), Encoding::Utf16Be);
    }
    let sample = &raw[..raw.len().min(SNIFF_LEN)];
    match sniff_utf16(sample) {
        Some(Encoding::Utf16Be) => return (Some(utf16(raw, truncated, true)), Encoding::Utf16Be),
        Some(_) => return (Some(utf16(raw, truncated, false)), Encoding::Utf16Le),
        None => {}
    }
    if hint == DecodeHint::Auto && is_binary(raw) {
        return (None, Encoding::Binary);
    }
    utf8(raw, truncated)
}

/// UTF-16 without a BOM: one byte of nearly every pair is NUL, the other almost never.
fn sniff_utf16(sample: &[u8]) -> Option<Encoding> {
    if sample.len() < MIN_UTF16_SNIFF {
        return None;
    }
    let pairs = sample.len() / 2;
    let (mut even, mut odd) = (0usize, 0usize);
    for [a, b] in sample.as_chunks::<2>().0 {
        even += usize::from(*a == 0);
        odd += usize::from(*b == 0);
    }
    let mostly = |n: usize| n * 100 >= pairs * 40;
    let rarely = |n: usize| n * 100 <= pairs * 5;
    if mostly(odd) && rarely(even) {
        Some(Encoding::Utf16Le)
    } else if mostly(even) && rarely(odd) {
        Some(Encoding::Utf16Be)
    } else {
        None
    }
}

/// At least 0.5 % NUL, or more than 5 % NUL plus control bytes, over the first `SNIFF_LEN`
/// bytes that are not in a hole, looking at most `HOLE_WINDOW` bytes in. Holes count toward
/// neither; content that is all holes is binary. Invalid UTF-8 does not count: legacy 8-bit
/// encodings are text.
fn is_binary(raw: &[u8]) -> bool {
    let window = &raw[..raw.len().min(HOLE_WINDOW)];
    let (mut kept, mut nul, mut ctrl) = (0usize, 0usize, 0usize);
    let mut i = 0;
    while i < window.len() && kept < SNIFF_LEN {
        if window[i] == 0 {
            let run = window[i..].iter().take_while(|&&b| b == 0).count();
            if run < HOLE_RUN {
                let counted = run.min(SNIFF_LEN - kept);
                nul += counted;
                kept += counted;
            }
            i += run;
            continue;
        }
        match window[i] {
            b'\t' | b'\n' | b'\r' | 0x0c | 0x08 | 0x1b => {}
            0x01..=0x1f | 0x7f => ctrl += 1,
            _ => {}
        }
        kept += 1;
        i += 1;
    }
    if kept == 0 {
        return !window.is_empty();
    }
    (nul > 0 && nul * 200 >= kept) || (nul + ctrl) * 20 > kept
}

fn utf8(bytes: &[u8], truncated: bool) -> (Option<Cow<'_, str>>, Encoding) {
    match std::str::from_utf8(bytes) {
        Ok(s) => (Some(Cow::Borrowed(s)), Encoding::Utf8),
        Err(e) if truncated && e.error_len().is_none() => {
            match std::str::from_utf8(&bytes[..e.valid_up_to()]) {
                Ok(s) => (Some(Cow::Borrowed(s)), Encoding::Utf8),
                Err(_) => (Some(String::from_utf8_lossy(bytes)), Encoding::Utf8Lossy),
            }
        }
        Err(_) => (Some(String::from_utf8_lossy(bytes)), Encoding::Utf8Lossy),
    }
}

fn utf16(bytes: &[u8], truncated: bool, big_endian: bool) -> Cow<'static, str> {
    let mut units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| {
            if big_endian {
                u16::from_be_bytes(pair)
            } else {
                u16::from_le_bytes(pair)
            }
        })
        .collect();
    if truncated && units.last().is_some_and(|u| (0xD800..0xDC00).contains(u)) {
        units.pop();
    }
    Cow::Owned(
        char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(raw: &[u8]) -> (Option<String>, Encoding) {
        let v = ContentView::new(raw, false, DecodeHint::Auto);
        (v.text().map(str::to_owned), v.encoding())
    }

    fn utf16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn utf16be(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(u16::to_be_bytes).collect()
    }

    #[test]
    fn text_encodings_are_detected_with_and_without_a_bom() {
        let text = "<Password><Value>Hunter2xyz</Value></Password>\r\n";
        let (le, be) = (utf16le(text), utf16be(text));
        let cases = [
            ("utf-8", text.into(), Encoding::Utf8),
            (
                "utf-8 bom",
                [b"\xEF\xBB\xBF", text.as_bytes()].concat(),
                Encoding::Utf8,
            ),
            ("le", le.clone(), Encoding::Utf16Le),
            (
                "le bom",
                [b"\xFF\xFE".as_slice(), &le].concat(),
                Encoding::Utf16Le,
            ),
            ("be", be.clone(), Encoding::Utf16Be),
            (
                "be bom",
                [b"\xFE\xFF".as_slice(), &be].concat(),
                Encoding::Utf16Be,
            ),
        ];
        for (label, raw, encoding) in cases {
            assert_eq!(decoded(&raw), (Some(text.into()), encoding), "{label}");
        }
        assert_eq!(decoded(b""), (Some(String::new()), Encoding::Utf8));
        assert_eq!(
            decoded(b"caf\xe9 pass=x"),
            (Some("caf\u{FFFD} pass=x".into()), Encoding::Utf8Lossy)
        );
    }

    #[test]
    fn a_cut_character_at_the_end_of_a_prefix_is_dropped() {
        let utf8 = "pass=\u{e9}\u{1F600}".as_bytes();
        let utf16 = utf16le("password=x\u{1F600}");
        let cases = [
            (
                "utf-8",
                &utf8[..utf8.len() - 2],
                "pass=\u{e9}",
                "pass=\u{e9}\u{FFFD}",
            ),
            (
                "split pair",
                &utf16[..utf16.len() - 2],
                "password=x",
                "password=x\u{FFFD}",
            ),
            (
                "odd byte",
                &utf16[..utf16.len() - 1],
                "password=x",
                "password=x\u{FFFD}",
            ),
        ];
        for (label, raw, prefix, whole) in cases {
            let text = |truncated| {
                let v = ContentView::new(raw, truncated, DecodeHint::Auto);
                v.text().map(str::to_owned)
            };
            assert_eq!(text(true).as_deref(), Some(prefix), "{label}, a prefix");
            assert_eq!(text(false).as_deref(), Some(whole), "{label}, the file");
        }
    }

    #[test]
    fn binary_content_is_told_from_text_with_stray_control_bytes() {
        let nul_at = |len: usize, at: usize| {
            let mut raw = vec![b'a'; len];
            raw[at] = 0;
            raw
        };
        let cases = [
            ("one NUL in 8 KiB", nul_at(8192, 100), false),
            ("one NUL in 100 bytes", nul_at(100, 10), true),
            (
                "coloured log",
                b"\x1b[31mERROR\x1b[0m failed\x08\x0c\n".repeat(20),
                false,
            ),
            ("control bytes", b"ab\x01\x02cdefgh".repeat(20), true),
            (
                "ELF",
                b"\x7fELF\x02\x01\x01\x00\x03\x00password".to_vec(),
                true,
            ),
        ];
        for (label, raw, binary) in cases {
            assert_eq!(decoded(&raw).1 == Encoding::Binary, binary, "{label}");
        }
        let swap = b"b0VIM 9.0\x00\x00\x10\x00password=x\n\x00";
        assert_eq!(decoded(swap), (None, Encoding::Binary));
        let lenient = ContentView::new(swap, false, DecodeHint::Lenient);
        assert_eq!(
            lenient.text(),
            Some("b0VIM 9.0\0\0\u{10}\0password=x\n\0"),
            "a swap file is always text"
        );
    }

    #[test]
    fn zero_filled_holes_do_not_make_a_log_binary() {
        let line = b"Dec 21 03:14:07 host sshd[812]: Accepted password\n";
        let hole = |n: usize| vec![0u8; n];
        let cases = [
            (
                "hole in the middle",
                [line.repeat(40), hole(4096), line.repeat(40)].concat(),
                false,
            ),
            (
                "hole at the start",
                [hole(60 * 1024), line.repeat(90)].concat(),
                false,
            ),
            ("only a hole", hole(4096), true),
            (
                "no text in the first 64 KiB",
                [hole(HOLE_WINDOW), line.repeat(10)].concat(),
                true,
            ),
            (
                "runs shorter than a hole",
                [b"abcdefgh".to_vec(), hole(HOLE_RUN - 1)]
                    .concat()
                    .repeat(200),
                true,
            ),
            (
                "stray NULs around a hole",
                [hole(4096), b"\x02\x00\x3e\x00\x01\x00\x00\x07".repeat(64)].concat(),
                true,
            ),
        ];
        for (label, raw, binary) in cases {
            assert_eq!(decoded(&raw).1 == Encoding::Binary, binary, "{label}");
        }
    }
}
