use KeyCode::{Char, Down, End, Enter, Esc, Home, Null, PageDown, PageUp, Tab, Up};

use super::*;

const NONE: KeyModifiers = KeyModifiers::NONE;
const SHIFT: KeyModifiers = KeyModifiers::SHIFT;
const ALT: KeyModifiers = KeyModifiers::ALT;
const CTRL: KeyModifiers = KeyModifiers::CONTROL;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, NONE)
}

/// Fed in one piece and one byte at a time.
#[track_caller]
fn check(bytes: &[u8], want: &[KeyEvent]) {
    let case = bytes.escape_ascii();
    let mut parser = KeyParser::default();
    assert_eq!(parser.feed(bytes), want, "{case}");
    assert_eq!(parser.patience(), None, "{case}");
    let split: Vec<_> = bytes.iter().flat_map(|b| parser.feed(&[*b])).collect();
    assert_eq!(split, want, "{case}, byte by byte");
}

#[test]
fn bytes_become_the_keys_the_dashboard_acts_on() {
    let cases: &[(&[u8], KeyCode, KeyModifiers)] = &[
        (b"q", Char('q'), NONE),
        (b"G", Char('G'), NONE),
        (b" ", Char(' '), NONE),
        (b"~", Char('~'), NONE),
        (b"\r", Enter, NONE),
        (b"\t", Tab, NONE),
        (b"\0", Char(' '), CTRL),
        (b"\x03", Char('c'), CTRL),
        (b"\n", Char('j'), CTRL),
        (b"\x1a", Char('z'), CTRL),
        (b"\x1c", Char('\\'), CTRL),
        (b"\x7f", Null, NONE),
        (b"\x1bq", Char('q'), ALT),
        (b"\x1b]", Char(']'), ALT),
        (b"\x1b\x03", Char('c'), CTRL.union(ALT)),
        (b"\x1b[A", Up, NONE),
        (b"\x1b[B", Down, NONE),
        (b"\x1b[H", Home, NONE),
        (b"\x1b[F", End, NONE),
        (b"\x1b[C", Null, NONE),
        (b"\x1b[Z", Null, NONE),
        (b"\x1b[1;2P", Null, SHIFT),
        (b"\x1b[1;5A", Up, CTRL),
        (b"\x1b[1;4B", Down, SHIFT.union(ALT)),
        (b"\x1bOA", Up, NONE),
        (b"\x1bOB", Down, NONE),
        (b"\x1bOH", Home, NONE),
        (b"\x1bOF", End, NONE),
        (b"\x1bOP", Null, NONE),
        (b"\x1b[1~", Home, NONE),
        (b"\x1b[7~", Home, NONE),
        (b"\x1b[4~", End, NONE),
        (b"\x1b[8~", End, NONE),
        (b"\x1b[5~", PageUp, NONE),
        (b"\x1b[6~", PageDown, NONE),
        (b"\x1b[3~", Null, NONE),
        (b"\x1b[15~", Null, NONE),
        (b"\x1b[13u", Enter, NONE),
        (b"\x1b[27u", Esc, NONE),
        (b"\x1b[57399u", Null, NONE),
        (b"\x1b[99;5u", Char('c'), CTRL),
        (b"\x1b[99:67;5u", Char('c'), CTRL),
        (b"\x1b[99;6u", Char('c'), CTRL.union(SHIFT)),
        (b"\x1b[99;133u", Char('c'), CTRL),
        (b"\x1b[92;5u", Char('\\'), CTRL),
        (b"\x1b[103;2u", Char('G'), SHIFT),
    ];
    for &(bytes, code, modifiers) in cases {
        check(bytes, &[KeyEvent::new(code, modifiers)]);
    }
    for (bytes, kind) in [
        (b"\x1b[99;5:1u", KeyEventKind::Press),
        (b"\x1b[99;5:2u", KeyEventKind::Repeat),
        (b"\x1b[99;5:3u", KeyEventKind::Release),
    ] {
        check(bytes, &[KeyEvent::new_with_kind(Char('c'), CTRL, kind)]);
    }
    check(b"\x1b\x1b[A", &[key(Esc), key(Up)]);
    check("é漢🦀".as_bytes(), &[key(Null); 3]);
}

#[test]
fn what_is_no_key_is_swallowed_whole() {
    let long = [b"\x1b[".as_slice(), &[b'1'; 100], b"A"].concat();
    let cases: &[&[u8]] = &[
        b"\x1b[<0;81;5M",
        b"\x1b[<0;81;5m",
        b"\x1b[32;81;5M",
        b"\x1b[M q\x1b",
        b"\x1b[M\x03\xffq",
        b"\x1b[I",
        b"\x1b[O",
        b"\x1b[12;40R",
        b"\x1b[?62;4c",
        b"\x1b[?1u",
        b"\x1b[?1;0S",
        b"\x1b[u",
        b"\x1bOx",
        b"\x1b[200~qq\x03\x1b[A\x1bq\r\x1b[201~",
        b"\x1b[200~q\x1b[1\x1b[201~",
        &long,
    ];
    for bytes in cases {
        check(&[*bytes, b"f"].concat(), &[key(Char('f'))]);
    }
}

#[test]
fn a_control_key_ends_a_half_sequence() {
    for half in ["\x1b[", "\x1b[1;", "\x1bO"] {
        let ctrl_c = KeyEvent::new(Char('c'), CTRL);
        check(format!("{half}\x03").as_bytes(), &[ctrl_c]);
        check(format!("{half}\x1b[A").as_bytes(), &[key(Up)]);
    }
}

#[test]
fn quiet_ends_a_half_sequence() {
    let cases: [(&str, Duration, Option<KeyEvent>); 7] = [
        ("\x1b", SEQUENCE_WAIT, Some(key(Esc))),
        ("\x1b[", SEQUENCE_WAIT, None),
        ("\x1b[1;5", SEQUENCE_WAIT, None),
        ("\x1bO", SEQUENCE_WAIT, None),
        ("\x1b[M", SEQUENCE_WAIT, None),
        ("\x1b[200~ab", PASTE_WAIT, None),
        ("\x1b[200~ab\x1b", PASTE_WAIT, None),
    ];
    for (half, patience, want) in cases {
        let case = half.escape_default();
        let mut parser = KeyParser::default();
        assert_eq!(parser.feed(half.as_bytes()), [], "{case}");
        assert_eq!(parser.patience(), Some(patience), "{case}");
        assert_eq!(parser.flush(), want, "{case}");
        assert_eq!(parser.patience(), None, "{case}");
        assert_eq!(parser.feed(b"f"), [key(Char('f'))], "{case}");
    }
}
