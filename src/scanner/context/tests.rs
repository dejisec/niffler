use super::*;
use crate::classifier::SpanBase;

fn span(matched: Range<usize>, secret: Option<Range<usize>>) -> HitSpan {
    HitSpan {
        base: SpanBase::Text,
        matched,
        secret,
    }
}

#[test]
fn an_excerpt_is_the_exact_text_around_the_match_cut_between_characters() {
    let control = "\u{feff}\u{202e}\x1b[31mpass=x\x07";
    let pass = control.find("pass").unwrap();
    for (what, text, matched, secret, window, want) in [
        (
            "whole text",
            "ab KEY=v cd",
            3..8,
            None,
            99,
            ("ab ", "KEY=v", " cd"),
        ),
        (
            "cut on both sides",
            "aaaaSECRETbbbb",
            4..10,
            None,
            2,
            ("aa", "SECRET", "bb"),
        ),
        (
            "no context",
            "aaaaSECRETbbbb",
            4..10,
            None,
            0,
            ("", "SECRET", ""),
        ),
        (
            "at the start",
            "KEY=v rest",
            0..5,
            None,
            3,
            ("", "KEY=v", " re"),
        ),
        ("at the end", "x KEY=v", 2..7, None, 9, ("x ", "KEY=v", "")),
        (
            "the secret group",
            "k pw=hunter2 z",
            2..12,
            Some(5..12),
            9,
            ("k pw=", "hunter2", " z"),
        ),
        (
            "a secret outside",
            "k pw=hunter2 z",
            2..12,
            Some(0..1),
            9,
            ("k ", "pw=hunter2", " z"),
        ),
        (
            "an empty secret",
            "k pw= z",
            2..5,
            Some(5..5),
            9,
            ("k ", "pw=", " z"),
        ),
        ("half an é before", "é=s h", 2..4, None, 1, ("", "=s", " ")),
        (
            "half an emoji after",
            "ab\u{1F600}",
            0..2,
            None,
            3,
            ("", "ab", ""),
        ),
        (
            "control characters",
            control,
            pass..pass + 6,
            None,
            99,
            (&control[..pass], "pass=x", "\x07"),
        ),
        ("past the end", "abc", 2..10, None, 1, ("b", "c", "")),
        ("inside a character", "é", 1..2, None, 9, ("", "é", "")),
        ("nothing", "", 0..0, None, 9, ("", "", "")),
    ] {
        let ev = excerpt(text, &span(matched, secret), window);
        assert_eq!(ev.parts(), want, "{what}");
        assert!(ev.span.is_some(), "{what}");
    }

    for (what, raw, matched, secret, window, want) in [
        (
            "bytes",
            &b"AB0\x82\x03E"[..],
            2..4,
            None,
            1,
            ("B", r"0\x82", r"\x03"),
        ),
        (
            "a real backslash",
            b"\\x00",
            0..4,
            None,
            0,
            ("", r"\\x00", ""),
        ),
        (
            "a secret in bytes",
            b"k\\=\xff\0v",
            0..6,
            Some(3..5),
            0,
            (r"k\\=", r"\xff\x00", "v"),
        ),
    ] {
        let ev = excerpt_bytes(raw, &span(matched, secret), window);
        assert_eq!(ev.parts(), want, "{what}");
    }
}

#[test]
fn a_huge_match_or_window_gives_a_small_excerpt_that_still_shows_the_secret() {
    let text = format!(
        "{}key={}{}",
        "p".repeat(9000),
        "é".repeat(1 << 19),
        "s".repeat(9000)
    );
    let m = 9000..text.len() - 9000;
    let half = "é".repeat(MATCH_CAP / 4);
    let head = format!("key={}", "é".repeat(MATCH_CAP / 4 - 2));
    let ev = excerpt(&text, &span(m.clone(), None), usize::MAX);
    let context = "p".repeat(MAX_CONTEXT_BYTES);
    let after = "s".repeat(MAX_CONTEXT_BYTES);
    let shown = format!("{head}\u{2026}{half}");
    assert_eq!(ev.parts(), (&*context, &*shown, &*after));

    for (what, secret, want) in [
        ("in the head", m.start + 4..m.start + 8, "éé"),
        ("in the tail", m.end - 4..m.end, "éé"),
        (
            "in the part left out",
            m.start + 1000..m.start + 1010,
            &*shown,
        ),
    ] {
        let ev = excerpt(&text, &span(m.clone(), Some(secret)), 0);
        assert_eq!(ev.matched(), Some(want), "{what}");
        assert_eq!(ev.context, shown, "{what}");
    }

    let raw = vec![0x90; 4096];
    let ev = excerpt_bytes(&raw, &span(0..raw.len(), None), 8);
    let half = r"\x90".repeat(MATCH_CAP / 2);
    assert_eq!(ev.context, format!("{half}\u{2026}{half}"));
}
