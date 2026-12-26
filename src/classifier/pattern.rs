//! Compiled rule patterns, one matcher kind per location family: names and paths (and the
//! decimal numeric subjects), content text, and raw content bytes.

use std::ops::Range;

use aho_corasick::{AhoCorasick, Input, MatchKind};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use regex::bytes;
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

use super::schema::{MatchLocation as Loc, MatchType};
use super::validate::REGEX_SIZE_LIMIT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LiteralKind {
    Exact,
    StartsWith,
    EndsWith,
}

#[derive(Debug)]
pub(crate) enum Matcher {
    Subject(SubjectMatcher),
    Text(TextMatcher),
    Bytes(BytesMatcher),
}

/// Names, extensions, paths, export paths and the numeric subjects.
#[derive(Debug)]
pub(crate) enum SubjectMatcher {
    /// `lowered`: the patterns are lowercased and compared to the lowercased subject.
    /// `component`: path prefixes and suffixes end at a `/`.
    Literal {
        kind: LiteralKind,
        pats: Box<[Box<str>]>,
        lowered: bool,
        component: bool,
    },
    Contains {
        ac: AhoCorasick,
        lowered: bool,
    },
    Glob(GlobSet),
    Regex(RegexSet),
}

/// `FileContentAsString`.
#[derive(Debug)]
pub(crate) enum TextMatcher {
    Literal {
        kind: LiteralKind,
        pats: Box<[Box<str>]>,
        ascii_ci: bool,
    },
    Contains(AhoCorasick),
    Regex {
        set: RegexSet,
        res: Box<[Regex]>,
        /// Index of each pattern's `(?P<secret>..)` group.
        secret: Box<[Option<usize>]>,
    },
}

/// `FileContentAsBytes`; regexes are compiled with Unicode off, so `\xNN` is a raw byte.
#[derive(Debug)]
pub(crate) enum BytesMatcher {
    Literal {
        kind: LiteralKind,
        pats: Box<[Box<[u8]>]>,
        ascii_ci: bool,
    },
    Contains(AhoCorasick),
    Regex {
        set: bytes::RegexSet,
        res: Box<[bytes::Regex]>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    pub pat: usize,
    pub matched: Range<usize>,
    pub secret: Option<Range<usize>>,
}

impl Matcher {
    /// Patterns are validated already; an error here is a limit (set size) or a pattern kind
    /// the location does not support.
    pub(crate) fn build(
        loc: Loc,
        kind: MatchType,
        patterns: &[String],
        case_sensitive: Option<bool>,
    ) -> Result<Self, String> {
        match loc {
            Loc::FileContentAsString => {
                TextMatcher::build(kind, patterns, case_sensitive == Some(false)).map(Self::Text)
            }
            Loc::FileContentAsBytes => {
                BytesMatcher::build(kind, patterns, case_sensitive == Some(false)).map(Self::Bytes)
            }
            _ => {
                let ci = !loc.is_numeric() && !case_sensitive.unwrap_or(false);
                let component = matches!(loc, Loc::FilePath | Loc::ExportPath);
                SubjectMatcher::build(kind, patterns, ci, component).map(Self::Subject)
            }
        }
    }
}

fn literal_kind(kind: MatchType) -> Option<LiteralKind> {
    match kind {
        MatchType::Exact => Some(LiteralKind::Exact),
        MatchType::StartsWith => Some(LiteralKind::StartsWith),
        MatchType::EndsWith => Some(LiteralKind::EndsWith),
        MatchType::Contains | MatchType::Regex | MatchType::Glob => None,
    }
}

fn contains_ac<P: AsRef<[u8]>>(pats: &[P], ascii_ci: bool) -> Result<AhoCorasick, String> {
    AhoCorasick::builder()
        .match_kind(MatchKind::LeftmostLongest)
        .ascii_case_insensitive(ascii_ci)
        .build(pats)
        .map_err(|e| e.to_string())
}

impl SubjectMatcher {
    fn build(
        kind: MatchType,
        patterns: &[String],
        ci: bool,
        component: bool,
    ) -> Result<Self, String> {
        let lower = |p: &String| if ci { p.to_lowercase() } else { p.clone() };
        if let Some(lit) = literal_kind(kind) {
            return Ok(Self::Literal {
                kind: lit,
                pats: patterns.iter().map(|p| lower(p).into_boxed_str()).collect(),
                lowered: ci,
                component: component && lit != LiteralKind::Exact,
            });
        }
        match kind {
            MatchType::Contains => {
                let pats: Vec<String> = patterns.iter().map(lower).collect();
                Ok(Self::Contains {
                    ac: contains_ac(&pats, false)?,
                    lowered: ci,
                })
            }
            MatchType::Glob => {
                let mut set = GlobSetBuilder::new();
                for p in patterns {
                    let glob = GlobBuilder::new(p)
                        .case_insensitive(ci)
                        .literal_separator(true)
                        .build()
                        .map_err(|e| e.to_string())?;
                    set.add(glob);
                }
                set.build().map(Self::Glob).map_err(|e| e.to_string())
            }
            _ => RegexSetBuilder::new(patterns)
                .case_insensitive(ci)
                .size_limit(REGEX_SIZE_LIMIT)
                .build()
                .map(Self::Regex)
                .map_err(|e| e.to_string()),
        }
    }

    /// The index of a pattern that matches `s`; `s_lc` is `s` lowercased.
    pub(crate) fn find(&self, s: &str, s_lc: &str) -> Option<usize> {
        let subject = |lowered: bool| if lowered { s_lc } else { s };
        match self {
            Self::Literal {
                kind,
                pats,
                lowered,
                component,
            } => {
                let s = subject(*lowered);
                pats.iter()
                    .position(|p| literal_matches(*kind, s, p, *component))
            }
            Self::Contains { ac, lowered } => {
                ac.find(subject(*lowered)).map(|m| m.pattern().as_usize())
            }
            Self::Glob(set) => set.matches(s).first().copied(),
            Self::Regex(set) => set.matches(s).iter().next(),
        }
    }
}

/// Component-bounded on paths: `/dev` matches `/dev` and `/dev/x`, not `/devops`.
fn literal_matches(kind: LiteralKind, s: &str, p: &str, component: bool) -> bool {
    let at_slash = |i: usize| s.as_bytes().get(i) == Some(&b'/');
    match kind {
        LiteralKind::Exact => s == p,
        LiteralKind::StartsWith => {
            s.starts_with(p)
                && (!component || p.ends_with('/') || s.len() == p.len() || at_slash(p.len()))
        }
        LiteralKind::EndsWith => {
            s.ends_with(p)
                && (!component
                    || p.starts_with('/')
                    || s.len() == p.len()
                    || at_slash(s.len() - p.len() - 1))
        }
    }
}

/// The patterns worth searching, ascending.
pub(crate) enum Candidates {
    Set(regex::SetMatchesIntoIter),
    All(Range<usize>),
}

impl Iterator for Candidates {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        match self {
            Self::Set(it) => it.next(),
            Self::All(r) => r.next(),
        }
    }
}

impl TextMatcher {
    fn build(kind: MatchType, patterns: &[String], ci: bool) -> Result<Self, String> {
        if let Some(lit) = literal_kind(kind) {
            return Ok(Self::Literal {
                kind: lit,
                pats: patterns.iter().map(|p| p.as_str().into()).collect(),
                ascii_ci: ci,
            });
        }
        match kind {
            MatchType::Contains => contains_ac(patterns, ci).map(Self::Contains),
            MatchType::Regex => {
                let set = RegexSetBuilder::new(patterns)
                    .case_insensitive(ci)
                    .crlf(true)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .build()
                    .map_err(|e| e.to_string())?;
                let res = patterns
                    .iter()
                    .map(|p| {
                        RegexBuilder::new(p)
                            .case_insensitive(ci)
                            .crlf(true)
                            .size_limit(REGEX_SIZE_LIMIT)
                            .build()
                    })
                    .collect::<Result<Box<[_]>, _>>()
                    .map_err(|e| e.to_string())?;
                let secret = res
                    .iter()
                    .map(|re| re.capture_names().position(|n| n == Some("secret")))
                    .collect();
                Ok(Self::Regex { set, res, secret })
            }
            _ => Err(format!("match_type {kind:?} cannot match content")),
        }
    }

    /// One prefilter pass for regexes. Contains searches all literals in one stream, so it has
    /// a single candidate.
    pub(crate) fn candidates(&self, text: &str) -> Candidates {
        match self {
            Self::Regex { set, .. } => Candidates::Set(set.matches(text).into_iter()),
            Self::Literal { pats, .. } => Candidates::All(0..pats.len()),
            Self::Contains(_) => Candidates::All(0..1),
        }
    }

    /// The first match of candidate `pat` that starts at or after `pos`.
    pub(crate) fn find_at(&self, pat: usize, text: &str, pos: usize) -> Option<Found> {
        #[cfg(test)]
        super::probe::bump(&super::probe::SEARCHES, 1);
        if pos > text.len() {
            return None;
        }
        match self {
            Self::Regex { res, secret, .. } => {
                let re = res.get(pat)?;
                match secret.get(pat).copied().flatten() {
                    Some(group) => {
                        let caps = re.captures_at(text, pos)?;
                        let m = caps.get(0)?;
                        Some(Found {
                            pat,
                            matched: m.range(),
                            secret: caps.get(group).map(|g| g.range()),
                        })
                    }
                    None => re.find_at(text, pos).map(|m| Found {
                        pat,
                        matched: m.range(),
                        secret: None,
                    }),
                }
            }
            Self::Contains(ac) => ac.find(Input::new(text).range(pos..)).map(|m| Found {
                pat: m.pattern().as_usize(),
                matched: m.range(),
                secret: None,
            }),
            Self::Literal {
                kind,
                pats,
                ascii_ci,
            } => {
                let p = pats.get(pat)?.as_bytes();
                let range = literal_span(*kind, text.as_bytes(), p, *ascii_ci)?;
                (range.start >= pos).then_some(Found {
                    pat,
                    matched: range,
                    secret: None,
                })
            }
        }
    }
}

fn literal_span(kind: LiteralKind, s: &[u8], p: &[u8], ascii_ci: bool) -> Option<Range<usize>> {
    let eq = |a: &[u8]| {
        if ascii_ci {
            a.eq_ignore_ascii_case(p)
        } else {
            a == p
        }
    };
    let range = match kind {
        LiteralKind::Exact => 0..s.len(),
        LiteralKind::StartsWith => 0..p.len(),
        LiteralKind::EndsWith => s.len().checked_sub(p.len())?..s.len(),
    };
    s.get(range.clone()).is_some_and(eq).then_some(range)
}

impl BytesMatcher {
    fn build(kind: MatchType, patterns: &[String], ci: bool) -> Result<Self, String> {
        if let Some(lit) = literal_kind(kind) {
            return Ok(Self::Literal {
                kind: lit,
                pats: patterns.iter().map(|p| p.as_bytes().into()).collect(),
                ascii_ci: ci,
            });
        }
        match kind {
            MatchType::Contains => contains_ac(patterns, ci).map(Self::Contains),
            MatchType::Regex => {
                let set = bytes::RegexSetBuilder::new(patterns)
                    .unicode(false)
                    .case_insensitive(ci)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .build()
                    .map_err(|e| e.to_string())?;
                let res = patterns
                    .iter()
                    .map(|p| {
                        bytes::RegexBuilder::new(p)
                            .unicode(false)
                            .case_insensitive(ci)
                            .size_limit(REGEX_SIZE_LIMIT)
                            .build()
                    })
                    .collect::<Result<Box<[_]>, _>>()
                    .map_err(|e| e.to_string())?;
                Ok(Self::Regex { set, res })
            }
            _ => Err(format!("match_type {kind:?} cannot match content")),
        }
    }

    /// The leftmost non-empty match across all patterns (ties go to the lowest index).
    pub(crate) fn first(&self, data: &[u8]) -> Option<(usize, Range<usize>)> {
        let leftmost = |spans: &mut dyn Iterator<Item = (usize, Range<usize>)>| {
            spans.min_by_key(|(pat, r)| (r.start, *pat))
        };
        match self {
            Self::Literal {
                kind,
                pats,
                ascii_ci,
            } => leftmost(
                &mut pats
                    .iter()
                    .enumerate()
                    .filter_map(|(i, p)| literal_span(*kind, data, p, *ascii_ci).map(|r| (i, r))),
            ),
            Self::Contains(ac) => ac.find(data).map(|m| (m.pattern().as_usize(), m.range())),
            Self::Regex { set, res } => {
                leftmost(&mut set.matches(data).into_iter().filter_map(|pat| {
                    let m = res.get(pat)?.find_iter(data).find(|m| !m.is_empty())?;
                    Some((pat, m.range()))
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(loc: Loc, kind: MatchType, pats: &[&str], case_sensitive: Option<bool>) -> Matcher {
        let pats: Vec<String> = pats.iter().map(|p| (*p).to_owned()).collect();
        Matcher::build(loc, kind, &pats, case_sensitive).expect("builds")
    }

    fn subject(m: &Matcher, s: &str) -> Option<usize> {
        match m {
            Matcher::Subject(m) => m.find(s, &s.to_lowercase()),
            other => panic!("{other:?}"),
        }
    }

    fn text(m: &Matcher, pat: usize, s: &str) -> Option<Found> {
        match m {
            Matcher::Text(m) => m.find_at(pat, s, 0),
            other => panic!("{other:?}"),
        }
    }

    fn raw(m: &Matcher, data: &[u8]) -> Option<(usize, Range<usize>)> {
        match m {
            Matcher::Bytes(m) => m.first(data),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn names_ignore_case_unless_the_rule_is_case_sensitive() {
        for (kind, pat, name) in [
            (MatchType::Exact, "db.kdbx", "DB.KDBX"),
            (MatchType::EndsWith, ".kdbx", "Passwords.KDBX"),
            (MatchType::StartsWith, "id_", "ID_RSA"),
            (MatchType::Contains, "rsa", "ID_RSA"),
            (MatchType::Regex, r"^id_rsa$", "ID_RSA"),
            (MatchType::Glob, "*.jpg", "Photo.JPG"),
        ] {
            for (case_sensitive, want) in [(None, Some(0)), (Some(true), None)] {
                let m = build(Loc::FileName, kind, &[pat], case_sensitive);
                assert_eq!(subject(&m, name), want, "{kind:?} {case_sensitive:?}");
            }
        }
    }

    #[test]
    fn path_patterns_stop_at_component_boundaries() {
        use MatchType::{EndsWith, Glob, StartsWith};
        for (kind, pat, path, want) in [
            (StartsWith, "/dev", "/dev", true),
            (StartsWith, "/dev", "/dev/x", true),
            (StartsWith, "/dev", "/devops", false),
            (StartsWith, "/srv/", "/srv/a", true),
            (EndsWith, "cache", "cache", true),
            (EndsWith, "cache", "/var/cache", true),
            (EndsWith, "cache", "/var/mycache", false),
            (EndsWith, "/cache", "/var/cache", true),
            (
                Glob,
                "**/.aws/credentials",
                "/home/u/.AWS/Credentials",
                true,
            ),
            (Glob, "/etc/*.conf", "/etc/a.conf", true),
            (Glob, "/etc/*.conf", "/etc/sub/a.conf", false),
        ] {
            for loc in [Loc::FilePath, Loc::ExportPath] {
                let m = build(loc, kind, &[pat], None);
                assert_eq!(subject(&m, path).is_some(), want, "{loc:?} {pat} {path}");
            }
        }
        let name = build(Loc::FileName, StartsWith, &["dev"], None);
        assert_eq!(
            subject(&name, "devops"),
            Some(0),
            "names have no components"
        );
    }

    #[test]
    fn content_text_is_case_sensitive_unless_asked() {
        use MatchType::{Contains, EndsWith, Exact, Regex, StartsWith};
        for (kind, pat, body, want) in [
            (Exact, "Secret", "SECRET", 0..6),
            (StartsWith, "Sec", "SECRET", 0..3),
            (EndsWith, "Ret", "SECRET", 3..6),
            (Contains, "Cre", "SECRET", 2..5),
            (Regex, "C.E", "Secret", 2..5),
        ] {
            let m = |ci: Option<bool>| build(Loc::FileContentAsString, kind, &[pat], ci);
            assert_eq!(text(&m(None), 0, body), None, "{kind:?}");
            let found = text(&m(Some(false)), 0, body).map(|f| f.matched);
            assert_eq!(found, Some(want), "{kind:?}");
        }
        let exact = build(Loc::FileContentAsString, Exact, &["abc"], None);
        assert_eq!(text(&exact, 0, "abcd"), None);
        let longest = build(
            Loc::FileContentAsString,
            Contains,
            &["pass", "password"],
            None,
        );
        let found = text(&longest, 0, "my password=x").map(|f| (f.pat, f.matched));
        assert_eq!(found, Some((1, 3..11)));
        let crlf = build(
            Loc::FileContentAsString,
            Regex,
            &[r"(?m)^key=(?P<secret>\w+)$"],
            None,
        );
        let found = text(&crlf, 0, "a\r\nkey=abc\r\n").expect("anchors honour CRLF");
        assert_eq!((found.matched, found.secret), (3..10, Some(7..10)));
    }

    #[test]
    fn byte_patterns_match_raw_bytes_and_the_leftmost_wins() {
        use MatchType::{Contains, EndsWith, Exact, Regex, StartsWith};
        type Case<'a> = (
            MatchType,
            &'a [&'a str],
            &'a [u8],
            Option<(usize, Range<usize>)>,
        );
        let ole: &[u8] = b"\xD0\xCF\x11\xE0\xA1";
        let cases: [Case; 9] = [
            (Regex, &[r"\A\xD0\xCF\x11"], ole, Some((0, 0..3))),
            (Regex, &[r"\A\xD0\xCF"], "\u{D0}\u{CF}".as_bytes(), None),
            (Regex, &[r"(?i)\Aregf"], b"REGF\x00", Some((0, 0..4))),
            (Regex, &["zz", "b+"], b"abbzz", Some((1, 1..3))),
            (Exact, &["abc"], b"abc", Some((0, 0..3))),
            (Exact, &["abc"], b"abcd", None),
            (StartsWith, &["\x7fELF"], b"\x7fELF\x02", Some((0, 0..4))),
            (EndsWith, &["c", "bc"], b"abc", Some((1, 1..3))),
            (Contains, &["\x00\x01"], b"ab\x00\x01", Some((0, 2..4))),
        ];
        for (kind, pats, data, want) in cases {
            let m = build(Loc::FileContentAsBytes, kind, pats, None);
            assert_eq!(raw(&m, data), want, "{kind:?} {pats:?}");
        }
    }
}
