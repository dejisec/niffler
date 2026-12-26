use std::borrow::Cow;
use std::fmt;
use std::ops::{Deref, Range};

use chrono::{DateTime, Utc};

use super::Triage;
use super::display::{UnescapeError, escape, escape_bytes, sanitize, unescape};

/// A server path in the reversible escaped form (`display::escape_bytes`). It never contains an
/// unsafe char, a raw backslash or invalid UTF-8, so it is display-safe and distinct byte names
/// stay distinct.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize)]
#[serde(transparent)]
pub struct ServerPath(Box<str>);

impl ServerPath {
    #[must_use]
    pub fn from_bytes(raw: &[u8]) -> Self {
        Self(escape_bytes(raw).into())
    }

    #[must_use]
    pub fn from_raw_str(raw: &str) -> Self {
        Self(escape(raw).into())
    }

    /// Accepts only the canonical escaped form, so one byte string has exactly one `ServerPath`.
    pub fn from_escaped(s: &str) -> Result<Self, UnescapeError> {
        let canonical = escape_bytes(&unescape(s)?).into_owned();
        if canonical != s {
            let at = s
                .bytes()
                .zip(canonical.bytes())
                .position(|(a, b)| a != b)
                .unwrap_or_else(|| s.len().min(canonical.len()));
            return Err(UnescapeError { at });
        }
        Ok(Self(s.into()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        unescape(&self.0).expect("ServerPath holds canonical escaped text")
    }

    /// Appends one raw name with exactly one `/`; a name that is empty after trimming leading
    /// `/` returns `self` unchanged.
    #[must_use]
    pub fn join(&self, name_raw: &[u8]) -> Self {
        let name = trim_leading_slashes(name_raw);
        if name.is_empty() {
            return self.clone();
        }
        let name = escape_bytes(name);
        let mut s = String::with_capacity(self.0.len() + 1 + name.len());
        s.push_str(&self.0);
        if !s.ends_with('/') {
            s.push('/');
        }
        s.push_str(&name);
        Self(s.into())
    }

    /// Lies strictly below `ancestor`, component-wise.
    #[must_use]
    pub fn is_below(&self, ancestor: &Self) -> bool {
        under_export(&self.0, &ancestor.0).is_some_and(|rest| !rest.trim_matches('/').is_empty())
    }

    pub(crate) fn without_trailing_slash(self) -> Self {
        let trimmed = self.0.trim_end_matches('/');
        if trimmed.len() == self.0.len() {
            self
        } else if trimmed.is_empty() {
            Self("/".into())
        } else {
            Self(trimmed.into())
        }
    }
}

/// What follows `export` in `path`, if `path` is `export` or lies below it component-wise.
fn under_export<'a>(path: &'a str, export: &str) -> Option<&'a str> {
    let rest = path.strip_prefix(export)?;
    (rest.is_empty() || rest.starts_with('/') || export.is_empty() || export.ends_with('/'))
        .then_some(rest)
}

fn trim_leading_slashes(b: &[u8]) -> &[u8] {
    let n = b.iter().take_while(|&&c| c == b'/').count();
    &b[n..]
}

impl Deref for ServerPath {
    type Target = str;

    fn deref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ServerPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for ServerPath {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <Cow<'de, str>>::deserialize(d)?;
        Self::from_escaped(&s).map_err(serde::de::Error::custom)
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub struct FileRef {
    pub host: String,
    pub export: ServerPath,
    /// Absolute: `export` joined with the export-relative path ('/'-prefixed for NFS exports).
    pub path: ServerPath,
}

impl FileRef {
    #[must_use]
    pub fn new(host: impl Into<String>, export: ServerPath, path: ServerPath) -> Self {
        debug_assert!(
            under_export(&path, &export).is_some(),
            "path {path} is not under export {export}"
        );
        Self {
            host: host.into(),
            export,
            path,
        }
    }

    /// Joins with exactly one `/`. A trailing `/` on `export` is trimmed (except for the root),
    /// a leading `/` on `rel_raw` is trimmed, and an empty `rel_raw` gives `path == export`.
    #[must_use]
    pub fn from_export_relative(
        host: impl Into<String>,
        export: ServerPath,
        rel_raw: &[u8],
    ) -> Self {
        let export = export.without_trailing_slash();
        let rel = trim_leading_slashes(rel_raw);
        let path = if rel.is_empty() {
            export.clone()
        } else if export.is_empty() {
            ServerPath::from_bytes(rel)
        } else {
            export.join(rel)
        };
        Self {
            host: host.into(),
            export,
            path,
        }
    }

    /// Escaped, with no leading `/`; empty for the export root.
    #[must_use]
    pub fn relative(&self) -> &str {
        under_export(&self.path, &self.export)
            .unwrap_or(&self.path)
            .trim_start_matches('/')
    }

    #[must_use]
    pub fn file_name(&self) -> &str {
        self.path
            .rsplit_once('/')
            .map_or(&self.path, |(_, name)| name)
    }

    /// `host:path`, display-safe.
    #[must_use]
    pub fn display(&self) -> String {
        format!("{}:{}", sanitize(&self.host), self.path)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileStat {
    pub size: u64,
    /// Permission bits only (`& 0o7777`).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    /// `None` when out of range or unknown.
    pub mtime: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Evidence {
    /// Raw decoded text around the match, never display-sanitized. For non-UTF-8 content it is
    /// the `escape_bytes` form, produced before the span is computed.
    pub context: String,
    /// Byte range of the accepted match inside `context`.
    pub span: Option<Range<usize>>,
}

impl Evidence {
    /// Drops `span` if it is out of bounds or not on char boundaries.
    #[must_use]
    pub fn new(context: String, span: Option<Range<usize>>) -> Self {
        let span = span.filter(|r| context.get(r.clone()).is_some());
        Self { context, span }
    }

    fn split(&self) -> Option<(&str, &str, &str)> {
        let r = self.span.as_ref()?;
        Some((
            self.context.get(..r.start)?,
            self.context.get(r.clone())?,
            self.context.get(r.end..)?,
        ))
    }

    #[must_use]
    pub fn matched(&self) -> Option<&str> {
        self.split().map(|(_, m, _)| m)
    }

    /// Raw `(before, matched, after)`; `(context, "", "")` without a valid span.
    #[must_use]
    pub fn parts(&self) -> (&str, &str, &str) {
        self.split().unwrap_or((&self.context, "", ""))
    }

    /// Sanitizes each part separately with `f`, then rebuilds the text and span, so highlights
    /// stay exact whatever `f` expands before the match.
    #[must_use]
    pub fn display(&self, f: fn(&str) -> Cow<'_, str>) -> DisplayEvidence {
        match self.split() {
            Some((before, matched, after)) => {
                let (before, matched, after) = (f(before), f(matched), f(after));
                let start = before.len();
                let span = start..start + matched.len();
                DisplayEvidence {
                    text: [before, matched, after].concat(),
                    span: Some(span),
                }
            }
            None => DisplayEvidence {
                text: f(&self.context).into_owned(),
                span: None,
            },
        }
    }

    /// FNV-1a 64 of the matched text, or of the whole context when there is no span.
    #[must_use]
    pub fn fingerprint(&self) -> u64 {
        const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
        const PRIME: u64 = 0x0000_0100_0000_01b3;
        self.matched()
            .unwrap_or(&self.context)
            .bytes()
            .fold(OFFSET, |h, b| (h ^ u64::from(b)).wrapping_mul(PRIME))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayEvidence {
    pub text: String,
    pub span: Option<Range<usize>>,
}

/// A file- or directory-scoped finding. Misconfigurations are `MisconfigRecord`s, not findings.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Finding {
    pub file: FileRef,
    pub rule: String,
    pub triage: Triage,
    pub matched_pattern: String,
    pub evidence: Option<Evidence>,
    /// `None` only when the server returned no attributes for the object.
    pub meta: Option<FileStat>,
    pub found_at: DateTime<Utc>,
}

impl Finding {
    #[must_use]
    pub fn context(&self) -> Option<&str> {
        self.evidence.as_ref().map(|e| e.context.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::display::sanitize_multiline;

    fn sp(s: &str) -> ServerPath {
        ServerPath::from_raw_str(s)
    }

    #[test]
    fn export_relative_names_join_with_one_slash_and_split_again() {
        for (export, rel, path, relative, name) in [
            ("/srv", "a/b.txt", "/srv/a/b.txt", "a/b.txt", "b.txt"),
            ("/srv/", "/a", "/srv/a", "a", "a"),
            ("/srv//", "//a/b", "/srv/a/b", "a/b", "b"),
            ("/", "/etc/x", "/etc/x", "etc/x", "x"),
            ("/", "etc", "/etc", "etc", "etc"),
            ("/srv", "", "/srv", "", "srv"),
            ("/srv/", "/", "/srv", "", "srv"),
            ("/", "", "/", "", ""),
            ("", "a/b", "a/b", "a/b", "b"),
        ] {
            let f = FileRef::from_export_relative("h", sp(export), rel.as_bytes());
            assert_eq!(f.path.as_str(), path, "{export:?} + {rel:?}");
            assert_eq!(f.relative(), relative, "{export:?} + {rel:?}");
            assert_eq!(f.file_name(), name, "{export:?} + {rel:?}");
        }
        assert_eq!(sp("/srv/").join(b"//").as_str(), "/srv/");
    }

    #[test]
    fn a_sibling_that_shares_a_prefix_is_not_below() {
        for (path, ancestor, below) in [
            ("/srv/a", "/srv", true),
            ("/srv/a", "/srv/", true),
            ("/srv/a", "/", true),
            ("/srv", "/srv", false),
            ("/srv/", "/srv", false),
            ("/srv2/a", "/srv", false),
            ("/srv", "/srv/a", false),
        ] {
            assert_eq!(sp(path).is_below(&sp(ancestor)), below, "{path} {ancestor}");
        }
    }

    #[test]
    fn hostile_names_keep_their_bytes_and_display_safely() {
        let raw = b"dir/\xff\x1b[2J\\x\xe2\x80\xae";
        let f = FileRef::from_export_relative("h\x1b]0;", sp("/srv"), raw);
        assert_eq!(f.path.to_bytes(), [b"/srv/", &raw[..]].concat());
        assert_eq!(f.display(), r"h\x1b]0;:/srv/dir/\xff\x1b[2J\\x\u{202e}");
        let json = serde_json::to_string(&f.path).unwrap();
        assert_eq!(serde_json::from_str::<ServerPath>(&json).unwrap(), f.path);
    }

    #[test]
    fn only_the_canonical_escaped_form_is_accepted() {
        for (text, at) in [
            (r"a\q", 1),
            (r"a\xFF", 3),
            (r"\x41", 0),
            (r"\xc3\xa9", 0),
            ("a\x1b", 1),
            (r"\u{0085}", 3),
        ] {
            assert_eq!(
                ServerPath::from_escaped(text),
                Err(UnescapeError { at }),
                "{text:?}"
            );
            let json = serde_json::to_string(text).unwrap();
            assert!(
                serde_json::from_str::<ServerPath>(&json).is_err(),
                "{text:?}"
            );
        }
        let ok = ServerPath::from_escaped(r"/a/\xff\\b\u{202e}").unwrap();
        assert_eq!(ok.to_bytes(), b"/a/\xff\\b\xe2\x80\xae");
    }

    #[test]
    fn the_highlight_stays_on_the_match_after_escaping() {
        let context = "\u{feff}\x1b日本SEC\u{202e}RET\n本\u{85}";
        let start = context.find("SEC").unwrap();
        let e = Evidence::new(context.into(), Some(start..start + 9));
        assert_eq!(e.matched(), Some("SEC\u{202e}RET"));
        let shown = e.display(sanitize_multiline);
        assert_eq!(shown.text, "\\u{feff}\\x1b日本SEC\\u{202e}RET\n本\\u{85}");
        assert_eq!(&shown.text[shown.span.unwrap()], r"SEC\u{202e}RET");
    }

    #[test]
    #[allow(clippy::reversed_empty_ranges)]
    fn a_span_outside_the_text_is_ignored() {
        for (context, span) in [("abc", 1..4), ("abc", 2..1), ("é", 1..2), ("", 1..1)] {
            assert_eq!(Evidence::new(context.into(), Some(span.clone())).span, None);
            // Stored evidence is deserialized without `new`.
            let e = Evidence {
                context: context.into(),
                span: Some(span.clone()),
            };
            assert_eq!(e.parts(), (context, "", ""), "{context:?} {span:?}");
            assert_eq!(e.display(sanitize_multiline).span, None);
        }
    }

    #[test]
    fn the_fingerprint_follows_the_matched_text_only() {
        let of = |context: &str, span| Evidence::new(context.into(), span).fingerprint();
        let key1 = of("pre KEY1 post", Some(4..8));
        assert_eq!(key1, of("other KEY1", Some(6..10)));
        assert_ne!(key1, of("pre KEY2 post", Some(4..8)));
        assert_eq!(of("KEY1", None), key1, "no span: the whole context");
    }
}
