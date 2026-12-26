//! Rule evaluation: export and directory scope, the metadata phase that plans the read, the
//! content phase, and the report policy that joins them.

use std::cell::OnceCell;
use std::collections::{HashMap, VecDeque};
use std::ops::Range;
use std::sync::Arc;

use super::bits::{RuleBits, RuleMask};
use super::comments::CommentStyle;
use super::content::{ContentView, DecodeHint};
use super::lines::LineIndex;
use super::pattern::{Found, Matcher, TextMatcher};
use super::ruleset::{CompiledRule, RuleId, RuleSet};
use super::schema::{EnumerationScope, MatchAction, MatchLocation as Loc, Report};
use super::subject::{DirSubject, FileSubject, NameView};
use crate::core::Triage;

/// Rejected candidates per pattern before the rule gives up on a file.
const MAX_REJECTED_CANDIDATES: usize = 65_536;
/// Rejected candidates between two `stop()` polls.
const STOP_CHECK_INTERVAL: usize = 1024;

#[derive(Debug, Clone, Default)]
pub struct ScopeVerdict {
    /// The Discard rule that matched; `hits` is then empty.
    pub discard: Option<RuleId>,
    pub hits: Vec<RuleHit>,
}

impl ScopeVerdict {
    #[must_use]
    pub const fn is_discarded(&self) -> bool {
        self.discard.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentPlan {
    run: RuleBits,
    /// Rules a relay may add: size and path gates passed.
    eligible: RuleBits,
    comments: CommentStyle,
    decode: DecodeHint,
}

impl ContentPlan {
    #[must_use]
    pub fn len(&self) -> usize {
        self.run.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.run.is_empty()
    }

    #[must_use]
    pub fn contains(&self, id: RuleId) -> bool {
        self.run.contains(id)
    }

    /// In definition order.
    pub fn rules(&self) -> impl Iterator<Item = RuleId> + '_ {
        self.run.iter()
    }

    /// Pass to [`ContentView::new`].
    #[must_use]
    pub const fn decode_hint(&self) -> DecodeHint {
        self.decode
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Skip the file: no read, no findings.
    Discard {
        rule: RuleId,
    },
    /// Report the name hits; reading would change nothing.
    NameOnly,
    ReadContent(ContentPlan),
}

#[derive(Debug, Clone)]
pub struct MetaVerdict {
    plan: Plan,
    hits: Vec<(RuleHit, Report)>,
}

impl MetaVerdict {
    #[must_use]
    pub const fn plan(&self) -> &Plan {
        &self.plan
    }

    #[must_use]
    pub const fn content_plan(&self) -> Option<&ContentPlan> {
        match &self.plan {
            Plan::ReadContent(plan) => Some(plan),
            Plan::Discard { .. } | Plan::NameOnly => None,
        }
    }

    /// Before the report policy.
    pub fn name_hits(&self) -> impl Iterator<Item = &RuleHit> {
        self.hits.iter().map(|(hit, _)| hit)
    }

    /// Name hits, then content hits. An `IfUnscanned` name hit is dropped once the content
    /// proved it: fully scanned, or a content hit at least as severe. `None` means unread.
    #[must_use]
    pub fn finish(self, content: Option<ContentVerdict>) -> Vec<RuleHit> {
        let proven = |hit: &RuleHit| {
            content.as_ref().is_some_and(|c| {
                c.coverage == Coverage::Complete || c.hits.iter().any(|h| h.triage >= hit.triage)
            })
        };
        let mut out: Vec<RuleHit> = self
            .hits
            .into_iter()
            .filter(|(hit, report)| !(*report == Report::IfUnscanned && proven(hit)))
            .map(|(hit, _)| hit)
            .collect();
        out.dedup_by_key(|h| h.rule);
        if let Some(c) = content {
            let mut hits = c.hits;
            hits.sort_by_key(|h| h.rule);
            hits.dedup_by_key(|h| h.rule);
            out.extend(hits);
        }
        out
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    Complete,
    /// Only a prefix was read.
    Truncated,
    /// No text view; only bytes rules ran.
    Binary,
    /// `stop()` ended the scan.
    Stopped,
}

#[derive(Debug, Clone)]
pub struct ContentVerdict {
    /// Ordered by rule.
    pub hits: Vec<RuleHit>,
    pub coverage: Coverage,
}

#[derive(Debug, Clone)]
pub struct RuleHit {
    pub rule: RuleId,
    pub rule_name: Arc<str>,
    pub scope: EnumerationScope,
    pub triage: Triage,
    /// The pattern source as written.
    pub matched_pattern: Arc<str>,
    /// Content hits only.
    pub span: Option<HitSpan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HitSpan {
    pub base: SpanBase,
    pub matched: Range<usize>,
    /// The `(?P<secret>..)` group of the accepted match, if the pattern has one.
    pub secret: Option<Range<usize>>,
}

/// What a [`HitSpan`] indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanBase {
    /// [`ContentView::text`].
    Text,
    /// [`ContentView::raw`].
    Raw,
}

struct Stopped;

/// Per-file state shared by every string rule.
struct FileText<'t> {
    text: &'t str,
    lines: OnceCell<LineIndex<'t>>,
    comments: HashMap<usize, bool>,
    style: CommentStyle,
}

impl<'t> FileText<'t> {
    fn new(text: &'t str, style: CommentStyle) -> Self {
        Self {
            text,
            lines: OnceCell::new(),
            comments: HashMap::new(),
            style,
        }
    }

    fn lines(&self) -> &LineIndex<'t> {
        self.lines.get_or_init(|| LineIndex::new(self.text))
    }

    fn is_comment(&mut self, line: usize) -> bool {
        if let Some(&c) = self.comments.get(&line) {
            return c;
        }
        let c = self.style.is_comment(self.lines().line_text(line));
        self.comments.insert(line, c);
        c
    }
}

/// The decimal forms of a file's numeric attributes.
struct Numbers {
    length: String,
    uid: String,
    gid: String,
    mode: Option<String>,
}

impl Numbers {
    fn of(file: &FileSubject<'_>) -> Self {
        Self {
            length: file.size().to_string(),
            uid: file.uid().to_string(),
            gid: file.gid().to_string(),
            mode: file
                .is_regular()
                .then(|| format!("{:04o}", file.mode() & 0o7777)),
        }
    }
}

impl RuleSet {
    /// Export rules in definition order: any Discard wins, otherwise every Snaffle hits.
    #[must_use]
    pub fn classify_export(&self, export_path: &str) -> ScopeVerdict {
        let lc = export_path.to_lowercase();
        let mut verdict = ScopeVerdict::default();
        for (id, rule) in self.scoped(&self.export_rules) {
            let Some(pat) = subject_find(rule, export_path, &lc) else {
                continue;
            };
            if rule.action == MatchAction::Discard {
                return ScopeVerdict {
                    discard: Some(id),
                    hits: Vec::new(),
                };
            }
            verdict.hits.extend(rule.hit(id, pat, None));
        }
        verdict
    }

    /// The directory Discard rules `root` matches. Walkers compute it once per scan root and
    /// pass it to every [`RuleSet::classify_dir`] of that walk.
    #[must_use]
    pub fn discard_mask(&self, root: &DirSubject<'_>) -> RuleMask {
        let (name_lc, path_lc) = (root.name().to_lowercase(), root.path().to_lowercase());
        let mut bits = RuleBits::new(self.rules.len());
        for (id, rule) in self.scoped(&self.dir_rules) {
            if rule.action == MatchAction::Discard
                && dir_find(rule, root, &name_lc, &path_lc).is_some()
            {
                bits.insert(id);
            }
        }
        RuleMask::from_bits(bits)
    }

    /// Directory rules in definition order: the first Discard outside `mask` wins, otherwise
    /// every Snaffle hits.
    #[must_use]
    pub fn classify_dir(&self, dir: &DirSubject<'_>, mask: &RuleMask) -> ScopeVerdict {
        let (name_lc, path_lc) = (dir.name().to_lowercase(), dir.path().to_lowercase());
        let mut verdict = ScopeVerdict::default();
        for (id, rule) in self.scoped(&self.dir_rules) {
            if rule.action == MatchAction::Discard && mask.contains(id) {
                continue;
            }
            let Some(pat) = dir_find(rule, dir, &name_lc, &path_lc) else {
                continue;
            };
            if rule.action == MatchAction::Discard {
                return ScopeVerdict {
                    discard: Some(id),
                    hits: Vec::new(),
                };
            }
            verdict.hits.extend(rule.hit(id, pat, None));
        }
        verdict
    }

    /// The metadata phase: name hits and the read plan, with no I/O.
    #[must_use]
    pub fn classify_meta(&self, file: &FileSubject<'_>) -> MetaVerdict {
        let views = file.views();
        let numbers = Numbers::of(file);
        let size = file.size();
        let mut hits: Vec<(RuleHit, Report)> = Vec::new();
        let mut discard = None;
        let mut forced = RuleBits::new(self.rules.len());
        for (id, rule) in self.scoped(&self.file_rules) {
            if !rule.admits_size(size) {
                continue;
            }
            let Some(pat) = file_find(rule, &views, &numbers) else {
                continue;
            };
            match rule.action {
                MatchAction::Discard => {
                    discard.get_or_insert(id);
                }
                MatchAction::Snaffle | MatchAction::Relay => {
                    hits.extend(rule.hit(id, pat, None).map(|h| (h, rule.report)));
                }
            }
            for &target in &rule.targets {
                forced.insert(target);
            }
        }

        if let Some(rule) = discard {
            hits.retain(|(h, _)| self.rule(h.rule).is_some_and(|r| r.override_discard));
            let plan = if hits.is_empty() {
                Plan::Discard { rule }
            } else {
                Plan::NameOnly
            };
            return MetaVerdict { plan, hits };
        }

        let mut eligible = RuleBits::new(self.rules.len());
        for (id, rule) in self.scoped(&self.content_rules) {
            let excluded = rule
                .exclude_paths
                .as_ref()
                .is_some_and(|set| views.iter().any(|v| set.is_match(&v.path)));
            if rule.admits_size(size) && !excluded {
                eligible.insert(id);
            }
        }
        let mut run = self.universal_content.clone();
        run.union_with(&forced);
        run.intersect_with(&eligible);

        let read = if size == 0 {
            hits.iter()
                .any(|(_, report)| *report == Report::IfUnscanned)
        } else {
            !run.is_empty()
        };
        let plan = if read {
            Plan::ReadContent(ContentPlan {
                run,
                eligible,
                comments: CommentStyle::for_extension(
                    views.first().map_or("", NameView::extension_lc),
                ),
                decode: if file.is_swap_name() {
                    DecodeHint::Lenient
                } else {
                    DecodeHint::Auto
                },
            })
        } else {
            Plan::NameOnly
        };
        MetaVerdict { plan, hits }
    }

    #[must_use]
    pub fn classify_content(&self, view: &ContentView<'_>, plan: &ContentPlan) -> ContentVerdict {
        self.classify_content_until(view, plan, &|| false)
    }

    /// The content phase: every planned rule at most once, plus the eligible rules a match
    /// relays to. Call it after every successful read, binary content included (bytes rules
    /// run on [`ContentView::raw`]). `stop` is polled before each rule and while a rule
    /// rejects many candidates.
    #[must_use]
    pub fn classify_content_until(
        &self,
        view: &ContentView<'_>,
        plan: &ContentPlan,
        stop: &dyn Fn() -> bool,
    ) -> ContentVerdict {
        let mut queue: VecDeque<RuleId> = plan.run.iter().collect();
        let mut done = RuleBits::new(self.rules.len());
        let mut text = view.text().map(|t| FileText::new(t, plan.comments));
        let mut hits = Vec::new();
        let mut stopped = false;
        while let Some(id) = queue.pop_front() {
            let Some(rule) = self.rule(id) else {
                continue;
            };
            if done.contains(id) {
                continue;
            }
            if stop() {
                stopped = true;
                break;
            }
            done.insert(id);
            let found = match (&rule.matcher, text.as_mut()) {
                (Matcher::Text(m), Some(file)) => match accept(rule, m, file, stop) {
                    Ok(found) => found.map(|f| {
                        let span = HitSpan {
                            base: SpanBase::Text,
                            matched: f.matched,
                            secret: f.secret,
                        };
                        (f.pat, span)
                    }),
                    Err(Stopped) => {
                        stopped = true;
                        break;
                    }
                },
                (Matcher::Bytes(m), _) => m.first(view.raw()).map(|(pat, matched)| {
                    let span = HitSpan {
                        base: SpanBase::Raw,
                        matched,
                        secret: None,
                    };
                    (pat, span)
                }),
                _ => None,
            };
            let Some((pat, span)) = found else {
                continue;
            };
            hits.extend(rule.hit(id, pat, Some(span)));
            for &target in &rule.targets {
                if plan.eligible.contains(target) && !done.contains(target) {
                    queue.push_back(target);
                }
            }
        }
        hits.sort_by_key(|h| h.rule);
        let coverage = if stopped {
            Coverage::Stopped
        } else if view.text().is_none() {
            Coverage::Binary
        } else if view.truncated() {
            Coverage::Truncated
        } else {
            Coverage::Complete
        };
        ContentVerdict { hits, coverage }
    }

    /// Both phases and the report policy in one call, for tools and tests. `content` is the
    /// bytes read and whether they are only a prefix; `None` means unread. Spans index
    /// `ContentView::new(bytes, truncated, plan.decode_hint())`.
    #[must_use]
    pub fn classify(&self, file: &FileSubject<'_>, content: Option<(&[u8], bool)>) -> Vec<RuleHit> {
        let verdict = self.classify_meta(file);
        let content = match (verdict.content_plan(), content) {
            (Some(plan), Some((raw, truncated))) => {
                let view = ContentView::new(raw, truncated, plan.decode_hint());
                Some(self.classify_content(&view, plan))
            }
            _ => None,
        };
        verdict.finish(content)
    }

    fn scoped<'s>(
        &'s self,
        ids: &'s [RuleId],
    ) -> impl Iterator<Item = (RuleId, &'s CompiledRule)> + 's {
        ids.iter()
            .filter_map(|&id| self.rule(id).map(|rule| (id, rule)))
    }
}

fn subject_find(rule: &CompiledRule, s: &str, s_lc: &str) -> Option<usize> {
    match &rule.matcher {
        Matcher::Subject(m) => m.find(s, s_lc),
        Matcher::Text(_) | Matcher::Bytes(_) => None,
    }
}

fn dir_find(
    rule: &CompiledRule,
    dir: &DirSubject<'_>,
    name_lc: &str,
    path_lc: &str,
) -> Option<usize> {
    match rule.location {
        Loc::FileName => subject_find(rule, dir.name(), name_lc),
        Loc::FilePath => subject_find(rule, dir.path(), path_lc),
        _ => None,
    }
}

/// The first view that matches decides the pattern; numeric locations are checked once.
fn file_find(rule: &CompiledRule, views: &[NameView<'_>], n: &Numbers) -> Option<usize> {
    let number = |s: &str| subject_find(rule, s, s);
    match rule.location {
        Loc::FileLength => number(&n.length),
        Loc::FileOwnerUid => number(&n.uid),
        Loc::FileOwnerGid => number(&n.gid),
        Loc::FileMode => n.mode.as_deref().and_then(number),
        Loc::FileName => views
            .iter()
            .find_map(|v| subject_find(rule, &v.name, &v.name_lc)),
        Loc::FileExtension => views
            .iter()
            .find_map(|v| subject_find(rule, v.extension(), v.extension_lc())),
        Loc::FilePath => views
            .iter()
            .find_map(|v| subject_find(rule, &v.path, &v.path_lc)),
        Loc::ExportPath | Loc::FileContentAsString | Loc::FileContentAsBytes => None,
    }
}

/// The leftmost accepted match across the rule's patterns. Every line decision (comment,
/// excluded line, where to resume) uses the anchor: the secret group's start, or the first
/// byte of the match that is not a line terminator.
fn accept(
    rule: &CompiledRule,
    m: &TextMatcher,
    file: &mut FileText<'_>,
    stop: &dyn Fn() -> bool,
) -> Result<Option<Found>, Stopped> {
    let text = file.text;
    let mut best: Option<Found> = None;
    let mut excluded_lines: HashMap<(usize, usize), bool> = HashMap::new();
    for pat in m.candidates(text) {
        let mut pos = 0;
        let mut rejected = 0usize;
        while let Some(c) = m.find_at(pat, text, pos) {
            if best
                .as_ref()
                .is_some_and(|b| c.matched.start >= b.matched.start)
            {
                break;
            }
            if c.matched.is_empty() {
                match next_char_boundary(text, c.matched.end) {
                    Some(next) => {
                        pos = next;
                        continue;
                    }
                    None => break,
                }
            }
            let Some(resume) = rejection(rule, file, &mut excluded_lines, &c) else {
                best = Some(c);
                break;
            };
            pos = resume;
            rejected += 1;
            if rejected.is_multiple_of(STOP_CHECK_INTERVAL) && stop() {
                return Err(Stopped);
            }
            if rejected == MAX_REJECTED_CANDIDATES {
                tracing::debug!(rule = %rule.name, pattern = pat, "candidate cap reached");
                break;
            }
        }
    }
    Ok(best)
}

/// Where to resume when candidate `c` is rejected, or `None` to accept it. A rejected line
/// resumes on the next line; a rejected value right after the match.
fn rejection(
    rule: &CompiledRule,
    file: &mut FileText<'_>,
    excluded_lines: &mut HashMap<(usize, usize), bool>,
    c: &Found,
) -> Option<usize> {
    let text = file.text;
    let start = first_non_terminator(text, &c.matched);
    let anchor = c.secret.as_ref().map_or(start, |s| s.start);
    let after_anchor_line = |file: &FileText<'_>| {
        let lines = file.lines();
        lines.next_line_start(lines.line_of(anchor))
    };
    if rule.skip_comments {
        let line = file.lines().line_of(anchor);
        if file.is_comment(line) {
            return Some(after_anchor_line(file));
        }
    }
    if let Some(set) = &rule.exclude_lines {
        let lines = file.lines();
        let first = lines.line_of(start);
        let span = (first, lines.line_of(c.matched.end - 1).max(first));
        let excluded = *excluded_lines
            .entry(span)
            .or_insert_with(|| set.is_match(lines.text_span(span.0..=span.1)));
        if excluded {
            return Some(after_anchor_line(file));
        }
    }
    if let Some(set) = &rule.exclude_values {
        let value = c.secret.clone().unwrap_or_else(|| c.matched.clone());
        if set.is_match(text.get(value).unwrap_or_default()) {
            return Some(c.matched.end);
        }
    }
    None
}

fn first_non_terminator(text: &str, range: &Range<usize>) -> usize {
    text.as_bytes()
        .get(range.clone())
        .and_then(|b| b.iter().position(|&c| c != b'\r' && c != b'\n'))
        .map_or(range.start, |i| range.start + i)
}

fn next_char_boundary(text: &str, i: usize) -> Option<usize> {
    (i + 1..=text.len()).find(|&j| text.is_char_boundary(j))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::classifier::probe::{SEARCHES, get, reset};
    use crate::core::FileStat;

    fn rule(name: &str, scope: &str, loc: &str, kind: &str, pattern: &str, extra: &str) -> String {
        let action = if extra.contains("action") {
            ""
        } else if extra.contains("relay_targets") {
            "action = 'Relay'\n"
        } else if extra.contains("triage") {
            "action = 'Snaffle'\n"
        } else {
            "action = 'Snaffle'\ntriage = 'Red'\n"
        };
        format!(
            "[[rules]]\nname = '{name}'\nscope = '{scope}Enumeration'\nmatch_location = '{loc}'\n\
             match_type = '{kind}'\npatterns = ['{pattern}']\n{action}{extra}\n"
        )
    }

    fn text(name: &str, pattern: &str, extra: &str) -> String {
        rule(
            name,
            "Contents",
            "FileContentAsString",
            "Regex",
            pattern,
            extra,
        )
    }

    fn file(name: &str, loc: &str, pattern: &str, extra: &str) -> String {
        rule(name, "File", loc, "Exact", pattern, extra)
    }

    fn set(rules: &[String]) -> RuleSet {
        RuleSet::from_toml("t.toml", &rules.concat()).expect("valid rules")
    }

    fn stat(size: usize) -> FileStat {
        FileStat {
            size: size as u64,
            mode: 0o644,
            uid: 1000,
            gid: 1000,
            mtime: None,
        }
    }

    fn meta(rules: &RuleSet, path: &str, size: usize) -> MetaVerdict {
        rules.classify_meta(&FileSubject::new(path, &stat(size)))
    }

    fn content(
        rules: &RuleSet,
        path: &str,
        body: &[u8],
        stop: &dyn Fn() -> bool,
    ) -> ContentVerdict {
        let verdict = meta(rules, path, body.len());
        let plan = verdict.content_plan().expect("plans a read");
        let view = ContentView::new(body, false, plan.decode_hint());
        rules.classify_content_until(&view, plan, stop)
    }

    /// The secret group or the whole match.
    fn values(rules: &RuleSet, body: &str) -> Vec<String> {
        content(rules, "/srv/notes.txt", body.as_bytes(), &|| false)
            .hits
            .into_iter()
            .filter_map(|h| h.span)
            .map(|s| body[s.secret.unwrap_or(s.matched)].to_owned())
            .collect()
    }

    fn names(hits: &[RuleHit]) -> Vec<&str> {
        hits.iter().map(|h| &*h.rule_name).collect()
    }

    fn scan(rules: &RuleSet, path: &str, body: &[u8]) -> Vec<String> {
        let hits = rules.classify(
            &FileSubject::new(path, &stat(body.len())),
            Some((body, false)),
        );
        hits.iter().map(|h| h.rule_name.to_string()).collect()
    }

    #[test]
    fn the_leftmost_accepted_match_wins_across_patterns() {
        let both = r"a(?P<secret>\d+)', 'b(?P<secret>\d+)";
        let rules = set(&[text("C", both, "exclude_values = ['^1$']")]);
        for (body, want) in [("a2 b3", "2"), ("b3 a2", "3"), ("a1 b3 a2", "3")] {
            assert_eq!(values(&rules, body), [want], "{body}");
        }
        let hits = content(&rules, "/x", b"a1 b3", &|| false).hits;
        assert_eq!(*hits[0].matched_pattern, *r"b(?P<secret>\d+)");
        assert_eq!(
            hits[0].span,
            Some(HitSpan {
                base: SpanBase::Text,
                matched: 3..5,
                secret: Some(4..5)
            })
        );
        assert_eq!(values(&rules, "a1 b1"), [""; 0]);
    }

    #[test]
    fn exclusions_test_the_value_or_the_line_they_name() {
        let key = r"pass=(?P<secret>\w+)";
        let value = set(&[text("C", key, "exclude_values = ['(?i)^todo$']")]);
        assert_eq!(values(&value, "pass=hunter2 # TODO"), ["hunter2"]);
        assert_eq!(values(&value, "pass=TODO pass=hunter2"), ["hunter2"]);
        let whole = set(&[text("C", r"key-\w+", "exclude_values = ['^key-test$']")]);
        assert_eq!(values(&whole, "key-test key-real"), ["key-real"]);
        let line = set(&[text("C", key, "exclude_lines = ['grep']")]);
        assert_eq!(values(&line, "grep pass=a pass=b\npass=c"), ["c"]);

        let path = set(&[text("C", "secret", r"exclude_file_paths = ['/s\.txt$']")]);
        assert_eq!(scan(&path, "/d/other.txt.bak", b"secret"), ["C"]);
        for excluded in ["/d/s.txt", "/d/s.txt.BAK"] {
            assert_eq!(
                *meta(&path, excluded, 6).plan(),
                Plan::NameOnly,
                "{excluded}"
            );
        }
    }

    #[test]
    fn a_commented_line_hides_only_itself_under_every_line_ending() {
        let key = r"(?m)(?:^|[^A-Za-z\r\n])pass[ \t]*=(?P<secret>\w+)";
        let rules = set(&[text("C", key, "skip_comments = true")]);
        for nl in ["\n", "\r\n", "\r"] {
            for comment in ["# settings", "# pass=commented", "; pass=a pass=b"] {
                let body = format!("{comment}{nl}{nl}pass=real{nl}");
                assert_eq!(values(&rules, &body), ["real"], "{body:?}");
            }
            let body = format!("x{nl}# pass=commented");
            assert_eq!(values(&rules, &body), [""; 0], "{body:?}");
        }
        let two_lines = r"pass:\s*(?:# )?(?P<secret>\w+)";
        let rules = set(&[text("C", two_lines, "skip_comments = true")]);
        let body = "pass:\n# commented\npass: real\n";
        assert_eq!(values(&rules, body), ["real"], "the value's line decides");
    }

    #[test]
    fn rejected_candidates_cost_one_search_each_up_to_a_cap() {
        let key = r"k=(?P<secret>\w+)";
        let rules = set(&[text(
            "C",
            key,
            "skip_comments = true\nexclude_values = ['^no$']",
        )]);
        for rejected in ["# k=a k=b k=c\n", "k=no "] {
            let body = rejected.repeat(MAX_REJECTED_CANDIDATES - 1) + "\nk=real";
            reset(&SEARCHES);
            assert_eq!(values(&rules, &body), ["real"], "{rejected:?}");
            assert_eq!(get(&SEARCHES), MAX_REJECTED_CANDIDATES, "{rejected:?}");
        }
        let body = "k=no ".repeat(MAX_REJECTED_CANDIDATES) + "k=real";
        assert_eq!(values(&rules, &body), [""; 0], "the rule gives up");
    }

    #[test]
    fn a_stopped_scan_reports_no_coverage() {
        let rules = set(&[
            text("Slow", r"k=(?P<secret>\w+)", "exclude_values = ['^x$']"),
            text("Next", "real", ""),
        ]);
        let stop_after = |polls: usize| {
            let left = Cell::new(polls);
            move || {
                left.set(left.get().saturating_sub(1));
                left.get() == 0
            }
        };
        let short = "real";
        let long = "k=x ".repeat(STOP_CHECK_INTERVAL) + "real";
        for (label, body, polls, want, coverage) in [
            ("between rules", short, 2, 0, Coverage::Stopped),
            (
                "while a rule rejects matches",
                &long,
                2,
                0,
                Coverage::Stopped,
            ),
            ("not stopped", &long, 9, 1, Coverage::Complete),
        ] {
            let c = content(&rules, "/a", body.as_bytes(), &stop_after(polls));
            assert_eq!((c.hits.len(), c.coverage), (want, coverage), "{label}");
        }
    }

    #[test]
    fn a_discarded_file_is_never_read() {
        let rules = set(&[
            file("Zip", "FileExtension", "zip", "action = 'Discard'"),
            file("Named", "FileName", "keys.zip", "override_discard = true"),
            file("Plain", "FileName", "keys.zip', 'a.zip", ""),
            text("C", "secret", ""),
        ]);
        let discard = Plan::Discard { rule: RuleId(0) };
        assert_eq!(*meta(&rules, "/d/A.ZIP", 6).plan(), discard);
        assert_eq!(scan(&rules, "/d/a.zip", b"secret"), [""; 0]);
        assert_eq!(*meta(&rules, "/d/keys.zip", 6).plan(), Plan::NameOnly);
        assert_eq!(scan(&rules, "/d/keys.zip", b"secret"), ["Named"]);
        assert_eq!(scan(&rules, "/d/a.txt", b"secret"), ["C"]);
    }

    #[test]
    fn size_and_mode_gate_the_metadata_phase() {
        let rules = set(&[
            file("Small", "FileName", "dump", "max_size = 10"),
            file("Mode", "FileMode", "0644", ""),
            file("Owner", "FileOwnerUid", "1000", ""),
            text("C", "secret", "max_size = 10"),
        ]);
        let v = meta(&rules, "/dump", 10);
        assert!(v.content_plan().is_some_and(|p| p.contains(RuleId(3))));
        assert_eq!(names(&v.finish(None)), ["Small", "Mode", "Owner"]);
        let v = meta(&rules, "/dump", 11);
        assert_eq!(*v.plan(), Plan::NameOnly);
        assert_eq!(names(&v.finish(None)), ["Mode", "Owner"]);
        let link = stat(4);
        let link = FileSubject::new("/link", &link).non_regular();
        assert_eq!(names(&rules.classify_meta(&link).finish(None)), ["Owner"]);
    }

    #[test]
    fn a_name_baseline_is_kept_until_the_content_disproves_it() {
        let rules = set(&[
            file("Npmrc", "FileName", ".npmrc", "report = 'IfUnscanned'"),
            file("Always", "FileName", ".npmrc", "triage = 'Black'"),
            text("Token", "npm_", ""),
            text("Id", "azure", "triage = 'Green'"),
        ]);
        let run = |body: Option<&[u8]>, coverage| {
            let v = meta(&rules, "/h/.npmrc", 9);
            let content = body.map(|b| ContentVerdict {
                coverage,
                ..content(&rules, "/h/.npmrc", b, &|| false)
            });
            let hits = v.finish(content);
            names(&hits).join(" ")
        };
        for (body, coverage, want) in [
            (None, Coverage::Complete, "Npmrc Always"),
            (Some("clean"), Coverage::Complete, "Always"),
            (Some("clean"), Coverage::Truncated, "Npmrc Always"),
            (Some("clean"), Coverage::Binary, "Npmrc Always"),
            (Some("clean"), Coverage::Stopped, "Npmrc Always"),
            (Some("azure"), Coverage::Truncated, "Npmrc Always Id"),
            (Some("npm_"), Coverage::Truncated, "Always Token"),
        ] {
            let got = run(body.map(str::as_bytes), coverage);
            assert_eq!(got, want, "{body:?} {coverage:?}");
        }
        let view = ContentView::new(b"clean", true, DecodeHint::Auto);
        let v = meta(&rules, "/h/.npmrc", 9);
        let cut = rules.classify_content(&view, v.content_plan().expect("reads"));
        assert_eq!(cut.coverage, Coverage::Truncated);

        assert_eq!(
            scan(&rules, "/h/.npmrc", b""),
            ["Always"],
            "an empty file is clean"
        );
        assert_eq!(*meta(&rules, "/h/empty.txt", 0).plan(), Plan::NameOnly);
    }

    #[test]
    fn relayed_rules_run_once_and_only_when_relayed_to() {
        let only = "relay_only = true\nexclude_file_paths = ['/skip/']";
        let rules = set(&[
            file("Conf", "FileExtension", "conf", "relay_targets = ['Mid']"),
            text("A", "alpha", "relay_targets = ['End']"),
            text("B", "beta", "relay_targets = ['End']"),
            text("Mid", "mid", "relay_only = true\nrelay_targets = ['End']"),
            text("End", "end", only),
        ]);
        for (path, body, want) in [
            ("/a.txt", "end mid", 0),
            ("/a.txt", "alpha end", 1),
            ("/a.txt", "alpha beta end", 1),
            ("/a.CONF", "mid end", 1),
            ("/a.conf", "end", 0),
            ("/skip/a.conf", "alpha mid end", 0),
        ] {
            let c = content(&rules, path, body.as_bytes(), &|| false);
            assert_eq!(names(&c.hits), vec!["End"; want], "{path} {body}");
        }
        let direct = set(&[
            file("Conf", "FileExtension", "conf", "relay_targets = ['End']"),
            text("End", "end", only),
        ]);
        assert_eq!(scan(&direct, "/a.conf", b"end"), ["End"]);
        for unread in ["/skip/a.conf", "/a.txt"] {
            assert_eq!(*meta(&direct, unread, 3).plan(), Plan::NameOnly, "{unread}");
        }
    }

    #[test]
    fn only_byte_rules_see_binary_content() {
        let hive = r"\Aregf";
        let rules = set(&[
            text("Str", "password", ""),
            rule("Hive", "Contents", "FileContentAsBytes", "Regex", hive, ""),
        ]);
        let body = b"regf\x00\x01\x00\x00password";
        let c = content(&rules, "/w/SAM", body, &|| false);
        assert_eq!(
            (names(&c.hits), c.coverage),
            (vec!["Hive"], Coverage::Binary)
        );
        let span = HitSpan {
            base: SpanBase::Raw,
            matched: 0..4,
            secret: None,
        };
        assert_eq!(c.hits[0].span, Some(span));
        assert_eq!(
            scan(&rules, "/w/.sam.swp", body),
            ["Str", "Hive"],
            "a swap file is text"
        );
    }

    #[test]
    fn exports_and_directories_report_unless_a_discard_matches() {
        let discard = "action = 'Discard'";
        for (scope, loc) in [("Share", "ExportPath"), ("Directory", "FilePath")] {
            let rules = set(&[
                rule("Backups", scope, loc, "Contains", "backup", ""),
                rule("Homes", scope, loc, "StartsWith", "/home", ""),
                rule("Iso", scope, loc, "EndsWith", "/iso", discard),
            ]);
            for (path, want, discarded) in [
                ("/home/BACKUPS", vec!["Backups", "Homes"], false),
                ("/homework", vec![], false),
                ("/home/iso", vec![], true),
            ] {
                let v = match scope {
                    "Share" => rules.classify_export(path),
                    _ => rules.classify_dir(&DirSubject::new(path), &RuleMask::EMPTY),
                };
                assert_eq!(names(&v.hits), want, "{scope} {path}");
                assert_eq!(v.discard, discarded.then_some(RuleId(2)), "{scope} {path}");
            }
        }
    }

    #[test]
    fn a_scan_root_is_exempt_from_the_discards_it_matches() {
        let discard = "action = 'Discard'";
        let cache = "(?:^|/)var/cache(?:/|$)";
        let rules = set(&[
            rule("Cache", "Directory", "FilePath", "Regex", cache, discard),
            rule(
                "Modules",
                "Directory",
                "FileName",
                "Exact",
                "node_modules",
                discard,
            ),
        ]);
        let mask = rules.discard_mask(&DirSubject::new("/var/cache/app"));
        for (path, want) in [
            ("/var/cache/app", None),
            ("/var/cache/app/conf", None),
            ("/var/cache/app/node_modules", Some(RuleId(1))),
        ] {
            let v = rules.classify_dir(&DirSubject::new(path), &mask);
            assert_eq!(v.discard, want, "{path}");
        }
        let mask = rules.discard_mask(&DirSubject::new("/srv"));
        assert_eq!(mask, RuleMask::EMPTY);
        let v = rules.classify_dir(&DirSubject::new("/srv/var/cache/x"), &mask);
        assert_eq!(v.discard, Some(RuleId(0)));
    }
}
