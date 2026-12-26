use std::sync::Arc;

use regex::{RegexSet, RegexSetBuilder};

use super::bits::RuleBits;
use super::error::{RuleError, RuleIssue, RuleIssues};
use super::eval::{ContentPlan, HitSpan, MetaVerdict, RuleHit};
use super::load::{self, RuleSources};
use super::pattern::Matcher;
use super::schema::{EnumerationScope, MatchAction, MatchLocation, RawRule, Report, RuleFile};
use super::validate::{REGEX_SIZE_LIMIT, Validated, validate};
use crate::core::Triage;

/// Evidence window when a content rule sets no `context_bytes`.
pub(crate) const DEFAULT_CONTEXT_BYTES: usize = 200;

/// A rule's position in its [`RuleSet`], in definition order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuleId(pub(crate) u16);

impl RuleId {
    pub(crate) fn from_index(i: usize) -> Option<Self> {
        u16::try_from(i).ok().map(Self)
    }

    pub(crate) const fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RuleInfo<'a> {
    pub id: RuleId,
    pub name: &'a str,
    pub origin: &'a str,
    pub scope: EnumerationScope,
    pub location: MatchLocation,
    pub action: MatchAction,
    pub triage: Option<Triage>,
    pub report: Report,
    pub relay_only: bool,
    /// Evidence window for content hits.
    pub context_bytes: usize,
    pub description: Option<&'a str>,
}

#[derive(Debug)]
pub(crate) struct CompiledRule {
    pub name: Arc<str>,
    pub origin: Arc<str>,
    pub scope: EnumerationScope,
    pub location: MatchLocation,
    pub action: MatchAction,
    pub triage: Option<Triage>,
    pub report: Report,
    pub relay_only: bool,
    pub override_discard: bool,
    pub skip_comments: bool,
    pub max_size: Option<u64>,
    pub context_bytes: usize,
    pub description: Option<Box<str>>,
    pub patterns: Box<[Arc<str>]>,
    pub matcher: Matcher,
    pub targets: Box<[RuleId]>,
    pub exclude_values: Option<RegexSet>,
    pub exclude_lines: Option<RegexSet>,
    pub exclude_paths: Option<RegexSet>,
}

impl CompiledRule {
    fn compile(origin: Arc<str>, raw: RawRule, targets: Vec<u16>) -> Result<Self, String> {
        let matcher = Matcher::build(
            raw.match_location,
            raw.match_type,
            &raw.patterns,
            raw.case_sensitive,
        )?;
        Ok(Self {
            exclude_values: regex_set(&raw.exclude_values)?,
            exclude_lines: regex_set(&raw.exclude_lines)?,
            exclude_paths: regex_set(&raw.exclude_file_paths)?,
            patterns: raw.patterns.iter().map(|p| Arc::from(p.as_str())).collect(),
            targets: targets.into_iter().map(RuleId).collect(),
            matcher,
            name: raw.name.into(),
            origin,
            scope: raw.scope,
            location: raw.match_location,
            action: raw.action,
            triage: raw.triage,
            report: raw.report,
            relay_only: raw.relay_only,
            override_discard: raw.override_discard,
            skip_comments: raw.skip_comments,
            max_size: raw.max_size,
            context_bytes: raw.context_bytes.unwrap_or(DEFAULT_CONTEXT_BYTES),
            description: raw.description.map(String::into_boxed_str),
        })
    }

    /// Discard and Relay rules report nothing.
    pub(crate) fn hit(&self, id: RuleId, pat: usize, span: Option<HitSpan>) -> Option<RuleHit> {
        if self.action != MatchAction::Snaffle {
            return None;
        }
        Some(RuleHit {
            rule: id,
            rule_name: Arc::clone(&self.name),
            scope: self.scope,
            triage: self.triage?,
            matched_pattern: self.patterns.get(pat).cloned().unwrap_or_else(|| "".into()),
            span,
        })
    }

    pub(crate) fn admits_size(&self, size: u64) -> bool {
        self.max_size.is_none_or(|max| size <= max)
    }
}

fn regex_set<S: AsRef<str>>(patterns: &[S]) -> Result<Option<RegexSet>, String> {
    if patterns.is_empty() {
        return Ok(None);
    }
    RegexSetBuilder::new(patterns)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map(Some)
        .map_err(|e| e.to_string())
}

/// Every constructor validates, so an invalid set cannot exist.
#[derive(Debug)]
pub struct RuleSet {
    pub(crate) rules: Vec<CompiledRule>,
    pub(crate) export_rules: Vec<RuleId>,
    pub(crate) dir_rules: Vec<RuleId>,
    pub(crate) file_rules: Vec<RuleId>,
    pub(crate) content_rules: Vec<RuleId>,
    /// Every content rule that is not `relay_only`.
    pub(crate) universal_content: RuleBits,
    warnings: Vec<RuleIssue>,
}

const _: () = {
    const fn ok<T: Send + Sync>() {}
    ok::<RuleSet>();
    ok::<ContentPlan>();
    ok::<MetaVerdict>();
};

impl RuleSet {
    pub fn embedded() -> Result<Self, RuleError> {
        Self::load(&RuleSources::default())
    }

    /// Warnings are logged once, those about the shipped rules at debug: they are for rule
    /// authors, not for the user.
    pub fn load(sources: &RuleSources) -> Result<Self, RuleError> {
        let set = Self::from_validated(load::load(sources)?)?;
        for w in &set.warnings {
            if w.origin.starts_with(load::EMBEDDED_ORIGIN) {
                tracing::debug!(origin = %w.origin, rule = %w.rule, "{}", w.message);
            } else {
                tracing::warn!(origin = %w.origin, rule = %w.rule, "{}", w.message);
            }
        }
        Ok(set)
    }

    /// `origin` names the file in errors.
    pub fn from_toml(origin: &str, toml: &str) -> Result<Self, RuleError> {
        let file: RuleFile = toml::from_str(toml).map_err(|source| RuleError::Parse {
            origin: origin.to_owned(),
            source,
        })?;
        let origin: Arc<str> = origin.into();
        Self::compile(
            file.rules
                .into_iter()
                .map(|r| (Arc::clone(&origin), r))
                .collect(),
        )
    }

    /// `(origin, rule)` pairs in definition order.
    pub fn compile(rules: Vec<(Arc<str>, RawRule)>) -> Result<Self, RuleError> {
        Self::from_validated(validate(rules).map_err(RuleError::Invalid)?)
    }

    #[must_use]
    pub fn empty() -> Self {
        Self {
            rules: Vec::new(),
            export_rules: Vec::new(),
            dir_rules: Vec::new(),
            file_rules: Vec::new(),
            content_rules: Vec::new(),
            universal_content: RuleBits::new(0),
            warnings: Vec::new(),
        }
    }

    fn from_validated(v: Validated) -> Result<Self, RuleError> {
        let n = v.rules.len();
        let mut set = Self::empty();
        set.universal_content = RuleBits::new(n);
        set.warnings = v.warnings;
        let mut issues = Vec::new();
        for (i, ((origin, raw), targets)) in v.rules.into_iter().zip(v.targets).enumerate() {
            let name = raw.name.clone();
            let issue = |message: String| RuleIssue {
                origin: Arc::clone(&origin),
                rule: name.clone(),
                message,
            };
            let Some(id) = RuleId::from_index(i) else {
                issues.push(issue("the rule set has too many rules".into()));
                break;
            };
            let rule = match CompiledRule::compile(Arc::clone(&origin), raw, targets) {
                Ok(rule) => rule,
                Err(e) => {
                    issues.push(issue(format!("does not compile: {e}")));
                    continue;
                }
            };
            match rule.scope {
                EnumerationScope::ShareEnumeration => set.export_rules.push(id),
                EnumerationScope::DirectoryEnumeration => set.dir_rules.push(id),
                EnumerationScope::FileEnumeration => set.file_rules.push(id),
                EnumerationScope::ContentsEnumeration => {
                    set.content_rules.push(id);
                    if !rule.relay_only {
                        set.universal_content.insert(id);
                    }
                }
            }
            set.rules.push(rule);
        }
        if issues.is_empty() {
            Ok(set)
        } else {
            Err(RuleError::Invalid(RuleIssues(issues)))
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Relays that change nothing and `relay_only` rules nothing relays to.
    #[must_use]
    pub fn warnings(&self) -> &[RuleIssue] {
        &self.warnings
    }

    /// Linear; for diagnostics and tests.
    #[must_use]
    pub fn find(&self, name: &str) -> Option<RuleId> {
        self.rules
            .iter()
            .position(|r| &*r.name == name)
            .and_then(RuleId::from_index)
    }

    /// # Panics
    /// If `id` is not from this set.
    #[must_use]
    pub fn info(&self, id: RuleId) -> RuleInfo<'_> {
        let r = &self.rules[id.index()];
        RuleInfo {
            id,
            name: &r.name,
            origin: &r.origin,
            scope: r.scope,
            location: r.location,
            action: r.action,
            triage: r.triage,
            report: r.report,
            relay_only: r.relay_only,
            context_bytes: r.context_bytes,
            description: r.description.as_deref(),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = RuleInfo<'_>> {
        (0..self.rules.len())
            .filter_map(RuleId::from_index)
            .map(|id| self.info(id))
    }

    pub(crate) fn rule(&self, id: RuleId) -> Option<&CompiledRule> {
        self.rules.get(id.index())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classifier::content::{ContentView, DecodeHint};
    use crate::classifier::subject::FileSubject;
    use crate::core::FileStat;
    use crate::nfs::probe::scripted::capture_logs;

    const DEAD: &str = r#"
[[rules]]
name = "Dead"
scope = "ContentsEnumeration"
match_location = "FileContentAsString"
match_type = "Regex"
patterns = ["x"]
action = "Snaffle"
triage = "Red"
relay_only = true
"#;

    #[test]
    fn warnings_about_custom_rules_reach_the_log() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("r.toml"), DEAD).unwrap();
        let (_guard, logs) = capture_logs();
        RuleSet::load(&RuleSources {
            dir: Some(dir.path().to_owned()),
            extra: None,
        })
        .expect("warnings do not fail the load");
        let logs = logs.text();
        let warned: Vec<&str> = logs.lines().filter(|l| l.contains("WARN")).collect();
        assert_eq!(warned.len(), 1, "{logs}");
        assert!(
            warned[0].contains("relay_only rule is never relayed to") && warned[0].contains("Dead"),
            "{logs}"
        );
    }

    #[test]
    fn a_plan_from_another_set_cannot_index_out_of_bounds() {
        let toml = DEAD.replace("relay_only = true", "");
        let big = RuleSet::from_toml("t.toml", &toml).expect("valid");
        let meta = FileStat {
            size: 40,
            mode: 0o600,
            uid: 0,
            gid: 0,
            mtime: None,
        };
        let verdict = big.classify_meta(&FileSubject::new("/k/id.pem", &meta));
        let plan = verdict.content_plan().expect("reads").clone();
        let view = ContentView::new(b"x", false, DecodeHint::Auto);
        assert_eq!(big.classify_content(&view, &plan).hits.len(), 1);
        assert!(
            RuleSet::empty()
                .classify_content(&view, &plan)
                .hits
                .is_empty()
        );
    }
}
