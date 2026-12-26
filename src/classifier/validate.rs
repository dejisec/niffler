//! The rule-set validation matrix. Every problem becomes a [`RuleIssue`]; all of them are
//! reported together, grouped by rule in definition order.

use std::collections::HashMap;
use std::sync::Arc;

use super::error::{RuleIssue, RuleIssues};
use super::schema::{EnumerationScope as Scope, MatchAction as Action, MatchLocation as Loc};
use super::schema::{MatchType, RawRule, Report};

/// Longest allowed relay chain, in hops.
pub(crate) const MAX_RELAY_DEPTH: usize = 8;
pub(crate) const REGEX_SIZE_LIMIT: usize = 16 << 20;
const MAX_CONTEXT_BYTES: usize = 4096;
const MAX_RULES: usize = u16::MAX as usize;

/// A rule set that passed [`validate`]; `targets[i]` are rule `i`'s resolved relay targets.
#[derive(Debug)]
pub(crate) struct Validated {
    pub rules: Vec<(Arc<str>, RawRule)>,
    pub targets: Vec<Vec<u16>>,
    pub warnings: Vec<RuleIssue>,
}

pub(crate) fn validate(rules: Vec<(Arc<str>, RawRule)>) -> Result<Validated, RuleIssues> {
    if let Some((origin, rule)) = rules.get(MAX_RULES) {
        return Err(RuleIssues(vec![RuleIssue {
            origin: Arc::clone(origin),
            rule: rule.name.clone(),
            message: format!("the rule set has more than {MAX_RULES} rules"),
        }]));
    }

    let mut index: HashMap<&str, usize> = HashMap::with_capacity(rules.len());
    let mut messages: Vec<Vec<String>> = vec![Vec::new(); rules.len()];
    for (i, (_, rule)) in rules.iter().enumerate() {
        if let Some(&first) = index.get(rule.name.as_str()) {
            messages[i].push(format!(
                "name is already used by a rule in {}",
                rules[first].0
            ));
        } else {
            index.insert(&rule.name, i);
        }
        check_rule(rule, &mut messages[i]);
    }

    let mut targets: Vec<Vec<u16>> = vec![Vec::new(); rules.len()];
    for (i, (_, rule)) in rules.iter().enumerate() {
        if !may_relay(rule) {
            continue;
        }
        for name in &rule.relay_targets {
            let message = if *name == rule.name {
                format!("relay target '{name}' is the rule itself")
            } else if let Some(&j) = index.get(name.as_str()) {
                let (origin, target) = &rules[j];
                if target.scope == Scope::ContentsEnumeration {
                    if let Ok(j) = u16::try_from(j)
                        && !targets[i].contains(&j)
                    {
                        targets[i].push(j);
                    }
                    continue;
                }
                format!(
                    "relay target '{name}' ({origin}) is a {:?} rule; relay targets must be \
                     ContentsEnumeration rules",
                    target.scope
                )
            } else {
                format!("relay target '{name}' does not exist")
            };
            messages[i].push(message);
        }
    }

    let names: Vec<&str> = rules.iter().map(|(_, r)| r.name.as_str()).collect();
    check_graph(&names, &targets, &mut messages);

    let issues: Vec<RuleIssue> = rules
        .iter()
        .zip(messages)
        .flat_map(|((origin, rule), messages)| {
            messages.into_iter().map(|message| RuleIssue {
                origin: Arc::clone(origin),
                rule: rule.name.clone(),
                message,
            })
        })
        .collect();
    if issues.is_empty() {
        let warnings = warnings(&rules, &targets);
        Ok(Validated {
            rules,
            targets,
            warnings,
        })
    } else {
        Err(RuleIssues(issues))
    }
}

/// Relays that change nothing and `relay_only` rules nothing relays to: the set still works,
/// but the author probably meant something else.
fn warnings(rules: &[(Arc<str>, RawRule)], targets: &[Vec<u16>]) -> Vec<RuleIssue> {
    let mut targeted = vec![false; rules.len()];
    let mut messages: Vec<Vec<String>> = vec![Vec::new(); rules.len()];
    for (i, list) in targets.iter().enumerate() {
        for &j in list {
            let j = usize::from(j);
            targeted[j] = true;
            let target = &rules[j].1;
            if !target.relay_only {
                messages[i].push(format!(
                    "relay target '{}' is not relay_only; mark it relay_only or drop the relay",
                    target.name
                ));
            }
        }
    }
    for (j, (_, rule)) in rules.iter().enumerate() {
        if rule.relay_only && !targeted[j] {
            messages[j].push("relay_only rule is never relayed to, so it never runs".into());
        }
    }
    rules
        .iter()
        .zip(messages)
        .flat_map(|((origin, rule), messages)| {
            messages.into_iter().map(|message| RuleIssue {
                origin: Arc::clone(origin),
                rule: rule.name.clone(),
                message,
            })
        })
        .collect()
}

fn may_relay(rule: &RawRule) -> bool {
    !rule.relay_targets.is_empty()
        && matches!(rule.action, Action::Relay | Action::Snaffle)
        && matches!(
            rule.scope,
            Scope::FileEnumeration | Scope::ContentsEnumeration
        )
}

const fn location_allowed(scope: Scope, loc: Loc) -> bool {
    match scope {
        Scope::ShareEnumeration => matches!(loc, Loc::ExportPath),
        Scope::DirectoryEnumeration => matches!(loc, Loc::FileName | Loc::FilePath),
        Scope::FileEnumeration => matches!(
            loc,
            Loc::FileName
                | Loc::FileExtension
                | Loc::FilePath
                | Loc::FileLength
                | Loc::FileOwnerUid
                | Loc::FileOwnerGid
                | Loc::FileMode
        ),
        Scope::ContentsEnumeration => {
            matches!(loc, Loc::FileContentAsString | Loc::FileContentAsBytes)
        }
    }
}

const fn action_allowed(scope: Scope, action: Action) -> bool {
    match action {
        Action::Snaffle => true,
        Action::Discard => !matches!(scope, Scope::ContentsEnumeration),
        Action::Relay => matches!(scope, Scope::FileEnumeration | Scope::ContentsEnumeration),
    }
}

fn check_rule(rule: &RawRule, out: &mut Vec<String>) {
    let (scope, loc, action) = (rule.scope, rule.match_location, rule.action);
    let content_string = scope == Scope::ContentsEnumeration && loc == Loc::FileContentAsString;

    if rule.name.is_empty() {
        out.push("name must not be empty".into());
    } else if rule
        .name
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        out.push("name must not contain whitespace or control characters".into());
    }
    if !location_allowed(scope, loc) {
        out.push(format!("match_location {loc:?} is not valid at {scope:?}"));
    }
    if !action_allowed(scope, action) {
        out.push(format!("action {action:?} is not valid at {scope:?}"));
    }
    match (action, rule.triage) {
        (Action::Snaffle, None) => out.push("action Snaffle requires a triage".into()),
        (Action::Discard | Action::Relay, Some(_)) => out.push(format!(
            "triage is only valid with action Snaffle, not {action:?}"
        )),
        _ => {}
    }
    if action == Action::Relay && rule.relay_targets.is_empty() {
        out.push("action Relay requires relay_targets".into());
    }
    let relay_forbidden = action == Action::Discard
        || (action == Action::Snaffle
            && matches!(scope, Scope::ShareEnumeration | Scope::DirectoryEnumeration));
    if relay_forbidden && !rule.relay_targets.is_empty() {
        out.push(format!(
            "relay_targets are not valid on a {action:?} rule at {scope:?}"
        ));
    }
    if rule.relay_only && scope != Scope::ContentsEnumeration {
        out.push("relay_only is only valid at ContentsEnumeration".into());
    }
    if rule.case_sensitive.is_some() && loc.is_numeric() {
        out.push(format!("case_sensitive is not valid on {loc:?}"));
    }
    let file_snaffle = scope == Scope::FileEnumeration && action == Action::Snaffle;
    if rule.report == Report::IfUnscanned && !file_snaffle {
        out.push("report IfUnscanned is only valid on FileEnumeration Snaffle rules".into());
    }
    if rule.override_discard && !file_snaffle {
        out.push("override_discard is only valid on FileEnumeration Snaffle rules".into());
    }
    if rule.match_type == MatchType::Glob
        && !matches!(loc, Loc::FileName | Loc::FilePath | Loc::ExportPath)
    {
        out.push(format!(
            "match_type Glob is not valid on {loc:?} (only on FileName, FilePath and ExportPath)"
        ));
    }
    if rule.skip_comments && !content_string {
        out.push(
            "skip_comments is only valid on ContentsEnumeration rules matching \
             FileContentAsString"
                .into(),
        );
    }
    let content_string_only = [
        ("exclude_values", non_empty(&rule.exclude_values)),
        ("exclude_lines", non_empty(&rule.exclude_lines)),
    ];
    for (field, excludes) in content_string_only {
        let Some(excludes) = excludes else { continue };
        if content_string {
            check_exclusions(field, excludes, out);
        } else {
            out.push(format!(
                "{field} is only valid on ContentsEnumeration rules matching FileContentAsString"
            ));
        }
    }
    if rule.exclude_patterns.is_some() {
        out.push(
            "exclude_patterns was removed in rules v2: use exclude_lines to skip whole lines, \
             or exclude_values to skip matched values"
                .into(),
        );
    }
    if !rule.exclude_file_paths.is_empty() {
        if scope == Scope::ContentsEnumeration {
            check_exclusions("exclude_file_paths", &rule.exclude_file_paths, out);
        } else {
            out.push("exclude_file_paths is only valid at ContentsEnumeration".into());
        }
    }
    if let Some(n) = rule.context_bytes {
        if scope != Scope::ContentsEnumeration {
            out.push("context_bytes is only valid at ContentsEnumeration".into());
        } else if n > MAX_CONTEXT_BYTES {
            out.push(format!(
                "context_bytes must be at most {MAX_CONTEXT_BYTES}, not {n}"
            ));
        }
    }
    if rule.max_size.is_some()
        && !matches!(scope, Scope::FileEnumeration | Scope::ContentsEnumeration)
    {
        out.push("max_size is only valid at FileEnumeration or ContentsEnumeration".into());
    }
    check_patterns(rule, out);
}

fn non_empty(v: &[String]) -> Option<&[String]> {
    (!v.is_empty()).then_some(v)
}

fn check_patterns(rule: &RawRule, out: &mut Vec<String>) {
    if rule.patterns.is_empty() {
        out.push("patterns must not be empty".into());
        return;
    }
    let bytes = rule.match_location == Loc::FileContentAsBytes;
    let mut empty_reported = false;
    for p in &rule.patterns {
        if p.is_empty() {
            if !empty_reported {
                out.push("patterns must not contain an empty string".into());
                empty_reported = true;
            }
            continue;
        }
        match rule.match_type {
            MatchType::Regex => match compile_regex(p, bytes) {
                Err(e) => out.push(format!("pattern '{p}' is not a valid regex: {e}")),
                Ok(()) if can_match_empty(p, bytes) => {
                    out.push(format!("pattern '{p}' can match the empty string"));
                }
                Ok(()) => {}
            },
            MatchType::Glob => {
                if let Err(e) = globset::Glob::new(p) {
                    out.push(format!("pattern '{p}' is not a valid glob: {e}"));
                }
            }
            MatchType::Exact
            | MatchType::Contains
            | MatchType::StartsWith
            | MatchType::EndsWith => {}
        }
    }
}

/// Exclusion regexes may match the empty string; they only have to compile.
fn check_exclusions(field: &str, patterns: &[String], out: &mut Vec<String>) {
    for p in patterns {
        if let Err(e) = compile_regex(p, false) {
            out.push(format!("{field} pattern '{p}' is not a valid regex: {e}"));
        }
    }
}

fn compile_regex(pattern: &str, bytes: bool) -> Result<(), regex::Error> {
    if bytes {
        regex::bytes::RegexBuilder::new(pattern)
            .unicode(false)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map(drop)
    } else {
        regex::RegexBuilder::new(pattern)
            .size_limit(REGEX_SIZE_LIMIT)
            .build()
            .map(drop)
    }
}

/// `is_match("")` misses zero-width-only patterns such as `\b` or `(?m)^`; the HIR's
/// minimum length does not.
fn can_match_empty(pattern: &str, bytes: bool) -> bool {
    regex_syntax::ParserBuilder::new()
        .unicode(!bytes)
        .utf8(!bytes)
        .build()
        .parse(pattern)
        .is_ok_and(|hir| hir.properties().minimum_len() == Some(0))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Colour {
    White,
    Grey,
    Black,
}

/// Iterative three-colour DFS in definition order: one visit per rule and per edge. A back
/// edge is a cycle, reported with its path on the rule it returns to. Without cycles, the
/// memoised longest chain is checked against [`MAX_RELAY_DEPTH`] and reported once, on the
/// rule that starts it.
fn check_graph(names: &[&str], targets: &[Vec<u16>], messages: &mut [Vec<String>]) {
    let n = targets.len();
    let mut colour = vec![Colour::White; n];
    let mut depth = vec![0usize; n];
    let mut cyclic = false;
    for root in 0..n {
        if colour[root] != Colour::White {
            continue;
        }
        colour[root] = Colour::Grey;
        let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
        while let Some((v, next)) = stack.last_mut() {
            let v = *v;
            if let Some(&w) = targets[v].get(*next) {
                *next += 1;
                let w = usize::from(w);
                match colour[w] {
                    Colour::White => {
                        colour[w] = Colour::Grey;
                        stack.push((w, 0));
                    }
                    Colour::Grey => {
                        cyclic = true;
                        if let Some(start) = stack.iter().position(|&(u, _)| u == w) {
                            let path: Vec<&str> = stack[start..]
                                .iter()
                                .map(|&(u, _)| names[u])
                                .chain([names[w]])
                                .collect();
                            messages[w].push(format!("relay cycle: {}", path.join(" -> ")));
                        }
                    }
                    Colour::Black => {}
                }
            } else {
                depth[v] = targets[v]
                    .iter()
                    .map(|&w| depth[usize::from(w)] + 1)
                    .max()
                    .unwrap_or(0);
                colour[v] = Colour::Black;
                stack.pop();
            }
        }
    }
    if cyclic {
        return;
    }

    let too_deep = |v: usize| depth[v] > MAX_RELAY_DEPTH;
    let mut fed = vec![false; n];
    for v in (0..n).filter(|&v| too_deep(v)) {
        for &w in &targets[v] {
            fed[usize::from(w)] = true;
        }
    }
    for v in (0..n).filter(|&v| too_deep(v) && !fed[v]) {
        let mut chain = vec![names[v]];
        let mut at = v;
        while let Some(next) = targets[at]
            .iter()
            .map(|&w| usize::from(w))
            .filter(|&w| depth[w] < depth[at])
            .max_by_key(|&w| depth[w])
        {
            chain.push(names[next]);
            at = next;
        }
        messages[v].push(format!(
            "relay chain is longer than {MAX_RELAY_DEPTH} hops: {}",
            chain.join(" -> ")
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classifier::schema::RuleFile;

    fn rules(toml: &str) -> Vec<(Arc<str>, RawRule)> {
        let origin: Arc<str> = Arc::from("t.toml");
        let file: RuleFile = toml::from_str(toml).unwrap_or_else(|e| panic!("{e}\n{toml}"));
        file.rules
            .into_iter()
            .map(|r| (Arc::clone(&origin), r))
            .collect()
    }

    fn issues(toml: &str) -> Vec<String> {
        let issues = validate(rules(toml)).err().map_or(Vec::new(), |e| e.0);
        issues
            .into_iter()
            .map(|i| format!("{}: {}", i.rule, i.message))
            .collect()
    }

    fn rule(name: &str, scope: &str, loc: &str, kind: &str, action: &str, extra: &str) -> String {
        let patterns = if extra.lines().any(|l| l.starts_with("patterns")) {
            ""
        } else {
            "patterns = ['x']\n"
        };
        format!(
            "[[rules]]\nname = \"{name}\"\nscope = \"{scope}Enumeration\"\n\
             match_location = \"{loc}\"\nmatch_type = \"{kind}\"\naction = \"{action}\"\n\
             {patterns}{extra}\n"
        )
    }

    fn file(loc: &str, kind: &str, action: &str, extra: &str) -> String {
        rule("R", "File", loc, kind, action, extra)
    }

    fn snaffle(extra: &str) -> String {
        file(
            "FileName",
            "Exact",
            "Snaffle",
            &format!("triage = 'Red'\n{extra}"),
        )
    }

    fn text(name: &str, extra: &str) -> String {
        let extra = format!("triage = 'Red'\n{extra}");
        rule(
            name,
            "Contents",
            "FileContentAsString",
            "Regex",
            "Snaffle",
            &extra,
        )
    }

    fn bytes(extra: &str) -> String {
        text("R", extra).replace("AsString", "AsBytes")
    }

    fn relay(name: &str, target: &str) -> String {
        let extra = format!("relay_targets = ['{target}']");
        rule(
            name,
            "Contents",
            "FileContentAsString",
            "Regex",
            "Relay",
            &extra,
        )
    }

    #[test]
    fn a_rule_that_makes_no_sense_is_refused_with_its_reason() {
        let to_c = "relay_targets = ['C']";
        let green_to_c = "triage = 'Green'\nrelay_targets = ['C']";
        let with_c = |rule: String| rule + &text("C", "");
        for (toml, want) in [
            (
                snaffle("").replace("\"R\"", "\"\""),
                "name must not be empty",
            ),
            (
                snaffle("").replace("\"R\"", "\"Two Words\""),
                "name must not contain whitespace or control characters",
            ),
            (
                snaffle("") + &snaffle(""),
                "name is already used by a rule in t.toml",
            ),
            (
                rule("R", "Share", "FileName", "Exact", "Discard", ""),
                "match_location FileName is not valid at ShareEnumeration",
            ),
            (
                rule("R", "Directory", "FileMode", "Exact", "Discard", ""),
                "match_location FileMode is not valid at DirectoryEnumeration",
            ),
            (
                file("FileContentAsBytes", "Exact", "Discard", ""),
                "match_location FileContentAsBytes is not valid at FileEnumeration",
            ),
            (
                rule(
                    "R",
                    "Contents",
                    "FileContentAsString",
                    "Regex",
                    "Discard",
                    "",
                ),
                "action Discard is not valid at ContentsEnumeration",
            ),
            (
                with_c(rule("R", "Directory", "FileName", "Exact", "Relay", to_c)),
                "action Relay is not valid at DirectoryEnumeration",
            ),
            (
                file("FileName", "Exact", "Snaffle", ""),
                "action Snaffle requires a triage",
            ),
            (
                file("FileName", "Exact", "Discard", "triage = 'Green'"),
                "triage is only valid with action Snaffle, not Discard",
            ),
            (
                file("FileName", "Exact", "Relay", ""),
                "action Relay requires relay_targets",
            ),
            (
                with_c(file("FileName", "Exact", "Discard", to_c)),
                "relay_targets are not valid on a Discard rule at FileEnumeration",
            ),
            (
                with_c(rule(
                    "R",
                    "Share",
                    "ExportPath",
                    "Exact",
                    "Snaffle",
                    green_to_c,
                )),
                "relay_targets are not valid on a Snaffle rule at ShareEnumeration",
            ),
            (
                relay("R", "Missing"),
                "relay target 'Missing' does not exist",
            ),
            (relay("R", "R"), "relay target 'R' is the rule itself"),
            (
                snaffle("relay_only = true"),
                "relay_only is only valid at ContentsEnumeration",
            ),
            (
                file("FileMode", "Exact", "Discard", "case_sensitive = true"),
                "case_sensitive is not valid on FileMode",
            ),
            (
                text("R", "report = 'IfUnscanned'"),
                "report IfUnscanned is only valid on FileEnumeration Snaffle rules",
            ),
            (
                file("FileName", "Exact", "Discard", "override_discard = true"),
                "override_discard is only valid on FileEnumeration Snaffle rules",
            ),
            (
                file("FileMode", "Glob", "Discard", ""),
                "match_type Glob is not valid on FileMode (only on FileName, FilePath and \
                 ExportPath)",
            ),
            (
                bytes("skip_comments = true"),
                "skip_comments is only valid on ContentsEnumeration rules matching \
                 FileContentAsString",
            ),
            (
                bytes("exclude_values = ['x']"),
                "exclude_values is only valid on ContentsEnumeration rules matching \
                 FileContentAsString",
            ),
            (
                bytes("exclude_lines = ['x']"),
                "exclude_lines is only valid on ContentsEnumeration rules matching \
                 FileContentAsString",
            ),
            (
                snaffle("exclude_file_paths = ['x']"),
                "exclude_file_paths is only valid at ContentsEnumeration",
            ),
            (
                text("R", "exclude_patterns = []"),
                "exclude_patterns was removed in rules v2: use exclude_lines to skip whole \
                 lines, or exclude_values to skip matched values",
            ),
            (
                snaffle("context_bytes = 10"),
                "context_bytes is only valid at ContentsEnumeration",
            ),
            (
                text("R", "context_bytes = 4097"),
                "context_bytes must be at most 4096, not 4097",
            ),
            (
                rule(
                    "R",
                    "Directory",
                    "FileName",
                    "Exact",
                    "Discard",
                    "max_size = 1",
                ),
                "max_size is only valid at FileEnumeration or ContentsEnumeration",
            ),
            (text("R", "patterns = []"), "patterns must not be empty"),
            (
                text("R", "patterns = ['a', '', '']"),
                "patterns must not contain an empty string",
            ),
        ] {
            let name = if toml.contains("name = \"\"") {
                ""
            } else if toml.contains("Two Words") {
                "Two Words"
            } else {
                "R"
            };
            assert_eq!(issues(&toml), [format!("{name}: {want}")], "{toml}");
        }
    }

    #[test]
    fn a_pattern_that_does_not_compile_or_matches_everything_is_refused() {
        for (toml, want) in [
            (
                text("R", "patterns = ['(']"),
                "pattern '(' is not a valid regex: ",
            ),
            (
                file("FileName", "Glob", "Discard", "patterns = ['a{b']"),
                "pattern 'a{b' is not a valid glob: ",
            ),
            (
                text("R", "exclude_values = ['(']"),
                "exclude_values pattern '(' is not a valid regex: ",
            ),
            (
                text("R", "exclude_lines = ['[']"),
                "exclude_lines pattern '[' is not a valid regex: ",
            ),
            (
                bytes("exclude_file_paths = ['(']"),
                "exclude_file_paths pattern '(' is not a valid regex: ",
            ),
        ] {
            let got = issues(&toml);
            assert!(
                got.len() == 1 && got[0].starts_with(&format!("R: {want}")),
                "{want}: {got:?}"
            );
        }
        for p in [r"\b", r"\bx*", "(?m)^", "a|", "x?"] {
            let want = [format!("R: pattern '{p}' can match the empty string")];
            let extra = format!("patterns = ['{p}']");
            assert_eq!(issues(&text("R", &extra)), want);
            assert_eq!(issues(&bytes(&extra)), want);
        }
    }

    #[test]
    fn valid_rules_pass() {
        for toml in [
            snaffle("report = 'IfUnscanned'\noverride_discard = true\nmax_size = 10"),
            snaffle("case_sensitive = true"),
            text(
                "R",
                "case_sensitive = false\ncontext_bytes = 4096\nmax_size = 10",
            ),
            text(
                "R",
                "skip_comments = true\nexclude_values = ['x*']\nexclude_lines = ['']\n\
                 exclude_file_paths = ['']",
            ),
            text("R", r"patterns = ['\bx+', '(?m)^#', '\x00']"),
            bytes(r"patterns = ['\A\xD0\xCF']"),
            file("FileName", "Exact", "Discard", "patterns = ['(']"),
            file("FilePath", "Glob", "Discard", ""),
            file("FileMode", "Regex", "Discard", ""),
        ] {
            assert_eq!(issues(&toml), [""; 0], "{toml}");
        }
    }

    #[test]
    fn every_problem_is_listed_in_definition_order() {
        let toml = [
            file("FileName", "Exact", "Snaffle", "case_sensitive = true"),
            text("Fine", ""),
            rule(
                "B",
                "Contents",
                "FileContentAsString",
                "Regex",
                "Discard",
                "triage = 'Red'\ncontext_bytes = 9999",
            ),
        ]
        .concat();
        let e = validate(rules(&toml)).unwrap_err();
        assert_eq!(
            e.to_string(),
            "4 invalid rule(s):\
             \n  t.toml: rule 'R': action Snaffle requires a triage\
             \n  t.toml: rule 'B': action Discard is not valid at ContentsEnumeration\
             \n  t.toml: rule 'B': triage is only valid with action Snaffle, not Discard\
             \n  t.toml: rule 'B': context_bytes must be at most 4096, not 9999"
        );
    }

    #[test]
    fn relay_cycles_and_overlong_chains_are_refused_with_their_path() {
        let entry = file("FileName", "Exact", "Relay", "relay_targets = ['A']");
        let cycle = entry + &relay("A", "B") + &relay("B", "C") + &relay("C", "A");
        assert_eq!(issues(&cycle), ["A: relay cycle: A -> B -> C -> A"]);

        let chain = |hops: usize| {
            let relays = (0..hops).map(|i| relay(&format!("R{i}"), &format!("R{}", i + 1)));
            relays.collect::<String>() + &text(&format!("R{hops}"), "")
        };
        assert_eq!(issues(&chain(MAX_RELAY_DEPTH)), [""; 0]);
        assert_eq!(
            issues(&chain(MAX_RELAY_DEPTH + 1)),
            [
                "R0: relay chain is longer than 8 hops: R0 -> R1 -> R2 -> R3 -> R4 -> R5 -> R6 \
                 -> R7 -> R8 -> R9"
            ]
        );
    }

    #[test]
    fn relays_that_change_nothing_are_warned_about() {
        let toml = [
            snaffle("relay_targets = ['Always', 'Relayed']"),
            text("Always", ""),
            text("Relayed", "relay_only = true"),
            text("Dead", "relay_only = true"),
        ]
        .concat();
        let v = validate(rules(&toml)).expect("warnings do not fail validation");
        let got: Vec<String> = v.warnings.iter().map(ToString::to_string).collect();
        assert_eq!(
            got,
            [
                "t.toml: rule 'R': relay target 'Always' is not relay_only; mark it relay_only \
                 or drop the relay",
                "t.toml: rule 'Dead': relay_only rule is never relayed to, so it never runs",
            ]
        );
    }

    #[test]
    fn a_set_with_more_rules_than_ids_is_refused() {
        let base = rules(&snaffle("")).remove(0);
        let e = validate(vec![base; MAX_RULES + 1]).unwrap_err();
        assert_eq!(
            e.to_string(),
            "1 invalid rule(s):\n  t.toml: rule 'R': the rule set has more than 65535 rules"
        );
    }
}
