//! The shipped rules: every rule finds what it is for and leaves its near-misses alone.

#[allow(dead_code, reason = "the writer and the lab test use the rest")]
#[path = "detection_corpus/corpus.rs"]
mod corpus;
#[path = "detection_corpus/rows.rs"]
mod rows;

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use corpus::{Body, Case, ExpectPlan, LAB_ROOT, Mode, Scope, ScopeExpect, sorted};
use niffler::classifier::{
    DirSubject, EnumerationScope, FileSubject, MatchAction, MatchLocation, MatchType, Plan,
    RawRule, Report, RuleFile, RuleHit, RuleMask, RuleSet, ScopeVerdict,
};
use niffler::core::{FileStat, Triage};
use rows::{Fix, NearMiss};

static RULES: LazyLock<RuleSet> = LazyLock::new(|| RuleSet::embedded().expect("embedded rules"));
static CASES: LazyLock<Vec<Case>> = LazyLock::new(corpus::cases);

/// The shipped rules as written, with an origin per file.
static RAW: LazyLock<Vec<(Arc<str>, RawRule)>> = LazyLock::new(|| {
    let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("rules")];
    let mut files = Vec::new();
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(&dir).expect("read rules dir") {
            let path = entry.expect("rules entry").path();
            if path.is_dir() {
                dirs.push(path);
            } else if path.extension().is_some_and(|e| e == "toml") {
                files.push(path);
            }
        }
    }
    files.sort();
    let mut rules = Vec::new();
    for file in files {
        let origin: Arc<str> = file.display().to_string().into();
        let text = std::fs::read_to_string(&file).expect("read rule file");
        let parsed: RuleFile = toml::from_str(&text).expect("rule file parses");
        rules.extend(parsed.rules.into_iter().map(|r| (Arc::clone(&origin), r)));
    }
    rules
});

fn assert_none(problems: &[String]) {
    assert!(
        problems.is_empty(),
        "{} problems:\n{}",
        problems.len(),
        problems.join("\n")
    );
}

fn meta(size: usize, mode: u32) -> FileStat {
    FileStat {
        size: size as u64,
        mode,
        uid: 1000,
        gid: 1000,
        mtime: None,
    }
}

/// A regular file read in full.
fn scan(rules: &RuleSet, path: &str, mode: u32, body: &[u8]) -> Vec<RuleHit> {
    let meta = meta(body.len(), mode);
    rules.classify(&FileSubject::new(path, &meta), Some((body, false)))
}

fn names(hits: &[RuleHit]) -> Vec<String> {
    sorted(hits).into_iter().map(|(rule, _)| rule).collect()
}

fn dir_verdict(path: &str) -> ScopeVerdict {
    RULES.classify_dir(&DirSubject::new(path), &RuleMask::EMPTY)
}

/// The rule that prunes `path` or a directory above it in a walk of the server root.
fn pruned_by(path: &str) -> Option<String> {
    let ends = path.match_indices('/').skip(1).map(|(i, _)| i);
    ends.chain([path.len()]).find_map(|end| {
        let id = dir_verdict(&path[..end]).discard?;
        Some(format!("{} at {}", RULES.info(id).name, &path[..end]))
    })
}

fn scope_of(rule: &str) -> EnumerationScope {
    let id = RULES.find(rule);
    RULES
        .info(id.unwrap_or_else(|| panic!("{rule} is not a rule")))
        .scope
}

fn expects(case: &Case, rule: &str) -> bool {
    case.expect.iter().any(|(r, _)| *r == rule)
}

fn owned(expect: corpus::Expect) -> Vec<(String, Triage)> {
    let mut want: Vec<_> = expect.iter().map(|(r, t)| ((*r).to_owned(), *t)).collect();
    want.sort();
    want
}

#[test]
fn the_corpus_is_classified_exactly() {
    let routed = corpus::route(&RULES, LAB_ROOT, Mode::Scan);
    let mut problems = Vec::new();
    for case in CASES.iter() {
        let (got, want) = (&routed[case.path], owned(case.expect));
        if got.hits != want || got.plan != case.expect_plan.label() {
            problems.push(format!(
                "{}: got {got:?}, want {} {want:?}",
                case.path,
                case.expect_plan.label()
            ));
        }
    }
    assert_none(&problems);
}

#[test]
fn mode_rules_follow_the_permission_bits() {
    let mut problems = Vec::new();
    for mode in 0..=0o7777 {
        let want: Vec<&str> = [
            ("SgidBinaries", 0o2010),
            ("SuidBinaries", 0o4100),
            ("WorldWritableFiles", 0o002),
        ]
        .into_iter()
        .filter(|&(_, bits)| mode & bits == bits)
        .map(|(rule, _)| rule)
        .collect();
        let got = names(&RULES.classify(&FileSubject::new("/srv/app/data", &meta(1, mode)), None));
        if got != want {
            problems.push(format!("{mode:04o}: {got:?}, want {want:?}"));
        }
    }
    assert_none(&problems);
}

#[test]
fn enumerate_mode_reports_every_name_hit_and_no_content() {
    let routed = corpus::route(&RULES, LAB_ROOT, Mode::Enumerate);
    let is_name = |rule: &str| scope_of(rule) == EnumerationScope::FileEnumeration;
    for case in CASES.iter() {
        let got = &routed[case.path].hits;
        assert!(
            got.iter().all(|(r, _)| is_name(r)),
            "{}: {got:?}",
            case.path
        );
        for (rule, triage) in case.expect.iter().filter(|(r, _)| is_name(r)) {
            assert!(
                got.contains(&((*rule).to_owned(), *triage)),
                "{}: {rule} missing from {got:?}",
                case.path
            );
        }
    }
}

#[test]
fn directories_and_exports_get_their_verdict() {
    for case in corpus::scope_cases() {
        let verdict = match case.scope {
            Scope::Export => RULES.classify_export(case.path),
            Scope::Dir => dir_verdict(case.path),
        };
        let discard = verdict.discard.map(|id| RULES.info(id).name);
        let (want_discard, want_hits) = match case.expect {
            ScopeExpect::Discard(rule) => (Some(rule), Vec::new()),
            ScopeExpect::Hits(hits) => (None, owned(hits)),
        };
        assert_eq!(
            (discard, sorted(&verdict.hits)),
            (want_discard, want_hits),
            "{}",
            case.path
        );
    }
}

#[test]
fn system_and_cache_directories_are_pruned() {
    let mut problems = Vec::new();
    for (rule, dirs) in rows::PRUNED {
        for dir in *dirs {
            let got = dir_verdict(dir).discard.map(|id| RULES.info(id).name);
            if got != Some(rule) {
                problems.push(format!("{dir}: got {got:?}, want {rule}"));
            }
        }
    }
    assert_none(&problems);
}

/// Includes the files path rules target, so no directory rule hides them.
#[test]
fn directories_that_hold_credentials_are_walked() {
    let path_rules: Vec<&str> = RULES
        .iter()
        .filter(|r| r.location == MatchLocation::FilePath)
        .filter(|r| r.scope == EnumerationScope::FileEnumeration)
        .map(|r| r.name)
        .collect();
    let targets = CASES
        .iter()
        .filter(|c| path_rules.iter().any(|r| expects(c, r)))
        .map(|c| format!("/{}", c.path));
    let named = rows::NAMES.iter().flat_map(|(_, paths)| *paths);
    let mut problems = Vec::new();
    for path in rows::WALKED
        .iter()
        .chain(named)
        .map(|p| (*p).to_owned())
        .chain(targets)
    {
        if let Some(by) = pruned_by(&path) {
            problems.push(format!("{path}: pruned by {by}"));
        }
    }
    assert_none(&problems);
}

#[test]
fn unread_files_are_reported_by_name_exactly() {
    let mut problems = Vec::new();
    for (want, paths) in rows::NAMES {
        for path in *paths {
            let got = names(&RULES.classify(&FileSubject::new(path, &meta(512, 0o644)), None));
            if got != *want {
                problems.push(format!("{path}: got {got:?}, want {want:?}"));
            }
        }
    }
    assert_none(&problems);
}

#[test]
fn content_formats_are_found_with_their_exact_value() {
    let mut problems = Vec::new();
    for row in rows::formats() {
        let hits = scan(&RULES, row.path, 0o644, row.body.as_bytes());
        let mut want = row.rules.to_vec();
        want.sort_unstable();
        let value = hits
            .iter()
            .find(|h| *h.rule_name == *row.rules[0])
            .and_then(|h| h.span.clone())
            .map(|s| &row.body[s.secret.unwrap_or(s.matched)]);
        if names(&hits) != want || value != Some(&row.value) {
            problems.push(format!(
                "{} {:?}: got {:?} {value:?}, want {want:?} {:?}",
                row.path,
                row.body,
                names(&hits),
                row.value
            ));
        }
    }
    assert_none(&problems);
}

fn fixed(row: &NearMiss) -> NearMiss {
    let mut out = row.clone();
    match row.fix {
        Fix::Mode(mode) => out.mode = mode,
        Fix::Text(from, to) => {
            let (in_path, in_body) = (
                row.path.matches(from).count(),
                row.body.matches(from).count(),
            );
            assert_eq!(
                in_path + in_body,
                1,
                "{} {}: {from:?} once",
                row.rule,
                row.path
            );
            out.path = row.path.replace(from, to).leak();
            out.body = row.body.replace(from, to);
        }
    }
    out
}

/// Whether the row's rule takes effect: a name hit (before the report policy), a content hit, a
/// Discard, or a relay target added to the read.
fn fires(row: &NearMiss) -> bool {
    let id = RULES
        .find(row.rule)
        .unwrap_or_else(|| panic!("{} is not a rule", row.rule));
    let info = RULES.info(id);
    let verdict = match info.scope {
        EnumerationScope::ShareEnumeration => RULES.classify_export(row.path),
        EnumerationScope::DirectoryEnumeration => dir_verdict(row.path),
        EnumerationScope::ContentsEnumeration => {
            let hits = scan(&RULES, row.path, row.mode, row.body.as_bytes());
            return hits.iter().any(|h| h.rule == id);
        }
        EnumerationScope::FileEnumeration => {
            let meta = meta(row.body.len(), row.mode);
            let verdict = RULES.classify_meta(&FileSubject::new(row.path, &meta));
            return match info.action {
                MatchAction::Snaffle => verdict.name_hits().any(|h| h.rule == id),
                MatchAction::Discard => *verdict.plan() == Plan::Discard { rule: id },
                MatchAction::Relay => {
                    let (_, raw) = RAW
                        .iter()
                        .find(|(_, r)| r.name == row.rule)
                        .expect("raw rule");
                    raw.relay_targets.iter().any(|t| {
                        let target = RULES.find(t).expect("relay target");
                        verdict.content_plan().is_some_and(|p| p.contains(target))
                    })
                }
            };
        }
    };
    verdict.discard == Some(id) || verdict.hits.iter().any(|h| h.rule == id)
}

/// Everything that reports or prunes the row.
fn outcome(row: &NearMiss) -> Vec<String> {
    let verdict = match scope_of(row.rule) {
        EnumerationScope::ShareEnumeration => RULES.classify_export(row.path),
        EnumerationScope::DirectoryEnumeration => dir_verdict(row.path),
        EnumerationScope::FileEnumeration | EnumerationScope::ContentsEnumeration => {
            return names(&scan(&RULES, row.path, row.mode, row.body.as_bytes()));
        }
    };
    let discard = verdict.discard.map(|id| RULES.info(id).name.to_owned());
    names(&verdict.hits).into_iter().chain(discard).collect()
}

#[test]
fn near_misses_stay_silent_until_the_one_edit_that_completes_them() {
    let mut problems = Vec::new();
    for row in rows::near_misses() {
        let what = format!("{}: {} {:?} {:?}", row.rule, row.path, row.body, row.fix);
        if fires(&row) {
            problems.push(format!("{what}: fires"));
        }
        let got = outcome(&row);
        if got != row.others {
            problems.push(format!("{what}: got {got:?}, want {:?}", row.others));
        }
        if !fires(&fixed(&row)) {
            problems.push(format!(
                "{what}: is not near, the fix does not make it fire"
            ));
        }
    }
    assert_none(&problems);
}

#[test]
fn every_rule_has_a_near_miss() {
    let covered: BTreeSet<&str> = rows::near_misses().iter().map(|r| r.rule).collect();
    let missing: Vec<&str> = RULES
        .iter()
        .map(|r| r.name)
        .filter(|n| !covered.contains(n))
        .collect();
    assert_eq!(missing, [""; 0], "rules without a near-miss");
}

#[test]
fn every_rule_has_a_positive_case() {
    let scope = corpus::scope_cases();
    let covered = |name: &str, action: MatchAction| {
        match action {
        MatchAction::Snaffle => {
            CASES.iter().any(|c| expects(c, name))
                || scope.iter().any(|s| {
                    matches!(s.expect, ScopeExpect::Hits(h) if h.iter().any(|(r, _)| *r == name))
                })
        }
        MatchAction::Discard => {
            CASES.iter().any(|c| {
                matches!(c.expect_plan, ExpectPlan::Discard(r) | ExpectPlan::Pruned(r) if r == name)
            }) || scope.iter().any(|s| matches!(s.expect, ScopeExpect::Discard(r) if r == name))
        }
        MatchAction::Relay => relay_is_exercised(name),
    }
    };
    let missing: Vec<&str> = RULES
        .iter()
        .filter(|r| !covered(r.name, r.action))
        .map(|r| r.name)
        .collect();
    assert_eq!(missing, [""; 0], "rules without a corpus case");
}

/// Some case's expected hit comes from a target of `relay`, and disappears without it.
fn relay_is_exercised(relay: &str) -> bool {
    let (_, raw) = RAW.iter().find(|(_, r)| r.name == relay).expect("raw rule");
    let without = RAW.iter().filter(|(_, r)| r.name != relay).cloned();
    let without = RuleSet::compile(without.collect()).expect("compiles without one relay");
    CASES.iter().any(|case| {
        raw.relay_targets.iter().any(|t| expects(case, t))
            && !names(&scan(&without, case.path, case.mode, &case.body.bytes()))
                .iter()
                .any(|r| raw.relay_targets.contains(r))
    })
}

/// Splits every rule into one reporting rule per pattern, then runs all rows through them: a
/// pattern nothing matches is untested, and breaking it would go unnoticed. Plain names to skip
/// are left out, since losing one only costs time.
#[test]
fn every_pattern_has_a_matching_row() {
    let mut split = Vec::new();
    for (_, raw) in RAW.iter() {
        let plain = !matches!(raw.match_type, MatchType::Regex | MatchType::Glob);
        if plain && raw.action == MatchAction::Discard {
            continue;
        }
        for pattern in &raw.patterns {
            let mut rule = raw.clone();
            rule.name = format!("{}#{}", raw.name, split.len());
            rule.patterns = vec![pattern.clone()];
            rule.action = MatchAction::Snaffle;
            rule.triage = Some(Triage::Green);
            rule.report = Report::Always;
            rule.relay_targets.clear();
            rule.relay_only = false;
            rule.override_discard = false;
            split.push((Arc::from(pattern.as_str()), rule));
        }
    }
    let split = RuleSet::compile(split).expect("single-pattern rules compile");

    let mut hits: Vec<RuleHit> = Vec::new();
    let pruned = rows::PRUNED.iter().flat_map(|(_, dirs)| *dirs).copied();
    for path in pruned.chain(corpus::scope_cases().iter().map(|c| c.path)) {
        let dir = DirSubject::new(path);
        hits.extend(split.classify_dir(&dir, &RuleMask::EMPTY).hits);
        hits.extend(split.classify_export(path).hits);
    }
    for path in rows::NAMES.iter().flat_map(|(_, paths)| *paths) {
        hits.extend(split.classify(&FileSubject::new(path, &meta(1, 0o644)), None));
    }
    for row in rows::formats() {
        hits.extend(scan(&split, row.path, 0o644, row.body.as_bytes()));
    }
    for case in CASES.iter().filter(|c| c.body.is_complete()) {
        let path = format!("{LAB_ROOT}/{}", case.path);
        hits.extend(scan(&split, &path, case.mode, &case.body.bytes()));
    }
    let matched: BTreeSet<_> = hits.iter().map(|h| h.rule).collect();
    let missing: Vec<String> = split
        .iter()
        .filter(|r| !matched.contains(&r.id))
        .map(|r| format!("{}: {}", r.name, r.origin))
        .collect();
    assert_none(&missing);
}

/// Drops each exclusion in turn: some near-miss of its rule must then be reported.
#[test]
fn every_exclusion_holds_back_a_near_miss() {
    let rows = rows::near_misses();
    let mut problems = Vec::new();
    let mut check = |without: RawRule, dropped: &str| {
        let (name, origin) = (without.name.clone(), Arc::from("t"));
        let rules = RuleSet::compile(vec![(origin, without)]).expect("compiles alone");
        let reported = rows
            .iter()
            .filter(|row| row.rule == name)
            .any(|row| !scan(&rules, row.path, row.mode, row.body.as_bytes()).is_empty());
        if !reported {
            problems.push(format!("{name}: {dropped}"));
        }
    };
    let lists: [fn(&mut RawRule) -> &mut Vec<String>; 3] = [
        |r| &mut r.exclude_values,
        |r| &mut r.exclude_lines,
        |r| &mut r.exclude_file_paths,
    ];
    let content = |r: &&(_, RawRule)| r.1.scope == EnumerationScope::ContentsEnumeration;
    for (_, raw) in RAW.iter().filter(content) {
        let mut rule = raw.clone();
        rule.relay_only = false;
        for list in lists {
            for i in 0..list(&mut rule).len() {
                let mut without = rule.clone();
                let dropped = list(&mut without).remove(i);
                check(without, &dropped);
            }
        }
        if rule.skip_comments {
            rule.skip_comments = false;
            check(rule, "skip_comments");
        }
    }
    assert_none(&problems);
}

#[test]
fn every_if_unscanned_rule_has_a_scanned_and_an_unread_case() {
    let name_hit = |case: &Case, rule: &str| {
        let path = format!("{LAB_ROOT}/{}", case.path);
        let meta = case.meta(case.body.bytes().len() as u64);
        RULES
            .classify_meta(&FileSubject::new(&path, &meta))
            .name_hits()
            .any(|h| *h.rule_name == *rule)
    };
    let mut problems = Vec::new();
    for info in RULES.iter().filter(|r| r.report == Report::IfUnscanned) {
        let (name, triage) = (info.name, info.triage.expect("a triage"));
        let mut hits = CASES.iter().filter(|c| name_hit(c, name));
        let replaced = hits.clone().any(|c| {
            c.body.is_complete()
                && !expects(c, name)
                && c.expect.iter().any(|(r, t)| {
                    scope_of(r) == EnumerationScope::ContentsEnumeration && *t >= triage
                })
        });
        if !replaced {
            problems.push(format!("{name}: no scanned case finds its content"));
        }
        if !hits.any(|c| !c.body.is_complete() && expects(c, name)) {
            problems.push(format!("{name}: no unread or truncated case keeps it"));
        }
    }
    assert_none(&problems);
}

/// Dead relay_only rules and relays that change nothing.
#[test]
fn the_shipped_rules_have_no_warnings() {
    assert_eq!(RULES.warnings(), []);
}

#[test]
fn corpus_files_have_the_access_the_root_squashed_lab_needs() {
    let mut seen = BTreeSet::new();
    for case in CASES.iter() {
        assert!(seen.insert(case.path), "{} twice", case.path);
        let readable = case.mode & 0o004 != 0 || (case.uid != 0 && case.mode & 0o400 != 0);
        let unreadable = case.uid == 0 && case.mode & 0o077 == 0;
        assert!(
            if matches!(case.body, Body::Unreadable(_)) {
                unreadable
            } else {
                readable
            },
            "{}: uid {} mode {:o}",
            case.path,
            case.uid,
            case.mode
        );
    }
    for path in &seen {
        let below = format!("{path}/");
        assert!(
            !seen.iter().any(|p| p.starts_with(&below)),
            "{path} is a file and a directory"
        );
    }
}
