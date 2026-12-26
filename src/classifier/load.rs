//! Rule sources: the embedded set, rule directories and `-R` overrides.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use walkdir::WalkDir;

use super::error::RuleError;
use super::schema::{RawRule, RuleFile};
use super::validate::{Validated, validate};

/// Release builds embed `rules/`; debug builds read it from the source tree at run time.
#[derive(rust_embed::Embed)]
#[folder = "rules/"]
struct EmbeddedRules;

const EMBEDDED_FOLDER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/rules");

/// Field names match `[rules] dir/extra`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleSources {
    /// Replaces the embedded set.
    pub dir: Option<PathBuf>,
    /// Merged on top: a rule with an existing name replaces it in place, others are appended.
    pub extra: Option<PathBuf>,
}

pub(crate) type Rules = Vec<(Arc<str>, RawRule)>;

/// The rules of one source (the embedded set or one directory), names unique.
#[derive(Default)]
pub(crate) struct Source {
    pub rules: Rules,
    pub files: usize,
    names: HashMap<String, usize>,
}

impl Source {
    fn add(&mut self, origin: String, bytes: &[u8]) -> Result<(), RuleError> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Err(RuleError::Encoding { origin });
        };
        let file: RuleFile = match toml::from_str(text) {
            Ok(file) => file,
            Err(source) => return Err(RuleError::Parse { origin, source }),
        };
        let origin: Arc<str> = origin.into();
        for rule in file.rules {
            if let Some(&first) = self.names.get(&rule.name) {
                return Err(RuleError::Duplicate {
                    name: rule.name,
                    first: self.rules[first].0.to_string(),
                    second: origin.to_string(),
                });
            }
            self.names.insert(rule.name.clone(), self.rules.len());
            self.rules.push((Arc::clone(&origin), rule));
        }
        self.files += 1;
        Ok(())
    }
}

/// `*.toml`, except editor lock links (`.#name.toml`).
fn is_rule_file(path: &Path) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
        && !path
            .file_name()
            .is_some_and(|n| n.as_encoded_bytes().starts_with(b".#"))
}

pub(crate) const EMBEDDED_ORIGIN: &str = "embedded:";

/// `load_dir`'s order (`b/x.toml` before `b.toml`), so `-r` of a copy of `rules/` loads the
/// rules in the embedded order.
fn walk_order(a: &str, b: &str) -> std::cmp::Ordering {
    a.split('/').cmp(b.split('/'))
}

/// The embedded files in `walk_order`, with origins `embedded:<relpath>`.
pub(crate) fn embedded() -> Result<Source, RuleError> {
    let mut names: Vec<_> = EmbeddedRules::iter()
        .filter(|n| is_rule_file(Path::new(n.as_ref())))
        .collect();
    if names.is_empty() {
        return Err(RuleError::NoEmbeddedRules {
            folder: EMBEDDED_FOLDER,
        });
    }
    names.sort_by(|a, b| walk_order(a, b));
    let mut source = Source::default();
    for name in names {
        let Some(file) = EmbeddedRules::get(&name) else {
            return Err(RuleError::Io {
                path: Path::new(EMBEDDED_FOLDER).join(name.as_ref()),
                source: io::ErrorKind::NotFound.into(),
            });
        };
        source.add(format!("{EMBEDDED_ORIGIN}{name}"), &file.data)?;
    }
    Ok(source)
}

/// The bare OS error, which walkdir's own message leaves out.
fn walk_io(e: walkdir::Error) -> io::Error {
    let text = e.to_string();
    e.into_io_error().unwrap_or_else(|| io::Error::other(text))
}

/// Every rule file below `path`, walked in sorted order. Errors that could hide a rule file
/// fail the load; a dangling or looping link that is not a rule file is skipped with a
/// warning.
pub(crate) fn load_dir(path: &Path) -> Result<Source, RuleError> {
    let io_err = |p: &Path, source| RuleError::Io {
        path: p.to_owned(),
        source,
    };
    if !fs::metadata(path).map_err(|e| io_err(path, e))?.is_dir() {
        return Err(RuleError::NotADirectory {
            path: path.to_owned(),
        });
    }
    let mut source = Source::default();
    for entry in WalkDir::new(path).follow_links(true).sort_by_file_name() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                let Some(p) = e.path().map(Path::to_owned) else {
                    return Err(io_err(path, walk_io(e)));
                };
                // An error one level below the directory it names is a failed read of its entries.
                let unlisted = p
                    .strip_prefix(path)
                    .is_ok_and(|rel| rel.components().count() < e.depth());
                let is_dir =
                    e.loop_ancestor().is_none() && fs::metadata(&p).is_ok_and(|m| m.is_dir());
                if unlisted || is_rule_file(&p) || is_dir {
                    return Err(io_err(&p, walk_io(e)));
                }
                tracing::warn!(
                    path = %p.display(),
                    error = %walk_io(e),
                    "skipping an unreadable entry in the rules directory"
                );
                continue;
            }
        };
        if entry.file_type().is_file() && is_rule_file(entry.path()) {
            let bytes = fs::read(entry.path()).map_err(|e| io_err(entry.path(), e))?;
            source.add(entry.path().display().to_string(), &bytes)?;
        }
    }
    if source.files == 0 {
        return Err(RuleError::NoRuleFiles {
            path: path.to_owned(),
        });
    }
    Ok(source)
}

/// The warnings describe `RuleSet` semantics, so `RuleSet::load` logs them.
pub(crate) fn load(sources: &RuleSources) -> Result<Validated, RuleError> {
    let (base, mut from) = match &sources.dir {
        Some(dir) => (load_dir(dir)?, dir.display().to_string()),
        None => (embedded()?, "the embedded rules".to_owned()),
    };
    let mut files = base.files;
    let mut rules = base.rules;
    if let Some(extra) = &sources.extra {
        let extra_source = load_dir(extra)?;
        files += extra_source.files;
        merge(&mut rules, extra_source.rules);
        from = format!("{from} + {}", extra.display());
    }
    if rules.is_empty() {
        return Err(RuleError::Empty);
    }
    let validated = validate(rules).map_err(RuleError::Invalid)?;
    tracing::info!(
        "loaded {} rules ({files} files) from {from}",
        validated.rules.len()
    );
    Ok(validated)
}

fn merge(base: &mut Rules, extra: Rules) {
    let mut index: HashMap<String, usize> = base
        .iter()
        .enumerate()
        .map(|(i, (_, rule))| (rule.name.clone(), i))
        .collect();
    for (origin, rule) in extra {
        if let Some(&i) = index.get(&rule.name) {
            tracing::info!(rule = %rule.name, from = %base[i].0, to = %origin, "rule overridden");
            base[i] = (origin, rule);
        } else {
            index.insert(rule.name.clone(), base.len());
            base.push((origin, rule));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn file_rule(name: &str, triage: &str) -> String {
        format!(
            "[[rules]]\nname = \"{name}\"\nscope = \"FileEnumeration\"\n\
             match_location = \"FileName\"\nmatch_type = \"Exact\"\npatterns = [\"x\"]\n\
             action = \"Snaffle\"\ntriage = \"{triage}\"\n"
        )
    }

    fn dir_with(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in files {
            let path = dir.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        dir
    }

    fn names(rules: &Rules) -> Vec<&str> {
        rules.iter().map(|(_, r)| r.name.as_str()).collect()
    }

    fn load_from(dir: &Path, extra: Option<&Path>) -> Result<Validated, RuleError> {
        load(&RuleSources {
            dir: Some(dir.to_owned()),
            extra: extra.map(Path::to_owned),
        })
    }

    fn error(path: &Path) -> String {
        match load_from(path, None) {
            Ok(_) => panic!("{} loaded", path.display()),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn a_source_that_cannot_be_read_fully_fails_and_is_named() {
        let dir = dir_with(&[("ok/a.toml", &file_rule("A", "Red")), ("none/x.md", "x")]);
        let at = |rel: &str| dir.path().join(rel);
        fs::create_dir(at("utf8")).unwrap();
        fs::write(at("utf8/a.toml"), b"name = \"\xff\"").unwrap();
        fs::create_dir(at("link")).unwrap();
        fs::copy(at("ok/a.toml"), at("link/a.toml")).unwrap();
        symlink("gone.toml", at("link/b.TOML")).unwrap();
        fs::create_dir(at("empty")).unwrap();
        fs::write(at("empty/a.toml"), "# nothing yet\n").unwrap();
        for (source, blamed, reason) in [
            ("missing", "missing", ": No such file or directory"),
            ("ok/a.toml", "ok/a.toml", ": not a directory"),
            ("none", "none", ": no *.toml rule files found"),
            ("utf8", "utf8/a.toml", ": rule file is not valid UTF-8"),
            ("link", "link/b.TOML", ": No such file or directory"),
        ] {
            let (e, want) = (
                error(&at(source)),
                at(blamed).display().to_string() + reason,
            );
            assert!(e.starts_with(&want), "{source}: {e}");
        }
        assert_eq!(error(&at("empty")), "the loaded rule set contains no rules");
    }

    #[test]
    fn a_mistake_in_a_rule_file_names_the_file_line_and_field() {
        let rule = file_rule("A", "Red");
        for (toml, line, reason) in [
            (
                format!("{rule}typo = 1\n"),
                "line 9",
                "unknown field `typo`",
            ),
            (
                rule.replace("patterns = [\"x\"]\n", ""),
                "line 1",
                "missing field `patterns`",
            ),
            (
                rule.replace("Red", "purple"),
                "line 8",
                "unknown triage level \"purple\" (expected black, red, yellow or green)",
            ),
            (
                rule.replace("\"FileName\"", "\"filename\""),
                "line 4",
                "unknown variant `filename`",
            ),
            ("rule = []".into(), "line 1", "unknown field `rule`"),
        ] {
            let dir = dir_with(&[("a.toml", &toml)]);
            let e = error(dir.path());
            let origin = dir.path().join("a.toml").display().to_string();
            assert!(e.starts_with(&origin), "{reason}: {e}");
            assert!(e.contains(line) && e.contains(reason), "{reason}: {e}");
            let inline = crate::classifier::RuleSet::from_toml("README.md:7", &toml)
                .unwrap_err()
                .to_string();
            assert_eq!(inline, e.replace(&origin, "README.md:7"));
        }
    }

    #[test]
    fn stray_links_beside_the_rule_files_are_skipped() {
        let dir = dir_with(&[("a.toml", &file_rule("A", "rEd")), ("sub/x", "")]);
        symlink("alice@host.1234", dir.path().join(".#a.toml")).unwrap();
        symlink("nowhere", dir.path().join("notes")).unwrap();
        symlink(dir.path(), dir.path().join("sub/loop")).unwrap();
        let source = load_dir(dir.path()).expect("skips the links");
        assert_eq!(names(&source.rules), ["A"]);
    }

    #[test]
    fn a_copy_of_the_embedded_rules_loads_in_the_same_order() {
        let embedded = embedded().expect("embedded rules");
        let on_disk = load_dir(Path::new(EMBEDDED_FOLDER)).expect("the rules directory");
        assert!(embedded.files > 1);
        assert_eq!(embedded.files, on_disk.files);
        assert_eq!(names(&embedded.rules), names(&on_disk.rules));

        let files = ["a/z.toml", "a-b/y.toml", "a.toml", "b/x.toml", "b.toml"];
        let mut sorted = files;
        sorted.sort_by(|a, b| walk_order(a, b));
        let texts = files.map(|f| (f, file_rule(f, "Red")));
        let dir = dir_with(&texts.each_ref().map(|(f, t)| (*f, t.as_str())));
        assert_eq!(names(&load_dir(dir.path()).unwrap().rules), sorted);
    }

    #[test]
    fn extra_rules_replace_in_place_and_the_result_is_validated_again() {
        let relay = "[[rules]]\nname = \"Entry\"\nscope = \"FileEnumeration\"\n\
                     match_location = \"FileExtension\"\nmatch_type = \"Exact\"\n\
                     patterns = [\"conf\"]\naction = \"Relay\"\nrelay_targets = [\"Target\"]\n";
        let target = "[[rules]]\nname = \"Target\"\nscope = \"ContentsEnumeration\"\n\
                      match_location = \"FileContentAsString\"\nmatch_type = \"Regex\"\n\
                      patterns = [\"secret\"]\naction = \"Snaffle\"\ntriage = \"Red\"\n\
                      relay_only = true\n";
        let base = dir_with(&[
            ("a.toml", &file_rule("First", "Green")),
            ("b.toml", &[relay, target].concat()),
        ]);
        let (first, new) = (file_rule("First", "Black"), file_rule("New", "Red"));
        let extra = dir_with(&[("x.toml", &[new, first].concat())]);
        let v = load_from(base.path(), Some(extra.path())).expect("valid");
        assert_eq!(names(&v.rules), ["First", "Entry", "Target", "New"]);
        assert_eq!(v.rules[0].1.triage, Some(crate::core::Triage::Black));
        let x = extra.path().join("x.toml").display().to_string();
        assert_eq!(*v.rules[0].0, *x);

        fs::write(&x, file_rule("Target", "Red")).unwrap();
        let b = base.path().join("b.toml").display().to_string();
        let e = load_from(base.path(), Some(extra.path())).unwrap_err();
        assert_eq!(
            e.to_string(),
            format!(
                "1 invalid rule(s):\n  {b}: rule 'Entry': relay target 'Target' ({x}) is a \
                 FileEnumeration rule; relay targets must be ContentsEnumeration rules"
            )
        );
    }

    #[test]
    fn a_rule_defined_twice_names_both_files() {
        let rule = file_rule("Same", "Red");
        let dir = dir_with(&[("a.toml", &rule), ("b.toml", &rule)]);
        let file = |name: &str| dir.path().join(name).display().to_string();
        assert_eq!(
            error(dir.path()),
            format!(
                "rule 'Same' is defined twice ({} and {})",
                file("a.toml"),
                file("b.toml")
            )
        );
    }
}
