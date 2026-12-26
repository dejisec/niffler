use std::path::{Path, PathBuf};

use super::error::ConfigError;
use super::model::{ListSource, NifflerConfig};

const HINT_1X: &str = "\nThis looks like a Niffler 1.x config; 2.0 has another layout. Write a new file and copy \
     your settings into it: niffler scan --print-config > niffler-2.toml";

impl NifflerConfig {
    /// Relative paths in the file are resolved against its directory.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let base = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        Self::from_toml_str(&text, Some(base)).map_err(|e| match e {
            ConfigError::Parse { message, hint, .. } => ConfigError::Parse {
                path: Some(path.to_path_buf()),
                message,
                hint,
            },
            other => other,
        })
    }

    /// With a `base`, relative paths set in the text are rebased onto it.
    pub fn from_toml_str(text: &str, base: Option<&Path>) -> Result<Self, ConfigError> {
        let raw = toml::from_str::<toml::Table>(text).ok();
        let mut cfg = toml::from_str::<Self>(text).map_err(|e| ConfigError::Parse {
            path: None,
            message: e.to_string(),
            hint: if raw.as_ref().is_some_and(looks_like_1x) {
                HINT_1X
            } else {
                ""
            },
        })?;
        if let Some(base) = base {
            let sets_db_path = raw
                .as_ref()
                .and_then(|t| t.get("output"))
                .and_then(toml::Value::as_table)
                .is_some_and(|o| o.contains_key("db_path"));
            cfg.rebase(base, sets_db_path);
        }
        Ok(cfg)
    }

    fn rebase(&mut self, base: &Path, db_path: bool) {
        let scope = &mut self.scope;
        let paths = self
            .rules
            .dir
            .iter_mut()
            .chain(self.rules.extra.iter_mut())
            .chain(scope.local_paths.iter_mut())
            .chain(
                scope
                    .target_file
                    .iter_mut()
                    .chain(scope.exclude_file.iter_mut())
                    .filter_map(|s| match s {
                        ListSource::File(p) => Some(p),
                        ListSource::Stdin => None,
                    }),
            )
            .chain(self.shell.history_file.iter_mut())
            .chain(db_path.then_some(&mut self.output.db_path));
        for p in paths {
            rebase_path(base, p);
        }
    }
}

fn rebase_path(base: &Path, p: &mut PathBuf) {
    if p.is_relative() && !p.as_os_str().is_empty() {
        let joined = base.join(&*p);
        *p = std::path::absolute(&joined).unwrap_or(joined);
    }
}

fn looks_like_1x(t: &toml::Table) -> bool {
    let has = |section: &str, key: &str| {
        t.get(section)
            .and_then(toml::Value::as_table)
            .is_some_and(|s| s.contains_key(key))
    };
    ["generate_config", "rules_dir", "extra_rules"]
        .iter()
        .any(|k| t.contains_key(*k))
        || has("discovery", "targets")
        || has("discovery", "privileged_port")
        || has("scanner", "uid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DisplayMode, OperatingMode};
    use crate::core::Triage;
    use crate::nfs::options::{NfsVersionPref, PrivilegedPort};

    fn parse(text: &str) -> Result<NifflerConfig, ConfigError> {
        NifflerConfig::from_toml_str(text, None)
    }

    #[test]
    fn a_file_changes_only_the_keys_it_sets() {
        type Set = fn(&mut NifflerConfig);
        let rows: [(&str, Set); 17] = [
            ("", |_| ()),
            ("mode = \"enum\"", |c| c.mode = OperatingMode::Enumerate),
            ("[scope]\nexcludes = [\"h\"]", |c| {
                c.scope.exclude = vec!["h".into()];
            }),
            ("[scope]\nlocal_path = [\"d\"]", |c| {
                c.scope.local_paths = vec!["d".into()];
            }),
            ("[scope]\ntarget_file = \"-\"", |c| {
                c.scope.target_file = Some(ListSource::Stdin);
            }),
            ("[scope]\nexclude_file = \"a\"", |c| {
                c.scope.exclude_file = vec![ListSource::File("a".into())];
            }),
            ("[scope]\nexclude_file = [\"a\", \"-\"]", |c| {
                c.scope.exclude_file = vec![ListSource::File("a".into()), ListSource::Stdin];
            }),
            ("[nfs]\nversion = 3", |c| c.nfs.version = NfsVersionPref::V3),
            ("[nfs]\nversion = \"4\"", |c| {
                c.nfs.version = NfsVersionPref::V4;
            }),
            ("[nfs]\nversion = \"v4\"", |c| {
                c.nfs.version = NfsVersionPref::V4;
            }),
            ("[nfs]\nversion = \"auto\"", |_| ()),
            ("[nfs]\nprivileged_port = \"always\"", |c| {
                c.nfs.privileged_port = PrivilegedPort::Always;
            }),
            ("[discovery]\ncheck_subtree_bypass = true", |c| {
                c.discovery.check_subtree_escape = true;
            }),
            ("[output]\ndisplay = \"plain\"", |c| {
                c.output.display = DisplayMode::Plain;
            }),
            ("[output]\nmin_severity = \"RED\"", |c| {
                c.output.min_severity = Triage::Red;
            }),
            ("[output]\nfail_on = \"Black\"", |c| {
                c.output.fail_on = Some(Triage::Black);
            }),
            ("[output]", |_| ()),
        ];
        for (text, set) in rows {
            let mut want = NifflerConfig::default();
            set(&mut want);
            assert_eq!(parse(text).unwrap(), want, "{text}");
        }
    }

    #[test]
    fn an_unknown_key_is_refused_in_every_table() {
        for table in std::iter::once("").chain(super::super::template::SECTIONS.iter().copied()) {
            let (text, line) = match table {
                "" => ("bogus_key = 1".to_owned(), "line 1"),
                _ => (format!("[{table}]\nbogus_key = 1"), "line 2"),
            };
            let msg = parse(&text).unwrap_err().to_string();
            assert!(
                msg.contains(line) && msg.contains("unknown field `bogus_key`, expected"),
                "[{table}]: {msg}"
            );
        }
    }

    #[test]
    fn a_value_of_the_wrong_kind_is_refused_and_shown_with_its_key() {
        for text in [
            "mode = \"fast\"",
            "scope.targets = \"h\"",
            "scope.exclude_file = 1",
            "nfs.version = 2",
            "nfs.privileged_port = true",
            "nfs.proxy = \"http://p:1\"",
            "nfs.proxy = \"socks5://u:p@p:1\"",
            "auth.uid = -1",
            "auth.uid = 4294967296",
            "walker.tasks = \"many\"",
            "scanner.tasks = 1.5",
            "output.display = \"gui\"",
            "output.min_severity = \"none\"",
            "output.fail_on = \"none\"",
            "output.linger = \"yes\"",
        ] {
            let err = parse(text).expect_err(text).to_string();
            assert!(
                err.starts_with("invalid config file: ") && err.contains(&format!("| {text}\n")),
                "{text}: {err}"
            );
        }
    }

    #[test]
    fn a_1x_file_is_recognized() {
        const HINT: &str = "niffler scan --print-config > niffler-2.toml";
        for (text, old) in [
            ("rules_dir = \"/r\"", true),
            ("generate_config = false", true),
            ("[discovery]\ntargets = [\"10.0.0.1\"]", true),
            ("[discovery]\nprivileged_port = true", true),
            ("[scanner]\nuid = 65534", true),
            ("[scanner]\nbogus = 1", false),
            ("not toml {", false),
        ] {
            let err = parse(text).unwrap_err().to_string();
            assert_eq!(err.ends_with(HINT), old, "{text}: {err}");
        }
    }

    #[test]
    fn relative_paths_are_resolved_against_the_file_that_sets_them() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("cfg.toml");
        std::fs::write(
            &file,
            "[scope]\ntarget_file = \"t\"\nexclude_file = [\"-\", \"x\", \"/abs/x\"]\n\
             local_paths = [\"d\"]\n[rules]\ndir = \"r\"\nextra = \"/abs/e\"\n\
             [output]\ndb_path = \"out.db\"\n[shell]\nhistory_file = \"hist\"\n",
        )
        .unwrap();
        let cfg = NifflerConfig::load(&file).unwrap();
        let at = |name: &str| tmp.path().join(name);
        let mut want = NifflerConfig::default();
        want.scope.target_file = Some(ListSource::File(at("t")));
        want.scope.exclude_file = vec![
            ListSource::Stdin,
            ListSource::File(at("x")),
            ListSource::File("/abs/x".into()),
        ];
        want.scope.local_paths = vec![at("d")];
        want.rules.dir = Some(at("r"));
        want.rules.extra = Some("/abs/e".into());
        want.output.db_path = at("out.db");
        want.shell.history_file = Some(at("hist"));
        assert_eq!(cfg, want);
    }

    #[test]
    fn a_file_that_cannot_be_loaded_is_named() {
        let tmp = tempfile::tempdir().unwrap();
        let at = |name: &str| tmp.path().join(name);
        std::fs::write(at("bad.toml"), "[nfs]\nversion = 2").unwrap();
        std::fs::write(at("latin1.toml"), b"mode = \"\xe9\"").unwrap();
        for (name, before, after) in [
            ("missing.toml", "cannot read config file ", ""),
            ("latin1.toml", "cannot read config file ", ""),
            ("bad.toml", "invalid config file ", ": TOML parse error"),
        ] {
            let msg = NifflerConfig::load(&at(name)).unwrap_err().to_string();
            let want = format!("{before}{}{after}", at(name).display());
            assert!(msg.starts_with(&want), "{name}: {msg}");
        }
    }
}
