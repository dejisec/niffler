use std::ffi::OsString;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::anyhow;
use niffler::logging::{LogRouter, LogSetup};
use niffler::store::Store;
use tracing::Level;
use tracing_subscriber::filter::{EnvFilter, LevelFilter};

use crate::exit::{Fail, usage};
use crate::files::{WriteMode, open_private};

const SCALE: [LevelFilter; 6] = [
    LevelFilter::OFF,
    LevelFilter::ERROR,
    LevelFilter::WARN,
    LevelFilter::INFO,
    LevelFilter::DEBUG,
    LevelFilter::TRACE,
];

#[derive(Debug, thiserror::Error)]
pub enum LogInitError {
    #[error("cannot open log file {}", path.display())]
    File { path: PathBuf, source: io::Error },
    #[error(transparent)]
    Install(#[from] niffler::logging::LogInitError),
}

/// The process-wide subscriber (`niffler::logging`): stderr, the dashboard's pane and alerts,
/// and, with `--log-file`, every line appended to a 0600 file.
pub struct Logging {
    router: LogRouter,
    level: LevelFilter,
    file: Option<LogFile>,
}

struct LogFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Logging {
    pub fn init(
        level: LevelFilter,
        file: Option<&Path>,
        ansi: bool,
        timestamps: bool,
    ) -> Result<Self, LogInitError> {
        let (directives, rejected) = directives(std::env::var_os("RUST_LOG"), level);
        let console_level = if directives == default_directive(level) {
            level
        } else {
            EnvFilter::new(&directives)
                .max_level_hint()
                .unwrap_or(LevelFilter::TRACE)
        };
        let mut log_file = None;
        let mut opened = None;
        if let Some(path) = file {
            let failed = |source| LogInitError::File {
                path: path.to_owned(),
                source,
            };
            let file = open_private(path, WriteMode::Append).map_err(failed)?;
            let meta = file.metadata().map_err(failed)?;
            log_file = Some(LogFile {
                path: path.to_owned(),
                dev: meta.dev(),
                ino: meta.ino(),
            });
            opened = Some(file);
        }
        let router = niffler::logging::install(LogSetup {
            directives,
            stderr_ansi: ansi,
            timestamps,
            file: opened,
        })?;
        if let Some(why) = rejected {
            tracing::warn!("ignoring RUST_LOG: {why}");
        }
        Ok(Self {
            router,
            level: console_level,
            file: log_file,
        })
    }

    pub fn router(&self) -> LogRouter {
        self.router.clone()
    }

    /// niffler's console level, from `-v`/`-q` or, when it is set, `RUST_LOG`.
    pub fn level(&self) -> LevelFilter {
        self.level
    }

    /// Log lines appended to a SQLite database (or its side files) would corrupt it.
    pub fn refuse_database(&self, db: &Path) -> Result<(), Fail> {
        let Some(log) = &self.file else {
            return Ok(());
        };
        let real = std::fs::canonicalize(db).unwrap_or_else(|_| db.to_owned());
        let same = [db, &real]
            .into_iter()
            .flat_map(Store::files_at)
            .any(|f| std::fs::metadata(f).is_ok_and(|m| m.dev() == log.dev && m.ino() == log.ino));
        if same {
            return Err(usage(anyhow!(
                "--log-file {} is the database {} or one of its side files",
                log.path.display(),
                db.display()
            )));
        }
        Ok(())
    }
}

/// `base` moved up one step per `-v` and down one per `-q` on OFF..TRACE, clamped.
pub fn level_for(base: Level, verbose: u8, quiet: u8) -> LevelFilter {
    let base = match base {
        Level::ERROR => 1,
        Level::WARN => 2,
        Level::INFO => 3,
        Level::DEBUG => 4,
        Level::TRACE => 5,
    };
    let idx = (base + usize::from(verbose))
        .saturating_sub(usize::from(quiet))
        .min(SCALE.len() - 1);
    SCALE[idx]
}

/// Dependencies stay at WARN; `-v`/`-q` move only niffler's own level.
fn default_directive(level: LevelFilter) -> String {
    format!("warn,niffler={level}")
}

/// `RUST_LOG` wins when it is set, non-empty and valid; otherwise the default directive,
/// plus the reason when a set value was rejected.
fn directives(rust_log: Option<OsString>, level: LevelFilter) -> (String, Option<String>) {
    let fallback = || default_directive(level);
    let Some(raw) = rust_log.filter(|v| !v.is_empty()) else {
        return (fallback(), None);
    };
    let Some(text) = raw.to_str() else {
        return (fallback(), Some("it is not valid UTF-8".to_owned()));
    };
    match EnvFilter::try_new(text) {
        Ok(_) => (text.to_owned(), None),
        Err(e) => (fallback(), Some(e.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::symlink;

    use tracing_subscriber::fmt::writer::BoxMakeWriter;

    use super::*;

    #[test]
    fn rust_log_wins_unless_it_is_empty_or_invalid() {
        const DEFAULT: &str = "warn,niffler=debug";
        for (raw, want, rejected) in [
            (None, DEFAULT, None),
            (Some(&b""[..]), DEFAULT, None),
            (
                Some(b"niffler=trace,hyper=info"),
                "niffler=trace,hyper=info",
                None,
            ),
            (Some(b"niffler=bogus"), DEFAULT, Some("expected one of")),
            (Some(b"\xff"), DEFAULT, Some("not valid UTF-8")),
        ] {
            let value = raw.map(|v| OsString::from_vec(v.to_vec()));
            let (got, why) = directives(value, LevelFilter::DEBUG);
            assert_eq!(got, want, "{raw:?}");
            assert_eq!(why.is_some(), rejected.is_some(), "{raw:?}: {why:?}");
            if let (Some(why), Some(rejected)) = (why, rejected) {
                assert!(why.contains(rejected), "{raw:?}: {why}");
            }
        }
    }

    #[test]
    fn a_log_file_that_is_the_database_or_a_side_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        for name in ["n.db", "n.db-wal", "n.db-shm", "run.log"] {
            std::fs::write(at(name), "").unwrap();
        }
        symlink(at("n.db"), at("link.db")).unwrap();
        for (log, db, refused) in [
            ("n.db", "n.db", true),
            ("n.db", "link.db", true),
            ("n.db-wal", "n.db", true),
            ("n.db-wal", "link.db", true),
            ("n.db-shm", "n.db", true),
            ("run.log", "n.db", false),
            ("run.log", "missing.db", false),
        ] {
            let meta = std::fs::metadata(at(log)).unwrap();
            let setup = LogSetup {
                directives: "off".into(),
                stderr_ansi: false,
                timestamps: false,
                file: None,
            };
            let logging = Logging {
                router: niffler::logging::build(setup, BoxMakeWriter::new(io::sink)).1,
                level: LevelFilter::OFF,
                file: Some(LogFile {
                    path: at(log),
                    dev: meta.dev(),
                    ino: meta.ino(),
                }),
            };
            let verdict = logging.refuse_database(&at(db));
            assert_eq!(verdict.is_err(), refused, "{log} for {db}");
            if let Err(f) = verdict {
                assert_eq!(f.exit, crate::exit::Exit::Usage, "{log} for {db}");
            }
        }
    }
}
