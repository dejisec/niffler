use std::fmt;
use std::path::PathBuf;

use super::template::flag_for;

const NO_TARGETS_HELP: &str = "say what to scan, for example

  niffler scan 10.0.0.0/24      hosts, networks, ranges or HOST:/EXPORT
  niffler scan -T targets.txt   one target per line
  niffler scan -i /mnt/share    local files or folders

or set [scope] in a config file. For more information, try 'niffler scan --help'.";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config file {}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid config file{}: {message}{hint}", display_path(path))]
    Parse {
        path: Option<PathBuf>,
        message: String,
        hint: &'static str,
    },
    #[error("invalid configuration:\n{}", join_lines(.0))]
    Invalid(Vec<Problem>),
    #[error("no targets: {NO_TARGETS_HELP}")]
    NoTargets,
    #[error("cannot write the configuration as TOML: {0}")]
    Template(String),
}

/// Keyed by its TOML path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub key: &'static str,
    pub message: String,
}

impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match flag_for(self.key) {
            "" => write!(f, "  {}: {}", self.key, self.message),
            flag => write!(f, "  {} ({flag}): {}", self.key, self.message),
        }
    }
}

fn display_path(path: &Option<PathBuf>) -> String {
    path.as_ref()
        .map(|p| format!(" {}", p.display()))
        .unwrap_or_default()
}

fn join_lines(problems: &[Problem]) -> String {
    problems
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}
