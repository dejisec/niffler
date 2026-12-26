use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("{origin}: {source}")]
    Parse {
        origin: String,
        #[source]
        source: toml::de::Error,
    },
    #[error("{origin}: rule file is not valid UTF-8")]
    Encoding { origin: String },
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("{}: not a directory", path.display())]
    NotADirectory { path: PathBuf },
    #[error("{}: no *.toml rule files found", path.display())]
    NoRuleFiles { path: PathBuf },
    #[error("no embedded rule files found (debug builds read rules from {folder} at run time)")]
    NoEmbeddedRules { folder: &'static str },
    #[error("rule '{name}' is defined twice ({first} and {second})")]
    Duplicate {
        name: String,
        first: String,
        second: String,
    },
    #[error("{0}")]
    Invalid(RuleIssues),
    #[error("the loaded rule set contains no rules")]
    Empty,
}

/// `origin` is the file it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleIssue {
    pub origin: Arc<str>,
    pub rule: String,
    pub message: String,
}

impl fmt::Display for RuleIssue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: rule '{}': {}", self.origin, self.rule, self.message)
    }
}

/// In definition order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleIssues(pub Vec<RuleIssue>);

impl fmt::Display for RuleIssues {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} invalid rule(s):", self.0.len())?;
        for issue in &self.0 {
            write!(f, "\n  {issue}")?;
        }
        Ok(())
    }
}

impl std::error::Error for RuleIssues {}
