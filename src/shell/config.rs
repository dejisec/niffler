use crate::config::NifflerConfig;
use crate::shell::error::ShellError;
use crate::shell::session::typed_export;

#[derive(Debug, Clone)]
pub enum ScriptSource {
    Inline(String),
    Stdin,
}

#[derive(Debug, Clone)]
pub struct ShellConfig {
    /// Defaults < `--config` TOML < explicit flags; the shell's only source of settings.
    pub config: NifflerConfig,
    /// `-r`/`-R` given or `[rules]` set: the rules load at startup, so a bad set fails fast.
    pub rules_explicit: bool,
    pub target: Option<String>,
    pub export: Option<String>,
    /// `-c`; without it, a stdin that is not a terminal is read as the script.
    pub script: Option<ScriptSource>,
    /// Run the rest of a script after a failed statement.
    pub keep_going: bool,
}

impl ShellConfig {
    /// No target, export or script; `rules_explicit` when `config` names a rules directory.
    #[must_use]
    pub fn new(config: NifflerConfig) -> Self {
        let rules_explicit = config.rules.dir.is_some() || config.rules.extra.is_some();
        Self {
            config,
            rules_explicit,
            target: None,
            export: None,
            script: None,
            keep_going: false,
        }
    }

    pub fn validate(&self) -> Result<(), ShellError> {
        self.config.validate_shell().map_err(ShellError::Config)?;
        self.export
            .as_deref()
            .map_or(Ok(()), |e| typed_export(e).map(drop))
    }
}
