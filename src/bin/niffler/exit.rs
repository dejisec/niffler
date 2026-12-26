use std::io::Write;
use std::process::ExitCode;

use niffler::core::display::sanitize_multiline;
use niffler::pipeline::exit_code;
use niffler::store::StoreError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Success,
    Failure,
    Usage,
    FindingsAtThreshold,
    Interrupted,
}

impl Exit {
    /// Unknown codes are failures.
    pub fn from_code(c: u8) -> Self {
        match c {
            exit_code::OK => Self::Success,
            exit_code::USAGE => Self::Usage,
            exit_code::FINDINGS => Self::FindingsAtThreshold,
            exit_code::INTERRUPTED => Self::Interrupted,
            _ => Self::Failure,
        }
    }

    pub fn code(self) -> u8 {
        match self {
            Self::Success => exit_code::OK,
            Self::Failure => exit_code::FAILURE,
            Self::Usage => exit_code::USAGE,
            Self::FindingsAtThreshold => exit_code::FINDINGS,
            Self::Interrupted => exit_code::INTERRUPTED,
        }
    }
}

impl From<Exit> for ExitCode {
    fn from(e: Exit) -> Self {
        Self::from(e.code())
    }
}

#[derive(Debug)]
pub struct Fail {
    pub exit: Exit,
    pub error: anyhow::Error,
}

pub fn usage<E: Into<anyhow::Error>>(e: E) -> Fail {
    Fail {
        exit: Exit::Usage,
        error: e.into(),
    }
}

pub fn runtime<E: Into<anyhow::Error>>(e: E) -> Fail {
    Fail {
        exit: Exit::Failure,
        error: e.into(),
    }
}

/// A database the user pointed at the wrong file, or a scan id it does not hold, is a usage
/// error; I/O and SQLite failures are runtime errors.
pub fn store(e: StoreError) -> Fail {
    if e.is_usage() || matches!(e, StoreError::ScanNotFound(_)) {
        usage(e)
    } else {
        runtime(e)
    }
}

/// Prints a failure's sanitized error chain on stderr and returns its exit status. Newlines are
/// kept (rule and TOML errors list one problem per line); every other control is escaped.
pub fn finish(r: Result<Exit, Fail>) -> Exit {
    finish_into(r, &mut std::io::stderr().lock())
}

fn finish_into(r: Result<Exit, Fail>, err: &mut impl Write) -> Exit {
    match r {
        Ok(exit) => exit,
        Err(f) => {
            let _ = writeln!(
                err,
                "error: {}",
                sanitize_multiline(chain(&f.error).trim_end())
            );
            f.exit
        }
    }
}

/// `{:#}`, minus a cause that the message before it already ends with (errors whose Display
/// includes their source would otherwise print it twice).
fn chain(e: &anyhow::Error) -> String {
    let mut text = String::new();
    for cause in e.chain().map(ToString::to_string) {
        if text.ends_with(&cause) {
            continue;
        }
        if !text.is_empty() {
            text.push_str(": ");
        }
        text.push_str(&cause);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn printed(f: Fail) -> (Exit, String) {
        let mut err = Vec::new();
        let exit = finish_into(Err(f), &mut err);
        (exit, String::from_utf8(err).unwrap())
    }

    #[test]
    fn exit_statuses_are_stable() {
        for (exit, code) in [
            (Exit::Success, 0),
            (Exit::Failure, 1),
            (Exit::Usage, 2),
            (Exit::FindingsAtThreshold, 3),
            (Exit::Interrupted, 130),
        ] {
            assert_eq!(exit.code(), code, "{exit:?}");
            assert_eq!(Exit::from_code(code), exit);
            let mut err = Vec::new();
            assert_eq!(finish_into(Ok(exit), &mut err), exit);
            assert!(err.is_empty(), "{exit:?}");
        }
        assert_eq!(Exit::from_code(7), Exit::Failure);
    }

    #[test]
    fn an_error_chain_is_escaped_but_keeps_its_lines() {
        let error = anyhow::anyhow!("2 invalid rule(s):\n  a.toml: x\r\x1b[2J\n  b.toml\n")
            .context("rules\u{202e}");
        assert_eq!(
            printed(usage(error)),
            (
                Exit::Usage,
                "error: rules\\u{202e}: 2 invalid rule(s):\n  a.toml: x\\x0d\\x1b[2J\n  b.toml\n"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_cause_already_in_the_message_is_printed_once() {
        #[derive(Debug, thiserror::Error)]
        #[error("create x.db: {source}")]
        struct Create {
            source: std::io::Error,
        }
        let source = std::io::Error::other("disk on fire");
        let error = anyhow::Error::from(Create { source }).context("output database");
        assert_eq!(
            printed(runtime(error)),
            (
                Exit::Failure,
                "error: output database: create x.db: disk on fire\n".to_owned()
            )
        );
    }

    #[test]
    fn a_wrong_database_is_a_usage_error_and_a_broken_one_is_not() {
        use niffler::store::ScanId;
        for (e, want) in [
            (StoreError::NotFound("x.db".into()), Exit::Usage),
            (StoreError::LegacyV1("x.db".into()), Exit::Usage),
            (StoreError::ScanNotFound(ScanId(7)), Exit::Usage),
            (StoreError::ReadersExhausted, Exit::Failure),
        ] {
            let case = e.to_string();
            assert_eq!(store(e).exit, want, "{case}");
        }
    }
}
