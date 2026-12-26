mod cli;
mod cmd;
mod exit;
#[cfg(feature = "test-support")]
mod failpoint;
mod files;
mod logging;
mod overlay;
mod signals;
mod term;

use std::io::{self, IsTerminal, Write};
use std::process::ExitCode;
use std::time::Duration;

use clap::ArgMatches;

use cli::{Cli, NifflerCommand};
use exit::{Exit, Fail, runtime};
use logging::Logging;

/// How long runtime shutdown waits for blocking tasks (libnfs calls, a stdin reader) before
/// abandoning them.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

fn main() -> ExitCode {
    let (cli, matches) = match cli::parse_from(std::env::args_os()) {
        Ok(parsed) => parsed,
        Err(e) => return print_clap(&e),
    };
    if let NifflerCommand::Docs(docs) = &cli.command {
        return exit::finish(cmd::docs::run(docs)).into();
    }
    let level = logging::level_for(
        cli.command.base_level(),
        cli.global.verbose,
        cli.global.quiet,
    );
    let logging = match Logging::init(
        level,
        cli.global.log_file.as_deref(),
        term::color_enabled(io::stderr().is_terminal()),
        cli.command.timestamps(),
    ) {
        Ok(logging) => logging,
        Err(e) => return exit::finish(Err(exit::usage(e))).into(),
    };
    match niffler::sys::raise_nofile_limit() {
        Ok(l) => tracing::debug!(
            soft = l.soft,
            hard = l.hard,
            previous = l.previous_soft,
            "file descriptor limit"
        ),
        Err(e) => tracing::debug!("cannot raise the file descriptor limit: {e}"),
    }
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let e = anyhow::Error::from(e).context("cannot start the async runtime");
            return exit::finish(Err(runtime(e))).into();
        }
    };
    let outcome = rt.block_on(dispatch(cli, &matches, &logging));
    rt.shutdown_timeout(SHUTDOWN_GRACE);
    exit::finish(outcome).into()
}

/// Help, versions and usage errors, coloured by the same rules as every other output. Like clap's
/// own printing, it ignores a reader that has gone.
fn print_clap(e: &clap::Error) -> ExitCode {
    let text = e.render();
    let paint = |tty| {
        if term::color_enabled(tty) {
            text.ansi().to_string()
        } else {
            text.to_string()
        }
    };
    let _ = if e.use_stderr() {
        write!(io::stderr(), "{}", paint(io::stderr().is_terminal()))
    } else {
        write!(io::stdout(), "{}", paint(io::stdout().is_terminal()))
    };
    u8::try_from(e.exit_code()).map_or(ExitCode::FAILURE, ExitCode::from)
}

async fn dispatch(cli: Cli, matches: &ArgMatches, logging: &Logging) -> Result<Exit, Fail> {
    let quiet = cli.global.quiet();
    let sub = |name| {
        matches
            .subcommand_matches(name)
            .expect("clap returns matches for the parsed subcommand")
    };
    match cli.command {
        NifflerCommand::Scan(args) => cmd::scan::run(*args, sub("scan"), logging, quiet).await,
        NifflerCommand::Shell(args) => cmd::shell::run(*args, sub("shell"), logging).await,
        NifflerCommand::Serve(args) => cmd::serve::run(args, sub("serve"), logging).await,
        NifflerCommand::Export(args) => cmd::export::run(args, logging).await,
        NifflerCommand::Docs(docs) => cmd::docs::run(&docs),
    }
}
