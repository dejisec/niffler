use anyhow::anyhow;
use clap::ArgMatches;
use niffler::config::NifflerConfig;
use niffler::discovery::parse_server;
use niffler::shell::{ScriptSource, ShellConfig, ShellExit};

use crate::cli::ShellArgs;
use crate::exit::{Exit, Fail, runtime, usage};
use crate::logging::Logging;
use crate::{overlay, signals};

/// The scan-only scope and mode are reset so a scan config file also opens a shell;
/// `shell::run` validates the rest (exit 2).
pub async fn run(a: ShellArgs, m: &ArgMatches, log: &Logging) -> Result<Exit, Fail> {
    let (target, export) = server(&a)?;
    let mut config = match &a.config {
        Some(path) => NifflerConfig::load(path).map_err(usage)?,
        None => NifflerConfig::default(),
    };
    let defaults = NifflerConfig::default();
    config.scope = defaults.scope;
    config.mode = defaults.mode;
    overlay::apply_shell(&mut config, &a, m);
    config.fit_default_op_timeout();
    log.refuse_database(&config.output.db_path)?;
    let cfg = ShellConfig {
        target,
        export,
        script: a.command.map(ScriptSource::Inline),
        keep_going: a.keep_going,
        ..ShellConfig::new(config)
    };
    niffler::shell::run(cfg, signals::spawn_shell())
        .await
        .map(|exit| match exit {
            ShellExit::Ok => Exit::Success,
            ShellExit::CommandsFailed => Exit::Failure,
            ShellExit::Interrupted => Exit::Interrupted,
        })
        .map_err(|e| if e.is_usage() { usage(e) } else { runtime(e) })
}

/// The host and the export to mount: `HOST:/EXPORT`, or `HOST` with `-e`.
fn server(a: &ShellArgs) -> Result<(Option<String>, Option<String>), Fail> {
    let Some(target) = a.target.as_ref().or(a.target_flag.as_ref()) else {
        return match &a.export {
            Some(_) => Err(usage(anyhow!(
                "--export needs a server: niffler shell HOST:/EXPORT"
            ))),
            None => Ok((None, None)),
        };
    };
    let (host, in_target) = parse_server(target).map_err(usage)?;
    match (in_target, a.export.clone()) {
        (Some(_), Some(export)) => Err(usage(anyhow!(
            "{target} already names an export; drop --export {export}"
        ))),
        (in_target, flag) => Ok((Some(host.to_string()), in_target.or(flag))),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::cli::{Cli, NifflerCommand};

    #[test]
    fn the_server_and_its_export_come_from_one_argument_or_two() {
        let of = |args: &str| {
            let argv = ["niffler", "shell"].into_iter();
            match Cli::parse_from(argv.chain(args.split_whitespace())).command {
                NifflerCommand::Shell(a) => server(&a),
                _ => panic!("not shell"),
            }
        };
        for (args, host, export) in [
            ("", None, None),
            ("nfs01", Some("nfs01"), None),
            ("-t nfs01", Some("nfs01"), None),
            ("10.0.0.5:/srv/a:/b", Some("10.0.0.5"), Some("/srv/a:/b")),
            ("-t 10.0.0.5:/srv", Some("10.0.0.5"), Some("/srv")),
            ("10.0.0.5 -e /srv", Some("10.0.0.5"), Some("/srv")),
            ("[fe80::1]:/srv", Some("fe80::1"), Some("/srv")),
            ("[fe80::1]", Some("fe80::1"), None),
        ] {
            let got = of(args).unwrap_or_else(|f| panic!("{args}: {:#}", f.error));
            assert_eq!(
                (got.0.as_deref(), got.1.as_deref()),
                (host, export),
                "{args}"
            );
        }
        for args in [
            "-e /srv",
            "h:/a -e /b",
            "10.0.0.0/24",
            "10.0.0.1-9",
            "h:srv",
        ] {
            let refused = of(args).expect_err(args);
            assert_eq!(refused.exit, Exit::Usage, "{args}");
        }
    }
}
