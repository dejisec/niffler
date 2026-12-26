use std::io::Write;

use anyhow::bail;
use clap::ArgMatches;
use clap::parser::ValueSource;
use niffler::shutdown::Shutdown;
use niffler::web::{self, AuthMode, ServeOptions, WebError};

use crate::cli::ServeArgs;
use crate::exit::{Exit, Fail, runtime, usage};
use crate::logging::Logging;
use crate::signals;

/// Prints the URL (stdout) and warnings, then serves. The first signal stops accepting and
/// drains open requests for up to 5 seconds (exit 0); a second one forces exit 130; SIGHUP never
/// counts.
pub async fn run(a: ServeArgs, m: &ArgMatches, log: &Logging) -> Result<Exit, Fail> {
    let token_from = m.value_source("token");
    check_no_auth(a.no_auth, token_from).map_err(usage)?;
    log.refuse_database(&a.db)?;
    if token_from == Some(ValueSource::CommandLine) {
        tracing::warn!(
            "--token on the command line is visible to other local users; prefer NIFFLER_TOKEN"
        );
    }
    let shutdown = Shutdown::new();
    let _signals = signals::install_shutdown(&shutdown);
    let db = a.db.clone();
    let server = web::bind(options(a)).await.map_err(fail)?;
    let _ = writeln!(
        std::io::stdout().lock(),
        "Niffler web UI listening on {}",
        server.url()
    );
    tracing::info!("serving {}; press Ctrl-C to stop", db.display());
    for w in server.warnings() {
        tracing::warn!("{w}");
    }
    server.run(shutdown.token()).await.map_err(fail)?;
    Ok(Exit::Success)
}

fn check_no_auth(no_auth: bool, token: Option<ValueSource>) -> anyhow::Result<()> {
    match token {
        Some(ValueSource::EnvVariable) if no_auth => bail!(
            "--no-auth conflicts with the NIFFLER_TOKEN environment variable; unset it or drop \
             --no-auth"
        ),
        Some(_) if no_auth => bail!("--no-auth cannot be combined with --token; drop one of them"),
        _ => Ok(()),
    }
}

fn options(a: ServeArgs) -> ServeOptions {
    let auth = match (a.no_auth, a.token) {
        (true, _) => AuthMode::Disabled,
        (false, Some(t)) => AuthMode::Token(t),
        (false, None) => AuthMode::Random,
    };
    ServeOptions {
        db: a.db,
        bind: a.bind,
        port: a.port,
        allow_remote: a.allow_remote,
        allowed_hosts: a.allow_host,
        auth,
        read_only: a.read_only,
    }
}

fn fail(e: WebError) -> Fail {
    if e.is_usage() { usage(e) } else { runtime(e) }
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::cli::{Cli, NifflerCommand};

    #[test]
    fn a_token_and_no_auth_exclude_each_other_wherever_the_token_comes_from() {
        for (no_auth, token, refusal) in [
            (true, None, ""),
            (false, Some(ValueSource::EnvVariable), ""),
            (true, Some(ValueSource::CommandLine), "--token"),
            (true, Some(ValueSource::EnvVariable), "NIFFLER_TOKEN"),
        ] {
            let got =
                check_no_auth(no_auth, token).map_or_else(|e| e.to_string(), |()| String::new());
            assert_eq!(got.is_empty(), refusal.is_empty(), "{got}");
            assert!(got.contains(refusal), "{got}");
        }
    }

    #[test]
    fn serving_is_local_and_token_protected_unless_told_otherwise() {
        let of = |args: &str| {
            let argv = ["niffler", "serve"]
                .into_iter()
                .chain(args.split_whitespace());
            match Cli::parse_from(argv).command {
                NifflerCommand::Serve(a) => options(a),
                _ => panic!("not serve"),
            }
        };
        let o = of("");
        assert!(o.auth == AuthMode::Random);
        assert_eq!((o.bind.to_string().as_str(), o.port), ("127.0.0.1", 8080));
        assert_eq!(o.db.to_str(), Some("niffler.db"));
        assert!(!o.allow_remote && !o.read_only && o.allowed_hosts.is_empty());

        assert!(of("--no-auth").auth == AuthMode::Disabled);
        let o = of("--bind ::1 --port 0 --allow-remote --read-only --token t \
                    --allow-host a.lan --allow-host b");
        assert!(o.auth == AuthMode::Token("t".into()));
        assert_eq!((o.bind.to_string().as_str(), o.port), ("::1", 0));
        assert!(o.allow_remote && o.read_only);
        assert_eq!(o.allowed_hosts, ["a.lan", "b"]);
    }
}
