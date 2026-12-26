use std::io::{self, Write};

use clap::ArgMatches;
use niffler::config::NifflerConfig;
use niffler::core::term::Colors;
use niffler::nfs::SourcePorts;
use niffler::pipeline::{FailReason, RunStatus, at_or_above, exit_code};
use niffler::shutdown::Shutdown;
use niffler::tui::{Reporter, ReporterIo, ReporterOptions, resolve_display};

use crate::cli::ScanArgs;
use crate::exit::{Exit, Fail, runtime, usage};
use crate::logging::Logging;
use crate::term;
use crate::{overlay, signals};

pub async fn run(a: ScanArgs, m: &ArgMatches, log: &Logging, quiet: bool) -> Result<Exit, Fail> {
    let mut cfg = match &a.config {
        Some(p) => NifflerConfig::load(p).map_err(usage)?,
        None => NifflerConfig::default(),
    };
    overlay::apply_scan(&mut cfg, &a, m);
    cfg.validate().map_err(usage)?;
    if a.print_config {
        return print_template(&cfg);
    }
    cfg.require_scope().map_err(usage)?;
    log.refuse_database(&cfg.output.db_path)?;
    for w in cfg.warnings() {
        tracing::warn!("{w}");
    }

    let shutdown = Shutdown::new();
    let _signals = signals::install_shutdown(&shutdown);
    let prepared = niffler::pipeline::prepare_until(cfg, &shutdown.token())
        .await
        .map_err(|e| Fail {
            exit: Exit::from_code(e.exit_code()),
            error: e.into(),
        })?;
    let Some(prepared) = prepared else {
        return Ok(Exit::Interrupted);
    };

    let c = prepared.config();
    let tty = term::probe();
    let resolution = resolve_display(c.output.display, &tty);
    if let Some(why) = resolution.fallback {
        tracing::warn!("dashboard unavailable: {why}; printing findings as lines");
    }
    let (mode, label, db_path) = (c.mode, c.scope.label(), c.output.db_path.clone());
    let (fail_on, linger) = (c.output.fail_on, c.output.linger);
    let source_ports = prepared.source_ports();
    tracing::info!(
        "{mode} of {label}; recording into {} as scan {}",
        db_path.display(),
        prepared.header().scan_id
    );

    let reporter = Reporter::start(ReporterOptions {
        resolution,
        header: prepared.header().clone(),
        stats: prepared.stats(),
        logs: log.router(),
        shutdown: shutdown.clone(),
        colors: Colors {
            stdout: term::color_enabled(tty.stdout_tty),
            stderr: term::color_enabled(tty.stderr_tty),
        },
        heartbeat: !quiet,
        replay_max: log.level(),
        linger,
        db_path,
        io: ReporterIo::std(),
    });
    #[cfg(feature = "test-support")]
    {
        crate::failpoint::after_start()?;
        crate::failpoint::hold(&shutdown).await;
    }
    let report = niffler::pipeline::run(prepared, shutdown.token(), reporter.observer()).await;
    reporter.finish(&report).await;

    if let RunStatus::Failed(FailReason::NothingReachable { exports }) = report.status {
        tracing::error!(
            "none of the {exports} exports queued for walking could be mounted or listed; \
             run with -v for per-export errors"
        );
        let used = match source_ports {
            Some(SourcePorts::Proxied) => "the proxy picked the source ports",
            _ => "unprivileged source ports were used",
        };
        match source_ports.map(SourcePorts::advice) {
            Some(Some(advice)) => tracing::error!(
                "{used}; exports with the `secure` option (the \
                 Linux default) refuse unprivileged ones: {advice}"
            ),
            Some(None) => tracing::error!(
                "reserved source ports were used; if the network or server rejects them, retry \
                 with --privileged-port never"
            ),
            None => {}
        }
    }
    let code = niffler::pipeline::scan_exit_code(&report.status, fail_on, report.found.as_ref());
    if let (Some(t), Some(c)) = (fail_on, report.found.as_ref())
        && code == exit_code::FINDINGS
    {
        let (n, t) = (at_or_above(c, t), t.as_str());
        tracing::warn!(
            "{n} finding(s) at or above {t} recorded by this scan (--fail-on {t}); exit status 3"
        );
    }
    if fail_on.is_some() && report.found.is_none() && report.status == RunStatus::Completed {
        tracing::error!(
            "--fail-on could not be evaluated: this scan's findings were not counted; exit status 1"
        );
    }
    Ok(Exit::from_code(code))
}

/// A reader that closed the pipe early is not an error: the template is our primary output.
fn print_template(cfg: &NifflerConfig) -> Result<Exit, Fail> {
    let text = cfg.to_template().map_err(usage)?;
    let mut out = io::stdout().lock();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(runtime(e)),
        _ => Ok(Exit::Success),
    }
}
