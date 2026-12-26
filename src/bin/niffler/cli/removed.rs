//! What to say about spellings that no longer work.

use clap::Command;
use clap::builder::StyledStr;
use clap::error::{ContextKind, ContextValue, ErrorKind};

/// Subcommands, their former flags, and what replaces those.
type Removed = (
    &'static [&'static str],
    &'static [&'static str],
    &'static str,
);

const REMOVED: &[Removed] = &[
    (&["scan"], &["-o", "--output"], "--db"),
    (&["shell"], &["-o"], "--db"),
    (&["scan"], &["-z", "--generate-config"], "--print-config"),
    (&["scan"], &["--targets"], "--target"),
    (&["scan"], &["--local-paths"], "--local-path"),
    (&["scan"], &["--tui"], "--display tui"),
    (&["scan"], &["--no-tui"], "--plain"),
    (&["scan"], &["--cooldown-secs"], "--health-cooldown"),
    (&["scan"], &["--error-threshold"], "--health-min-samples"),
    (
        &["scan"],
        &["--check-subtree-bypass"],
        "--check-subtree-escape",
    ),
    (
        &["scan", "shell"],
        &["--no-privileged-port"],
        "--privileged-port never",
    ),
    (&["scan", "shell"], &["--nfs-timeout"], "--rpc-timeout"),
    (&["export"], &["--scan-id"], "--scan"),
];

/// The first of these words is the subcommand; `--log-file` is the only option before it that
/// takes a value.
const COMMANDS: [&str; 6] = ["scan", "serve", "export", "shell", "completions", "man"];

/// Whether the argument `a` is `flag`, with or without a value or, for a short one, among others.
fn gives(a: &str, flag: &str) -> bool {
    match flag.strip_prefix('-') {
        Some(short) if !short.starts_with('-') => {
            a.starts_with('-') && !a.starts_with("--") && a.contains(short)
        }
        _ => a.split('=').next() == Some(flag),
    }
}

/// Points an unknown argument at what replaced it, with the subcommand if it stands before that
/// one, and drops clap's advice to pass it as a value: no target starts with a hyphen.
pub fn explain(mut e: clap::Error, argv: &[String]) -> clap::Error {
    if e.kind() != ErrorKind::UnknownArgument {
        return e;
    }
    let Some(ContextValue::String(flag)) = e.get(ContextKind::InvalidArg).cloned() else {
        return e;
    };
    let flag = flag.as_str();
    let command = argv
        .iter()
        .position(|a| COMMANDS.contains(&a.as_str()))
        .map(|i| (i, argv[i].as_str()));
    let replaced = command.and_then(|(position, command)| {
        REMOVED
            .iter()
            .find(|(commands, flags, _)| flags.contains(&flag) && commands.contains(&command))
            .map(|(_, _, now)| (command, position, *now))
    });
    if let Some((command, position, now)) = replaced {
        let early = argv[..position].iter().any(|a| gives(a, flag));
        let tip = if early {
            format!("{command} {now}")
        } else {
            now.to_owned()
        };
        e.remove(ContextKind::Suggested);
        e.insert(ContextKind::SuggestedArg, ContextValue::String(tip));
    } else if matches!(flag, "-V" | "--version") {
        e.remove(ContextKind::SuggestedArg);
        let tip = StyledStr::from("niffler --version shows the version");
        e.insert(ContextKind::Suggested, ContextValue::StyledStrs(vec![tip]));
    } else if flag.starts_with('-')
        && let Some(ContextValue::StyledStrs(mut tips)) = e.remove(ContextKind::Suggested)
    {
        tips.retain(|tip| !tip.to_string().contains("as a value"));
        if !tips.is_empty() {
            e.insert(ContextKind::Suggested, ContextValue::StyledStrs(tips));
        }
    }
    e
}

/// 1.x took a level after `-v`. Now `-v debug` would name a target and `-vdebug` a database, so
/// both are refused.
pub fn refuse_level(cmd: &mut Command, argv: &[String]) -> Result<(), clap::Error> {
    const LEVELS: [&str; 5] = ["trace", "debug", "info", "warn", "error"];
    let is_verbose = |a: &str| {
        a == "--verbose"
            || a.strip_prefix("-v")
                .is_some_and(|r| r.trim_matches('v').is_empty())
    };
    let options = argv.iter().take_while(|a| *a != "--");
    let mut after_verbose = false;
    for arg in options {
        let glued = arg
            .strip_prefix("-v")
            .is_some_and(|l| LEVELS.contains(&l.strip_prefix('=').unwrap_or(l)));
        if glued || (after_verbose && LEVELS.contains(&arg.as_str())) {
            return Err(cmd.error(
                ErrorKind::InvalidValue,
                "-v takes no level; repeat it for more messages (-v, -vv)",
            ));
        }
        after_verbose = is_verbose(arg);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;
    use crate::cli::{Cli, parse_from};

    fn refusal(args: &str) -> clap::Error {
        let argv = ["niffler"].into_iter().chain(args.split(' '));
        let e = parse_from(argv.map(Into::into)).err().expect(args);
        assert_eq!(e.exit_code(), 2, "{args}");
        e
    }

    #[test]
    fn a_removed_flag_fails_and_names_a_replacement_that_exists() {
        let mut real = Cli::command();
        real.build();
        for (commands, flags, now) in REMOVED {
            for (name, flag) in commands
                .iter()
                .flat_map(|c| flags.iter().map(move |f| (*c, *f)))
            {
                let long = now.split_whitespace().find_map(|w| w.strip_prefix("--"));
                let sub = real.find_subcommand(name).unwrap();
                assert!(sub.get_arguments().any(|a| a.get_long() == long), "{now}");
                for args in [flag.to_owned(), format!("{flag} x"), format!("{flag}=x")] {
                    let text = refusal(&format!("{name} {args}")).to_string();
                    for want in [format!("'{flag}'"), format!("exists: '{now}'")] {
                        assert!(text.contains(&want), "{name} {args}: {text}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_typo_is_never_answered_with_a_removed_flag_or_a_hyphenated_target() {
        for (args, want) in [
            ("scan --targest a", "'--target'"),
            ("scan --no-privileged-ports", "'--no-privileged-ports'"),
            ("scan --live", "'--live'"),
            ("scan -Z", "'-Z'"),
            ("export -V", "niffler --version shows"),
            ("--db x scan h", "'scan --db' exists"),
            ("--tui scan h", "'scan --display tui'"),
            ("-o x scan h", "'scan --db'"),
            ("--nfs-timeout 3 shell scan", "'shell --rpc-timeout'"),
        ] {
            let text = refusal(args).to_string();
            assert!(text.contains(want), "{args}: {text}");
            assert!(!text.contains("-- -"), "{args}: {text}");
            let removed = REMOVED.iter().flat_map(|r| r.1);
            for old in removed.filter(|f| !args.contains(*f)) {
                assert!(!text.contains(&format!("'{old}'")), "{args}: {text}");
            }
        }
    }

    #[test]
    fn a_flag_that_another_command_had_is_not_explained() {
        let text = refusal("export -f csv -d scan --tui").to_string();
        assert!(!text.contains("--display"), "{text}");
        let text = refusal("-vz scan h").to_string();
        assert!(text.contains("'scan --print-config'"), "{text}");
        let mut cmd = Cli::command();
        cmd.build();
        let real = cmd.get_subcommands().map(clap::Command::get_name);
        assert!(real.filter(|n| *n != "help").eq(COMMANDS));
    }

    #[test]
    fn a_level_after_v_is_neither_a_target_nor_a_database() {
        for args in [
            "scan -v debug -t h",
            "scan h -vdebug",
            "scan h -vinfo",
            "scan -v=debug h",
            "shell -vv trace",
            "-v debug scan h",
            "scan --verbose warn",
        ] {
            let text = refusal(args).to_string();
            assert!(text.contains("-v takes no level"), "{args}: {text}");
        }
        for args in ["scan -v -t debug", "scan debug -v", "scan -vv -- debug"] {
            let argv = ["niffler"].into_iter().chain(args.split(' '));
            assert!(parse_from(argv.map(Into::into)).is_ok(), "{args}");
        }
    }
}
