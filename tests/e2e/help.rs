use crate::support::{Sandbox, each};

const COMMANDS: [&[&str]; 5] = [&[], &["scan"], &["serve"], &["export"], &["shell"]];

#[test]
fn help_goes_to_stdout_and_a_usage_error_to_stderr() {
    let sandbox = Sandbox::new(&[]);
    each(
        &COMMANDS,
        |c| c.join(" "),
        |command| {
            for flag in ["-h", "--help"] {
                let run = sandbox.run([*command, &[flag]].concat()).expect(0);
                assert!(run.stdout.contains("Usage: niffler"), "{run}");
                assert_eq!(run.stderr, "", "{run}");
            }
            let run = sandbox.run([*command, &["--bogus"]].concat());
            let run = run.expect_error(2, "'--bogus'");
            assert_eq!(run.stdout, "", "{run}");
        },
    );
}

#[test]
fn help_and_usage_errors_follow_the_color_rules_of_the_scan() {
    let sandbox = Sandbox::new(&[]);
    let cases: [(&[(&str, &str)], bool); 5] = [
        (&[], false),
        (&[("CLICOLOR_FORCE", "0")], false),
        (&[("NO_COLOR", "1")], false),
        (&[("CLICOLOR_FORCE", "1")], true),
        (&[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "1")], true),
    ];
    each(
        &cases,
        |(vars, _)| format!("{vars:?}"),
        |(vars, colored)| {
            for (arg, code) in [("--help", 0), ("--bogus", 2)] {
                let mut cmd = sandbox.niffler(["scan", arg]);
                cmd.envs(vars.iter().copied());
                let run = crate::support::Proc::spawn(cmd).finish().expect(code);
                let text = format!("{}{}", run.stdout, run.stderr);
                assert_eq!(text.contains('\x1b'), *colored, "{run}");
            }
        },
    );
}
