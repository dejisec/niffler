use super::*;

const TERMINAL: TtyProbe = TtyProbe {
    stdout_tty: true,
    stderr_tty: true,
    input_tty: true,
    term_dumb: false,
    foreground: Some(true),
    size: Some((80, 20)),
};
const LINES: DisplayResolution = DisplayResolution {
    display: EffectiveDisplay::Line,
    tee_stdout: false,
    fallback: None,
};
const DASHBOARD: DisplayResolution = DisplayResolution {
    display: EffectiveDisplay::Tui,
    ..LINES
};
/// The dashboard on stderr, and plain lines on the redirected stdout.
const BOTH: DisplayResolution = DisplayResolution {
    tee_stdout: true,
    ..DASHBOARD
};

const fn refused(why: &'static str) -> DisplayResolution {
    DisplayResolution {
        fallback: Some(why),
        ..LINES
    }
}

#[test]
fn the_dashboard_is_chosen_only_where_it_can_work() {
    let but = |change: fn(&mut TtyProbe)| {
        let mut p = TERMINAL;
        change(&mut p);
        p
    };
    let no_stderr = refused("stderr is not a terminal");
    let no_keys = refused("no terminal for keyboard input");
    let background = refused("running in a background process group");
    // What is attached, then the choice for `auto` and for a forced dashboard.
    let cases = [
        ("a terminal", TERMINAL, DASHBOARD, DASHBOARD),
        (
            "stdout redirected",
            but(|p| p.stdout_tty = false),
            LINES,
            BOTH,
        ),
        (
            "stderr redirected",
            but(|p| p.stderr_tty = false),
            LINES,
            no_stderr.clone(),
        ),
        ("no keyboard", but(|p| p.input_tty = false), LINES, no_keys),
        ("TERM=dumb", but(|p| p.term_dumb = true), LINES, DASHBOARD),
        (
            "in the background",
            but(|p| p.foreground = Some(false)),
            LINES,
            background,
        ),
        (
            "perhaps in the background",
            but(|p| p.foreground = None),
            LINES,
            DASHBOARD,
        ),
        (
            "too narrow",
            but(|p| p.size = Some((79, 60))),
            LINES,
            DASHBOARD,
        ),
        (
            "too low",
            but(|p| p.size = Some((200, 19))),
            LINES,
            DASHBOARD,
        ),
        ("size unknown", but(|p| p.size = None), LINES, DASHBOARD),
        ("nothing", TtyProbe::default(), LINES, no_stderr),
    ];
    for (case, probe, auto, forced) in cases {
        let choice = |mode| resolve_display(mode, &probe);
        assert_eq!(choice(DisplayMode::Auto), auto, "{case}, auto");
        assert_eq!(choice(DisplayMode::Tui), forced, "{case}, --display tui");
        assert_eq!(choice(DisplayMode::Plain), LINES, "{case}, --plain");
    }
}
