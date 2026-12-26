use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, IsTerminal};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::fs::OpenOptionsExt;

use niffler::tui::{TtyProbe, stderr_size};

/// What the scan display needs to know about the terminal. The stream and `TERM` checks are
/// cheap; `/dev/tty`, the process group and the size are looked at only when stderr is a
/// terminal, and nothing here spawns a process.
pub fn probe() -> TtyProbe {
    let stdin = io::stdin();
    let mut p = TtyProbe {
        stdout_tty: io::stdout().is_terminal(),
        stderr_tty: io::stderr().is_terminal(),
        input_tty: stdin.is_terminal(),
        term_dumb: term_dumb(std::env::var_os("TERM").as_deref()),
        foreground: None,
        size: None,
    };
    if !p.stderr_tty {
        return p;
    }
    let tty;
    let input = if p.input_tty {
        stdin.as_fd()
    } else {
        match open_tty() {
            Some(f) => {
                tty = f;
                tty.as_fd()
            }
            None => return p,
        }
    };
    p.input_tty = true;
    p.foreground = foreground(input);
    p.size = stderr_size();
    p
}

fn open_tty() -> Option<File> {
    File::options()
        .read(true)
        .custom_flags(libc::O_NOCTTY)
        .open("/dev/tty")
        .ok()
}

/// Whether this process group is the terminal's foreground group; `None` when the terminal is
/// not our controlling terminal or the call fails.
fn foreground(fd: BorrowedFd<'_>) -> Option<bool> {
    // SAFETY: tcgetpgrp only reads the descriptor, which stays open for the call.
    let owner = unsafe { libc::tcgetpgrp(fd.as_raw_fd()) };
    // SAFETY: getpgrp has no preconditions and cannot fail.
    (owner > 0).then(|| owner == unsafe { libc::getpgrp() })
}

fn term_dumb(term: Option<&OsStr>) -> bool {
    term.is_none_or(|t| t.is_empty() || t == "dumb")
}

pub fn color_enabled(is_tty: bool) -> bool {
    niffler::core::term::color_enabled(is_tty)
}
