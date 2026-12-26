use std::io::Read;
use std::os::fd::AsRawFd;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::mpsc::channel;

use super::*;

const RAW: &str = "raw on";
const COOKED: &str = "raw off";
const ENTER: &str = "\x1b[?1049h\x1b[?25l";
const LEAVE: &str = "\x1b[?1049l\x1b[?25h";
const DRAW: &str = "frame";
const LOCK_FREE: &str = "lock-free restore";

#[derive(Clone, Default)]
struct Recorded {
    log: Arc<Mutex<Vec<String>>>,
    failing: Arc<Mutex<&'static str>>,
}

impl Recorded {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.log.lock().unwrap())
    }

    fn record(&self, what: &str) -> io::Result<()> {
        self.log.lock().unwrap().push(what.to_owned());
        if *self.failing.lock().unwrap() == what {
            return Err(io::Error::other("the terminal is gone"));
        }
        Ok(())
    }

    fn written(&self, write: fn(&mut Vec<u8>) -> io::Result<()>) -> io::Result<()> {
        let mut bytes = Vec::new();
        write(&mut bytes)?;
        self.record(std::str::from_utf8(&bytes).unwrap())
    }
}

impl TermOps for Recorded {
    fn enable_raw(&mut self) -> io::Result<()> {
        self.record(RAW)
    }

    fn disable_raw(&mut self) -> io::Result<()> {
        self.record(COOKED)
    }

    fn enter_screen(&mut self) -> io::Result<()> {
        self.written(write_enter)
    }

    fn leave_screen(&mut self) -> io::Result<()> {
        self.written(write_leave)
    }

    fn raw_restore(&self) {
        self.record(LOCK_FREE).unwrap();
    }
}

fn cell() -> (Arc<TermCell<Recorded>>, Recorded) {
    let ops = Recorded::default();
    (Arc::new(TermCell::new(ops.clone(), ops.clone())), ops)
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Enter,
    Draw,
    PanicInDraw,
    /// Ctrl-L.
    Repaint,
    /// Ctrl+Z.
    Suspend,
    Resume,
    Restore,
    /// From here on this operation fails.
    Break(&'static str),
}

#[test]
fn whatever_ends_the_dashboard_undoes_exactly_what_was_set_up_once() {
    use Step::*;
    const NOTHING: &[&str] = &[];
    // Each step, whether it succeeds, and all it does to the terminal.
    type Script = &'static [(Step, bool, &'static [&'static str])];
    let cases: &[(&str, Script)] = &[
        (
            "a normal end",
            &[
                (Draw, false, NOTHING),
                (Enter, true, &[RAW, ENTER]),
                (Enter, false, NOTHING),
                (Draw, true, &[DRAW]),
                (Restore, true, &[COOKED, LEAVE]),
            ],
        ),
        (
            "raw mode refused",
            &[(Break(RAW), true, NOTHING), (Enter, false, &[RAW])],
        ),
        (
            "the screen switch fails after raw mode",
            &[
                (Break(ENTER), true, NOTHING),
                (Enter, false, &[RAW, ENTER, COOKED, LEAVE]),
            ],
        ),
        (
            "a panic while drawing",
            &[
                (Enter, true, &[RAW, ENTER]),
                (PanicInDraw, false, NOTHING),
                (Restore, true, &[COOKED, LEAVE]),
            ],
        ),
        (
            "raw mode cannot be left",
            &[
                (Enter, true, &[RAW, ENTER]),
                (Break(COOKED), true, NOTHING),
                (Restore, true, &[COOKED, LEAVE]),
            ],
        ),
        (
            "suspended and resumed",
            &[
                (Suspend, false, NOTHING),
                (Enter, true, &[RAW, ENTER]),
                (Resume, false, NOTHING),
                (Suspend, true, &[COOKED, LEAVE]),
                (Suspend, false, NOTHING),
                (Draw, false, NOTHING),
                (Repaint, false, NOTHING),
                (Resume, true, &[RAW, ENTER]),
                (Draw, true, &[DRAW]),
                (Restore, true, &[COOKED, LEAVE]),
            ],
        ),
        (
            "ended while suspended",
            &[
                (Enter, true, &[RAW, ENTER]),
                (Suspend, true, &[COOKED, LEAVE]),
                (Restore, false, NOTHING),
                (Resume, false, NOTHING),
            ],
        ),
        (
            "not given back after a suspend",
            &[
                (Enter, true, &[RAW, ENTER]),
                (Suspend, true, &[COOKED, LEAVE]),
                (Break(RAW), true, NOTHING),
                (Resume, false, &[RAW]),
            ],
        ),
        (
            "the screen switch fails after a suspend",
            &[
                (Enter, true, &[RAW, ENTER]),
                (Suspend, true, &[COOKED, LEAVE]),
                (Break(ENTER), true, NOTHING),
                (Resume, false, &[RAW, ENTER, COOKED, LEAVE]),
            ],
        ),
        (
            "repainted",
            &[
                (Enter, true, &[RAW, ENTER]),
                (Repaint, true, &[COOKED, RAW, ENTER]),
                (Restore, true, &[COOKED, LEAVE]),
            ],
        ),
        (
            "gone during a repaint",
            &[
                (Enter, true, &[RAW, ENTER]),
                (Break(RAW), true, NOTHING),
                (Repaint, false, &[COOKED, RAW, COOKED, LEAVE]),
            ],
        ),
    ];
    for (case, script) in cases {
        let (cell, ops) = cell();
        for (i, &(step, want, effect)) in script.iter().enumerate() {
            let draw = || cell.with_active(|| ops.record(DRAW).is_ok()) == Some(true);
            let got = match step {
                Enter => cell.enter().is_ok(),
                Draw => draw(),
                PanicInDraw => std::panic::catch_unwind(AssertUnwindSafe(|| {
                    cell.with_active(|| panic!("while drawing"))
                }))
                .is_ok(),
                Repaint => cell.reassert().is_ok(),
                Suspend => cell.suspend(),
                Resume => cell.resume().is_ok(),
                Restore => cell.restore(),
                Break(op) => {
                    *ops.failing.lock().unwrap() = op;
                    true
                }
            };
            assert_eq!(got, want, "{case}, step {i}: {step:?}");
            assert_eq!(ops.take(), effect, "{case}, step {i}: {step:?}");
        }
        assert!(!cell.is_active(), "{case}");
        assert!(!cell.restore(), "{case}: a second restore");
        assert_eq!(cell.with_active(|| ()), None, "{case}: a late draw");
        assert_eq!(ops.take(), NOTHING, "{case}: touched after its end");
    }
}

#[test]
fn a_restore_does_not_wait_for_a_stalled_draw() {
    let (cell, ops) = cell();
    cell.enter().unwrap();
    ops.take();
    let (drawing, started) = channel();
    let (resume, stalled) = channel::<()>();
    let draw = thread::spawn({
        let cell = Arc::clone(&cell);
        move || {
            cell.with_active(|| {
                drawing.send(()).unwrap();
                let _ = stalled.recv();
            })
        }
    });
    started.recv().unwrap();
    let (done, restored) = channel();
    let restore = thread::spawn({
        let cell = Arc::clone(&cell);
        move || done.send(cell.restore()).unwrap()
    });
    assert_eq!(restored.recv_timeout(Duration::from_secs(30)), Ok(true));
    restore.join().unwrap();
    assert_eq!(ops.take(), [LOCK_FREE]);
    assert_eq!(RAW_LEAVE, LEAVE.as_bytes());

    drop(resume);
    draw.join().unwrap();
    assert_eq!(cell.with_active(|| ()), None, "a draw after the restore");
    assert!(!cell.restore(), "restored twice");
    assert_eq!(ops.take(), [""; 0]);
}

#[test]
fn a_hung_up_input_is_told_from_a_quiet_one() {
    let (reader, mut writer) = io::pipe().unwrap();
    let input = |ms| tty_input(reader.as_raw_fd(), Duration::from_millis(ms));
    assert_eq!(input(1), TtyInput::Quiet);
    writer.write_all(b"q").unwrap();
    assert_eq!(input(60_000), TtyInput::Ready);
    (&reader).read_exact(&mut [0]).unwrap();
    assert_eq!(input(0), TtyInput::Quiet);
    drop(writer);
    assert_eq!(input(60_000), TtyInput::Gone);
    for fd in [-1, RawFd::try_from(libc::FD_SETSIZE).unwrap()] {
        assert_eq!(tty_input(fd, Duration::ZERO), TtyInput::Unknown, "fd {fd}");
    }
}
