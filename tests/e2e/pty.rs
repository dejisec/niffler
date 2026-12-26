//! A child on a real pseudo-terminal. Where none can be opened its tests skip, unless
//! `NIFFLER_REQUIRE_PTY=1` (CI), where they fail.

use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};

use unicode_width::UnicodeWidthChar;

use crate::support::{send_signal, spawning, wait_for};

const COLS: usize = 120;
const ROWS: usize = 40;
pub const ALT_ON: &str = "\x1b[?1049h";
pub const ALT_OFF: &str = "\x1b[?1049l";
/// What the line editor asks before each prompt, and a terminal's answer. Without one the editor
/// waits, and may take typed keys for it.
const CURSOR_QUERY: &[u8] = b"\x1b[6n";
const CURSOR_REPLY: &[u8] = b"\x1b[1;1R";

pub fn skip(why: &str) {
    let required = std::env::var_os("NIFFLER_REQUIRE_PTY").is_some_and(|v| v == "1");
    assert!(!required, "NIFFLER_REQUIRE_PTY=1 but {why}");
    eprintln!("skipped: {why}");
}

/// Whether this system can open a pty; says so when it cannot.
pub fn available() -> bool {
    match open() {
        Ok(_) => true,
        Err(e) => {
            skip(&format!("openpty failed: {e}"));
            false
        }
    }
}

const fn winsize(cols: u16, rows: u16) -> libc::winsize {
    libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

fn open() -> io::Result<(OwnedFd, OwnedFd)> {
    let (mut master, mut slave): (RawFd, RawFd) = (-1, -1);
    let mut size = winsize(COLS as u16, ROWS as u16);
    // SAFETY: valid out-pointers; no name buffer and default termios.
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut::<libc::termios>(),
            &raw mut size,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openpty returned two fresh descriptors we now own.
    let pair = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    for fd in [&pair.0, &pair.1] {
        // SAFETY: setting FD_CLOEXEC on a descriptor we own.
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    Ok(pair)
}

/// A session leader on a pty of its own, and everything written there. Killed when dropped.
pub struct Session {
    pub child: Child,
    input: File,
    out: Arc<Mutex<Vec<u8>>>,
    finish: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
    before: libc::termios,
    /// Held so what the child wrote last stays readable on the master.
    slave: OwnedFd,
}

impl Session {
    pub fn spawn(cmd: Command) -> Self {
        Self::spawn_with(cmd, None, None)
    }

    /// With something else in place of the terminal on stdin or stdout.
    pub fn spawn_with(mut cmd: Command, stdin: Option<Stdio>, stdout: Option<Stdio>) -> Self {
        let _alone = spawning();
        let (master, slave) = open().expect("open a pty");
        let before = termios(&master);
        let tty = || Stdio::from(slave.try_clone().expect("dup the slave"));
        cmd.stdin(stdin.unwrap_or_else(tty))
            .stderr(tty())
            .stdout(stdout.unwrap_or_else(tty))
            .env("TERM", "xterm-256color");
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(2, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = cmd.spawn().unwrap_or_else(|e| panic!("spawn {cmd:?}: {e}"));
        let out = Arc::new(Mutex::new(Vec::new()));
        let finish = Arc::new(AtomicBool::new(false));
        let reader = {
            let master = File::from(master.try_clone().expect("dup the master"));
            let (out, finish) = (Arc::clone(&out), Arc::clone(&finish));
            thread::spawn(move || read_master(master, &out, &finish))
        };
        Self {
            child,
            input: File::from(master),
            out,
            finish,
            reader: Some(reader),
            before,
            slave,
        }
    }

    pub fn send(&mut self, keys: &str) {
        self.input
            .write_all(keys.as_bytes())
            .expect("type on the pty");
    }

    /// Until the child has read everything typed so far.
    pub fn wait_taken(&self) {
        self.wait("the child to read what was typed", |s| {
            let mut fds = libc::pollfd {
                fd: s.slave.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut fds, 1, 0) == 0 }
        });
    }

    pub fn signal(&self, signal: libc::c_int) {
        send_signal(&self.child, signal);
    }

    pub fn signal_until_exit(&mut self, signal: libc::c_int) {
        let child = &mut self.child;
        let ended = || {
            let ended = child.try_wait().expect("poll the child").is_some();
            if !ended {
                send_signal(child, signal);
            }
            ended.then_some(())
        };
        wait_for("the child to exit", ended, String::new);
    }

    pub fn raw(&self) -> String {
        let out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Everything printed so far, without escape sequences.
    pub fn text(&self) -> String {
        plain(&self.raw())
    }

    pub fn wait(&self, what: &str, done: impl Fn(&Self) -> bool) {
        wait_for(what, || done(self).then_some(()), || self.dump());
    }

    pub fn wait_text(&self, text: &str) {
        self.wait(&format!("{text:?}"), |s| s.text().contains(text));
    }

    /// `text` on the dashboard as it now stands.
    pub fn wait_screen(&self, text: &str) {
        self.wait(&format!("{text:?} on the dashboard"), |s| {
            screen(&s.raw()).contains(text)
        });
    }

    /// `text` on that row of the dashboard, counted from 0.
    pub fn wait_line(&self, row: usize, text: &str) {
        self.wait(&format!("{text:?} on row {row}"), |s| {
            screen(&s.raw())
                .lines()
                .nth(row)
                .is_some_and(|l| l.contains(text))
        });
    }

    /// No larger than at the start.
    pub fn resize(&self, cols: u16, rows: u16) {
        assert!(usize::from(cols) <= COLS && usize::from(rows) <= ROWS);
        let size = winsize(cols, rows);
        // SAFETY: TIOCSWINSZ reads one winsize through the pointer.
        let rc = unsafe { libc::ioctl(self.input.as_raw_fd(), libc::TIOCSWINSZ, &size) };
        assert_eq!(rc, 0, "TIOCSWINSZ: {}", io::Error::last_os_error());
    }

    /// Waits for the end of the child and of its output.
    pub fn exit(&mut self) -> ExitStatus {
        let (child, out) = (&mut self.child, &self.out);
        let status = wait_for(
            "the child to exit",
            || child.try_wait().expect("poll the child"),
            || dump(&out.lock().unwrap_or_else(PoisonError::into_inner)),
        );
        self.stop_reading();
        status
    }

    #[track_caller]
    pub fn expect_exit(&mut self, code: i32) {
        let status = self.exit();
        assert_eq!(status.code(), Some(code), "{status:?}\n{}", self.dump());
    }

    /// The terminal goes away, as when its window is closed. It can no longer be asked anything.
    pub fn hang_up(&mut self) {
        self.stop_reading();
        self.input = File::open("/dev/null").expect("open /dev/null");
    }

    fn stop_reading(&mut self) {
        self.finish.store(true, Ordering::Release);
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }

    /// Whether the line discipline is as it was before the child started. Asked of the master:
    /// the slave is hung up once the session leader exits.
    pub fn is_restored(&self) -> bool {
        let (a, b) = (self.before, termios(&self.input));
        (a.c_iflag, a.c_oflag, a.c_cflag, a.c_lflag, a.c_cc)
            == (b.c_iflag, b.c_oflag, b.c_cflag, b.c_lflag, b.c_cc)
    }

    pub fn is_raw(&self) -> bool {
        termios(&self.input).c_lflag & (libc::ICANON | libc::ECHO) == 0
    }

    pub fn dump(&self) -> String {
        dump(&self.out.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        self.stop_reading();
    }
}

fn dump(out: &[u8]) -> String {
    let raw = String::from_utf8_lossy(out);
    let tail = raw.chars().count().saturating_sub(6000);
    let tail: String = raw.chars().skip(tail).collect();
    format!("--- screen\n{}\n--- last output\n{tail:?}", screen(&raw))
}

fn termios(fd: &impl AsRawFd) -> libc::termios {
    // SAFETY: a zeroed termios is a valid out-buffer for tcgetattr, and the descriptor is open.
    let (rc, t) = unsafe {
        let mut t: libc::termios = std::mem::zeroed();
        (libc::tcgetattr(fd.as_raw_fd(), &mut t), t)
    };
    assert_eq!(rc, 0, "tcgetattr: {}", io::Error::last_os_error());
    t
}

/// Reads until `finish` is set and nothing is left, answering the cursor queries on the way.
fn read_master(mut master: File, out: &Mutex<Vec<u8>>, finish: &AtomicBool) {
    let mut buf = [0u8; 8192];
    let mut answered = 0;
    loop {
        let last = finish.load(Ordering::Acquire);
        let mut fds = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let ready = unsafe { libc::poll(&mut fds, 1, if last { 0 } else { 20 }) } > 0;
        let n = match ready.then(|| master.read(&mut buf)) {
            Some(Ok(n)) if n > 0 => n,
            _ if last => return,
            Some(_) => {
                thread::sleep(std::time::Duration::from_millis(5));
                continue;
            }
            None => continue,
        };
        let mut out = out.lock().unwrap_or_else(PoisonError::into_inner);
        out.extend_from_slice(&buf[..n]);
        while let Some(at) = find(&out[answered..], CURSOR_QUERY) {
            answered += at + CURSOR_QUERY.len();
            let _ = master.write_all(CURSOR_REPLY);
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// `raw` as printable text and CSI sequences (parameters and final byte); others are dropped.
fn pieces(raw: &str) -> impl Iterator<Item = Result<char, (String, char)>> + '_ {
    let mut chars = raw.chars();
    std::iter::from_fn(move || {
        loop {
            match chars.next()? {
                '\x1b' => match chars.next() {
                    Some('[') => {
                        let mut params = String::new();
                        for c in chars.by_ref() {
                            if ('\x40'..='\x7e').contains(&c) {
                                return Some(Err((params, c)));
                            }
                            params.push(c);
                        }
                    }
                    Some(']') => {
                        let _ = chars.by_ref().find(|c| *c == '\x07');
                    }
                    _ => {}
                },
                c => return Some(Ok(c)),
            }
        }
    })
}

pub fn plain(raw: &str) -> String {
    pieces(raw).filter_map(Result::ok).collect()
}

/// The alternate screen opened last: cursor moves and prints replayed on a grid, since the
/// dashboard only redraws the cells that changed.
fn screen(raw: &str) -> String {
    let opened = raw.rfind(ALT_ON).map_or(raw, |i| &raw[i + ALT_ON.len()..]);
    let shown = opened.find(ALT_OFF).map_or(opened, |i| &opened[..i]);
    let mut grid = vec![vec![' '; COLS]; ROWS];
    let (mut row, mut col) = (0usize, 0usize);
    for piece in pieces(shown) {
        match piece {
            Err((params, 'H')) => {
                let mut at = params
                    .split(';')
                    .map(|v| v.parse::<usize>().unwrap_or(1).max(1) - 1);
                row = at.next().unwrap_or(0);
                col = at.next().unwrap_or(0);
            }
            Err((params, 'J')) if params == "2" => grid.iter_mut().for_each(|r| r.fill(' ')),
            Err(_) => {}
            Ok('\r') => col = 0,
            Ok('\n') => row += 1,
            Ok(c) if c.is_control() => {}
            Ok(c) => {
                if let Some(cell) = grid.get_mut(row).and_then(|r| r.get_mut(col)) {
                    *cell = c;
                }
                col += c.width().unwrap_or(1).max(1);
            }
        }
    }
    let rows: Vec<String> = grid.into_iter().map(String::from_iter).collect();
    rows.join("\n")
}
