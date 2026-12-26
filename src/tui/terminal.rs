//! Terminal lifecycle: one global `TermCell` owns raw mode and the alternate screen. Every
//! transition and every dashboard write happens under its lock, after the state is checked, so
//! nothing is drawn after a restore from another thread.

use std::io::{self, Write};
use std::os::fd::RawFd;
use std::panic::{self, PanicHookInfo};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, Once, PoisonError, TryLockError};
use std::thread;
use std::time::{Duration, Instant};

use ratatui::crossterm::cursor::{Hide, Show};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};

pub(crate) trait TermOps {
    fn enable_raw(&mut self) -> io::Result<()>;
    fn disable_raw(&mut self) -> io::Result<()>;
    fn enter_screen(&mut self) -> io::Result<()>;
    fn leave_screen(&mut self) -> io::Result<()>;
    /// The restore used when the lock cannot be taken: it must not wait on anything the
    /// lock holder may hold.
    fn raw_restore(&self);
}

pub(crate) struct Crossterm;

const RAW_LEAVE: &[u8] = b"\x1b[?1049l\x1b[?25h";

impl TermOps for Crossterm {
    fn enable_raw(&mut self) -> io::Result<()> {
        enable_raw_mode()
    }

    fn disable_raw(&mut self) -> io::Result<()> {
        disable_raw_mode()
    }

    fn enter_screen(&mut self) -> io::Result<()> {
        write_enter(&mut io::stderr())
    }

    fn leave_screen(&mut self) -> io::Result<()> {
        write_leave(&mut io::stderr())
    }

    fn raw_restore(&self) {
        let _ = disable_raw_mode();
        // Straight to the fd: std's Stderr lock may be held by the stalled writer.
        // SAFETY: the buffer is valid for its length; write(2) on fd 2 borrows nothing.
        let _ = unsafe {
            libc::write(
                libc::STDERR_FILENO,
                RAW_LEAVE.as_ptr().cast(),
                RAW_LEAVE.len(),
            )
        };
    }
}

fn write_enter(w: &mut impl Write) -> io::Result<()> {
    execute!(w, EnterAlternateScreen, Hide)
}

fn write_leave(w: &mut impl Write) -> io::Result<()> {
    execute!(w, LeaveAlternateScreen, Show)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum TermState {
    Inactive,
    Active,
    Suspended,
}

pub(crate) struct TermMachine<O: TermOps> {
    state: TermState,
    ops: O,
}

impl<O: TermOps> TermMachine<O> {
    const fn new(ops: O) -> Self {
        Self {
            state: TermState::Inactive,
            ops,
        }
    }

    /// From Inactive: raw mode, then the alternate screen; a failure undoes what was done.
    pub(crate) fn enter(&mut self) -> io::Result<()> {
        if self.state != TermState::Inactive {
            return Err(io::Error::other("the terminal is already in use"));
        }
        self.ops.enable_raw()?;
        self.state = TermState::Active;
        if let Err(e) = self.ops.enter_screen() {
            self.restore();
            return Err(e);
        }
        Ok(())
    }

    /// True when it left an active screen. Errors are ignored: there is nothing left to try.
    pub(crate) fn restore(&mut self) -> bool {
        match self.state {
            TermState::Active => {
                let _ = self.ops.disable_raw();
                let _ = self.ops.leave_screen();
                self.state = TermState::Inactive;
                true
            }
            TermState::Suspended => {
                self.state = TermState::Inactive;
                false
            }
            TermState::Inactive => false,
        }
    }

    /// Hands the terminal back to the shell (Ctrl+Z) without forgetting it was ours.
    pub(crate) fn suspend(&mut self) -> bool {
        if self.state != TermState::Active {
            return false;
        }
        let _ = self.ops.disable_raw();
        let _ = self.ops.leave_screen();
        self.state = TermState::Suspended;
        true
    }

    pub(crate) fn resume(&mut self) -> io::Result<()> {
        if self.state != TermState::Suspended {
            return Err(io::Error::other("the dashboard is not suspended"));
        }
        self.state = TermState::Inactive;
        self.enter()
    }

    /// Raw mode and the alternate screen again, for a terminal something else reset (Ctrl-L).
    pub(crate) fn reassert(&mut self) -> io::Result<()> {
        if self.state != TermState::Active {
            return Err(io::Error::other("the dashboard is not active"));
        }
        let r = self
            .ops
            .disable_raw()
            .and_then(|()| self.ops.enable_raw())
            .and_then(|()| self.ops.enter_screen());
        if r.is_err() {
            self.restore();
        }
        r
    }

    pub(crate) fn state(&self) -> TermState {
        self.state
    }
}

const RESTORE_LOCK: Duration = Duration::from_millis(500);

pub(crate) struct TermCell<O: TermOps> {
    inner: Mutex<TermMachine<O>>,
    /// Mirrors `state == Active`; written only under the lock, read without it.
    active: AtomicBool,
    raw: O,
}

impl<O: TermOps> TermCell<O> {
    /// `raw` performs the lock-free restore; `ops` everything else.
    pub(crate) const fn new(ops: O, raw: O) -> Self {
        Self {
            inner: Mutex::new(TermMachine::new(ops)),
            active: AtomicBool::new(false),
            raw,
        }
    }

    fn lock(&self) -> MutexGuard<'_, TermMachine<O>> {
        self.settle(self.inner.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// A raw-path restore ran while another thread held the lock: the screen is no longer ours.
    fn settle<'a>(&self, mut g: MutexGuard<'a, TermMachine<O>>) -> MutexGuard<'a, TermMachine<O>> {
        if g.state == TermState::Active && !self.active.load(Ordering::Acquire) {
            g.state = TermState::Inactive;
        }
        g
    }

    fn lock_bounded(&self, limit: Duration) -> Option<MutexGuard<'_, TermMachine<O>>> {
        let deadline = Instant::now() + limit;
        loop {
            match self.inner.try_lock() {
                Ok(g) => return Some(self.settle(g)),
                Err(TryLockError::Poisoned(p)) => return Some(self.settle(p.into_inner())),
                Err(TryLockError::WouldBlock) if Instant::now() >= deadline => return None,
                Err(TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(2)),
            }
        }
    }

    fn transition<R>(&self, f: impl FnOnce(&mut TermMachine<O>) -> R) -> R {
        let mut g = self.lock();
        let r = f(&mut g);
        self.active
            .store(g.state() == TermState::Active, Ordering::Release);
        r
    }

    pub(crate) fn enter(&self) -> io::Result<()> {
        self.transition(TermMachine::enter)
    }

    /// Runs `f` under the lock only while the dashboard owns the screen; every draw, clear and
    /// resize goes through here.
    pub(crate) fn with_active<R>(&self, f: impl FnOnce() -> R) -> Option<R> {
        let g = self.lock();
        (g.state() == TermState::Active).then(f)
    }

    pub(crate) fn suspend(&self) -> bool {
        self.transition(TermMachine::suspend)
    }

    pub(crate) fn resume(&self) -> io::Result<()> {
        self.transition(TermMachine::resume)
    }

    pub(crate) fn reassert(&self) -> io::Result<()> {
        self.transition(TermMachine::reassert)
    }

    /// Idempotent and callable from any thread. When the lock stays held (a draw blocked on a
    /// stalled tty) it falls back to the lock-free restore.
    pub(crate) fn restore(&self) -> bool {
        if let Some(mut g) = self.lock_bounded(RESTORE_LOCK) {
            let left = g.restore();
            self.active.store(false, Ordering::Release);
            return left;
        }
        let was = self.active.swap(false, Ordering::AcqRel);
        if was {
            self.raw.raw_restore();
        }
        was
    }

    pub(crate) fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }
}

pub(crate) static TERM: TermCell<Crossterm> = TermCell::new(Crossterm, Crossterm);

/// Leaves raw mode and the alternate screen if the dashboard holds them; returns whether it
/// did. Idempotent and callable from any thread (the forced-exit path).
pub fn restore_terminal() -> bool {
    TERM.restore()
}

/// Columns and rows of the terminal on stderr. Unlike crossterm's `size()` it never spawns
/// `tput` when no terminal is attached.
#[must_use]
pub fn stderr_size() -> Option<(u16, u16)> {
    fd_size(libc::STDERR_FILENO)
}

fn fd_size(fd: RawFd) -> Option<(u16, u16)> {
    let mut ws = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCGWINSZ writes one winsize through the pointer, which is valid for the call.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &raw mut ws) };
    (rc == 0 && ws.ws_col > 0 && ws.ws_row > 0).then_some((ws.ws_col, ws.ws_row))
}

/// Whether this process group is the foreground group of the terminal on `fd`; `None` when
/// that cannot be told.
pub(crate) fn is_foreground(fd: RawFd) -> Option<bool> {
    // SAFETY: tcgetpgrp only reads the descriptor.
    let owner = unsafe { libc::tcgetpgrp(fd) };
    // SAFETY: getpgrp has no preconditions and cannot fail.
    (owner > 0).then(|| owner == unsafe { libc::getpgrp() })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TtyInput {
    /// Nothing to read before the timeout.
    Quiet,
    Ready,
    /// Hung up: it is readable for ever without a byte to read.
    Gone,
    Unknown,
}

/// What a terminal in raw mode has to read. Not `poll`: macOS refuses it for `/dev/tty`.
pub(crate) fn tty_input(fd: RawFd, timeout: Duration) -> TtyInput {
    if !usize::try_from(fd).is_ok_and(|n| n < libc::FD_SETSIZE) {
        return TtyInput::Unknown;
    }
    let mut left = libc::timeval {
        tv_sec: timeout.as_secs().try_into().unwrap_or(0),
        tv_usec: (timeout.as_micros() % 1_000_000).try_into().unwrap_or(0),
    };
    // SAFETY: a zeroed fd_set is an empty one, `fd` is within its size, and select gets valid
    // pointers or null.
    let ready = unsafe {
        let mut set: libc::fd_set = std::mem::zeroed();
        libc::FD_SET(fd, &raw mut set);
        libc::select(
            fd + 1,
            &raw mut set,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &raw mut left,
        )
    };
    match ready {
        0 => return TtyInput::Quiet,
        1.. => {}
        _ if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted => {
            return TtyInput::Quiet;
        }
        _ => return TtyInput::Unknown,
    }
    let mut queued: libc::c_int = 0;
    // SAFETY: FIONREAD writes one int through the pointer, which is valid for the call.
    let rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &raw mut queued) };
    if rc == 0 && queued > 0 {
        TtyInput::Ready
    } else {
        TtyInput::Gone
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HookAction {
    PassThrough,
    /// The default hook would print into the alternate screen; the message goes to the log
    /// pane and the replay instead.
    CaptureOnly,
}

pub(crate) fn hook_action(term_active: bool) -> HookAction {
    if term_active {
        HookAction::CaptureOnly
    } else {
        HookAction::PassThrough
    }
}

/// Chains the previous hook, which runs whenever the dashboard does not own the screen, so the
/// hook never needs uninstalling.
pub(crate) fn install_panic_hook_once() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| match hook_action(TERM.is_active()) {
            HookAction::PassThrough => previous(info),
            HookAction::CaptureOnly => {
                tracing::error!(target: "niffler::panic", "{}", panic_message(info));
            }
        }));
    });
}

fn panic_message(info: &PanicHookInfo<'_>) -> String {
    let payload = info.payload_as_str().unwrap_or("Box<dyn Any>");
    match info.location() {
        Some(l) => format!(
            "panic at {}:{}:{}: {payload}",
            l.file(),
            l.line(),
            l.column()
        ),
        None => format!("panic: {payload}"),
    }
}

#[cfg(test)]
mod tests;
