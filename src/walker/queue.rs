use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

use super::visited::DirKey;
use crate::core::ServerPath;
use crate::nfs::{AuthCreds, NfsFh};

/// One path component; queued siblings share their parent's node.
#[derive(Debug)]
pub(crate) struct PathNode {
    parent: Option<Arc<PathNode>>,
    name: Box<[u8]>,
}

impl PathNode {
    pub(crate) fn root() -> Arc<Self> {
        Arc::new(Self {
            parent: None,
            name: Box::default(),
        })
    }

    pub(crate) fn child(parent: &Arc<Self>, name: &[u8]) -> Arc<Self> {
        Arc::new(Self {
            parent: Some(Arc::clone(parent)),
            name: name.into(),
        })
    }

    pub(crate) fn render(&self, base: &ServerPath) -> ServerPath {
        let mut names = Vec::new();
        let mut node = Some(self);
        while let Some(n) = node {
            names.push(&*n.name);
            node = n.parent.as_deref();
        }
        names
            .iter()
            .rev()
            .fold(base.clone(), |path, name| path.join(name))
    }
}

#[derive(Debug)]
pub(crate) struct DirTask {
    pub fh: NfsFh,
    pub path: Arc<PathNode>,
    /// 0 for the walk root.
    pub depth: u32,
    /// The identity that listed the parent; tried first.
    pub creds: Arc<AuthCreds>,
    pub owner: (u32, u32),
    /// Gives up this export's claim on the directory, if it holds one, when it is not listed.
    pub claim: Option<DirKey>,
}

/// The directories of one export still to list, depth first. `pending` counts tasks pushed
/// and not yet `done`, so the walk ends when it reaches 0 with every worker idle.
pub(crate) struct DirQueue {
    stack: Mutex<Vec<DirTask>>,
    pending: AtomicUsize,
    cap: usize,
    notify: Notify,
}

impl DirQueue {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            stack: Mutex::new(Vec::new()),
            pending: AtomicUsize::new(0),
            cap: cap.max(1),
            notify: Notify::new(),
        }
    }

    fn stack(&self) -> std::sync::MutexGuard<'_, Vec<DirTask>> {
        self.stack.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `Err` gives the task back when `cap` tasks are already queued.
    pub(crate) fn push(&self, t: DirTask) -> Result<(), DirTask> {
        {
            let mut stack = self.stack();
            if stack.len() >= self.cap {
                return Err(t);
            }
            stack.push(t);
            self.pending.fetch_add(1, Ordering::AcqRel);
        }
        self.notify.notify_one();
        Ok(())
    }

    pub(crate) fn try_pop(&self) -> Option<DirTask> {
        self.stack().pop()
    }

    /// `None` once every task is done or `cancel` fires.
    pub(crate) async fn pop(&self, cancel: &CancellationToken) -> Option<DirTask> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(t) = self.try_pop() {
                return Some(t);
            }
            if self.pending() == 0 {
                return None;
            }
            tokio::select! {
                biased;
                () = cancel.cancelled() => return None,
                () = notified => {}
            }
        }
    }

    pub(crate) fn done(&self) {
        if self.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.notify.notify_waiters();
        }
    }

    pub(crate) fn pending(&self) -> usize {
        self.pending.load(Ordering::Acquire)
    }
}

/// Marks its task done when dropped, also while a panicking worker unwinds.
pub(crate) struct DirGuard<'q>(pub &'q DirQueue);

impl Drop for DirGuard<'_> {
    fn drop(&mut self) {
        self.0.done();
    }
}
