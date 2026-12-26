use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::nfs::{AuthCreds, NfsAttrs, NfsFh, NfsOps, NfsResult};

use super::state::PoolKey;
use super::{HostRef, Inner};

pub(crate) type OpFuture<'a, T> = Pin<Box<dyn Future<Output = NfsResult<T>> + Send + 'a>>;

/// One connection, checked out of the manager. Dropping it returns the connection to the
/// pool when its last operation finished and it is still usable; otherwise it is closed and
/// keeps its slot until the close completes.
pub(crate) struct Lease {
    pub(super) conn: Option<Box<dyn NfsOps>>,
    pub(super) key: PoolKey,
    pub(super) creds: Arc<AuthCreds>,
    pub(super) host: HostRef,
    pub(super) mgr: Arc<Inner>,
    pub(super) root: NfsFh,
    pub(super) poisoned: bool,
}

impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lease")
            .field("host", &self.host.addr())
            .field("export", &self.key.0)
            .field("uid", &self.creds.uid)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

/// Poisons the lease unless the operation it guards ran to completion.
struct Armed<'p> {
    poisoned: &'p mut bool,
    done: bool,
}

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        if !self.done {
            *self.poisoned = true;
        }
    }
}

impl Lease {
    #[must_use]
    pub(crate) const fn root(&self) -> &NfsFh {
        &self.root
    }

    /// `None` when unknown (a proxy).
    #[must_use]
    pub(crate) fn source_privileged(&self) -> Option<bool> {
        self.conn.as_deref().and_then(NfsOps::source_privileged)
    }

    /// The export root's attributes as the mount saw them.
    #[must_use]
    pub(crate) fn root_attrs(&self) -> Option<NfsAttrs> {
        self.conn.as_deref().and_then(NfsOps::root_attrs)
    }

    /// For later calls, on the same connection. A failure poisons the lease.
    pub(crate) fn set_creds(&mut self, creds: &Arc<AuthCreds>) -> NfsResult<()> {
        if *self.creds == **creds {
            return Ok(());
        }
        let Some(conn) = self.conn.as_deref_mut() else {
            return Ok(());
        };
        match conn.set_auth(creds) {
            Ok(()) => {
                self.creds = Arc::clone(creds);
                Ok(())
            }
            Err(e) => {
                self.poisoned = true;
                Err(e)
            }
        }
    }

    /// Connectivity errors count toward the host's health and poison the lease; errors that poison
    /// a connection, and dropping the call before it completes, only poison it. Any other answer is
    /// a success for health.
    pub(crate) async fn call<'a, T>(
        &'a mut self,
        f: impl FnOnce(&'a mut dyn NfsOps) -> OpFuture<'a, T>,
    ) -> NfsResult<T> {
        let Self {
            conn,
            poisoned,
            host,
            mgr,
            ..
        } = self;
        let Some(ops) = conn.as_deref_mut() else {
            return Err(crate::nfs::NfsError::Internal(
                "lease used after its connection was released".into(),
            ));
        };
        let mut armed = Armed {
            poisoned: &mut *poisoned,
            done: false,
        };
        let result = f(ops).await;
        armed.done = true;
        drop(armed);
        match &result {
            Ok(_) => mgr.record_success(host),
            Err(e) if e.is_connectivity() => {
                *poisoned = true;
                mgr.record_failure(host);
                mgr.stats.inc(crate::pipeline::Counter::ErrorsConnection);
            }
            Err(e) if e.poisons_connection() => *poisoned = true,
            Err(e) if e.is_local_resource() => {}
            Err(_) => mgr.record_success(host),
        }
        result
    }

    pub(crate) fn poison(&mut self) {
        self.poisoned = true;
    }

    #[must_use]
    pub(crate) const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    #[must_use]
    pub(crate) fn is_reusable(&self) -> bool {
        !self.poisoned && self.conn.as_deref().is_some_and(NfsOps::is_usable)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(ops) = self.conn.take() {
            let healthy = !self.poisoned && ops.is_usable();
            self.mgr.release(
                &self.host,
                self.key.clone(),
                Arc::clone(&self.creds),
                ops,
                healthy,
            );
        }
    }
}
