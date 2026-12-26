use std::num::NonZeroUsize;
use std::sync::Arc;

use crate::config::AuthConfig;
use crate::nfs::AuthCreds;

/// The run-wide half of a [`CredentialSet`]: the `[auth]` section, resolved once.
#[derive(Debug, Clone)]
pub(crate) struct CredConfig {
    pub primary: Arc<AuthCreds>,
    pub auto_cycle: bool,
    pub max_attempts: NonZeroUsize,
}

impl CredConfig {
    #[must_use]
    pub(crate) fn from_config(a: &AuthConfig) -> Self {
        Self {
            primary: Arc::new(a.creds()),
            auto_cycle: a.uid_cycle,
            max_attempts: NonZeroUsize::new(a.max_uid_attempts).unwrap_or(NonZeroUsize::MIN),
        }
    }
}

/// Shared by every job of the export.
#[derive(Debug, Clone)]
pub(crate) struct CredentialSet {
    primary: Arc<AuthCreds>,
    harvested: Arc<[Arc<AuthCreds>]>,
    auto_cycle: bool,
    max_attempts: NonZeroUsize,
}

impl CredentialSet {
    #[must_use]
    pub(crate) fn new(
        primary: AuthCreds,
        harvested: impl IntoIterator<Item = AuthCreds>,
        auto_cycle: bool,
        max_attempts: NonZeroUsize,
    ) -> Self {
        Self::build(Arc::new(primary), harvested, auto_cycle, max_attempts)
    }

    #[must_use]
    pub(crate) fn from_cfg(cfg: &CredConfig, harvested: &[AuthCreds]) -> Self {
        Self::build(
            Arc::clone(&cfg.primary),
            harvested.iter().cloned(),
            cfg.auto_cycle,
            cfg.max_attempts,
        )
    }

    // Deduplicated and cut at `max_attempts`: a candidate list never needs more harvested
    // entries than that, even when some of them repeat first, owner or primary.
    fn build(
        primary: Arc<AuthCreds>,
        harvested: impl IntoIterator<Item = AuthCreds>,
        auto_cycle: bool,
        max_attempts: NonZeroUsize,
    ) -> Self {
        let mut kept: Vec<Arc<AuthCreds>> = Vec::new();
        if auto_cycle {
            for creds in harvested {
                if kept.len() >= max_attempts.get() {
                    break;
                }
                if !kept.iter().any(|k| **k == creds) {
                    kept.push(Arc::new(creds));
                }
            }
        }
        Self {
            primary,
            harvested: kept.into(),
            auto_cycle,
            max_attempts,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn primary(&self) -> &Arc<AuthCreds> {
        &self.primary
    }

    /// `first`, the owner, the primary, then the harvested identities, deduplicated on
    /// (uid, gid, aux gids) and capped at `max_attempts`. Only `first` (or the primary) when
    /// cycling is off.
    #[must_use]
    pub(crate) fn candidates(
        &self,
        first: Option<&Arc<AuthCreds>>,
        owner: Option<(u32, u32)>,
    ) -> Candidates {
        let first = Arc::clone(first.unwrap_or(&self.primary));
        if !self.auto_cycle {
            return Candidates(vec![first].into_iter());
        }
        let cap = self.max_attempts.get();
        let mut out = Vec::with_capacity(cap.min(self.harvested.len() + 3));
        let owner = owner.map(|(uid, gid)| Arc::new(AuthCreds::new(uid, gid)));
        let rest = owner
            .into_iter()
            .chain(std::iter::once(Arc::clone(&self.primary)))
            .chain(self.harvested.iter().cloned());
        for creds in std::iter::once(first).chain(rest) {
            if out.len() >= cap {
                break;
            }
            if !out.iter().any(|c: &Arc<AuthCreds>| **c == *creds) {
                out.push(creds);
            }
        }
        Candidates(out.into_iter())
    }
}

#[derive(Debug)]
pub(crate) struct Candidates(std::vec::IntoIter<Arc<AuthCreds>>);

impl Iterator for Candidates {
    type Item = Arc<AuthCreds>;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl ExactSizeIterator for Candidates {}
