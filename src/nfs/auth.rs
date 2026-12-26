/// AUTH_SYS carries at most this many supplementary gids (RFC 5531).
pub const MAX_AUX_GIDS: usize = 16;

/// The primary gid is always the first supplementary gid.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthCreds {
    pub uid: u32,
    pub gid: u32,
    pub aux_gids: Vec<u32>,
}

impl AuthCreds {
    #[must_use]
    pub fn new(uid: u32, gid: u32) -> Self {
        Self {
            uid,
            gid,
            aux_gids: vec![gid],
        }
    }

    #[must_use]
    pub fn root() -> Self {
        Self::new(0, 0)
    }

    #[must_use]
    pub fn nobody() -> Self {
        Self::new(crate::config::defaults::UID, crate::config::defaults::GID)
    }

    /// Appends `gids` (skipping ones already present), keeping at most [`MAX_AUX_GIDS`].
    #[must_use]
    pub fn with_aux(mut self, gids: impl IntoIterator<Item = u32>) -> Self {
        for g in gids {
            if self.aux_gids.len() >= MAX_AUX_GIDS {
                break;
            }
            if !self.aux_gids.contains(&g) {
                self.aux_gids.push(g);
            }
        }
        self
    }

    /// The gids put on the wire: at most [`MAX_AUX_GIDS`], whatever the field holds.
    #[must_use]
    pub fn wire_gids(&self) -> &[u32] {
        &self.aux_gids[..self.aux_gids.len().min(MAX_AUX_GIDS)]
    }
}
