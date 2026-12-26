//! squash-test: is uid 0 squashed on this export? The owner of a file created as uid 0 is
//! the answer; when there is no such file (read-only export, `-n`, an owner the client cannot
//! map), an ACCESS differential compares uid 0 with nobody on private objects.

use std::fmt;
use std::sync::Arc;

use crate::core::display::sanitize;
use crate::core::inventory::CheckStatus;
use crate::discovery::is_anonymous_uid;
use crate::discovery::misconfig::root_squash::{MAX_CANDIDATE_DIRS, MAX_CANDIDATES, decide};
use crate::nfs::{AuthCreds, NfsAttrs, NfsError, NfsVersion, Rejection};
use crate::shell::cleanup::PendingRemote;
use crate::shell::cmd::{Cx, frames, require_dir};
use crate::shell::error::ShellError;
use crate::shell::path::Node;
use crate::shell::remote_io::SquashProbe;
use crate::shell::session::{OpFail, OpKind, OpLabel, Session};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SquashVerdict {
    Confirmed(String),
    Indicated(String),
    /// A file created as uid 0 is owned by this uid:gid.
    Mapped(u32, u32),
    Squashed(String),
    Inconclusive(String),
}

impl fmt::Display for SquashVerdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Confirmed(r) => write!(f, "no_root_squash: CONFIRMED — {r}"),
            Self::Indicated(r) => write!(f, "no_root_squash: INDICATED — {r}"),
            Self::Mapped(uid, gid) => write!(f, "root squashed — files created as uid {uid}:{gid}"),
            Self::Squashed(r) => write!(f, "root squashed — {r}"),
            Self::Inconclusive(r) => write!(f, "squash-test inconclusive: {r}"),
        }
    }
}

/// No tool name in it: 16 random hex digits after a dot.
fn probe_name() -> String {
    format!(".{:016x}", fastrand::u64(..))
}

fn owner_verdict(a: &NfsAttrs, version: NfsVersion, owners_verified: bool) -> SquashVerdict {
    match a.uid {
        0 => SquashVerdict::Confirmed("a file created as uid 0 is owned by root".into()),
        u32::MAX => SquashVerdict::Inconclusive(
            "the server returned an owner this client cannot map to a uid (raw uid 4294967295); \
             retry with version 3"
                .into(),
        ),
        uid if version == NfsVersion::V4 && is_anonymous_uid(uid) && !owners_verified => {
            SquashVerdict::Inconclusive(format!(
                "owner mapping unverified on NFSv4 (raw uid {uid}); retry with version 3"
            ))
        }
        uid => SquashVerdict::Mapped(uid, a.gid),
    }
}

fn from_check((status, evidence): (CheckStatus, String)) -> SquashVerdict {
    match status {
        CheckStatus::Confirmed => SquashVerdict::Confirmed(evidence),
        CheckStatus::Indicated => SquashVerdict::Indicated(evidence),
        CheckStatus::NotDetected => SquashVerdict::Squashed(evidence),
        CheckStatus::Inconclusive | CheckStatus::NotApplicable => {
            SquashVerdict::Inconclusive(evidence)
        }
    }
}

fn show(cx: &Cx, prefix: &str, v: &SquashVerdict) {
    cx.show(&sanitize(&format!("{prefix}{v}")));
}

fn lost_connection(e: &NfsError) -> bool {
    e.poisons_connection() || e.is_connectivity()
}

pub(super) async fn squash_test(
    sh: &mut Session,
    cx: &Cx,
    arg: Option<&str>,
    no_write: bool,
) -> Result<(), ShellError> {
    let frames = frames(sh, cx, arg).await?;
    let dir = require_dir(&frames)?.clone();
    match probe(sh, cx, &dir, no_write).await? {
        Outcome::Done(v) => show(cx, "", &v),
        Outcome::Owner { inconclusive: None } => {}
        Outcome::Owner {
            inconclusive: Some((mut probe, attrs)),
        } => {
            let second = differential(sh, cx, &mut probe, &dir, &attrs).await?;
            show(cx, "ACCESS check: ", &second);
        }
    }
    Ok(())
}

enum Outcome {
    Done(SquashVerdict),
    /// The created file's owner gave the verdict, already shown. When it was inconclusive the
    /// probe lease and the directory's attributes are kept for the ACCESS differential.
    Owner {
        inconclusive: Option<(SquashProbe, NfsAttrs)>,
    },
}

async fn probe(
    sh: &mut Session,
    cx: &Cx,
    dir: &Node,
    no_write: bool,
) -> Result<Outcome, ShellError> {
    let root = Arc::new(AuthCreds::root());
    let lease = match sh.lease_as(&cx.cancel, Arc::clone(&root)).await {
        Ok(lease) => lease,
        Err(ShellError::Cancelled) => return Err(ShellError::Cancelled),
        Err(e) if e.nfs().is_some_and(NfsError::should_cycle_uid) => {
            return Ok(Outcome::Done(SquashVerdict::Squashed(
                "uid 0 could not mount or traverse the export (root is mapped to an \
                 unprivileged uid)"
                    .into(),
            )));
        }
        Err(e) => return Ok(Outcome::Done(SquashVerdict::Inconclusive(e.to_string()))),
    };
    let limit = sh.guard_limit();
    let mut probe = SquashProbe::new(lease, limit);
    let shown = dir.path.display();
    let label = |op, path: &str| OpLabel {
        op,
        path: path.to_owned(),
    };
    let attrs = match probe.getattr(cx, &dir.fh).await {
        Ok(a) => a,
        Err(OpFail::Nfs(e)) if e.should_cycle_uid() => {
            let who = match sh.identity().uid {
                0 => "this session".to_owned(),
                uid => format!("uid {uid}"),
            };
            return Ok(Outcome::Done(SquashVerdict::Squashed(format!(
                "uid 0 cannot traverse to {shown} while {who} can (root is mapped to an \
                 unprivileged uid)"
            ))));
        }
        Err(f) => {
            return match f.into_error(&label("getattr", &shown), OpKind::Read, limit) {
                ShellError::Cancelled => Err(ShellError::Cancelled),
                e => Ok(Outcome::Done(SquashVerdict::Inconclusive(e.to_string()))),
            };
        }
    };
    sh.mount()?.saw(&attrs);
    if no_write {
        return differential(sh, cx, &mut probe, dir, &attrs)
            .await
            .map(Outcome::Done);
    }
    for _ in 0..2 {
        let name = probe_name();
        let at = dir.path.child(name.as_bytes()).display();
        let id = sh.pend(PendingRemote::Remove {
            dir: dir.fh.clone(),
            name: name.clone(),
            creds: Arc::clone(&root),
            display: at.clone(),
        });
        let refused = match probe.create(cx, &dir.fh, &name).await {
            Ok(file) => {
                let m = sh.mount()?;
                let verdict = owner_verdict(&file, m.version(), m.owners_verified());
                show(cx, "", &verdict);
                match probe.remove(cx, &dir.fh, &name).await {
                    Ok(()) => {}
                    Err(OpFail::Cancelled) => return Err(ShellError::Cancelled),
                    Err(f) => {
                        let e = f.into_error(&label("rm", &at), OpKind::Mutate, limit);
                        cx.out
                            .warn(&format!("probe file left on server: {at} ({e})"));
                    }
                }
                sh.settle(id);
                let inconclusive = matches!(verdict, SquashVerdict::Inconclusive(_));
                return Ok(Outcome::Owner {
                    inconclusive: inconclusive.then_some((probe, attrs)),
                });
            }
            Err(OpFail::Cancelled) => return Err(ShellError::Cancelled),
            Err(OpFail::Nfs(e)) if !lost_connection(&e) => e,
            Err(f) => {
                let e = f.into_error(&label("create", &at), OpKind::Mutate, limit);
                return Ok(Outcome::Done(SquashVerdict::Inconclusive(format!(
                    "{e} — a probe file may exist at {at}"
                ))));
            }
        };
        sh.settle(id);
        match refused {
            NfsError::Rejected(Rejection::Exists) => {}
            NfsError::PermissionDenied => {
                return Ok(Outcome::Done(SquashVerdict::Squashed(format!(
                    "UID 0 was denied write in {shown} (mode {:04o} owner {}:{})",
                    attrs.mode & 0o7777,
                    attrs.uid,
                    attrs.gid
                ))));
            }
            NfsError::Rejected(Rejection::ReadOnly) => {
                return differential(sh, cx, &mut probe, dir, &attrs)
                    .await
                    .map(Outcome::Done);
            }
            e => {
                let e = OpFail::Nfs(e).into_error(&label("create", &at), OpKind::Mutate, limit);
                return Ok(Outcome::Done(SquashVerdict::Inconclusive(e.to_string())));
            }
        }
    }
    Ok(Outcome::Done(SquashVerdict::Inconclusive(format!(
        "two random probe names already existed in {shown}"
    ))))
}

/// From `dir` on v3. From the export root on v4: the v4 search only enters world-searchable
/// directories below the root it is given, so `dir`'s own ancestors could not decide the
/// answer.
async fn differential(
    sh: &Session,
    cx: &Cx,
    probe: &mut SquashProbe,
    dir: &Node,
    dir_attrs: &NfsAttrs,
) -> Result<SquashVerdict, ShellError> {
    let m = sh.mount()?;
    let version = m.version();
    let (fh, attrs, path) = match version {
        NfsVersion::V3 => (&dir.fh, dir_attrs, dir.path.display()),
        NfsVersion::V4 => (&m.root().fh, &m.root().attrs, m.root().path.display()),
    };
    let identity = Arc::new(sh.identity().clone());
    let rpc = sh.rpc_timeout();
    let budget = rpc.saturating_mul(
        u32::try_from(3 + MAX_CANDIDATE_DIRS + 2 * MAX_CANDIDATES).unwrap_or(u32::MAX),
    );
    let probes = probe
        .access_differential(cx, (fh, attrs, &path), &identity, version, (rpc, budget))
        .await;
    match probes {
        Ok(p) if p.is_empty() => Ok(SquashVerdict::Inconclusive(format!(
            "no private object under {path} for an ACCESS check"
        ))),
        Ok(p) => Ok(from_check(decide(&p))),
        Err(OpFail::Cancelled) => Err(ShellError::Cancelled),
        Err(f) => {
            let label = OpLabel {
                op: "access check",
                path,
            };
            let e = f.into_error(&label, OpKind::Read, budget);
            Ok(SquashVerdict::Inconclusive(e.to_string()))
        }
    }
}

#[cfg(test)]
mod tests;
