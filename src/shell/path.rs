//! Remote paths as the shell knows them: the cwd is a stack of looked-up nodes, so relative
//! paths cost one LOOKUP per component and `..` none. Symbolic links are followed by the shell
//! itself (LOOKUP never follows them), confined to the export and bounded in hops and steps.

use std::collections::VecDeque;
use std::fmt::Write as _;

use crate::core::ServerPath;
use crate::core::display::{escape, escape_bytes};
use crate::nfs::{NfsAttrs, NfsError, NfsFh};
use crate::shell::cmd::Cx;
use crate::shell::error::ShellError;
use crate::shell::format::handle_to_hex;
use crate::shell::session::Session;

/// Where a path starts: the export root, or a v3 handle the operator typed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Anchor {
    Root,
    Handle(NfsFh),
}

/// `names` are raw bytes below the anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ShellPath {
    anchor: Anchor,
    names: Vec<Box<[u8]>>,
}

impl ShellPath {
    pub(crate) const fn root() -> Self {
        Self {
            anchor: Anchor::Root,
            names: Vec::new(),
        }
    }

    pub(crate) const fn anchored(fh: NfsFh) -> Self {
        Self {
            anchor: Anchor::Handle(fh),
            names: Vec::new(),
        }
    }

    pub(crate) const fn anchor(&self) -> &Anchor {
        &self.anchor
    }

    pub(crate) fn names(&self) -> impl Iterator<Item = &[u8]> {
        self.names.iter().map(|n| &**n)
    }

    #[must_use]
    pub(crate) fn child(&self, name: &[u8]) -> Self {
        let mut names = self.names.clone();
        names.push(name.into());
        Self {
            anchor: self.anchor.clone(),
            names,
        }
    }

    /// `/a/b`, or `<fh:1a2b3c4d>/a/b` below a handle (its last four bytes); names in the
    /// reversible escaped form, so the result is display-safe.
    pub(crate) fn display(&self) -> String {
        match &self.anchor {
            Anchor::Root => self.below_anchor(),
            Anchor::Handle(fh) => {
                let b = fh.as_bytes();
                let tail = &b[b.len().saturating_sub(4)..];
                let mut s = format!("<fh:{}>", handle_to_hex(&NfsFh::new(tail.to_vec())));
                if !self.names.is_empty() {
                    s.push_str(&self.below_anchor());
                }
                s
            }
        }
    }

    /// The escaped names as `/a/b` (`/` for none), whatever the anchor.
    pub(crate) fn below_anchor(&self) -> String {
        let mut s = String::new();
        for n in &self.names {
            s.push('/');
            s.push_str(&escape_bytes(n));
        }
        if s.is_empty() {
            s.push('/');
        }
        s
    }

    /// The absolute path a walk and its findings use. Below a v3 handle the path above it is
    /// unknown, so a pseudo component `<fh:HEX>` stands for it, still under the export the
    /// connections are keyed by.
    pub(crate) fn walk_path(&self, export: &ServerPath) -> ServerPath {
        let base = match &self.anchor {
            Anchor::Root => export.clone(),
            Anchor::Handle(fh) => {
                let mut s = String::from("<fh:");
                let _ = write!(s, "{}>", handle_to_hex(fh));
                export.join(s.as_bytes())
            }
        };
        self.names.iter().fold(base, |p, n| p.join(n))
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Node {
    pub fh: NfsFh,
    pub attrs: NfsAttrs,
    pub path: ShellPath,
}

/// The current directory and every directory above it, down from its anchor.
#[derive(Clone, Debug)]
pub(crate) struct Cwd {
    frames: Vec<Node>,
}

impl Cwd {
    pub(crate) fn root(n: Node) -> Self {
        Self { frames: vec![n] }
    }

    pub(crate) fn from_frames(frames: Vec<Node>) -> Self {
        debug_assert!(!frames.is_empty());
        Self { frames }
    }

    pub(crate) fn node(&self) -> &Node {
        self.frames
            .last()
            .expect("a cwd always has its anchor frame")
    }

    pub(crate) fn frames(&self) -> &[Node] {
        &self.frames
    }
}

/// A name a mutating command may create or remove: not empty, `.` or `..`, no `/` or NUL, at
/// most 255 bytes.
pub(crate) fn validate_leaf(name: &str) -> Result<(), ShellError> {
    let bad = |why| Err(ShellError::InvalidName(name.to_owned(), why));
    match name {
        "" => bad("empty"),
        "." | ".." => bad("not a name of its own"),
        _ if name.contains('/') => bad("contains '/'"),
        _ if name.contains('\0') => bad("contains NUL"),
        _ if name.len() > 255 => bad("longer than 255 bytes"),
        _ => Ok(()),
    }
}

/// Whether the last component is followed when it is a symbolic link; links before it always
/// are. A trailing `/` follows the last one too.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Follow {
    All,
    NotLast,
}

const MAX_SYMLINK_HOPS: u8 = 40;
/// Components processed per resolve, link expansions included: a hostile link target made of
/// thousands of real directory names cannot buy more LOOKUPs than this.
const MAX_RESOLVE_STEPS: u32 = 4096;
/// Longer READLINK answers are refused.
const MAX_LINK_TARGET: usize = 4096;

/// Every node from the start frame down to `arg`'s target; the last is the target.
pub(crate) async fn resolve(
    sh: &mut Session,
    cx: &Cx,
    arg: &str,
    follow: Follow,
) -> Result<Vec<Node>, ShellError> {
    if arg.is_empty() {
        return Err(ShellError::Usage("empty path".into()));
    }
    let follow = if arg.ends_with('/') {
        Follow::All
    } else {
        follow
    };
    match walk(sh, cx, arg, follow).await {
        Err(e) if !arg.starts_with('/') && e.nfs().is_some_and(|e| e.is_stale()) => {
            if !sh.revalidate_cwd(cx).await? {
                return Err(e);
            }
            walk(sh, cx, arg, follow).await.map_err(|e| {
                if e.nfs().is_some_and(|e| e.is_stale()) {
                    ShellError::Usage("cwd is stale — use cd /".into())
                } else {
                    e
                }
            })
        }
        r => r,
    }
}

fn components(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    path.split('/').filter(|c| !c.is_empty())
}

async fn walk(sh: &Session, cx: &Cx, arg: &str, follow: Follow) -> Result<Vec<Node>, ShellError> {
    let m = sh.mount()?;
    let frames = if arg.starts_with('/') {
        vec![m.root().clone()]
    } else {
        m.cwd().frames().to_vec()
    };
    walk_from(
        sh,
        cx,
        frames,
        components(arg).map(str::to_owned).collect(),
        follow,
    )
    .await
}

async fn walk_from(
    sh: &Session,
    cx: &Cx,
    mut frames: Vec<Node>,
    mut work: VecDeque<String>,
    follow: Follow,
) -> Result<Vec<Node>, ShellError> {
    let m = sh.mount()?;
    let mut steps = 0u32;
    let mut hops = 0u8;
    while let Some(comp) = work.pop_front() {
        steps += 1;
        if steps > MAX_RESOLVE_STEPS {
            return Err(ShellError::Loop(
                last(&frames).path.child(comp.as_bytes()).display(),
            ));
        }
        match comp.as_str() {
            "." => {}
            ".." if frames.len() > 1 => {
                frames.pop();
            }
            ".." => {
                if let Anchor::Handle(_) = frames[0].path.anchor {
                    let up = sh.lookup(cx, &frames, b"..").await?;
                    let path = ShellPath::anchored(up.fh.clone());
                    frames = vec![Node { path, ..up }];
                }
            }
            name => {
                validate_leaf(name)?;
                let dir = last(&frames);
                if !dir.attrs.is_dir() {
                    return Err(ShellError::NotDir(dir.path.display()));
                }
                let node = sh.lookup(cx, &frames, name.as_bytes()).await?;
                if !node.attrs.is_symlink() || (work.is_empty() && follow == Follow::NotLast) {
                    frames.push(node);
                    continue;
                }
                hops += 1;
                let shown = node.path.display();
                if hops > MAX_SYMLINK_HOPS {
                    return Err(ShellError::Loop(shown));
                }
                frames.push(node);
                let target = sh.readlink(cx, &frames).await?;
                frames.pop();
                if target.len() > MAX_LINK_TARGET {
                    return Err(ShellError::NameTooLong(shown));
                }
                let text = String::from_utf8(target).map_err(|e| {
                    ShellError::InvalidName(
                        escape_bytes(e.as_bytes()).into_owned(),
                        "symbolic link target is not UTF-8",
                    )
                })?;
                let rest = if text.starts_with('/') {
                    let inside = below_export(&m.export().to_bytes(), &text).ok_or_else(|| {
                        ShellError::OutsideExport {
                            path: shown.clone(),
                            target: escape(&text).into_owned(),
                        }
                    })?;
                    frames = vec![m.root().clone()];
                    inside
                } else {
                    &text
                };
                for c in components(rest).rev() {
                    work.push_front(c.to_owned());
                }
            }
        }
    }
    Ok(frames)
}

/// The part of an absolute link target below `export`, or `None` when it points elsewhere.
fn below_export<'t>(export: &[u8], target: &'t str) -> Option<&'t str> {
    let export = export.strip_suffix(b"/").unwrap_or(export);
    let rest = target.as_bytes().strip_prefix(export)?;
    (rest.is_empty() || rest.starts_with(b"/")).then(|| &target[export.len()..])
}

fn last(frames: &[Node]) -> &Node {
    frames.last().expect("frames are never empty")
}

/// The directory frames that would hold `arg` and its validated leaf name. The leaf is
/// checked before any RPC, so `rm .` or `mkdir a/..` never reach the server.
pub(crate) async fn resolve_parent(
    sh: &mut Session,
    cx: &Cx,
    arg: &str,
) -> Result<(Vec<Node>, String), ShellError> {
    let (dir, leaf) = match arg.rsplit_once('/') {
        Some((d, l)) => (Some(d), l),
        None => (None, arg),
    };
    validate_leaf(leaf)?;
    let frames = match dir {
        None => sh.mount()?.cwd().frames().to_vec(),
        Some("") => vec![sh.mount()?.root().clone()],
        Some(d) => resolve(sh, cx, d, Follow::All).await?,
    };
    let dir = last(&frames);
    if !dir.attrs.is_dir() {
        return Err(ShellError::NotDir(dir.path.display()));
    }
    Ok((frames, leaf.to_owned()))
}

/// Where `put` or `mv` places a file named `base`: inside `arg` when it ends with `/`, `.` or
/// `..` or names an existing directory (links followed), else at `arg` itself.
pub(crate) async fn resolve_target_dir_or_name(
    sh: &mut Session,
    cx: &Cx,
    arg: &str,
    base: &str,
) -> Result<(Vec<Node>, String), ShellError> {
    validate_leaf(base)?;
    if arg.ends_with('/') || matches!(arg.rsplit('/').next(), Some("." | "..")) {
        let frames = resolve(sh, cx, arg, Follow::All).await?;
        let dir = last(&frames);
        if !dir.attrs.is_dir() {
            return Err(ShellError::NotDir(dir.path.display()));
        }
        return Ok((frames, base.to_owned()));
    }
    let (dir, leaf) = resolve_parent(sh, cx, arg).await?;
    let work = VecDeque::from([leaf.clone()]);
    match walk_from(sh, cx, dir.clone(), work, Follow::All).await {
        Ok(frames) if last(&frames).attrs.is_dir() => Ok((frames, base.to_owned())),
        Ok(_) => Ok((dir, leaf)),
        Err(e) if e.nfs().is_some_and(NfsError::is_not_found) => Ok((dir, leaf)),
        Err(e) => Err(e),
    }
}
