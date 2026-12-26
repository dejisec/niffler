//! Target, mount, identity and version commands.

use crate::core::display::{escape, escape_bytes, sanitize};
use crate::discovery::{MAX_HARVESTED_CREDS, list_exports, rank_creds};
use crate::nfs::{AuthCreds, NfsVersion, NfsVersionPref};
use crate::shell::cmd::{Cx, frames, require_dir};
use crate::shell::error::ShellError;
use crate::shell::format::handle_to_hex;
use crate::shell::session::{Opened, Session, VersionSet};

pub(super) async fn open(sh: &mut Session, cx: &Cx, spec: &str) -> Result<(), ShellError> {
    match sh.open(cx, spec).await? {
        Opened::Already => cx.say("already open"),
        Opened::New { dropped } => {
            if let Some((export, label)) = dropped {
                cx.show(&format!("unmounted {export} from {}", escape(&label)));
            }
            if let Some(t) = sh.target() {
                cx.show(&format!("host {}", target_line(t)));
            }
        }
    }
    Ok(())
}

pub(super) async fn mount(sh: &mut Session, cx: &Cx, export: &str) -> Result<(), ShellError> {
    let m = sh.mount_export(cx, export).await?;
    let failed = m
        .v3_failed
        .map_or_else(String::new, |e| format!("; v3 failed: {e}"));
    cx.show(&format!(
        "mounted {} (NFS{}){}",
        m.export,
        m.version.as_str(),
        escape(&failed)
    ));
    Ok(())
}

pub(super) fn umount(sh: &mut Session, cx: &Cx) {
    match sh.umount() {
        Some(export) => cx.show(&format!("unmounted {export}")),
        None => cx.say("nothing mounted"),
    }
}

pub(super) async fn exports(sh: &mut Session, cx: &Cx) -> Result<(), ShellError> {
    let target = sh.target().ok_or(ShellError::NoHost)?.clone();
    let o = sh.factory().options();
    let limit = o.connect_timeout + 2 * o.rpc_timeout;
    let probe = sh.factory().probe();
    let listed = tokio::select! {
        biased;
        () = cx.cancel.cancelled() => return Err(ShellError::Cancelled),
        r = tokio::time::timeout(limit, list_exports(&*probe, &target)) => r,
    };
    let exports = listed
        .map_err(|_| ShellError::Timeout {
            op: "exports",
            secs: limit.as_secs(),
        })?
        .map_err(|source| ShellError::Nfs {
            op: "exports",
            path: target.label.to_string(),
            source,
            maybe_applied: false,
        })?;
    sh.remember_exports(exports.iter().map(|e| e.path.clone()).collect());
    if exports.is_empty() {
        cx.say("(no exports)");
    }
    for e in exports {
        cx.writable().await?;
        let hosts = if e.allowed_hosts.is_empty() {
            String::new()
        } else {
            format!("  [{}]", e.allowed_hosts.join(", "))
        };
        cx.show(&format!("{}{hosts}", e.path));
    }
    Ok(())
}

/// `value` is in display form.
fn row(cx: &Cx, key: &str, value: &str) {
    cx.show(&format!("{:<13}{value}", format!("{key}:")));
}

fn target_line(t: &crate::discovery::NfsHost) -> String {
    format!("{} ({})", escape(&t.label), escape(&t.addr))
}

pub(super) fn status(sh: &Session, cx: &Cx) {
    let target = sh.target().map_or_else(|| "(none)".to_owned(), target_line);
    row(cx, "host", &target);
    let m = sh.mounted();
    row(
        cx,
        "export",
        &m.map_or_else(|| "(none)".to_owned(), |m| m.export().to_string()),
    );
    row(cx, "version", &version_line(sh));
    let id = sh.identity();
    row(cx, "uid/gid", &creds_line(id));
    row(
        cx,
        "auto-cycle",
        &format!(
            "{} (max attempts {})",
            on_off(sh.auto_cycle()),
            sh.max_attempts()
        ),
    );
    row(cx, "harvested", &sh.harvested().len().to_string());
    row(
        cx,
        "cwd",
        &m.map_or_else(|| "(none)".to_owned(), |m| m.cwd().node().path.display()),
    );
    row(cx, "local", &escape(&sh.local_dir().display().to_string()));
    let o = sh.factory().options();
    row(
        cx,
        "proxy",
        &o.proxy.as_ref().map_or_else(
            || "none".to_owned(),
            |p| escape(&p.to_string()).into_owned(),
        ),
    );
    row(
        cx,
        "privileged",
        &format!(
            "{} (reserved source ports: {})",
            format!("{:?}", o.privileged_port).to_lowercase(),
            if sh.factory().uses_privileged_port() {
                "yes"
            } else {
                "no"
            }
        ),
    );
    if let Some(m) = m {
        let (open, idle) = m.connections();
        row(cx, "connections", &format!("{open} open, {idle} idle"));
    }
    row(
        cx,
        "recording",
        &sh.recording().unwrap_or_else(|| "not recording".to_owned()),
    );
}

const fn on_off(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

fn creds_line(c: &AuthCreds) -> String {
    let extra: Vec<String> = c
        .aux_gids
        .iter()
        .filter(|&&g| g != c.gid)
        .map(u32::to_string)
        .collect();
    if extra.is_empty() {
        format!("{}/{}", c.uid, c.gid)
    } else {
        format!("{}/{} (aux {})", c.uid, c.gid, extra.join(","))
    }
}

fn version_line(sh: &Session) -> String {
    let pref = sh.version_pref();
    match sh.mounted() {
        Some(m) if pref == NfsVersionPref::Auto => {
            format!("auto (mounted {})", m.version().as_str())
        }
        _ => pref.to_string(),
    }
}

pub(super) async fn version(
    sh: &mut Session,
    cx: &Cx,
    set: Option<NfsVersionPref>,
) -> Result<(), ShellError> {
    let Some(pref) = set else {
        cx.say(&format!("nfs version: {}", version_line(sh)));
        return Ok(());
    };
    match sh.set_version_pref(cx, pref).await? {
        VersionSet::Stored if sh.mounted().is_none() => {
            cx.say(&format!(
                "nfs version set to {pref} (used by the next mount)"
            ));
        }
        VersionSet::Stored => cx.say(&format!("nfs version set to {pref}")),
        VersionSet::Remounted { note } => {
            if let Some(m) = sh.mounted() {
                cx.show(&format!(
                    "remounted {} over NFS{}",
                    m.export(),
                    m.version().as_str()
                ));
            }
            if let Some(note) = note {
                cx.out.warn(&note);
            }
        }
    }
    Ok(())
}

pub(super) async fn set_ids(
    sh: &mut Session,
    cx: &Cx,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<(), ShellError> {
    let cur = sh.identity();
    let creds = AuthCreds::new(uid.unwrap_or(cur.uid), gid.unwrap_or(cur.gid));
    let warning = sh.set_identity(cx, creds).await?;
    match (uid, gid) {
        (Some(u), _) => cx.say(&format!("uid = {u}")),
        (_, Some(g)) => cx.say(&format!("gid = {g}")),
        _ => {}
    }
    if let Some(w) = warning {
        cx.out.warn(&w);
    }
    Ok(())
}

pub(super) fn uid_auto(sh: &mut Session, cx: &Cx, on: Option<bool>) {
    let on = on.unwrap_or(!sh.auto_cycle());
    sh.set_auto_cycle(on);
    cx.say(&format!(
        "uid auto-cycle: {} (max attempts {})",
        on_off(on),
        sh.max_attempts()
    ));
}

/// What the mode bits suggest `c` may do; the server decides (squashing, ACLs).
fn estimate(a: &crate::nfs::NfsAttrs, c: &AuthCreds) -> String {
    let shift = if c.uid == 0 {
        return "rwx (uid 0, unless squashed)".into();
    } else if a.uid == c.uid {
        6
    } else if a.gid == c.gid || c.aux_gids.contains(&a.gid) {
        3
    } else {
        0
    };
    let bits = (a.mode >> shift) & 7;
    let mut s = String::new();
    for (bit, ch) in [(4, 'r'), (2, 'w'), (1, 'x')] {
        s.push(if bits & bit != 0 { ch } else { '-' });
    }
    s
}

pub(super) async fn whoami(sh: &mut Session, cx: &Cx) -> Result<(), ShellError> {
    let c = sh.identity().clone();
    cx.say(&format!("uid={} gid={}", c.uid, c.gid));
    if c.aux_gids.iter().any(|&g| g != c.gid) {
        cx.say(&format!("aux gids: {:?}", c.aux_gids));
    }
    cx.say(&format!("auto-cycle: {}", on_off(sh.auto_cycle())));
    cx.say(&format!("harvested uids: {}", sh.harvested().len()));
    let Some(m) = sh.mounted() else {
        cx.say("not mounted");
        return Ok(());
    };
    let frames = m.cwd().frames().to_vec();
    match sh.getattr(cx, &frames).await {
        Ok(a) => cx.say(&format!(
            "cwd owner {}:{} mode {:04o}; estimated access {} (from mode bits)",
            a.uid,
            a.gid,
            a.mode,
            estimate(&a, &c)
        )),
        Err(ShellError::Cancelled) => return Err(ShellError::Cancelled),
        Err(e) => cx.show(&sanitize(&format!("cwd attrs unavailable: {e}"))),
    }
    Ok(())
}

pub(super) async fn harvest(
    sh: &mut Session,
    cx: &Cx,
    path: Option<&str>,
) -> Result<(), ShellError> {
    let frames = frames(sh, cx, path).await?;
    let dir = require_dir(&frames)?.attrs.clone();
    let listing = sh.list(cx, &frames).await?;
    let creds = rank_creds(
        Some((dir.uid, dir.gid)),
        &listing.entries,
        sh.identity(),
        MAX_HARVESTED_CREDS,
    );
    if creds.is_empty() {
        cx.say("no UIDs found in the directory");
        return Ok(());
    }
    let summary: Vec<String> = creds
        .iter()
        .map(|c| format!("{}:{}", c.uid, c.gid))
        .collect();
    sh.add_harvested(creds);
    cx.say(&format!(
        "harvested {} uid(s): {}",
        summary.len(),
        summary.join(", ")
    ));
    cx.say(&format!("total known: {}", sh.harvested().len()));
    Ok(())
}

pub(super) async fn handle(sh: &mut Session, cx: &Cx, arg: Option<&str>) -> Result<(), ShellError> {
    let Some(arg) = arg else {
        let m = sh.mount()?;
        let node = m.cwd().node();
        match m.version() {
            NfsVersion::V3 => cx.say(&handle_to_hex(&node.fh)),
            NfsVersion::V4 => cx.show(&format!(
                "handle (v4 path): {}",
                escape_bytes(node.fh.as_bytes())
            )),
        }
        return Ok(());
    };
    sh.set_handle(cx, arg).await?;
    cx.show(&format!(
        "cwd handle set ({})",
        sh.mount()?.cwd().node().path.display()
    ));
    Ok(())
}

#[cfg(test)]
mod tests;
