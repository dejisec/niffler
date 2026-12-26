use std::num::NonZeroU64;
use std::str::FromStr;

use crate::core::display::escape;
use crate::core::size::parse_size;
use crate::nfs::{NfsVersionPref, NodeKind};
pub(crate) use crate::shell::error::ParseError;
use crate::shell::lex::{Stmt, Token};
use crate::shell::spec::{self, ArgKind, Matched, Spec};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    Open {
        host: String,
    },
    Mount {
        export: String,
    },
    Umount,
    Exports,
    Df {
        path: Option<String>,
    },
    Status,
    Version {
        set: Option<NfsVersionPref>,
    },
    Uid {
        uid: u32,
    },
    Gid {
        gid: u32,
    },
    UidAuto {
        on: Option<bool>,
    },
    Whoami,
    Harvest {
        path: Option<String>,
    },
    SquashTest {
        path: Option<String>,
        no_write: bool,
    },
    Pwd,
    Cd {
        path: Option<String>,
    },
    Ls {
        path: Option<String>,
        long: bool,
        human: bool,
    },
    Stat {
        path: String,
    },
    Readlink {
        path: String,
    },
    Handle {
        arg: Option<String>,
    },
    Lcd {
        dir: Option<String>,
    },
    Lpwd,
    Cat {
        path: String,
        raw: bool,
        max: Option<u64>,
    },
    Get {
        remote: String,
        local: Option<String>,
        force: bool,
    },
    Put {
        local: String,
        remote: Option<String>,
        force: bool,
    },
    Rm {
        path: String,
    },
    Mkdir {
        path: String,
    },
    Rmdir {
        path: String,
    },
    Chmod {
        mode: u32,
        path: String,
    },
    Chown {
        uid: Option<u32>,
        gid: Option<u32>,
        path: String,
    },
    Mv {
        from: String,
        to: String,
        force: bool,
    },
    Ln {
        target: String,
        link: String,
    },
    Symlink {
        target: String,
        link: String,
    },
    Mknod {
        name: String,
        kind: NodeKind,
        spec: Option<(u32, u32)>,
    },
    Scan {
        path: Option<String>,
        record: bool,
        verbose: bool,
        limits: WalkOverrides,
    },
    Find {
        pattern: String,
        path: Option<String>,
        full_path: bool,
        kind: Option<EntryKind>,
        limits: WalkOverrides,
    },
    Snaffle {
        path: String,
    },
    Help {
        topic: Option<String>,
    },
    Quit,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WalkOverrides {
    pub max_depth: Option<usize>,
    pub max_files: Option<NonZeroU64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryKind {
    File,
    Dir,
    Link,
}

pub(crate) fn parse(stmt: &Stmt) -> Result<Command, ParseError> {
    let Some((first, rest)) = stmt.tokens.split_first() else {
        return Err(ParseError("empty statement".into()));
    };
    let spec = spec::lookup(&first.text).ok_or_else(|| spec::unknown_command(&first.text))?;
    let usage = |msg: String| ParseError(format!("{msg}; usage: {}", spec.usage));
    let mut m = Matched::default();
    let mut flags_done = false;
    let mut it = rest.iter();
    while let Some(tok) = it.next() {
        if flags_done || !tok.flag_eligible || tok.text == "-" {
            let kind = spec.args.get(m.pos.len()).map(|a| a.kind);
            m.pos.push_back(positional(tok, kind));
            continue;
        }
        if tok.text == "--" && !tok.quoted {
            flags_done = true;
            continue;
        }
        if let Some(long) = tok.text.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let Some(flag) = spec.flag_by_long(name) else {
                if name == "help" {
                    return Ok(help_for(spec));
                }
                return Err(unknown_flag(spec, &tok.text));
            };
            let value = match (flag.value, inline) {
                (None, None) => None,
                (None, Some(_)) => return Err(usage(format!("--{name} takes no value"))),
                (Some(_), Some(v)) => Some(v),
                (Some(_), None) => Some(
                    it.next()
                        .map(|t| t.text.clone())
                        .ok_or_else(|| usage(format!("--{name} needs a value")))?,
                ),
            };
            m.flags.push((flag, value));
            continue;
        }
        if tok.text == "-h" && spec.flag_by_short('h').is_none() {
            return Ok(help_for(spec));
        }
        let shorts = &tok.text[1..];
        for (i, c) in shorts.char_indices() {
            let flag = spec
                .flag_by_short(c)
                .ok_or_else(|| unknown_flag(spec, &format!("-{c}")))?;
            if flag.value.is_none() {
                m.flags.push((flag, None));
                continue;
            }
            let attached = &shorts[i + c.len_utf8()..];
            let value = if attached.is_empty() {
                it.next()
                    .map(|t| t.text.clone())
                    .ok_or_else(|| usage(format!("-{c} needs a value")))?
            } else {
                attached.to_string()
            };
            m.flags.push((flag, Some(value)));
            break;
        }
    }
    if let Some(missing) = spec.args.iter().filter(|a| a.required).nth(m.pos.len()) {
        return Err(usage(format!("missing <{}>", missing.name)));
    }
    if m.pos.len() > spec.args.len() {
        return Err(usage("too many arguments".into()));
    }
    (spec.build)(&mut m).map_err(|e| usage(e.0))
}

/// A quoted `~x` names a local file of that name; `~` and `~/x` mean HOME, quoted or not,
/// because completion quotes them.
fn positional(tok: &Token, kind: Option<ArgKind>) -> String {
    let local = matches!(kind, Some(ArgKind::LocalPath | ArgKind::LocalDir));
    match tok.text.strip_prefix('~') {
        Some(rest) if tok.quoted && local && !rest.is_empty() && !rest.starts_with('/') => {
            format!("./{}", tok.text)
        }
        _ => tok.text.clone(),
    }
}

/// `<command> --help` runs nothing, whatever else is on the line.
fn help_for(spec: &Spec) -> Command {
    Command::Help {
        topic: Some(spec.name.to_owned()),
    }
}

fn unknown_flag(spec: &Spec, flag: &str) -> ParseError {
    ParseError(format!(
        "unknown flag {flag} for {}; usage: {}",
        spec.name, spec.usage
    ))
}

fn invalid(msg: impl Into<String>) -> ParseError {
    ParseError(msg.into())
}

fn number<T: FromStr>(s: &str, what: &str) -> Result<T, ParseError> {
    if s.starts_with(['+', '-']) {
        return Err(invalid(format!("{what} must be a plain number, got {s}")));
    }
    s.parse()
        .map_err(|_| invalid(format!("{what} must be a number, got {s}")))
}

/// 1–4 octal digits after an optional leading `0`, so at most `0o7777`.
fn octal_mode(s: &str) -> Result<u32, ParseError> {
    let digits = if s.len() > 1 {
        s.strip_prefix('0').unwrap_or(s)
    } else {
        s
    };
    if digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|b| (b'0'..=b'7').contains(&b))
    {
        return Err(invalid(format!(
            "mode must be 1-4 octal digits (at most 7777), got {s}"
        )));
    }
    u32::from_str_radix(digits, 8).map_err(|_| invalid(format!("bad mode {s}")))
}

/// `uid`, `uid:gid`, `:gid` or `uid:`.
fn owner(s: &str) -> Result<(Option<u32>, Option<u32>), ParseError> {
    let (u, g) = match s.split_once(':') {
        Some((u, g)) => (u, Some(g)),
        None => (s, None),
    };
    let uid = (!u.is_empty()).then(|| number(u, "uid")).transpose()?;
    let gid = g
        .filter(|g| !g.is_empty())
        .map(|g| number(g, "gid"))
        .transpose()?;
    if uid.is_none() && gid.is_none() {
        return Err(invalid("owner needs a uid, a gid or both"));
    }
    Ok((uid, gid))
}

fn bytes(s: &str) -> Result<u64, ParseError> {
    parse_size(s).map_err(invalid)
}

fn walk_overrides(m: &Matched) -> Result<WalkOverrides, ParseError> {
    let max_depth = m
        .value("max-depth")
        .map(|v| number::<usize>(v, "--max-depth"))
        .transpose()?;
    let max_files = m
        .value("max-files")
        .map(|v| {
            NonZeroU64::new(number(v, "--max-files")?)
                .ok_or_else(|| invalid("--max-files must be at least 1"))
        })
        .transpose()?;
    Ok(WalkOverrides {
        max_depth,
        max_files,
    })
}

/// The `Spec::build` functions.
pub(crate) mod build {
    use super::*;

    type Built = Result<Command, ParseError>;

    pub(crate) fn open(m: &mut Matched) -> Built {
        Ok(Command::Open { host: m.required() })
    }

    pub(crate) fn mount(m: &mut Matched) -> Built {
        Ok(Command::Mount {
            export: m.required(),
        })
    }

    pub(crate) fn df(m: &mut Matched) -> Built {
        Ok(Command::Df { path: m.next() })
    }

    pub(crate) fn version(m: &mut Matched) -> Built {
        let set = match m.next().as_deref() {
            None => None,
            Some("auto") => Some(NfsVersionPref::Auto),
            Some("3") => Some(NfsVersionPref::V3),
            Some("4") => Some(NfsVersionPref::V4),
            Some(other) => {
                return Err(invalid(format!(
                    "version must be auto, 3 or 4, got {other}"
                )));
            }
        };
        Ok(Command::Version { set })
    }

    pub(crate) fn uid(m: &mut Matched) -> Built {
        let first = m.required();
        let second = m.next();
        if first == "auto" {
            let on = match second.as_deref() {
                None => None,
                Some("on") => Some(true),
                Some("off") => Some(false),
                Some(other) => return Err(invalid(format!("expected on or off, got {other}"))),
            };
            return Ok(Command::UidAuto { on });
        }
        if second.is_some() {
            return Err(invalid("too many arguments"));
        }
        Ok(Command::Uid {
            uid: number(&first, "uid")?,
        })
    }

    pub(crate) fn gid(m: &mut Matched) -> Built {
        Ok(Command::Gid {
            gid: number(&m.required(), "gid")?,
        })
    }

    pub(crate) fn harvest(m: &mut Matched) -> Built {
        Ok(Command::Harvest { path: m.next() })
    }

    pub(crate) fn squash_test(m: &mut Matched) -> Built {
        Ok(Command::SquashTest {
            path: m.next(),
            no_write: m.flag("no-write"),
        })
    }

    pub(crate) fn cd(m: &mut Matched) -> Built {
        Ok(Command::Cd { path: m.next() })
    }

    pub(crate) fn ls(m: &mut Matched) -> Built {
        Ok(Command::Ls {
            path: m.next(),
            long: m.flag("long"),
            human: m.flag("human"),
        })
    }

    pub(crate) fn stat(m: &mut Matched) -> Built {
        Ok(Command::Stat { path: m.required() })
    }

    pub(crate) fn readlink(m: &mut Matched) -> Built {
        Ok(Command::Readlink { path: m.required() })
    }

    pub(crate) fn handle(m: &mut Matched) -> Built {
        Ok(Command::Handle { arg: m.next() })
    }

    pub(crate) fn lcd(m: &mut Matched) -> Built {
        Ok(Command::Lcd { dir: m.next() })
    }

    pub(crate) fn cat(m: &mut Matched) -> Built {
        Ok(Command::Cat {
            path: m.required(),
            raw: m.flag("raw"),
            max: m.value("max").map(bytes).transpose()?,
        })
    }

    pub(crate) fn get(m: &mut Matched) -> Built {
        Ok(Command::Get {
            remote: m.required(),
            local: m.next(),
            force: m.flag("force"),
        })
    }

    pub(crate) fn put(m: &mut Matched) -> Built {
        Ok(Command::Put {
            local: m.required(),
            remote: m.next(),
            force: m.flag("force"),
        })
    }

    pub(crate) fn rm(m: &mut Matched) -> Built {
        Ok(Command::Rm { path: m.required() })
    }

    pub(crate) fn mkdir(m: &mut Matched) -> Built {
        Ok(Command::Mkdir { path: m.required() })
    }

    pub(crate) fn rmdir(m: &mut Matched) -> Built {
        Ok(Command::Rmdir { path: m.required() })
    }

    pub(crate) fn chmod(m: &mut Matched) -> Built {
        let mode = octal_mode(&m.required())?;
        Ok(Command::Chmod {
            mode,
            path: m.required(),
        })
    }

    pub(crate) fn chown(m: &mut Matched) -> Built {
        let (uid, gid) = owner(&m.required())?;
        Ok(Command::Chown {
            uid,
            gid,
            path: m.required(),
        })
    }

    pub(crate) fn mv(m: &mut Matched) -> Built {
        Ok(Command::Mv {
            from: m.required(),
            to: m.required(),
            force: m.flag("force"),
        })
    }

    pub(crate) fn ln(m: &mut Matched) -> Built {
        Ok(Command::Ln {
            target: m.required(),
            link: m.required(),
        })
    }

    pub(crate) fn symlink(m: &mut Matched) -> Built {
        Ok(Command::Symlink {
            target: m.required(),
            link: m.required(),
        })
    }

    pub(crate) fn mknod(m: &mut Matched) -> Built {
        let name = m.required();
        let kind = m.required();
        let major = m.next();
        let minor = m.next();
        let device = |kind| -> Built {
            let (Some(major), Some(minor)) = (&major, &minor) else {
                return Err(invalid("b and c need <maj> <min>"));
            };
            Ok(Command::Mknod {
                name: name.clone(),
                kind,
                spec: Some((number(major, "major")?, number(minor, "minor")?)),
            })
        };
        let plain = |kind| -> Built {
            if major.is_some() {
                return Err(invalid("p and s take no device numbers"));
            }
            Ok(Command::Mknod {
                name: name.clone(),
                kind,
                spec: None,
            })
        };
        match kind.as_str() {
            "b" => device(NodeKind::Block),
            "c" => device(NodeKind::Char),
            "p" => plain(NodeKind::Fifo),
            "s" => plain(NodeKind::Socket),
            other => Err(invalid(format!("type must be b, c, p or s, got {other}"))),
        }
    }

    pub(crate) fn scan(m: &mut Matched) -> Built {
        Ok(Command::Scan {
            path: m.next(),
            record: m.flag("record"),
            verbose: m.flag("verbose"),
            limits: walk_overrides(m)?,
        })
    }

    pub(crate) fn find(m: &mut Matched) -> Built {
        let kind = match m.value("type") {
            None => None,
            Some("f") => Some(EntryKind::File),
            Some("d") => Some(EntryKind::Dir),
            Some("l") => Some(EntryKind::Link),
            Some(other) => return Err(invalid(format!("-t must be f, d or l, got {other}"))),
        };
        let pattern = m.required();
        regex::Regex::new(&pattern).map_err(|e| invalid(format!("invalid regex: {e}")))?;
        Ok(Command::Find {
            pattern,
            path: m.next(),
            full_path: m.flag("full-path"),
            kind,
            limits: walk_overrides(m)?,
        })
    }

    pub(crate) fn snaffle(m: &mut Matched) -> Built {
        Ok(Command::Snaffle { path: m.required() })
    }

    pub(crate) fn help(m: &mut Matched) -> Built {
        let topic = m.next();
        if let Some(t) = &topic
            && spec::lookup(t).is_none()
        {
            let hint =
                spec::closest(t).map_or_else(String::new, |c| format!(" (did you mean {c}?)"));
            return Err(ParseError(format!("no such command: {}{hint}", escape(t))));
        }
        Ok(Command::Help { topic })
    }
}
