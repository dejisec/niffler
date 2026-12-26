//! Tab completion driven by the command table: command words, flags, choice values, and
//! remote, local and export names from a [`CompletionEnv`]. Pure, so it is tested without a
//! terminal.

use rustyline::completion::Pair;

use crate::core::display::escape;
use crate::shell::lex::{self, Token, quote_arg};
use crate::shell::spec::{self, ArgKind, Spec};

/// rustyline counts the candidates it lists in a `u16`, and panics on more.
pub(crate) const MAX_CANDIDATES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RemoteName {
    pub name: String,
    pub is_dir: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum QueryKind {
    /// The directory part of the word as typed (`""` is the cwd, `sub/`, `/a/`).
    RemoteDir(String),
    /// The target's exports, in display form.
    Exports,
}

/// Where names come from; failures and timeouts are empty lists.
pub(crate) trait CompletionEnv {
    fn remote(&self, kind: QueryKind) -> Vec<RemoteName>;
    /// Entries of `dir` as typed, relative to the local directory.
    fn local(&self, dir: &str) -> Vec<RemoteName>;
}

/// Completes the word ending at `pos` of the last statement in `line`.
/// Returns the byte offset the replacements start at, and the candidates.
pub(crate) fn complete(line: &str, pos: usize, env: &dyn CompletionEnv) -> (usize, Vec<Pair>) {
    let none = (pos, Vec::new());
    if !line.is_char_boundary(pos) {
        return none;
    }
    let p = lex::partial(&line[..pos]);
    if p.in_comment {
        return none;
    }
    let (start, prefix, flag_like) = match &p.current {
        Some(t) => (t.span.start, t.text.as_str(), t.flag_eligible),
        None => (pos, "", false),
    };
    let Some(first) = p.done.first() else {
        let words = spec::words().filter(|w| w.starts_with(prefix));
        return (start, words.map(|w| pair(w, w.to_string())).collect());
    };
    let Some(spec) = spec::lookup(&first.text) else {
        return none;
    };
    let (kind, flags_done) = slot(spec, &p.done[1..]);
    if flag_like && !flags_done && kind.is_none_or(|k| !k.is_value) {
        let flags = spec.flags.iter().flat_map(|f| {
            let short = f.short.map(|c| format!("-{c}"));
            short
                .into_iter()
                .chain(std::iter::once(format!("--{}", f.long)))
        });
        let pairs = flags
            .filter(|f| f.starts_with(prefix))
            .map(|f| pair(&f, f.clone()))
            .collect();
        return (start, pairs);
    }
    let pairs = match kind.map(|k| k.kind) {
        Some(ArgKind::Choice(opts)) => words(opts.iter().copied(), prefix),
        Some(ArgKind::Command) => words(spec::words(), prefix),
        Some(ArgKind::RemotePath) => paths(env, prefix, false, true),
        Some(ArgKind::RemoteDir) => paths(env, prefix, true, true),
        Some(ArgKind::LocalPath) => paths(env, prefix, false, false),
        Some(ArgKind::LocalDir) => paths(env, prefix, true, false),
        Some(ArgKind::Export) => exports(env, prefix),
        _ => Vec::new(),
    };
    (start, capped(pairs))
}

/// Keeps the prefix all candidates share, since Tab inserts it: the last one kept is the one
/// that has the least in common with the first.
fn capped(mut pairs: Vec<Pair>) -> Vec<Pair> {
    let last = MAX_CANDIDATES - 1;
    let shared = |p: &Pair| {
        let first = pairs[0].replacement.bytes();
        first
            .zip(p.replacement.bytes())
            .take_while(|(a, b)| a == b)
            .count()
    };
    if let Some(odd) = (last..pairs.len()).min_by_key(|&i| shared(&pairs[i])) {
        pairs.swap(last, odd);
        pairs.truncate(MAX_CANDIDATES);
    }
    pairs
}

fn words<'a>(values: impl Iterator<Item = &'a str>, prefix: &str) -> Vec<Pair> {
    values
        .filter(|v| v.starts_with(prefix))
        .map(|v| pair(v, quote_arg(v).into_owned()))
        .collect()
}

/// Names in the directory part of `prefix` that extend its last component. The replacement
/// is the whole word, quoted, so an opening quote the operator typed is replaced too.
fn paths(env: &dyn CompletionEnv, prefix: &str, dirs_only: bool, remote: bool) -> Vec<Pair> {
    let (dir, leaf) = match prefix.rfind('/') {
        Some(i) => prefix.split_at(i + 1),
        None => ("", prefix),
    };
    let mut names = if remote {
        env.remote(QueryKind::RemoteDir(dir.to_owned()))
    } else {
        env.local(dir)
    };
    names.retain(|n| n.name.starts_with(leaf) && (n.is_dir || !dirs_only));
    names.sort_by(|a, b| a.name.cmp(&b.name));
    names
        .into_iter()
        .map(|n| {
            let quoted = quote_arg(&format!("{dir}{}", n.name)).into_owned();
            let shown = escape(&n.name);
            if n.is_dir {
                Pair {
                    display: format!("{shown}/"),
                    replacement: quoted + "/",
                }
            } else {
                pair(&shown, quoted)
            }
        })
        .collect()
}

/// Export paths are already in display form, and `mount` accepts that form.
fn exports(env: &dyn CompletionEnv, prefix: &str) -> Vec<Pair> {
    let mut names = env.remote(QueryKind::Exports);
    names.retain(|n| n.name.starts_with(prefix));
    names.sort_by(|a, b| a.name.cmp(&b.name));
    names
        .into_iter()
        .map(|n| pair(&n.name, quote_arg(&n.name).into_owned()))
        .collect()
}

fn pair(display: &str, replacement: String) -> Pair {
    Pair {
        display: display.to_string(),
        replacement: replacement + " ",
    }
}

#[derive(Clone, Copy)]
struct Slot {
    kind: ArgKind,
    /// The word is a flag's value rather than a positional argument.
    is_value: bool,
}

/// What the next word of `spec` would be after `done`, mirroring the parser's flag rules;
/// also whether `--` already ended the flags.
fn slot(spec: &Spec, done: &[Token]) -> (Option<Slot>, bool) {
    let mut positional = 0;
    let mut flags_done = false;
    let mut pending: Option<ArgKind> = None;
    for tok in done {
        if pending.take().is_some() {
            continue;
        }
        if flags_done || !tok.flag_eligible || tok.text == "-" {
            positional += 1;
        } else if tok.text == "--" && !tok.quoted {
            flags_done = true;
        } else if let Some(long) = tok.text.strip_prefix("--") {
            if !long.contains('=') {
                pending = spec.flag_by_long(long).and_then(|f| f.value);
            }
        } else {
            let shorts = &tok.text[1..];
            for (i, c) in shorts.char_indices() {
                if let Some(kind) = spec.flag_by_short(c).and_then(|f| f.value) {
                    if shorts[i + c.len_utf8()..].is_empty() {
                        pending = Some(kind);
                    }
                    break;
                }
            }
        }
    }
    let slot = match pending {
        Some(kind) => Some(Slot {
            kind,
            is_value: true,
        }),
        None => spec.args.get(positional).map(|a| Slot {
            kind: a.kind,
            is_value: false,
        }),
    };
    (slot, flags_done)
}
