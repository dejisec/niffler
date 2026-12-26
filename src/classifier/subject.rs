//! What rules are matched against: files, directories, and the backup-name views of a file.

use std::borrow::Cow;

use crate::core::FileStat;

/// `path` is the absolute server (or local) path.
#[derive(Debug, Clone, Copy)]
pub struct FileSubject<'a> {
    path: &'a str,
    name: &'a str,
    size: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    regular: bool,
}

impl<'a> FileSubject<'a> {
    #[must_use]
    pub fn new(path: &'a str, meta: &FileStat) -> Self {
        Self {
            path,
            name: last_component(path),
            size: meta.size,
            uid: meta.uid,
            gid: meta.gid,
            mode: meta.mode,
            regular: true,
        }
    }

    /// Marks a symlink or other non-regular entry: its permission bits are not the file's, so
    /// `FileMode` rules never match it.
    #[must_use]
    pub const fn non_regular(mut self) -> Self {
        self.regular = false;
        self
    }

    #[must_use]
    pub const fn path(&self) -> &'a str {
        self.path
    }

    #[must_use]
    pub const fn name(&self) -> &'a str {
        self.name
    }

    /// `Path::extension` semantics: `.env` → "", `a.tar.gz` → "gz", `x.` → "".
    #[must_use]
    pub fn extension(&self) -> &'a str {
        extension(self.name)
    }

    #[must_use]
    pub const fn size(&self) -> u64 {
        self.size
    }

    #[must_use]
    pub const fn uid(&self) -> u32 {
        self.uid
    }

    #[must_use]
    pub const fn gid(&self) -> u32 {
        self.gid
    }

    /// Permission bits (`& 0o7777`).
    #[must_use]
    pub const fn mode(&self) -> u32 {
        self.mode
    }

    #[must_use]
    pub const fn is_regular(&self) -> bool {
        self.regular
    }

    pub(crate) fn is_swap_name(&self) -> bool {
        swap_base(self.name).is_some()
    }

    /// The primary view, then up to [`MAX_BACKUP_STRIPS`] views with one more backup suffix
    /// stripped each.
    pub(crate) fn views(&self) -> Vec<NameView<'a>> {
        let dir = &self.path[..self.path.len() - self.name.len()];
        let mut views = vec![NameView::new(
            Cow::Borrowed(self.name),
            Cow::Borrowed(self.path),
        )];
        let mut name = self.name;
        for _ in 0..MAX_BACKUP_STRIPS {
            let Some(stripped) = strip_backup(name) else {
                break;
            };
            let path = match stripped {
                Stripped::Suffix(rest) => {
                    name = rest;
                    Cow::Borrowed(&self.path[..dir.len() + rest.len()])
                }
                Stripped::Swap(base) => {
                    name = base;
                    Cow::Owned(format!("{dir}{base}"))
                }
            };
            views.push(NameView::new(Cow::Borrowed(name), path));
        }
        views
    }
}

/// An absolute, `/`-prefixed path.
#[derive(Debug, Clone, Copy)]
pub struct DirSubject<'a> {
    path: &'a str,
    name: &'a str,
}

impl<'a> DirSubject<'a> {
    /// The name is the last component (`""` for `/`).
    #[must_use]
    pub fn new(path: &'a str) -> Self {
        Self {
            path,
            name: last_component(path.trim_end_matches('/')),
        }
    }

    #[must_use]
    pub const fn path(&self) -> &'a str {
        self.path
    }

    #[must_use]
    pub const fn name(&self) -> &'a str {
        self.name
    }
}

/// One name of a file (the real one or a backup-stripped one) with its lowercased forms.
#[derive(Debug)]
pub(crate) struct NameView<'a> {
    pub name: Cow<'a, str>,
    pub path: Cow<'a, str>,
    pub name_lc: String,
    pub path_lc: String,
}

impl<'a> NameView<'a> {
    fn new(name: Cow<'a, str>, path: Cow<'a, str>) -> Self {
        Self {
            name_lc: name.to_lowercase(),
            path_lc: path.to_lowercase(),
            name,
            path,
        }
    }

    pub(crate) fn extension(&self) -> &str {
        extension(&self.name)
    }

    pub(crate) fn extension_lc(&self) -> &str {
        extension(&self.name_lc)
    }
}

pub(crate) const MAX_BACKUP_STRIPS: usize = 3;

const BACKUP_SUFFIXES: &[&str] = &[
    "~",
    ".bak",
    ".old",
    ".orig",
    ".save",
    ".sav",
    ".backup",
    ".bkp",
    ".bck",
    ".dpkg-old",
    ".dpkg-dist",
    ".dpkg-new",
    ".dpkg-bak",
    ".rpmsave",
    ".rpmnew",
    ".rpmorig",
    ".ucf-old",
    ".ucf-dist",
];

enum Stripped<'a> {
    /// A suffix of the name was removed.
    Suffix(&'a str),
    /// `.<base>.sw[a-p]` became `<base>`.
    Swap(&'a str),
}

fn strip_backup(name: &str) -> Option<Stripped<'_>> {
    let keep = |rest: &str| !rest.is_empty() && rest != ".";
    for suffix in BACKUP_SUFFIXES {
        if let Some(cut) = name.len().checked_sub(suffix.len())
            && name.as_bytes()[cut..].eq_ignore_ascii_case(suffix.as_bytes())
            && keep(&name[..cut])
        {
            return Some(Stripped::Suffix(&name[..cut]));
        }
    }
    if let Some((rest, digits)) = name.rsplit_once('.')
        && (1..=3).contains(&digits.len())
        && digits.bytes().all(|b| b.is_ascii_digit())
        && keep(rest)
    {
        return Some(Stripped::Suffix(rest));
    }
    swap_base(name).map(Stripped::Swap)
}

fn swap_base(name: &str) -> Option<&str> {
    let rest = name.strip_prefix('.')?;
    let cut = rest.len().checked_sub(4)?;
    let (base, ext) = (rest.get(..cut)?, rest.get(cut..)?.as_bytes());
    let swap = ext[..3].eq_ignore_ascii_case(b".sw") && matches!(ext[3] | 0x20, b'a'..=b'p');
    (swap && !base.is_empty()).then_some(base)
}

fn last_component(path: &str) -> &str {
    path.rsplit_once('/').map_or(path, |(_, name)| name)
}

fn extension(name: &str) -> &str {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => ext,
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const META: FileStat = FileStat {
        size: 7,
        mode: 0o644,
        uid: 1000,
        gid: 100,
        mtime: None,
    };

    #[test]
    fn backup_names_are_also_seen_as_the_original() {
        let cases: [(&str, &[&str]); 16] = [
            ("/etc/passwd", &[]),
            ("/etc/config.php.BAK", &["/etc/config.php"]),
            ("/etc/shadow.1", &["/etc/shadow"]),
            ("/l/a.so.1.1", &["/l/a.so.1", "/l/a.so"]),
            ("/w/.wp-config.php.swp", &["/w/wp-config.php"]),
            ("/w/.a.php.swo.old", &["/w/.a.php.swo", "/w/a.php"]),
            ("/etc/x.dpkg-old", &["/etc/x"]),
            ("/h/foo~", &["/h/foo"]),
            ("/h/.env.backup", &["/h/.env"]),
            (
                "/a.bak.bak.bak.bak",
                &["/a.bak.bak.bak", "/a.bak.bak", "/a.bak"],
            ),
            ("/h/.bak", &[]),
            ("/h/~", &[]),
            ("/h/.~", &[]),
            ("/h/notes.1234", &[]),
            ("/h/notes.swp", &[]),
            ("/h/.a.swq", &[]),
        ];
        for (path, originals) in cases {
            let views = FileSubject::new(path, &META).views();
            let got: Vec<&str> = views.iter().map(|v| &*v.path).collect();
            assert_eq!(got, [&[path], originals].concat(), "{path}");
            for v in &views {
                assert_eq!(v.name, last_component(&v.path), "{path}");
            }
        }
    }

    #[test]
    fn a_leading_dot_does_not_start_an_extension() {
        for (path, want) in [
            ("/d/.env", ""),
            ("/d/a.tar.gz", "gz"),
            ("/d/Config.PHP", "PHP"),
            ("/d.x/README", ""),
            ("/d/x.", ""),
        ] {
            assert_eq!(FileSubject::new(path, &META).extension(), want, "{path}");
        }
        for (path, want) in [("/", ""), ("/home/u/.ssh", ".ssh"), ("/home/u/", "u")] {
            assert_eq!(DirSubject::new(path).name(), want, "{path}");
        }
    }
}
