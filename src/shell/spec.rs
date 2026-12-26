//! The single command table: parsing, help and completion all read it.

use std::collections::VecDeque;

use crate::core::display::escape;
use crate::shell::command::{Command, ParseError, build};
use crate::shell::out::Style;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Category {
    Connection,
    Identity,
    Navigation,
    Transfer,
    Modify,
    Classify,
    Shell,
}

impl Category {
    const ALL: [Self; 7] = [
        Self::Connection,
        Self::Identity,
        Self::Navigation,
        Self::Transfer,
        Self::Modify,
        Self::Classify,
        Self::Shell,
    ];

    const fn title(self) -> &'static str {
        match self {
            Self::Connection => "Connection",
            Self::Identity => "Identity",
            Self::Navigation => "Browse",
            Self::Transfer => "Transfer",
            Self::Modify => "Modify",
            Self::Classify => "Scan and search",
            Self::Shell => "Shell",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArgKind {
    RemotePath,
    RemoteDir,
    LocalPath,
    LocalDir,
    Export,
    Host,
    Uint,
    Octal,
    Owner,
    Regex,
    Handle,
    Bytes,
    Choice(&'static [&'static str]),
    /// A command name or alias.
    Command,
}

#[derive(Debug)]
pub(crate) struct FlagSpec {
    pub short: Option<char>,
    pub long: &'static str,
    pub value: Option<ArgKind>,
    pub value_name: &'static str,
    pub help: &'static str,
}

#[derive(Debug)]
pub(crate) struct ArgSpec {
    pub name: &'static str,
    pub kind: ArgKind,
    pub required: bool,
}

pub(crate) struct Spec {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub category: Category,
    pub usage: &'static str,
    pub summary: &'static str,
    pub flags: &'static [FlagSpec],
    pub args: &'static [ArgSpec],
    /// Shown below the usage line of `help <command>`.
    pub notes: &'static [&'static str],
    pub build: fn(&mut Matched) -> Result<Command, ParseError>,
    /// Each must parse; the consistency tests check it.
    pub examples: &'static [&'static str],
}

impl Spec {
    pub(crate) fn flag_by_long(&self, long: &str) -> Option<&'static FlagSpec> {
        self.flags.iter().find(|f| f.long == long)
    }

    pub(crate) fn flag_by_short(&self, short: char) -> Option<&'static FlagSpec> {
        self.flags.iter().find(|f| f.short == Some(short))
    }
}

impl std::fmt::Debug for Spec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Spec").field("name", &self.name).finish()
    }
}

#[derive(Debug, Default)]
pub(crate) struct Matched {
    pub(crate) flags: Vec<(&'static FlagSpec, Option<String>)>,
    pub(crate) pos: VecDeque<String>,
}

impl Matched {
    pub(crate) fn flag(&self, long: &str) -> bool {
        self.flags.iter().any(|(f, _)| f.long == long)
    }

    /// The last value given for a value-taking flag.
    pub(crate) fn value(&self, long: &str) -> Option<&str> {
        self.flags
            .iter()
            .rev()
            .find(|(f, _)| f.long == long)
            .and_then(|(_, v)| v.as_deref())
    }

    pub(crate) fn next(&mut self) -> Option<String> {
        self.pos.pop_front()
    }

    /// For a positional the spec marks required (checked by the parser).
    pub(crate) fn required(&mut self) -> String {
        self.next().unwrap_or_default()
    }
}

const fn arg(name: &'static str, kind: ArgKind) -> ArgSpec {
    ArgSpec {
        name,
        kind,
        required: true,
    }
}

const fn opt(name: &'static str, kind: ArgKind) -> ArgSpec {
    ArgSpec {
        name,
        kind,
        required: false,
    }
}

const fn switch(short: char, long: &'static str, help: &'static str) -> FlagSpec {
    FlagSpec {
        short: Some(short),
        long,
        value: None,
        value_name: "",
        help,
    }
}

const MAX_DEPTH: FlagSpec = FlagSpec {
    short: None,
    long: "max-depth",
    value: Some(ArgKind::Uint),
    value_name: "N",
    help: "go at most N directory levels below the start",
};

const MAX_FILES: FlagSpec = FlagSpec {
    short: None,
    long: "max-files",
    value: Some(ArgKind::Uint),
    value_name: "N",
    help: "stop after N files (at least 1)",
};

const WALKED_FILES: FlagSpec = FlagSpec {
    help: "stop after looking at N files, not after N matches",
    ..MAX_FILES
};

pub(crate) const VERSIONS: &[&str] = &["auto", "3", "4"];
pub(crate) const ON_OFF: &[&str] = &["on", "off"];
pub(crate) const NODE_TYPES: &[&str] = &["b", "c", "p", "s"];
pub(crate) const ENTRY_TYPES: &[&str] = &["f", "d", "l"];

pub(crate) static COMMANDS: &[Spec] = &[
    Spec {
        name: "open",
        aliases: &["host"],
        category: Category::Connection,
        usage: "open <host>",
        summary: "choose the server",
        flags: &[],
        args: &[arg("host", ArgKind::Host)],
        build: build::open,
        notes: &[],
        examples: &["open 10.0.0.5", "host nas.example"],
    },
    Spec {
        name: "mount",
        aliases: &[],
        category: Category::Connection,
        usage: "mount <export>",
        summary: "mount an export of the server",
        flags: &[],
        args: &[arg("export", ArgKind::Export)],
        build: build::mount,
        notes: &["The command exports lists them, and Tab completes their names."],
        examples: &["mount /srv/share", "mount '/srv/My Share'"],
    },
    Spec {
        name: "umount",
        aliases: &[],
        category: Category::Connection,
        usage: "umount",
        summary: "unmount the current export",
        flags: &[],
        args: &[],
        build: |_| Ok(Command::Umount),
        notes: &[],
        examples: &["umount"],
    },
    Spec {
        name: "exports",
        aliases: &[],
        category: Category::Connection,
        usage: "exports",
        summary: "list the exports of the server",
        flags: &[],
        args: &[],
        build: |_| Ok(Command::Exports),
        notes: &[],
        examples: &["exports"],
    },
    Spec {
        name: "df",
        aliases: &[],
        category: Category::Connection,
        usage: "df [path]",
        summary: "show how full the filesystem is",
        flags: &[],
        args: &[opt("path", ArgKind::RemotePath)],
        build: build::df,
        notes: &[],
        examples: &["df", "df sub"],
    },
    Spec {
        name: "status",
        aliases: &[],
        category: Category::Connection,
        usage: "status",
        summary: "show the session state",
        flags: &[],
        args: &[],
        build: |_| Ok(Command::Status),
        notes: &[],
        examples: &["status"],
    },
    Spec {
        name: "version",
        aliases: &[],
        category: Category::Connection,
        usage: "version [auto|3|4]",
        summary: "show or set the NFS version",
        flags: &[],
        args: &[opt("auto|3|4", ArgKind::Choice(VERSIONS))],
        build: build::version,
        notes: &[
            "3 or 4 remounts the export if it is mounted over the other version.",
            "auto applies to the next mount.",
        ],
        examples: &["version", "version 4", "version auto"],
    },
    Spec {
        name: "uid",
        aliases: &[],
        category: Category::Identity,
        usage: "uid <n> | uid auto [on|off]",
        summary: "set the uid, or switch uid auto",
        flags: &[],
        args: &[
            arg("n|auto", ArgKind::Choice(&["auto"])),
            opt("on|off", ArgKind::Choice(ON_OFF)),
        ],
        build: build::uid,
        notes: &[
            "uid auto retries a denied read as the owner of the file, then as the uids",
            "from harvest, up to --max-uid-attempts. Without on or off it switches.",
            "Changes to the export always use the uid you set.",
        ],
        examples: &["uid 1000", "uid auto", "uid auto on", "uid auto off"],
    },
    Spec {
        name: "gid",
        aliases: &[],
        category: Category::Identity,
        usage: "gid <n>",
        summary: "set the gid",
        flags: &[],
        args: &[arg("n", ArgKind::Uint)],
        build: build::gid,
        notes: &[],
        examples: &["gid 1000"],
    },
    Spec {
        name: "whoami",
        aliases: &[],
        category: Category::Identity,
        usage: "whoami",
        summary: "show the uid, the gid and your access here",
        flags: &[],
        args: &[],
        build: |_| Ok(Command::Whoami),
        notes: &["The access is estimated from the mode bits; the server may decide differently."],
        examples: &["whoami"],
    },
    Spec {
        name: "harvest",
        aliases: &[],
        category: Category::Identity,
        usage: "harvest [path]",
        summary: "collect file owners for uid auto to try",
        flags: &[],
        args: &[opt("path", ArgKind::RemoteDir)],
        build: build::harvest,
        notes: &[
            "Reads one directory: the current one, if you name none.",
            "Has no effect until uid auto is on.",
        ],
        examples: &["harvest", "harvest home"],
    },
    Spec {
        name: "squash-test",
        aliases: &["squash"],
        category: Category::Identity,
        usage: "squash-test [-n] [dir]",
        summary: "test if root is squashed",
        flags: &[switch(
            'n',
            "no-write",
            "write nothing; compare what the server grants uid 0 and nobody",
        )],
        args: &[opt("dir", ArgKind::RemoteDir)],
        build: build::squash_test,
        notes: &["Creates a probe file as uid 0, looks at its owner and removes it."],
        examples: &["squash-test", "squash tmp", "squash-test -n"],
    },
    Spec {
        name: "pwd",
        aliases: &[],
        category: Category::Navigation,
        usage: "pwd",
        summary: "print the remote directory",
        flags: &[],
        args: &[],
        build: |_| Ok(Command::Pwd),
        notes: &[],
        examples: &["pwd"],
    },
    Spec {
        name: "cd",
        aliases: &[],
        category: Category::Navigation,
        usage: "cd [path]",
        summary: "change the remote directory",
        flags: &[],
        args: &[opt("path", ArgKind::RemoteDir)],
        build: build::cd,
        notes: &["Without a path it goes to the root of the export."],
        examples: &["cd", "cd 'Backup Files'", "cd .."],
    },
    Spec {
        name: "ls",
        aliases: &["dir"],
        category: Category::Navigation,
        usage: "ls [-l] [-h] [-a] [path]",
        summary: "list a directory",
        flags: &[
            switch('l', "long", "show mode, owner, size and time"),
            switch('h', "human", "with -l, sizes such as 4.0 KiB"),
            switch(
                'a',
                "all",
                "no effect; names that start with a dot are always shown",
            ),
        ],
        args: &[opt("path", ArgKind::RemotePath)],
        build: build::ls,
        notes: &[],
        examples: &["ls", "ls -la", "ls dir -lh", "dir -- -x"],
    },
    Spec {
        name: "stat",
        aliases: &[],
        category: Category::Navigation,
        usage: "stat <path>",
        summary: "show the attributes of a file",
        flags: &[],
        args: &[arg("path", ArgKind::RemotePath)],
        build: build::stat,
        notes: &[],
        examples: &["stat notes.txt"],
    },
    Spec {
        name: "readlink",
        aliases: &[],
        category: Category::Navigation,
        usage: "readlink <path>",
        summary: "print the target of a symlink",
        flags: &[],
        args: &[arg("path", ArgKind::RemotePath)],
        build: build::readlink,
        notes: &[],
        examples: &["readlink current"],
    },
    Spec {
        name: "handle",
        aliases: &[],
        category: Category::Navigation,
        usage: "handle [hex | /path]",
        summary: "show the file handle, or go to one",
        flags: &[],
        args: &[opt("handle", ArgKind::Handle)],
        build: build::handle,
        notes: &[
            "Over NFSv3 a handle is hex. Over NFSv4 it is a path from the root of the",
            "export, or the hex of that path. It must be a directory.",
        ],
        examples: &["handle", "handle 01000700aabb"],
    },
    Spec {
        name: "lcd",
        aliases: &[],
        category: Category::Transfer,
        usage: "lcd [dir]",
        summary: "change the local directory",
        flags: &[],
        args: &[opt("dir", ArgKind::LocalDir)],
        build: build::lcd,
        notes: &["Without a directory it goes to $HOME."],
        examples: &["lcd", "lcd /tmp"],
    },
    Spec {
        name: "lpwd",
        aliases: &[],
        category: Category::Transfer,
        usage: "lpwd",
        summary: "print the local directory",
        flags: &[],
        args: &[],
        build: |_| Ok(Command::Lpwd),
        notes: &[],
        examples: &["lpwd"],
    },
    Spec {
        name: "cat",
        aliases: &[],
        category: Category::Navigation,
        usage: "cat [-r] [-m <BYTES>] <file>",
        summary: "print a file",
        flags: &[
            switch('r', "raw", "print the raw bytes, also of a binary file"),
            FlagSpec {
                short: Some('m'),
                long: "max",
                value: Some(ArgKind::Bytes),
                value_name: "BYTES",
                help: "stop after BYTES, such as 4k or 2M; 0 for no limit",
            },
        ],
        args: &[arg("file", ArgKind::RemotePath)],
        build: build::cat,
        notes: &[
            "Control characters are escaped and binary files are refused, unless you give",
            "-r. Stops after 1M, or after cat_max_bytes in [shell] of the config file.",
        ],
        examples: &["cat notes.txt", "cat -m 4k big.log", "cat -r \"-r\""],
    },
    Spec {
        name: "get",
        aliases: &[],
        category: Category::Transfer,
        usage: "get [-f] <remote> [local]",
        summary: "download a file",
        flags: &[switch(
            'f',
            "force",
            "replace an existing file once the download is complete",
        )],
        args: &[
            arg("remote", ArgKind::RemotePath),
            opt("local", ArgKind::LocalPath),
        ],
        build: build::get,
        notes: &[
            "[local] is a file or a directory. Without it the file goes to the local",
            "directory (lpwd). An existing file is refused without -f.",
        ],
        examples: &["get 'Q3 Passwords.xlsx'", "get -f id_rsa key.pem"],
    },
    Spec {
        name: "put",
        aliases: &[],
        category: Category::Transfer,
        usage: "put [-f] <local> [remote]",
        summary: "upload a file",
        flags: &[switch(
            'f',
            "force",
            "overwrite an existing file; a failed transfer leaves it cut off",
        )],
        args: &[
            arg("local", ArgKind::LocalPath),
            opt("remote", ArgKind::RemotePath),
        ],
        build: build::put,
        notes: &[
            "[remote] is a file or a directory. Without it the file goes to the remote",
            "directory (pwd). An existing file is refused without -f.",
        ],
        examples: &["put notes.txt", "put -f notes.txt remote.txt"],
    },
    Spec {
        name: "rm",
        aliases: &[],
        category: Category::Modify,
        usage: "rm <path>",
        summary: "remove a file",
        flags: &[],
        args: &[arg("path", ArgKind::RemotePath)],
        build: build::rm,
        notes: &[],
        examples: &["rm old.txt"],
    },
    Spec {
        name: "mkdir",
        aliases: &[],
        category: Category::Modify,
        usage: "mkdir <dir>",
        summary: "create a directory",
        flags: &[],
        args: &[arg("dir", ArgKind::RemotePath)],
        build: build::mkdir,
        notes: &[],
        examples: &["mkdir new"],
    },
    Spec {
        name: "rmdir",
        aliases: &[],
        category: Category::Modify,
        usage: "rmdir <dir>",
        summary: "remove an empty directory",
        flags: &[],
        args: &[arg("dir", ArgKind::RemotePath)],
        build: build::rmdir,
        notes: &[],
        examples: &["rmdir old"],
    },
    Spec {
        name: "chmod",
        aliases: &[],
        category: Category::Modify,
        usage: "chmod <octal> <path>",
        summary: "change the mode",
        flags: &[],
        args: &[
            arg("mode", ArgKind::Octal),
            arg("path", ArgKind::RemotePath),
        ],
        build: build::chmod,
        notes: &[],
        examples: &["chmod 644 notes.txt", "chmod 04755 tool"],
    },
    Spec {
        name: "chown",
        aliases: &[],
        category: Category::Modify,
        usage: "chown <uid[:gid]|:gid> <path>",
        summary: "change the owner, the group or both",
        flags: &[],
        args: &[
            arg("owner", ArgKind::Owner),
            arg("path", ArgKind::RemotePath),
        ],
        build: build::chown,
        notes: &[],
        examples: &[
            "chown 0 tool",
            "chown 1000:1000 f",
            "chown :50 f",
            "chown 7: f",
        ],
    },
    Spec {
        name: "mv",
        aliases: &["rename"],
        category: Category::Modify,
        usage: "mv [-f] <old> <new>",
        summary: "rename or move",
        flags: &[switch('f', "force", "replace an existing file")],
        args: &[
            arg("old", ArgKind::RemotePath),
            arg("new", ArgKind::RemotePath),
        ],
        build: build::mv,
        notes: &[
            "If <new> is a directory, <old> moves into it. An existing file is refused",
            "without -f.",
        ],
        examples: &["mv a b", "mv -f a f", "rename 'a b' c"],
    },
    Spec {
        name: "ln",
        aliases: &[],
        category: Category::Modify,
        usage: "ln <target> <link>",
        summary: "create a hard link",
        flags: &[],
        args: &[
            arg("target", ArgKind::RemotePath),
            arg("link", ArgKind::RemotePath),
        ],
        build: build::ln,
        notes: &[],
        examples: &["ln notes.txt notes2.txt"],
    },
    Spec {
        name: "symlink",
        aliases: &[],
        category: Category::Modify,
        usage: "symlink <target> <link>",
        summary: "create a symlink",
        flags: &[],
        args: &[
            arg("target", ArgKind::RemotePath),
            arg("link", ArgKind::RemotePath),
        ],
        build: build::symlink,
        notes: &["The target is stored exactly as typed and is not checked."],
        examples: &["symlink /etc/shadow sh"],
    },
    Spec {
        name: "mknod",
        aliases: &[],
        category: Category::Modify,
        usage: "mknod <name> b|c <maj> <min> | p | s",
        summary: "create a device, FIFO or socket",
        flags: &[],
        args: &[
            arg("name", ArgKind::RemotePath),
            arg("b|c|p|s", ArgKind::Choice(NODE_TYPES)),
            opt("maj", ArgKind::Uint),
            opt("min", ArgKind::Uint),
        ],
        build: build::mknod,
        notes: &["b is a block device, c a character device, p a FIFO and s a socket."],
        examples: &[
            "mknod sda b 8 0",
            "mknod null c 1 3",
            "mknod fifo p",
            "mknod sock s",
        ],
    },
    Spec {
        name: "scan",
        aliases: &[],
        category: Category::Classify,
        usage: "scan [-r] [-v] [--max-depth N] [--max-files N] [path]",
        summary: "match the rules against files",
        flags: &[
            switch('r', "record", "record the findings in the database (--db)"),
            switch('v', "verbose", "print the matching text of each finding"),
            MAX_DEPTH,
            MAX_FILES,
        ],
        args: &[opt("path", ArgKind::RemotePath)],
        build: build::scan,
        notes: &[
            "Without a path it scans the current directory. The limits default to those",
            "in [walker] of the config file.",
        ],
        examples: &[
            "scan",
            "scan -rv home",
            "scan --max-depth 2 --max-files=500",
        ],
    },
    Spec {
        name: "find",
        aliases: &[],
        category: Category::Classify,
        usage: "find [-p] [-t f|d|l] [--max-depth N] [--max-files N] <regex> [path]",
        summary: "search names with a regex",
        flags: &[
            switch('p', "full-path", "match the whole path, not only the name"),
            FlagSpec {
                short: Some('t'),
                long: "type",
                value: Some(ArgKind::Choice(ENTRY_TYPES)),
                value_name: "f|d|l",
                help: "only files (f), directories (d) or symlinks (l)",
            },
            MAX_DEPTH,
            WALKED_FILES,
        ],
        args: &[
            arg("regex", ArgKind::Regex),
            opt("path", ArgKind::RemoteDir),
        ],
        build: build::find,
        notes: &["Uses no rules and records nothing."],
        examples: &[
            r"find \.env$",
            "find -p -t f 'id_(rsa|ed25519)' home",
            "find -td ssh",
        ],
    },
    Spec {
        name: "snaffle",
        aliases: &[],
        category: Category::Classify,
        usage: "snaffle <path>",
        summary: "scan and record the findings",
        flags: &[],
        args: &[arg("path", ArgKind::RemotePath)],
        build: build::snaffle,
        notes: &["For a directory this is scan -r."],
        examples: &["snaffle .env", "snaffle home"],
    },
    Spec {
        name: "help",
        aliases: &["?"],
        category: Category::Shell,
        usage: "help [command]",
        summary: "list the commands, or explain one",
        flags: &[],
        args: &[opt("command", ArgKind::Command)],
        build: build::help,
        notes: &[],
        examples: &["help", "help get", "? ls"],
    },
    Spec {
        name: "quit",
        aliases: &["exit", "bye"],
        category: Category::Shell,
        usage: "quit",
        summary: "leave the shell",
        flags: &[],
        args: &[],
        build: |_| Ok(Command::Quit),
        notes: &[],
        examples: &["quit", "exit", "bye"],
    },
];

pub(crate) fn lookup(word: &str) -> Option<&'static Spec> {
    COMMANDS
        .iter()
        .find(|s| s.name == word || s.aliases.contains(&word))
}

pub(crate) fn words() -> impl Iterator<Item = &'static str> {
    COMMANDS
        .iter()
        .flat_map(|s| std::iter::once(s.name).chain(s.aliases.iter().copied()))
}

pub(crate) fn unknown_command(word: &str) -> ParseError {
    let hint = match closest(word) {
        Some(name) => format!("did you mean {name}?"),
        None => "try help".into(),
    };
    ParseError(format!("unknown command: {} ({hint})", escape(word)))
}

/// The command or alias `word` is most likely a slip for; one letter says too little.
pub(crate) fn closest(word: &str) -> Option<&'static str> {
    if word.len() < 2 || !word.bytes().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let word = word.to_ascii_lowercase();
    let limit = if word.len() <= 3 { 1 } else { 2 };
    words()
        .filter(|w| w.len() > 1)
        .map(|w| (distance(word.as_bytes(), w.as_bytes()), w))
        .filter(|(d, _)| *d <= limit)
        .min_by_key(|(d, _)| *d)
        .map(|(_, w)| w)
}

/// Edits from `a` to `b`: a missing, extra or swapped letter counts 1, a wrong one 2.
fn distance(a: &[u8], b: &[u8]) -> usize {
    let mut d = vec![vec![0; b.len() + 1]; a.len() + 1];
    for i in 0..=a.len() {
        for j in 0..=b.len() {
            d[i][j] = if i == 0 || j == 0 {
                i + j
            } else if a[i - 1] == b[j - 1] {
                d[i - 1][j - 1]
            } else {
                let mut n = 1 + d[i - 1][j].min(d[i][j - 1]);
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    n = n.min(1 + d[i - 2][j - 2]);
                }
                n
            };
        }
    }
    d[a.len()][b.len()]
}

pub(crate) type HelpLine = Vec<(String, Style)>;

fn heading(title: &str) -> HelpLine {
    vec![(format!("{title}:"), Style::Heading)]
}

fn plain(text: impl Into<String>) -> HelpLine {
    vec![(text.into(), Style::Plain)]
}

fn row(name: &str, rest: &str, width: usize, text: &str) -> HelpLine {
    let pad = " ".repeat(width.saturating_sub(name.len() + rest.len()));
    vec![
        ("  ".into(), Style::Plain),
        (name.into(), Style::Literal),
        (format!("{rest}{pad}  {text}"), Style::Plain),
    ]
}

/// The flags are left to `help <command>`.
fn arguments(s: &Spec) -> String {
    s.args.iter().fold(String::new(), |all, a| {
        if a.required {
            format!("{all} <{}>", a.name)
        } else {
            format!("{all} [{}]", a.name)
        }
    })
}

const SYNTAX: &[&str] = &[
    "Quote names that contain spaces or ';': 'My File', \"a;b\" or My\\ File.",
    "';' separates commands; a failure skips the rest (scripts: see --keep-going).",
    "'#' at the start of a command makes the rest of the line a comment.",
    "'--' ends the flags, for names that start with a hyphen: cat -- -notes",
    "Tab completes. Ctrl-C stops a command, pressed twice it aborts. Ctrl-D leaves.",
];

pub(crate) fn render_help(topic: Option<&str>) -> Result<Vec<HelpLine>, ParseError> {
    match topic {
        None => Ok(overview()),
        Some(topic) => lookup(topic)
            .map(details)
            .ok_or_else(|| unknown_command(topic)),
    }
}

fn overview() -> Vec<HelpLine> {
    let width = COMMANDS
        .iter()
        .map(|s| s.name.len() + arguments(s).len())
        .max()
        .unwrap_or(0);
    let mut lines = Vec::new();
    for cat in Category::ALL {
        lines.push(heading(cat.title()));
        for s in COMMANDS.iter().filter(|s| s.category == cat) {
            let aliases = if s.aliases.is_empty() {
                String::new()
            } else {
                format!(" (also {})", s.aliases.join(", "))
            };
            let text = format!("{}{aliases}", s.summary);
            lines.push(row(s.name, &arguments(s), width, &text));
        }
        lines.push(plain(""));
    }
    lines.push(heading("Syntax and keys"));
    lines.extend(SYNTAX.iter().map(|l| plain(format!("  {l}"))));
    lines.push(plain(""));
    lines.push(plain(
        "help <command> or <command> --help shows flags and examples.",
    ));
    lines
}

/// The examples come last: a test runs every line below that heading.
fn details(spec: &'static Spec) -> Vec<HelpLine> {
    let mut lines = vec![
        plain(format!(
            "{}{}",
            spec.summary[..1].to_uppercase(),
            &spec.summary[1..]
        )),
        plain(""),
        vec![
            ("Usage:".into(), Style::Heading),
            (format!(" {}", spec.usage), Style::Plain),
        ],
    ];
    if !spec.aliases.is_empty() {
        lines.push(vec![
            ("Also:".into(), Style::Heading),
            (format!("  {}", spec.aliases.join(", ")), Style::Plain),
        ]);
    }
    if !spec.notes.is_empty() {
        lines.push(plain(""));
        lines.extend(spec.notes.iter().map(|n| plain(*n)));
    }
    if !spec.flags.is_empty() {
        lines.push(plain(""));
        lines.push(heading("Flags"));
        let label = |f: &FlagSpec| {
            let short = f.short.map_or_else(|| "    ".into(), |s| format!("-{s}, "));
            let value = match f.value_name {
                "" => String::new(),
                name => format!(" <{name}>"),
            };
            (format!("{short}--{}", f.long), value)
        };
        let labels: Vec<(String, String)> = spec.flags.iter().map(label).collect();
        let width = labels.iter().map(|(n, v)| n.len() + v.len()).max();
        for ((name, value), f) in labels.iter().zip(spec.flags) {
            lines.push(row(name, value, width.unwrap_or(0), f.help));
        }
    }
    lines.push(plain(""));
    lines.push(heading("Examples"));
    lines.extend(spec.examples.iter().map(|e| plain(format!("  {e}"))));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_help_line_is_wrapped_in_an_80_column_terminal() {
        for topic in std::iter::once(None).chain(COMMANDS.iter().map(|s| Some(s.name))) {
            for line in render_help(topic).unwrap() {
                let line: String = line.into_iter().map(|(text, _)| text).collect();
                assert!(
                    line.len() <= 80,
                    "{topic:?}, {} columns: {line}",
                    line.len()
                );
            }
        }
    }

    #[test]
    fn a_value_has_a_name_in_the_help_and_a_switch_has_none() {
        for f in COMMANDS.iter().flat_map(|s| s.flags) {
            assert_eq!(f.value.is_some(), !f.value_name.is_empty(), "--{}", f.long);
        }
    }

    #[test]
    fn a_slip_is_answered_with_the_command_and_anything_else_is_not() {
        for (word, want) in [
            ("lss", Some("ls")),
            ("LS", Some("ls")),
            ("moutn", Some("mount")),
            ("exprots", Some("exports")),
            ("squash_test", Some("squash-test")),
            ("cp", None),
            ("??", None),
            ("frob", None),
            ("rm\u{1b}", None),
            ("", None),
        ] {
            assert_eq!(closest(word), want, "{word:?}");
        }
    }
}
