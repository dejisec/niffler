//! README, wiki, changelog, notices and licence lists against what is really built and shipped.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use niffler::classifier::RuleSet;
use regex::Regex;

use crate::support::{SECRET, Sandbox, recorded};

const README: &str = include_str!("../../README.md");
const CHANGELOG: &str = include_str!("../../CHANGELOG.md");
const CONTRIBUTING: &str = include_str!("../../CONTRIBUTING.md");
const NOTICES: &str = include_str!("../../THIRD_PARTY_NOTICES.md");

const WIKI_URL: &str = "https://github.com/dejisec/niffler/wiki";

#[derive(rust_embed::Embed)]
#[folder = "static/"]
struct Static;

fn repo(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(rel)
}

/// The pages of the wiki by name, from `NIFFLER_WIKI` or a checkout next to the repository.
/// `None` when there is none.
fn wiki() -> Option<BTreeMap<String, String>> {
    let named = std::env::var_os("NIFFLER_WIKI").map(PathBuf::from);
    let dir = named.clone().unwrap_or_else(|| repo("../niffler.wiki"));
    if named.is_none() && !dir.exists() {
        eprintln!("skipped: no wiki checkout at {}", dir.display());
        return None;
    }
    let files = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let files = files.map(|e| e.unwrap().path());
    let pages: BTreeMap<_, _> = files
        .filter(|p| p.extension().is_some_and(|e| e == "md"))
        .map(|p| {
            let name = p.file_stem().unwrap().to_str().unwrap().to_owned();
            (name, std::fs::read_to_string(&p).unwrap())
        })
        .collect();
    assert!(!pages.is_empty(), "no pages in {}", dir.display());
    Some(pages)
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

/// The text from the line `heading` to the next heading.
fn section<'a>(md: &'a str, heading: &str) -> &'a str {
    let (_, rest) = md
        .split_once(&format!("\n{heading}"))
        .unwrap_or_else(|| panic!("no {heading:?}"));
    rest.split("\n#").next().unwrap_or(rest)
}

/// The cells of each row of the first table in `md`, header and separator dropped.
fn table(md: &str) -> Vec<Vec<&str>> {
    let rows = md.lines().skip_while(|l| !l.starts_with('|'));
    let rows: Vec<_> = rows.take_while(|l| l.starts_with('|')).skip(2).collect();
    assert!(!rows.is_empty(), "no table in {md}");
    rows.iter()
        .map(|row| row.trim_matches('|').split(" | ").map(str::trim).collect())
        .collect()
}

fn backticked(text: &str) -> Vec<&str> {
    text.split('`').skip(1).step_by(2).collect()
}

/// `None` without a wiki checkout.
pub fn documented_exit_codes() -> Option<BTreeSet<i32>> {
    let wiki = wiki()?;
    let rows = table(&wiki["Exit-Codes"]);
    let code = |row: &Vec<&str>| row[0].parse().unwrap_or_else(|e| panic!("{row:?}: {e}"));
    Some(rows.iter().map(code).collect())
}

#[test]
fn the_notices_name_exactly_what_is_shipped() {
    let hex = |hash: [u8; 32]| hash.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let listed: BTreeSet<(String, String)> = table(section(NOTICES, "## Web dashboard assets"))
        .iter()
        .map(|row| {
            let path = backticked(row[0])[0].trim_start_matches("static/");
            (path.to_owned(), backticked(row[5])[0].to_owned())
        })
        .collect();
    let embedded: BTreeSet<(String, String)> = Static::iter()
        .filter(|p| p.ends_with(".woff2") || p.ends_with(".min.js"))
        .map(|p| {
            let file = Static::get(&p).expect("embedded");
            (p.into_owned(), hex(file.metadata.sha256_hash()))
        })
        .collect();
    assert_eq!(listed, embedded, "vendored files and their SHA-256");
    let htmx = read("static/js/htmx.min.js");
    let version = htmx
        .split("version:\"")
        .nth(1)
        .and_then(|v| v.split('"').next());
    let row = format!(
        "| `static/js/htmx.min.js` | htmx | {} |",
        version.expect("a version")
    );
    assert!(NOTICES.contains(&row), "no {row:?}");
    let ofl = read("static/fonts/OFL.txt");
    for font in ["DM Sans", "JetBrains Mono"] {
        let owner = format!("The {font} Project Authors");
        assert!(ofl.contains(&owner) && NOTICES.contains(&owner), "{owner}");
    }

    let pins = read("ci/libnfs.env");
    let pin = |name: &str| {
        let value = pins
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{name}=")));
        value
            .unwrap_or_else(|| panic!("no {name} in {pins}"))
            .to_owned()
    };
    let (version, level) = (pin("LIBNFS_VERSION"), pin("LIBNFS_PATCHLEVEL"));
    let libnfs = section(NOTICES, &format!("### libnfs {version} (niffler.{level})"));
    let source = format!("libnfs-{version}-niffler.{level}-source.tar.gz");
    assert!(libnfs.contains(&source), "no {source}");
    let mut patches: Vec<(String, String)> = std::fs::read_dir(repo("ci/patches/libnfs"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".patch"))
        .map(|name| {
            let text = read(&format!("ci/patches/libnfs/{name}"));
            let commit = text.strip_prefix("From ").and_then(|t| t.get(..8));
            let commit = commit.unwrap_or_else(|| panic!("{name}: no commit"));
            (name[..4].to_owned(), commit.to_owned())
        })
        .collect();
    patches.sort();
    let listed: Vec<(String, String)> = table(libnfs)
        .iter()
        .map(|row| (row[0].to_owned(), backticked(row[1])[0].to_owned()))
        .collect();
    assert_eq!(listed, patches, "libnfs patches");

    let musl = read("ci/licenses/musl-COPYRIGHT.txt");
    let years = musl
        .split("Copyright © ")
        .nth(1)
        .and_then(|t| t.split(' ').next());
    let owner = format!("Copyright © {} Rich", years.expect("years"));
    assert!(
        section(NOTICES, "### musl libc").contains(&owner),
        "{owner}"
    );

    let toml = |rel: &str| {
        read(rel)
            .parse::<toml::Table>()
            .unwrap_or_else(|e| panic!("{rel}: {e}"))
    };
    let set = |list: &toml::Value| -> BTreeSet<String> {
        let list = list.as_array().expect("a list").iter();
        list.map(|v| v.as_str().expect("a string").to_owned())
            .collect()
    };
    let (deny, about) = (toml("deny.toml"), toml("ci/about.toml"));
    assert_eq!(
        set(&deny["licenses"]["allow"]),
        set(&about["accepted"]),
        "licences"
    );
    let checked = set(&deny["graph"]["targets"]);
    assert!(checked.is_superset(&set(&about["targets"])), "{checked:?}");
}

/// ` ```toml ` blocks with the marker above them, if any.
fn toml_blocks(page: &str) -> Vec<(&str, &str)> {
    let block =
        Regex::new(r"(?s)(?:<!-- readme-test: ([a-z-]+) -->\n)?```toml\n(.*?)\n```").unwrap();
    let blocks = block.captures_iter(page);
    blocks
        .map(|c| {
            let text = |i| c.get(i).map_or("", |m| m.as_str());
            (text(1), text(2))
        })
        .collect()
}

#[test]
fn the_documented_examples_work() {
    let Some(wiki) = wiki() else { return };
    let sandbox = Sandbox::new(&[
        ("app/.env", b"internal_api_key = \"Zx9Qw8Er7Ty6Ui5Op4As\"\n"),
        (
            "app/settings.yaml",
            b"internal_api_key: Zx9Qw8Er7Ty6Ui5Op4As\n",
        ),
        ("infra/prod.tfstate", b"{\"version\": 4}\n"),
        ("opt/vault-data/raft/raft.db", b"raft\n"),
        ("home/alice/.ssh/config", b"Host nfs01\n"),
        ("creds.env", SECRET),
    ]);
    let mut markers = Vec::new();
    let blocks = wiki.values().flat_map(|page| toml_blocks(page));
    for (marker, block) in blocks {
        markers.push(marker);
        if block.contains("[[rules]]") {
            RuleSet::from_toml(marker, block).unwrap_or_else(|e| panic!("{marker}: {e}"));
            sandbox.write(&format!("work/rules/{marker}.toml"), block.as_bytes());
        } else {
            sandbox.write(&format!("work/{marker}.toml"), block.as_bytes());
        }
    }
    assert_eq!(markers, ["config", "custom-rule", "file-dir-rules"]);

    let run = sandbox
        .scan(&[
            "-c",
            "config.toml",
            "-R",
            "rules",
            "-d",
            "niffler.db",
            "-b",
            "green",
        ])
        .expect(0);
    let (_, found) = recorded(&sandbox.path("work/niffler.db"));
    for want in [
        "/app/.env [InternalApiKey]",
        "/app/settings.yaml [InternalApiKey]",
        "/infra/prod.tfstate [TerraformStateFiles]",
        "/opt/vault-data [VaultDataDir]",
        "/home/alice/.ssh [",
    ] {
        assert!(found.iter().any(|f| f.contains(want)), "no {want}: {run}");
    }

    std::fs::copy(
        sandbox.path("work/niffler.db"),
        sandbox.path("work/engagement.db"),
    )
    .unwrap();
    let commands = wiki["Exporting"]
        .lines()
        .filter(|l| l.starts_with("niffler export "));
    let mut formats = BTreeSet::new();
    for command in commands {
        let command = command.split('#').next().unwrap_or(command);
        let args: Vec<&str> = command.split_whitespace().skip(1).collect();
        sandbox.run(&args).expect(0);
        formats.insert(args[2]);
    }
    assert_eq!(
        formats,
        BTreeSet::from(["csv", "json", "jsonl", "markdown", "tsv"])
    );
}

/// The anchors GitHub gives the headings of `md`.
fn anchors(md: &str) -> BTreeSet<String> {
    let link = Regex::new(r"\[([^\]]*)\]\([^)]*\)").unwrap();
    let mut seen = BTreeMap::new();
    let mut fenced = false;
    let mut found = BTreeSet::new();
    for line in md.lines() {
        fenced ^= line.starts_with("```");
        let text = line.trim_start_matches('#');
        if fenced || text.len() == line.len() || !text.starts_with(' ') {
            continue;
        }
        let text = link.replace_all(text.trim(), "$1").to_lowercase();
        let kept = text
            .chars()
            .filter(|c| c.is_alphanumeric() || " -_".contains(*c));
        let slug: String = kept.map(|c| if c == ' ' { '-' } else { c }).collect();
        let earlier = seen.entry(slug.clone()).or_insert(0);
        found.insert(match *earlier {
            0 => slug,
            n => format!("{slug}-{n}"),
        });
        *earlier += 1;
    }
    found
}

/// The targets of the inline links in `md`, code left out.
fn links(md: &str) -> Vec<String> {
    let code = Regex::new(r"(?ms)^```.*?^```|`[^`\n]*`").unwrap();
    let link = Regex::new(r"\]\(([^)\s]+)\)").unwrap();
    let text = code.replace_all(md, "");
    let links = link.captures_iter(&text);
    links.map(|c| c[1].to_owned()).collect()
}

#[test]
fn the_wiki_lists_every_shell_command_and_its_links_resolve() {
    let Some(wiki) = wiki() else { return };
    let marker = "<!-- readme-test: shell-commands -->";
    let shell = wiki["Interactive-Shell"].split_once(marker);
    let commands = table(shell.expect("the shell table").1);
    let documented: BTreeSet<&str> = commands.iter().flat_map(|row| backticked(row[0])).collect();
    assert_eq!(documented, niffler::shell::command_names().collect());

    let anchors: BTreeMap<&str, _> = wiki.iter().map(|(p, md)| (&**p, anchors(md))).collect();
    let pages = wiki.iter().map(|(name, md)| (&**name, &**md));
    let files = [
        ("README.md", README),
        ("CHANGELOG.md", CHANGELOG),
        ("CONTRIBUTING.md", CONTRIBUTING),
    ];
    let mut broken = Vec::new();
    let mut in_sidebar = BTreeSet::new();
    for (from, md) in pages.chain(files) {
        for link in links(md) {
            let target = match link.strip_prefix(WIKI_URL) {
                Some("") => "Home",
                Some(rest) => rest.trim_start_matches('/'),
                // Relative links in the sidebar and footer break on some pages.
                None if from.starts_with('_') && !link.starts_with("https://") => {
                    broken.push(format!("{from}: {link} is not a full URL"));
                    continue;
                }
                None if link.contains("://") || !wiki.contains_key(from) => continue,
                None => &link,
            };
            let (page, anchor) = target.split_once('#').unwrap_or((target, ""));
            let page = if page.is_empty() { from } else { page };
            let known = anchors.get(page);
            if !known.is_some_and(|a| anchor.is_empty() || a.contains(anchor)) {
                broken.push(format!("{from}: {link}"));
            }
            if from == "_Sidebar" {
                in_sidebar.insert(page.to_owned());
            }
        }
    }
    assert!(broken.is_empty(), "broken links: {broken:#?}");
    let pages = wiki.keys().filter(|p| !p.starts_with('_'));
    let unlisted: Vec<_> = pages.filter(|p| !in_sidebar.contains(*p)).collect();
    assert!(unlisted.is_empty(), "not in the sidebar: {unlisted:?}");
}

#[test]
fn the_readme_and_the_changelog_are_up_to_date() {
    let badge = format!("rust-{}%2B", env!("CARGO_PKG_RUST_VERSION"));
    assert!(README.contains(&badge), "no badge {badge}");
    let links = links(README);
    let relative = links.iter().filter(|l| !l.contains("://"));
    let relative: BTreeSet<&str> = relative.map(|l| l.split('#').next().unwrap()).collect();
    let shipped = ["CHANGELOG.md", "LICENSE", "THIRD_PARTY_NOTICES.md"];
    assert_eq!(relative, BTreeSet::from(shipped), "what archives ship");

    let version = env!("CARGO_PKG_VERSION");
    let heading = if version.contains("-dev") {
        r"(?m)^## \[Unreleased\]$".to_owned()
    } else {
        let version = regex::escape(version);
        format!(r"(?m)^## \[{version}\] - \d{{4}}-\d{{2}}-\d{{2}}$")
    };
    let heading = Regex::new(&heading).unwrap();
    let at = heading
        .find(CHANGELOG)
        .unwrap_or_else(|| panic!("no {heading}"));
    let notes = CHANGELOG[at.end()..]
        .split("\n## [")
        .next()
        .unwrap_or_default();
    assert!(notes.contains("\n- "), "nothing said about {version}");
}
