//! `completions` and `man`: files made from the definition of the command line.

use std::io::{self, Write};
use std::path::Path;

use anyhow::Context as _;
use clap::{Command, ValueEnum as _};
use clap_complete::Shell;
use clap_mangen::Man;
use clap_mangen::roff::{Roff, roman};

use crate::cli::{self, DocsCommand};
use crate::exit::{Exit, Fail, runtime};

pub fn run(c: &DocsCommand) -> Result<Exit, Fail> {
    match c {
        DocsCommand::Completions { shell } => completions(*shell),
        DocsCommand::Man { dir } => man(dir),
    }
}

/// A reader that has gone is not an error.
fn completions(shell: Shell) -> Result<Exit, Fail> {
    let script = script(shell);
    let mut out = io::stdout().lock();
    match out.write_all(&script).and_then(|()| out.flush()) {
        Err(e) if e.kind() != io::ErrorKind::BrokenPipe => Err(runtime(e)),
        _ => Ok(Exit::Success),
    }
}

fn script(shell: Shell) -> Vec<u8> {
    let mut script = Vec::new();
    let mut cmd = cli::command();
    clap_complete::generate(shell, &mut cmd, "niffler", &mut script);
    match shell {
        // With `::` zsh takes everything after the first target for more targets.
        Shell::Zsh => String::from_utf8_lossy(&script)
            .replace("'*::targets", "'*:targets")
            .into_bytes(),
        // The generator leaves out the values of positional arguments.
        Shell::Fish => {
            let shells = Shell::value_variants().iter().map(ToString::to_string);
            let commands = cmd.get_subcommands().map(|c| c.get_name().to_owned());
            for (name, values) in [
                ("completions", shells.collect::<Vec<_>>()),
                ("help", commands.collect()),
            ] {
                let line = format!(
                    "complete -c niffler -n \"__fish_niffler_using_subcommand {name}\" -f -a \"{}\"\n",
                    values.join(" ")
                );
                script.extend(line.into_bytes());
            }
            script
        }
        _ => script,
    }
}

fn man(dir: &Path) -> Result<Exit, Fail> {
    let write = || -> anyhow::Result<()> {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        for (name, page) in pages()? {
            let path = dir.join(name);
            std::fs::write(&path, page)
                .with_context(|| format!("cannot write {}", path.display()))?;
        }
        Ok(())
    };
    write().map_err(runtime)?;
    Ok(Exit::Success)
}

/// File names and contents: one page for `niffler`, one for each subcommand but `help`.
fn pages() -> io::Result<Vec<(String, Vec<u8>)>> {
    let top = cli::command_without_help();
    let subs: Vec<Command> = top.get_subcommands().cloned().collect();
    std::iter::once(top)
        .chain(subs)
        .map(|cmd| {
            let is_top = cmd.has_subcommands();
            let notes = cmd.get_after_long_help().or_else(|| cmd.get_after_help());
            let notes = notes.map(ToString::to_string).unwrap_or_default();
            // The generator leaves out the text of an option that `-h` hides and that has no other.
            let cmd = cmd.mut_args(|a| match (a.get_long_help(), a.get_help().cloned()) {
                (None, Some(help)) => a.long_help(help),
                _ => a,
            });
            let man = Man::new(cmd).source(concat!("niffler ", env!("CARGO_PKG_VERSION")));
            let mut page = Vec::new();
            man.render_title(&mut page)?;
            man.render_name_section(&mut page)?;
            man.render_synopsis_section(&mut page)?;
            man.render_description_section(&mut page)?;
            if is_top {
                man.render_subcommands_section(&mut page)?;
            }
            man.render_options_section(&mut page)?;
            sections(&notes).to_writer(&mut page)?;
            Ok((man.get_filename(), page))
        })
        .collect()
}

/// The blocks below the options, each `Title:` line a section and its rows kept as they are.
fn sections(notes: &str) -> Roff {
    let mut roff = Roff::new();
    let mut in_rows = false;
    for line in notes.lines().filter(|l| !l.is_empty()) {
        let title = line.strip_suffix(':').filter(|t| !t.starts_with(' '));
        let is_row = line.starts_with(' ');
        if in_rows && !is_row {
            roff.control("fi", []);
        }
        if let Some(title) = title {
            roff.control("SH", [title.to_uppercase().as_str()]);
        } else if is_row {
            if !in_rows {
                roff.control("nf", []);
            }
            roff.text([roman(line.strip_prefix("  ").unwrap_or(line))]);
        } else {
            roff.control("PP", []);
            roff.text([roman(line)]);
        }
        in_rows = is_row;
    }
    if in_rows {
        roff.control("fi", []);
    }
    roff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_shell_gets_a_script_that_knows_every_command() {
        for shell in Shell::value_variants() {
            let script = String::from_utf8(script(*shell)).unwrap();
            for sub in cli::command().get_subcommands() {
                assert!(
                    script.contains(sub.get_name()),
                    "{shell}: {}",
                    sub.get_name()
                );
            }
            assert!(script.contains("privileged-port"), "{shell}");
            assert!(!script.contains("'*::targets"), "{shell}");
        }
    }

    #[test]
    fn every_command_has_a_page_with_its_options_and_examples() {
        let pages = pages().unwrap();
        let names: Vec<&str> = pages.iter().map(|(name, _)| name.as_str()).collect();
        let subs = cli::command();
        let subs = subs.get_subcommands().map(|s| s.get_name().to_owned());
        let mut want = vec!["niffler.1".to_owned()];
        want.extend(
            subs.filter(|s| s != "help")
                .map(|s| format!("niffler-{s}.1")),
        );
        assert_eq!(names, want);
        for (name, page) in &pages {
            let page = String::from_utf8(page.clone()).unwrap();
            for section in ["NAME", "SYNOPSIS", "EXAMPLES"] {
                assert!(
                    page.contains(&format!(".SH {section}\n")),
                    "{name}: {section}"
                );
            }
            let logs = !matches!(name.as_str(), "niffler-completions.1" | "niffler-man.1");
            assert_eq!(page.contains("log\\-file"), logs, "{name}");
            let token = page.contains("NIFFLER_TOKEN\\fR environment");
            assert_eq!(token, name == "niffler-serve.1", "{name}");
            assert_eq!(page.matches("\n.nf").count(), page.matches("\n.fi").count());
            assert!(!page.contains('\x1b'), "{name}");
        }
    }
}
