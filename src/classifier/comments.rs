//! Comment lines for `skip_comments`, by file extension.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct CommentStyle {
    /// `*` continuation lines and `*/`.
    c_family: bool,
    /// `%`.
    tex_erlang: bool,
    /// `REM` and `::`.
    batch: bool,
}

const C_FAMILY: &[&str] = &[
    "c", "h", "cc", "cpp", "cxx", "hpp", "java", "js", "mjs", "cjs", "ts", "tsx", "jsx", "cs",
    "go", "rs", "php", "swift", "kt", "kts", "scala", "groovy", "gradle", "css", "scss", "less",
    "sql", "dart",
];
const TEX_ERLANG: &[&str] = &["tex", "sty", "cls", "bib", "erl", "hrl"];
const BATCH: &[&str] = &["bat", "cmd"];
const PREPROCESSOR: &[&str] = &[
    "define", "include", "if", "ifdef", "ifndef", "undef", "pragma",
];

impl CommentStyle {
    /// `ext_lc` is the lowercased extension of the file's primary name.
    pub(crate) fn for_extension(ext_lc: &str) -> Self {
        Self {
            c_family: C_FAMILY.contains(&ext_lc),
            tex_erlang: TEX_ERLANG.contains(&ext_lc),
            batch: BATCH.contains(&ext_lc),
        }
    }

    pub(crate) fn is_comment(self, line: &str) -> bool {
        let l = line.trim_start();
        let after = |prefix: &str| l.strip_prefix(prefix);
        let blank_or_space = |rest: &str| rest.chars().next().is_none_or(char::is_whitespace);

        if let Some(rest) = after("#") {
            let word_len = rest
                .find(|c: char| !c.is_ascii_alphabetic())
                .unwrap_or(rest.len());
            return !PREPROCESSOR.contains(&&rest[..word_len]);
        }
        if let Some(rest) = after("//") {
            return blank_or_space(rest) || rest.starts_with('/');
        }
        if let Some(rest) = after("--") {
            return blank_or_space(rest);
        }
        if l.starts_with(';') || l.starts_with("/*") || l.starts_with("<!--") {
            return true;
        }
        if self.c_family
            && (l.starts_with("*/") || l.starts_with("* ") || l.starts_with("*\t") || l == "*")
        {
            return true;
        }
        if self.tex_erlang && l.starts_with('%') {
            return true;
        }
        if self.batch {
            if l.starts_with("::") {
                return true;
            }
            if l.get(..3).is_some_and(|w| w.eq_ignore_ascii_case("rem")) && blank_or_space(&l[3..])
            {
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comment_markers_depend_on_the_extension() {
        let cases: &[(&str, bool, &[&str])] = &[
            (
                "txt",
                true,
                &[
                    "# x",
                    "   # x",
                    "#",
                    "#ifconfig eth0",
                    "// x",
                    "//",
                    "///doc",
                    "-- x",
                    "--",
                    "; x",
                    "/* x",
                    "<!-- x -->",
                ],
            ),
            (
                "txt",
                false,
                &[
                    "#define X 1",
                    "#include <a.h>",
                    "#ifndef X",
                    "#pragma once",
                    "//registry.npmjs.org/:_authToken=abc",
                    "--password=x",
                    "password = x",
                    "* x",
                    "*/",
                    "% x",
                    "REM x",
                    ":: x",
                    "",
                ],
            ),
            ("c", true, &["* x", "*\tx", "*", "*/"]),
            ("php", true, &["* x"]),
            ("c", false, &["*ptr = secret;", "% x", "REM x"]),
            ("tex", true, &["% x"]),
            ("bat", true, &["REM x", "rem x", "Rem", ":: x"]),
            ("cmd", true, &["REM x"]),
            ("bat", false, &["remote=x", "* x"]),
        ];
        for (ext, want, lines) in cases {
            let style = CommentStyle::for_extension(ext);
            for line in *lines {
                assert_eq!(style.is_comment(line), *want, "{ext}: {line:?}");
            }
        }
    }
}
