//! Quoting-aware tokenizer shared by interactive lines, `-c` scripts and completion.
//!
//! POSIX-like, with one deliberate difference: an unquoted `\` before an ordinary character
//! is kept, so regexes such as `\.env$` work without quotes.

use std::borrow::Cow;
use std::ops::Range;

use crate::core::display::{escape, is_unsafe_char};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Token {
    pub text: String,
    /// Byte range in the input, always on char boundaries.
    pub span: Range<usize>,
    /// Any part was quoted or escaped.
    pub quoted: bool,
    /// The first char is a literal unquoted, unescaped `-`.
    pub flag_eligible: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stmt {
    pub tokens: Vec<Token>,
    pub span: Range<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum LexError {
    #[error("unterminated {quote} quote starting at column {at}")]
    Unterminated { quote: char, at: usize },
    #[error("trailing backslash")]
    TrailingBackslash,
    #[error("bad escape {0}")]
    BadEscape(String),
}

/// The last statement of a line being typed, for completion.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Partial {
    pub done: Vec<Token>,
    /// The word under the cursor; its `span.start` is where a replacement starts.
    pub current: Option<Token>,
    pub in_comment: bool,
}

/// Splits `input` on unquoted `;` and newlines; empty statements and comments are skipped.
pub(crate) fn split_statements(input: &str) -> Result<Vec<Stmt>, LexError> {
    Lexer::new(input, false).run().map(|(stmts, _)| stmts)
}

/// Lexes a line being typed without failing on unfinished quotes or escapes.
pub(crate) fn partial(line: &str) -> Partial {
    match Lexer::new(line, true).run() {
        Ok((_, tail)) => tail,
        Err(_) => Partial::default(),
    }
}

fn is_plain(c: char) -> bool {
    c.is_ascii_alphanumeric() || "._+/:@%,=-".contains(c)
}

/// The shortest form of `s` that lexes back to exactly one word equal to `s`.
pub(crate) fn quote_arg(s: &str) -> Cow<'_, str> {
    if s.chars().all(is_plain) && !s.is_empty() && !s.starts_with(['-', '~', '#']) {
        return Cow::Borrowed(s);
    }
    if s.contains(is_unsafe_char) {
        return Cow::Owned(format!("\"{}\"", escape(s).replace('"', "\\\"")));
    }
    Cow::Owned(format!("'{}'", s.replace('\'', r"'\''")))
}

const ESCAPABLE: &[char] = &[' ', '\t', '\'', '"', '\\', ';', '#', '-'];

enum Word {
    Done(Token),
    /// Input ended inside a quote (lenient mode only).
    Open(Token),
}

struct Lexer<'a> {
    src: &'a str,
    pos: usize,
    lenient: bool,
    stmts: Vec<Stmt>,
    tokens: Vec<Token>,
}

impl<'a> Lexer<'a> {
    const fn new(src: &'a str, lenient: bool) -> Self {
        Self {
            src,
            pos: 0,
            lenient,
            stmts: Vec::new(),
            tokens: Vec::new(),
        }
    }

    fn peek(&self) -> Option<char> {
        self.src[self.pos..].chars().next()
    }

    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.pos += c.len_utf8();
        Some(c)
    }

    fn at_crlf(&self) -> bool {
        self.src[self.pos..].starts_with("\r\n")
    }

    fn column(&self, at: usize) -> usize {
        let line_start = self.src[..at].rfind('\n').map_or(0, |i| i + 1);
        self.src[line_start..at].chars().count() + 1
    }

    fn end_statement(&mut self) {
        let tokens = std::mem::take(&mut self.tokens);
        if let (Some(first), Some(last)) = (tokens.first(), tokens.last()) {
            let span = first.span.start..last.span.end;
            self.stmts.push(Stmt { tokens, span });
        }
    }

    fn run(mut self) -> Result<(Vec<Stmt>, Partial), LexError> {
        loop {
            while matches!(self.peek(), Some(' ' | '\t')) || self.at_crlf() {
                self.bump();
            }
            match self.peek() {
                None => {
                    let tail = Partial {
                        done: self.tokens.clone(),
                        ..Partial::default()
                    };
                    self.end_statement();
                    return Ok((self.stmts, tail));
                }
                Some(';' | '\n') => {
                    self.bump();
                    self.end_statement();
                }
                Some('#') if self.tokens.is_empty() => match self.src[self.pos..].find('\n') {
                    Some(i) => self.pos += i,
                    None => {
                        let tail = Partial {
                            in_comment: true,
                            ..Partial::default()
                        };
                        return Ok((self.stmts, tail));
                    }
                },
                Some(_) => match self.word()? {
                    Word::Done(tok) => {
                        let at_end = self.pos == self.src.len();
                        if at_end {
                            let tail = Partial {
                                done: self.tokens.clone(),
                                current: Some(tok.clone()),
                                ..Partial::default()
                            };
                            self.tokens.push(tok);
                            self.end_statement();
                            return Ok((self.stmts, tail));
                        }
                        self.tokens.push(tok);
                    }
                    Word::Open(tok) => {
                        let tail = Partial {
                            done: std::mem::take(&mut self.tokens),
                            current: Some(tok),
                            in_comment: false,
                        };
                        return Ok((self.stmts, tail));
                    }
                },
            }
        }
    }

    fn word(&mut self) -> Result<Word, LexError> {
        let start = self.pos;
        let flag_eligible = self.peek() == Some('-');
        let mut text = String::new();
        let mut quoted = false;
        let token = |text: String, quoted: bool, end: usize| Token {
            text,
            span: start..end,
            quoted,
            flag_eligible,
        };
        loop {
            match self.peek() {
                None | Some(' ' | '\t' | ';' | '\n') => break,
                Some('\r') if self.at_crlf() => break,
                Some('\'') => {
                    quoted = true;
                    let open = self.pos;
                    self.bump();
                    match self.src[self.pos..].find('\'') {
                        Some(i) => {
                            text.push_str(&self.src[self.pos..self.pos + i]);
                            self.pos += i + 1;
                        }
                        None if self.lenient => {
                            text.push_str(&self.src[self.pos..]);
                            self.pos = self.src.len();
                            return Ok(Word::Open(token(text, true, self.pos)));
                        }
                        None => {
                            return Err(LexError::Unterminated {
                                quote: '\'',
                                at: self.column(open),
                            });
                        }
                    }
                }
                Some('"') => {
                    quoted = true;
                    let open = self.pos;
                    self.bump();
                    if !self.double_quoted(&mut text)? {
                        if self.lenient {
                            return Ok(Word::Open(token(text, true, self.pos)));
                        }
                        return Err(LexError::Unterminated {
                            quote: '"',
                            at: self.column(open),
                        });
                    }
                }
                Some('\\') => {
                    self.bump();
                    match self.peek() {
                        Some(c) if ESCAPABLE.contains(&c) => {
                            self.bump();
                            text.push(c);
                            quoted = true;
                        }
                        Some(_) => text.push('\\'),
                        None if self.lenient => break,
                        None => return Err(LexError::TrailingBackslash),
                    }
                }
                Some(c) => {
                    self.bump();
                    text.push(c);
                }
            }
        }
        Ok(Word::Done(token(text, quoted, self.pos)))
    }

    /// Reads up to and including the closing `"`; false when the input ends first.
    fn double_quoted(&mut self, text: &mut String) -> Result<bool, LexError> {
        loop {
            match self.bump() {
                None => return Ok(false),
                Some('"') => return Ok(true),
                Some('\\') => {
                    let esc_start = self.pos - 1;
                    match self.bump() {
                        None => return Ok(false),
                        Some('\\') => text.push('\\'),
                        Some('"') => text.push('"'),
                        Some('n') => text.push('\n'),
                        Some('t') => text.push('\t'),
                        Some('r') => text.push('\r'),
                        Some('x') => match self.hex_byte() {
                            Ok(c) => text.push(c),
                            Err(_) if self.lenient => {
                                self.pos = esc_start + 2;
                                text.push_str("\\x");
                            }
                            Err(e) => return Err(e),
                        },
                        Some('u') => match self.unicode() {
                            Ok(c) => text.push(c),
                            Err(_) if self.lenient => {
                                self.pos = esc_start + 2;
                                text.push_str("\\u");
                            }
                            Err(e) => return Err(e),
                        },
                        Some(c) => {
                            text.push('\\');
                            text.push(c);
                        }
                    }
                }
                Some(c) => text.push(c),
            }
        }
    }

    fn hex_byte(&mut self) -> Result<char, LexError> {
        let digits: String = self.src[self.pos..].chars().take(2).collect();
        let value = (digits.len() == 2 && digits.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| u8::from_str_radix(&digits, 16).ok())
            .flatten()
            .ok_or_else(|| LexError::BadEscape(format!("\\x{digits}")))?;
        if value >= 0x80 {
            return Err(LexError::BadEscape(
                "non-UTF-8 names cannot be typed".to_string(),
            ));
        }
        self.pos += 2;
        Ok(char::from(value))
    }

    fn unicode(&mut self) -> Result<char, LexError> {
        let rest = &self.src[self.pos..];
        let bad = || {
            let shown: String = rest.chars().take(10).collect();
            LexError::BadEscape(format!("\\u{shown}"))
        };
        let body = rest.strip_prefix('{').ok_or_else(bad)?;
        let close = body.find('}').ok_or_else(bad)?;
        let hex = &body[..close];
        if hex.is_empty() || hex.len() > 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad());
        }
        let c = u32::from_str_radix(hex, 16)
            .ok()
            .and_then(char::from_u32)
            .ok_or_else(bad)?;
        self.pos += close + 2;
        Ok(c)
    }
}
