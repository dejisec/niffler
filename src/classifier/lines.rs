//! Line lookups for content rules: one terminator pass per file, then binary searches.

use std::ops::RangeInclusive;

/// Line start offsets of one text. Terminators are `\n`, `\r\n` and a lone `\r`.
#[derive(Debug)]
pub(crate) struct LineIndex<'t> {
    text: &'t str,
    starts: Vec<usize>,
}

impl<'t> LineIndex<'t> {
    pub(crate) fn new(text: &'t str) -> Self {
        let bytes = text.as_bytes();
        let mut starts = vec![0];
        for i in memchr::memchr2_iter(b'\n', b'\r', bytes) {
            if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                continue;
            }
            starts.push(i + 1);
        }
        Self { text, starts }
    }

    /// The line holding byte `pos`; a terminator belongs to the line it ends.
    pub(crate) fn line_of(&self, pos: usize) -> usize {
        self.starts.partition_point(|&s| s <= pos).saturating_sub(1)
    }

    /// Where the line after `line` starts, or the text's end.
    pub(crate) fn next_line_start(&self, line: usize) -> usize {
        self.starts
            .get(line + 1)
            .copied()
            .unwrap_or(self.text.len())
    }

    /// The lines in `lines`, without the last one's terminator.
    pub(crate) fn text_span(&self, lines: RangeInclusive<usize>) -> &'t str {
        let start = self
            .starts
            .get(*lines.start())
            .copied()
            .unwrap_or(self.text.len());
        let end = self.next_line_start(*lines.end()).max(start);
        self.text
            .get(start..end)
            .unwrap_or_default()
            .trim_end_matches(['\r', '\n'])
    }

    pub(crate) fn line_text(&self, line: usize) -> &'t str {
        self.text_span(line..=line)
    }
}
