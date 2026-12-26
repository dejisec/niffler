use std::ops::Range;

use crate::classifier::HitSpan;
use crate::core::Evidence;
use crate::core::display::escape_bytes_into;

/// Longer matches are shown as their first and last `MATCH_CAP / 2` bytes around an ellipsis.
pub(crate) const MATCH_CAP: usize = 256;
/// Context per side, whatever the rule says.
pub(crate) const MAX_CONTEXT_BYTES: usize = 4096;
const ELLIPSIS: &str = "\u{2026}";

/// Input ranges; `mark` is the highlighted one.
struct Layout {
    before: Range<usize>,
    head: Range<usize>,
    tail: Option<Range<usize>>,
    after: Range<usize>,
    mark: Range<usize>,
}

impl Layout {
    fn new(
        len: usize,
        span: &HitSpan,
        context_bytes: usize,
        boundary: impl Fn(usize) -> bool,
    ) -> Self {
        let floor = |mut i: usize| {
            while !boundary(i) {
                i -= 1;
            }
            i
        };
        let ceil = |mut i: usize| {
            while !boundary(i) {
                i += 1;
            }
            i
        };
        let end = floor(span.matched.end.min(len));
        let start = floor(span.matched.start.min(end));
        let window = context_bytes.min(MAX_CONTEXT_BYTES);
        let before = ceil(start.saturating_sub(window))..start;
        let after = end..floor(end.saturating_add(window).min(len));
        let (head, tail) = if end - start > MATCH_CAP {
            let half = MATCH_CAP / 2;
            (start..floor(start + half), Some(ceil(end - half)..end))
        } else {
            (start..end, None)
        };
        let shown = |s: &Range<usize>| match &tail {
            None => true,
            Some(tail) => s.end <= head.end || s.start >= tail.start,
        };
        let mark = span
            .secret
            .clone()
            .filter(|s| {
                start <= s.start
                    && s.start < s.end
                    && s.end <= end
                    && boundary(s.start)
                    && boundary(s.end)
            })
            .filter(shown)
            .unwrap_or(start..end);
        Self {
            before,
            head,
            tail,
            after,
            mark,
        }
    }

    fn render(&self, push: impl Fn(&mut String, Range<usize>)) -> Evidence {
        let mut out = String::new();
        let marks = [self.mark.start, self.mark.end];
        let mut at = [None, None];
        let pieces = [
            Some(self.before.clone()),
            Some(self.head.clone()),
            self.tail.clone(),
            Some(self.after.clone()),
        ];
        for (i, piece) in pieces.into_iter().enumerate() {
            let Some(piece) = piece else { continue };
            if i == 2 {
                out.push_str(ELLIPSIS);
            }
            let mut from = piece.start;
            for (slot, &p) in at.iter_mut().zip(&marks) {
                if slot.is_none() && from <= p && p <= piece.end {
                    push(&mut out, from..p);
                    from = p;
                    *slot = Some(out.len());
                }
            }
            push(&mut out, from..piece.end);
        }
        let span = match at {
            [Some(s), Some(e)] => Some(s..e),
            _ => None,
        };
        Evidence::new(out, span)
    }
}

/// Raw text around the accepted match of a `SpanBase::Text` hit, at most `context_bytes`
/// (capped at [`MAX_CONTEXT_BYTES`]) each side, snapped inward to char boundaries; the span
/// covers the secret group if the pattern has one, else the match. Nothing is sanitized here.
#[must_use]
pub(crate) fn excerpt(text: &str, span: &HitSpan, context_bytes: usize) -> Evidence {
    Layout::new(text.len(), span, context_bytes, |i| {
        text.is_char_boundary(i)
    })
    .render(|out, r| out.push_str(text.get(r).unwrap_or_default()))
}

/// As [`excerpt`] for a `SpanBase::Raw` hit, `escape_bytes`-escaped into one string with the
/// span computed on the escaped text.
#[must_use]
pub(crate) fn excerpt_bytes(raw: &[u8], span: &HitSpan, context_bytes: usize) -> Evidence {
    Layout::new(raw.len(), span, context_bytes, |_| true)
        .render(|out, r| escape_bytes_into(out, raw.get(r).unwrap_or_default()))
}

#[cfg(test)]
mod tests;
