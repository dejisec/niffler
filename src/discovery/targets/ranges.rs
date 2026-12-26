//! Sorted, disjoint, non-adjacent inclusive intervals over `u32` (IPv4) and `u128` (IPv6).

use std::ops::RangeInclusive;

pub(super) trait Point: Copy + Ord {
    fn next(self) -> Option<Self>;
    fn prev(self) -> Option<Self>;
    /// `end - start + 1`, saturating.
    fn span(start: Self, end: Self) -> u128;
}

impl Point for u32 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
    fn prev(self) -> Option<Self> {
        self.checked_sub(1)
    }
    fn span(start: Self, end: Self) -> u128 {
        u128::from(end - start) + 1
    }
}

impl Point for u128 {
    fn next(self) -> Option<Self> {
        self.checked_add(1)
    }
    fn prev(self) -> Option<Self> {
        self.checked_sub(1)
    }
    fn span(start: Self, end: Self) -> u128 {
        (end - start).saturating_add(1)
    }
}

pub(super) fn merge<T: Point>(mut v: Vec<RangeInclusive<T>>) -> Vec<RangeInclusive<T>> {
    v.sort_unstable_by_key(|r| *r.start());
    let mut out: Vec<RangeInclusive<T>> = Vec::with_capacity(v.len());
    for r in v {
        if let Some(last) = out.last_mut()
            && last.end().next().is_none_or(|after| *r.start() <= after)
        {
            if r.end() > last.end() {
                *last = *last.start()..=*r.end();
            }
            continue;
        }
        out.push(r);
    }
    out
}

/// `a` minus `b`; both merged.
pub(super) fn subtract<T: Point>(
    a: &[RangeInclusive<T>],
    b: &[RangeInclusive<T>],
) -> Vec<RangeInclusive<T>> {
    let mut out = Vec::with_capacity(a.len());
    let mut j = 0;
    for r in a {
        let (mut start, end) = (*r.start(), *r.end());
        while j < b.len() && b[j].end() < &start {
            j += 1;
        }
        let mut k = j;
        let mut alive = true;
        while alive && k < b.len() && *b[k].start() <= end {
            let cut = &b[k];
            if *cut.start() > start
                && let Some(before) = cut.start().prev()
            {
                out.push(start..=before);
            }
            match cut.end().next() {
                Some(after) if *cut.end() < end => start = after,
                _ => alive = false,
            }
            k += 1;
        }
        if alive {
            out.push(start..=end);
        }
    }
    out
}

pub(super) fn contains<T: Point>(v: &[RangeInclusive<T>], x: T) -> bool {
    let i = v.partition_point(|r| *r.start() <= x);
    i > 0 && x <= *v[i - 1].end()
}

pub(super) fn count<T: Point>(v: &[RangeInclusive<T>]) -> u128 {
    v.iter().fold(0u128, |n, r| {
        n.saturating_add(T::span(*r.start(), *r.end()))
    })
}
