use super::ruleset::RuleId;

/// A set of rules of one [`RuleSet`](super::RuleSet). Ids outside the set's size are never
/// contained, so a plan from another rule set cannot index out of bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RuleBits {
    words: Box<[u64]>,
}

impl RuleBits {
    pub(crate) fn new(rules: usize) -> Self {
        Self {
            words: vec![0; rules.div_ceil(64)].into_boxed_slice(),
        }
    }

    pub(crate) fn insert(&mut self, id: RuleId) {
        let (w, b) = split(id);
        if let Some(word) = self.words.get_mut(w) {
            *word |= b;
        }
    }

    pub(crate) fn contains(&self, id: RuleId) -> bool {
        let (w, b) = split(id);
        self.words.get(w).is_some_and(|word| word & b != 0)
    }

    pub(crate) fn union_with(&mut self, other: &Self) {
        for (a, b) in self.words.iter_mut().zip(other.words.iter()) {
            *a |= b;
        }
    }

    pub(crate) fn intersect_with(&mut self, other: &Self) {
        for (i, a) in self.words.iter_mut().enumerate() {
            *a &= other.words.get(i).copied().unwrap_or(0);
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.words.iter().map(|w| w.count_ones() as usize).sum()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }

    /// Ascending.
    pub(crate) fn iter(&self) -> impl Iterator<Item = RuleId> + '_ {
        self.words.iter().enumerate().flat_map(|(i, &word)| {
            let mut rest = word;
            std::iter::from_fn(move || {
                if rest == 0 {
                    return None;
                }
                let bit = rest.trailing_zeros() as usize;
                rest &= rest - 1;
                u16::try_from(i * 64 + bit).ok().map(RuleId)
            })
        })
    }
}

fn split(id: RuleId) -> (usize, u64) {
    let i = usize::from(id.0);
    (i / 64, 1 << (i % 64))
}

/// Directory Discard rules ignored for one walk: the ones that match the scan root itself,
/// so a root is never pruned by its own path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleMask(Option<RuleBits>);

impl RuleMask {
    pub const EMPTY: Self = Self(None);

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.as_ref().is_none_or(RuleBits::is_empty)
    }

    pub(crate) fn from_bits(bits: RuleBits) -> Self {
        if bits.is_empty() {
            Self::EMPTY
        } else {
            Self(Some(bits))
        }
    }

    pub(crate) fn contains(&self, id: RuleId) -> bool {
        self.0.as_ref().is_some_and(|b| b.contains(id))
    }
}
