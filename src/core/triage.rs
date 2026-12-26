use std::borrow::Cow;
use std::fmt;
use std::str::FromStr;

/// Severity of a finding, ordered `Green < Yellow < Red < Black`.
///
/// No `clap::ValueEnum`: the binary parses CLI values with `FromStr`. Serialization is
/// lowercase; deserialization goes through the ASCII case-insensitive `FromStr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Triage {
    Green = 0,
    Yellow = 1,
    Red = 2,
    Black = 3,
}

impl Triage {
    pub const ALL_DESC: [Self; 4] = [Self::Black, Self::Red, Self::Yellow, Self::Green];

    #[must_use]
    pub const fn rank(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn from_rank(rank: i64) -> Option<Self> {
        match rank {
            0 => Some(Self::Green),
            1 => Some(Self::Yellow),
            2 => Some(Self::Red),
            3 => Some(Self::Black),
            _ => None,
        }
    }

    /// Machine form: serde, URLs, CSS classes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Green => "green",
            Self::Yellow => "yellow",
            Self::Red => "red",
            Self::Black => "black",
        }
    }

    /// Terminal form: TUI, line output, shell.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Green => "GREEN",
            Self::Yellow => "YELLOW",
            Self::Red => "RED",
            Self::Black => "BLACK",
        }
    }

    /// Prose form: web, Markdown.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Green => "Green",
            Self::Yellow => "Yellow",
            Self::Red => "Red",
            Self::Black => "Black",
        }
    }
}

impl fmt::Display for Triage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.title())
    }
}

impl FromStr for Triage {
    type Err = UnknownTriage;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL_DESC
            .into_iter()
            .find(|t| t.as_str().eq_ignore_ascii_case(s))
            .ok_or_else(|| UnknownTriage(s.to_owned()))
    }
}

impl<'de> serde::Deserialize<'de> for Triage {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <Cow<'de, str>>::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unknown triage level {0:?} (expected black, red, yellow or green)")]
pub struct UnknownTriage(pub String);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_level_reads_in_any_case_and_an_unknown_one_lists_the_choices() {
        for t in Triage::ALL_DESC {
            for text in [t.as_str(), t.label(), t.title()] {
                let json = format!("\"{text}\"");
                assert_eq!(serde_json::from_str::<Triage>(&json).unwrap(), t, "{text}");
            }
        }
        for bad in ["purple", "", " red"] {
            assert_eq!(
                bad.parse::<Triage>().unwrap_err().to_string(),
                format!("unknown triage level {bad:?} (expected black, red, yellow or green)")
            );
        }
    }
}
