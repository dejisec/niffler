//! Byte counts as people type them: `123`, `4k`, `2M`, `1G` (binary multiples).

const UNITS: [(u32, char); 3] = [(30, 'G'), (20, 'M'), (10, 'k')];

/// A plain number with an optional `k`, `M` or `G`, in either case.
pub fn parse_size(s: &str) -> Result<u64, String> {
    let (digits, shift) = UNITS
        .into_iter()
        .find_map(|(shift, unit)| {
            let digits = s.strip_suffix(|c: char| c.eq_ignore_ascii_case(&unit))?;
            Some((digits, shift))
        })
        .unwrap_or((s, 0));
    let invalid = || format!("size must be a number such as 4096, 4k or 2M, got {s}");
    if digits.starts_with('+') {
        return Err(invalid());
    }
    let n: u64 = digits.parse().map_err(|_| invalid())?;
    n.checked_mul(1 << shift)
        .ok_or_else(|| format!("size {s} is too large"))
}

/// The shortest exact form [`parse_size`] reads back: `1M`, `1536k`, `1000`.
#[must_use]
pub fn format_size(n: u64) -> String {
    UNITS
        .into_iter()
        .find(|(shift, _)| n > 0 && n.is_multiple_of(1 << shift))
        .map_or_else(
            || n.to_string(),
            |(shift, unit)| format!("{}{unit}", n >> shift),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_binary_multiples_and_print_in_their_shortest_exact_form() {
        for (text, n, shown) in [
            ("0", 0, "0"),
            ("123", 123, "123"),
            ("4k", 4096, "4k"),
            ("4096", 4096, "4k"),
            ("1536K", 1_572_864, "1536k"),
            ("2m", 2 << 20, "2M"),
            ("1024M", 1 << 30, "1G"),
        ] {
            assert_eq!(parse_size(text), Ok(n), "{text}");
            assert_eq!(format_size(n), shown, "{text}");
            assert_eq!(parse_size(shown), Ok(n), "{shown}");
        }
        for text in ["", "k", "-1", "+1k", "1.5M", "1MB", "1 M", "99999999999G"] {
            assert!(parse_size(text).is_err(), "{text}");
        }
    }
}
