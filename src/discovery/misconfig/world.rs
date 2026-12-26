use crate::core::inventory::CheckStatus;

const OPEN_GROUPS: [&str; 6] = ["*", "0.0.0.0/0", "0/0", "::/0", "(everyone)", "everyone"];
const SHOWN_GROUPS: usize = 8;

/// Only literal "everyone" forms count: host names, wildcard domains and netgroups are never
/// matched against our own address.
#[must_use]
pub fn check_world_export(groups: &[String]) -> (CheckStatus, String) {
    if groups.is_empty() {
        return (
            CheckStatus::Indicated,
            "no client restriction in MOUNT export list".to_owned(),
        );
    }
    if let Some(g) = groups
        .iter()
        .map(|g| g.trim())
        .find(|g| OPEN_GROUPS.contains(&g.to_ascii_lowercase().as_str()))
    {
        return (CheckStatus::Indicated, format!("open to {g}"));
    }
    let mut shown = groups[..groups.len().min(SHOWN_GROUPS)].join(", ");
    if groups.len() > SHOWN_GROUPS {
        shown.push_str(", …");
    }
    (CheckStatus::NotDetected, format!("restricted to: {shown}"))
}
