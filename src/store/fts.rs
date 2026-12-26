/// Turns free user text into an FTS5 expression: every whitespace-separated token becomes a
/// quoted phrase (so no input is FTS syntax), the last one a prefix query, all ANDed. `None`
/// when there is nothing to search for. FTS5 stops reading at a NUL, so it becomes a space, which
/// is how the index splits it.
pub(crate) fn fts_match_expr(input: &str) -> Option<String> {
    let tokens: Vec<_> = input.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(input.len() + 4 * tokens.len());
    for (i, t) in tokens.iter().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push('"');
        out.push_str(&t.replace('"', "\"\"").replace('\0', " "));
        out.push('"');
    }
    out.push('*');
    Some(out)
}
