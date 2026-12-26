//! Fuzzy search over entry metadata (never over passwords).
use nucleo_matcher::pattern::{CaseMatching, Normalization, Pattern};
use nucleo_matcher::{Config, Matcher, Utf32Str};

use crate::db::EntryRef;

/// Wiped on drop and sized exactly (a growing `format!` would free copies of
/// possibly protected Title/UserName/URL text).
pub fn haystack(e: &EntryRef) -> zeroize::Zeroizing<String> {
    let parts = [&e.title, &e.username, &e.url, &e.tags, &e.group_path];
    let mut h = zeroize::Zeroizing::new(String::with_capacity(parts.iter().map(|p| p.len() + 1).sum()));
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            h.push(' ');
        }
        h.push_str(p);
    }
    h
}

/// Indices of matching entries, best first. Empty term = all, in order.
pub fn rank(entries: &[EntryRef], term: &str) -> Vec<usize> {
    if term.trim().is_empty() {
        return (0..entries.len()).collect();
    }
    let mut m = Matcher::new(Config::DEFAULT);
    let p = Pattern::parse(term, CaseMatching::Ignore, Normalization::Smart);
    let max_len = entries
        .iter()
        .map(|e| e.title.len() + e.username.len() + e.url.len() + e.tags.len() + e.group_path.len() + 4)
        .max()
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(max_len);
    let mut hits: Vec<(u32, usize)> = entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| {
            let h = haystack(e);
            p.score(Utf32Str::new(&h, &mut buf), &mut m).map(|s| (s, i))
        })
        .collect();
    zeroize::Zeroize::zeroize(&mut buf);
    hits.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    hits.into_iter().map(|(_, i)| i).collect()
}
