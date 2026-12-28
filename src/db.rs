//! Typed view over the KeePass XML tree: groups, entries, history, recycle bin.
//!
//! Entries and groups are addressed by UUID (base64 in the XML). Every edit
//! goes through these helpers so history, timestamps and DeletedObjects are
//! maintained the way KeePassXC expects.

use base64::Engine;

use crate::error::{Error, Result};
use crate::format::Database;
use crate::secret::Protected;
use crate::xml::{Element, Node};

pub const STD_FIELDS: [&str; 5] = ["Title", "UserName", "Password", "URL", "Notes"];

pub fn is_sensitive_field(key: &str) -> bool {
    matches!(
        key,
        "Password"
            | "otp"
            | "TOTP Seed"
            | "TimeOtp-Secret-Base32"
            | "TimeOtp-Secret-Hex"
            | "TimeOtp-Secret-Base64"
            | "TimeOtp-Secret-Utf8"
    )
}

pub fn b64(d: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(d)
}

pub fn new_uuid() -> String {
    b64(&crate::rng::bytes::<16>())
}

pub fn uuid_hex(stored_b64: &str) -> String {
    match base64::engine::general_purpose::STANDARD.decode(stored_b64.trim()) {
        Ok(b) if b.len() == 16 => hex::encode(b),
        _ => stored_b64.to_string(),
    }
}

pub fn uuid_matches(stored_b64: &str, query: &str) -> bool {
    if stored_b64 == query {
        return true;
    }
    let q = query.trim();
    let hex_only: String = q.chars().filter(|&c| c != '-').collect();
    if hex_only.len() != 32 || !hex_only.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    let Ok(q_bytes) = hex::decode(&hex_only) else { return false };
    let Ok(s_bytes) = base64::engine::general_purpose::STANDARD.decode(stored_b64.trim()) else { return false };
    s_bytes == q_bytes
}

const EPOCH_OFFSET: i64 = 62_135_596_800;

pub fn now_unix() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

pub fn now_kdbx4() -> String {
    time_kdbx4(now_unix())
}

pub fn time_kdbx4(unix_secs: i64) -> String {
    b64(&unix_secs.saturating_add(EPOCH_OFFSET).to_le_bytes())
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(m);
    let d = u64::from(d);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

fn civil_from_days(z: i64) -> Option<(i64, u32, u32)> {
    let z = z.checked_add(719_468)?;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = era.checked_mul(400)?.checked_add(yoe as i64)?;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y.checked_add(i64::from(m <= 2))?;
    Some((y, m as u32, d as u32))
}

fn split_utc(unix_secs: i64) -> Option<(i64, u32, u32, u32, u32, u32)> {
    let days = unix_secs.div_euclid(86_400);
    let tod = unix_secs.rem_euclid(86_400) as u32;
    let (y, m, d) = civil_from_days(days)?;
    Some((y, m, d, tod / 3600, (tod % 3600) / 60, tod % 60))
}

pub fn format_utc(unix_secs: i64) -> String {
    match split_utc(unix_secs) {
        Some((y, m, d, hh, mm, _)) => format!("{y:04}-{m:02}-{d:02} {hh:02}:{mm:02} UTC"),
        None => String::new(),
    }
}

pub fn format_utc_compact(unix_secs: i64) -> String {
    match split_utc(unix_secs) {
        Some((y, m, d, hh, mm, ss)) => format!("{y:04}{m:02}{d:02}-{hh:02}{mm:02}{ss:02}"),
        None => "00000000-000000".into(),
    }
}

fn parse_rfc3339(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    if !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let dig = |r: std::ops::Range<usize>| -> Option<u32> {
        let sl = s.get(r)?;
        if sl.bytes().all(|c| c.is_ascii_digit()) {
            sl.parse().ok()
        } else {
            None
        }
    };
    let y = i64::from(dig(0..4)?);
    let mo = dig(5..7)?;
    let d = dig(8..10)?;
    let hh = dig(11..13)?;
    let mm = dig(14..16)?;
    let ss = dig(17..19)?;
    if !(1..=12).contains(&mo) || d == 0 || d > days_in_month(y, mo) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let mut i = 19usize;
    if b.get(i) == Some(&b'.') {
        i += 1;
        let frac_start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        if i == frac_start {
            return None;
        }
    }
    let tz_offset: i64 = match b.get(i).copied()? {
        b'Z' | b'z' if i + 1 == b.len() => 0,
        sign @ (b'+' | b'-') if i + 6 == b.len() && b[i + 3] == b':' => {
            let th = dig(i + 1..i + 3)?;
            let tm = dig(i + 4..i + 6)?;
            if th > 23 || tm > 59 {
                return None;
            }
            let off = i64::from(th) * 3600 + i64::from(tm) * 60;
            if sign == b'+' { off } else { -off }
        }
        _ => return None,
    };
    let days = days_from_civil(y, mo, d);
    let sec = i64::from(hh) * 3600 + i64::from(mm) * 60 + i64::from(ss.min(59));
    days.checked_mul(86_400)?.checked_add(sec)?.checked_sub(tz_offset)
}

pub fn parse_time(s: &str) -> Option<i64> {
    let s = s.trim();
    if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(s) {
        if b.len() == 8 {
            let secs = i64::from_le_bytes(b.try_into().ok()?).checked_sub(EPOCH_OFFSET)?;
            split_utc(secs)?;
            return Some(secs);
        }
    }
    parse_rfc3339(s)
}

/// Path of child indices from the KeePassFile root to an element.
pub type Path = Vec<usize>;

#[derive(Clone, Debug)]
pub struct EntryRef {
    pub path: Path,
    pub uuid: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub title_protected: bool,
    pub username_protected: bool,
    pub url_protected: bool,
    pub group_path: String,
    pub tags: String,
    pub expired: bool,
    pub has_totp: bool,
    pub has_attachments: bool,
}

/// Title/UserName/URL may be protected fields (ProtectTitle/UserName/URL or a
/// per-value flag); the list copies are rebuilt on every refresh, so wipe them.
impl Drop for EntryRef {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.title.zeroize();
        self.username.zeroize();
        self.url.zeroize();
    }
}

#[derive(Clone, Debug)]
pub struct GroupRef {
    pub path: Path,
    pub uuid: String,
    pub name: String,
    pub depth: usize,
    pub entry_count: usize,
    pub is_recycle_bin: bool,
}

pub fn get<'a>(root: &'a Element, path: &[usize]) -> Option<&'a Element> {
    let mut e = root;
    for &i in path {
        match e.children.get(i)? {
            Node::Elem(c) => e = c,
            _ => return None,
        }
    }
    Some(e)
}

pub fn get_mut<'a>(root: &'a mut Element, path: &[usize]) -> Option<&'a mut Element> {
    let mut e = root;
    for &i in path {
        match e.children.get_mut(i)? {
            Node::Elem(c) => e = c,
            _ => return None,
        }
    }
    Some(e)
}

fn child_index(e: &Element, name: &str) -> Option<usize> {
    e.children.iter().position(|n| matches!(n, Node::Elem(c) if c.name == name))
}

/// Field value of an entry (secret fields revealed).
pub fn field(entry: &Element, key: &str) -> Option<zeroize::Zeroizing<String>> {
    for s in entry.children_named("String") {
        if s.child_text("Key").as_deref() == Some(key) {
            let v = s.child("Value")?;
            return Some(match &v.secret {
                Some(p) => p.reveal_string(),
                None => zeroize::Zeroizing::new(v.text()),
            });
        }
    }
    None
}

pub fn field_is_protected(entry: &Element, key: &str) -> bool {
    field_secret(entry, key).is_some()
}

/// Returns the in-memory session-key-encrypted value of a protected field without decrypting it.
pub fn field_secret<'a>(entry: &'a Element, key: &str) -> Option<&'a Protected> {
    entry
        .children_named("String")
        .find(|s| s.child_text("Key").as_deref() == Some(key))
        .and_then(|s| s.child("Value"))
        .and_then(|v| v.secret.as_ref())
}

pub fn field_names(entry: &Element) -> Vec<String> {
    entry.children_named("String").filter_map(|s| s.child_text("Key")).collect()
}

pub fn plain_field(entry: &Element, key: &str) -> String {
    field(entry, key).map(|z| String::clone(&z)).unwrap_or_default()
}

pub fn set_field(entry: &mut Element, key: &str, value: &str, protect: bool) {
    let key_c = crate::xml::strip_invalid_xml(key);
    let key = key_c.as_ref();
    let value_owned = match crate::xml::strip_invalid_xml(value) {
        std::borrow::Cow::Borrowed(_) => None,
        std::borrow::Cow::Owned(s) => Some(zeroize::Zeroizing::new(s)),
    };
    let value = value_owned.as_deref().map_or(value, String::as_str);
    let idx = entry
        .children
        .iter()
        .position(|n| matches!(n, Node::Elem(s) if s.name == "String" && s.child_text("Key").as_deref() == Some(key)));
    let mut v = Element::new("Value");
    if protect {
        v.set_attr("Protected", "True");
        v.secret = Some(Protected::from_str(value));
    } else if !value.is_empty() {
        v.children.push(Node::Text(value.to_string()));
    }
    match idx {
        Some(i) => {
            if let Node::Elem(s) = &mut entry.children[i] {
                s.remove_children_named("Value");
                s.children.push(Node::Elem(v));
            }
        }
        None => {
            let mut s = Element::new("String");
            s.children.push(Node::Elem(Element::with_text("Key", key)));
            s.children.push(Node::Elem(v));
            // Insert after the last existing String to keep KeePassXC's order.
            let pos = entry
                .children
                .iter()
                .rposition(|n| matches!(n, Node::Elem(c) if c.name == "String"))
                .map(|p| p + 1)
                .or_else(|| child_index(entry, "AutoType"))
                .or_else(|| child_index(entry, "History"))
                .unwrap_or(entry.children.len());
            entry.children.insert(pos, Node::Elem(s));
        }
    }
}

pub fn remove_field(entry: &mut Element, key: &str) {
    entry.children.retain_mut(|n| {
        if let Node::Elem(s) = n {
            if s.name == "String" && s.child_text("Key").as_deref() == Some(key) {
                s.wipe();
                return false;
            }
        }
        true
    });
}

impl Database {
    pub fn meta(&self) -> Option<&Element> {
        self.root.child("Meta")
    }

    pub fn db_name(&self) -> String {
        self.meta().and_then(|m| m.child_text("DatabaseName")).unwrap_or_default()
    }

    pub fn root_group_path(&self) -> Result<Path> {
        let ri = child_index(&self.root, "Root").ok_or_else(|| Error::Format("no Root".into()))?;
        let root = get(&self.root, &[ri]).unwrap();
        let gi = child_index(root, "Group").ok_or_else(|| Error::Format("no root group".into()))?;
        Ok(vec![ri, gi])
    }

    pub fn recycle_bin_uuid(&self) -> Option<String> {
        let m = self.meta()?;
        let enabled = m.child_text("RecycleBinEnabled").map_or(true, |v| v.eq_ignore_ascii_case("true"));
        if !enabled {
            return None;
        }
        let u = m.child_text("RecycleBinUUID").filter(|u| u != "AAAAAAAAAAAAAAAAAAAAAA==")?;
        // A bin that is the root group would make every delete permanent and
        // hide every entry from lists: treat it as "no bin" (a real one is
        // created on the next delete).
        let root_uuid = self.root_group_path().ok().and_then(|p| get(&self.root, &p)?.child_text("UUID"));
        (root_uuid.as_deref() != Some(u.as_str())).then_some(u)
    }

    pub fn protect_default(&self, key: &str) -> bool {
        let tag = match key {
            "Title" => "ProtectTitle",
            "UserName" => "ProtectUserName",
            "Password" => "ProtectPassword",
            "URL" => "ProtectURL",
            "Notes" => "ProtectNotes",
            _ => return false,
        };
        self.meta()
            .and_then(|m| m.child("MemoryProtection"))
            .and_then(|mp| mp.child_text(tag))
            .map_or(key == "Password", |v| v.eq_ignore_ascii_case("true"))
    }

    /// Depth-first list of groups (root first).
    pub fn groups(&self) -> Vec<GroupRef> {
        let mut out = Vec::new();
        let rb = self.recycle_bin_uuid();
        if let Ok(p) = self.root_group_path() {
            walk_groups(&self.root, p, 0, rb.as_deref(), &mut out);
        }
        out
    }

    /// Entries directly in a group (no recursion), or all entries when `group`
    /// is None (excluding the recycle bin unless `include_bin`).
    pub fn entries(&self, group: Option<&[usize]>, include_bin: bool) -> Vec<EntryRef> {
        let mut out = Vec::new();
        let rb = self.recycle_bin_uuid();
        let now = now_unix();
        match group {
            Some(g) => {
                if let Some(ge) = get(&self.root, g) {
                    let gp = group_display_path(&self.root, g);
                    collect_entries(ge, g.to_vec(), &gp, now, &mut out);
                }
            }
            None => {
                if let Ok(p) = self.root_group_path() {
                    walk_all_entries(&self.root, p, String::new(), rb.as_deref(), include_bin, now, &mut out);
                }
            }
        }
        out
    }

    pub fn entries_recursive(&self, group: &[usize], include_bin: bool) -> Vec<EntryRef> {
        let mut out = Vec::new();
        let rb = self.recycle_bin_uuid();
        let now = now_unix();
        let gp = group_display_path(&self.root, group);
        let in_bin = include_bin
            || rb.as_deref().is_some_and(|u| {
                (1..=group.len())
                    .any(|n| get(&self.root, &group[..n]).and_then(|g| g.child_text("UUID")).as_deref() == Some(u))
            });
        walk_all_entries(&self.root, group.to_vec(), gp, rb.as_deref(), in_bin, now, &mut out);
        out
    }

    pub fn entry(&self, path: &[usize]) -> Option<&Element> {
        get(&self.root, path).filter(|e| e.name == "Entry")
    }

    pub fn find_entry_by_uuid(&self, uuid: &str) -> Option<Path> {
        self.entries(None, true).into_iter().find(|e| uuid_matches(&e.uuid, uuid)).map(|e| e.path.clone())
    }

    pub fn resolve_entry(&self, spec: &str) -> Result<Path> {
        if let Some(p) = self.find_entry_by_uuid(spec) {
            return Ok(p);
        }
        let anchored = spec.starts_with('/');
        let spec_t = spec.trim_start_matches('/');
        let all = self.entries(None, false);
        let match_fn = |e: &&EntryRef| {
            let full =
                if e.group_path.is_empty() { e.title.clone() } else { format!("{}/{}", e.group_path, e.title) };
            if anchored {
                full == spec_t
            } else {
                full == spec_t || e.title == spec_t
            }
        };
        let mut hits: Vec<&EntryRef> = all.iter().filter(match_fn).collect();
        let all_with_bin;
        if hits.is_empty() && spec_t.contains('/') {
            all_with_bin = self.entries(None, true);
            hits = all_with_bin
                .iter()
                .filter(|e| {
                    let full = if e.group_path.is_empty() {
                        e.title.clone()
                    } else {
                        format!("{}/{}", e.group_path, e.title)
                    };
                    full == spec_t
                })
                .collect();
        }
        match hits.len() {
            0 => Err(Error::NotFound(format!("no entry matches '{spec}'"))),
            1 => Ok(hits[0].path.clone()),
            n => {
                let candidates: Vec<String> = hits
                    .iter()
                    .take(5)
                    .map(|e| {
                        let title = if e.title_protected { "••••••••" } else { e.title.as_str() };
                        let full =
                            if e.group_path.is_empty() { title.to_string() } else { format!("{}/{title}", e.group_path) };
                        format!("{full} [{}]", uuid_hex(&e.uuid))
                    })
                    .collect();
                let more = if n > 5 { ", …" } else { "" };
                Err(Error::Other(format!(
                    "'{spec}' is ambiguous ({n} entries: {}{more}); use /Title, Group/Title, or the UUID",
                    candidates.join(", ")
                )))
            }
        }
    }

    pub fn resolve_field_ref(&self, entry: &Element, value: &str) -> zeroize::Zeroizing<String> {
        self.resolve_field_ref_checked(Some(entry), value).0
    }

    pub fn resolve_field_ref_checked(
        &self,
        entry: Option<&Element>,
        value: &str,
    ) -> (zeroize::Zeroizing<String>, bool) {
        const MAX_REF_EXPAND: usize = 1 << 20;
        let mut touched_protected = false;
        let mut budget = MAX_REF_EXPAND;
        let out = self.resolve_field_ref_inner(entry, value, 0, &mut touched_protected, &mut budget);
        (out, touched_protected)
    }

    fn resolve_field_ref_inner(
        &self,
        entry: Option<&Element>,
        value: &str,
        depth: usize,
        touched_protected: &mut bool,
        budget: &mut usize,
    ) -> zeroize::Zeroizing<String> {
        let floor_utf8 = |s: &str, max: usize| {
            let mut n = max.min(s.len());
            while !s.is_char_boundary(n) {
                n -= 1;
            }
            n
        };
        if depth >= 4 || !value.contains('{') || *budget == 0 {
            let take = floor_utf8(value, *budget);
            *budget = budget.saturating_sub(take);
            return zeroize::Zeroizing::new(value[..take].to_string());
        }
        let mut out = zeroize::Zeroizing::new(String::with_capacity(value.len().min(*budget)));
        let push_bounded = |out: &mut zeroize::Zeroizing<String>, budget: &mut usize, s: &str| {
            let take = floor_utf8(s, *budget);
            out.push_str(&s[..take]);
            *budget = budget.saturating_sub(take);
        };
        let mut rest = value;
        while let Some(start) = rest.find('{') {
            push_bounded(&mut out, budget, &rest[..start]);
            if *budget == 0 {
                return out;
            }
            let after = &rest[start + 1..];
            let Some(end) = after.find('}') else {
                push_bounded(&mut out, budget, &rest[start..]);
                return out;
            };
            let token = &after[..end];
            if let Some(spec) = token.strip_prefix("REF:") {
                if let Some(resolved) = self.eval_ref_token(spec, depth + 1, touched_protected, budget) {
                    out.push_str(&resolved);
                } else {
                    push_bounded(&mut out, budget, &rest[start..=start + 1 + end]);
                }
            } else if let Some(custom) = token.strip_prefix("S:") {
                if let Some(e) = entry {
                    if let Some(v) = field(e, custom) {
                        if field_is_protected(e, custom) || is_sensitive_field(custom) {
                            *touched_protected = true;
                        }
                        let expanded =
                            self.resolve_field_ref_inner(Some(e), &v, depth + 1, touched_protected, budget);
                        out.push_str(&expanded);
                    } else {
                        push_bounded(&mut out, budget, &rest[start..=start + 1 + end]);
                    }
                } else {
                    push_bounded(&mut out, budget, &rest[start..=start + 1 + end]);
                }
            } else if token.eq_ignore_ascii_case("TOTP") {
                if let Some(t) = entry.and_then(crate::totp::Totp::from_entry) {
                    *touched_protected = true;
                    push_bounded(&mut out, budget, &t.now().0);
                } else {
                    push_bounded(&mut out, budget, &rest[start..=start + 1 + end]);
                }
            } else {
                push_bounded(&mut out, budget, &rest[start..=start + 1 + end]);
            }
            rest = &after[end + 1..];
        }
        push_bounded(&mut out, budget, rest);
        out
    }

    fn eval_ref_token(
        &self,
        spec: &str,
        depth: usize,
        touched_protected: &mut bool,
        budget: &mut usize,
    ) -> Option<zeroize::Zeroizing<String>> {
        let (wanted, rest) = spec.split_once('@')?;
        let (search_in, needle) = rest.split_once(':')?;
        if wanted.len() != 1 || search_in.len() != 1 || needle.is_empty() {
            return None;
        }
        let w = wanted.as_bytes()[0].to_ascii_uppercase();
        let s = search_in.as_bytes()[0].to_ascii_uppercase();
        let target_path = if s == b'I' {
            self.find_entry_by_uuid(needle)?
        } else {
            self.entries(None, false).into_iter().find_map(|er| {
                let e = self.entry(&er.path)?;
                let matched = match s {
                    b'T' => field(e, "Title").is_some_and(|v| v.as_str() == needle),
                    b'U' => field(e, "UserName").is_some_and(|v| v.as_str() == needle),
                    b'P' => field(e, "Password").is_some_and(|v| v.as_str() == needle),
                    b'A' => field(e, "URL").is_some_and(|v| v.as_str() == needle),
                    b'N' => field(e, "Notes").is_some_and(|v| v.as_str() == needle),
                    b'O' => e
                        .children_named("String")
                        .filter_map(|st| st.child_text("Key"))
                        .filter(|k| !STD_FIELDS.contains(&k.as_str()))
                        .any(|k| field(e, &k).is_some_and(|v| v.as_str() == needle)),
                    _ => false,
                };
                matched.then_some(er.path.clone())
            })?
        };
        let target = self.entry(&target_path)?;
        let (raw, is_prot) = match w {
            b'T' => (field(target, "Title")?, field_is_protected(target, "Title")),
            b'U' => (field(target, "UserName")?, field_is_protected(target, "UserName")),
            b'P' => (field(target, "Password")?, true),
            b'A' => (field(target, "URL")?, field_is_protected(target, "URL")),
            b'N' => (field(target, "Notes")?, field_is_protected(target, "Notes")),
            b'I' => (zeroize::Zeroizing::new(uuid_hex(&target.child_text("UUID")?)), false),
            _ => return None,
        };
        if is_prot {
            *touched_protected = true;
        }
        Some(self.resolve_field_ref_inner(Some(target), &raw, depth, touched_protected, budget))
    }

    pub fn resolve_group(&self, spec: &str) -> Result<Path> {
        let spec_t = spec.trim_matches('/');
        if spec_t.is_empty() {
            return self.root_group_path();
        }
        let mut hits = Vec::new();
        for g in self.groups() {
            if uuid_matches(&g.uuid, spec) {
                return Ok(g.path);
            }
            if group_display_path(&self.root, &g.path) == spec_t {
                hits.push(g.path);
            }
        }
        match hits.len() {
            0 => Err(Error::NotFound(format!("no group '{spec}'"))),
            1 => Ok(hits.pop().unwrap_or_default()),
            n => Err(Error::Other(format!("group path '{spec}' is ambiguous ({n} groups); use the group UUID"))),
        }
    }

    fn history_limit(&self) -> usize {
        self.meta()
            .and_then(|m| m.child_text("HistoryMaxItems"))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .map(|n| if n < 0 { usize::MAX } else { usize::try_from(n).unwrap_or(usize::MAX) })
            .unwrap_or(10)
    }

    fn history_max_size(&self) -> u64 {
        self.meta()
            .and_then(|m| m.child_text("HistoryMaxSize"))
            .and_then(|s| s.trim().parse::<i64>().ok())
            .map(|n| if n < 0 { u64::MAX } else { n as u64 })
            .unwrap_or(6 * 1024 * 1024)
    }

    fn approx_entry_bytes(&self, e: &Element, seen_bins: &mut std::collections::HashSet<usize>) -> u64 {
        let mut total = 0u64;
        for s in e.children_named("String") {
            if let Some(k) = s.child_text("Key") {
                total = total.saturating_add(k.len() as u64);
            }
            if let Some(v) = s.child("Value") {
                total = total.saturating_add(match &v.secret {
                    Some(p) => p.len() as u64,
                    None => v.text().len() as u64,
                });
            }
        }
        for b in e.children_named("Binary") {
            if let Some(idx) = b.child("Value").and_then(|v| v.attr("Ref")).and_then(|r| r.parse::<usize>().ok()) {
                if seen_bins.insert(idx) {
                    if let Some(bin) = self.binaries.get(idx) {
                        total = total.saturating_add(bin.data.len() as u64);
                    }
                }
            }
        }
        total
    }

    pub fn edit_entry<F: FnOnce(&mut Element, &Database)>(&mut self, path: &[usize], f: F) -> Result<bool> {
        let limit = self.history_limit();
        let max_size = self.history_max_size();
        let mut snapshot = {
            let e = self.entry(path).ok_or_else(|| Error::Other("entry vanished".into()))?;
            let mut s = e.clone();
            s.remove_children_named("History");
            s
        };
        let mut edited = self.entry(path).ok_or_else(|| Error::Other("entry vanished".into()))?.clone();
        f(&mut edited, self);
        if self.entry(path).is_some_and(|cur| cur.same_as(&edited)) {
            snapshot.wipe();
            edited.wipe();
            return Ok(false);
        }
        let hist_sizes: Vec<u64> = if limit > 0 && max_size < u64::MAX {
            let mut seen_bins = std::collections::HashSet::new();
            for b in edited.children_named("Binary") {
                if let Some(idx) = b.child("Value").and_then(|v| v.attr("Ref")).and_then(|r| r.parse::<usize>().ok()) {
                    seen_bins.insert(idx);
                }
            }
            let existing: Vec<&Element> = edited.child("History").map(|h| h.elems().collect()).unwrap_or_default();
            let mut rev_sizes = Vec::with_capacity(existing.len() + 1);
            rev_sizes.push(self.approx_entry_bytes(&snapshot, &mut seen_bins));
            for he in existing.iter().rev() {
                rev_sizes.push(self.approx_entry_bytes(he, &mut seen_bins));
            }
            rev_sizes.reverse();
            rev_sizes
        } else {
            Vec::new()
        };
        let mut trimmed = false;
        let e = get_mut(&mut self.root, path).ok_or_else(|| Error::Other("entry vanished".into()))?;
        std::mem::replace(e, edited).wipe();
        if let Some(h) = e.child_mut("History").filter(|_| limit == 0) {
            // KeePassXC: HistoryMaxItems=0 keeps no history at all
            snapshot.wipe();
            trimmed = h.elems().next().is_some();
            for c in &mut h.children {
                if let Node::Elem(he) = c {
                    he.wipe();
                }
            }
            h.children.clear();
        } else if limit > 0 {
            let h = e.child_or_insert("History");
            h.children.push(Node::Elem(snapshot));
            let mut drop_n = h.elems().count().saturating_sub(limit);
            if max_size < u64::MAX && hist_sizes.len() > drop_n {
                let mut sum: u64 = hist_sizes[drop_n..].iter().copied().fold(0u64, u64::saturating_add);
                while sum > max_size && drop_n < hist_sizes.len() {
                    sum = sum.saturating_sub(hist_sizes[drop_n]);
                    drop_n += 1;
                }
            }
            if drop_n > 0 {
                // Drop oldest Entry elements (ignoring pretty-printed whitespace text nodes).
                let mut removed = 0usize;
                h.children.retain_mut(|n| {
                    if let Node::Elem(he) = n {
                        if removed < drop_n {
                            he.wipe();
                            removed += 1;
                            return false;
                        }
                    }
                    true
                });
                trimmed = true;
            }
        } else {
            snapshot.wipe();
        }
        touch(e);
        if trimmed {
            self.compact_binaries();
        }
        Ok(true)
    }

    pub fn add_entry(&mut self, group: &[usize], fields: &[(&str, &str)]) -> Result<Path> {
        let with_prot: Vec<(&str, &str, bool)> = fields
            .iter()
            .map(|&(k, v)| (k, v, if STD_FIELDS.contains(&k) { self.protect_default(k) } else { false }))
            .collect();
        self.add_entry_with_protection(group, &with_prot)
    }

    /// Creates a new entry preserving each field's explicit `Protected` flag
    /// (so TOTP `otp` and `Ctrl-P`-protected custom fields are never written
    /// in plaintext XML).
    pub fn add_entry_with_protection(&mut self, group: &[usize], fields: &[(&str, &str, bool)]) -> Result<Path> {
        let mut e = Element::new("Entry");
        e.children.push(Node::Elem(Element::with_text("UUID", &new_uuid())));
        e.children.push(Node::Elem(Element::with_text("IconID", "0")));
        e.children.push(Node::Elem(Element::new("ForegroundColor")));
        e.children.push(Node::Elem(Element::new("BackgroundColor")));
        e.children.push(Node::Elem(Element::new("OverrideURL")));
        e.children.push(Node::Elem(Element::new("Tags")));
        e.children.push(Node::Elem(new_times()));
        for k in STD_FIELDS {
            let (v, p) = fields
                .iter()
                .find(|(fk, _, _)| *fk == k)
                .map(|&(_, v, p)| (v, p))
                .unwrap_or_else(|| ("", self.protect_default(k)));
            set_field(&mut e, k, v, p);
        }
        for &(k, v, p) in fields {
            if !STD_FIELDS.contains(&k) {
                set_field(&mut e, k, v, p);
            }
        }
        let mut at = Element::new("AutoType");
        at.children.push(Node::Elem(Element::with_text("Enabled", "True")));
        at.children.push(Node::Elem(Element::with_text("DataTransferObfuscation", "0")));
        e.children.push(Node::Elem(at));
        e.children.push(Node::Elem(Element::new("History")));
        let g = get_mut(&mut self.root, group).ok_or_else(|| Error::Other("group vanished".into()))?;
        if g.name != "Group" {
            return Err(Error::Other("not a group".into()));
        }
        // Entries go after the group's own fields and before sub-groups.
        let pos =
            g.children.iter().position(|n| matches!(n, Node::Elem(c) if c.name == "Group")).unwrap_or(g.children.len());
        g.children.insert(pos, Node::Elem(e));
        touch(g);
        let mut p = group.to_vec();
        p.push(pos);
        Ok(p)
    }

    pub fn add_group(&mut self, parent: &[usize], name: &str) -> Result<Path> {
        let mut g = Element::new("Group");
        g.children.push(Node::Elem(Element::with_text("UUID", &new_uuid())));
        g.children.push(Node::Elem(Element::with_text("Name", name)));
        g.children.push(Node::Elem(Element::new("Notes")));
        g.children.push(Node::Elem(Element::with_text("IconID", "48")));
        g.children.push(Node::Elem(new_times()));
        g.children.push(Node::Elem(Element::with_text("IsExpanded", "True")));
        g.children.push(Node::Elem(Element::new("DefaultAutoTypeSequence")));
        g.children.push(Node::Elem(Element::with_text("EnableAutoType", "null")));
        g.children.push(Node::Elem(Element::with_text("EnableSearching", "null")));
        g.children.push(Node::Elem(Element::with_text("LastTopVisibleEntry", "AAAAAAAAAAAAAAAAAAAAAA==")));
        let p = get_mut(&mut self.root, parent).ok_or_else(|| Error::Other("group vanished".into()))?;
        p.children.push(Node::Elem(g));
        let idx = p.children.len() - 1;
        touch(p);
        let mut path = parent.to_vec();
        path.push(idx);
        Ok(path)
    }

    /// Deletes an entry: moves it to the recycle bin if enabled (creating the
    /// bin if needed), or removes it permanently (recording DeletedObjects)
    /// when the bin is disabled or the entry is already in the bin.
    /// True if `delete_entry(path)` would delete permanently (bin disabled, or
    /// the entry already lives somewhere under the Recycle Bin).
    pub fn would_delete_permanently(&self, path: &[usize]) -> bool {
        let enabled = self
            .meta()
            .and_then(|m| m.child_text("RecycleBinEnabled"))
            .map_or(true, |v| v.eq_ignore_ascii_case("true"));
        !enabled || self.in_recycle_bin(path)
    }

    /// True if any ancestor group of `path` is the Recycle Bin.
    pub fn in_recycle_bin(&self, path: &[usize]) -> bool {
        let Some(rb) = self.recycle_bin_uuid() else { return false };
        let parent = &path[..path.len().saturating_sub(1)];
        (1..=parent.len())
            .any(|n| get(&self.root, &parent[..n]).and_then(|g| g.child_text("UUID")).as_deref() == Some(rb.as_str()))
    }

    /// Renames a group through the API (bumps its LastModificationTime).
    pub fn rename_group(&mut self, path: &[usize], name: &str) -> Result<()> {
        if name.trim().is_empty() {
            return Err(Error::Other("group name must not be empty".into()));
        }
        let g = get_mut(&mut self.root, path)
            .filter(|g| g.name == "Group")
            .ok_or_else(|| Error::NotFound("group vanished".into()))?;
        g.set_child_text("Name", name);
        touch(g);
        Ok(())
    }

    /// Restores history item `idx` (storage order, oldest first) into the entry,
    /// KeePassXC-style: the current version is pushed into History first, the
    /// UUID and the History list itself are kept. Returns false if identical.
    pub fn restore_history(&mut self, path: &[usize], idx: usize) -> Result<bool> {
        let item = self
            .entry(path)
            .and_then(|e| e.child("History"))
            .and_then(|h| h.elems().nth(idx))
            .cloned()
            .ok_or_else(|| Error::NotFound("history item not found".into()))?;
        self.edit_entry(path, |e, _d| {
            let hist_pos = e.children.iter().position(|n| matches!(n, Node::Elem(c) if c.name == "History"));
            let hist = hist_pos.map(|i| e.children.remove(i));
            let uuid = e.child_text("UUID");
            // where the entry lives now is not part of its content: keep the current move time
            let moved = e.child("Times").and_then(|t| t.child_text("LocationChanged"));
            let mut restored = item;
            restored.remove_children_named("History");
            if let Some(u) = uuid {
                restored.set_child_text("UUID", &u);
            }
            if let (Some(m), Some(t)) = (moved, restored.child_mut("Times")) {
                t.set_child_text("LocationChanged", &m);
            }
            *e = restored;
            if let Some(h) = hist {
                e.children.push(h);
            }
        })
    }

    pub fn delete_history_item(&mut self, path: &[usize], idx: usize) -> Result<bool> {
        let e = get_mut(&mut self.root, path)
            .filter(|e| e.name == "Entry")
            .ok_or_else(|| Error::NotFound("entry vanished".into()))?;
        let Some(h) = e.child_mut("History") else {
            return Ok(false);
        };
        let mut seen = 0usize;
        let mut removed = false;
        h.children.retain_mut(|n| {
            if let Node::Elem(he) = n {
                if seen == idx {
                    he.wipe();
                    removed = true;
                    seen += 1;
                    return false;
                }
                seen += 1;
            }
            true
        });
        if removed {
            touch(e);
            self.compact_binaries();
        }
        Ok(removed)
    }

    pub fn clear_history(&mut self, path: &[usize]) -> Result<usize> {
        let e = get_mut(&mut self.root, path)
            .filter(|e| e.name == "Entry")
            .ok_or_else(|| Error::NotFound("entry vanished".into()))?;
        let Some(h) = e.child_mut("History") else {
            return Ok(0);
        };
        let mut count = 0usize;
        h.children.retain_mut(|n| {
            if let Node::Elem(he) = n {
                he.wipe();
                count += 1;
                return false;
            }
            true
        });
        if count > 0 {
            touch(e);
            self.compact_binaries();
        }
        Ok(count)
    }

    pub fn delete_entry(&mut self, path: &[usize]) -> Result<bool> {
        let uuid =
            self.entry(path).and_then(|e| e.child_text("UUID")).ok_or_else(|| Error::Other("entry vanished".into()))?;
        let rb = self.recycle_bin_uuid();
        let enabled = self
            .meta()
            .and_then(|m| m.child_text("RecycleBinEnabled"))
            .map_or(true, |v| v.eq_ignore_ascii_case("true"));
        let (&last, parent_path) = path.split_last().ok_or_else(|| Error::Other("empty entry path".into()))?;
        let in_bin = rb.is_some() && self.in_recycle_bin(path);
        let parent_uuid = get(&self.root, parent_path).and_then(|g| g.child_text("UUID"));
        let mut bin_path = if enabled && !in_bin { Some(self.ensure_recycle_bin()?) } else { None };
        let parent = get_mut(&mut self.root, parent_path).ok_or_else(|| Error::Other("entry vanished".into()))?;
        let removed = parent.children.remove(last);
        touch(parent);
        let Node::Elem(mut entry) = removed else { return Err(Error::Other("not an element".into())) };
        if let Some(ref mut bp) = bin_path {
            if bp.len() > parent_path.len() && bp.starts_with(parent_path) && last < bp[parent_path.len()] {
                bp[parent_path.len()] -= 1;
            }
            if let Some(t) = entry.child_mut("Times") {
                t.set_child_text("LocationChanged", &now_kdbx4());
            }
            if let Some(pu) = parent_uuid {
                entry.set_child_text("PreviousParentGroup", &pu);
            }
            let bin = get_mut(&mut self.root, bp).unwrap();
            let pos = bin
                .children
                .iter()
                .position(|n| matches!(n, Node::Elem(c) if c.name == "Group"))
                .unwrap_or(bin.children.len());
            bin.children.insert(pos, Node::Elem(entry));
            Ok(false)
        } else {
            self.record_deleted(&uuid);
            entry.wipe();
            self.compact_binaries();
            Ok(true)
        }
    }

    fn record_deleted(&mut self, uuid: &str) {
        let r = self.root.child_or_insert("Root");
        let d = r.child_or_insert("DeletedObjects");
        let mut o = Element::new("DeletedObject");
        o.children.push(Node::Elem(Element::with_text("UUID", uuid)));
        o.children.push(Node::Elem(Element::with_text("DeletionTime", &now_kdbx4())));
        d.children.push(Node::Elem(o));
    }

    fn ensure_recycle_bin(&mut self) -> Result<Path> {
        if let Some(u) = self.recycle_bin_uuid() {
            if let Some(g) = self.groups().into_iter().find(|g| g.uuid == u) {
                return Ok(g.path);
            }
        }
        let root = self.root_group_path()?;
        let p = self.add_group(&root, "Recycle Bin")?;
        let uuid = get(&self.root, &p).unwrap().child_text("UUID").unwrap();
        {
            let g = get_mut(&mut self.root, &p).unwrap();
            g.set_child_text("IconID", "43");
            g.set_child_text("EnableAutoType", "false");
            g.set_child_text("EnableSearching", "false");
        }
        let m = self.root.child_or_insert("Meta");
        m.set_child_text("RecycleBinEnabled", "True");
        m.set_child_text("RecycleBinUUID", &uuid);
        m.set_child_text("RecycleBinChanged", &now_kdbx4());
        Ok(p)
    }

    /// Drops binaries no entry (or history item) references and renumbers refs.
    pub fn compact_binaries(&mut self) {
        let mut used = vec![false; self.binaries.len()];
        visit_binary_refs(&mut self.root, &mut |r| {
            if let Some(u) = used.get_mut(*r) {
                *u = true;
            }
        });
        let mut map = vec![usize::MAX; self.binaries.len()];
        let mut next = 0;
        for (i, u) in used.iter().enumerate() {
            if *u {
                map[i] = next;
                next += 1;
            }
        }
        if next == self.binaries.len() {
            return;
        }
        let old = std::mem::take(&mut self.binaries);
        self.binaries = old.into_iter().enumerate().filter(|(i, _)| used[*i]).map(|(_, b)| b).collect();
        visit_binary_refs(&mut self.root, &mut |r| {
            if let Some(&m) = map.get(*r) {
                if m != usize::MAX {
                    *r = m;
                }
            }
        });
    }

    pub fn attachments(&self, entry: &Element) -> Vec<(String, usize, usize)> {
        let mut out = Vec::new();
        for b in entry.children_named("Binary") {
            let name = b.child_text("Key").unwrap_or_default();
            if let Some(r) = b.child("Value").and_then(|v| v.attr("Ref")).and_then(|r| r.parse::<usize>().ok()) {
                let size = self.binaries.get(r).map_or(0, |x| x.data.len());
                out.push((name, r, size));
            }
        }
        out
    }

    /// Decrypts attachment `name` on `entry` into a zeroizing buffer.
    pub fn get_attachment(&self, entry: &Element, name: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let (_, r, _) = self.attachments(entry).into_iter().find(|(n, _, _)| n == name)?;
        self.binaries.get(r).map(|b| b.data.reveal())
    }

    /// Validates and adds `data` to the binary pool (deduplicating identical
    /// bytes), returning its pool index.
    fn store_binary(&mut self, data: &[u8], protect: bool) -> Result<usize> {
        if data.len() > MAX_ATTACHMENT_BYTES {
            return Err(Error::Limit(format!(
                "attachment larger than {} MiB (keep vaults small; use an encrypted container for large media)",
                MAX_ATTACHMENT_BYTES >> 20
            )));
        }
        // Deduplicate against existing binaries in the pool so re-attaching
        // identical bytes never creates a spurious history entry or doubles RAM/disk.
        let existing_idx = self.binaries.iter().position(|b| {
            b.protect == protect
                && b.data.len() == data.len()
                && bool::from(subtle::ConstantTimeEq::ct_eq(b.data.reveal().as_slice(), data))
        });
        if let Some(i) = existing_idx {
            return Ok(i);
        }
        if self.binaries.len() >= crate::format::MAX_BINARIES {
            return Err(Error::Limit(format!("database binary pool limit ({}) reached", crate::format::MAX_BINARIES)));
        }
        let pool_bytes: u64 = self.binaries.iter().map(|b| b.data.len() as u64).sum();
        if pool_bytes.saturating_add(data.len() as u64) > crate::format::MAX_DECOMPRESSED {
            return Err(Error::Limit(format!(
                "total database attachment size would exceed {} MiB",
                crate::format::MAX_DECOMPRESSED >> 20
            )));
        }
        let i = self.binaries.len();
        self.binaries.push(crate::format::Binary { protect, data: Protected::new(data) });
        Ok(i)
    }

    /// Attaches `data` directly to a brand-new entry without creating a spurious
    /// History item.
    pub fn attach_initial(&mut self, entry_path: &[usize], name: &str, data: &[u8], protect: bool) -> Result<usize> {
        let name_c = crate::xml::strip_invalid_xml(name);
        let name = name_c.trim();
        if name.is_empty() {
            return Err(Error::Other("attachment name must not be empty".into()));
        }
        if self.entry(entry_path).is_none() {
            return Err(Error::NotFound("entry vanished".into()));
        }
        let idx = self.store_binary(data, protect)?;
        let e = get_mut(&mut self.root, entry_path).ok_or_else(|| Error::NotFound("entry vanished".into()))?;
        attach_binary_ref(e, name, idx);
        Ok(data.len())
    }

    /// Attaches `data` to `entry_path` as `name` (replacing any existing
    /// attachment with the same name). Pushes a history snapshot, updates
    /// timestamps, and compacts unreferenced binaries.
    pub fn add_attachment(&mut self, entry_path: &[usize], name: &str, data: &[u8], protect: bool) -> Result<usize> {
        let name_c = crate::xml::strip_invalid_xml(name);
        let name = name_c.trim();
        if name.is_empty() {
            return Err(Error::Other("attachment name must not be empty".into()));
        }
        if self.entry(entry_path).is_none() {
            return Err(Error::NotFound("entry vanished".into()));
        }
        let idx = self.store_binary(data, protect)?;
        let res = self.edit_entry(entry_path, |e, _| attach_binary_ref(e, name, idx));
        self.compact_binaries();
        res?;
        Ok(data.len())
    }

    /// Removes attachment `name` from `entry_path`. Returns `true` if removed.
    pub fn remove_attachment(&mut self, entry_path: &[usize], name: &str) -> Result<bool> {
        let mut found = false;
        self.edit_entry(entry_path, |e, _| {
            let before = e.children.len();
            e.children.retain(
                |n| !matches!(n, Node::Elem(c) if c.name == "Binary" && c.child_text("Key").as_deref() == Some(name)),
            );
            found = e.children.len() != before;
        })?;
        self.compact_binaries();
        Ok(found)
    }
}

/// Per-attachment cap (32 MiB); also bounds `--notes-file` reads.
pub const MAX_ATTACHMENT_BYTES: usize = 32 << 20;

fn visit_binary_refs(e: &mut Element, f: &mut dyn FnMut(&mut usize)) {
    if e.name == "Binary" {
        if let Some(v) = e.child_mut("Value") {
            if let Some(r) = v.attr("Ref").and_then(|r| r.parse::<usize>().ok()) {
                let mut r2 = r;
                f(&mut r2);
                if r2 != r {
                    v.set_attr("Ref", &r2.to_string());
                }
            }
        }
    }
    for c in e.elems_mut() {
        visit_binary_refs(c, f);
    }
}

fn new_times() -> Element {
    let now_s = now_unix();
    let now = time_kdbx4(now_s);
    let mut t = Element::new("Times");
    for k in ["CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime"] {
        let v = if k == "ExpiryTime" { time_kdbx4(now_s.saturating_add(365 * 100 * 86_400)) } else { now.clone() };
        t.children.push(Node::Elem(Element::with_text(k, &v)));
    }
    t.children.push(Node::Elem(Element::with_text("Expires", "False")));
    t.children.push(Node::Elem(Element::with_text("UsageCount", "0")));
    t.children.push(Node::Elem(Element::with_text("LocationChanged", &now)));
    t
}

fn touch(e: &mut Element) {
    let now = now_kdbx4();
    let t = e.child_or_insert("Times");
    t.set_child_text("LastModificationTime", &now);
    t.set_child_text("LastAccessTime", &now);
}

pub fn group_display_path(root: &Element, path: &[usize]) -> String {
    // Path below the root group: names joined with '/'.
    let mut names = Vec::new();
    for n in 3..=path.len() {
        if let Some(g) = get(root, &path[..n]) {
            if g.name == "Group" {
                names.push(g.child_text("Name").unwrap_or_default());
            }
        }
    }
    names.join("/")
}

fn walk_groups(root: &Element, path: Path, depth: usize, rb: Option<&str>, out: &mut Vec<GroupRef>) {
    let Some(g) = get(root, &path) else { return };
    let uuid = g.child_text("UUID").unwrap_or_default();
    out.push(GroupRef {
        path: path.clone(),
        name: g.child_text("Name").unwrap_or_default(),
        depth,
        entry_count: g.children_named("Entry").count(),
        is_recycle_bin: rb == Some(uuid.as_str()),
        uuid,
    });
    for (i, c) in g.children.iter().enumerate() {
        if matches!(c, Node::Elem(e) if e.name == "Group") {
            let mut p = path.clone();
            p.push(i);
            walk_groups(root, p, depth + 1, rb, out);
        }
    }
}

/// Zero-decryption presence check for TOTP fields (safe on Browse refreshes).
pub fn entry_has_totp(e: &Element) -> bool {
    let non_empty = |v: &Element| v.secret.as_ref().is_some_and(|p| !p.is_empty()) || !v.text().trim().is_empty();
    let mut has_seed = false;
    let mut has_settings = false;
    for c in e.elems() {
        if c.name == "String" {
            match c.child_text("Key").as_deref() {
                Some("otp") => {
                    if let Some(v) = c.child("Value") {
                        if v.secret.as_ref().is_some_and(|p| !p.is_empty()) {
                            return true;
                        }
                        let raw = v.text();
                        let trimmed = raw.trim();
                        if !trimmed.is_empty()
                            && !trimmed.as_bytes().get(..15).is_some_and(|p| p.eq_ignore_ascii_case(b"otpauth://hotp/"))
                        {
                            return true;
                        }
                    }
                }
                Some(
                    "TimeOtp-Secret-Base32" | "TimeOtp-Secret-Hex" | "TimeOtp-Secret-Base64" | "TimeOtp-Secret-Utf8",
                ) if c.child("Value").is_some_and(non_empty) => return true,
                Some("TOTP Seed") if c.child("Value").is_some_and(non_empty) => has_seed = true,
                Some("TOTP Settings") if c.child("Value").is_some_and(non_empty) => has_settings = true,
                _ => {}
            }
        }
    }
    has_seed && has_settings
}

pub fn entry_is_expired(e: &Element, now: i64) -> bool {
    let times = e.child("Times");
    let expires = times.and_then(|t| t.child_text("Expires")).is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let exp_t = times.and_then(|t| t.child_text("ExpiryTime")).and_then(|s| parse_time(&s));
    expires && exp_t.is_some_and(|t| t < now)
}

fn collect_entries(g: &Element, gpath: Path, gp: &str, now: i64, out: &mut Vec<EntryRef>) {
    for (i, c) in g.children.iter().enumerate() {
        if let Node::Elem(e) = c {
            if e.name == "Entry" {
                let mut p = gpath.clone();
                p.push(i);
                let has_attachments = e.elems().any(|c| {
                    c.name == "Binary"
                        && c.child("Value").and_then(|v| v.attr("Ref")).and_then(|r| r.parse::<usize>().ok()).is_some()
                });
                out.push(EntryRef {
                    path: p,
                    uuid: e.child_text("UUID").unwrap_or_default(),
                    title: plain_field(e, "Title"),
                    username: plain_field(e, "UserName"),
                    url: plain_field(e, "URL"),
                    title_protected: field_is_protected(e, "Title"),
                    username_protected: field_is_protected(e, "UserName"),
                    url_protected: field_is_protected(e, "URL"),
                    group_path: gp.to_string(),
                    tags: e.child_text("Tags").unwrap_or_default(),
                    expired: entry_is_expired(e, now),
                    has_totp: entry_has_totp(e),
                    has_attachments,
                });
            }
        }
    }
}

fn walk_all_entries(
    root: &Element,
    path: Path,
    gp: String,
    rb: Option<&str>,
    include_bin: bool,
    now: i64,
    out: &mut Vec<EntryRef>,
) {
    let Some(g) = get(root, &path) else { return };
    if !include_bin && rb.is_some() && g.child_text("UUID").as_deref() == rb {
        return;
    }
    collect_entries(g, path.clone(), &gp, now, out);
    for (i, c) in g.children.iter().enumerate() {
        if let Node::Elem(e) = c {
            if e.name == "Group" {
                let mut p = path.clone();
                p.push(i);
                let name = e.child_text("Name").unwrap_or_default();
                let sub = if gp.is_empty() { name } else { format!("{gp}/{name}") };
                walk_all_entries(root, p, sub, rb, include_bin, now, out);
            }
        }
    }
}

/// Inserts `<Binary><Key>name</Key><Value Ref="idx"/></Binary>` before `<History>`
/// (replacing any existing `<Binary>` with the same `Key`).
fn attach_binary_ref(e: &mut Element, name: &str, idx: usize) {
    e.children
        .retain(|n| !matches!(n, Node::Elem(c) if c.name == "Binary" && c.child_text("Key").as_deref() == Some(name)));
    let mut bin = Element::new("Binary");
    bin.children.push(Node::Elem(Element::with_text("Key", name)));
    let mut val = Element::new("Value");
    val.set_attr("Ref", &idx.to_string());
    bin.children.push(Node::Elem(val));
    let pos =
        e.children.iter().position(|n| matches!(n, Node::Elem(c) if c.name == "History")).unwrap_or(e.children.len());
    e.children.insert(pos, Node::Elem(bin));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_time_roundtrip_rfc3339_leap_years_and_extremes() {
        assert_eq!(parse_time("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(format_utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(format_utc_compact(0), "19700101-000000");

        let leap_ts = parse_time("2024-02-29T23:59:59Z").unwrap();
        assert_eq!(format_utc(leap_ts), "2024-02-29 23:59 UTC");
        assert_eq!(format_utc_compact(leap_ts), "20240229-235959");
        assert_eq!(parse_time(&time_kdbx4(leap_ts)), Some(leap_ts));
        assert_eq!(format_utc(leap_ts + 1), "2024-03-01 00:00 UTC");

        assert_eq!(parse_time("2026-06-15T12:30:45.123456+02:00"), parse_time("2026-06-15T10:30:45Z"));
        assert_eq!(parse_time("2026-06-15T04:30:45-06:00"), parse_time("2026-06-15T10:30:45Z"));
        assert_eq!(parse_time("0001-01-01T00:00:00Z"), Some(-EPOCH_OFFSET));
        assert_eq!(parse_time(&b64(&0i64.to_le_bytes())), Some(-EPOCH_OFFSET));
        assert_eq!(format_utc(-EPOCH_OFFSET), "0001-01-01 00:00 UTC");

        assert_eq!(parse_time("2023-02-29T00:00:00Z"), None);
        assert_eq!(parse_time("2100-02-29T00:00:00Z"), None);
        assert!(parse_time("2000-02-29T00:00:00Z").is_some());
        assert_eq!(parse_time("2026-13-01T00:00:00Z"), None);
        assert_eq!(parse_time(&b64(&i64::MIN.to_le_bytes())), None);
        let _ = parse_time(&b64(&i64::MAX.to_le_bytes()));
    }

    #[test]
    fn resolve_field_ref_checked_flags_protected_references() {
        let mut db = Database::new_empty(
            "refs",
            crate::keys::CompositeKey::new().with_password(b"pw"),
            crate::kdf::Kdf::Aes { rounds: 1 },
        )
        .unwrap();
        let root = db.root_group_path().unwrap();
        let target_p = db.add_entry(&root, &[("Title", "Src"), ("UserName", "alice"), ("Password", "topsecret")]).unwrap();
        let target_hex = uuid_hex(&db.entry(&target_p).unwrap().child_text("UUID").unwrap());
        let ref_p = db
            .add_entry(
                &root,
                &[
                    ("Title", "Ref"),
                    ("UserName", &format!("{{REF:U@I:{target_hex}}}")),
                    ("Notes", &format!("pw={{REF:P@I:{target_hex}}}")),
                ],
            )
            .unwrap();
        let ent = db.entry(&ref_p).unwrap();
        let (u, u_prot) = db.resolve_field_ref_checked(Some(ent), &field(ent, "UserName").unwrap());
        assert_eq!(u.as_str(), "alice");
        assert!(!u_prot);
        let (n, n_prot) = db.resolve_field_ref_checked(Some(ent), &field(ent, "Notes").unwrap());
        assert_eq!(n.as_str(), "pw=topsecret");
        assert!(n_prot);

        let unprot_p = db.add_entry(&root, &[("Title", "Dup"), ("Password", "raw-pw")]).unwrap();
        db.edit_entry(&unprot_p, |unprot_e, _| {
            set_field(unprot_e, "Password", "raw-pw", false);
            set_field(unprot_e, "Title", "SecretTitle", true);
            set_field(unprot_e, "A", &"{S:B}".repeat(500), false);
            set_field(unprot_e, "B", &"{S:C}".repeat(500), false);
            set_field(unprot_e, "C", &"x".repeat(500), false);
        })
        .unwrap();
        let ue = db.entry(&unprot_p).unwrap();
        let (pw_ref, pw_prot) = db.resolve_field_ref_checked(Some(ue), "{S:Password}");
        assert_eq!(pw_ref.as_str(), "raw-pw");
        assert!(pw_prot, "unprotected Password expanded via {{S:Password}} must be flagged sensitive");
        let (blown, _) = db.resolve_field_ref_checked(Some(ue), "{S:A}");
        assert!(blown.len() <= (1 << 20), "exponential ref expansion exceeded 1 MiB: {}", blown.len());

        let dup2 = db.add_entry(&root, &[("Title", "SecretTitle")]).unwrap();
        db.edit_entry(&dup2, |e, _| set_field(e, "Title", "SecretTitle", true)).unwrap();
        let amb = db.resolve_entry("SecretTitle").unwrap_err().to_string();
        assert!(!amb.contains("SecretTitle [") && amb.contains("••••••••"), "protected title leaked in error: {amb}");
    }
}
