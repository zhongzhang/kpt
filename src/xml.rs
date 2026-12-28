//! Lossless-enough XML DOM for the KeePass inner document.
//!
//! The whole document is kept as a generic element tree, so every element and
//! attribute we do not understand (KDBX 4.1 fields, CustomData from browser /
//! SSH-agent / passkey features, future additions) is written back unchanged.
//! Only whitespace between elements is normalised (KeePassXC re-indents on
//! every save too). Leaf text is preserved byte-for-byte (never trimmed).
//!
//! Values marked `Protected="True"` are decrypted from the inner random stream
//! at load time and held as `Protected` (session-key encrypted), re-encrypted
//! with a fresh inner stream at save time, in document order.

use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, BytesText, Event};
use quick_xml::{Reader, Writer};

use crate::crypto::InnerStream;
use crate::error::{Error, Result};
use crate::secret::{Protected, WipeVec};

#[derive(Clone, Debug)]
pub enum Node {
    Elem(Element),
    Text(String),
}

#[derive(Clone, Debug, Default)]
pub struct Element {
    pub name: String,
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Node>,
    /// Decrypted protected value (when the element carried Protected="True").
    pub secret: Option<Protected>,
}

pub const MAX_DEPTH: usize = 256;
pub const MAX_XML_BYTES: usize = 512 << 20;
pub const MAX_ELEMENTS: usize = 500_000;

impl Drop for Element {
    fn drop(&mut self) {
        self.wipe();
    }
}

impl Node {
    /// Structural equality; protected values are compared in constant time.
    pub fn same_as(&self, other: &Node) -> bool {
        match (self, other) {
            (Node::Text(a), Node::Text(b)) => a == b,
            (Node::Elem(a), Node::Elem(b)) => a.same_as(b),
            _ => false,
        }
    }
}

impl Element {
    pub fn new(name: &str) -> Self {
        Element { name: name.into(), attrs: Vec::new(), children: Vec::new(), secret: None }
    }

    pub fn with_text(name: &str, text: &str) -> Self {
        let mut e = Element::new(name);
        if !text.is_empty() {
            e.children.push(Node::Text(text.into()));
        }
        e
    }

    pub fn same_as(&self, other: &Element) -> bool {
        self.name == other.name
            && self.attrs == other.attrs
            && self.children.len() == other.children.len()
            && self.children.iter().zip(&other.children).all(|(a, b)| a.same_as(b))
            && match (&self.secret, &other.secret) {
                (None, None) => true,
                (Some(a), Some(b)) => a.ct_eq(b),
                _ => false,
            }
    }

    pub fn same_canonical_as(&self, other: &Element) -> bool {
        if self.name != other.name || self.attrs.len() != other.attrs.len() {
            return false;
        }
        if !self.attrs.iter().all(|(k, v)| {
            other.attrs.iter().any(|(ok, ov)| ok == k && strip_invalid_xml(v) == strip_invalid_xml(ov))
        }) {
            return false;
        }
        let secrets_eq = match (&self.secret, &other.secret) {
            (None, None) => true,
            (Some(a), Some(b)) => a.ct_eq(b),
            _ => false,
        };
        if !secrets_eq {
            return false;
        }
        let self_leaf = !self.children.iter().any(|n| matches!(n, Node::Elem(_)));
        let other_leaf = !other.children.iter().any(|n| matches!(n, Node::Elem(_)));
        if self_leaf != other_leaf {
            return false;
        }
        if self_leaf {
            let a = zeroize::Zeroizing::new(self.text());
            let b = zeroize::Zeroizing::new(other.text());
            return strip_invalid_xml(&a) == strip_invalid_xml(&b);
        }
        let mut a_elems = self.elems();
        let mut b_elems = other.elems();
        loop {
            match (a_elems.next(), b_elems.next()) {
                (Some(x), Some(y)) => {
                    if !x.same_canonical_as(y) {
                        return false;
                    }
                }
                (None, None) => return true,
                _ => return false,
            }
        }
    }

    pub fn attr(&self, k: &str) -> Option<&str> {
        self.attrs.iter().find(|(a, _)| a == k).map(|(_, v)| v.as_str())
    }

    pub fn set_attr(&mut self, k: &str, v: &str) {
        if let Some(a) = self.attrs.iter_mut().find(|(a, _)| a == k) {
            a.1 = v.into();
        } else {
            self.attrs.push((k.into(), v.into()));
        }
    }

    pub fn child(&self, name: &str) -> Option<&Element> {
        self.children.iter().find_map(|n| match n {
            Node::Elem(e) if e.name == name => Some(e),
            _ => None,
        })
    }

    pub fn child_mut(&mut self, name: &str) -> Option<&mut Element> {
        self.children.iter_mut().find_map(|n| match n {
            Node::Elem(e) if e.name == name => Some(e),
            _ => None,
        })
    }

    /// Returns the child, creating it (appended) if absent.
    pub fn child_or_insert(&mut self, name: &str) -> &mut Element {
        if self.child(name).is_none() {
            self.children.push(Node::Elem(Element::new(name)));
        }
        self.child_mut(name).unwrap()
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter_map(move |n| match n {
            Node::Elem(e) if e.name == name => Some(e),
            _ => None,
        })
    }

    pub fn elems(&self) -> impl Iterator<Item = &Element> {
        self.children.iter().filter_map(|n| match n {
            Node::Elem(e) => Some(e),
            _ => None,
        })
    }

    pub fn elems_mut(&mut self) -> impl Iterator<Item = &mut Element> {
        self.children.iter_mut().filter_map(|n| match n {
            Node::Elem(e) => Some(e),
            _ => None,
        })
    }

    /// Concatenated text content of a leaf.
    pub fn text(&self) -> String {
        let mut s = String::new();
        for n in &self.children {
            if let Node::Text(t) = n {
                s.push_str(t);
            }
        }
        s
    }

    pub fn set_text(&mut self, t: &str) {
        use zeroize::Zeroize;
        self.secret = None;
        self.attrs.retain(|(k, _)| k != "Protected");
        self.children.retain_mut(|n| match n {
            Node::Elem(_) => true,
            Node::Text(old) => {
                old.zeroize();
                false
            }
        });
        if !t.is_empty() {
            self.children.push(Node::Text(t.into()));
        }
    }

    pub fn child_text(&self, name: &str) -> Option<String> {
        self.child(name).map(|e| e.text())
    }

    pub fn set_child_text(&mut self, name: &str, t: &str) {
        self.child_or_insert(name).set_text(t);
    }

    pub fn remove_children_named(&mut self, name: &str) {
        self.children.retain_mut(|n| {
            if let Node::Elem(e) = n {
                if e.name == name {
                    e.wipe();
                    return false;
                }
            }
            true
        });
    }

    pub fn is_protected(&self) -> bool {
        // KeePassXC isTrueValue(): "true" (any case) or "1".
        self.attr("Protected").is_some_and(is_true_value)
    }

    /// Recursively zeroizes all tag names, attribute strings, leaf text nodes,
    /// and protected secrets so dropping an unlocked DOM leaves zero heap residue.
    pub fn wipe(&mut self) {
        use zeroize::Zeroize;
        self.name.zeroize();
        for (k, v) in &mut self.attrs {
            k.zeroize();
            v.zeroize();
        }
        self.attrs.clear();
        self.secret = None;
        for c in &mut self.children {
            match c {
                Node::Elem(e) => e.wipe(),
                Node::Text(t) => t.zeroize(),
            }
        }
        self.children.clear();
    }
}

/// KeePassXC KdbxXmlReader::isTrueValue.
pub fn is_true_value(v: &str) -> bool {
    v.eq_ignore_ascii_case("true") || v == "1"
}

/// Max attributes per element (KeePass uses at most 3); bounds the quadratic
/// duplicate-attribute check of the XML parser.
pub const MAX_ATTRS: usize = 32;

/// Leaf positions at which KeePassXC decrypts a Protected value from the inner
/// random stream (readString/readBinary on String/Value, Binary/Value and
/// Meta/Binaries/Binary). Any other element carrying Protected would be
/// skipped or handled differently by KeePassXC, desynchronising the shared
/// keystream; such files are refused instead of being silently corrupted.
fn protected_position_ok(stack: &[Element], name: &str) -> bool {
    let n = stack.len();
    let parent = stack.last().map(|e| e.name.as_str());
    let grand = if n >= 2 { Some(stack[n - 2].name.as_str()) } else { None };
    let great = if n >= 3 { Some(stack[n - 3].name.as_str()) } else { None };
    match (great, grand, parent, name) {
        // Entry/String/Value and Entry/Binary/Value, Entry under a Group or History
        (Some("Group") | Some("History"), Some("Entry"), Some("String") | Some("Binary"), "Value") => true,
        // KDBX 3 pool: KeePassFile/Meta/Binaries/Binary
        (_, Some("Meta"), Some("Binaries"), "Binary") => true,
        _ => false,
    }
}

/// True for code points allowed by the XML 1.0 `Char` production.
fn xml10_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

/// Removes characters that XML 1.0 forbids (as KeePassXC's
/// stripInvalidXml10Chars does), so every file kpt writes is readable by
/// KeePassXC. Applied at input time and again at write time.
pub fn strip_invalid_xml(s: &str) -> std::borrow::Cow<'_, str> {
    if s.chars().all(xml10_char) {
        std::borrow::Cow::Borrowed(s)
    } else {
        std::borrow::Cow::Owned(s.chars().filter(|&c| xml10_char(c)).collect())
    }
}

/// Escapes text content; CR is written as a character reference so XML
/// end-of-line normalisation does not turn CRLF into LF in KeePassXC.
fn escape_text(s: &str, attr: bool) -> String {
    let mut o = String::with_capacity(s.len() + 8);
    for c in s.chars().filter(|&c| xml10_char(c)) {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' if attr => o.push_str("&quot;"),
            '\r' => o.push_str("&#13;"),
            '\n' if attr => o.push_str("&#10;"),
            '\t' if attr => o.push_str("&#9;"),
            c => o.push(c),
        }
    }
    o
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// Parses the inner XML. `stream` decrypts Protected values in document order.
pub fn parse(xml: &[u8], stream: &mut InnerStream) -> Result<Element> {
    if xml.len() > MAX_XML_BYTES {
        return Err(Error::Limit("XML document too large".into()));
    }
    let mut r = Reader::from_reader(xml);
    {
        let c = r.config_mut();
        c.trim_text(false);
        c.expand_empty_elements = false;
        c.check_end_names = true;
    }
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;
    let mut elem_count = 0usize;
    loop {
        let ev = r.read_event().map_err(|e| Error::Xml(e.to_string()))?;
        match ev {
            Event::Start(s) => {
                elem_count += 1;
                if elem_count > MAX_ELEMENTS {
                    return Err(Error::Limit("too many XML elements".into()));
                }
                if stack.len() >= MAX_DEPTH {
                    return Err(Error::Limit("XML nesting too deep".into()));
                }
                stack.push(start_to_elem(&s)?);
            }
            Event::Empty(s) => {
                elem_count += 1;
                if elem_count > MAX_ELEMENTS {
                    return Err(Error::Limit("too many XML elements".into()));
                }
                let e = start_to_elem(&s)?;
                attach(&mut stack, &mut root, e, stream)?;
            }
            Event::End(_) => {
                let e = stack.pop().ok_or_else(|| Error::Xml("unbalanced end tag".into()))?;
                attach(&mut stack, &mut root, e, stream)?;
            }
            Event::Text(t) => {
                if let Some(top) = stack.last_mut() {
                    // quick-xml >= 0.38 splits entity references into GeneralRef
                    // events; Text is the raw run between them (EOL-normalized).
                    push_text(top, &t.xml10_content());
                }
            }
            Event::CData(t) => {
                if let Some(top) = stack.last_mut() {
                    push_text(top, &t.xml10_content());
                }
            }
            Event::GeneralRef(r) => {
                if let Some(top) = stack.last_mut() {
                    let ch = match r.resolve_char_ref().map_err(|e| Error::Xml(e.to_string()))? {
                        Some(c) => c,
                        None => match r.as_ref() {
                            "amp" => '&',
                            "lt" => '<',
                            "gt" => '>',
                            "quot" => '"',
                            "apos" => '\'',
                            other => return Err(Error::Xml(format!("unknown entity &{other};"))),
                        },
                    };
                    let mut b = [0u8; 4];
                    push_text(top, ch.encode_utf8(&mut b));
                }
            }
            Event::DocType(_) => {
                // Refuse DTDs outright: no entity expansion of any kind.
                return Err(Error::Xml("DOCTYPE not allowed".into()));
            }
            Event::Eof => break,
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) => {}
        }
    }
    if !stack.is_empty() {
        return Err(Error::Xml("unterminated XML".into()));
    }
    let root = root.ok_or_else(|| Error::Xml("empty XML".into()))?;
    if root.name != "KeePassFile" {
        return Err(Error::Xml("root element is not KeePassFile".into()));
    }
    Ok(root)
}

fn push_text(e: &mut Element, s: &str) {
    if let Some(Node::Text(prev)) = e.children.last_mut() {
        prev.push_str(s);
    } else {
        e.children.push(Node::Text(s.to_string()));
    }
}

fn start_to_elem(s: &BytesStart) -> Result<Element> {
    let name = s.name().as_ref().to_string();
    let mut attrs = Vec::new();
    for a in s.attributes() {
        if attrs.len() >= MAX_ATTRS {
            return Err(Error::Limit("too many XML attributes on one element".into()));
        }
        let a = a.map_err(|e| Error::Xml(e.to_string()))?;
        let k = a.key.as_ref().to_string();
        let v =
            a.normalized_value(quick_xml::XmlVersion::Implicit1_0).map_err(|e| Error::Xml(e.to_string()))?.into_owned();
        attrs.push((k, v));
    }
    Ok(Element { name, attrs, children: Vec::new(), secret: None })
}

fn attach(stack: &mut [Element], root: &mut Option<Element>, mut e: Element, stream: &mut InnerStream) -> Result<()> {
    // Drop whitespace-only text between child elements.
    if e.children.iter().any(|n| matches!(n, Node::Elem(_))) {
        e.children.retain(|n| !matches!(n, Node::Text(t) if t.trim().is_empty()));
    }
    if e.is_protected() {
        use base64::Engine;
        let leaf = !e.children.iter().any(|n| matches!(n, Node::Elem(_)));
        if !leaf || !protected_position_ok(stack, &e.name) {
            return Err(Error::Unsupported(format!(
                "Protected attribute on <{}> at a position KeePassXC does not decrypt; \
                 refusing to open (saving would corrupt every later protected value)",
                e.name
            )));
        }
        let txt: zeroize::Zeroizing<String> =
            zeroize::Zeroizing::new(e.text().chars().filter(|c| !c.is_ascii_whitespace()).collect());
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(txt.as_bytes())
            .map_err(|_| Error::Xml("protected value is not base64".into()))?;
        stream.apply(&mut raw);
        e.secret = Some(Protected::new(&raw));
        zeroize::Zeroize::zeroize(&mut raw);
        e.children.retain(|n| matches!(n, Node::Elem(_)));
    }
    match stack.last_mut() {
        Some(parent) => parent.children.push(Node::Elem(e)),
        None => {
            if root.is_some() {
                return Err(Error::Xml("multiple root elements".into()));
            }
            *root = Some(e);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Writing
// ---------------------------------------------------------------------------

pub fn write(root: &Element, stream: &mut InnerStream) -> Result<WipeVec> {
    let mut w = Writer::new_with_indent(WipeVec::with_capacity(64 << 10), b'\t', 1);
    w.write_event(Event::Decl(BytesDecl::new("1.0", Some("utf-8"), Some("yes"))))
        .map_err(|e| Error::Xml(e.to_string()))?;
    write_elem(&mut w, root, stream)?;
    let mut out = w.into_inner();
    out.push(b'\n');
    Ok(out)
}

fn write_elem(w: &mut Writer<WipeVec>, e: &Element, stream: &mut InnerStream) -> Result<()> {
    let xe = |e: std::io::Error| Error::Xml(e.to_string());
    let mut start = BytesStart::new(e.name.as_str());
    for (k, v) in &e.attrs {
        let esc = escape_text(v, true);
        start.push_attribute(quick_xml::events::attributes::Attribute {
            key: quick_xml::name::QName(k.as_str()),
            value: std::borrow::Cow::Owned(esc),
        });
    }
    if let Some(secret) = &e.secret {
        use base64::Engine;
        let mut plain = secret.reveal();
        stream.apply(&mut plain);
        let b64 = zeroize::Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(&*plain));
        w.write_event(Event::Start(start)).map_err(xe)?;
        w.write_event(Event::Text(BytesText::new(&b64))).map_err(xe)?;
        w.write_event(Event::End(BytesEnd::new(e.name.as_str()))).map_err(xe)?;
        return Ok(());
    }
    if e.children.is_empty() {
        w.write_event(Event::Empty(start)).map_err(xe)?;
        return Ok(());
    }
    w.write_event(Event::Start(start)).map_err(xe)?;
    for c in &e.children {
        match c {
            Node::Elem(ch) => write_elem(w, ch, stream)?,
            Node::Text(t) => {
                let esc = zeroize::Zeroizing::new(escape_text(t, false));
                w.write_event(Event::Text(BytesText::from_escaped(esc.as_str()))).map_err(xe)?;
            }
        }
    }
    w.write_event(Event::End(BytesEnd::new(e.name.as_str()))).map_err(xe)?;
    Ok(())
}

/// A stable, canonical text dump (secrets revealed) used only by tests and
/// `kpt verify-roundtrip` to compare two documents semantically.
pub fn canonical(e: &Element, out: &mut String, depth: usize) {
    out.push_str(&"  ".repeat(depth));
    out.push('<');
    out.push_str(&e.name);
    let mut attrs = e.attrs.clone();
    attrs.sort();
    for (k, v) in attrs {
        out.push_str(&format!(" {k}={:?}", strip_invalid_xml(&v)));
    }
    out.push('>');
    if let Some(s) = &e.secret {
        // Never materialise the plaintext into the growing dump: compare a
        // digest of each secret instead (revealed into a zeroized buffer).
        let d = crate::crypto::sha256(&[&s.reveal()]);
        out.push_str("[secret ");
        out.push_str(&hex::encode(d));
        out.push(']');
    }
    let leaf = !e.children.iter().any(|n| matches!(n, Node::Elem(_)));
    if leaf {
        out.push_str(&format!("{:?}", strip_invalid_xml(&e.text())));
        out.push('\n');
        return;
    }
    out.push('\n');
    for c in e.elems() {
        canonical(c, out, depth + 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_canonical_as_handles_attr_order_and_protected_secrets() {
        let mut a = Element::new("Value");
        a.set_attr("B", "2");
        a.set_attr("A", "1");
        a.secret = Some(Protected::from_str("s3cr3t"));

        let mut b = Element::new("Value");
        b.set_attr("A", "1");
        b.set_attr("B", "2");
        b.secret = Some(Protected::from_str("s3cr3t"));

        assert!(a.same_canonical_as(&b));
        b.secret = Some(Protected::from_str("other"));
        assert!(!a.same_canonical_as(&b));
    }

    #[test]
    fn set_text_clears_protected_attribute_and_secret() {
        let mut v = Element::new("Value");
        v.set_attr("Protected", "True");
        v.secret = Some(Protected::from_str("pw"));
        v.set_text("plain");
        assert!(!v.is_protected());
        assert!(v.secret.is_none());
        assert_eq!(v.text(), "plain");
    }
}
