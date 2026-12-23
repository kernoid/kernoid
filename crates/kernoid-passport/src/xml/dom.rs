// SPDX-License-Identifier: AGPL-3.0-or-later
//! The tree of an XML document kernoid verifies – SAML's messages, trusted lists –: kernoid's own small DOM on kernoid's own strict XML reader (`kernoid_markup::xml`), holding exactly what Exclusive XML
//! Canonicalization needs and what kernoid reads – elements with their namespace declarations, attributes and text.
//!
//! The profile is strict: a document type declaration, processing instructions, entity references other than the five
//! predefined ones, characters XML 1.0 does not allow, undeclared prefixes, relative namespace URIs, duplicate
//! attributes (also by expanded name) and two elements with the same `ID` are all refused. Input, depth, nodes and
//! attributes are bounded. Comments are dropped (canonicalization without comments ignores them) and text on both
//! sides of one is joined, so that what kernoid reads is what a signature covers: `a<!---->b` is the text `ab`.
//! CDATA sections become text; line ends are normalized as XML 1.0 says (2.11), attribute values as it says for CDATA
//! attributes (3.3.3).

use std::collections::{BTreeMap, HashMap};

use kernoid_markup::xml::{self, ErrorKind, Event, Limits, Reader, Tag};

use super::XmlError;

/// The largest document parsed.
pub const MAX_INPUT: usize = 512 * 1024;
/// The deepest nesting of elements.
pub const MAX_DEPTH: usize = 64;
/// The most nodes (elements and text) in one document.
pub const MAX_NODES: usize = 50_000;
/// The most attributes and namespace declarations on one element.
pub const MAX_ATTRIBUTES: usize = 64;

/// The longest name.
const MAX_NAME: usize = 1024;

/// The longest namespace URI: every element and attribute carries its own.
pub const MAX_URI: usize = 1024;
/// The most namespace declarations in one document.
pub const MAX_DECLARATIONS: usize = 4096;

/// How large a document may be: its bytes, nodes and namespace declarations. Depth, attributes and names keep the bounds above.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub input: usize,
    pub nodes: usize,
    pub declarations: usize,
}

impl Bounds {
    /// SAML's messages: [`MAX_INPUT`], [`MAX_NODES`] and [`MAX_DECLARATIONS`].
    pub const MESSAGE: Self = Self { input: MAX_INPUT, nodes: MAX_NODES, declarations: MAX_DECLARATIONS };
    /// Trusted lists of ETSI TS 119 612: a list of lists or a member state's list – the largest are a few MiB.
    pub const TRUSTED_LIST: Self = Self { input: 32 * 1024 * 1024, nodes: 2_000_000, declarations: 500_000 };
}

pub type NodeId = usize;

#[derive(Debug, Clone)]
pub(crate) enum Node {
    Element(Element),
    Text(String),
}

/// An element as written: its prefix (empty for none), local name and namespace (empty for none), the namespaces it
/// declares itself (`""` the default namespace; an empty URI undeclares it), its attributes and children.
#[derive(Debug, Clone)]
pub struct Element {
    pub prefix: String,
    pub local: String,
    pub namespace: String,
    pub declarations: Vec<(String, String)>,
    pub attributes: Vec<Attribute>,
    pub(crate) children: Vec<NodeId>,
    pub(crate) parent: Option<NodeId>,
    /// Bytes of the source: from `<` to the end of the end tag.
    pub span: (usize, usize),
    /// The byte after the start tag's `>`.
    pub content_start: usize,
}

impl Element {
    /// The name as written, `prefix:local` or `local`.
    pub fn qualified(&self) -> String {
        if self.prefix.is_empty() { self.local.clone() } else { format!("{}:{}", self.prefix, self.local) }
    }
}

/// An attribute (not a namespace declaration): prefix, local name, namespace (empty for none) and normalized value.
#[derive(Debug, Clone)]
pub struct Attribute {
    pub prefix: String,
    pub local: String,
    pub namespace: String,
    pub value: String,
}

impl Attribute {
    pub fn qualified(&self) -> String {
        if self.prefix.is_empty() { self.local.clone() } else { format!("{}:{}", self.prefix, self.local) }
    }
}

/// A parsed document.
#[derive(Debug, Clone)]
pub struct Document {
    nodes: Vec<Node>,
    root: NodeId,
    ids: HashMap<String, NodeId>,
    source_len: usize,
}

fn fail<T>(message: impl Into<String>) -> Result<T, XmlError> {
    Err(XmlError(message.into()))
}

/// What the reader refused, as the message's error.
fn refused(error: xml::Error) -> XmlError {
    let message = match error.kind {
        ErrorKind::TooLarge => "the message is too large",
        ErrorKind::TooDeep => "the message is nested too deeply",
        ErrorKind::TooManyAttributes => "an element has too many attributes",
        ErrorKind::Dtd => "the message contains a DTD",
        ErrorKind::ProcessingInstruction => "the message contains a processing instruction",
        ErrorKind::Entity(_) => "the message refers to an entity other than the predefined ones",
        ErrorKind::Version(_) => "only XML 1.0 is accepted",
        ErrorKind::Encoding(_) => "only UTF-8 is accepted",
        ErrorKind::Empty => "the message is empty",
        _ => return XmlError(format!("the message is not well-formed XML: {error}")),
    };
    XmlError(message.into())
}

impl Document {
    /// Parses `xml` (UTF-8) into its tree, refusing everything outside the profile.
    pub fn parse(xml: &str) -> Result<Self, XmlError> {
        Self::parse_with(xml, Bounds::MESSAGE)
    }

    /// As [`Document::parse`], within other bounds.
    pub fn parse_with(xml: &str, bounds: Bounds) -> Result<Self, XmlError> {
        if xml.len() > bounds.input {
            return fail("the message is too large");
        }
        // A DTD is refused before anything else is looked at.
        if xml.to_ascii_uppercase().contains("<!DOCTYPE") {
            return fail("the message contains a DTD");
        }
        let limits = Limits { size: bounds.input, depth: MAX_DEPTH, attributes: MAX_ATTRIBUTES, name: MAX_NAME };
        let mut reader = Reader::new(xml, limits).map_err(refused)?;
        let mut nodes: Vec<Node> = Vec::new();
        let mut stack: Vec<NodeId> = Vec::new();
        let mut root: Option<NodeId> = None;
        let mut ids: HashMap<String, NodeId> = HashMap::new();
        let mut declarations = 0;
        loop {
            let event = reader.next_event().map_err(refused)?;
            if let Event::Start(tag) | Event::Empty(tag) = &event {
                declarations += tag.declarations.len();
                if declarations > bounds.declarations {
                    return fail("the message has too many namespace declarations");
                }
            }
            match event {
                Event::Start(tag) => {
                    let id = add_element(&mut nodes, &mut ids, &stack, tag, bounds.nodes)?;
                    root.get_or_insert(id);
                    stack.push(id);
                }
                Event::Empty(tag) => {
                    let id = add_element(&mut nodes, &mut ids, &stack, tag, bounds.nodes)?;
                    root.get_or_insert(id);
                }
                Event::End(end) => {
                    let open = stack.pop().ok_or_else(|| XmlError("unexpected end tag".into()))?;
                    if let Node::Element(element) = &mut nodes[open] {
                        element.span.1 = end.span.end;
                    }
                }
                Event::Text(text) => push_text(&mut nodes, &stack, &text.text, bounds.nodes)?,
                Event::Comment(_) => {}
                Event::Eof => break,
            }
        }
        let root = root.ok_or_else(|| XmlError("the message is empty".into()))?;
        Ok(Self { nodes, root, ids, source_len: xml.len() })
    }

    /// The bytes of the source.
    pub(crate) fn source_len(&self) -> usize {
        self.source_len
    }

    /// The document element.
    pub fn root(&self) -> NodeId {
        self.root
    }

    pub fn element(&self, id: NodeId) -> Option<&Element> {
        match self.nodes.get(id) {
            Some(Node::Element(element)) => Some(element),
            _ => None,
        }
    }

    pub(crate) fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id]
    }

    /// Whether `id` is the element `local` in `namespace`.
    pub fn is(&self, id: NodeId, namespace: &str, local: &str) -> bool {
        self.element(id).is_some_and(|element| element.namespace == namespace && element.local == local)
    }

    /// The value of the attribute `name` without a namespace.
    pub fn attribute(&self, id: NodeId, name: &str) -> Option<&str> {
        self.element(id)?
            .attributes
            .iter()
            .find(|attribute| attribute.namespace.is_empty() && attribute.local == name)
            .map(|attribute| attribute.value.as_str())
    }

    /// The child nodes, elements and text.
    pub fn children(&self, id: NodeId) -> &[NodeId] {
        self.element(id).map(|element| element.children.as_slice()).unwrap_or_default()
    }

    /// The child elements.
    pub fn child_elements(&self, id: NodeId) -> impl Iterator<Item = NodeId> + '_ {
        self.children(id).iter().copied().filter(|child| self.element(*child).is_some())
    }

    /// The child elements that are `local` in `namespace`.
    pub fn children_named<'d>(
        &'d self,
        id: NodeId,
        namespace: &'d str,
        local: &'d str,
    ) -> impl Iterator<Item = NodeId> + 'd {
        self.child_elements(id).filter(move |child| self.is(*child, namespace, local))
    }

    /// Whether all text directly in the element is white space.
    pub fn has_only_space_text(&self, id: NodeId) -> bool {
        self.children(id).iter().all(|child| match &self.nodes[*child] {
            Node::Text(text) => text.chars().all(|c| matches!(c, ' ' | '\t' | '\n' | '\r')),
            Node::Element(_) => true,
        })
    }

    /// All text in the element and below it, in order.
    pub fn text(&self, id: NodeId) -> String {
        let mut out = String::new();
        self.collect_text(id, &mut out);
        out
    }

    fn collect_text(&self, id: NodeId, out: &mut String) {
        for child in self.children(id) {
            match &self.nodes[*child] {
                Node::Text(text) => out.push_str(text),
                Node::Element(_) => self.collect_text(*child, out),
            }
        }
    }

    /// The element whose `ID` attribute is `value`.
    pub fn by_id(&self, value: &str) -> Option<NodeId> {
        self.ids.get(value).copied()
    }

    /// Every `ID` value in the document.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.ids.keys().map(String::as_str)
    }

    /// The parent element.
    pub fn parent(&self, id: NodeId) -> Option<NodeId> {
        self.element(id)?.parent
    }

    /// The namespaces in scope on an element: prefix (`""` the default namespace) → URI. The default namespace is
    /// left out where it is undeclared; `xml` is never listed.
    pub fn in_scope(&self, id: NodeId) -> BTreeMap<String, String> {
        let mut chain = Vec::new();
        let mut current = Some(id);
        while let Some(node) = current {
            chain.push(node);
            current = self.parent(node);
        }
        let mut scope = BTreeMap::new();
        for node in chain.into_iter().rev() {
            if let Some(element) = self.element(node) {
                for (prefix, uri) in &element.declarations {
                    scope.insert(prefix.clone(), uri.clone());
                }
            }
        }
        scope.retain(|prefix, uri| !(prefix.is_empty() && uri.is_empty()));
        scope
    }
}

fn push_child(nodes: &mut [Node], parent: NodeId, child: NodeId) {
    if let Node::Element(element) = &mut nodes[parent] {
        element.children.push(child);
    }
}

/// Adds text to the open element, joined with text right before it (the reader gives text only inside the root).
fn push_text(nodes: &mut Vec<Node>, stack: &[NodeId], text: &str, max_nodes: usize) -> Result<(), XmlError> {
    let Some(&open) = stack.last() else {
        return Ok(());
    };
    let last = match &nodes[open] {
        Node::Element(element) => element.children.last().copied(),
        Node::Text(_) => None,
    };
    if let Some(last) = last
        && let Node::Text(before) = &mut nodes[last]
    {
        before.push_str(text);
        return Ok(());
    }
    if nodes.len() >= max_nodes {
        return fail("the message has too many nodes");
    }
    let id = nodes.len();
    nodes.push(Node::Text(text.to_owned()));
    push_child(nodes, open, id);
    Ok(())
}

/// Adds the element of a start or empty-element tag below the open element (or as the root) – the reader resolved
/// its names and checked its namespaces; here namespace URIs must be absolute and IDs unique.
fn add_element(
    nodes: &mut Vec<Node>,
    ids: &mut HashMap<String, NodeId>,
    stack: &[NodeId],
    tag: Tag<'_>,
    max_nodes: usize,
) -> Result<NodeId, XmlError> {
    if nodes.len() >= max_nodes {
        return fail("the message has too many nodes");
    }
    // C14N refuses relative namespace URIs; SAML has none.
    if tag.declarations.iter().any(|declaration| !declaration.uri.is_empty() && !declaration.uri.contains(':')) {
        return fail("a namespace URI is relative");
    }
    if tag.declarations.iter().any(|declaration| declaration.uri.len() > MAX_URI) {
        return fail("a namespace URI is too long");
    }
    let id = nodes.len();
    if let Some(value) = tag.attribute("ID")
        && ids.insert(value.to_owned(), id).is_some()
    {
        return fail("two elements of the message have the same ID");
    }
    let parent = stack.last().copied();
    nodes.push(Node::Element(Element {
        prefix: tag.prefix.to_owned(),
        local: tag.local.to_owned(),
        namespace: tag.namespace,
        declarations: tag.declarations.into_iter().map(|d| (d.prefix.to_owned(), d.uri)).collect(),
        attributes: tag
            .attributes
            .into_iter()
            .map(|a| Attribute {
                prefix: a.prefix.to_owned(),
                local: a.local.to_owned(),
                namespace: a.namespace,
                value: a.value,
            })
            .collect(),
        children: Vec::new(),
        parent,
        span: (tag.span.start, tag.span.end),
        content_start: tag.span.end,
    }));
    if let Some(parent) = parent {
        push_child(nodes, parent, id);
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comments_are_dropped_and_text_joined() {
        let doc = Document::parse("<a>user@a<!---->.com<!-- x --></a>").unwrap();
        assert_eq!(doc.text(doc.root()), "user@a.com");
        assert_eq!(doc.children(doc.root()).len(), 1);
    }

    #[test]
    fn attribute_values_are_normalized() {
        let doc = Document::parse("<a b=\"x\ty\r\nz&#xA;&#9;&amp;\"/>").unwrap();
        assert_eq!(doc.attribute(doc.root(), "b"), Some("x y z\n\t&"));
    }

    #[test]
    fn line_ends_in_text_are_normalized() {
        let doc = Document::parse("<a>1\r\n2\r3&#xD;</a>").unwrap();
        assert_eq!(doc.text(doc.root()), "1\n2\n3\r");
    }

    #[test]
    fn what_is_outside_the_profile_is_refused() {
        for (xml, why) in [
            ("<!DOCTYPE a [<!ENTITY e \"x\">]><a>&e;</a>", "DTD"),
            ("<!doctype a><a/>", "DTD"),
            ("<a>&e;</a>", "entity"),
            ("<a b=\"&e;\"/>", "entity"),
            ("<?pi x?><a/>", "processing instruction"),
            ("<a><?pi x?></a>", "processing instruction"),
            ("<p:a/>", "not declared"),
            ("<a xmlns:p=\"urn:x\"><p:b/><q:c/></a>", "not declared"),
            ("<a xmlns:p=\"\"/>", "undeclared"),
            ("<a xmlns=\"relative\"/>", "relative"),
            ("<a b=\"1\" b=\"2\"/>", "duplicated"),
            ("<a xmlns:p=\"urn:x\" xmlns:q=\"urn:x\" p:b=\"1\" q:b=\"2\"/>", "twice"),
            ("<a><b ID=\"x\"/><c ID=\"x\"/></a>", "same ID"),
            ("<a/><b/>", "more than one root"),
            ("<a>&#0;</a>", "character"),
            ("<a>&#x1;</a>", "character"),
            ("<a>\u{1}</a>", "character"),
            ("<a><b></a>", "well-formed"),
            ("<a>", "not closed"),
            ("", "empty"),
            ("<?xml version=\"1.1\"?><a/>", "XML 1.0"),
            ("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>", "UTF-8"),
            ("<a b=\"<\"/>", "<"),
        ] {
            let error = Document::parse(xml).unwrap_err().to_string();
            assert!(error.contains(why), "{xml}: {error}");
        }
    }

    #[test]
    fn size_and_depth_are_bounded() {
        let deep = format!("{}{}", "<a>".repeat(MAX_DEPTH + 1), "</a>".repeat(MAX_DEPTH + 1));
        assert!(Document::parse(&deep).unwrap_err().to_string().contains("deeply"));
        let wide = format!("<a>{}</a>", "<b/>".repeat(MAX_NODES));
        assert!(Document::parse(&wide).unwrap_err().to_string().contains("too many nodes"));
        let large = format!("<a>{}</a>", "x".repeat(MAX_INPUT));
        assert!(Document::parse(&large).unwrap_err().to_string().contains("too large"));
        let attributes: String = (0..=MAX_ATTRIBUTES).map(|n| format!(" a{n}=\"\"")).collect();
        assert!(Document::parse(&format!("<a{attributes}/>")).unwrap_err().to_string().contains("too many attributes"));
        let declarations: String = (0..64).map(|n| format!(" xmlns:p{n}=\"u:\"")).collect();
        let declaring = format!("<a>{}</a>", format!("<b{declarations}/>").repeat(MAX_DECLARATIONS / 64 + 1));
        assert!(Document::parse(&declaring).unwrap_err().to_string().contains("too many namespace declarations"));
        // One long URI would be kept with every element that uses it.
        let uri = format!("<a xmlns=\"urn:{}\"><b/></a>", "x".repeat(MAX_URI));
        assert!(Document::parse(&uri).unwrap_err().to_string().contains("URI is too long"));
    }

    #[test]
    fn spans_point_into_the_source() {
        let xml = "<?xml version=\"1.0\"?>\n<a xmlns=\"urn:a\"><b x=\"1\">t</b><c/></a>";
        let doc = Document::parse(xml).unwrap();
        let b = doc.child_elements(doc.root()).next().unwrap();
        let element = doc.element(b).unwrap();
        assert_eq!(&xml[element.span.0..element.span.1], "<b x=\"1\">t</b>");
        assert_eq!(&xml[element.content_start..element.span.1], "t</b>");
        assert_eq!(element.namespace, "urn:a");
        let c = doc.child_elements(doc.root()).nth(1).unwrap();
        let element = doc.element(c).unwrap();
        assert_eq!(&xml[element.span.0..element.span.1], "<c/>");
    }
}
