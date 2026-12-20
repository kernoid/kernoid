// SPDX-License-Identifier: MIT
//! The document as one arena of nodes, blocks and inlines alike, linked by index: no recursion builds, walks or
//! drops it, so that input nested ten thousand levels deep is as safe as any other.

/// A node's index in the arena.
pub(super) type Id = usize;
/// No node.
pub(super) const NONE: Id = usize::MAX;
/// The document, always the first node.
pub(super) const ROOT: Id = 0;

/// Alignment of a table's column (GitHub's tables).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Align {
    None,
    Left,
    Center,
    Right,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ListData {
    pub ordered: bool,
    /// The bullet (`-`, `+`, `*`) or the delimiter after the number (`.`, `)`).
    pub marker: u8,
    pub start: u32,
    pub tight: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CodeData {
    pub fenced: bool,
    pub fence_char: u8,
    pub fence_len: usize,
    pub fence_offset: usize,
    pub info: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    Document,
    BlockQuote,
    List(ListData),
    /// A list item: its marker's indentation and the columns from there to its content.
    Item {
        marker_offset: usize,
        padding: usize,
    },
    Paragraph,
    Heading {
        level: u8,
    },
    ThematicBreak,
    CodeBlock(CodeData),
    /// An HTML block of the start condition 1–7.
    HtmlBlock(u8),
    Table(Vec<Align>),
    TableRow {
        header: bool,
    },
    TableCell(Align),
    /// A paragraph that held only link reference definitions: not shown, but it still decides whether a list is
    /// tight.
    Removed,
    Text(String),
    Code(String),
    Html(String),
    SoftBreak,
    HardBreak,
    Emph,
    Strong,
    Strike,
    Link {
        url: String,
        title: String,
    },
    Image {
        url: String,
        title: String,
    },
    /// The checkbox of a task list item (GitHub's task lists): checked or not.
    Checkbox(bool),
}

#[derive(Debug)]
pub(super) struct Node {
    pub kind: Kind,
    pub parent: Id,
    pub first: Id,
    pub last: Id,
    pub prev: Id,
    pub next: Id,
    /// Block parsing: the block still takes lines.
    pub open: bool,
    /// Block parsing: the raw text of a leaf block.
    pub content: String,
    /// Block parsing: the first and the last line that belong to the block, to tell tight lists from loose ones.
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug)]
pub(super) struct Tree {
    pub nodes: Vec<Node>,
}

impl std::ops::Index<Id> for Tree {
    type Output = Node;
    fn index(&self, id: Id) -> &Node {
        &self.nodes[id]
    }
}

impl std::ops::IndexMut<Id> for Tree {
    fn index_mut(&mut self, id: Id) -> &mut Node {
        &mut self.nodes[id]
    }
}

impl Tree {
    pub fn new() -> Self {
        let mut tree = Tree { nodes: Vec::new() };
        tree.add(Kind::Document, 0);
        tree
    }

    /// A node, not yet linked.
    pub fn add(&mut self, kind: Kind, line: usize) -> Id {
        self.nodes.push(Node {
            kind,
            parent: NONE,
            first: NONE,
            last: NONE,
            prev: NONE,
            next: NONE,
            open: true,
            content: String::new(),
            start_line: line,
            end_line: line,
        });
        self.nodes.len() - 1
    }

    /// Links `child` as the last child of `parent`.
    pub fn append(&mut self, parent: Id, child: Id) {
        let last = self[parent].last;
        self[child].parent = parent;
        self[child].prev = last;
        self[child].next = NONE;
        if last == NONE {
            self[parent].first = child;
        } else {
            self[last].next = child;
        }
        self[parent].last = child;
    }

    /// Links `node` right after `sibling`.
    pub fn insert_after(&mut self, sibling: Id, node: Id) {
        let parent = self[sibling].parent;
        let next = self[sibling].next;
        self[node].parent = parent;
        self[node].prev = sibling;
        self[node].next = next;
        self[sibling].next = node;
        if next == NONE {
            self[parent].last = node;
        } else {
            self[next].prev = node;
        }
    }

    /// Takes `node` out of its parent's children.
    pub fn unlink(&mut self, node: Id) {
        let (parent, prev, next) = (self[node].parent, self[node].prev, self[node].next);
        if prev == NONE {
            if parent != NONE {
                self[parent].first = next;
            }
        } else {
            self[prev].next = next;
        }
        if next == NONE {
            if parent != NONE {
                self[parent].last = prev;
            }
        } else {
            self[next].prev = prev;
        }
        self[node].parent = NONE;
        self[node].prev = NONE;
        self[node].next = NONE;
    }

    /// Moves the siblings after `from` up to (without) `to` – all of them if `to` is `NONE` – into `wrapper`, and
    /// links `wrapper` right after `from`.
    pub fn wrap_after(&mut self, from: Id, to: Id, wrapper: Id) {
        let mut child = self[from].next;
        while child != to && child != NONE {
            let next = self[child].next;
            self.unlink(child);
            self.append(wrapper, child);
            child = next;
        }
        self.insert_after(from, wrapper);
    }
}
