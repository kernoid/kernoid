<!-- SPDX-License-Identifier: MIT -->
# kernoid-markup

Markup – text annotated with tags or marks: kernoid's one implementation of each markup language it reads, each a
feature, written from its standard, without dependencies but [kernoid-codec](../codec)'s percent-encoding (for
Markdown's URLs). Data formats (JSON, YAML, TOML) do not belong here.

- `html` – HTML as plain text, kernoid's own, written from the HTML standard's syntax (tokenization, raw text
  elements, character references): block elements become lines, paragraphs, headings, lists, quotations and
  preformatted text keep their shape, links become `text <url>`, images their alternative text; nothing of scripts,
  styles or the head is shown, nothing is run or loaded. Lines are wrapped at a width, or not at all (previews and
  search text). The work is linear in the input whatever it holds. And HTML of others as HTML to show
  (`to_safe_html`): written anew with its text, structure, styles and links; it loads and connects to nothing by itself.
- `markdown` – CommonMark 0.31.2 to HTML that is safe to show, or to plain text; GitHub's extensions as options
  (see below).
- `xml` – a strict XML reader, kernoid's own, written from XML 1.0 (Fifth Edition) and Namespaces in XML 1.0 – a pull
  reader with namespaces resolved, attribute values and line ends normalized, positions for errors; it refuses DTDs,
  entities other than the five predefined ones, processing instructions other than the XML declaration, encodings
  other than UTF-8 and everything beyond the limits its caller gives. And `escape` for text and attribute values.

kernoid's server reads WebDAV and SAML with `xml`; kernoid-mime turns HTML mail into text with `html` – what the
server stores as previews and search text, and what the SDK shows.

## Markdown

kernoid's own CommonMark parser and renderer, written from the
[CommonMark specification 0.31.2](https://spec.commonmark.org/0.31.2/) – its block structure in two phases as its
appendix describes, emphasis by the delimiter-run algorithm, links and images with reference definitions, all of HTML's
named character references (generated from WHATWG's `entities.json`), autolinks, raw HTML, breaks and tabs. Every
example of the specification passes.

```rust
use kernoid_markup::markdown::{Options, to_html, to_text};

let html = to_html("Hello *world* <script>", Options::default());   // <p>Hello <em>world</em> &lt;script&gt;</p>
let text = to_text("# Hi\n\nA [link](https://example.com)", Options::default());   // "Hi\n\nA link"
let github = to_html("| a | b |\n|---|---|\n| ~~x~~ | www.example.com |", Options::gfm());
```

- **Safe to show by default:** raw HTML is escaped, links and images to `javascript:`, `vbscript:`, `file:` and
  `data:` lead nowhere (`href=""`). `Options::raw_html` and `Options::unsafe_urls` are for trusted input only;
  `Options::data_images` allows `data:image/png|gif|jpeg|webp` in images.
- **What it shows may still load and connect:** an image from elsewhere is loaded with the page, and links lead there.
  Where that must not happen, give the HTML to `html::to_safe_html`.
- **GitHub's extensions** as options, off by default (`Options::gfm()` turns them on): tables, strikethrough, autolinks
  without `<…>` and task lists – tested with the examples of the GitHub Flavored Markdown specification 0.29.
- **Near-linear time** on any input (cmark's pathological cases are tests), and no recursion: input nested tens of
  thousands of levels deep neither overflows the stack nor slows down.
- `to_text` gives plain text for notifications, previews and search.

Part of [kernoid](https://kernoid.dev)'s kit: MIT ([LICENSE](LICENSE)), so that apps under any licence may use it;
kernoid's server is AGPL-3.0. The test data of `markdown` – the specifications' examples
(CC BY-SA 4.0) and WHATWG's entities (CC BY 4.0) – stays in the repository and is not part of the package.
