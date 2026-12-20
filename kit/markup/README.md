<!-- SPDX-License-Identifier: MIT -->
# kernoid-markup

Markup languages for [kernoid](https://kernoid.dev), its own code without dependencies – each language a feature:

| Feature | Language |
|---|---|
| `markdown` | Markdown: CommonMark 0.31.2 to HTML or plain text (`markdown`) |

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
- **GitHub's extensions** as options, off by default (`Options::gfm()` turns them on): tables, strikethrough, autolinks
  without `<…>` and task lists – tested with the examples of the GitHub Flavored Markdown specification 0.29.
- **Near-linear time** on any input (cmark's pathological cases are tests), and no recursion: input nested tens of
  thousands of levels deep neither overflows the stack nor slows down.
- `to_text` gives plain text for notifications, previews and search.

Part of kernoid's kit: MIT ([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is
AGPL-3.0. Its test data – the specifications' examples (CC BY-SA 4.0) and WHATWG's entities (CC BY 4.0) – stays in
the repository and is not part of the package.
