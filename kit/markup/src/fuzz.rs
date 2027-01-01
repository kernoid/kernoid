// SPDX-License-Identifier: MIT
//! What `fuzz/` and the smoke test feed with inputs nobody meant: each function takes any bytes, and must come back
//! without a panic, in time and memory that grow with the input. Built for tests and with `cargo fuzz` only.

/// Fails if the output is longer than what each byte of the input may become – a tag or two, a line's prefix – and what
/// repetitions may add at most: an input that is written many times over has to be bounded by its parser.
#[cfg(any(feature = "html", feature = "markdown"))]
fn in_proportion(input: &[u8], output: &str) {
    let most = 4_000_000 + 100 * input.len();
    assert!(output.len() <= most, "{} bytes became {}", input.len(), output.len());
}

#[cfg(feature = "html")]
/// HTML as text, as a preview and made safe.
pub fn html(data: &[u8]) {
    use crate::html::{decode, to_preview, to_safe_html, to_text};
    let text = String::from_utf8_lossy(data);
    for written in [to_text(&text, None), to_text(&text, Some(72)), to_preview(&text), decode(&text)] {
        in_proportion(data, &written);
    }
    let safe = to_safe_html(&text, &mut |_| None, &mut |_| None);
    in_proportion(data, &safe);
    assert_eq!(to_safe_html(&safe, &mut |_| None, &mut |_| None), safe, "safe HTML made safe once more");
    let lower = safe.to_ascii_lowercase();
    for never in ["<script", "<link", "<iframe", "<svg", "<base", "<meta", "@import"] {
        assert!(!lower.contains(never) || (never == "@import" && text.to_ascii_lowercase().contains(never)), "{never}");
    }
}

#[cfg(feature = "markdown")]
/// Markdown to HTML, text and a preview, with and without GitHub's extensions.
pub fn markdown(data: &[u8]) {
    use crate::markdown::{Options, to_html, to_preview, to_text};
    let text = String::from_utf8_lossy(data);
    for options in [Options::default(), Options::gfm()] {
        let html = to_html(&text, options);
        assert!(!html.to_ascii_lowercase().contains("<script"), "raw HTML in the output");
        for written in [html, to_text(&text, options), to_preview(&text, options)] {
            in_proportion(data, &written);
        }
    }
}

#[cfg(feature = "xml")]
/// An XML document, read to its end or its first error.
pub fn xml(data: &[u8]) {
    use crate::xml::{Event, Limits, Reader};
    let Ok(text) = std::str::from_utf8(data) else { return };
    let limits = Limits { size: 1 << 20, depth: 64, attributes: 64, name: 256 };
    let Ok(mut reader) = Reader::new(text, limits) else { return };
    loop {
        match reader.next_event() {
            Ok(Event::Eof) => break,
            Ok(event) => drop(format!("{event:?}")),
            Err(error) => {
                let _ = error.line_column(text);
                break;
            }
        }
    }
}

#[allow(dead_code, reason = "without the features there is nothing to run")]
#[cfg(test)]
#[path = "../../smoke.rs"]
mod smoke;

#[allow(unused_imports, reason = "without the features there is nothing to run")]
#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "html")]
    #[test]
    fn html_smoke() {
        smoke::run(
            &[b"<!DOCTYPE html><html><head><style>p { a: b }</style><title>T</title></head><body><p class=\"a\">Hi \
                  <b>you</b>&amp;&nbsp;&#x20ac;<br><a href='https://a.example/'>link</a><ul><li>one<li>two</ul>\
                  <table><tr><td>1<td>2</table><pre> x\n y</pre><!-- c --></body></html>"],
            &[
                b"<p>",
                b"</p>",
                b"<div>",
                b"<",
                b"</",
                b"<!--",
                b"-->",
                b"<!-",
                b"<script>",
                b"</script",
                b"<style>",
                b"<ul><li>",
                b"<ol>",
                b"<blockquote>",
                b"<table><tr><td>",
                b"<pre>",
                b"&",
                b"&#",
                b"&#x1F600;",
                b"&amp",
                b"<a href=",
                b"<a href='x'>",
                b"\"",
                b"'",
                b"=",
                b" ",
                b"\n",
                b"a ",
                b"<![CDATA[",
                b"<title>",
                b"\xc3\xa4",
            ],
            html,
        );
    }

    #[cfg(feature = "markdown")]
    #[test]
    fn markdown_smoke() {
        smoke::run(
            &[
                b"# Title\n\nSome *em* and **strong** `code` [a link](https://a.example/ \"t\") ![i](b.png)\n\n- one\n  \
                  - two\n\n1. x\n\n> quote\n> > deep\n\n```rust\nfn x() {}\n```\n\n| a | b |\n|---|:-:|\n| 1 | 2 |\n\n\
                  [ref]: /url 'title'\n\n[ref] <https://b.example> ~~gone~~ www.c.example a@d.example &copy;\n\n\
                  Setext\n===\n\n<div>\nraw\n</div>\n",
            ],
            &[
                b"*", b"**", b"_", b"*a ", b"_a_", b"**a*", b"`", b"``a`", b"[", b"]", b"](", b"[a](", b"[a]", b"![", b"<",
                b"<a ", b"<!--", b"<?", b"<!A", b"<![CDATA[", b"> ", b"- ", b"1. ", b"* a\n", b"    ", b"\t", b"\n", b"\n\n", b"#", b"~~~\n",
                b"~", b"~~a", b"|", b"|a", b"|-|\n", b"a|b\n-|-\n", b"[a]: b\n", b"[a]: <", b"\\", b"&", b"&#", b"www.a", b"http://", b"a@b.",
                b"a@", b"(", b")", b"=", b"\"", b"- [ ] ", b"\xc3\xa4", b"<https://a", b"***\n", b"> - ",
            ],
            markdown,
        );
    }

    #[cfg(feature = "xml")]
    #[test]
    fn xml_smoke() {
        smoke::run(
            &[
                b"<?xml version=\"1.0\" encoding=\"utf-8\"?><!-- c --><D:propfind xmlns:D=\"DAV:\" xmlns=\"x\">\
                  <D:prop a=\"1\" D:b='2&lt;'><D:getetag/><c>t &amp; &#65;<![CDATA[ <raw> ]]></c></D:prop></D:propfind>",
            ],
            &[
                b"<a>", b"</a>", b"<a", b"<a/>", b" a=\"1\"", b" xmlns:a=\"b\"", b"<!--", b"-->", b"<![CDATA[", b"]]>", b"&amp;",
                b"&#", b"&", b"<?a", b"?>", b"<!DOCTYPE", b"a", b":", b"\"", b" ", b"]]", b"\xc3\xa4",
            ],
            xml,
        );
    }
}
