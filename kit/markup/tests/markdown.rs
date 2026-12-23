// SPDX-License-Identifier: MIT
//! What the specifications' examples do not show: the defaults are safe to show, plain text, and pathological input –
//! the list of cmark's `test/pathological_tests.py`, written again here – takes near-linear time and does not
//! overflow the stack.

use std::time::{Duration, Instant};

use kernoid_markup::markdown::{Options, to_html, to_preview, to_text};

fn html(text: &str) -> String {
    to_html(text, Options::default())
}

#[test]
fn raw_html_is_escaped_by_default() {
    assert_eq!(html("a <b onclick=\"x()\">b</b>"), "<p>a &lt;b onclick=&quot;x()&quot;&gt;b&lt;/b&gt;</p>\n");
    assert_eq!(html("<script>alert(1)</script>"), "<p>&lt;script&gt;alert(1)&lt;/script&gt;</p>\n");
    assert_eq!(html("<div>\n*a*\n</div>"), "<p>&lt;div&gt;\n*a*\n&lt;/div&gt;</p>\n");
    assert_eq!(html("<!-- hidden -->"), "<p>&lt;!-- hidden --&gt;</p>\n");
    assert_eq!(html("x <img src=x onerror=alert(1)>"), "<p>x &lt;img src=x onerror=alert(1)&gt;</p>\n");
    // Also with GitHub's extensions.
    assert_eq!(to_html("<iframe src=x>", Options::gfm()), "<p>&lt;iframe src=x&gt;</p>\n");
}

#[test]
fn raw_html_passes_when_trusted() {
    let mut options = Options::default();
    options.raw_html = true;
    assert_eq!(to_html("a <b>b</b>", options), "<p>a <b>b</b></p>\n");
    assert_eq!(to_html("<div>\n*a*\n</div>", options), "<div>\n*a*\n</div>\n");
}

#[test]
fn dangerous_urls_lead_nowhere_by_default() {
    for text in [
        "[a](javascript:alert(1))",
        "[a](JaVaScRiPt:alert(1))",
        "[a](vbscript:msgbox)",
        "[a](file:///etc/passwd)",
        "[a](data:text/html;base64,PHNjcmlwdD4=)",
        "[a](javascript&#58;alert(1))",
        "[a](&#x20;javascript:alert(1))",
        "[a](<java\tscript:alert(1)>)",
        "[a]\n\n[a]: javascript:alert(1)",
    ] {
        let got = html(text);
        assert!(got.contains("<a href=\"\">a</a>"), "{text:?} gave {got:?}");
    }
    assert_eq!(html("<javascript:alert(1)>"), "<p><a href=\"\">javascript:alert(1)</a></p>\n");
    assert_eq!(html("![x](javascript:alert(1))"), "<p><img src=\"\" alt=\"x\" /></p>\n");
    assert_eq!(html("![x](data:image/png;base64,AAAA)"), "<p><img src=\"\" alt=\"x\" /></p>\n");
}

#[test]
fn data_images_only_when_asked() {
    let mut options = Options::default();
    options.data_images = true;
    assert_eq!(
        to_html("![x](data:image/png;base64,AAAA)", options),
        "<p><img src=\"data:image/png;base64,AAAA\" alt=\"x\" /></p>\n"
    );
    // Never as a link, never another type.
    assert_eq!(to_html("[x](data:image/png;base64,AAAA)", options), "<p><a href=\"\">x</a></p>\n");
    assert_eq!(to_html("![x](data:image/svg+xml;base64,AAAA)", options), "<p><img src=\"\" alt=\"x\" /></p>\n");
}

#[test]
fn safe_urls_and_attributes_stay() {
    assert_eq!(
        html("[a](https://example.com/?q=1&r=\"2\" \"t\\\"itle\")"),
        "<p><a href=\"https://example.com/?q=1&amp;r=%222%22\" title=\"t&quot;itle\">a</a></p>\n"
    );
    assert_eq!(html("[a](/relative/path)"), "<p><a href=\"/relative/path\">a</a></p>\n");
    assert_eq!(html("<mailto:a@example.com>"), "<p><a href=\"mailto:a@example.com\">mailto:a@example.com</a></p>\n");
    assert_eq!(html("[a](javascripts/app.js)"), "<p><a href=\"javascripts/app.js\">a</a></p>\n");
    let mut options = Options::default();
    options.unsafe_urls = true;
    assert_eq!(to_html("[a](javascript:x)", options), "<p><a href=\"javascript:x\">a</a></p>\n");
}

#[test]
fn extensions_are_off_by_default() {
    assert_eq!(html("~~a~~ www.example.com"), "<p>~~a~~ www.example.com</p>\n");
    assert_eq!(html("| a |\n| - |"), "<p>| a |\n| - |</p>\n");
    assert_eq!(html("- [x] done"), "<ul>\n<li>[x] done</li>\n</ul>\n");
    assert_eq!(
        to_html("- [x] done\n- [ ] open", Options::gfm()),
        "<ul>\n<li><input checked=\"\" disabled=\"\" type=\"checkbox\"> done</li>\n\
         <li><input disabled=\"\" type=\"checkbox\"> open</li>\n</ul>\n"
    );
    assert_eq!(
        to_html("see www.example.com.", Options::gfm()),
        "<p>see <a href=\"http://www.example.com\">www.example.com</a>.</p>\n"
    );
}

#[test]
fn plain_text() {
    let text = "# Title\n\nSome *emphasis*, `code` and a [link](https://example.com).\n\n\
                - one\n- two\n\n1. first\n2. second\n\n> quoted <b>html</b>\n\n<div>raw</div>\n\n\
                ```\nlet x = 1;\n```\n\n![an image](i.png)";
    assert_eq!(
        to_text(text, Options::default()),
        "Title\n\nSome emphasis, code and a link <https://example.com>.\n\n- one\n- two\n\n1. first\n2. second\n\n\
         > quoted html\n\nlet x = 1;\n\nan image"
    );
    assert_eq!(
        to_preview(text, Options::default()),
        "Title Some emphasis, code and a link. one two first second quoted html let x = 1; an image"
    );
    assert_eq!(to_text("- [x] a\n- [ ] b", Options::gfm()), "- [x] a\n- [ ] b");
    assert_eq!(to_text("| a | b |\n|---|---|\n| 1 | 2 |", Options::gfm()), "a | b\n1 | 2");
    assert_eq!(to_text("line  \nbreak\nsoft", Options::default()), "line\nbreak\nsoft");
    assert_eq!(to_text("", Options::default()), "");
}

/// The full rendering keeps link targets, list markers and quotation prefixes; a preview has readable text only.
#[test]
fn previews_and_the_full_text() {
    let text = "> a [link](https://example.com/x)\n>\n> > deeper\n\n- > quoted item\n- [](https://empty.example)\n\n\
                <https://auto.example> [mail](mailto:a@b.example) [here](#top)";
    assert_eq!(
        to_text(text, Options::default()),
        "> a link <https://example.com/x>\n>\n> > deeper\n\n- > quoted item\n- https://empty.example\n\n\
         https://auto.example mail <mailto:a@b.example> here"
    );
    assert_eq!(to_preview(text, Options::default()), "a link deeper quoted item https://auto.example mail here");
    assert_eq!(to_preview("- [x] done\n- [ ] open", Options::gfm()), "done open");
    assert_eq!(to_preview("| a | b |\n|---|---|\n| 1 | 2 |", Options::gfm()), "a b 1 2");
    assert_eq!(to_preview("", Options::default()), "");
    // Deep quotations: only the outermost 16 levels are drawn.
    let deep = format!("{}deep", "> ".repeat(10_000));
    assert_eq!(to_text(&deep, Options::default()), format!("{}deep", "> ".repeat(16)));
}

#[test]
fn line_endings_and_nul() {
    assert_eq!(html("a\r\nb\rc\n"), "<p>a\nb\nc</p>\n");
    assert_eq!(html("a\0b"), "<p>a\u{fffd}b</p>\n");
    assert_eq!(html("&#0; &#xD800; &#1114112; &#12345678;"), "<p>\u{fffd} \u{fffd} \u{fffd} &amp;#12345678;</p>\n");
}

/// Renders `text` in both forms within `limit` – near-linear input sizes, so that quadratic time fails.
fn fast(name: &str, text: &str, options: Options) -> String {
    let start = Instant::now();
    let out = to_html(text, options);
    let _ = to_text(text, options);
    let took = start.elapsed();
    assert!(took < Duration::from_secs(3), "{name}: {} bytes took {took:?}", text.len());
    out
}

#[test]
fn pathological_input_takes_near_linear_time() {
    let n = 30_000;
    let gfm = Options::gfm();
    let mut trusted = Options::gfm();
    trusted.raw_html = true;
    let cases: Vec<(&str, String)> = vec![
        ("nested strong emph", format!("{}b{}", "*a **a ".repeat(n / 8), " a** a*".repeat(n / 8))),
        ("many emph closers with no openers", "a_ ".repeat(n)),
        ("many emph openers with no closers", "_a ".repeat(n)),
        ("many 3-emph openers with no closers", "a***b ".repeat(n / 2)),
        ("many link closers with no openers", "a]".repeat(n)),
        ("many link openers with no closers", "[a".repeat(n)),
        ("mismatched openers and closers", "*a_ ".repeat(n)),
        ("openers and closers multiple of 3", format!("a**b{}", "c* ".repeat(n))),
        ("link openers and emph closers", "[ a_".repeat(n)),
        ("pattern [ (]( repeated", "[ (](".repeat(n)),
        ("pattern ![[]() repeated", "![[]()".repeat(n)),
        ("hard link/emph case", "**x [a*b**c*](d)".repeat(n / 10)),
        ("nested brackets", format!("{}a{}", "[".repeat(n), "]".repeat(n))),
        ("nested brackets with a reference", format!("{}a{}\n\n[a]: /u", "[".repeat(n), "]".repeat(n))),
        ("nested block quotes", format!("{}a", "> ".repeat(n / 3))),
        ("nested list items on one line", format!("{}a", "- ".repeat(n / 3))),
        ("NUL", "abc\0de\0".repeat(n)),
        ("backticks", (1..1500).map(|i| format!("e{}", "`".repeat(i))).collect()),
        ("unclosed links A", "[a](<b".repeat(n)),
        ("unclosed links B", "[a](b".repeat(n)),
        ("unclosed <!--", format!("</{}", "<!--".repeat(n))),
        ("unclosed <?", format!("</{}", "<?".repeat(n))),
        ("unclosed <!X", format!("</{}", "<!X".repeat(n))),
        ("unclosed <![CDATA[", format!("</{}", "<![CDATA[".repeat(n))),
        ("unclosed attribute values", "<a b='".repeat(n)),
        ("many references", "[a]: /u\n".repeat(n)),
        ("references used", format!("{}\n\n{}", "[a] ".repeat(n), "[a]: /u")),
        ("long label attempts", format!("{}\n\n[x]: /u", "[x][".repeat(n))),
        ("nested emphasis", format!("{}a{}", "*".repeat(n), "*".repeat(n))),
        ("nested strikethrough", "~~a ".repeat(n)),
        ("table with many rows", format!("| a | b |\n| - | - |\n{}", "| x |\n".repeat(n))),
        ("autolinks", "www.a.com ".repeat(n / 2)),
        ("autolink closing parens", format!("www.a.com/{}", ")".repeat(n))),
        ("emails", "a@b.c ".repeat(n / 2)),
        ("at signs", "a@".repeat(n)),
        ("entities", "&amp;&#123;&nosuch;&".repeat(n / 4)),
        ("tabs", "\t-\t>\t".repeat(n / 3)),
    ];
    for (name, text) in &cases {
        fast(name, text, gfm);
        fast(name, text, trusted);
    }
}

/// Input that names something once and has it written many times: the output must not grow with its square.
#[test]
fn the_output_grows_with_the_input() {
    let n = 32 * 1024;
    let columns = n / 4;
    let wide = format!("|{}\n|{}\n{}", "a|".repeat(columns), "-|".repeat(columns), "|x|\n".repeat(columns));
    let url = format!("{}\n\n[a]: /{}", "[a] ".repeat(n / 4), "u".repeat(n));
    let title = format!("{}\n\n[a]: /u '{}'", "![a] ".repeat(n / 4), "&".repeat(n));
    let paragraphs = format!("{}[a]: /{}", "[a]\n\n".repeat(n / 4), "u".repeat(n));
    for (name, text) in [("table", wide), ("url", url), ("title", title), ("paragraphs", paragraphs)] {
        let limit = 4_000_000 + 64 * text.len();
        for options in [Options::default(), Options::gfm()] {
            let length = to_html(&text, options).len();
            assert!(length <= limit, "{name}: {} bytes became {length} of HTML", text.len());
            let length = to_text(&text, options).len();
            assert!(length <= limit, "{name}: {} bytes became {length} of text", text.len());
        }
    }
}

#[test]
fn short_rows_and_repeated_references_work_as_ever() {
    let rows = to_html(&format!("|a|b|c|\n|-|-|-|\n{}", "|x|\n".repeat(2000)), Options::gfm());
    assert_eq!(rows.matches("<td></td>").count(), 4000);
    let link = format!("/{}", "u".repeat(100));
    let links = html(&format!("{}\n\n[a]: {link}", "[a] ".repeat(500)));
    assert_eq!(links.matches(&format!("<a href=\"{link}\">a</a>")).count(), 500);
}

#[test]
fn deep_nesting_does_not_overflow_the_stack() {
    let n = 50_000;
    let quotes = fast("quotes", &format!("{}a", ">".repeat(n)), Options::default());
    assert_eq!(quotes.matches("<blockquote>").count(), n);
    let emphasis = fast("emphasis", &format!("{}a{}", "*".repeat(n), "*".repeat(n)), Options::default());
    assert_eq!(emphasis.matches("<strong>").count(), n / 2);
    let links = fast("links", &format!("{}a{}", "![".repeat(n), "](b)".repeat(n)), Options::default());
    assert!(links.starts_with("<p><img src=\"b\" alt=\"a\" />"));
    let lists = fast("lists", &format!("{}a", "* ".repeat(n / 2)), Options::default());
    assert_eq!(lists.matches("<ul>").count(), n / 2);
}
