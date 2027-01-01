// SPDX-License-Identifier: MIT
//! HTML of others as HTML that does nothing by itself: written anew from its tokens – only elements and attributes
//! known here, every one in the same plain form, so that no browser reads something else in it than was checked.

use super::{Attributes, ENDS_FOREIGN, FOREIGN, RAW, Token, Tokens, attribute, css::to_safe_css, decode};

/// The elements that stay. Of others stays what is in them.
const ELEMENTS: [&str; 69] = [
    "a",
    "abbr",
    "address",
    "area",
    "article",
    "aside",
    "b",
    "bdi",
    "bdo",
    "big",
    "blockquote",
    "body",
    "br",
    "caption",
    "center",
    "cite",
    "code",
    "col",
    "colgroup",
    "dd",
    "del",
    "div",
    "dl",
    "dt",
    "em",
    "figcaption",
    "figure",
    "font",
    "footer",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "header",
    "hr",
    "i",
    "img",
    "ins",
    "kbd",
    "li",
    "main",
    "map",
    "mark",
    "nav",
    "ol",
    "p",
    "pre",
    "q",
    "s",
    "samp",
    "section",
    "small",
    "span",
    "strike",
    "strong",
    "sub",
    "sup",
    "table",
    "tbody",
    "td",
    "tfoot",
    "th",
    "thead",
    "tr",
    "tt",
    "u",
    "ul",
];

/// Those without an end tag.
const VOID: [&str; 5] = ["area", "br", "col", "hr", "img"];

/// The attributes that stay as they are: how something looks, and what it says.
const ATTRIBUTES: [&str; 37] = [
    "align",
    "alink",
    "alt",
    "bgcolor",
    "border",
    "bordercolor",
    "cellpadding",
    "cellspacing",
    "class",
    "clear",
    "color",
    "cols",
    "colspan",
    "coords",
    "dir",
    "face",
    "frame",
    "height",
    "hspace",
    "id",
    "lang",
    "link",
    "name",
    "noshade",
    "nowrap",
    "role",
    "rowspan",
    "rules",
    "shape",
    "size",
    "start",
    "text",
    "type",
    "valign",
    "vlink",
    "vspace",
    "width",
];

/// The pictures that are only pixels: an SVG is a document of its own.
const PICTURES: [&str; 10] = ["png", "x-png", "gif", "jpeg", "jpg", "pjpeg", "webp", "avif", "bmp", "x-ms-bmp"];

/// HTML that others wrote as HTML to show as a page, or within a frame: its text, structure, links, styles and the
/// pictures it holds itself. Nothing in what this gives runs, and it loads and connects to nothing when it is shown:
/// no scripts, forms, frames, media, drawings or `<link>`, and no address elsewhere in a style.
///
/// - `link` is given the address of each link to the web (`http:`, `https:`) and gives the one to write, or `None`
///   for no link. A browser may follow up a link before anyone clicks it: to prevent that, give an address of the
///   program's own that leads on. A link opens in a new window, and its tooltip is its address,
///   whatever the HTML says. Links to `mailto:` and within the page stay, others do not.
/// - `image` is given the address of each picture that is not in the HTML itself, like `cid:` in mail, and gives the
///   picture as a `data:` URL, or `None` for none. It is asked at each place anew: limit what they hold together.
///
/// Serve it with a Content-Security-Policy nevertheless, as a second line.
///
/// ```
/// use kernoid_markup::html::to_safe_html;
///
/// let mail = r#"<link rel="preconnect" href="https://x.example"><p style="color: red" onclick="x()">Hi</p>"#;
/// assert_eq!(to_safe_html(mail, &mut |_| None, &mut |_| None), r#"<p style="color: red">Hi</p>"#);
/// ```
pub fn to_safe_html(
    html: &str,
    link: &mut dyn FnMut(&str) -> Option<String>,
    image: &mut dyn FnMut(&str) -> Option<String>,
) -> String {
    // Left out, it would make one of what was before and after it.
    let html = html.replace('\0', "\u{FFFD}");
    let mut out = String::with_capacity(html.len());
    let mut tokens = Tokens { html: &html, at: 0 };
    // What is passed over with all in it – a drawing, a formula, a template –, and how many of it are open.
    let mut hidden: Option<(&str, usize)> = None;
    while let Some(token) = tokens.next_token() {
        match token {
            Token::Text(text) if hidden.is_none() => write_text(&mut out, text),
            Token::Text(_) => {}
            Token::Start { name, attributes, closed } => {
                let foreign = hidden.is_some_and(|(open, _)| FOREIGN.contains(&open));
                if !foreign && let Some(raw) = RAW.iter().find(|raw| **raw == name) {
                    let text = tokens.raw(raw);
                    if name == "style" && hidden.is_none() {
                        out.push_str("<style");
                        if let Some(media) = attribute(attributes, "media") {
                            write_attribute(&mut out, "media", &media, true);
                        }
                        out.push('>');
                        out.push_str(&to_safe_css(text, image));
                        out.push_str("</style>");
                    }
                    continue;
                }
                let font =
                    name == "font" && ["color", "face", "size"].iter().any(|a| attribute(attributes, a).is_some());
                if foreign && (font || ENDS_FOREIGN.contains(&name.as_str())) {
                    hidden = None;
                }
                match &mut hidden {
                    Some((open, count)) => *count += usize::from(*open == name && !closed),
                    None => match ["svg", "math", "template"].iter().find(|hides| **hides == name) {
                        Some(hides) if *hides == "template" || !closed => hidden = Some((hides, 1)),
                        Some(_) => {}
                        None => {
                            if let Some(element) = ELEMENTS.iter().find(|element| **element == name) {
                                start(&mut out, element, attributes, link, image);
                            }
                        }
                    },
                }
            }
            Token::End(name) => match &mut hidden {
                Some((open, count)) if *open == name => {
                    *count -= 1;
                    if *count == 0 {
                        hidden = None;
                    }
                }
                Some(_) => {}
                None => {
                    if ELEMENTS.contains(&name.as_str()) && !VOID.contains(&name.as_str()) {
                        out.push_str("</");
                        out.push_str(&name);
                        out.push('>');
                    }
                }
            },
        }
    }
    out
}

/// Writes text. A character reference makes no markup and stays as it is – but for one at the end without its `;`: after
/// it something may be left out, and what follows would go on with it.
fn write_text(out: &mut String, text: &str) {
    let open = |at: &usize| text[at + 1..].bytes().all(|c| c.is_ascii_alphanumeric() || c == b'#');
    let end = text.rfind('&').filter(open).unwrap_or(text.len());
    escape(out, &text[..end], false);
    escape(out, &decode(&text[end..]), true);
}

/// Writes a start tag with the attributes that stay. Of an attribute given twice the first counts, as in browsers.
fn start(
    out: &mut String,
    element: &str,
    attributes: &str,
    link: &mut dyn FnMut(&str) -> Option<String>,
    image: &mut dyn FnMut(&str) -> Option<String>,
) {
    out.push('<');
    out.push_str(element);
    let mut seen: Vec<&str> = Vec::new();
    let links = matches!(element, "a" | "area");
    for (name, value) in Attributes(attributes) {
        let name = name.to_ascii_lowercase();
        let value = value.unwrap_or("");
        let special = ["style", "href", "src", "background", "usemap", "title"];
        let Some(name) = ATTRIBUTES.iter().chain(&special).find(|known| **known == name) else { continue };
        if seen.contains(name) {
            continue;
        }
        seen.push(name);
        match *name {
            "style" => write_attribute(out, name, &to_safe_css(&decode(value), image), true),
            "href" if links => {
                let address = plain_address(&decode(value));
                let lower = address.to_ascii_lowercase();
                if address.starts_with('#') {
                    write_attribute(out, name, &address, true);
                } else if let Some(to) = if lower.starts_with("http:") || lower.starts_with("https:") {
                    link(&address)
                } else {
                    lower.starts_with("mailto:").then(|| address.clone())
                } {
                    write_attribute(out, name, &to, true);
                    write_attribute(out, "title", &address, true);
                    out.push_str(" target=\"_blank\" rel=\"noopener noreferrer nofollow\"");
                }
            }
            "src" | "background" if (*name == "src") == (element == "img") => {
                let address = plain_address(&decode(value));
                let found = if is_picture(&address) { Some(address) } else { image(&address) };
                if let Some(picture) = found.filter(|found| is_picture(found)) {
                    write_attribute(out, name, &picture, true);
                }
            }
            "usemap" if value.starts_with('#') => write_attribute(out, name, value, false),
            "href" | "src" | "background" | "usemap" => {}
            "title" if links => {}
            _ => write_attribute(out, name, value, false),
        }
    }
    out.push('>');
}

/// Writes an attribute; with `decoded`, the value has no character references, and a `&` in it is one.
fn write_attribute(out: &mut String, name: &str, value: &str, decoded: bool) {
    out.push(' ');
    out.push_str(name);
    out.push_str("=\"");
    escape(out, value, decoded);
    out.push('"');
}

fn escape(out: &mut String, text: &str, ampersand: bool) {
    for c in text.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '&' if ampersand => out.push_str("&amp;"),
            '\0' => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
}

/// An address as browsers read it: without blanks and control characters around it and without tabs and line ends in it
/// (URL Standard, 4.4).
pub(super) fn plain_address(address: &str) -> String {
    address.trim_matches(|c: char| c <= ' ').chars().filter(|c| !matches!(c, '\t' | '\n' | '\r')).collect()
}

/// The type of a `data:` URL in lower case, if it is not longer than one of ours.
fn data_type(address: &str) -> Option<String> {
    let (scheme, rest) = address.split_at_checked(5)?;
    let end = rest.bytes().take(64).position(|c| matches!(c, b';' | b','))?;
    scheme.eq_ignore_ascii_case("data:").then(|| rest[..end].to_ascii_lowercase())
}

pub(super) fn is_picture(address: &str) -> bool {
    data_type(address).is_some_and(|kind| kind.strip_prefix("image/").is_some_and(|kind| PICTURES.contains(&kind)))
}

pub(super) fn is_font(address: &str) -> bool {
    let starts = ["font/", "application/font-", "application/x-font-"];
    data_type(address).is_some_and(|kind| starts.iter().any(|start| kind.starts_with(start)))
}

#[cfg(test)]
mod tests {
    use super::super::reader::{Names, fetches};
    use super::*;

    fn safe(html: &str) -> String {
        to_safe_html(html, &mut |to| Some(format!("/leave#{to}")), &mut |from| {
            (from == "cid:logo").then(|| "data:image/png;base64,AA==".to_owned())
        })
    }

    #[test]
    fn what_a_mail_looks_like_stays() {
        for same in [
            "<body bgcolor=\"#fff\"><table width=\"600\"><tr><td style=\"padding: 4px\">A &amp; B &Omega;</td></tr></table></body>",
            "<style media=\"screen\">@media (max-width: 600px) { .a\\3a b > p { color: red !important } }</style>",
            "<p class=\"x\" title=\"say\">1 &lt; 2</p>",
            "<img alt=\"logo\" src=\"data:image/gif;base64,R0lGOD==\">",
            "<a name=\"top\"></a><a href=\"#top\">up</a>",
        ] {
            assert_eq!(safe(same), same);
        }
        assert_eq!(safe("<img src='CID:logo'><img src=cid:logo>"), "<img><img src=\"data:image/png;base64,AA==\">");
        assert_eq!(safe("<td background=cid:logo>"), "<td background=\"data:image/png;base64,AA==\">");
        assert_eq!(safe("<title>t</title><form><button>Go</button></form><object>o</object>"), "Goo");
        assert_eq!(safe("<noscript>n</noscript><!--[if mso]>x<![endif]-->y"), "ny");
        assert_eq!(safe("a<svg><p>b</svg>c<svg><text>d</text></svg>e<template>f</template>g"), "a<p>bceg");
    }

    #[test]
    fn links_lead_where_the_program_says_and_tell_it() {
        let link = |href: &str| safe(&format!("<a href=\"{href}\" title=\"my bank\" ping=\"https://p.example\">x</a>"));
        let written = |href: &str, to: &str| {
            format!("<a href=\"{href}\" title=\"{to}\" target=\"_blank\" rel=\"noopener noreferrer nofollow\">x</a>")
        };
        assert_eq!(
            link(" ht\ttps://a.example/?a=1&amp;b=2"),
            written("/leave#https://a.example/?a=1&amp;b=2", "https://a.example/?a=1&amp;b=2")
        );
        assert_eq!(link("mailto:a@b.example"), written("mailto:a@b.example", "mailto:a@b.example"));
        for none in
            ["javascript:x()", "//a.example", "data:text/html,x", "/login", "file:///etc", "https&colon;//a.example"]
        {
            assert_eq!(link(none), "<a>x</a>", "{none}");
        }
        assert_eq!(
            safe("<map name=m><area shape=rect coords=0,0,9,9 href=https://a.example></map><img usemap=#m>"),
            "<map name=\"m\"><area shape=\"rect\" coords=\"0,0,9,9\" href=\"/leave#https://a.example\" title=\"https://a.example\" \
             target=\"_blank\" rel=\"noopener noreferrer nofollow\"></map><img usemap=\"#m\">"
        );
    }

    #[test]
    fn styles_load_nothing() {
        let css = |css: &str| {
            let html = safe(&format!("<style>{css}</style>"));
            html.strip_prefix("<style>").and_then(|css| css.strip_suffix("</style>")).expect("one style").to_owned()
        };
        assert_eq!(css("<!-- p { color: red } -->"), "  p { color: red }  ");
        assert_eq!(css("@import 'https://a.example/x.css'; p{}"), "@none \"\"; p{}");
        assert_eq!(css("@\\69mport url(//a.example/x.css); p{}"), "@none url(\"\"); p{}");
        assert_eq!(css("@imp/**/ort \"x\""), "@imp ort \"x\"");
        assert_eq!(css("a{content:'@import url(https:a.example)'}"), "a{content:\"\"}");
        assert_eq!(css("p{background:u\\72l( https://a.example/\\) ) red}"), "p{background:url(\"\") red}");
        assert_eq!(css("p{background:URL('cid:logo') red}"), "p{background:URL(\"data:image/png;base64,AA==\") red}");
        assert_eq!(css("p{background:image-set(\"\\68ttps://a.example\" 1x)}"), "p{background:none(\"\" 1x)}");
        assert_eq!(css("p{background:src( 'https://a.example')}"), "p{background:none( \"\")}");
        assert_eq!(
            css("@font-face{src:url(data:font/woff2;base64,AA)}"),
            "@font-face{src:url(\"data:font/woff2;base64,AA\")}"
        );
        assert_eq!(css("p{background:url(data:image/svg+xml,x)}"), "p{background:url(\"\")}");
        assert_eq!(
            css("q::before{content:\"\\201C\"} @media (width<9px){}"),
            "q::before{content:\"“\"} @media (width< 9px){}"
        );
        // An end tag does not come out of an escape.
        assert_eq!(css("a{content:'\\3c/style>'}"), "a{content:\"\\3c /style>\"}");
        assert_eq!(
            safe("<p style='background:url(https://a.example);color:red'>"),
            "<p style=\"background:url(&quot;&quot;);color:red\">"
        );
    }

    /// The one style sheet in what `html` gives.
    fn css_of(css: &str) -> String {
        let html = safe(&format!("<style>{css}</style>"));
        html.strip_prefix("<style>").and_then(|css| css.strip_suffix("</style>")).expect("one style").to_owned()
    }

    /// What is left out never makes one of what was before and after it.
    #[test]
    fn nothing_grows_together() {
        for apart in [
            "u\0rl(https://a.example/)",
            "@imp\0ort u\0rl(https://a.example/);",
            "@\0import 'https://a.example/';",
            "u/**/rl(https://a.example/)",
            "@/**/import 'https://a.example/';",
            "@imp/*\0*/ort 'https://a.example/';",
            "u\\\nrl(https://a.example/)",
            "@\\\nimport 'https://a.example/';",
            "x\u{A0}url(https://a.example/)",
            "x\u{2003}u\\72l(https://a.example/)",
            "'a\nurl(https://a.example/)",
            "u<!--rl(https://a.example/)-->",
            "url('a'\0https://a.example/)",
        ] {
            let html = format!("<style>p{{background:{apart}}}</style><p style=\"background:{apart}\">x</p>");
            let out = safe(&html);
            assert!(!out.contains('\0') && !out.contains("//a"), "{apart:?} gave {out:?}");
            for names in [Names::All, Names::Newer] {
                assert_eq!(fetches(&css_of(apart), names), [""; 0], "{apart:?} gave {out:?}");
            }
        }
        assert_eq!(css_of("a\0b{}"), "a\u{FFFD}b{}");
        assert_eq!(css_of("/\\\n* a */"), "/ \n* a */");
        assert_eq!(css_of("http://a"), "http:/ /a");
        assert_eq!(css_of("url('a\n'//a'"), "url(\"\")\n\"\"");
        assert_eq!(css_of("1\\65 3"), "1\\65 3", "no number with an exponent");
        assert_eq!(css_of("a\\"), "a ");
        assert_eq!(css_of("\\--> a"), "-- > a");
        // Names of functions that take an address as a string, also one from elsewhere in the style sheet.
        assert_eq!(
            css_of("p{--a:'/b';background:IMAGE-set(var(--a) 1x)}"),
            "p{--a:\"/b\";background:none(var(--a) 1x)}"
        );
        // Nor does text become a character reference that was none.
        assert_eq!(safe("&l<x>t;"), "&amp;lt;");
        assert_eq!(safe("&#6<!-- -->0;"), "\u{6}0;");
        assert_eq!(safe("&l\0t;"), "&l\u{FFFD}t;");
        assert_eq!(safe("&copy<b>x"), "©<b>x");
        assert_eq!(safe("<p title='&l\0t;'><im\0g src=cid:logo>"), "<p title=\"&l\u{FFFD}t;\">");
    }

    /// Pieces of HTML and CSS, thrown together: what comes out has only the elements and attributes that may stay, and
    /// the address elsewhere only where a link tells it.
    #[test]
    fn whatever_comes_in_nothing_leads_elsewhere() {
        const PIECES: [&str; 62] = [
            "<",
            ">",
            "</",
            "\"",
            "'",
            "=",
            " ",
            "/",
            "<!--",
            "-->",
            "--!>",
            "<![CDATA[",
            "]]>",
            "<?x",
            "&lt;",
            "&#60;",
            "\\3c ",
            "\\",
            "\n",
            "<style>",
            "</style>",
            "<svg>",
            "</svg>",
            "<math>",
            "<title>",
            "</title>",
            "<template>",
            "</template>",
            "<link rel=preconnect href=",
            "<iframe srcdoc=",
            "<img src=",
            "<a href=",
            " style=",
            " title=",
            "<p",
            "<noscript>",
            "<textarea>",
            "<xmp>",
            "<plaintext>",
            "@import ",
            "@imp",
            "ort ",
            "url(",
            ")",
            "/*",
            "*/",
            "https://x.invalid/",
            "//x.invalid/",
            "\0",
            "\\0",
            "/**/",
            "\\\n",
            "\\\\",
            "@",
            "u",
            "rl(",
            "import",
            "\u{A0}",
            "image-set(",
            "&",
            "#60",
            "\x08",
        ];
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        for _ in 0..200_000 {
            let mut html = String::new();
            for _ in 0..12 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                html.push_str(PIECES[(state % PIECES.len() as u64) as usize]);
            }
            let out = to_safe_html(&html, &mut |to| Some(to.to_owned()), &mut |_| None);
            let again = to_safe_html(&out, &mut |to| Some(to.to_owned()), &mut |_| None);
            assert_eq!(again, out, "{html:?} is not done at once");
            assert!(!out.contains('\0'), "{html:?} gave {out:?}");
            // In a style an address is always a string.
            let loads = |css: &str| {
                [Names::All, Names::Newer].iter().any(|names| !fetches(css, *names).is_empty())
                    || css.contains("@import")
                    || css.split('"').skip(1).step_by(2).any(|string| string.contains("//x"))
            };
            let mut tokens = Tokens { html: &out, at: 0 };
            while let Some(token) = tokens.next_token() {
                let Token::Start { name, attributes, .. } = token else { continue };
                if name == "style" {
                    assert!(!loads(tokens.raw("style")), "{html:?} gave {out:?}");
                    assert!(out[..tokens.at].ends_with("</style>"), "{html:?} gave {out:?}");
                    continue;
                }
                assert!(ELEMENTS.contains(&name.as_str()), "{html:?} gave {out:?}");
                for (name, value) in Attributes(attributes) {
                    let value = decode(value.unwrap_or_default());
                    let leads = match name {
                        "style" => loads(&value),
                        "title" | "href" => false,
                        _ => value.contains("//x"),
                    };
                    assert!(!leads, "{html:?} gave {out:?}");
                }
            }
        }
    }
}
