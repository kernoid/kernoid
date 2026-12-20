<!-- SPDX-License-Identifier: MIT -->
# kernoid-markup

Markup – text annotated with tags or marks: kernoid's one implementation of each markup language it reads, each a
feature, written from its standard, without dependencies. Data formats (JSON, YAML, TOML) do not belong here.

- `html` – HTML as plain text, kernoid's own, written from the HTML standard's syntax (tokenization, raw text
  elements, character references): block elements become lines, paragraphs, headings, lists, quotations and
  preformatted text keep their shape, links become `text <url>`, images their alternative text; nothing of scripts,
  styles or the head is shown, nothing is run or loaded. Lines are wrapped at a width, or not at all (previews and
  search text). The work is linear in the input whatever it holds.
- `xml` – a strict XML reader, kernoid's own, written from XML 1.0 (Fifth Edition) and Namespaces in XML 1.0 – a pull
  reader with namespaces resolved, attribute values and line ends normalized, positions for errors; it refuses DTDs,
  entities other than the five predefined ones, processing instructions other than the XML declaration, encodings
  other than UTF-8 and everything beyond the limits its caller gives. And `escape` for text and attribute values.

kernoid's server reads WebDAV and SAML with `xml`; kernoid-mime turns HTML mail into text with `html` – what the
server stores as previews and search text, and what the SDK shows.

Part of [kernoid](https://kernoid.dev)'s kit: MIT ([LICENSE](LICENSE)), so that apps under any licence may use it;
kernoid's server is AGPL-3.0.
