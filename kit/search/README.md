<!-- SPDX-License-Identifier: MIT -->
# kernoid-search

Full-text search on the device over what only the device can read – spaces of streams, vaults on spaces, end-to-end
encrypted mail – kept in the device's own database ([KPR 0017](https://github.com/kernoid/kernoid/blob/main/kpr/0017-search.md)).
SQLite's FTS5 stores and ranks; cutting words (UAX #29's rules for letters and digits), folding (diacritics, `ß`,
German's `ae`/`oe`/`ue`), the German and English stemmers (kernoid's own, following Snowball's algorithms and tested
against Snowball's vocabularies) and the query language are kernoid's own.

```rust
let index = kernoid_search::Index::open(&connection, "vaults", 1, &[Language::German, Language::English])?;
let vault = kernoid_search::vault::Vault::new(&streams, space, None);
index.update(&vault, &vault, 500)?;                                   // in rounds, until `more` is false
let query = kernoid_search::Query::parse("rechnung -entwurf kind:file date:2026")?;
let results = index.search_filtered(&query, &SearchOptions::default(), |hit| may_read(&hit.id))?;
```

Sources, each a feature:

| Feature | Source |
|---|---|
| `spaces` (default) | the streams of the spaces a device follows (`spaces::StreamSource`) |
| `vault` | the documents of vaults on spaces (`vault::Vault`) |
| `mail` | decrypted mail, read with `kernoid-mime` (`mail`) |

What a person may see is the program's: `Index::search_filtered` asks it for every hit.

Part of kernoid's kit: MIT ([LICENSE](LICENSE)), so that apps under any licence may use it; kernoid's server is
AGPL-3.0. Its test data – Snowball's vocabularies (BSD-3-Clause) and files of the Unicode Character Database (Unicode
License v3) – stays in the repository and is not part of the package.
