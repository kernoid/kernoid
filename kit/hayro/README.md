<!-- SPDX-License-Identifier: MIT -->
# hayro, with changes of ours

[hayro](https://github.com/LaurenzV/hayro) by Laurenz Stampfl and the hayro authors draws PDFs, in Rust alone. `kernoid-pdf` draws
with it (`../pdf/src/lib.rs`). Four of its crates are copies here, as they needed changes that
hayro does not have; all others come from crates.io as they are.

| | |
|---|---|
| Origin | `hayro`, `hayro-interpret` and `hayro-syntax` 0.10.0, `hayro-font` 0.6.0 from crates.io (hayro's commit `3edadef18b22fa36c9e836306beac99282fa1ff7`) |
| What is here | `src` and `assets` of each, and a `Cargo.toml` of our own; no tests, examples or tools |
| Licence | `Apache-2.0 OR MIT` ([LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT)), our changes alike; the Foxit fonts in `hayro-font/assets` BSD-3-Clause, the colour profiles in `hayro-interpret/assets` CC0-1.0 |
| Published | never: `publish = false`. `kernoid-pdf` comes from git, and the paths work there, too |

## The changes

`./update.sh diff` shows all of them. A comment that begins with `kernoid:` says why, at most places but not at every one:
checks of the budget that need no explanation have none. They are tested in `../pdf/src/tests.rs`.

| Topic | Files | At hayro |
|---|---|---|
| **Limits:** time, memory and cancelling. A budget for the thread that draws, asked before memory is taken and between steps; what drawing costs in the end is estimated before it begins, as is what JPEG 2000 takes for its records. Below these checks the allocator watches (`../pdf/src/watch.rs`) | new: `hayro-syntax/src/budget.rs`, `hayro-syntax/src/filter/jpx_cost.rs`, `hayro/src/cost.rs`; checks in `hayro-syntax` (`filter/*`, `page.rs`, `xref.rs`, `object/array.rs`), `hayro-interpret` (`encode.rs`, `function/*`, `function_shading.rs`, `ocg.rs`, `mesh.rs`, `shading.rs`, `pattern.rs`, `font/type3.rs`, `interpret/mod.rs`, `x_object/decode/mod.rs`, `x_object/form.rs`) and `hayro` (`glyph.rs`, `image.rs`, `lib.rs`, `mask.rs`, `paint.rs`, `path.rs`, `tiling.rs`) | – |
| **Pixels into memory that is there:** `render_to`; a part of a page alone: `render_part` | `hayro/src/lib.rs` | – |
| **Large scans** (CCITT, from 64 million pixels) are read at twice the size that is needed, each pixel the mean of its area | `hayro-syntax/src/filter/ccitt.rs` | issue [1925](https://github.com/LaurenzV/hayro/issues/1925) is about the same memory |
| **Sizes** that are over a whole number only by a rounding error are not rounded up | `hayro/src/image.rs` (`draw_image`) | [PR 2218](https://github.com/LaurenzV/hayro/pull/2218) |
| **Groups** that are neither isolated nor knockout groups see the page behind them, so that a marker does not hide the text | `hayro/src/lib.rs`, `hayro-interpret/src/x_object/image.rs` | [PR 2216](https://github.com/LaurenzV/hayro/pull/2216) |
| **Layers by expression** (`VE`), membership dictionaries in place, layers of annotations | `hayro-interpret/src/ocg.rs`, `hayro-interpret/src/interpret/mod.rs` | PRs [1691](https://github.com/LaurenzV/hayro/pull/1691) and [1740](https://github.com/LaurenzV/hayro/pull/1740) |
| **Layers by usage** (`AS`): on only if all categories in all dictionaries say so (ISO 32000-1, 8.11.4.4) | `hayro-interpret/src/ocg.rs` (`apply_usage`) | [PR 2217](https://github.com/LaurenzV/hayro/pull/2217) |
| **Annotations without an appearance:** a callback that makes one up; what it draws is in `../pdf/src/appearance.rs` | `hayro-interpret/src/interpret/mod.rs` | issue [2203](https://github.com/LaurenzV/hayro/issues/2203) |
| **An appearance that the file calls old** (`NeedAppearances`) is made up anew | `hayro-interpret/src/interpret/mod.rs` | issue [2203](https://github.com/LaurenzV/hayro/issues/2203) |
| **Characters that a font standing in lacks** are missing, not other ones, and told. For Arial, Times New Roman and Courier New the number of a glyph tells its character, by the table of PR 2201; unlike there, not for parts of a font and other fonts of the family, which number otherwise. SymbolMT is Symbol; Wingdings, Webdings and Marlett do not become letters | `hayro-font/src/cid.rs`, `lib.rs`, `type1.rs`, `true_type.rs`, `standard_font.rs`; `hayro-interpret/src/interpret/text.rs` | PRs [1987](https://github.com/LaurenzV/hayro/pull/1987) (with a comment of ours) and [2201](https://github.com/LaurenzV/hayro/pull/2201) |
| **Whatever is left out is told:** what cannot be read, and what would cost too much (`budget::leave_out`) | `hayro-syntax` (`content/mod.rs`, `filter/lzw_flate.rs`, `page.rs`), `hayro-font/src/program/mod.rs`, `hayro-interpret` (`interpret/mod.rs`, `x_object/decode/mod.rs`), `hayro/src/cost.rs` | – |
| **A clip without an area** hides everything instead of upsetting the order of clips | `hayro/src/clip.rs` | – |

**Several files that are open** have no limit in common: each keeps at most 64 MB of what it decoded between two pages, and
its bytes. Only one is drawn at a time.

**A page's 20 seconds** are counted while the app runs. On an overloaded computer they take longer by the clock on the wall;
the computing time stays below about 20 seconds.

`OPEN`: a damaged outline in an embedded TrueType font that `skrifa` takes for an empty one is missing without a note.

`OPEN`: under Linux, about 55 MB stay with the app after a page that takes as much as it may in small pieces, though nothing
of it is held in Rust and `malloc_trim` was called. Opening such a file 42 times one after another took the app up to about
1040 MB and then back to 610 MB (arm64, release). Why is not known; ordinary files left nothing like it.

## A new version of hayro

```sh
./update.sh to 0.11.0 0.7.0   # hayro, hayro-interpret and hayro-syntax; hayro-font
```

It gets the old and the new sources with cargo, puts our changes on the new ones and marks what does not fit. Then:

1. Drop from the table what hayro has taken over, and its change.
2. Set the versions in the four `Cargo.toml` and compare their dependencies with the published manifests.
3. `cargo test -p kernoid-pdf` in `..`, and look at some files, malicious ones only with a limit on memory.
4. This file's origin, `dependencies.toml` and the changelog.

`./update.sh to 0.10.0 0.6.0` puts the changes on the sources they were made for: afterwards `git diff` has to be empty.

## In published crates

A crate on crates.io cannot depend on a path. For a published crate, such as one of aktujo's, either hayro has taken over
the changes it needs, or these four are published under names of our own (`[lib] name = "hayro_syntax"` keeps the code as it
is, `package = "…"` in the dependency), with our names in place of theirs in all four, and `kernoid-pdf` uses them,
too, so that an app does not hold hayro twice. In a web app the question does not come up: it takes `@kernoid/pdf`
(`../pdf/web`), which has the WebAssembly built.
