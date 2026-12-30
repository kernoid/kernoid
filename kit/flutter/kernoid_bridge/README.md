<!-- SPDX-License-Identifier: MIT -->
# kernoid_bridge

The Rust side of kernoid's apps (KPR 0008, 18): `rust/` is the crate `kernoid_bridge` on the kit's SDK, `lib/src/rust/`
the Dart code flutter_rust_bridge generates from `rust/src/api/` (`flutter_rust_bridge_codegen generate` here – never
edit it). This package has no native build: [`kernoid_native`](../kernoid_native) builds the crate into kernoid's app,
and a program's app builds its own crate on this one (`rust/src/program.rs`, KPR 0008, 21). `rust/src/provider.rs` is
the core of the file shells (File Provider, DocumentsProvider, Cloud Files) that kernoid's app links on its own.

PDFs are drawn by [`kernoid-pdf`](../../pdf/README.md), in a thread of its own and within limits of time and memory;
`rust/src/api/pdf.rs` hands it to Dart. Its allocator is that of the whole library, so a program's crate that builds on this one
cannot have another `#[global_allocator]`. For all other threads it only passes on; on Apple's systems pieces from 1 MiB on come
from the kernel and go back to it, as Apple's own allocator keeps them.

- `PdfFile.open` reads a file, `draw` gives a page as a `PdfPicture`, `close` stops what is being drawn. What does not work is a
  `PdfError`, a panic included.
- **Whose memory it is:** the pixels belong to the `PdfPicture` on the Rust side, from being drawn until `dispose`, and nothing
  writes to them in between. `toImage` (`lib/pdf_image.dart`) is the only one to read them from Dart, through their address, and
  disposes of the picture before it returns, also if it fails. A picture nobody asks for an image is freed by its finalizer.
- C libraries keep freed memory: `returnLargeMemoryAtOnce` (glibc), before the first page is drawn, and `returnFreedMemory`
  (macOS), when a file is closed, hand it back to the system. `PdfView` calls both.
- `missingFonts`, `missingImages` and `missingParts` say that something on the page is not shown; `PdfView` in `kernoid_files` tells the person.

**OPEN:** iOS has Chinese only in PingFang, whose outlines are of Apple's own kind (`hvgl`), which hayro does not read. For a file that
does not bring its Chinese font the Japanese one stands in: characters it lacks are boxes, and the person is told. CoreText could
give the outlines.

**Licences:** `licenses/rust.txt` holds the texts of everything in the library, which an app has to bring along; the pubspec names
it, so Flutter puts it into the app, and `LicensesPage` of `kernoid_shell` shows it. After a change of `rust/Cargo.lock`, of the Rust
version or of `kit/hayro`, `python3 scripts/licenses.py bridge` (in kernoid/kernoid) writes it anew. A crate that brings no text needs
one, named in `licenses.toml`. A program whose own crate builds on this one names the texts of what it adds in its own pubspec the same way.
