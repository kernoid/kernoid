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

**Apple's privacy manifest:** for the App Store on iOS, a library that calls certain functions has to say why, in a `PrivacyInfo.xcprivacy`
in its own framework. `lib/PrivacyInfo.xcprivacy` does so for this one, and an iOS app puts it there with a build phase of the
target *Runner* in Xcode, a *Run Script* below *Thin Binary* (not based on dependency analysis):

```sh
"$FLUTTER_ROOT/bin/dart" --packages="$SRCROOT/../.dart_tool/package_config.json" package:kernoid_bridge/privacy.dart kernoid_bridge
```

The name at the end is the library's. A program whose own crate calls more of what
[Apple lists](https://developer.apple.com/documentation/bundleresources/describing-use-of-required-reason-api) gives the path of its own manifest, which
names all of it, after the name. An extension of the app that links this crate itself, as a File Provider does, has its own
bundle and needs a manifest there, too.

SQLite asks `statfs` and `fstatfs` for the kind of file system. Apple counts them as asking for disk space, and none of its reasons for
that is true here. So `buildRustLibrary` builds SQLite for iOS without them (`sqliteWithoutStatfs` in `lib/build.dart`), and an app does
nothing for it. What is built for iOS without that hook, as an extension may be, needs the same environment for cargo:
`LIBSQLITE3_FLAGS`, and `C_INCLUDE_PATH` with the header. `nm -u` on the library shows what it calls. On macOS, where Apple asks for
no reasons, SQLite stays as it is: a person's files may be on a network drive there.

**Licences:** `licenses/rust.txt` holds the texts of everything in the library, which an app has to bring along; the pubspec names
it, so Flutter puts it into the app, and `LicensesPage` of `kernoid_shell` shows it. After a change of `rust/Cargo.lock`, of the Rust
version or of `kit/hayro`, `python3 scripts/licenses.py bridge` (in kernoid/kernoid) writes it anew. A crate that brings no text needs
one, named in `licenses.toml`. A program whose own crate builds on this one names the texts of what it adds in its own pubspec the same way.
