<!-- SPDX-License-Identifier: MIT -->
# @kernoid/pdf

PDFs as pictures in the browser, for files from anywhere: drawn by [hayro](https://github.com/LaurenzV/hayro) as WebAssembly, in a
worker, within limits of time and memory. No dependencies, nothing from another server.

```ts
import { Pdf, PdfError } from "@kernoid/pdf";

const pdf = await Pdf.open(await file.arrayBuffer());
const [width, height] = pdf.sizes[0]; // in points
const scale = 2; // pixels for a point
const { bitmap, missing } = await pdf.draw({
  page: 0, scale, x: 0, y: 0, width: Math.round(width * scale), height: Math.round(height * scale),
});
canvas.width = bitmap.width;
canvas.height = bitmap.height;
canvas.getContext("2d").drawImage(bitmap, 0, 0);
bitmap.close();
pdf.close();
```

- `draw` gives a part of a page, so a page can be shown as tiles. With `true` as its second argument it is drawn ahead: after
  everything that is not.
- What does not work is a `PdfError` with a `reason`: `unreadable`, `password`, `too-large`, `too-slow`, `failed` or `closed`. A
  page that breaks the reader ends its worker, not the app; the next page gets a new worker.
- `missing` says that something on the page is not shown: text whose font the file does not bring (`fonts`), pictures (`images`),
  anything else (`parts`). A browser hands out no fonts of the system: Chinese, Japanese and Korean text without its font is missing.
- A page has 30 seconds, a worker 1 GiB of memory, a picture 35 million pixels.
- It gives pictures. Searching, selecting and copying text, and links are not in it.

## With and without vectors

The WebAssembly is there twice: with vectors of 128 bits (`simd128`), with which scans are drawn much faster, and without them. A
browser that does not have them, such as Firefox on 32-bit ARM, refuses the whole file, so one file cannot serve both. The package
asks the browser and gets the one that fits, about 2 MB.

A service worker that keeps an app for later without a network needs one of the two as well:

```ts
import { needed } from "@kernoid/pdf/shell";

await cache.addAll(files.filter((name) => needed(name)));
```

The page gets the WebAssembly, not the worker, so a service worker sees the request in every browser.

## In an app

- **Bundler:** Vite's build finds the worker and the WebAssembly by itself; its development server does with
  `optimizeDeps: { exclude: ["@kernoid/pdf"] }`. For another bundler, `Pdf.open(file, { start })` takes a function that starts the worker.
- **The worker** (`dist/worker.js`) is a classic script in one file: Firefox on older devices does not find a module worker without a
  network.
- **Content Security Policy:** `script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'`.
- **Server:** the two files end in `.gz` and may be sent as they are. If the server says `Content-Encoding: gzip`, that is fine, too.
- **Licences:** `licenses.txt` holds the texts of all that is in the WebAssembly. An app has to bring them along.

`../scripts/build-wasm.sh` builds the WebAssembly from the crate [`kernoid-pdf`](../README.md); `pnpm run build` the package.
