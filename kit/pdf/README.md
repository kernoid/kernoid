<!-- SPDX-License-Identifier: MIT -->
# kernoid-pdf

PDFs as pictures, for files from anywhere. It draws with hayro – four of its crates with changes of ours lie in
[`../hayro`](../hayro/README.md) – and within limits, on two ways:

| | Native: kernoid's apps, through [`kernoid_bridge`](../flutter/kernoid_bridge) | In the browser: [`@kernoid/pdf`](web) |
|---|---|---|
| Runs in | a thread of its own, one page at a time | a worker |
| Memory | 1 GiB (512 MiB on iOS and Android) | 512 MiB for a page, 1 GiB for the worker |
| Time | 20 seconds | 30 seconds, then the worker is ended |
| Pixels | 40 million | 35 million |
| What neither asks nor allocates | takes one core until it ends | ends with its worker |

`src/appearance.rs` draws form fields and annotations that bring no appearance, `src/fonts.rs` finds the system's fonts for Chinese,
Japanese and Korean, which hayro does not bring. A browser hands out no fonts of the system: there such text is missing, and told.

**The limits hold twice.** The drawing asks a budget wherever it loops or takes memory by what a file says, and ends by itself.
Should a place not ask, natively the allocator (`src/watch.rs`) notices: it counts what that one thread holds, and puts it to
sleep for good at 1¼ times the memory, or a minute after its time. Such a thread keeps its memory until the program ends, and as
long as one has not ended no other PDF is begun: never is there more than one. A program makes `Counting` its `#[global_allocator]`
for that. In the browser the WebAssembly has a bound to its memory and a clock in the page (`web/src/index.ts`).

**Not on crates.io,** as it stands on changed copies whose names there are hayro's ([why](../hayro/README.md#in-published-crates)):
programs in Rust take it from git, web apps take `@kernoid/pdf`.

- `cargo test -p kernoid-pdf --features wasm` in `kit/`
- `scripts/build-wasm.sh` builds the WebAssembly twice, with and without vectors, into `web/wasm`
