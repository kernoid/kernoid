// SPDX-License-Identifier: MIT
// The WebAssembly: got and compiled once, in the page – a service worker answers a page's requests in every browser, those
// of a worker not in all –, and handed to each worker.
import { simd } from "./simd.js";

/** The bytes of a module that is packed – or was, if the server says so and the browser has unpacked it. */
export async function unpacked(packed: ArrayBuffer): Promise<ArrayBuffer> {
  const [first, second] = new Uint8Array(packed, 0, Math.min(2, packed.byteLength));
  if (first !== 0x1f || second !== 0x8b) return packed;
  const stream = new Response(packed).body!.pipeThrough(new DecompressionStream("gzip"));
  return new Response(stream).arrayBuffer();
}

let compiled: Promise<WebAssembly.Module> | undefined;

/** The module this browser can run. After a failure – no network – it is asked for anew. */
export function engine(): Promise<WebAssembly.Module> {
  compiled ??= load().catch((error: unknown) => {
    compiled = undefined;
    throw error;
  });
  return compiled;
}

async function load(): Promise<WebAssembly.Module> {
  // Each address whole, so that bundlers find both files.
  const address = simd()
    ? new URL("../wasm/kernoid_pdf_simd.wasm.gz", import.meta.url)
    : new URL("../wasm/kernoid_pdf.wasm.gz", import.meta.url);
  const response = await fetch(address);
  if (!response.ok) throw new Error(`what draws PDFs is not there (${response.status})`);
  return WebAssembly.compile(await unpacked(await response.arrayBuffer()));
}
