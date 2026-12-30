// SPDX-License-Identifier: MIT
// For a service worker that keeps an app's files for later without a network. The app's build has both builds of the
// WebAssembly; a device needs one of them.
import { simd } from "./simd.js";

const NAME = /(^|\/)kernoid_pdf(_simd)?[.-][^/]*\.gz$/;

/**
 * Whether this browser has a use for a file of the app: false for the build it does not run, true for the other one and for
 * everything that is not of this package. The name is one or a path, and may have what a bundler puts into it
 * (`assets/kernoid_pdf_simd.wasm-B1x2.gz`).
 */
export function needed(name: string, vectors: boolean = simd()): boolean {
  const found = NAME.exec(name);
  return !found || (found[2] !== undefined) === vectors;
}
