// SPDX-License-Identifier: MIT
// Which of the two builds a browser can run (../../scripts/build-wasm.sh).

/** A function that makes a vector and counts its bits: a browser without `simd128` calls the module invalid. */
const VECTORS = [
  0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11,
];

/** Whether WebAssembly has vectors of 128 bits here. Asked of the engine itself, not of its name. */
export const simd = (): boolean => WebAssembly.validate(new Uint8Array(VECTORS));
