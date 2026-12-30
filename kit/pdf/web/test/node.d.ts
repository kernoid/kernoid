// SPDX-License-Identifier: MIT
// All the tests take from Node, without its types as a package.
declare module "node:fs" {
  export function readFileSync(path: URL): Uint8Array;
}
