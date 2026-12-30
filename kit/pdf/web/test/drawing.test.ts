// SPDX-License-Identifier: MIT
// Both builds of the WebAssembly (../scripts/build-wasm.sh), as a worker uses them.
import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { Drawing } from "../src/drawing.js";
import { unpacked } from "../src/engine.js";
import { needed } from "../src/shell.js";
import { simd } from "../src/simd.js";

const exact = (bytes: Uint8Array): ArrayBuffer => bytes.slice().buffer as ArrayBuffer;
const packed = (name: string): ArrayBuffer => exact(readFileSync(new URL(`../wasm/${name}.wasm.gz`, import.meta.url)));
const modules = await Promise.all(
  ["kernoid_pdf", "kernoid_pdf_simd"].map(async (name) => new WebAssembly.Module(await unpacked(packed(name)))),
);

/** A page of 200 by 100 points: text, a line, and a gray picture of 64 by 64 that is stretched. */
function file(): ArrayBuffer {
  const picture = Array.from({ length: 64 * 64 }, (_, at) => ((at * 7) % 256).toString(16).padStart(2, "0")).join("");
  const content = "q 80 0 0 80 110 10 cm /I Do Q BT /F 18 Tf 10 40 Td (Prelude) Tj ET 10 20 m 90 25 l S";
  const objects = [
    "<</Type/Catalog/Pages 2 0 R>>",
    "<</Type/Pages/Kids[3 0 R]/Count 1/MediaBox[0 0 200 100]>>",
    "<</Type/Page/Parent 2 0 R/Contents 4 0 R/Resources<</XObject<</I 5 0 R>>/Font<</F<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>>>>>>>",
    `<</Length ${content.length}>>stream\n${content}\nendstream`,
    `<</Type/XObject/Subtype/Image/Width 64/Height 64/BitsPerComponent 8/ColorSpace/DeviceGray/Filter/ASCIIHexDecode/Length ${picture.length + 1}>>stream\n${picture}>\nendstream`,
  ];
  let pdf = "%PDF-1.7\n";
  const places = objects.map((object, at) => {
    const place = pdf.length;
    pdf += `${at + 1} 0 obj\n${object}\nendobj\n`;
    return place;
  });
  const table = pdf.length;
  pdf += `xref\n0 6\n0000000000 65535 f \n${places.map((place) => `${String(place).padStart(10, "0")} 00000 n \n`).join("")}`;
  pdf += `trailer<</Size 6/Root 1 0 R>>\nstartxref\n${table}\n%%EOF`;
  return exact(new TextEncoder().encode(pdf));
}

function draw(module: WebAssembly.Module, x = 0, width = 400): Uint8ClampedArray {
  const drawing = new Drawing(module);
  expect(drawing.open(file())).toEqual([[200, 100]]);
  const drawn = drawing.draw({ page: 0, scale: 2, x, y: 0, width, height: 200 });
  if (typeof drawn === "string") throw new Error(drawn);
  expect(drawn.missing).toEqual({ fonts: false, images: false, parts: false });
  return drawn.pixels.slice();
}

test("both builds draw the same page", () => {
  const [plain, vectors] = modules.map((module) => draw(module));
  const dark = plain!.filter((value, at) => at % 4 === 0 && value < 128).length;
  expect(dark).toBeGreaterThan(1000);
  let most = 0;
  plain!.forEach((value, at) => (most = Math.max(most, Math.abs(value - vectors![at]!))));
  // Rounding may differ.
  expect(most).toBeLessThanOrEqual(2);
});

test("a part of a page is what the whole page has there", () => {
  const [whole, part] = [draw(modules[1]!), draw(modules[1]!, 200, 100)];
  let most = 0;
  for (let y = 0; y < 200; y++) {
    for (let at = 0; at < 100 * 4; at++) most = Math.max(most, Math.abs(part[y * 400 + at]! - whole[y * 1600 + 800 + at]!));
  }
  expect(most).toBeLessThanOrEqual(2);
});

test("what cannot be drawn is said", () => {
  const drawing = new Drawing(modules[0]!);
  expect(drawing.open(exact(new TextEncoder().encode("no PDF")))).toBe("unreadable");
  expect(drawing.open(file())).toEqual([[200, 100]]);
  expect(drawing.draw({ page: 1, scale: 1, x: 0, y: 0, width: 1, height: 1 })).toBe("unreadable");
  expect(drawing.draw({ page: 0, scale: 1, x: 0, y: 0, width: 60_000, height: 60_000 })).toBe("too-large");
});

test("the memory has a bound", () => {
  const { memory } = new WebAssembly.Instance(modules[0]!).exports as { memory: WebAssembly.Memory };
  expect(() => memory.grow(16_384)).toThrow(RangeError);
});

test("the engine is asked for vectors, which Node has", () => {
  expect(simd()).toBe(true);
});

test("bytes the browser has unpacked already are taken as they are", async () => {
  const module = await unpacked(packed("kernoid_pdf"));
  expect(await unpacked(module)).toBe(module);
});

test("a device keeps the build it runs, and every other file", () => {
  const plain = "assets/kernoid_pdf.wasm-B71hhFV-.gz";
  const vectors = "assets/kernoid_pdf_simd.wasm-CWaoRIBi.gz";
  expect([plain, vectors, "assets/index-a.js"].map((name) => needed(name, true))).toEqual([false, true, true]);
  expect([plain, vectors, "assets/index-a.js"].map((name) => needed(name, false))).toEqual([true, false, true]);
  // As other bundlers name them.
  expect(["kernoid_pdf-D9_x.wasm.gz", "kernoid_pdf_simd-B1.wasm.gz"].map((name) => needed(name, true))).toEqual([false, true]);
});
