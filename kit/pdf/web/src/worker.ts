// SPDX-License-Identifier: MIT
// Draws the pages of one PDF, apart from the page that shows them: an instance of the WebAssembly (../../src/wasm.rs) with the
// file open. Whatever goes wrong in here ends this worker; index.ts starts another.
//
// A classic script, not a module: Firefox on older devices does not ask the service worker for a module worker, which then
// is missing without a network. So nothing is imported or exported here, and a block keeps the names to this file.
{
  type Region = import("./types.js").Region;
  type Missing = import("./types.js").Missing;
  type Reason = import("./types.js").Reason;
  type Asked = import("./types.js").Asked;
  type Answer = import("./types.js").Answer;

  const REASONS: Record<number, Reason> = { [-1]: "unreadable", [-2]: "password", [-3]: "too-large" };
  const reason = (code: number): Reason => REASONS[code] ?? "failed";

  interface Exports {
    memory: WebAssembly.Memory;
    pdf_room(bytes: number): number;
    pdf_open(): number;
    pdf_page_width(page: number): number;
    pdf_page_height(page: number): number;
    pdf_draw(page: number, scale: number, x: number, y: number, width: number, height: number): number;
    pdf_picture(): number;
    pdf_missing(): number;
  }

  class Drawing {
    readonly #exports: Exports;

    constructor(module: WebAssembly.Module) {
      this.#exports = new WebAssembly.Instance(module).exports as unknown as Exports;
    }

    /** Opens a file: the width and height of each page in points. */
    open(file: ArrayBuffer): [number, number][] | Reason {
      const { memory, pdf_room, pdf_open, pdf_page_width: width, pdf_page_height: height } = this.#exports;
      const room = pdf_room(file.byteLength);
      new Uint8Array(memory.buffer, room, file.byteLength).set(new Uint8Array(file));
      const pages = pdf_open();
      if (pages < 1) return reason(pages);
      return Array.from({ length: pages }, (_, page) => [width(page), height(page)]);
    }

    /** The pixels, until the next call. */
    draw({ page, scale, x, y, width, height }: Region): { pixels: Uint8ClampedArray<ArrayBuffer>; missing: Missing } | Reason {
      const { memory, pdf_draw, pdf_picture, pdf_missing } = this.#exports;
      const code = pdf_draw(page, scale, x, y, width, height);
      if (code !== 0) return reason(code);
      const missing = pdf_missing();
      return {
        pixels: new Uint8ClampedArray(memory.buffer as ArrayBuffer, pdf_picture(), width * height * 4),
        missing: { fonts: (missing & 1) !== 0, images: (missing & 2) !== 0, parts: (missing & 4) !== 0 },
      };
    }

    /** How much memory the instance has taken. It never gives any back. */
    get memory(): number {
      return this.#exports.memory.buffer.byteLength;
    }
  }

  let drawing: Drawing | undefined;

  async function answer(asked: Asked): Promise<Answer> {
    if ("file" in asked) {
      drawing = new Drawing(asked.module);
      const sizes = drawing.open(asked.file);
      return typeof sizes === "string" ? { failed: sizes } : { sizes };
    }
    if (!drawing) return { failed: "failed" };
    const { region } = asked;
    const drawn = drawing.draw(region);
    if (typeof drawn === "string") return { failed: drawn };
    const bitmap = await createImageBitmap(new ImageData(drawn.pixels, region.width, region.height));
    return { bitmap, missing: drawn.missing, memory: drawing.memory };
  }

  // One question after the other: index.ts waits for each answer. An error reaches it as the worker's own.
  self.onmessage = async ({ data }: MessageEvent<Asked>) => {
    try {
      const answered = await answer(data);
      self.postMessage(answered, { transfer: "bitmap" in answered ? [answered.bitmap] : [] });
    } catch (error) {
      setTimeout(() => {
        throw error;
      });
    }
  };
}
