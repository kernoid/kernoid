// SPDX-License-Identifier: MIT
// An instance of the WebAssembly with one file open (../../src/wasm.rs).

/** Which pixels of a page (from 0) to draw, at `scale` pixels for a point. */
export interface Region {
  page: number;
  scale: number;
  x: number;
  y: number;
  width: number;
  height: number;
}

/** What a picture lacks although it could be drawn. */
export interface Missing {
  /** Text whose font the file does not bring: a browser hands out no fonts of the system. */
  fonts: boolean;
  /** Pictures that cannot be read. */
  images: boolean;
  /** Something else that cannot be read, or that would cost too much. */
  parts: boolean;
}

/** Why a file or a page is not shown. */
export type Reason = "unreadable" | "password" | "too-large" | "too-slow" | "failed" | "closed";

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

export class Drawing {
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
