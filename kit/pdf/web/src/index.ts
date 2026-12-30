// SPDX-License-Identifier: MIT
/**
 * PDFs as pictures in the browser. A file comes from anywhere: its pages are drawn in a worker of their own (worker.ts) that
 * has a bound to its memory. A page that breaks the reader, takes too much or too long ends the worker, not the app; the
 * next page gets a new one.
 *
 * @module
 */
import type { Missing, Reason, Region } from "./drawing.js";
import { engine } from "./engine.js";
import type { Answer, Asked } from "./worker.js";

export type { Missing, Reason, Region } from "./drawing.js";

/** How long one page may take, in milliseconds. A slow phone needs a second or two for a large scan. */
const PATIENCE = 30_000;
/** A worker that has taken more than this gets no other page: what it has taken it keeps. */
const ENOUGH = 512 * 1024 * 1024;

/** The part of a worker that is used, so that a test can stand in for it. */
export type Drawer = Pick<Worker, "postMessage" | "terminate" | "onmessage" | "onerror">;

export interface Options {
  /**
   * Starts a worker, for an app whose bundler does not find this package's by itself:
   * `() => new Worker(new URL("@kernoid/pdf/dist/worker.js", import.meta.url), { type: "module" })` or as it wants it.
   */
  start?: () => Drawer;
  /** The WebAssembly, if the app has it already. */
  module?: () => Promise<WebAssembly.Module>;
}

/** A part of a page. Whoever has it calls `bitmap.close()` when it is no longer shown. */
export interface Picture {
  bitmap: ImageBitmap;
  missing: Missing;
}

/** Why a file or a page is not shown. */
export class PdfError extends Error {
  constructor(readonly reason: Reason) {
    super(`the PDF is not shown: ${reason}`);
    this.name = "PdfError";
  }
}

interface Wish {
  region: Region;
  ahead: boolean;
  done: (picture: Picture) => void;
  failed: (error: Error) => void;
}

export class Pdf {
  /** The width and height of each page in points. */
  sizes: readonly (readonly [number, number])[] = [];
  readonly #file: ArrayBuffer;
  readonly #start: () => Drawer;
  readonly #module: () => Promise<WebAssembly.Module>;
  #worker: Drawer | undefined;
  readonly #wishes: Wish[] = [];
  #busy = false;
  #closed = false;
  #cancel: (() => void) | undefined;
  /** Pages that broke the reader: they are not tried again. */
  readonly #broken = new Map<number, Error>();

  private constructor(file: ArrayBuffer, options: Options) {
    this.#file = file;
    this.#start = options.start ?? (() => new Worker(new URL("./worker.js", import.meta.url), { type: "module" }));
    this.#module = options.module ?? engine;
  }

  /** Opens a file. Throws a {@link PdfError}, or what kept the WebAssembly from coming. */
  static async open(file: ArrayBuffer, options: Options = {}): Promise<Pdf> {
    const pdf = new Pdf(file, options);
    try {
      await pdf.#ready();
    } catch (error) {
      pdf.close();
      throw error;
    }
    return pdf;
  }

  /** Draws a part of a page; what is only drawn `ahead` waits for everything that is not. */
  draw(region: Region, ahead = false): Promise<Picture> {
    return new Promise((done, failed) => {
      this.#wishes.push({ region, ahead, done, failed });
      void this.#work();
    });
  }

  /** Ends it, also what is being drawn. */
  close(): void {
    this.#closed = true;
    this.#cancel?.();
    this.#end();
    for (const wish of this.#wishes.splice(0)) wish.failed(new PdfError("closed"));
  }

  async #work(): Promise<void> {
    if (this.#busy) return;
    this.#busy = true;
    while (this.#wishes.length > 0) {
      const next = Math.max(0, this.#wishes.findIndex((wish) => !wish.ahead));
      const [wish] = this.#wishes.splice(next, 1);
      if (!wish) break;
      try {
        wish.done(await this.#drawn(wish.region));
      } catch (error) {
        wish.failed(error instanceof Error ? error : new PdfError("failed"));
      }
    }
    this.#busy = false;
  }

  async #drawn(region: Region): Promise<Picture> {
    const broken = this.#broken.get(region.page);
    if (broken) throw broken;
    const worker = await this.#ready();
    let answer: Answer;
    try {
      answer = await this.#ask(worker, { region });
    } catch (error) {
      // Not what would only take too much: a smaller part may go.
      if (error instanceof PdfError && (error.reason === "failed" || error.reason === "too-slow")) {
        this.#broken.set(region.page, error);
      }
      throw error;
    }
    if (!("bitmap" in answer)) throw new PdfError("failed");
    if (answer.memory > ENOUGH) this.#end();
    return { bitmap: answer.bitmap, missing: answer.missing };
  }

  /** The worker with the file open, a new one if the last has ended. */
  async #ready(): Promise<Drawer> {
    if (this.#worker) return this.#worker;
    const module = this.#closed ? undefined : await this.#module();
    // It may have been closed meanwhile.
    if (!module || this.#closed) throw new PdfError("closed");
    const worker = (this.#worker = this.#start());
    const answer = await this.#ask(worker, { module, file: this.#file });
    if (!("sizes" in answer)) throw new PdfError("failed");
    this.sizes = answer.sizes;
    return worker;
  }

  /** Whatever fails ends the worker: what was stopped may have read a part, and remembers that. */
  #ask(worker: Drawer, asked: Asked): Promise<Answer> {
    return new Promise((resolve, reject) => {
      const over = (): void => {
        clearTimeout(timer);
        this.#cancel = undefined;
      };
      const fail = (reason: Reason): void => {
        over();
        this.#end();
        reject(new PdfError(reason));
      };
      const timer = setTimeout(() => fail("too-slow"), PATIENCE);
      this.#cancel = () => fail("closed");
      worker.onmessage = ({ data }: MessageEvent<Answer>) => {
        if ("failed" in data) return fail(data.failed);
        over();
        resolve(data);
      };
      worker.onerror = (event) => {
        event.preventDefault?.();
        fail("failed");
      };
      worker.postMessage(asked);
    });
  }

  #end(): void {
    this.#worker?.terminate();
    this.#worker = undefined;
  }
}
