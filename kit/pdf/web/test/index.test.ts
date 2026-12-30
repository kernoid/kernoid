// SPDX-License-Identifier: MIT
// The queue and the end of workers, with one that only pretends.
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { type Drawer, Pdf, PdfError, type Region } from "../src/index.js";
import type { Answer, Asked } from "../src/worker.js";

const module = async (): Promise<WebAssembly.Module> => ({}) as WebAssembly.Module;
const region = (page: number): Region => ({ page, scale: 1, x: 0, y: 0, width: 1, height: 1 });
const missing = { fonts: false, images: false, parts: false };

let workers: Fake[];
/** What a worker answers for a page; `undefined` is no answer at all, an error is one of the worker. */
let answers: (page: number) => Answer | Error | undefined;
let drawn: number[];

class Fake implements Drawer {
  onmessage: Drawer["onmessage"] = null;
  onerror: Drawer["onerror"] = null;
  ended = false;
  constructor() {
    workers.push(this);
  }
  postMessage(asked: Asked): void {
    const answer = "file" in asked ? { sizes: [[1, 1]] as [number, number][] } : answers(asked.region.page);
    if ("region" in asked) drawn.push(asked.region.page);
    queueMicrotask(() => {
      if (this.ended || answer === undefined) return;
      const send = (answer instanceof Error ? this.onerror : this.onmessage) as ((event: unknown) => void) | null;
      send?.(answer instanceof Error ? {} : { data: answer });
    });
  }
  terminate(): void {
    this.ended = true;
  }
}

const picture = (memory = 0): Answer => ({ bitmap: {} as ImageBitmap, missing, memory });
const open = (): Promise<Pdf> => Pdf.open(new ArrayBuffer(1), { start: () => new Fake(), module });

beforeEach(() => {
  workers = [];
  drawn = [];
  answers = () => picture();
});
afterEach(() => void vi.useRealTimers());

test("what is drawn ahead waits for what is asked for", async () => {
  const pdf = await open();
  await Promise.all([pdf.draw(region(0)), pdf.draw(region(1), true), pdf.draw(region(2), true), pdf.draw(region(3))]);
  expect(drawn).toEqual([0, 3, 1, 2]);
  expect(workers.length).toBe(1);
});

test("a page that breaks the reader ends its worker, is not tried again, and the next page is drawn", async () => {
  answers = (page) => (page === 0 ? new Error() : picture());
  const pdf = await open();
  await expect(pdf.draw(region(0))).rejects.toEqual(new PdfError("failed"));
  await expect(pdf.draw(region(0))).rejects.toMatchObject({ reason: "failed" });
  await pdf.draw(region(1));
  expect(drawn).toEqual([0, 1]);
  expect(workers.map((worker) => worker.ended)).toEqual([true, false]);
});

test("a part that takes too much memory may be asked for again, smaller", async () => {
  answers = () => (drawn.length === 0 ? { failed: "too-large" } : picture());
  const pdf = await open();
  await expect(pdf.draw(region(0))).rejects.toMatchObject({ reason: "too-large" });
  await pdf.draw(region(0));
  expect(workers.length).toBe(2);
});

test("a page that takes too long ends its worker", async () => {
  answers = () => undefined;
  const pdf = await open();
  vi.useFakeTimers();
  const drawing = expect(pdf.draw(region(0))).rejects.toMatchObject({ reason: "too-slow" });
  await vi.advanceTimersByTimeAsync(30_000);
  await drawing;
  expect(workers[0]?.ended).toBe(true);
});

test("a worker that has taken much memory gets no other page", async () => {
  answers = () => picture(600 * 1024 * 1024);
  const pdf = await open();
  await pdf.draw(region(0));
  await pdf.draw(region(1));
  expect(workers.map((worker) => worker.ended)).toEqual([true, true]);
});

test("closing ends what is drawn and what waits", async () => {
  answers = () => undefined;
  const pdf = await open();
  const both = [pdf.draw(region(0)), pdf.draw(region(1))].map((it) => expect(it).rejects.toMatchObject({ reason: "closed" }));
  await Promise.resolve();
  pdf.close();
  await Promise.all(both);
  await expect(pdf.draw(region(0))).rejects.toMatchObject({ reason: "closed" });
  expect(workers.every((worker) => worker.ended)).toBe(true);
});
