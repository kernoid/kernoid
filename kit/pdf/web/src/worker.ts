// SPDX-License-Identifier: MIT
// Draws the pages of one PDF, apart from the page that shows them. Whatever goes wrong in here ends this worker;
// index.ts starts another.
import { Drawing, type Missing, type Reason, type Region } from "./drawing.js";

export type Asked = { module: WebAssembly.Module; file: ArrayBuffer } | { region: Region };
export type Answer =
  | { sizes: [number, number][] }
  | { bitmap: ImageBitmap; missing: Missing; memory: number }
  | { failed: Reason };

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
