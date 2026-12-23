// SPDX-License-Identifier: AGPL-3.0-or-later
// A vault that did not open is tried again, not only after the page is loaded anew.
import { afterEach, expect, it, vi } from "vitest";

vi.mock("../src/e2e/e2e.svelte.js", () => ({ OPENPGP: "openpgp", base64: () => "", e2e: {}, lookup: async () => new Map(), unlockedRing: async () => undefined }));

import { name } from "../src/files/spaces.js";
import type { FileNode } from "../src/files/model.js";
import type { Jmap } from "../src/jmap.js";

/** What the worker does with a call: an answer, an error, or it breaks. */
let act: (method: string) => { result?: unknown; error?: string } | "breaks";
class FakeWorker {
  onmessage?: (event: { data: object }) => void;
  onerror?: (event: { message: string }) => void;
  postMessage({ id, method }: { id: number; method: string }): void {
    queueMicrotask(() => {
      const done = act(method);
      if (done === "breaks") this.onerror?.({ message: "did not load" });
      else this.onmessage?.({ data: { id, ...done } });
    });
  }
  terminate(): void {}
}
vi.stubGlobal("Worker", FakeWorker);
afterEach(() => vi.clearAllMocks());

const jmap = { session: { username: "ann@x.example" } } as unknown as Jmap;
const node = { id: "n", "kernoid:space": "s" } as unknown as FileNode;

it("opens after an error, and after the worker broke", async () => {
  act = () => "breaks";
  await expect(name(jmap, node)).rejects.toThrow("did not load");
  act = () => ({ error: "busy" });
  await expect(name(jmap, node)).rejects.toThrow("busy");
  act = (method) => ({ result: method === "name" ? "Plans" : undefined });
  expect(await name(jmap, node)).toBe("Plans");
});
