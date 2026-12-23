// SPDX-License-Identifier: AGPL-3.0-or-later
// Changes are heard again after the server was away.
import { afterEach, beforeEach, expect, it, vi } from "vitest";

import { Jmap, type JmapSession } from "../src/jmap.js";

class Source extends EventTarget {
  static readonly CLOSED = 2;
  static made: Source[] = [];
  readyState = 0;
  constructor(readonly url: string) {
    super();
    Source.made.push(this);
  }
  tell(type: string, readyState: number, data?: string): void {
    this.readyState = readyState;
    this.dispatchEvent(data === undefined ? new Event(type) : new MessageEvent(type, { data }));
  }
  close(): void {
    this.readyState = 2;
  }
}
const last = () => Source.made.at(-1) as Source;

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal("EventSource", Source);
  Source.made = [];
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function listening() {
  const heard: (string[] | "again")[] = [];
  const jmap = new Jmap({ eventSourceUrl: "https://x.example/jmap/eventsource?types={types}&closeafter={closeafter}&ping={ping}" } as unknown as JmapSession);
  const stop = jmap.listen((types) => heard.push(types), undefined, () => heard.push("again"));
  return { heard, stop };
}
const state = JSON.stringify({ changed: { a: { Email: "1" } } });

it("connects anew after an error of the server, later each time, and has everything loaded again", () => {
  const { heard } = listening();
  last().tell("open", 1);
  expect(heard).toEqual([]);
  last().tell("error", 2);
  expect(Source.made).toHaveLength(1);
  vi.advanceTimersByTime(2000);
  expect(Source.made).toHaveLength(2);
  // Still away.
  for (let n = 0; n < 8; n++) {
    last().tell("error", 2);
    vi.advanceTimersByTime(60_000);
  }
  expect(Source.made).toHaveLength(10);
  last().tell("error", 2);
  vi.advanceTimersByTime(29_000);
  expect(Source.made).toHaveLength(10);
  vi.advanceTimersByTime(31_000);
  last().tell("open", 1);
  last().tell("state", 1, state);
  expect(heard).toEqual(["again", ["Email"]]);
});

it("leaves a broken connection to the browser", () => {
  const { heard } = listening();
  last().tell("open", 1);
  last().tell("error", 0);
  vi.advanceTimersByTime(600_000);
  expect(Source.made).toHaveLength(1);
  last().tell("open", 1);
  expect(heard).toEqual(["again"]);
});

it("ends when it is told to", () => {
  const { stop } = listening();
  last().tell("error", 2);
  stop();
  vi.advanceTimersByTime(600_000);
  expect(Source.made).toHaveLength(1);
});
