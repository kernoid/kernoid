// SPDX-License-Identifier: AGPL-3.0-or-later
// A large file goes up in an upload session where the server has them (KPR 0005, 5.1), else in pieces or at once.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { BLOB, Jmap, type JmapSession, PIECE_SIZE, UPLOAD_SESSIONS } from "../src/jmap.js";

type Answer = [status: number, body?: unknown];
const sent: { method: string; path: string; size: number }[] = [];
const calls: [name: string, args: Record<string, unknown>][] = [];
let store: (method: string, path: string) => Answer | "broken";
let answer: (name: string, args: Record<string, unknown>) => unknown;

class Request {
  upload: { onprogress?: (event: { loaded: number; total: number }) => void } = {};
  status = 0;
  responseText = "";
  withCredentials = false;
  onload?: () => void;
  onerror?: () => void;
  private method = "";
  private path = "";
  open(method: string, path: string): void {
    Object.assign(this, { method, path });
  }
  setRequestHeader(): void {}
  send(body: Blob): void {
    sent.push({ method: this.method, path: this.path, size: body.size });
    const answered = store(this.method, this.path);
    if (answered === "broken") return this.onerror?.();
    this.upload.onprogress?.({ loaded: body.size, total: body.size });
    this.status = answered[0];
    this.responseText = answered[1] === undefined ? "" : JSON.stringify(answered[1]);
    this.onload?.();
  }
}

const PART = 7 * 1024 * 1024;
const file = new Blob([new Uint8Array(PIECE_SIZE + 5)], { type: "video/mp4" });
const session = (sessions: boolean) =>
  ({
    apiUrl: "https://login.example/jmap/api",
    uploadUrl: "https://login.example/jmap/upload/{accountId}/",
    capabilities: { [BLOB]: {}, ...(sessions && { [UPLOAD_SESSIONS]: { uploadUrl: "https://login.example/jmap/upload/{accountId}/{sessionId}/{part}" } }) },
    accounts: { a: { accountCapabilities: { [BLOB]: {}, ...(sessions && { [UPLOAD_SESSIONS]: {} }) } } },
  }) as unknown as JmapSession;
const upload = (sessions = true, content = file, progress: (sent: number, total: number) => void = () => undefined) =>
  new Jmap(session(sessions)).uploadInPieces("a", content, progress);
const names = () => calls.map(([name]) => name);

beforeEach(() => {
  sent.length = calls.length = 0;
  vi.useFakeTimers({ shouldAdvanceTime: true, advanceTimeDelta: 1000 });
  store = (method) => (method === "PUT" ? [204] : [201, { blobId: `u${sent.length}`, size: 1 }]);
  answer = (name) => {
    if (name === "UploadSession/set") return { created: { u: { id: "s", partSize: PART } } };
    if (name === "UploadSession/finish") return { finished: { s: { blobId: "whole", size: file.size } }, notFinished: null };
    return { created: { whole: { id: "joined", size: file.size } } };
  };
  vi.stubGlobal("XMLHttpRequest", Request);
  vi.stubGlobal("fetch", async (_url: string, { body }: { body: string }) => {
    const [[name, args]] = (JSON.parse(body) as { methodCalls: [[string, Record<string, unknown>]] }).methodCalls;
    calls.push([name, args]);
    const result = answer(name, args);
    if (result === "broken") throw new TypeError("network");
    return new Response(JSON.stringify({ methodResponses: [[name, result, "0"]] }));
  });
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("a large file", () => {
  it("goes up in a session, a part that broke once more", async () => {
    let broken = false;
    store = (_method, path) => (path.endsWith("/1") && !broken ? ((broken = true), "broken") : [204]);
    const told: number[] = [];
    expect((await upload(true, file, (done) => told.push(done))).blobId).toBe("whole");
    expect(calls[0]).toEqual(["UploadSession/set", { accountId: "a", create: { u: { size: file.size, type: "video/mp4" } } }]);
    expect(sent.map(({ method, path }) => `${method} ${path}`)).toEqual([0, 1, 1, 2].map((part) => `PUT /jmap/upload/a/s/${part}`));
    expect(sent.map(({ size }) => size)).toEqual([PART, PART, PART, file.size - 2 * PART]);
    expect(told).toEqual([PART, 2 * PART, file.size]);
  });

  it("is finished again if the connection breaks", async () => {
    const whole = answer;
    let broken = false;
    answer = (name, args) => (name === "UploadSession/finish" && !broken ? ((broken = true), "broken") : whole(name, args));
    expect((await upload()).blobId).toBe("whole");
    expect(names()).toEqual(["UploadSession/set", "UploadSession/finish", "UploadSession/finish"]);
  });

  it("is given up where the server refuses it, and its room with it", async () => {
    const whole = answer;
    answer = (name, args) => (name === "UploadSession/finish" ? { finished: null, notFinished: { s: { type: "forbidden", description: "the content contains malware" } } } : whole(name, args));
    await expect(upload()).rejects.toThrow("malware");
    expect(names()).toEqual(["UploadSession/set", "UploadSession/finish", "UploadSession/set"]);
    expect(calls[2]?.[1]).toEqual({ accountId: "a", destroy: ["s"] });
    calls.length = sent.length = 0;
    store = () => [404, {}];
    await expect(upload()).rejects.toThrow();
    expect(sent.length).toBe(1);
  });

  it("is refused before anything is sent if there is no room for it", async () => {
    answer = () => ({ notCreated: { u: { type: "overQuota" } } });
    await expect(upload()).rejects.toThrow("overQuota");
    expect(sent).toEqual([]);
  });

  it("goes up in pieces without sessions, or without room for one", async () => {
    expect((await upload(false)).blobId).toBe("joined");
    expect(names()).toEqual(["Blob/upload"]);
    calls.length = 0;
    const whole = answer;
    answer = (name, args) => (name === "UploadSession/set" ? { notCreated: { u: { type: "noUploadRoom" } } } : whole(name, args));
    expect((await upload()).blobId).toBe("joined");
    expect(names()).toEqual(["UploadSession/set", "Blob/upload"]);
  });
});

it("a small file goes up at once", async () => {
  expect((await upload(true, new Blob(["small"]))).blobId).toBe("u1");
  expect(calls).toEqual([]);
});
