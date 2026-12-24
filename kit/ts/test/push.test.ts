// SPDX-License-Identifier: MIT
// Push over a streaming `fetch`, against kernoid in memory.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  bearer,
  EventStreamParser,
  JmapClient,
  type Listener,
  type ListenerStatus,
  LoginRequiredError,
  type StateChange,
} from "../src/index.js";
import { FakeKernoid } from "../src/testing.js";

describe("the event stream's format", () => {
  it("is read however it is cut", () => {
    const text = '\ufeff: hello\r\nid: 7\r\nevent: state\r\ndata: {"a":\r\ndata:1}\r\n\r\nretry: 500\n\ndata\n\nevent: x\n\n';
    for (const size of [1, 2, 3, 1000]) {
      const parser = new EventStreamParser();
      const events = [];
      for (let at = 0; at < text.length; at += size) events.push(...parser.push(text.slice(at, at + size)));
      expect(events).toEqual([
        { event: "state", data: '{"a":\n1}' },
        { event: "message", data: "" },
      ]);
      expect(parser.lastEventId).toBe("7");
      expect(parser.retry).toBe(500);
    }
  });
});

describe("a listener", () => {
  let server: FakeKernoid;
  let client: JmapClient;
  let listener: Listener | undefined;
  let heard: StateChange[];
  let statuses: ListenerStatus[];

  const listen = (types?: string[]) => {
    listener = client.listen({
      ...(types ? { types } : {}),
      onChange: (changed) => heard.push(changed),
      onStatus: (status) => statuses.push(status),
    });
  };
  const put = (id: string) => server.put("Task", { id, title: id, taskListIds: { l1: true } });

  beforeEach(() => {
    vi.useFakeTimers();
    server = new FakeKernoid();
    client = new JmapClient({ server: server.origin, auth: bearer("good"), fetch: server.fetch });
    heard = [];
    statuses = [];
  });
  afterEach(() => {
    listener?.close();
    vi.useRealTimers();
  });

  it("hears the current states, then each change of its types", async () => {
    listen(["Task"]);
    await vi.waitFor(() => expect(server.listening).toBe(1));
    server.put("TaskList", { id: "l2", name: "Other" });
    put("t1");
    await vi.waitFor(() => expect(heard).toHaveLength(1));
    put("t2");
    await vi.waitFor(() => expect(heard).toHaveLength(2));
    expect(Object.keys(heard[1]?.a1 ?? {})).toEqual(["Task"]);
  });

  it("is told of the alerts of tasks when it wants them", async () => {
    const asked: (string | null)[] = [];
    const fetch: typeof globalThis.fetch = (input, init) => {
      const url = new URL(String(input));
      if (url.pathname === "/jmap/eventsource") asked.push(url.searchParams.get("types"));
      return server.fetch(input, init);
    };
    client = new JmapClient({ server: server.origin, auth: bearer("good"), fetch });
    listen(["Task"]);
    await vi.waitFor(() => expect(server.listening).toBe(1));
    listener?.close();
    const alerts: unknown[] = [];
    listener = client.listen({ types: ["Task"], onChange: () => {}, onAlert: (alert) => alerts.push(alert) });
    await vi.waitFor(() => expect(asked).toEqual(["Task", "Task,TaskAlert"]));
    const alert = { "@type": "TaskAlert", accountId: "a1", taskId: "t1", uid: "u", recurrenceId: null, alertId: "x" };
    await vi.waitFor(() => expect(server.listening).toBe(1));
    server.send(`event: taskAlert\ndata: ${JSON.stringify(alert)}\n\n`);
    await vi.waitFor(() => expect(alerts).toEqual([alert]));
  });

  it("connects again after a break and hears what it missed", async () => {
    listen();
    await vi.waitFor(() => expect(heard).toHaveLength(1));
    server.offline = true;
    put("t1");
    await vi.waitFor(() => expect(statuses.at(-1)).toBe("waiting"));
    await vi.advanceTimersByTimeAsync(10_000);
    expect(heard).toHaveLength(1);
    server.offline = false;
    await vi.advanceTimersByTimeAsync(60_000);
    await vi.waitFor(() => expect(heard).toHaveLength(2));
    expect(Object.keys(heard[1]?.a1 ?? {})).toEqual(["Task"]);
  });

  it("waits longer each time", async () => {
    server.offline = true;
    listen();
    await vi.advanceTimersByTimeAsync(300_000);
    const tries = server.requests.length;
    expect(tries).toBeGreaterThan(8);
    expect(tries).toBeLessThan(20);
  });

  it("gives up a connection that fell silent", async () => {
    listen();
    await vi.waitFor(() => expect(heard).toHaveLength(1));
    server.send('event: ping\ndata: {"@type":"Ping","interval":30}\n\n');
    await vi.advanceTimersByTimeAsync(70_000);
    expect(server.listening).toBe(1);
    expect(statuses).toEqual(["connecting", "open"]);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(statuses.slice(2)).toEqual(["waiting", "connecting", "open"]);
  });

  it("closes when told to, and when the login is gone", async () => {
    listen();
    await vi.waitFor(() => expect(server.listening).toBe(1));
    listener?.close();
    await vi.waitFor(() => expect(statuses.at(-1)).toBe("closed"));
    expect(server.listening).toBe(0);

    const auth = {
      header: () => {
        throw new LoginRequiredError();
      },
    };
    client = new JmapClient({ server: server.origin, auth, fetch: server.fetch });
    statuses = [];
    listen();
    await vi.waitFor(() => expect(statuses).toEqual(["connecting", "closed"]));
  });
});
