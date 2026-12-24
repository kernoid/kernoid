// SPDX-License-Identifier: MIT
// The JMAP client against kernoid in memory.
import { beforeEach, describe, expect, expectTypeOf, it, vi } from "vitest";

import {
  type Authorization,
  bearer,
  canInvite,
  JmapClient,
  KernoidError,
  LimitError,
  MethodError,
  patchPath,
  progressOf,
  SetError,
  TASKS,
  type Task,
  type JmapSession,
  MAIL,
} from "../src/index.js";
import { FakeKernoid } from "../src/testing.js";

let server: FakeKernoid;
let client: JmapClient;
const account = "a1";

/** A client that has not seen the session yet. */
const connect = () => new JmapClient({ server: server.origin, auth: bearer("good"), fetch: server.fetch });

beforeEach(() => {
  server = new FakeKernoid();
  client = connect();
});

function task(id: string, more: object = {}) {
  return { id, title: id, taskListIds: { l1: true }, ...more };
}

describe("requests", () => {
  it("fetches the session once and finds the account", async () => {
    expect(await client.account(TASKS)).toBe(account);
    await client.session();
    expect(server.requests).toEqual(["GET /.well-known/jmap"]);
    await expect(client.account("urn:nothing")).rejects.toThrow("no account");
  });

  it("asks for the session again after a failure", async () => {
    server.offline = true;
    await expect(client.session()).rejects.toMatchObject({ kind: "unavailable" });
    server.offline = false;
    expect((await client.session()).username).toBe("ada@example.org");
  });

  it("sends a batch with references and gives each result its type", async () => {
    server.put("Task", task("t1"));
    server.put("Task", task("t2", { progress: "completed" }));
    const batch = client.batch();
    const query = batch.call("Task/query", { accountId: account, filter: { progress: ["needs-action"] } });
    const got = batch.call("Task/get", { accountId: account, ids: query.ref("/ids"), properties: ["title", "due"] });
    expect(() => got.result).toThrow("not sent");
    await batch.send();
    expect(got.result.list).toEqual([{ id: "t1", title: "t1" }]);
    expectTypeOf(got.result.list[0]!).toEqualTypeOf<Pick<Task, "id" | "title" | "due">>();
    expect(server.requests.filter((request) => request.endsWith("/api"))).toHaveLength(1);
  });

  it("refuses in its fake what kernoid refuses", async () => {
    const wrong = async (type: "Task" | "TaskList", object: object) =>
      client.create(type, account, object as never).then(
        () => undefined,
        (error: { details?: { properties?: string[] } }) => error,
      );
    const list = { "l1": true };
    expect(await wrong("Task", { taskListIds: list, title: 5 })).toMatchObject({ type: "invalidProperties" });
    const read = { mayReadItems: true, mayUpdatePrivate: true };
    expect(await wrong("TaskList", { name: "x", shareWith: { p1: { mayReadItems: true } } })).toMatchObject({
      type: "invalidProperties",
    });
    expect(await wrong("TaskList", { name: "x", shareWith: { p1: { ...read, mayWrite: false } } })).toBeUndefined();
  });

  it("filters and sorts tasks in its fake as kernoid does", async () => {
    const child = { uid: "u2", relatedTo: { u1: { relation: { parent: true } } } };
    server.put("Task", task("t1", { uid: "u1", description: "Buy oat milk", due: "2026-12-24T18:00:00", priority: 10 }));
    server.put("Task", task("t2", { ...child, start: "2026-12-26T09:00:00", priority: 9 }));
    server.put("Task", task("t3", { uid: "u3", "kernoid:external": { p1: { id: "42" } }, relatedTo: { u1: {} } }));
    const ids = async (filter: object, sort: object[] = [{ property: "id" }]) =>
      (await client.call("Task/query", { accountId: account, filter, sort } as never)).ids;
    expect(await ids({ relatedTo: { uid: "u1" } })).toEqual(["t2", "t3"]);
    expect(await ids({ relatedTo: { uid: "u1", relation: "parent" } })).toEqual(["t2"]);
    expect(await ids({ relatedTo: { uid: "u1", relation: "depends-on" } })).toEqual([]);
    expect(await ids({ relatedTo: { uid: "u2" } })).toEqual([]);
    expect(await ids({ uid: "u1" })).toEqual(["t1"]);
    expect(await ids({ description: "milk oat" })).toEqual(["t1"]);
    expect(await ids({ external: { program: "p1", id: "42" } })).toEqual(["t3"]);
    expect(await ids({ external: { program: "p1", id: "43" } })).toEqual([]);
    expect(await ids({ after: "2026-12-25T00:00:00" })).toEqual(["t2"]);
    expect(await ids({ before: "2026-12-25T00:00:00Z" })).toEqual(["t1"]);
    expect(await ids({ operator: "NOT", conditions: [{ uid: "u1" }, { uid: "u2" }] })).toEqual(["t3"]);
    await expect(ids({ colour: "red" })).rejects.toMatchObject({ type: "unsupportedFilter" });
    // Numbers as numbers, and what has none last either way.
    expect(await ids({}, [{ property: "priority" }])).toEqual(["t2", "t1", "t3"]);
    expect(await ids({}, [{ property: "priority", isAscending: false }])).toEqual(["t1", "t2", "t3"]);
  });

  it("gets and queries by type, alone and in a batch", async () => {
    server.put("Task", task("t1"));
    server.put("Task", task("t2", { progress: "completed" }));
    const { ids } = await client.query("Task", account, { filter: { progress: ["completed"] }, limit: 5 });
    expect(ids).toEqual(["t2"]);
    const some = await client.get("Task", account, { ids, properties: ["title"] });
    expect(some.list).toEqual([{ id: "t2", title: "t2" }]);
    expectTypeOf(some.list[0]!).toEqualTypeOf<Pick<Task, "id" | "title">>();
    const all = await client.get("Task", account);
    expect(all.list).toHaveLength(2);
    expectTypeOf(all.list[0]!).toEqualTypeOf<Task>();
    const batch = client.batch();
    const found = batch.query("Task", account, { filter: { progress: ["needs-action"] } });
    const got = batch.get("Task", account, { ids: found.ref("/ids"), properties: ["due"] });
    await batch.send();
    expect(got.result.list).toEqual([{ id: "t1" }]);
    expectTypeOf(got.result.list[0]!).toEqualTypeOf<Pick<Task, "id" | "due">>();
    // @ts-expect-error – a filter there is not.
    await expect(client.query("Mailbox", account, { filter: { colour: "red" } })).resolves.toBeDefined();
    // @ts-expect-error – a property there is not.
    await client.get("Task", account, { properties: ["titel"] });
  });

  it("names the capabilities its methods need, and those asked for", async () => {
    let using: string[] = [];
    server.intercept = (path, init) => {
      if (path === "/jmap/api") using = (JSON.parse(new TextDecoder().decode(init.body as Uint8Array)) as { using: string[] }).using;
      return undefined;
    };
    await client.call("Task/query", { accountId: account });
    expect(using).toEqual(["urn:ietf:params:jmap:core", TASKS]);
    const refused = client.call("Core/echo", {}, { using: ["urn:unknown"] });
    await expect(refused).rejects.toMatchObject({ problem: { type: "urn:ietf:params:jmap:error:unknownCapability" } });
  });

  it("throws a refused call's error only when its result is read", async () => {
    const batch = client.batch();
    const wrong = batch.call("Task/query", { accountId: account, sort: [{ property: "colour" as "due" }] });
    const right = batch.call("TaskList/get", { accountId: account });
    await batch.send();
    expect(wrong.error).toBeInstanceOf(MethodError);
    expect(() => wrong.result).toThrow("unsupportedSort");
    expect(right.result.list.map((list) => list.name)).toEqual(["Tasks"]);
  });

  it("creates, changes and destroys one object, or says why not", async () => {
    const made = await client.create("Task", account, { title: "Milk", taskListIds: { l1: true } });
    expect(made.uid).toBeTruthy();
    const path = patchPath("keywords", "a/b");
    await expect(client.update("Task", account, made.id, { [path]: true })).rejects.toMatchObject({ type: "invalidPatch" });
    await client.update("Task", account, made.id, { progress: "completed", keywords: { "a/b": true, "a/c": true } });
    await client.update("Task", account, made.id, { [patchPath("keywords", "a/c")]: null });
    expect(server.all("Task")[0]).toMatchObject({ progress: "completed", keywords: { "a/b": true } });
    const inNoList = client.update("Task", account, made.id, { taskListIds: {} });
    await expect(inNoList).rejects.toMatchObject({ type: "invalidProperties", properties: ["taskListIds"] });
    await expect(client.destroy("TaskList", account, "l1")).rejects.toMatchObject({ type: "taskListHasTask" });
    await client.destroy("Task", account, made.id);
    await expect(client.destroy("Task", account, made.id)).rejects.toBeInstanceOf(SetError);
  });

  it("keeps to the server's limits", async () => {
    server.limits.maxCallsInRequest = 2;
    const batch = client.batch();
    for (let i = 0; i < 3; i++) batch.call("Core/echo", { i });
    await expect(batch.send()).rejects.toMatchObject({ limit: "maxCallsInRequest", max: 2 });
    server.limits.maxSizeRequest = 100;
    client = connect();
    await expect(client.call("Core/echo", { text: "x".repeat(100) })).rejects.toBeInstanceOf(LimitError);
    server.limits.maxSizeUpload = 3;
    client = connect();
    await expect(client.upload(account, "four")).rejects.toMatchObject({ limit: "maxSizeUpload" });
    expect(new Set(server.requests)).toEqual(new Set(["GET /.well-known/jmap"]));
  });

  it("runs no more requests at a time than the server allows", async () => {
    server.limits.maxConcurrentRequests = 2;
    await client.session();
    await Promise.all(Array.from({ length: 9 }, (_, i) => client.call("Core/echo", { i })));
    expect(server.most).toBe(2);
  });
});

describe("the login", () => {
  it("is renewed once when refused", async () => {
    let token = "old";
    const refused = vi.fn(() => {
      token = "good";
      return true;
    });
    const auth: Authorization = { header: () => `Bearer ${token}`, refused };
    const renewing = new JmapClient({ server: server.origin, auth, fetch: server.fetch });
    await renewing.session();
    expect(refused).toHaveBeenCalledExactlyOnceWith("Bearer old");
  });

  it("is not tried again for ever", async () => {
    const auth: Authorization = { header: () => "Bearer bad", refused: () => true };
    const bad = new JmapClient({ server: server.origin, auth, fetch: server.fetch });
    await expect(bad.session()).rejects.toMatchObject({ status: 401 });
    expect(server.requests).toHaveLength(2);
  });

  it("goes to its own server only, and not over plain HTTP", async () => {
    server.intercept = async (path) => {
      if (path !== "/.well-known/jmap") return undefined;
      server.intercept = undefined;
      const answer = await server.fetch(`${server.origin}${path}`, { headers: { authorization: "Bearer good" } });
      return Response.json({ ...((await answer.json()) as object), apiUrl: "https://elsewhere.test/jmap" });
    };
    await expect(client.call("Core/echo", {})).rejects.toThrow("elsewhere.test");
    expect(server.requests).not.toContain("POST /jmap");
    expect(() => new JmapClient({ server: "http://kernoid.test", auth: bearer("x") })).toThrow("not HTTPS");
    expect(() => new JmapClient({ server: "http://localhost:8080", auth: bearer("x") })).not.toThrow();
  });
});

describe("blobs", () => {
  it("go up and come down with progress", async () => {
    const seen: [number, number | undefined][] = [];
    const onProgress = (done: number, total: number | undefined) => void seen.push([done, total]);
    const up = await client.upload(account, new Blob(["hello"], { type: "text/plain" }), { onProgress });
    expect(up).toMatchObject({ type: "text/plain", size: 5 });
    expect(seen.at(-1)).toEqual([5, 5]);
    seen.length = 0;
    const blob = await client.download(account, up.blobId, { type: "text/plain", onProgress });
    expect(await blob.text()).toBe("hello");
    expect(blob.type).toBe("text/plain");
    expect(seen.at(0)).toEqual([0, 5]);
    expect(seen.at(-1)).toEqual([5, 5]);
    await expect(client.download(account, "none")).rejects.toBeInstanceOf(KernoidError);
  });

  it("stop when told to", async () => {
    const stop = new AbortController();
    await client.session();
    const upload = client.upload(account, "hello", { signal: stop.signal });
    stop.abort();
    await expect(upload).rejects.toMatchObject({ name: "AbortError" });
  });
});

describe("a synchronised copy", () => {
  it("fetches everything, in as many pages as it takes", async () => {
    server.limits.maxObjectsInGet = 3;
    server.idsPerPage = 4;
    for (let i = 0; i < 10; i++) server.put("Task", task(`t${i}`));
    const tasks = client.sync("Task", account);
    expect(await tasks.pull()).toMatchObject({ reset: true });
    expect(tasks.objects.size).toBe(10);
  });

  it("then only what changed, over every page of changes", async () => {
    for (const id of ["t1", "t2", "t3"]) server.put("Task", task(id));
    const tasks = client.sync("Task", account);
    await tasks.pull();
    const heard = vi.fn();
    tasks.onChange(heard);
    server.changesPerPage = 1;
    server.put("Task", task("t1", { title: "new" }));
    server.put("Task", task("t4"));
    server.put("Task", task("t4", { title: "newer" }));
    server.remove("Task", "t2");
    server.put("Task", task("t5"));
    server.remove("Task", "t5");
    server.calls.length = 0;
    const pulled = await tasks.pull();
    expect(pulled).toEqual({ changed: ["t4", "t1"], removed: ["t2"], reset: false });
    expect(heard).toHaveBeenCalledExactlyOnceWith(pulled);
    expect([...tasks.objects.keys()].sort()).toEqual(["t1", "t3", "t4"]);
    expect(tasks.objects.get("t4")?.title).toBe("newer");
    expect(server.calls.filter(([method]) => method === "Task/changes")).toHaveLength(6);
    expect(server.calls.filter(([method]) => method === "Task/get")).toHaveLength(1);
    expect(await tasks.pull()).toEqual({ changed: [], removed: [], reset: false });
    expect(heard).toHaveBeenCalledOnce();
  });

  it("starts over when the server cannot say what changed", async () => {
    server.put("Task", task("t1"));
    const tasks = client.sync("Task", account);
    await tasks.pull();
    server.remove("Task", "t1");
    server.put("Task", task("t2"));
    server.forgetChanges();
    expect(await client.changes("Task", account, tasks.state ?? "")).toBeUndefined();
    expect(await tasks.pull()).toEqual({ changed: ["t2"], removed: ["t1"], reset: true });
  });

  it("holds only the objects asked for", async () => {
    server.put("Task", task("open"));
    server.put("Task", task("done", { progress: "completed" }));
    const open = client.sync("Task", account, {
      only: { filter: { progress: ["needs-action"] }, keeps: (one) => progressOf(one) === "needs-action" },
    });
    await open.pull();
    expect([...open.objects.keys()]).toEqual(["open"]);
    server.put("Task", task("open", { progress: "completed" }));
    server.put("Task", task("done", { progress: "needs-action" }));
    expect(await open.pull()).toMatchObject({ changed: ["done"], removed: ["open"] });
  });

  it("goes on from a snapshot, and is as it was after a failure", async () => {
    server.put("Task", task("t1"));
    const first = client.sync("Task", account);
    expect(first.snapshot()).toBeUndefined();
    await first.pull();
    const kept = JSON.stringify(first.snapshot());
    server.put("Task", task("t2"));
    const second = client.sync("Task", account);
    second.restore(JSON.parse(kept));
    server.offline = true;
    await expect(second.pull()).rejects.toMatchObject({ kind: "unavailable" });
    expect([...second.objects.keys()]).toEqual(["t1"]);
    server.offline = false;
    expect(await second.pull()).toMatchObject({ changed: ["t2"], reset: false });
  });

  it("runs pulls that overlap one after the other, and no more than needed", async () => {
    const lists = client.sync("TaskList", account);
    await Promise.all([lists.pull(), lists.pull(), lists.pull()]);
    expect(server.calls).toHaveLength(1);
    const asked = new Promise<void>((resolve) => {
      server.intercept = () => void resolve();
    });
    const running = lists.pull();
    await asked;
    await Promise.all([running, lists.pull(), lists.pull()]);
    expect(server.calls).toHaveLength(3);
  });
});

describe("a task's progress", () => {
  it("is its own, or what its participants' say", () => {
    expect(progressOf({})).toBe("needs-action");
    expect(progressOf({ progress: "cancelled" })).toBe("cancelled");
    const of = (...all: string[]) =>
      progressOf({ participants: Object.fromEntries(all.map((progress, i) => [`p${i}`, progress ? { progress } : {}])) });
    expect(of("completed", "completed")).toBe("completed");
    expect(of("completed", "failed")).toBe("failed");
    expect(of("in-process", "completed")).toBe("in-process");
    expect(of("", "completed")).toBe("needs-action");
  });
});

describe("calendars", () => {
  it("invite people only from an account with mail", () => {
    const own = { name: "a", isPersonal: true, isReadOnly: false, accountCapabilities: {} };
    const accounts = { none: own, mail: { ...own, accountCapabilities: { [MAIL]: {} } }, shared: { ...own, isPersonal: false } };
    const session = { accounts } as unknown as JmapSession;
    expect(["none", "mail", "shared"].map((id) => canInvite(session, id))).toEqual([false, true, true]);
  });
});
