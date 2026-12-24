// SPDX-License-Identifier: MIT
// @kernoid/sdk/testing – kernoid in memory, for the tests and demos of apps.

import { bearer } from "./auth.js";
import { JmapClient, type JmapClientOptions } from "./jmap/client.js";
import { CALENDARS, CONTACTS, CORE, FILES, MAIL, TASKS } from "./jmap/types.js";

type Json = Record<string, unknown>;

const ACCOUNT = "a1";
const ORIGIN = "https://kernoid.test";
const RIGHTS = { mayReadItems: true, mayWrite: true, mayUpdatePrivate: true, mayShare: true, mayDelete: true };
/** kernoid's sorts of a task query (KPR 0004, 15). */
const TASK_SORTS = "id uid due start sortOrder priority progress percentComplete created updated".split(" ");
const TASK_FILTERS = "inTaskList after before progress text title description uid relatedTo external".split(" ");

/** A date as it is written, without its zone: enough to compare those of a test. */
const written = (date: unknown): string | undefined => (typeof date === "string" ? date.replace(/Z$/, "") : undefined);

const progressOf = (task: Json): string => (task.progress as string | undefined) ?? "needs-action";

/** Whether these rights are one of the levels a task list is shared at: to read, to write, to share (KPR 0004). */
function isLevel(rights: Json): boolean {
  const given = Object.keys(rights).filter((name) => rights[name] !== false);
  const levels = ["mayReadItems mayUpdatePrivate", "mayReadItems mayUpdatePrivate mayWrite"];
  levels.push("", "mayReadItems mayShare mayUpdatePrivate mayWrite");
  return given.every((name) => rights[name] === true) && levels.includes(given.sort().join(" "));
}

const PROGRESS = ["needs-action", "in-process", "completed", "failed", "cancelled"];

function sortKey(task: Json, property: string): string | number | undefined {
  if (property === "progress") return PROGRESS.indexOf(progressOf(task));
  if (property === "start" || property === "due") return written(task[property]);
  const value = task[property] as string | number | null | undefined;
  if (property === "sortOrder") return value ?? 0;
  // 0 is no priority.
  return property === "priority" ? value || undefined : (value ?? undefined);
}

/** A task filter as kernoid reads it (KPR 0004, 13.3 and 21). */
function taskFilter(filter: Json): (task: Json) => boolean {
  if (filter.operator) {
    const all = ((filter.conditions as Json[] | undefined) ?? []).map(taskFilter);
    if (filter.operator === "AND") return (task) => all.every((meets) => meets(task));
    if (filter.operator === "OR") return (task) => all.some((meets) => meets(task));
    return (task) => !all.some((meets) => meets(task));
  }
  const contains = (wanted: unknown, ...texts: unknown[]) => {
    const text = texts.map((text) => String(text ?? "")).join("\n").toLowerCase();
    return String(wanted).toLowerCase().split(/\s+/).every((word) => text.includes(word));
  };
  const entry = (task: Json, property: string, name: unknown) =>
    (task[property] as Record<string, Json> | null | undefined)?.[String(name)];
  const met = (task: Json, name: string, wanted: unknown): boolean => {
    const [start, due] = [written(task.start), written(task.due)];
    switch (name) {
      case "inTaskList":
        return String(wanted) in (task.taskListIds as Json);
      case "after":
        return (due ?? start ?? "") >= written(wanted)!;
      case "before": {
        const at = start ?? due;
        return at !== undefined && at < written(wanted)!;
      }
      case "progress":
        return (wanted as string[]).includes(progressOf(task));
      case "text":
        return contains(wanted, task.title, task.description, ...Object.keys((task.keywords as Json | undefined) ?? {}));
      case "title":
      case "description":
        return contains(wanted, task[name]);
      case "uid":
        return task.uid === wanted;
      case "relatedTo": {
        const { uid, relation } = wanted as { uid: string; relation?: string | null };
        const related = entry(task, "relatedTo", uid);
        if (!related) return false;
        const kinds = (related.relation as Json | null | undefined) ?? {};
        return !relation || Object.keys(kinds).some((kind) => kinds[kind] === true && kind.toLowerCase() === relation.toLowerCase());
      }
      case "external": {
        const { program, id } = wanted as { program: string; id?: string | null };
        const found = entry(task, "kernoid:external", program);
        return found !== undefined && (!id || found.id === id);
      }
      default:
        throw new Refused("unsupportedFilter");
    }
  };
  const given = Object.entries(filter);
  if (given.some(([name]) => !TASK_FILTERS.includes(name))) throw new Refused("unsupportedFilter");
  return (task) => given.every(([name, wanted]) => met(task, name, wanted));
}

/**
 * kernoid as far as an app's tests look at it: a `fetch` that answers the JMAP session, `/get`, `/set`, `/changes` and
 * `/query` on objects of any type, result references, uploads, downloads and the event stream. Task lists and tasks
 * follow KPR 0004, 11 to 15; what kernoid checks in other types is not checked. A query filters and sorts tasks only; it
 * compares dates as they are written, whatever their zone, and looks at a series as one task.
 *
 *     const kernoid = new FakeKernoid();
 *     const client = kernoid.connect();
 */
export class FakeKernoid {
  /** The address to give to the client. */
  readonly origin = ORIGIN;
  /** The account there is. */
  readonly account = ACCOUNT;
  /** What requests must say in `Authorization`. */
  authorization = "Bearer good";
  private gone = false;
  /** Changes per answer of `/changes`. */
  changesPerPage = 1000;
  /** Ids per answer of `/query`. */
  idsPerPage = 1000;
  /** The limits the session announces. */
  limits = {
    maxSizeUpload: 1_000_000,
    maxConcurrentUpload: 4,
    maxSizeRequest: 1_000_000,
    maxConcurrentRequests: 4,
    maxCallsInRequest: 32,
    maxObjectsInGet: 500,
    maxObjectsInSet: 500,
    collationAlgorithms: [],
  };
  /** Every request so far: `"POST /jmap/api"`. */
  readonly requests: string[] = [];
  /** The method calls so far. */
  readonly calls: [method: string, args: Json][] = [];
  /** Requests that run at this moment, and the most there ever were. */
  running = 0;
  most = 0;
  /** Is asked before each request; a response is taken for the answer. */
  intercept: ((path: string, init: RequestInit) => Response | undefined | Promise<Response | undefined>) | undefined;

  private readonly types = new Map<string, Map<string, Json>>();
  private log: { seq: number; type: string; id: string; kind: "created" | "updated" | "destroyed" }[] = [];
  private seq = 1;
  /** Changes before this are forgotten. */
  private horizon = 0;
  private readonly blobs = new Map<string, Blob>();
  private readonly streams = new Set<{ send: (text: string) => void; end: () => void }>();

  constructor() {
    this.put("TaskList", { id: "l1", name: "Tasks", isDefault: true });
  }

  /** A client that is logged in here. */
  connect(options: Partial<JmapClientOptions> = {}): JmapClient {
    const auth = bearer(this.authorization.replace(/^Bearer /, ""));
    return new JmapClient({ server: this.origin, auth, fetch: this.fetch, ...options });
  }

  /** The `fetch` to give to the client. */
  readonly fetch: typeof fetch = async (input, init = {}) => {
    const url = new URL(String(input));
    const path = url.pathname;
    this.requests.push(`${init.method ?? "GET"} ${path}`);
    this.running++;
    this.most = Math.max(this.most, this.running);
    try {
      // As the network does: not in the same turn.
      await new Promise((resolve) => setTimeout(resolve, 0));
      init.signal?.throwIfAborted();
      if (this.gone) throw new TypeError("Failed to fetch");
      const own = await this.intercept?.(path, init);
      if (own) return own;
      const headers = new Headers(init.headers);
      if (headers.get("authorization") !== this.authorization) return problem(401, "Unauthorized");
      if (path === "/.well-known/jmap") return Response.json(this.session());
      if (path === "/jmap/api") return this.api(JSON.parse(await new Response(init.body).text()) as Json);
      if (path === `/jmap/upload/${ACCOUNT}/`) return await this.upload(init, headers);
      if (path.startsWith(`/jmap/download/${ACCOUNT}/`)) {
        const blob = this.blobs.get(path.split("/")[4] ?? "");
        const type = url.searchParams.get("accept") ?? "";
        const length = String(blob?.size ?? 0);
        return blob
          ? new Response(blob, { headers: { "content-type": type, "content-length": length } })
          : problem(404, "Not Found");
      }
      if (path === "/jmap/eventsource") return this.eventSource(init.signal ?? undefined);
      return problem(404, "Not Found");
    } finally {
      this.running--;
    }
  };

  /** The network is gone: every request fails, and the open event streams break. */
  get offline(): boolean {
    return this.gone;
  }

  set offline(offline: boolean) {
    this.gone = offline;
    if (offline) this.hangUp();
  }

  /** Ends the open event streams. */
  hangUp(): void {
    for (const stream of [...this.streams]) stream.end();
  }

  /** Listeners connected at this moment. */
  get listening(): number {
    return this.streams.size;
  }

  /** Sends a piece of text to the open event streams. */
  send(text: string): void {
    for (const stream of this.streams) stream.send(text);
  }

  /** An object, put there as if by another program. */
  put(type: string, object: Json & { id: string }): void {
    const all = this.of(type);
    this.note(type, object.id, all.has(object.id) ? "updated" : "created");
    all.set(object.id, this.whole(type, object));
    this.push();
  }

  /** Removes an object, as if by another program. */
  remove(type: string, id: string): void {
    if (!this.of(type).delete(id)) return;
    this.note(type, id, "destroyed");
    this.push();
  }

  /** The objects of a type as they are now. */
  all(type: string): Json[] {
    return [...this.of(type).values()];
  }

  /** The server no longer knows what changed before now. */
  forgetChanges(): void {
    this.horizon = this.seq;
  }

  private of(type: string): Map<string, Json> {
    let all = this.types.get(type);
    if (!all) this.types.set(type, (all = new Map()));
    return all;
  }

  private note(type: string, id: string, kind: "created" | "updated" | "destroyed"): void {
    this.log.push({ seq: ++this.seq, type, id, kind });
  }

  /** What the server adds to an object. */
  private whole(type: string, object: Json): Json {
    if (type === "TaskList") {
      const defaults = {
        description: null,
        color: null,
        sortOrder: 0,
        isSubscribed: true,
        isVisible: true,
        isDefault: false,
        defaultAlertsWithTime: null,
        defaultAlertsWithoutTime: null,
        timeZone: null,
        shareWith: null,
      };
      return { ...defaults, myRights: RIGHTS, ...object };
    }
    if (type === "Task") {
      const now = new Date().toISOString().replace(/\.\d+/, "");
      return { "@type": "Task", uid: `uid-${String(object.id)}`, created: now, ...object, updated: now };
    }
    return object;
  }

  private session(): Json {
    const capabilities = Object.fromEntries([MAIL, CALENDARS, CONTACTS, FILES, TASKS].map((name) => [name, {}]));
    const tasks = {
      maxTaskListsPerTask: 1,
      minDateTime: "0001-01-01T00:00:00Z",
      maxDateTime: "9999-12-31T23:59:59Z",
      maxExpandedQueryDuration: "P2Y",
      mayCreateTaskList: true,
    };
    return {
      capabilities: { [CORE]: this.limits, ...capabilities },
      accounts: {
        [ACCOUNT]: {
          name: "ada@example.org",
          isPersonal: true,
          isReadOnly: false,
          accountCapabilities: { ...capabilities, [TASKS]: tasks },
        },
      },
      primaryAccounts: Object.fromEntries(Object.keys(capabilities).map((name) => [name, ACCOUNT])),
      username: "ada@example.org",
      apiUrl: `${ORIGIN}/jmap/api`,
      downloadUrl: `${ORIGIN}/jmap/download/{accountId}/{blobId}/{name}?accept={type}`,
      uploadUrl: `${ORIGIN}/jmap/upload/{accountId}/`,
      eventSourceUrl: `${ORIGIN}/jmap/eventsource?types={types}&closeafter={closeafter}&ping={ping}`,
      state: "s1",
    };
  }

  private api(request: Json): Response {
    const known = Object.keys(this.session().capabilities as Json);
    if ((request.using as string[]).some((name) => !known.includes(name))) {
      return problem(400, "Bad Request", { type: "urn:ietf:params:jmap:error:unknownCapability" });
    }
    const responses: [string, Json, string][] = [];
    const before = this.seq;
    const created: Record<string, string> = {};
    for (const [method, written, id] of request.methodCalls as [string, Json, string][]) {
      try {
        const args = resolved(written, responses);
        this.calls.push([method, args]);
        responses.push([method, this.run(method, args, created), id]);
      } catch (error) {
        if (!(error instanceof Refused)) throw error;
        responses.push(["error", { type: error.message, ...error.details }, id]);
      }
    }
    if (this.seq !== before) this.push();
    return Response.json({ methodResponses: responses, sessionState: "s1" });
  }

  private run(method: string, args: Json, created: Record<string, string>): Json {
    if (method === "Core/echo") return args;
    const [type = "", verb] = method.split("/");
    if (args.accountId !== ACCOUNT) throw new Refused("accountNotFound");
    const all = this.of(type);
    if (verb === "get") {
      const ids = (args.ids as string[] | null | undefined) ?? [...all.keys()].slice(0, this.limits.maxObjectsInGet);
      if (ids.length > this.limits.maxObjectsInGet) throw new Refused("requestTooLarge");
      const properties = args.properties as string[] | undefined;
      const list = ids.flatMap<Json>((id) => all.get(id) ?? []).map((object) => {
        if (!properties) return object;
        return Object.fromEntries(Object.entries(object).filter(([name]) => name === "id" || properties.includes(name)));
      });
      return { accountId: ACCOUNT, state: this.state, list, notFound: ids.filter((id) => !all.has(id)) };
    }
    if (verb === "changes") return this.changes(type, Number(args.sinceState));
    if (verb === "set") return this.set(type, args, created);
    if (verb === "query") return this.query(type, args);
    throw new Refused("unknownMethod");
  }

  private get state(): string {
    return String(this.seq);
  }

  private changes(type: string, since: number): Json {
    if (!Number.isInteger(since) || since < this.horizon) throw new Refused("cannotCalculateChanges");
    const later = this.log.filter((entry) => entry.seq > since && entry.type === type);
    const page = later.slice(0, this.changesPerPage);
    const more = later.length > page.length;
    const lists = { created: new Set<string>(), updated: new Set<string>(), destroyed: new Set<string>() };
    for (const { id, kind } of page) {
      if (kind === "updated" && lists.created.has(id)) continue;
      if (kind === "destroyed" && lists.created.delete(id)) continue;
      if (kind === "destroyed") lists.updated.delete(id);
      lists[kind].add(id);
    }
    return {
      accountId: ACCOUNT,
      oldState: String(since),
      newState: more ? String(page.at(-1)?.seq) : this.state,
      hasMoreChanges: more,
      created: [...lists.created],
      updated: [...lists.updated],
      destroyed: [...lists.destroyed],
    };
  }

  private set(type: string, args: Json, creations: Record<string, string>): Json {
    if (args.ifInState !== undefined && args.ifInState !== this.state) throw new Refused("stateMismatch");
    const all = this.of(type);
    const oldState = this.state;
    const out = { created: {} as Json, updated: {} as Json, destroyed: [] as string[] };
    const not = { notCreated: {} as Json, notUpdated: {} as Json, notDestroyed: {} as Json };
    const real = (id: string) => (id.startsWith("#") ? (creations[id.slice(1)] ?? id) : id);
    for (const [creation, object] of Object.entries((args.create as Record<string, Json> | undefined) ?? {})) {
      const error = this.wrong(type, object);
      if (error) not.notCreated[creation] = error;
      else {
        const id = `n${this.seq}`;
        creations[creation] = id;
        all.set(id, this.whole(type, { ...object, id }));
        this.note(type, id, "created");
        out.created[creation] = Object.fromEntries(
          Object.entries(all.get(id) ?? {}).filter(([name]) => !(name in object)),
        );
      }
    }
    for (const [given, patch] of Object.entries((args.update as Record<string, Json> | undefined) ?? {})) {
      const id = real(given);
      const object = all.get(id);
      const changed = object && patched(object, patch);
      const error = changed ? this.wrong(type, changed) : { type: object ? "invalidPatch" : "notFound" };
      if (error || !changed) not.notUpdated[given] = error;
      else {
        all.set(id, this.whole(type, changed));
        this.note(type, id, "updated");
        out.updated[given] = null;
      }
    }
    for (const id of (args.destroy as string[] | undefined) ?? []) {
      const tasks = type === "TaskList" ? this.tasksOf(id) : [];
      if (!all.has(id)) not.notDestroyed[id] = { type: "notFound" };
      else if (tasks.length > 0 && !args.onDestroyRemoveTasks) not.notDestroyed[id] = { type: "taskListHasTask" };
      else {
        for (const task of tasks) {
          this.of("Task").delete(task);
          this.note("Task", task, "destroyed");
        }
        all.delete(id);
        this.note(type, id, "destroyed");
        out.destroyed.push(id);
      }
    }
    return { accountId: ACCOUNT, oldState, newState: this.state, ...out, ...not };
  }

  private tasksOf(list: string): string[] {
    return this.all("Task").flatMap((task) => (list in (task.taskListIds as Json) ? [String(task.id)] : []));
  }

  /** What kernoid refuses in a list or task (KPR 0004, 11 to 14). */
  private wrong(type: string, object: Json): Json | undefined {
    const invalid = (...properties: string[]) => ({ type: "invalidProperties", properties });
    if (type === "TaskList") {
      if (typeof object.name !== "string" || !object.name) return invalid("name");
      const shares = Object.values((object.shareWith as Record<string, Json> | null | undefined) ?? {});
      return shares.every(isLevel) ? undefined : invalid("shareWith");
    }
    if (type !== "Task") return undefined;
    for (const name of ["title", "description"]) {
      if (object[name] !== undefined && typeof object[name] !== "string") return invalid(name);
    }
    const lists = Object.keys((object.taskListIds as Json | undefined) ?? {});
    if (lists.length !== 1 || !this.of("TaskList").has(lists[0] ?? "")) return invalid("taskListIds");
    if (object.timeZone && !object.start && !object.due) return invalid("timeZone");
    const percent = object.percentComplete;
    if (percent !== undefined && !(Number.isInteger(percent) && Number(percent) >= 0 && Number(percent) <= 100)) {
      return invalid("percentComplete");
    }
    return undefined;
  }

  private query(type: string, args: Json): Json {
    let found = this.all(type);
    if (type === "Task") {
      const sort = (args.sort as Json[] | null | undefined) ?? [];
      const meets = taskFilter((args.filter as Json | null | undefined) ?? {});
      if (sort.some(({ property }) => !TASK_SORTS.includes(String(property)))) throw new Refused("unsupportedSort");
      found = found.filter(meets).sort((a, b) => {
        for (const { property, isAscending } of sort) {
          const [x, y] = [sortKey(a, String(property)), sortKey(b, String(property))];
          // What has none comes last either way.
          if (x === undefined || y === undefined) {
            if (x !== y) return x === undefined ? 1 : -1;
          } else if (x !== y) return x < y === (isAscending !== false) ? -1 : 1;
        }
        return 0;
      });
    }
    const ids = found.map((object) => String(object.id));
    const position = Number(args.position ?? 0);
    const limit = Math.min(Number(args.limit ?? Infinity), this.idsPerPage);
    const page = ids.slice(position, position + limit);
    const cut = limit === this.idsPerPage && position + page.length < ids.length;
    return {
      accountId: ACCOUNT,
      queryState: this.state,
      canCalculateChanges: false,
      position,
      ids: page,
      total: ids.length,
      ...(cut ? { limit } : {}),
    };
  }

  private async upload(init: RequestInit, headers: Headers): Promise<Response> {
    const type = headers.get("content-type") ?? "";
    const blob = new Blob([await new Response(init.body).arrayBuffer()], { type });
    const blobId = `b${this.blobs.size + 1}`;
    this.blobs.set(blobId, blob);
    return Response.json({ accountId: ACCOUNT, blobId, type, size: blob.size }, { status: 201 });
  }

  private eventSource(signal: AbortSignal | undefined): Response {
    const encoder = new TextEncoder();
    const body = new ReadableStream<Uint8Array>({
      start: (controller) => {
        const stream = {
          send: (text: string) => controller.enqueue(encoder.encode(text)),
          end: () => {
            if (this.streams.delete(stream)) controller.close();
          },
        };
        this.streams.add(stream);
        stream.send(this.change());
        signal?.addEventListener("abort", () => {
          if (this.streams.delete(stream)) controller.error(signal.reason);
        });
      },
    });
    return new Response(body, { headers: { "content-type": "text/event-stream" } });
  }

  private change(): string {
    const states = Object.fromEntries([...this.types.keys()].map((type) => [type, this.stateOf(type)]));
    return `event: state\ndata: ${JSON.stringify({ "@type": "StateChange", changed: { [ACCOUNT]: states } })}\n\n`;
  }

  private stateOf(type: string): string {
    return String(this.log.filter((entry) => entry.type === type).at(-1)?.seq ?? 1);
  }

  private push(): void {
    this.send(this.change());
  }
}

class Refused extends Error {
  constructor(
    type: string,
    readonly details: Json = {},
  ) {
    super(type);
  }
}

function problem(status: number, title: string, more: Json = {}): Response {
  return Response.json({ type: "about:blank", title, status, ...more }, { status });
}

/** The arguments with their result references resolved (RFC 8620, 3.7). */
function resolved(args: Json, responses: [string, Json, string][]): Json {
  return Object.fromEntries(
    Object.entries(args).map(([name, value]) => {
      if (!name.startsWith("#")) return [name, value];
      const { resultOf, name: method, path } = value as { resultOf: string; name: string; path: string };
      const answer = responses.find(([given, , id]) => id === resultOf && given === method);
      if (!answer) throw new Refused("invalidResultReference");
      return [name.slice(1), pointed(answer[1], path.split("/").slice(1))];
    }),
  );
}

function pointed(value: unknown, path: string[]): unknown {
  const [part, ...rest] = path;
  if (part === undefined) return value;
  if (part === "*" && Array.isArray(value)) return value.flatMap((one) => pointed(one, rest));
  if (typeof value !== "object" || value === null || !(part in value)) throw new Refused("invalidResultReference");
  return pointed((value as Json)[part], rest);
}

/** The object with the patch applied; undefined if a path goes through something that is not there (RFC 8620, 5.3). */
function patched(object: Json, patch: Json): Json | undefined {
  const out = structuredClone(object);
  for (const [path, value] of Object.entries(patch)) {
    const parts = path.split("/").map((part) => part.replaceAll("~1", "/").replaceAll("~0", "~"));
    const last = parts.pop() ?? "";
    let at = out;
    for (const part of parts) {
      if (typeof at[part] !== "object" || at[part] === null) return undefined;
      at = at[part] as Json;
    }
    if (value === null) delete at[last];
    else at[last] = value;
  }
  return out;
}
