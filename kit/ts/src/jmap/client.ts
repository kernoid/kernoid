// SPDX-License-Identifier: MIT
// The JMAP client (RFC 8620): the session, requests of one or more method calls, single objects, uploads and downloads.
// It keeps to the limits the session announces, and sends the login only to the server it was made for.

import type { Authorization } from "../auth.js";
import { KernoidError, problemOf } from "../errors.js";
import { LimitError, MethodError, SetError } from "./errors.js";
import {
  type ArgsOf,
  capabilitiesOf,
  type CreateOf,
  type GetOptionsOf,
  type GetResultOf,
  type MethodName,
  type ObjectOf,
  type PropertyOf,
  type QueryOptionsOf,
  type ResultOf,
  type TypesWith,
} from "./methods.js";
import { type ListenOptions, Listener } from "./push.js";
import { type Changes, changesSince, Synced, type SyncedOptions } from "./sync.js";
import {
  CORE,
  type CoreCapability,
  type Id,
  type JmapSession,
  type Patch,
  type QueryResult,
  ResultReference,
  type SetResult,
  type State,
  type WithReferences,
} from "./types.js";

export interface JmapClientOptions {
  /** Where kernoid is reached: the instance's origin, `https://kernoid.example.org`. */
  server: string;
  auth: Authorization;
  /** Defaults to the global `fetch`. */
  fetch?: typeof fetch;
  /** Send the login over plain HTTP to another host than this machine. Never outside tests. */
  allowInsecure?: boolean;
}

export interface CallOptions {
  signal?: AbortSignal;
}

export interface BatchOptions extends CallOptions {
  /** Capabilities the request uses beyond those of its methods. */
  using?: string[];
}

export interface TransferOptions extends CallOptions {
  /** Told as bytes go: how many, and of how many if that is known. */
  onProgress?: (done: number, total: number | undefined) => void;
}

export interface Uploaded {
  accountId: Id;
  /** Names the data in calls; kernoid keeps unused uploads for a day. */
  blobId: Id;
  type: string;
  size: number;
}

/** One method call of a `Batch`. */
export class Call<R> {
  private outcome: { result: R } | { error: Error } | undefined;

  constructor(
    readonly method: string,
    readonly id: string,
  ) {}

  /** The result. Throws a `MethodError` if the server refused the call, and an error if it was not sent yet. */
  get result(): R {
    if (!this.outcome) throw new Error(`${this.method} was not sent yet`);
    if ("error" in this.outcome) throw this.outcome.error;
    return this.outcome.result;
  }

  /** Why the call failed, if it did. */
  get error(): Error | undefined {
    return this.outcome && "error" in this.outcome ? this.outcome.error : undefined;
  }

  /** A part of this call's result as an argument of a later one in the same batch: `query.ref("/ids")`. */
  ref(path: string): ResultReference {
    return new ResultReference(this.id, this.method, path);
  }

  /** @internal */
  settle(outcome: { result: R } | { error: Error }): void {
    this.outcome = outcome;
  }
}

/** Method calls sent in one request and run one after the other. */
export class Batch {
  private readonly calls: { call: Call<unknown>; args: Record<string, unknown> }[] = [];
  private sent = false;

  constructor(
    private readonly client: JmapClient,
    private readonly options: BatchOptions = {},
  ) {}

  /** Adds a call; its `result` is there once `send` has returned. */
  call<M extends MethodName, const P extends PropertyOf<M> = PropertyOf<M>>(
    method: M,
    args: WithReferences<ArgsOf<M>> & { properties?: readonly P[] | ResultReference },
  ): Call<ResultOf<M, P>> {
    if (this.sent) throw new Error("this batch was sent already");
    const call = new Call<ResultOf<M, P>>(method, `c${this.calls.length}`);
    this.calls.push({ call: call as Call<unknown>, args: args as Record<string, unknown> });
    return call;
  }

  /** Adds a `/get`; `ids` may be a reference to an earlier call's: `{ ids: found.ref("/ids") }`. */
  get<T extends TypesWith<"get">, const P extends PropertyOf<`${T}/get`> = PropertyOf<`${T}/get`>>(
    type: T,
    accountId: Id,
    args?: WithReferences<GetOptionsOf<T>> & { properties?: readonly P[] | ResultReference },
  ): Call<GetResultOf<T, P>> {
    return this.call(`${type}/get` as MethodName, { ...args, accountId } as never) as unknown as Call<GetResultOf<T, P>>;
  }

  /** Adds a `/query`. */
  query<T extends TypesWith<"query">>(
    type: T,
    accountId: Id,
    args?: WithReferences<QueryOptionsOf<T>>,
  ): Call<QueryResult> {
    return this.call(`${type}/query` as MethodName, { ...args, accountId } as never) as unknown as Call<QueryResult>;
  }

  /**
   * Sends the calls. Fails if the request as a whole does – a `KernoidError`, or a `LimitError` before it is sent; a
   * call the server refused throws when its `result` is read.
   */
  async send(): Promise<void> {
    if (this.sent) throw new Error("this batch was sent already");
    this.sent = true;
    if (this.calls.length === 0) return;
    const using = new Set([CORE, ...(this.options.using ?? [])]);
    const methodCalls = this.calls.map(({ call, args }) => {
      for (const capability of capabilitiesOf(call.method)) using.add(capability);
      return [call.method, written(args), call.id];
    });
    const answers = await this.client.post({ using: [...using], methodCalls }, this.options.signal);
    for (const { call } of this.calls) {
      const own = answers.filter(([, , id]) => id === call.id);
      const answer = own.find(([name]) => name === call.method) ?? own.find(([name]) => name === "error");
      if (!answer) call.settle({ error: new MethodError(call.method, { type: "serverFail", description: "no answer" }) });
      else if (answer[0] === "error") call.settle({ error: new MethodError(call.method, answer[1]) });
      else call.settle({ result: answer[1] });
    }
  }
}

/** Arguments as they are sent: a reference `ids` becomes `#ids` (RFC 8620, 3.7). */
function written(args: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(
    Object.entries(args).map(([name, value]) =>
      value instanceof ResultReference
        ? [`#${name}`, { resultOf: value.resultOf, name: value.name, path: value.path }]
        : [name, value],
    ),
  );
}

type Answer = [name: string, result: Record<string, unknown>, id: string];

/** Lets at most `max` run at the same time; the others wait their turn. */
class Gate {
  private running = 0;
  private readonly waiting: (() => void)[] = [];

  async run<T>(max: number, work: () => Promise<T>): Promise<T> {
    while (this.running >= Math.max(1, max)) await new Promise<void>((resolve) => this.waiting.push(resolve));
    this.running++;
    try {
      return await work();
    } finally {
      this.running--;
      this.waiting.shift()?.();
    }
  }
}

function isLocal(host: string): boolean {
  return host === "localhost" || host.endsWith(".localhost") || host === "127.0.0.1" || host === "[::1]";
}

export class JmapClient {
  private readonly server: URL;
  private readonly fetcher: typeof fetch;
  private known: Promise<JmapSession> | undefined;
  private readonly requests = new Gate();
  private readonly uploads = new Gate();

  constructor(private readonly options: JmapClientOptions) {
    this.server = new URL(options.server);
    if (this.server.protocol !== "https:" && !isLocal(this.server.hostname) && !options.allowInsecure) {
      throw new Error(`${this.server.origin} is not HTTPS: the login would be readable on the way`);
    }
    this.fetcher = options.fetch ?? ((input, init) => fetch(input, init));
  }

  /**
   * The session, fetched once. `refresh` fetches it again – after a list or mailbox was shared, for example. (The
   * `sessionState` of answers is not used for it: on kernoid it moves with every change of the data.)
   */
  session(options: { refresh?: boolean } = {}): Promise<JmapSession> {
    if (!this.known || options.refresh) {
      const asked = this.json<JmapSession>(new URL("/.well-known/jmap", this.server).href);
      this.known = asked;
      asked.catch(() => {
        if (this.known === asked) this.known = undefined;
      });
    }
    return this.known;
  }

  /** The server's limits. */
  async limits(): Promise<CoreCapability> {
    return (await this.session()).capabilities[CORE];
  }

  /** The account a capability's data are in, e.g. `account(TASKS)`: the person's own. Fails if there is none. */
  async account(capability: string): Promise<Id> {
    const id = (await this.session()).primaryAccounts[capability];
    if (id === undefined) throw new Error(`this login has no account with ${capability}`);
    return id;
  }

  /** Several calls in one request. */
  batch(options?: BatchOptions): Batch {
    return new Batch(this, options);
  }

  /** One call in a request of its own. */
  async call<M extends MethodName, const P extends PropertyOf<M> = PropertyOf<M>>(
    method: M,
    args: ArgsOf<M> & { properties?: readonly P[] },
    options?: BatchOptions,
  ): Promise<ResultOf<M, P>> {
    const batch = new Batch(this, options);
    const call = batch.call<M, P>(method, args as never);
    await batch.send();
    return call.result;
  }

  /** The objects with these `ids`; without them all, where the type allows it. */
  async get<T extends TypesWith<"get">, const P extends PropertyOf<`${T}/get`> = PropertyOf<`${T}/get`>>(
    type: T,
    accountId: Id,
    args?: GetOptionsOf<T> & { properties?: readonly P[] },
    options?: BatchOptions,
  ): Promise<GetResultOf<T, P>> {
    const batch = new Batch(this, options);
    const call = batch.get<T, P>(type, accountId, args as never);
    await batch.send();
    return call.result;
  }

  /** The ids of the objects that meet the `filter`, in the order of `sort`. */
  async query<T extends TypesWith<"query">>(
    type: T,
    accountId: Id,
    args?: QueryOptionsOf<T>,
    options?: BatchOptions,
  ): Promise<QueryResult> {
    const batch = new Batch(this, options);
    const call = batch.query<T>(type, accountId, args as never);
    await batch.send();
    return call.result;
  }

  /** Creates one object and returns its id with what the server set. Throws a `SetError` if it is refused. */
  async create<T extends TypesWith<"set">>(
    type: T,
    accountId: Id,
    object: CreateOf<T>,
    options?: CallOptions,
  ): Promise<Partial<ObjectOf<T>> & { id: Id }> {
    const result = await this.set<T>(type, { accountId, create: { new: object } }, options);
    const created = result.created?.new;
    if (!created) throw refused(type, "new", result.notCreated?.new);
    return created;
  }

  /** Changes one object. Throws a `SetError` if it is refused. */
  async update<T extends TypesWith<"set">>(
    type: T,
    accountId: Id,
    id: Id,
    patch: Patch<ObjectOf<T>>,
    options?: CallOptions,
  ): Promise<void> {
    const result = await this.set<T>(type, { accountId, update: { [id]: patch } }, options);
    if (!result.updated || !(id in result.updated)) throw refused(type, id, result.notUpdated?.[id]);
  }

  /** Destroys one object. Throws a `SetError` if it is refused – `notFound` if it is gone already. */
  async destroy<T extends TypesWith<"set">>(type: T, accountId: Id, id: Id, options?: CallOptions): Promise<void> {
    const result = await this.set<T>(type, { accountId, destroy: [id] }, options);
    if (!result.destroyed?.includes(id)) throw refused(type, id, result.notDestroyed?.[id]);
  }

  private async set<T extends TypesWith<"set">>(
    type: T,
    args: Record<string, unknown>,
    options: CallOptions = {},
  ): Promise<SetResult<ObjectOf<T>>> {
    const result = await this.call(`${type}/set` as MethodName, args as never, options);
    return result as unknown as SetResult<ObjectOf<T>>;
  }

  /**
   * What changed in a type since a state, all pages of it as one – or undefined if the server cannot say
   * (`cannotCalculateChanges`): then fetch anew. `sync` does both.
   */
  changes(type: TypesWith<"changes">, accountId: Id, since: State, options?: CallOptions): Promise<Changes | undefined> {
    return changesSince(this, type, accountId, since, options);
  }

  /** The objects of a type, kept here and brought up to date by `pull`. */
  sync<T extends TypesWith<"changes">>(type: T, accountId: Id, options?: SyncedOptions<T>): Synced<T> {
    return new Synced(this, type, accountId, options);
  }

  /** Hears of changes as they happen, until closed. */
  listen(options: ListenOptions): Listener {
    return new Listener(this, options);
  }

  /** Uploads data; the `blobId` then names it in calls. */
  async upload(
    accountId: Id,
    data: Blob | ArrayBuffer | Uint8Array<ArrayBuffer> | string,
    options: TransferOptions & { type?: string } = {},
  ): Promise<Uploaded> {
    const body = data instanceof Blob ? data : new Blob([data]);
    const [session, limits] = [await this.session(), await this.limits()];
    if (body.size > limits.maxSizeUpload) throw new LimitError("maxSizeUpload", limits.maxSizeUpload, body.size);
    const url = this.own(expand(session.uploadUrl, { accountId }));
    const type = options.type ?? (body.type || "application/octet-stream");
    const { onProgress, signal } = options;
    return this.uploads.run(limits.maxConcurrentUpload, async () => {
      // `fetch` does not say how much of a body has gone; in a browser, XMLHttpRequest does.
      if (onProgress && !this.options.fetch && typeof XMLHttpRequest !== "undefined") {
        return this.authorized(async (authorization) => sendWithProgress(url, authorization, type, body, onProgress, signal));
      }
      onProgress?.(0, body.size);
      const response = await this.request(url, { method: "POST", headers: { "content-type": type }, body }, signal);
      const uploaded = (await response.json()) as Uploaded;
      onProgress?.(body.size, body.size);
      return uploaded;
    });
  }

  /** Downloads data as a `Blob`. For something large, `open` gives the response to read piece by piece. */
  async download(
    accountId: Id,
    blobId: Id,
    options: TransferOptions & { name?: string; type?: string } = {},
  ): Promise<Blob> {
    const response = await this.open(accountId, blobId, options);
    const type = options.type ?? response.headers.get("content-type") ?? "application/octet-stream";
    const { onProgress } = options;
    if (!onProgress || !response.body) return new Blob([await response.arrayBuffer()], { type });
    const length = response.headers.get("content-length");
    const total = length === null ? undefined : Number(length);
    const parts: Uint8Array<ArrayBuffer>[] = [];
    let done = 0;
    onProgress(0, total);
    const reader = response.body.getReader();
    for (;;) {
      const { value, done: end } = await reader.read();
      if (end) break;
      parts.push(value);
      done += value.byteLength;
      onProgress(done, total);
    }
    return new Blob(parts, { type });
  }

  /** The response of a download, its body not read yet; with `range`, only those bytes (`"bytes=0-1023"`). */
  async open(
    accountId: Id,
    blobId: Id,
    options: CallOptions & { name?: string; type?: string; range?: string } = {},
  ): Promise<Response> {
    const session = await this.session();
    const type = options.type ?? "application/octet-stream";
    const url = expand(session.downloadUrl, { accountId, blobId, name: options.name ?? "download", type });
    return this.request(this.own(url), options.range ? { headers: { range: options.range } } : {}, options.signal);
  }

  /** @internal The answers to a request's method calls. */
  async post(request: { using: string[]; methodCalls: unknown[] }, signal?: AbortSignal): Promise<Answer[]> {
    const [session, limits] = [await this.session(), await this.limits()];
    if (request.methodCalls.length > limits.maxCallsInRequest) {
      throw new LimitError("maxCallsInRequest", limits.maxCallsInRequest, request.methodCalls.length);
    }
    const body = new TextEncoder().encode(JSON.stringify(request));
    if (body.byteLength > limits.maxSizeRequest) {
      throw new LimitError("maxSizeRequest", limits.maxSizeRequest, body.byteLength);
    }
    return this.requests.run(limits.maxConcurrentRequests, async () => {
      const init = { method: "POST", headers: { "content-type": "application/json" }, body };
      const answer = await this.json<{ methodResponses: Answer[] }>(this.own(session.apiUrl), init, signal);
      return answer.methodResponses;
    });
  }

  /** @internal The push stream's response (RFC 8620, 7.3). */
  async eventSource(types: string, ping: number, lastEventId: string, signal: AbortSignal): Promise<Response> {
    const session = await this.session();
    const url = expand(session.eventSourceUrl, { types, closeafter: "no", ping: String(ping) });
    const headers: Record<string, string> = { accept: "text/event-stream" };
    if (lastEventId) headers["last-event-id"] = lastEventId;
    return this.request(this.own(url), { headers, cache: "no-store" }, signal);
  }

  private async json<T>(url: string, init: RequestInit = {}, signal?: AbortSignal): Promise<T> {
    const headers = { accept: "application/json", ...(init.headers as Record<string, string> | undefined) };
    return (await (await this.request(url, { ...init, headers }, signal)).json()) as T;
  }

  /** A URL the session gave: only the server the login is for gets it. */
  private own(url: string): string {
    const absolute = new URL(url, this.server);
    if (absolute.origin !== this.server.origin) {
      throw new Error(`the session names ${absolute.origin}, not ${this.server.origin}: the login is not sent there`);
    }
    return absolute.href;
  }

  private request(url: string, init: RequestInit, signal?: AbortSignal): Promise<Response> {
    return this.authorized(async (authorization) => {
      const headers = { ...(init.headers as Record<string, string> | undefined), authorization };
      let response: Response;
      try {
        response = await this.fetcher(url, { ...init, headers, credentials: "omit", ...(signal ? { signal } : {}) });
      } catch (cause) {
        if (signal?.aborted) throw cause;
        throw KernoidError.unreachable(cause);
      }
      if (!response.ok) throw problemOf(response.status, response.statusText, await response.text(), response.headers.get("retry-after"));
      return response;
    });
  }

  /** Runs a request with the login; once more if that was refused and could be renewed. */
  private async authorized<T>(send: (authorization: string) => Promise<T>): Promise<T> {
    const { auth } = this.options;
    const header = await auth.header();
    try {
      return await send(header);
    } catch (error) {
      if (!(error instanceof KernoidError && error.status === 401) || !(await auth.refused?.(header))) throw error;
      return send(await auth.header());
    }
  }
}

function refused(type: string, id: Id, details: { type: string } | undefined): SetError {
  return new SetError(`${type}/set`, id, details ?? { type: "serverFail", description: "the server did not say why" });
}

/** A URI template of the session (RFC 6570, level 1). */
function expand(template: string, values: Record<string, string>): string {
  return template.replace(/\{(\w+)\}/g, (_, name: string) => encodeURIComponent(values[name] ?? ""));
}

function sendWithProgress(
  url: string,
  authorization: string,
  type: string,
  body: Blob,
  onProgress: (done: number, total: number | undefined) => void,
  signal: AbortSignal | undefined,
): Promise<Uploaded> {
  return new Promise((resolve, reject) => {
    signal?.throwIfAborted();
    const request = new XMLHttpRequest();
    const abort = () => request.abort();
    const finish = (settle: () => void) => {
      signal?.removeEventListener("abort", abort);
      settle();
    };
    request.open("POST", url);
    request.setRequestHeader("authorization", authorization);
    request.setRequestHeader("content-type", type);
    request.upload.onprogress = (event) => onProgress(event.loaded, body.size);
    request.onload = () =>
      finish(() => {
        if (request.status >= 200 && request.status < 300) {
          try {
            resolve(JSON.parse(request.responseText) as Uploaded);
          } catch (error) {
            reject(error as Error);
          }
        } else reject(problemOf(request.status, request.statusText, request.responseText, request.getResponseHeader("retry-after")));
      });
    request.onerror = () => finish(() => reject(KernoidError.unreachable("the upload was cut off")));
    request.onabort = () => finish(() => reject((signal?.reason as Error | undefined) ?? new DOMException("aborted", "AbortError")));
    signal?.addEventListener("abort", abort);
    request.send(body);
  });
}
