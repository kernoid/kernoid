// SPDX-License-Identifier: MIT
// Hearing of changes (RFC 8620, 7.3): the server's event stream, read with `fetch` – a browser's `EventSource` cannot
// send the `Authorization` header an app of another origin logs in with. Broken connections are made again, each time
// after a longer wait; the server then says the current states first, so that nothing is missed.

import { LoginRequiredError } from "../auth.js";
import { KernoidError } from "../errors.js";
import type { JmapClient } from "./client.js";
import type { TaskAlert } from "./tasks.js";
import type { Id, State } from "./types.js";

/** Per account the types that changed, with their new states. */
export type StateChange = Record<Id, Record<string, State>>;

/** `connecting`, `open`; `waiting` to connect again after `error`; `closed` for good. */
export type ListenerStatus = "connecting" | "open" | "waiting" | "closed";

export interface ListenOptions {
  /** Only these types, e.g. `["Task", "TaskList"]`; absent: all. */
  types?: readonly string[];
  /** Something changed: also after a break, for what changed meanwhile. The first connection reports every state. */
  onChange: (changed: StateChange) => void;
  /** An alert of a task is due (KPR 0004, 15), in a list one subscribes to. With `types`, too. */
  onAlert?: (alert: TaskAlert) => void;
  onStatus?: (status: ListenerStatus, error?: unknown) => void;
  /** Closes the listener. */
  signal?: AbortSignal;
}

/** The server is asked for a ping this often (seconds). One that stays away means the connection is dead. */
const PING = 60;
const FIRST_WAIT = 1_000;
const LONGEST_WAIT = 60_000;

/** An event of an event stream. */
export interface StreamEvent {
  event: string;
  data: string;
}

/** Reads the event stream format (WHATWG HTML, 9.2.6), piece by piece as it arrives. */
export class EventStreamParser {
  private rest = "";
  private event = "";
  private data: string[] = [];
  private started = false;
  /** The last id the server gave. */
  lastEventId = "";
  /** How long the server wants to be left alone after a break, in milliseconds. */
  retry: number | undefined;

  push(text: string): StreamEvent[] {
    const events: StreamEvent[] = [];
    let buffer = this.rest + text;
    if (!this.started && buffer.length > 0) {
      this.started = true;
      if (buffer.startsWith("\ufeff")) buffer = buffer.slice(1);
    }
    for (;;) {
      const end = buffer.search(/[\r\n]/);
      // A CR at the very end may be half of a CRLF.
      if (end < 0 || (buffer[end] === "\r" && end === buffer.length - 1)) break;
      const line = buffer.slice(0, end);
      buffer = buffer.slice(end + (buffer[end] === "\r" && buffer[end + 1] === "\n" ? 2 : 1));
      if (line !== "") this.field(line);
      else {
        if (this.data.length > 0) events.push({ event: this.event || "message", data: this.data.join("\n") });
        this.event = "";
        this.data = [];
      }
    }
    this.rest = buffer;
    return events;
  }

  private field(line: string): void {
    const colon = line.indexOf(":");
    if (colon === 0) return;
    const name = colon < 0 ? line : line.slice(0, colon);
    const value = colon < 0 ? "" : line.slice(colon + (line[colon + 1] === " " ? 2 : 1));
    if (name === "event") this.event = value;
    else if (name === "data") this.data.push(value);
    else if (name === "id" && !value.includes("\0")) this.lastEventId = value;
    else if (name === "retry" && /^\d+$/.test(value)) this.retry = Number(value);
  }
}

/** Made by `JmapClient.listen`; runs until `close`, or until the login is gone. */
export class Listener {
  private readonly closed = new AbortController();
  private readonly known = new Map<string, State>();
  private lastEventId = "";
  private retry: number | undefined;
  private failures = 0;
  private wake: (() => void) | undefined;

  constructor(
    private readonly client: JmapClient,
    private readonly options: ListenOptions,
  ) {
    const { signal } = options;
    if (signal?.aborted) this.closed.abort();
    else signal?.addEventListener("abort", () => this.close(), { signal: this.closed.signal });
    // Back in the network: no need to sit out the wait.
    if (typeof addEventListener === "function") {
      addEventListener("online", () => this.wake?.(), { signal: this.closed.signal });
    }
    void this.run();
  }

  close(): void {
    this.closed.abort();
    this.wake?.();
  }

  private async run(): Promise<void> {
    let reason: unknown;
    while (!this.closed.signal.aborted) {
      this.options.onStatus?.("connecting");
      let error: unknown;
      try {
        await this.connect();
      } catch (caught) {
        error = caught;
      }
      if (this.closed.signal.aborted) break;
      if (error instanceof LoginRequiredError || (error instanceof KernoidError && error.status === 401)) {
        reason = error;
        break;
      }
      this.options.onStatus?.("waiting", error);
      await this.wait(error);
    }
    this.closed.abort();
    this.options.onStatus?.("closed", reason);
  }

  /** One connection, from the request to its end. */
  private async connect(): Promise<void> {
    const connection = new AbortController();
    const end = () => connection.abort();
    this.closed.signal.addEventListener("abort", end, { signal: connection.signal });
    let watch: ReturnType<typeof setTimeout> | undefined;
    let interval = PING;
    const heard = () => {
      clearTimeout(watch);
      watch = setTimeout(() => connection.abort(new Error("the server fell silent")), interval * 2_500);
    };
    try {
      heard();
      const types = asked(this.options.types, this.options.onAlert !== undefined);
      const response = await this.client.eventSource(types, PING, this.lastEventId, connection.signal);
      if (!response.body) throw new Error("the event stream has no body");
      this.options.onStatus?.("open");
      const parser = new EventStreamParser();
      const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
      for (;;) {
        const { value, done } = await reader.read();
        if (done) return;
        for (const event of parser.push(value)) {
          // Not on connecting: a server that accepts and hangs up at once is to be left alone for longer, too.
          this.failures = 0;
          if (event.event === "ping") interval = pingInterval(event.data) ?? interval;
          else this.deliver(event);
        }
        this.lastEventId = parser.lastEventId || this.lastEventId;
        this.retry = parser.retry ?? this.retry;
        heard();
      }
    } finally {
      clearTimeout(watch);
      connection.abort();
    }
  }

  private deliver(event: StreamEvent): void {
    const data = parsed(event.data);
    if (event.event === "taskAlert") {
      if (data) this.options.onAlert?.(data as unknown as TaskAlert);
      return;
    }
    if (event.event !== "state" || typeof data?.changed !== "object" || data.changed === null) return;
    const changed: StateChange = {};
    for (const [account, states] of Object.entries(data.changed as StateChange)) {
      for (const [type, state] of Object.entries(states)) {
        if (this.options.types && !this.options.types.includes(type)) continue;
        const key = `${account} ${type}`;
        if (this.known.get(key) === state) continue;
        this.known.set(key, state);
        changed[account] = { ...changed[account], [type]: state };
      }
    }
    if (Object.keys(changed).length > 0) this.options.onChange(changed);
  }

  private async wait(error: unknown): Promise<void> {
    const asked = error instanceof KernoidError ? (error.retryAfter ?? 0) * 1_000 : 0;
    const base = Math.min(LONGEST_WAIT, (this.retry ?? FIRST_WAIT) * 2 ** Math.min(this.failures, 16));
    this.failures++;
    // Spread out, so that a restarted server is not met by everyone at once.
    const time = Math.max(asked, base * (0.5 + Math.random() / 2));
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, time);
      this.wake = () => {
        clearTimeout(timer);
        resolve();
      };
    });
    this.wake = undefined;
  }
}

function parsed(text: string): Record<string, unknown> | undefined {
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === "object" && value !== null ? (value as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function pingInterval(data: string): number | undefined {
  const interval = parsed(data)?.interval;
  return typeof interval === "number" && interval > 0 ? interval : undefined;
}

/** The types for the event stream: alerts of tasks are one, asked for by whoever has something to do with them. */
function asked(types: readonly string[] | undefined, withAlerts: boolean): string {
  if (!types?.length) return "*";
  return [...new Set(withAlerts ? [...types, "TaskAlert"] : types)].join(",");
}
