// SPDX-License-Identifier: MIT
// Keeping a copy up to date (RFC 8620, 5.2): what changed since a state – over as many pages as the server makes of it –
// and, where the server cannot say, everything anew.

import type { CallOptions, JmapClient } from "./client.js";
import { MethodError } from "./errors.js";
import type { ArgsOf, FilterOf, MethodName, ObjectOf, TypeName, TypesWith } from "./methods.js";
import type { ChangesResult, FilterOperator, GetResult, Id, QueryResult, State } from "./types.js";

/** What changed in a type between two states. An id is in one of the lists only. */
export interface Changes {
  created: Id[];
  updated: Id[];
  destroyed: Id[];
  newState: State;
}

export async function changesSince(
  client: JmapClient,
  type: TypesWith<"changes">,
  accountId: Id,
  since: State,
  options: CallOptions = {},
): Promise<Changes | undefined> {
  const created = new Set<Id>();
  const updated = new Set<Id>();
  const destroyed = new Set<Id>();
  let state = since;
  for (;;) {
    let page: ChangesResult;
    try {
      page = await call<ChangesResult>(client, `${type}/changes`, { accountId, sinceState: state }, options);
    } catch (error) {
      if (error instanceof MethodError && error.type === "cannotCalculateChanges") return undefined;
      throw error;
    }
    for (const id of page.created) {
      destroyed.delete(id);
      created.add(id);
    }
    for (const id of page.updated) if (!created.has(id)) updated.add(id);
    for (const id of page.destroyed) {
      updated.delete(id);
      // Created and destroyed since: nobody here has heard of it. Said all the same – it does no harm.
      created.delete(id);
      destroyed.add(id);
    }
    if (!page.hasMoreChanges) {
      return { created: [...created], updated: [...updated], destroyed: [...destroyed], newState: page.newState };
    }
    // A server that has more but does not move on would keep us here forever.
    if (page.newState === state) return undefined;
    state = page.newState;
  }
}

export interface SyncedOptions<T extends TypeName> {
  /** Only these properties of the objects (and `id`). */
  properties?: readonly (keyof ObjectOf<T> & string)[];
  /** More arguments for `/get`, e.g. an email's `fetchTextBodyValues`. */
  getArgs?: Omit<ArgsOf<`${T}/get` & MethodName>, "accountId" | "ids" | "properties">;
  /**
   * Only some of the objects. `/changes` speaks of all of a type, so the server's filter – for the first load – needs
   * the same condition as a function, for every object that changes later.
   */
  only?: { filter: FilterOf<T> | FilterOperator<FilterOf<T>>; keeps: (object: ObjectOf<T>) => boolean };
}

/** What a `pull` did to the copy. */
export interface Pulled {
  /** New or changed objects. */
  changed: Id[];
  /** Objects no longer here. */
  removed: Id[];
  /** Everything was fetched anew: the first time, or because the server could not say what changed. */
  reset: boolean;
}

/** A copy as plain data, for `localStorage` or IndexedDB. */
export interface Snapshot<O> {
  state: State;
  objects: O[];
}

/** Types whose `/get` without ids stops at the server's limit, or refuses: their ids come from a query. */
const QUERIED = new Set<string>(["Email", "CalendarEvent", "ContactCard", "FileNode", "Task", "TaskNotification"]);

/** How often a first load asks again for the ids because objects came or went between two pages of them. */
const RESTARTS = 5;

/**
 * The objects of one type in one account, as they were at `state`. `pull` brings them up to date; call it on a push
 * (`JmapClient.listen`) and after changes of one's own. Calls that overlap are run one after the other.
 */
export class Synced<T extends TypesWith<"changes">> {
  /** By id, in no order. */
  readonly objects = new Map<Id, ObjectOf<T>>();
  private at: State | undefined;
  private running: Promise<unknown> | undefined;
  private queued: Promise<Pulled> | undefined;
  private readonly listeners = new Set<(pulled: Pulled) => void>();

  constructor(
    private readonly client: JmapClient,
    readonly type: T,
    readonly accountId: Id,
    private readonly options: SyncedOptions<T> = {},
  ) {}

  /** What the copy is at; undefined before the first `pull` or `restore`. */
  get state(): State | undefined {
    return this.at;
  }

  /** Is told after every `pull` that changed something. Returns what stops it. */
  onChange(listener: (pulled: Pulled) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /** Brings the copy up to date; the first time, fetches it. Fails without having changed anything. */
  pull(): Promise<Pulled> {
    // One that waits has not asked yet: it will see what this call is about, too.
    if (this.queued) return this.queued;
    const next = (this.running ?? Promise.resolve())
      .catch(() => undefined)
      .then(() => {
        this.queued = undefined;
        return this.run();
      });
    this.running = next;
    this.queued = next;
    return next;
  }

  /** The copy as data. Undefined before there is one. */
  snapshot(): Snapshot<ObjectOf<T>> | undefined {
    return this.at === undefined ? undefined : { state: this.at, objects: [...this.objects.values()] };
  }

  /** Starts from a copy kept before; the next `pull` fetches only what changed since. */
  restore(snapshot: Snapshot<ObjectOf<T>>): void {
    this.objects.clear();
    for (const object of snapshot.objects) this.objects.set(idOf(object), object);
    this.at = snapshot.state;
  }

  private async run(): Promise<Pulled> {
    const changes = this.at === undefined ? undefined : await this.client.changes(this.type, this.accountId, this.at);
    const pulled = changes ? await this.apply(changes) : await this.fetchAll();
    if (pulled.changed.length > 0 || pulled.removed.length > 0 || pulled.reset) {
      for (const listener of this.listeners) listener(pulled);
    }
    return pulled;
  }

  private async apply(changes: Changes): Promise<Pulled> {
    const wanted = [...changes.created, ...changes.updated];
    const found = new Map((await this.get(wanted)).map((object) => [idOf(object), object]));
    const pulled: Pulled = { changed: [], removed: [], reset: false };
    for (const id of [...wanted, ...changes.destroyed]) {
      const object = found.get(id);
      if (object && this.keeps(object)) {
        this.objects.set(id, object);
        pulled.changed.push(id);
      } else if (this.objects.delete(id)) pulled.removed.push(id);
    }
    this.at = changes.newState;
    return pulled;
  }

  private async fetchAll(): Promise<Pulled> {
    const { accountId, type } = this;
    // The state first: what changes while the objects are fetched comes with the changes since it.
    let list: ObjectOf<T>[];
    let state: State;
    if (QUERIED.has(type)) {
      state = (await call<GetResult<unknown>>(this.client, `${type}/get`, { accountId, ids: [] })).state;
      list = await this.get(await this.allIds());
    } else {
      const all = await call<GetResult<ObjectOf<T>>>(this.client, `${type}/get`, this.getArgs(null));
      ({ state, list } = all);
    }
    const before = new Set(this.objects.keys());
    this.objects.clear();
    for (const object of list) if (this.keeps(object)) this.objects.set(idOf(object), object);
    this.at = state;
    const removed = [...before].filter((id) => !this.objects.has(id));
    return { changed: [...this.objects.keys()], removed, reset: true };
  }

  private async allIds(): Promise<Id[]> {
    const { accountId, type, client } = this;
    const ids = new Set<Id>();
    for (let attempt = 0; ; attempt++) {
      let queryState: State | undefined;
      let position = 0;
      let moved = false;
      for (;;) {
        const args = { accountId, position, ...(this.options.only ? { filter: this.options.only.filter } : {}) };
        const page = await call<QueryResult>(client, `${type}/query`, args);
        for (const id of page.ids) ids.add(id);
        // Something came or went between two pages: ids may have slipped from the next page to the last.
        moved ||= queryState !== undefined && page.queryState !== queryState;
        queryState = page.queryState;
        position += page.ids.length;
        // Without a `limit` in the answer the server gave all there is (RFC 8620, 5.5).
        if (page.ids.length === 0 || page.limit === undefined) break;
      }
      if (!moved || attempt >= RESTARTS) return [...ids];
    }
  }

  private async get(ids: Id[]): Promise<ObjectOf<T>[]> {
    const { maxObjectsInGet } = await this.client.limits();
    const objects: ObjectOf<T>[] = [];
    for (let from = 0; from < ids.length; from += maxObjectsInGet) {
      const args = this.getArgs(ids.slice(from, from + maxObjectsInGet));
      objects.push(...(await call<GetResult<ObjectOf<T>>>(this.client, `${this.type}/get`, args)).list);
    }
    return objects;
  }

  private getArgs(ids: Id[] | null): Record<string, unknown> {
    const { properties, getArgs } = this.options;
    return { ...getArgs, accountId: this.accountId, ids, ...(properties ? { properties } : {}) };
  }

  private keeps(object: ObjectOf<T>): boolean {
    return this.options.only?.keeps(object) ?? true;
  }
}

function idOf(object: object): Id {
  return (object as { id: Id }).id;
}

/** A call whose method is put together here, so that its types cannot be. */
async function call<R>(client: JmapClient, method: string, args: object, options?: CallOptions): Promise<R> {
  return (await client.call(method as MethodName, args as never, options)) as unknown as R;
}
