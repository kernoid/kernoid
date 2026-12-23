// SPDX-License-Identifier: AGPL-3.0-or-later
// JMAP (RFC 8620) from the browser: the session of the instance's HttpOnly cookie – the same login as the account
// page – with the CSRF header kernoid asks for. Without a session the browser goes to the login, and comes back.

import type { TaskAlert } from "@kernoid/sdk";

import { JmapError, NotDestroyed, problemOf } from "./errors.js";

export const CORE = "urn:ietf:params:jmap:core";
export const MAIL = "urn:ietf:params:jmap:mail";
export const SUBMISSION = "urn:ietf:params:jmap:submission";
export const CALENDARS = "urn:ietf:params:jmap:calendars";
export const TASKS = "urn:ietf:params:jmap:tasks";
export const NOTIFICATIONS = "https://kernoid.dev/jmap/notifications";
export const CONTACTS = "urn:ietf:params:jmap:contacts";
export const FILENODE = "urn:ietf:params:jmap:filenode";
export const FILE_VERSIONS = "https://kernoid.dev/jmap/file-versions";
export const FILE_LINKS = "https://kernoid.dev/jmap/file-links";
export const PRINCIPALS = "urn:ietf:params:jmap:principals";
export const BLOB = "urn:ietf:params:jmap:blob";
export const VACATION = "urn:ietf:params:jmap:vacationresponse";

/** Files larger than this go up in pieces of this size (RFC 9404), each sent again if its connection breaks. */
export const PIECE_SIZE = 16 * 1024 * 1024;
/** How long to wait before listening again, in milliseconds: twice as long after each failure, up to a minute. */
const LISTEN_AGAIN = 2000;
const LISTEN_AGAIN_AT_MOST = 60_000;
const PIECE_TRIES = 4;

export interface JmapSession {
  apiUrl: string;
  downloadUrl: string;
  uploadUrl: string;
  eventSourceUrl: string;
  username: string;
  state: string;
  primaryAccounts: Record<string, string>;
  capabilities: Record<string, Record<string, unknown>>;
  accounts: Record<string, { name: string; isPersonal: boolean; isReadOnly: boolean; accountCapabilities: Record<string, unknown>; "kernoid:drive"?: boolean }>;
}

export type Invocation = [string, Record<string, unknown>, string];

export { JmapError };

const HEADERS = { "content-type": "application/json", accept: "application/json", "kernoid-csrf": "1" };

function toLogin(): never {
  const here = window.location.pathname + window.location.search + window.location.hash;
  window.location.assign(`/login/account?next=${encodeURIComponent(here)}`);
  throw new JmapError("unauthenticated");
}

/** The `detail` of a problem (RFC 9457) answered – e.g. why an upload was refused. */
export async function fetchSession(): Promise<JmapSession> {
  const response = await fetch("/jmap/session", { headers: HEADERS, credentials: "same-origin" });
  if (response.status === 401) toLogin();
  if (!response.ok) throw problemOf(response.status, await response.text());
  return (await response.json()) as JmapSession;
}

export class Jmap {
  constructor(readonly session: JmapSession) {}

  /** The account's own id for a capability. */
  account(capability: string): string {
    const id = this.session.primaryAccounts[capability];
    if (!id) throw new JmapError("accountNotFound", capability);
    return id;
  }

  /** Runs method calls; returns the responses by call id, and throws the first method error. */
  async request(using: string[], calls: Invocation[]): Promise<Map<string, Record<string, unknown>[]>> {
    const response = await fetch(new URL(this.session.apiUrl).pathname, {
      method: "POST",
      headers: HEADERS,
      credentials: "same-origin",
      body: JSON.stringify({ using: [CORE, ...using], methodCalls: calls }),
    });
    if (response.status === 401) toLogin();
    if (!response.ok) throw problemOf(response.status, await response.text());
    const body = (await response.json()) as { methodResponses: [string, Record<string, unknown>, string][] };
    const out = new Map<string, Record<string, unknown>[]>();
    for (const [name, result, id] of body.methodResponses) {
      if (name === "error") throw new JmapError(String(result.type), result.description as string | undefined);
      const list = out.get(id) ?? [];
      list.push(result);
      out.set(id, list);
    }
    return out;
  }

  /** Every object of `type` that `query` finds, as `get` asks for them, however many there are: page by page, as the
   * server refuses a `*\/get` of more than it answers at once. */
  async find<T>(using: string[], type: string, accountId: string, query: Record<string, unknown>, get: Record<string, unknown> = {}): Promise<T[]> {
    const core = this.session.capabilities?.[CORE] as { maxObjectsInGet?: number } | undefined;
    const limit = core?.maxObjectsInGet ?? 500;
    const found: T[] = [];
    for (let position = 0; ; ) {
      const responses = await this.request(using, [
        [`${type}/query`, { accountId, ...query, position, limit }, "q"],
        [`${type}/get`, { accountId, ...get, "#ids": { resultOf: "q", name: `${type}/query`, path: "/ids" } }, "g"],
      ]);
      found.push(...((responses.get("g")?.[0] as { list: T[] } | undefined)?.list ?? []));
      // A server may give fewer than asked for, and says so (RFC 8620, 5.5).
      const answer = responses.get("q")?.[0] as { ids: string[]; limit?: number };
      if (answer.ids.length === 0 || answer.ids.length < (answer.limit ?? limit)) return found;
      position += answer.ids.length;
    }
  }

  /** One method call; its (first) response. */
  async call<T = Record<string, unknown>>(using: string[], name: string, args: Record<string, unknown>): Promise<T> {
    const responses = await this.request(using, [[name, args, "0"]]);
    return responses.get("0")?.[0] as T;
  }

  /** Destroys what it can of `ids`, however many; what is still there then – kept by a hold, say – is thrown at the end. */
  async destroy(using: string[], type: string, accountId: string, ids: string[], extra: Record<string, unknown> = {}): Promise<void> {
    const refused: [string, { type: string; description?: string }][] = [];
    for (let start = 0; start < ids.length; start += 500) {
      const args = { accountId, destroy: ids.slice(start, start + 500), ...extra };
      const result = await this.call<{ notDestroyed?: Record<string, { type: string; description?: string }> | null }>(using, `${type}/set`, args);
      refused.push(...Object.entries(result.notDestroyed ?? {}));
    }
    // Gone already is as good as destroyed, if it was one of several.
    const left = ids.length > 1 ? refused.filter(([, why]) => why.type !== "notFound") : refused;
    if (left[0]) throw new NotDestroyed(left[0][1].type, left[0][1].description, left.map(([id]) => id));
  }

  /** Moves objects into another account: copied there, then destroyed here. What cannot be destroyed – a hold keeps it, say –
   * stays here alone: its copy goes again, and the refusal is thrown. `create` names each by its `id`. */
  async moveOver(using: string[], type: string, from: string, to: string, create: Record<string, { id: string } & Record<string, unknown>>, extra: Record<string, unknown> = {}): Promise<void> {
    const responses = await this.request(using, [[`${type}/copy`, { fromAccountId: from, accountId: to, create, onSuccessDestroyOriginal: true, ...extra }, "0"]]);
    const [copied, removed] = (responses.get("0") ?? []) as [
      { created?: Record<string, { id: string }> | null; notCreated?: Record<string, { type: string; description?: string }> | null },
      { notDestroyed?: Record<string, { type: string; description?: string }> | null } | undefined,
    ];
    const refused = Object.values(copied.notCreated ?? {})[0];
    if (refused) throw new JmapError(refused.type, refused.description);
    const kept = Object.entries(removed?.notDestroyed ?? {});
    if (!kept[0]) return;
    const copies = Object.entries(create).flatMap(([key, { id }]) => (kept.some(([left]) => left === id) ? (copied.created?.[key]?.id ?? []) : []));
    await this.destroy(using, type, to, copies, type === "FileNode" ? { onDestroyRemoveChildren: true } : {}).catch(() => undefined);
    throw new NotDestroyed(kept[0][1].type, kept[0][1].description, kept.map(([id]) => id));
  }

  /** Copies blobs into another account (`Blob/copy`, RFC 8620, 6.3), where they are uploads; the new id of each. */
  async copyBlobs(from: string, to: string, blobIds: string[]): Promise<Record<string, string>> {
    const { copied, notCopied } = await this.call<{ copied: Record<string, string> | null; notCopied: Record<string, { type: string; description?: string }> | null }>(
      [CORE], "Blob/copy", { fromAccountId: from, accountId: to, blobIds });
    const refused = Object.values(notCopied ?? {})[0];
    // Gone, or no longer ours to read: said of what is attached, not of the object that has it.
    if (refused) throw new JmapError(refused.type === "notFound" ? "blobNotFound" : refused.type, refused.description);
    return copied ?? {};
  }

  /** `*\/set` with one change; throws the SetError if it was refused. */
  async set(using: string[], type: string, accountId: string, change: { create?: Record<string, unknown>; update?: Record<string, unknown>; destroy?: string[] }, extra: Record<string, unknown> = {}): Promise<Record<string, unknown>> {
    const result = await this.call<Record<string, Record<string, { type: string; description?: string }> | undefined>>(using, `${type}/set`, {
      accountId,
      ...change,
      ...extra,
    });
    for (const key of ["notCreated", "notUpdated", "notDestroyed"]) {
      const failed = result[key];
      const first = failed ? Object.values(failed)[0] : undefined;
      if (first) throw new JmapError(first.type, first.description);
    }
    return result as unknown as Record<string, unknown>;
  }

  /** Where a blob is downloaded (RFC 8620, 6.2), on this page's origin. */
  downloadPath(accountId: string, blobId: string, name: string, type: string): string {
    const url = new URL(
      this.session.downloadUrl
        .replace("{accountId}", encodeURIComponent(accountId))
        .replace("{blobId}", encodeURIComponent(blobId))
        .replace("{name}", encodeURIComponent(name))
        .replace("{type}", encodeURIComponent(type)),
    );
    return url.pathname + url.search;
  }

  /** Uploads a file (RFC 8620, 6.1); its blob id. */
  async upload(accountId: string, file: Blob): Promise<{ blobId: string; type: string; size: number }> {
    const url = new URL(this.session.uploadUrl.replace("{accountId}", encodeURIComponent(accountId)));
    const response = await fetch(url.pathname, {
      method: "POST",
      headers: { "content-type": file.type || "application/octet-stream", "kernoid-csrf": "1" },
      credentials: "same-origin",
      body: file,
    });
    if (response.status === 401) toLogin();
    if (!response.ok) throw problemOf(response.status, await response.text());
    return (await response.json()) as { blobId: string; type: string; size: number };
  }

  /** Uploads a file of any size, telling how far it got; its blob id. A large file goes up in pieces where the server
   * joins blobs (`Blob/upload`): a piece whose connection breaks is sent again, not the whole file. */
  async uploadInPieces(accountId: string, file: Blob, progress: (sent: number, total: number) => void): Promise<{ blobId: string; size: number }> {
    if (file.size <= PIECE_SIZE || !(BLOB in (this.session.capabilities ?? {}))) return this.uploadWithProgress(accountId, file, progress);
    // Too large for the server: say so before sending anything.
    const largest = Number(this.session.accounts[accountId]?.accountCapabilities[BLOB] && (this.session.accounts[accountId].accountCapabilities[BLOB] as { maxSizeBlobSet?: number }).maxSizeBlobSet);
    if (largest && file.size > largest) throw new JmapError("tooLarge", `larger than ${largest} bytes`);
    const pieces: string[] = [];
    for (let start = 0; start < file.size; start += PIECE_SIZE) {
      const piece = file.slice(start, Math.min(start + PIECE_SIZE, file.size), "application/octet-stream");
      for (let attempt = 1; ; attempt++) {
        try {
          const { blobId } = await this.uploadWithProgress(accountId, piece, (sent) => progress(start + sent, file.size));
          pieces.push(blobId);
          break;
        } catch (failure) {
          if (attempt >= PIECE_TRIES) throw failure;
          await new Promise((resume) => setTimeout(resume, 1000 * 2 ** attempt));
        }
      }
    }
    const result = await this.call<{ created?: Record<string, { id: string; size: number }> }>([BLOB], "Blob/upload", {
      accountId,
      create: { whole: { type: file.type || "application/octet-stream", data: pieces.map((blobId) => ({ blobId })) } },
    });
    const whole = result.created?.whole;
    const refused = (result as { notCreated?: Record<string, { description?: string }> }).notCreated?.whole;
    if (!whole) throw new JmapError("uploadFailed", refused?.description ?? "the pieces could not be joined");
    return { blobId: whole.id, size: whole.size };
  }

  /** Uploads a blob in one request, telling how far it got; its blob id. */
  uploadWithProgress(accountId: string, file: Blob, progress: (sent: number, total: number) => void): Promise<{ blobId: string; size: number }> {
    const url = new URL(this.session.uploadUrl.replace("{accountId}", encodeURIComponent(accountId)));
    return new Promise((resolve, reject) => {
      const request = new XMLHttpRequest();
      request.open("POST", url.pathname);
      request.withCredentials = true;
      request.setRequestHeader("content-type", file.type || "application/octet-stream");
      request.setRequestHeader("kernoid-csrf", "1");
      request.upload.onprogress = (event) => progress(event.loaded, event.total || file.size);
      request.onload = () => {
        if (request.status === 401) toLogin();
        if (request.status < 200 || request.status >= 300) reject(problemOf(request.status, request.responseText));
        else resolve(JSON.parse(request.responseText) as { blobId: string; size: number });
      };
      request.onerror = () => reject(new JmapError("uploadFailed"));
      request.send(file);
    });
  }

  /** Hears of changes (RFC 8620, 7.3): `changed` is called with the types whose state moved, `alert` with each alert of
   * a task that is due (KPR 0004, 15), and `again` once it hears again after a break: of what changed meanwhile it is not
   * told. A browser connects again by itself where the network failed, but not where the server answered with an error –
   * while it starts anew, say. */
  listen(changed: (types: string[]) => void, alert?: (alert: TaskAlert) => void, again?: () => void): () => void {
    const url = new URL(this.session.eventSourceUrl.replace("{types}", "*").replace("{closeafter}", "no").replace("{ping}", "60"));
    let source: EventSource;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let wait = LISTEN_AGAIN;
    let broken = false;
    const connect = (): void => {
      source = new EventSource(url.pathname + url.search, { withCredentials: true });
      source.addEventListener("open", () => {
        wait = LISTEN_AGAIN;
        if (broken) again?.();
        broken = false;
      });
      source.addEventListener("error", () => {
        broken = true;
        if (source.readyState !== EventSource.CLOSED) return;
        // Not all pages at the same moment.
        timer = setTimeout(connect, wait * (0.5 + Math.random() / 2));
        wait = Math.min(wait * 2, LISTEN_AGAIN_AT_MOST);
      });
      source.addEventListener("state", (event) => {
        try {
          const data = JSON.parse((event as MessageEvent<string>).data) as { changed?: Record<string, Record<string, string>> };
          const types = new Set<string>();
          for (const account of Object.values(data.changed ?? {})) for (const type of Object.keys(account)) types.add(type);
          changed([...types]);
        } catch {
          // A ping or something unreadable: nothing changed.
        }
      });
      source.addEventListener("taskAlert", (event) => {
        try {
          alert?.(JSON.parse((event as MessageEvent<string>).data) as TaskAlert);
        } catch {
          // Unreadable: nothing to remind of.
        }
      });
    };
    connect();
    return () => {
      clearTimeout(timer);
      source.close();
    };
  }
}
