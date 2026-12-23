// SPDX-License-Identifier: AGPL-3.0-or-later
// Encrypted calendars, task lists and address books in the web app (KPR 0006, 7): a collection with a key of its own, made here,
// its secret wrapped for each member's key (`CollectionKey`). Its entries are JSON objects – events, tasks and contacts as
// the app describes them – encrypted to the collection's key and signed (`SealedItem`); kernoid stores them blind.

import { type Jmap, JmapError } from "../jmap.js";
import type { Principal } from "../files/model.js";
import { base64, e2e, OPENPGP, unlockedRing } from "./e2e.svelte.js";
import { wrap } from "./hand.js";

const binary = (text: string): Uint8Array => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));

/** Unlocked collections on this page: collection id → the fingerprint of its key in the keyring. */
const unlocked = new Map<string, string>();

/** The collection's key in this page's keyring – `undefined` while the account's key is locked or nobody gave it. */
async function collectionKey(jmap: Jmap, using: string, accountId: string, collection: string): Promise<string | undefined> {
  const known = unlocked.get(collection);
  if (known) return known;
  const ring = await unlockedRing();
  if (!ring) return undefined;
  const result = await jmap.call<{ list: { sealed: string | null }[] }>([using, OPENPGP], "CollectionKey/get", { accountId, ids: [collection] });
  const sealed = result.list[0]?.sealed;
  if (!sealed) return undefined;
  try {
    const fingerprint = ring.importSecret(ring.decrypt(binary(sealed), []).data);
    unlocked.set(collection, fingerprint);
    return fingerprint;
  } catch {
    return undefined;
  }
}

/** The decrypted entries of an encrypted collection, or those of `ids`; `locked` if they cannot be read here. */
export async function sealedEntries<T>(
  jmap: Jmap,
  using: string,
  accountId: string,
  collection: string,
  ids?: string[],
): Promise<{ locked: boolean; entries: { id: string; value: T }[] }> {
  const fingerprint = await collectionKey(jmap, using, accountId, collection);
  const ring = await unlockedRing();
  if (!fingerprint || !ring) return { locked: true, entries: [] };
  const result = await jmap.call<{ list: { id: string; data: string }[] }>([using, OPENPGP], "SealedItem/get", { accountId, collectionId: collection, ...(ids && { ids }) });
  const entries: { id: string; value: T }[] = [];
  for (const item of result.list) {
    try {
      entries.push({ id: item.id, value: JSON.parse(new TextDecoder().decode(ring.decrypt(binary(item.data), []).data)) as T });
    } catch {
      // Not readable with this key.
    }
  }
  return { locked: false, entries };
}

/** How many entries an encrypted collection has, readable here or not. */
export async function sealedSize(jmap: Jmap, using: string, accountId: string, collection: string): Promise<number> {
  const args = { accountId, collectionId: collection, properties: ["id"] };
  return (await jmap.call<{ list: unknown[] }>([using, OPENPGP], "SealedItem/get", args)).list.length;
}

/** Changes an entry as it is now, and not as this page knew it – if something changed in between, again; what it is then. */
export async function changeSealed<T>(jmap: Jmap, using: string, accountId: string, collection: string, id: string, change: (value: T) => T): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    const args = { accountId, collectionId: collection, ids: [id] };
    const { state, list } = await jmap.call<{ state: string; list: { data: string }[] }>([using, OPENPGP], "SealedItem/get", args);
    const fingerprint = await collectionKey(jmap, using, accountId, collection);
    const ring = await unlockedRing();
    if (!ring) throw new JmapError("locked");
    if (!fingerprint) throw new JmapError("noKey");
    if (!list[0]) throw new JmapError("notFound");
    const value = change(JSON.parse(new TextDecoder().decode(ring.decrypt(binary(list[0].data), []).data)) as T);
    try {
      await putSealed(jmap, using, accountId, collection, id, value, state);
      return value;
    } catch (failure) {
      if (!(failure instanceof JmapError) || failure.type !== "stateMismatch" || attempt >= 4) throw failure;
    }
  }
}

/** Stores an entry – new, or replacing `id` – encrypted to the collection and signed with the account's key; its id. With
 * `state`, only if nothing changed since. */
export async function putSealed(
  jmap: Jmap,
  using: string,
  accountId: string,
  collection: string,
  id: string | undefined,
  value: unknown,
  state?: string,
): Promise<string> {
  const fingerprint = await collectionKey(jmap, using, accountId, collection);
  const ring = await unlockedRing();
  if (!ring) throw new JmapError("locked");
  if (!fingerprint) throw new JmapError("noKey");
  const data = base64(ring.encrypt(new TextEncoder().encode(JSON.stringify(value)), [fingerprint], e2e.unlocked, false));
  const change = id ? { update: { [id]: { data } } } : { create: { e: { data } } };
  const result = await jmap.call<{ created?: Record<string, { id: string }> | null; notCreated?: Record<string, { type: string; description?: string }> | null; notUpdated?: Record<string, { type: string; description?: string }> | null }>(
    [using, OPENPGP],
    "SealedItem/set",
    { accountId, collectionId: collection, ...change, ...(state === undefined ? {} : { ifInState: state }) },
  );
  const failed = Object.values(result.notCreated ?? {})[0] ?? Object.values(result.notUpdated ?? {})[0];
  if (failed) throw new JmapError(failed.type, failed.description);
  return id ?? result.created?.e?.id ?? "";
}

export async function removeSealed(jmap: Jmap, using: string, accountId: string, collection: string, id: string): Promise<void> {
  await jmap.call([using, OPENPGP], "SealedItem/set", { accountId, collectionId: collection, destroy: [id] });
}

/** Makes an encrypted calendar, task list or address book: its key here, the secret wrapped for the account's own key.
 * Its id. */
export async function createSealedCollection(
  jmap: Jmap,
  using: string,
  type: "Calendar" | "TaskList" | "AddressBook",
  accountId: string,
  name: string,
  more: Record<string, unknown> = {},
): Promise<string> {
  const ring = await unlockedRing();
  const own = e2e.unlocked;
  if (!ring || !own) throw new JmapError("locked");
  const fingerprint = ring.generate("pqc", [`collection-${crypto.randomUUID()}@vault.invalid`]);
  const secret = new TextEncoder().encode(ring.exportSecret(fingerprint));
  const result = await jmap.set([using, OPENPGP], type, accountId, {
    create: {
      c: { ...more, name, "kernoid:newEncrypted": { publicKey: base64(ring.publicKey(fingerprint)), sealed: base64(ring.encrypt(secret, [own], undefined, false)) } },
    },
  });
  const id = (result.created as Record<string, { id: string }> | undefined)?.c?.id;
  if (id) unlocked.set(id, fingerprint);
  return id ?? "";
}

/**
 * Shares an encrypted collection with exactly `people` (KPR 0006, 7): `grant` sets who may use it, and everyone gets the
 * collection's key who has none of it, whoever it is not shared with any more loses theirs. Those returned wait: they
 * have no key of their own. What cannot be wrapped is found out before anything is changed.
 */
export async function shareSealed(
  jmap: Jmap,
  using: string,
  accountId: string,
  collection: string,
  people: Principal[],
  grant: () => Promise<void>,
): Promise<Principal[]> {
  const known = await jmap.call<{ list: { members: string[] }[] }>([using, OPENPGP], "CollectionKey/get", { accountId, ids: [collection] });
  const members = known.list[0]?.members ?? [];
  const { update, waiting, everyone } = await wrap(jmap, people, new Set(members), async () => {
    const fingerprint = await collectionKey(jmap, using, accountId, collection);
    const ring = await unlockedRing();
    if (!ring) throw new JmapError("locked");
    if (!fingerprint) throw new JmapError("noKey");
    return { ring, key: new TextEncoder().encode(ring.exportSecret(fingerprint)) };
  });
  const gone = everyone ? members.filter((member) => member !== accountId && !everyone.has(member)) : [];
  const keys = { ...update, ...Object.fromEntries(gone.map((member) => [`members/${member}`, null])) };
  await grant();
  if (Object.keys(keys).length > 0) await jmap.set([using, OPENPGP], "CollectionKey", accountId, { update: { [collection]: keys } });
  return waiting;
}
