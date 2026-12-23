// SPDX-License-Identifier: AGPL-3.0-or-later
// Handing the key of something shared – an OpenPGP vault, an encrypted calendar or list – to those it is shared with
// (KPR 0006, 6 and 7): its secret wrapped for the key of each person, a group's members among them.

import type { Jmap } from "../jmap.js";
import { type Principal, principals } from "../files/model.js";
import { base64, type Keyring, lookup } from "./e2e.svelte.js";

export interface Handed {
  /** `members/<account id>`: the wrapped secret, for those who had none. */
  update: Record<string, string>;
  /** Those who have no key of their own and wait. */
  waiting: Principal[];
  /** Everyone it is shared with, by account; undefined if a group does not say who is in it. */
  everyone: Set<string> | undefined;
}

/** The people behind `shared`: those named and the members of groups. */
async function persons(jmap: Jmap, shared: Principal[]): Promise<{ list: Principal[]; known: boolean }> {
  const groups = shared.filter((one) => one.type === "group");
  const ids = [...new Set(groups.flatMap((group) => group["kernoid:members"] ?? []))];
  const inGroups = await principals(jmap, ids);
  const list = new Map([...shared.filter((one) => one.type !== "group"), ...inGroups].map((one) => [one.id, one]));
  return { list: [...list.values()], known: groups.every((group) => group["kernoid:members"]) && inGroups.length === ids.length };
}

/** Wraps a secret for everyone of `shared` who is not among `members`, who have it. `secret` is asked for only if needed. */
export async function wrap(jmap: Jmap, shared: Principal[], members: Set<string>, secret: () => Promise<{ ring: Keyring; key: Uint8Array }>): Promise<Handed> {
  const { list, known } = await persons(jmap, shared);
  const update: Record<string, string> = {};
  const waiting: Principal[] = [];
  for (const person of list) {
    if (members.has(person.id)) continue;
    const keys = person.type === "individual" && person.email ? ((await lookup(jmap, [person.email])).get(person.email.toLowerCase()) ?? []) : [];
    if (keys.length === 0) {
      waiting.push(person);
      continue;
    }
    const { ring, key } = await secret();
    update[`members/${person.id}`] = base64(ring.encrypt(key, keys, undefined, false));
  }
  return { update, waiting, everyone: known ? new Set(list.map((person) => person.id)) : undefined };
}
