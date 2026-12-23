// SPDX-License-Identifier: AGPL-3.0-or-later
// Changes to JSCalendar and JSContact objects as patches (RFC 8620, 5.3): a key names a property, or the path to
// something in it, and `null` takes it away. Only what is named changes, so what this app does not show stays.

export type Patch = Record<string, unknown>;

/** The path to something in an object, its names escaped (RFC 6901). */
export const pointer = (...names: string[]): string => names.map((name) => name.replaceAll("~", "~0").replaceAll("/", "~1")).join("/");

/** An object with a patch applied, as the server does it; it says nothing with `null`. A path into what is not there does
 * not count. */
export function patched<T extends object>(object: T, patch: Patch): T {
  // Not `structuredClone`, which refuses the state of a component.
  const out = JSON.parse(JSON.stringify(object)) as Record<string, unknown>;
  for (const [path, value] of Object.entries(patch)) {
    const names = path.split("/").map((name) => name.replaceAll("~1", "/").replaceAll("~0", "~"));
    const last = names.pop() ?? "";
    let at: unknown = out;
    for (const name of names) at = at && typeof at === "object" && Object.hasOwn(at, name) ? (at as Patch)[name] : undefined;
    if (!at || typeof at !== "object") continue;
    if (value === null && names.length > 0) delete (at as Patch)[last];
    else Object.defineProperty(at, last, { value, writable: true, enumerable: true, configurable: true });
  }
  return Object.fromEntries(Object.entries(out).filter(([, value]) => value !== null)) as T;
}

/**
 * The patch that gives the first entry of a map – the one the app shows – another `value` under `name`; the other entries
 * and what else the first one says stay. Without a value the entry goes, without an entry `fresh` is made.
 */
export function firstChanged(property: string, entries: object | null | undefined, name: string, value: string, fresh: [string, object]): Patch {
  const [first, ...others] = Object.entries((entries ?? {}) as Record<string, object | null>);
  const before = (first?.[1] as Record<string, unknown> | null | undefined)?.[name] ?? "";
  if (value === before) return {};
  if (!first) return { [property]: { [fresh[0]]: { ...fresh[1], [name]: value } } };
  if (value) return { [pointer(property, first[0], name)]: value };
  return others.length > 0 ? { [pointer(property, first[0])]: null } : { [property]: null };
}
