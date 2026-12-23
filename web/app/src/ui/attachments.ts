// SPDX-License-Identifier: AGPL-3.0-or-later
// What is attached to events and tasks, and the pictures of contacts (KPR 0004, 20): the server keeps the content with
// the object. A file is uploaded at once; it belongs to the object when that is saved, and is gone if it never is.

import type { CalendarLink } from "@kernoid/sdk";

import { JmapError } from "../errors.js";
import { kindOf } from "../files/kind.js";
import { t } from "../i18n.js";
import { CORE, type Jmap } from "../jmap.js";

export type Links = Record<string, CalendarLink>;

/** As many as the server keeps with one object. */
export const MOST = 20;
/** The largest picture of a contact, in bytes. */
export const LARGEST_PICTURE = 5 * 1024 * 1024;
/** The pictures of a contact that the server takes, by their media types. */
export const PICTURES = "image/png,image/jpeg,image/gif,image/webp,image/avif,image/heic";

/** The largest file the server takes, in bytes, if it says so. */
export function largest(jmap: Jmap): number | undefined {
  const core = jmap.session.capabilities[CORE] as { maxSizeUpload?: number } | undefined;
  return core?.maxSizeUpload;
}

export const attached = (links: Links | null | undefined): number => Object.values(links ?? {}).filter((link) => link.blobId).length;

/** Whether two sets of links say the same; none is as good as an empty one. */
export const sameLinks = (a: Links | null | undefined, b: Links | null | undefined): boolean => {
  const text = (links: Links | null | undefined): string => JSON.stringify(Object.entries(links ?? {}).sort(([x], [y]) => (x < y ? -1 : 1)));
  return text(a) === text(b);
};

/** The name of a link for people. */
export function nameOf(link: CalendarLink): string {
  if (link.title) return link.title;
  return link.blobId ? t("(no name)") : (link.href ?? "");
}

/** Whether a file is shown in place: what may have scripts in it is only downloaded. */
export const showable = (name: string, type: string): boolean => kindOf(name, type) !== "other" && !/html|svg/i.test(type) && !/\.(x?html?|svgz?)$/i.test(name);

/** Where a link to somewhere leads, if a click may follow it. */
export function followable(link: CalendarLink): string | undefined {
  return link.href && /^(https?|mailto|tel):/i.test(link.href) ? link.href : undefined;
}

/** The account a blob uploaded here is in: a blob is found in its own account alone. */
const homes = new Map<string, string>();

/** The account a blob is in: where it was uploaded, else where the object is that names it. */
export const homeOf = (blobId: string, from: string): string => homes.get(blobId) ?? from;

/** Uploads a file for an object of an account. */
export async function upload(jmap: Jmap, accountId: string, file: File, limit: number | undefined, progress: (sent: number, total: number) => void): Promise<string> {
  if (limit !== undefined && file.size > limit) throw new JmapError("tooLarge");
  const { blobId } = await jmap.uploadInPieces(accountId, file, progress);
  homes.set(blobId, accountId);
  return blobId;
}

/** `links` with an uploaded file more. */
export function withFile(links: Links, blobId: string, file: Pick<File, "name" | "type" | "size">): Links {
  let n = 1;
  while (Object.hasOwn(links, `a${n}`)) n++;
  const link: CalendarLink = { "@type": "Link", rel: "enclosure", blobId, title: file.name, size: file.size };
  return { ...links, [`a${n}`]: { ...link, contentType: file.type || "application/octet-stream" } };
}

/**
 * An object's properties for a store in the account `to`: what is attached to it – and to single instances of a series –
 * and is in another account – `from`, unless it was uploaded here – is sent there first.
 */
export async function brought(jmap: Jmap, properties: Record<string, unknown>, from: string, to: string): Promise<Record<string, unknown>> {
  const moved = new Map<string, string>();
  const bring = async (entry: Record<string, unknown>): Promise<string> => {
    const blob = String(entry.blobId);
    const home = homeOf(blob, from);
    const known = home === to ? blob : moved.get(blob);
    if (known) return known;
    const type = String(entry.contentType ?? entry.mediaType ?? "application/octet-stream");
    const response = await fetch(jmap.downloadPath(home, blob, "attachment", type), { credentials: "same-origin" });
    if (!response.ok) throw new JmapError("downloadFailed");
    const { blobId } = await jmap.upload(to, new Blob([await response.arrayBuffer()], { type }));
    moved.set(blob, blobId);
    return blobId;
  };
  const walk = async (value: unknown): Promise<unknown> => {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return value;
    const out: Record<string, unknown> = {};
    for (const [key, one] of Object.entries(value)) out[key] = key === "blobId" ? await bring(value as Record<string, unknown>) : await walk(one);
    return out;
  };
  const out = { ...properties };
  for (const key of ["links", "media", "recurrenceOverrides"]) if (out[key]) out[key] = await walk(out[key]);
  return out;
}

/** Whether something is attached to an event or to one of its instances. */
export function hasAttachments(event: { links?: Links | null; recurrenceOverrides?: Record<string, object> | null }): boolean {
  return attached(event.links) > 0 || JSON.stringify(event.recurrenceOverrides ?? {}).includes('"blobId":');
}
