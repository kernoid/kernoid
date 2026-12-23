// SPDX-License-Identifier: AGPL-3.0-or-later
// Files over JMAP (draft-ietf-jmap-filenode): the stores the user reaches – their own, those shared with them, the
// tenant's drives –, directories and files with the rights on them, uploads, sharing, versions, the trash.

import { t } from "../i18n.js";
import { FILENODE, FILE_LINKS, FILE_VERSIONS, type Jmap, JmapError, PRINCIPALS } from "../jmap.js";
import { openNames } from "./vault.js";

export interface Rights {
  mayRead: boolean;
  mayAddChildren: boolean;
  mayRename: boolean;
  mayDelete: boolean;
  mayModifyContent: boolean;
  mayShare: boolean;
}

export interface FileNode {
  "@type": "Directory" | "File";
  id: string;
  parentId: string | null;
  name: string;
  role?: string | null;
  blobId?: string | null;
  size?: number | null;
  mediaType?: string | null;
  modified?: string | null;
  myRights?: Rights;
  shareWith?: Record<string, Rights> | null;
  /** In a vault (KPR 0006, 6): the vault, its public key on the root, the encrypted name. */
  "kernoid:vault"?: string | null;
  "kernoid:vaultKey"?: string | null;
  "kernoid:encryptedName"?: string | null;
  /** A vault on a space (KPR 0006, 10): its space – what is in it lives there (`spaces.ts`). */
  "kernoid:space"?: string | null;
  /** In a vault whose key is not at hand here: the name is not known. */
  locked?: boolean;
}

/** A store the user reaches. */
export interface Store {
  id: string;
  name: string;
  kind: "own" | "shared" | "drive";
  mayCreateTopLevel: boolean;
  /** What is deleted goes into the store's trash even where this account does not see it. */
  trashesUnseen: boolean;
}

export interface Version {
  id: string;
  blobId: string;
  size: number;
  modified: string;
  created: string;
  isCurrent: boolean;
}

export interface Principal {
  id: string;
  type: string;
  name: string;
  email: string | null;
  /** A group's members, by their accounts' ids (kernoid's `kernoid:members`). */
  "kernoid:members"?: string[] | null;
}

const PROPERTIES = [
  "parentId",
  "name",
  "role",
  "blobId",
  "size",
  "mediaType",
  "modified",
  "myRights",
  "shareWith",
  "kernoid:vault",
  "kernoid:vaultKey",
  "kernoid:encryptedName",
  "kernoid:space",
];
const USING = [FILENODE, FILE_VERSIONS, PRINCIPALS];

export const NO_RIGHTS: Rights = { mayRead: false, mayAddChildren: false, mayRename: false, mayDelete: false, mayModifyContent: false, mayShare: false };

/** The levels the app offers when sharing. */
export const LEVELS: Record<"read" | "edit" | "full", Rights> = {
  read: { ...NO_RIGHTS, mayRead: true },
  edit: { mayRead: true, mayAddChildren: true, mayRename: true, mayDelete: true, mayModifyContent: true, mayShare: false },
  full: { mayRead: true, mayAddChildren: true, mayRename: true, mayDelete: true, mayModifyContent: true, mayShare: true },
};

/** The level rights amount to, as the app names it. */
export function level(rights: Rights): "read" | "edit" | "full" {
  if (rights.mayShare) return "full";
  if (rights.mayModifyContent || rights.mayAddChildren) return "edit";
  return "read";
}

export function isDirectory(node: FileNode): boolean {
  return node["@type"] === "Directory";
}

/** Directories first, then by name as people sort them. */
export function sortNodes(nodes: FileNode[], locale: string): FileNode[] {
  return [...nodes].sort((a, b) => Number(isDirectory(b)) - Number(isDirectory(a)) || a.name.localeCompare(b.name, locale));
}

/** A size for people: bytes, kB, MB, GB (powers of 1000). */
export function formatSize(bytes: number, locale: string): string {
  const units = ["B", "kB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = 0;
  while (value >= 1000 && unit < units.length - 1) {
    value /= 1000;
    unit += 1;
  }
  const digits = unit === 0 || value >= 100 ? 0 : 1;
  return `${value.toLocaleString(locale, { maximumFractionDigits: digits })} ${units[unit]}`;
}

/** The stores the session lists: the own first, then drives, then other people's. */
export function stores(jmap: Jmap): Store[] {
  const own = jmap.session.primaryAccounts[FILENODE];
  const out: Store[] = [];
  for (const [id, account] of Object.entries(jmap.session.accounts)) {
    const capability = account.accountCapabilities[FILENODE] as
      | { mayCreateTopLevelFileNode?: boolean; "kernoid:trash"?: boolean }
      | undefined;
    if (!capability) continue;
    const kind = id === own ? "own" : account["kernoid:drive"] ? "drive" : "shared";
    out.push({ id, name: account.name, kind, mayCreateTopLevel: capability.mayCreateTopLevelFileNode ?? false, trashesUnseen: capability["kernoid:trash"] === true });
  }
  const rank = { own: 0, drive: 1, shared: 2 };
  return out.sort((a, b) => rank[a.kind] - rank[b.kind] || a.name.localeCompare(b.name));
}

/** The nodes in a directory of a store – or at its top, for `null`. */
export async function children(jmap: Jmap, accountId: string, parent: string | null): Promise<FileNode[]> {
  const filter = parent ? { parentId: parent } : { isTopLevel: true };
  return openNames(jmap, accountId, await jmap.find<FileNode>(USING, "FileNode", accountId, { filter }, { properties: PROPERTIES }));
}

/** What in a store holds `text` in its name or – for text files kernoid has indexed – its content. */
export async function search(jmap: Jmap, accountId: string, text: string): Promise<FileNode[]> {
  const responses = await jmap.request(USING, [
    ["FileNode/query", { accountId, filter: { text }, sort: [{ property: "name" }], limit: 200 }, "q"],
    ["FileNode/get", { accountId, properties: PROPERTIES, "#ids": { resultOf: "q", name: "FileNode/query", path: "/ids" } }, "g"],
  ]);
  return openNames(jmap, accountId, (responses.get("g")?.[0] as { list: FileNode[] } | undefined)?.list ?? []);
}

/** A directory and the ones above it, from the top down. */
export async function path(jmap: Jmap, accountId: string, id: string | null): Promise<FileNode[]> {
  if (!id) return [];
  const result = await jmap.call<{ list: FileNode[] }>(USING, "FileNode/get", { accountId, ids: [id], properties: PROPERTIES, fetchParents: true });
  const byId = new Map((await openNames(jmap, accountId, result.list)).map((node) => [node.id, node]));
  const out: FileNode[] = [];
  for (let node = byId.get(id); node; node = node.parentId ? byId.get(node.parentId) : undefined) out.unshift(node);
  return out;
}

/** The directory with the role `trash`, if the store has one. */
export async function trash(jmap: Jmap, accountId: string): Promise<FileNode | undefined> {
  const responses = await jmap.request(USING, [
    ["FileNode/query", { accountId, filter: { role: "trash" } }, "q"],
    ["FileNode/get", { accountId, properties: PROPERTIES, "#ids": { resultOf: "q", name: "FileNode/query", path: "/ids" } }, "g"],
  ]);
  return (responses.get("g")?.[0] as { list: FileNode[] } | undefined)?.list[0];
}

async function set(jmap: Jmap, accountId: string, change: Parameters<Jmap["set"]>[3], extra: Record<string, unknown> = {}): Promise<void> {
  await jmap.set(USING, "FileNode", accountId, change, extra);
}

export async function createDirectory(jmap: Jmap, accountId: string, parent: string | null, name: string): Promise<void> {
  await set(jmap, accountId, { create: { d: { "@type": "Directory", parentId: parent, name } } });
}

/** Uploads a file into a directory, telling how far it got. A file of the same name there gets it as new content –
 * the content it had stays as a version; a directory of that name makes the new file's name get a number. */
export async function uploadFile(
  jmap: Jmap,
  accountId: string,
  parent: string | null,
  file: File,
  progress: (sent: number, total: number) => void,
  existing?: FileNode,
): Promise<void> {
  const { blobId } = await jmap.uploadInPieces(accountId, file, progress);
  const modified = new Date(file.lastModified).toISOString();
  if (existing && !isDirectory(existing)) {
    await set(jmap, accountId, { update: { [existing.id]: { blobId, mediaType: file.type || null, modified } } });
    return;
  }
  const created = { "@type": "File", parentId: parent, name: file.name, blobId, mediaType: file.type || null, modified };
  await set(jmap, accountId, { create: { f: created } }, { onExists: "rename" });
}

export async function rename(jmap: Jmap, accountId: string, node: FileNode, name: string): Promise<void> {
  await set(jmap, accountId, { update: { [node.id]: { name } } });
}

/** Moves a node into another directory; a name that is taken there gets a number. */
export async function move(jmap: Jmap, accountId: string, node: FileNode, parent: string | null): Promise<void> {
  await set(jmap, accountId, { update: { [node.id]: { parentId: parent } } }, { onExists: "rename" });
}

/** Copies a node – a directory with what it holds – into another store (`FileNode/copy`); with `moveIt` the original
 * goes. A name that is taken there gets a number. */
export async function copyTo(jmap: Jmap, from: string, to: string, node: FileNode, parent: string | null, moveIt: boolean): Promise<void> {
  const create = { c: { id: node.id, parentId: parent } };
  if (moveIt) return jmap.moveOver([FILENODE], "FileNode", from, to, create, { onExists: "rename" });
  const result = await jmap.call<{ notCreated?: Record<string, { type: string; description?: string }> }>([FILENODE], "FileNode/copy", {
    fromAccountId: from,
    accountId: to,
    create,
    onExists: "rename",
  });
  const failed = result.notCreated?.c;
  if (failed) throw new JmapError(failed.type, failed.description);
}

/** Whether deleting a node takes it away for good: in the trash, or the trash itself – or where this account sees none
 * and the server cannot put it there unseen. */
export function deletesForGood(node: FileNode, store: Store | undefined, inTrash: boolean, trash: FileNode | undefined): boolean {
  return inTrash || Boolean(node.role) || !(store?.trashesUnseen || trash);
}

/** Puts a node, with all it holds, into the trash of its store, whether this account sees that or not. One that is gone
 * already is no error: the answer to an earlier request may have been lost. */
export async function toTrash(jmap: Jmap, store: Store, node: FileNode, trash: FileNode | undefined): Promise<void> {
  try {
    if (store.trashesUnseen) await set(jmap, store.id, { update: { [node.id]: { "kernoid:trash": true } } });
    else if (trash) await move(jmap, store.id, node, trash.id);
    else throw new JmapError("forbidden", "no trash");
  } catch (failure) {
    if (!(failure instanceof JmapError && failure.type === "notFound")) throw failure;
  }
}

/** Destroys a node and all it holds, for good. */
export async function destroy(jmap: Jmap, accountId: string, node: FileNode): Promise<void> {
  await set(jmap, accountId, { destroy: [node.id] }, { onDestroyRemoveChildren: true });
}

export function downloadPath(jmap: Jmap, accountId: string, blobId: string, name: string, type: string | null | undefined): string {
  return jmap.downloadPath(accountId, blobId, name, type ?? "application/octet-stream");
}

/** The current content and the earlier versions of a file, newest first. */
export async function versions(jmap: Jmap, accountId: string, node: FileNode): Promise<Version[]> {
  return (await jmap.call<{ list: Version[] }>(USING, "FileVersion/get", { accountId, nodeId: node.id })).list;
}

/** Makes an earlier version a file's content again. */
export async function restore(jmap: Jmap, accountId: string, node: FileNode, version: Version): Promise<void> {
  await set(jmap, accountId, { update: { [node.id]: { blobId: version.blobId } } });
}

/** People and groups of the tenant whose name or address holds `text`. */
export async function findPrincipals(jmap: Jmap, text: string): Promise<Principal[]> {
  const accountId = jmap.account(PRINCIPALS);
  const responses = await jmap.request(USING, [
    ["Principal/query", { accountId, filter: text.trim() ? { text: text.trim() } : {}, limit: 20 }, "q"],
    ["Principal/get", { accountId, "#ids": { resultOf: "q", name: "Principal/query", path: "/ids" } }, "g"],
  ]);
  return (responses.get("g")?.[0] as { list: Principal[] } | undefined)?.list ?? [];
}

export async function principals(jmap: Jmap, ids: string[]): Promise<Principal[]> {
  if (ids.length === 0) return [];
  return (await jmap.call<{ list: Principal[] }>(USING, "Principal/get", { accountId: jmap.account(PRINCIPALS), ids })).list;
}

/** With whom something is shared now, each at `levelOf`. One the server does not tell of is listed, too: left out, saving
 * would take it away. */
export async function sharedWith<L>(jmap: Jmap, shareWith: object | null | undefined, levelOf: (principal: string) => L): Promise<{ principal: Principal; level: L }[]> {
  const ids = Object.keys(shareWith ?? {});
  const known = new Map((await principals(jmap, ids)).map((principal) => [principal.id, principal]));
  return ids.map((id) => ({ principal: known.get(id) ?? { id, type: "other", name: t("Unknown ({id})", { id }), email: null }, level: levelOf(id) }));
}

/** The rights at these levels. Where the level is as before, so are the rights: another program may have given others than
 * the app's. */
export const rightsAt = (entries: { principal: Principal; level: keyof typeof LEVELS }[], before: Record<string, Rights> | null | undefined): Record<string, Rights> =>
  Object.fromEntries(
    entries.map(({ principal: { id }, level: wanted }) => {
      const now = before?.[id];
      return [id, now && level(now) === wanted ? now : LEVELS[wanted]];
    }),
  );

/** Sets with whom a directory is shared, replacing what was. */
export async function share(jmap: Jmap, accountId: string, node: FileNode, shareWith: Record<string, Rights>): Promise<void> {
  await set(jmap, accountId, { update: { [node.id]: { shareWith } } });
}

/** A link for people without an account (kernoid's `FileLink`); its token is known only when it is made. */
export interface FileLink {
  id: string;
  nodeId: string;
  expires: string | null;
  hasPassword: boolean;
  /** Its contents can be seen and downloaded. */
  mayRead: boolean;
  /** Files can be added to it (a folder); without `mayRead` a drop box. */
  mayAdd: boolean;
  created: string;
}

/** What a link lets people do: view, view and add, or only add (a folder). */
export type LinkMode = "view" | "add" | "drop";

export function linkMode(link: Pick<FileLink, "mayRead" | "mayAdd">): LinkMode {
  return !link.mayAdd ? "view" : link.mayRead ? "add" : "drop";
}

const LINKS = [FILENODE, FILE_LINKS];

/** Whether the server makes links at all. */
export function linksAvailable(jmap: Jmap): boolean {
  return FILE_LINKS in (jmap.session.capabilities ?? {});
}

export async function links(jmap: Jmap, accountId: string, node: FileNode): Promise<FileLink[]> {
  return (await jmap.call<{ list: FileLink[] }>(LINKS, "FileLink/get", { accountId, nodeId: node.id })).list;
}

/** Makes a link; answers its address – the only time it can be shown. */
export async function createLink(
  jmap: Jmap,
  accountId: string,
  node: FileNode,
  mode: LinkMode,
  expires: string | null,
  password: string | null,
): Promise<string> {
  const rights = { mayRead: mode !== "drop", mayAdd: mode !== "view" };
  const result = await jmap.call<{ created?: Record<string, { token: string }>; notCreated?: Record<string, { type: string; description?: string }> }>(
    LINKS,
    "FileLink/set",
    { accountId, create: { l: { nodeId: node.id, ...rights, expires, password } } },
  );
  const made = result.created?.l;
  if (!made) {
    const failure = result.notCreated?.l;
    throw new JmapError(failure?.type ?? "notCreated", failure?.description);
  }
  const template = String(jmap.session.capabilities[FILE_LINKS]?.urlTemplate ?? "");
  return template.replace("{token}", made.token);
}

export async function removeLink(jmap: Jmap, accountId: string, link: FileLink): Promise<void> {
  await jmap.destroy(LINKS, "FileLink", accountId, [link.id]);
}

