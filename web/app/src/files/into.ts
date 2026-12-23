// SPDX-License-Identifier: AGPL-3.0-or-later
// What is made in a directory: files uploaded, new folders. The directory is the one somebody chose, and stays it while
// the page shows another; what it is – part of a vault or not – and holds says the server, not the page.

import { t } from "../i18n.js";
import { type Jmap, JmapError } from "../jmap.js";
import { type FileNode, children, createDirectory, path, uploadFile } from "./model.js";
import { createDirectoryIn, uploadInto } from "./vault.js";

/** A directory of a store, or its top. */
export interface Place {
  account: string;
  directory: string | null;
}

/** The vault a directory lies in, if any. */
async function vaultOf(jmap: Jmap, { account, directory }: Place): Promise<string | null> {
  if (!directory) return null;
  const node = (await path(jmap, account, directory)).at(-1);
  if (!node) throw new JmapError("notFound");
  return node["kernoid:vault"] ?? null;
}

/** Uploads files into a directory, telling of each how far it got. One of the same name there gets the new content. */
export async function uploadAll(jmap: Jmap, place: Place, files: File[], progress: (index: number, sent: number, total: number) => void): Promise<void> {
  const { account, directory } = { ...place };
  const vault = await vaultOf(jmap, { account, directory });
  const there = new Map<string, FileNode>((await children(jmap, account, directory)).filter((node) => !node.locked).map((node) => [node.name, node]));
  for (const [index, file] of files.entries()) {
    const told = (sent: number, total: number) => progress(index, sent, total);
    if (vault && directory) await uploadInto(jmap, account, vault, directory, file, told, there.get(file.name));
    else await uploadFile(jmap, account, directory, file, told, there.get(file.name));
  }
}

/** A vault on a space the page shows, as far as it takes files. */
export interface OpenVault {
  /** Undefined while it opens; false if nobody gave access yet. */
  entered: boolean | undefined;
  /** Reading only. */
  reader: boolean;
  /** Its trash is shown. */
  trash: boolean;
  busy: boolean;
  upload: (files: File[]) => void;
}

/** Files dropped on the page go into the vault open there, or into the directory shown – never into the directory around
 * an open vault, where they would lie unencrypted. If they go nowhere: why, to say so. */
export function drop(files: File[], vault: OpenVault | undefined, directory: { mayAdd: boolean; upload: (files: File[]) => void }): string | undefined {
  if (files.length === 0) return undefined;
  if (!vault) {
    if (!directory.mayAdd) return t("Nothing was uploaded: you may not add files here.");
    directory.upload(files);
    return undefined;
  }
  if (!vault.entered) return t("Nothing was uploaded: the vault is not open yet.");
  if (vault.reader) return t("Nothing was uploaded: you may only read this vault.");
  if (vault.trash) return t("Nothing was uploaded: this is the trash of the vault.");
  if (vault.busy) return t("Nothing was uploaded: the vault is still busy. Try again in a moment.");
  vault.upload(files);
  return undefined;
}

export async function newDirectoryIn(jmap: Jmap, place: Place, name: string): Promise<void> {
  const { account, directory } = { ...place };
  const vault = await vaultOf(jmap, { account, directory });
  if (vault && directory) await createDirectoryIn(jmap, account, vault, directory, name);
  else await createDirectory(jmap, account, directory, name);
}
