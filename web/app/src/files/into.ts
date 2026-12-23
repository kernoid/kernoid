// SPDX-License-Identifier: AGPL-3.0-or-later
// What is made in a directory: files uploaded, new folders. The directory is the one somebody chose, and stays it while
// the page shows another; what it is – part of a vault or not – and holds says the server, not the page.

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

export async function newDirectoryIn(jmap: Jmap, place: Place, name: string): Promise<void> {
  const { account, directory } = { ...place };
  const vault = await vaultOf(jmap, { account, directory });
  if (vault && directory) await createDirectoryIn(jmap, account, vault, directory, name);
  else await createDirectory(jmap, account, directory, name);
}
