// SPDX-License-Identifier: AGPL-3.0-or-later
// What is made in a directory: files uploaded, new folders. The directory is the one somebody chose, and stays it while
// the page shows another; what it holds says the server, not the page.

import { t } from "../i18n.js";
import { type Jmap, JmapError } from "../jmap.js";
import { type FileNode, children, createDirectory, path, uploadFile } from "./model.js";

/** A directory of a store, or its top. */
export interface Place {
  account: string;
  directory: string | null;
}

/** Uploads files into a directory, telling of each how far it got. One of the same name there gets the new content. */
export async function uploadAll(jmap: Jmap, place: Place, files: File[], progress: (index: number, sent: number, total: number) => void): Promise<void> {
  const { account, directory } = { ...place };
  if (directory && (await path(jmap, account, directory)).length === 0) throw new JmapError("notFound");
  const there = new Map<string, FileNode>((await children(jmap, account, directory)).map((node) => [node.name, node]));
  for (const [index, file] of files.entries()) {
    await uploadFile(jmap, account, directory, file, (sent, total) => progress(index, sent, total), there.get(file.name));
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
  await createDirectory(jmap, place.account, place.directory, name);
}
