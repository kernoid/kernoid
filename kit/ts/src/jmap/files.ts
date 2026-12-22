// SPDX-License-Identifier: MIT
// Files: draft-ietf-jmap-filenode as KPR 0005, 8 takes it. Upload the content first (`JmapClient.upload`), then create
// the node with the `blobId`.

import type { Id, UtcDate } from "./types.js";

export interface FileRights {
  mayRead: boolean;
  mayAddChildren: boolean;
  mayRename: boolean;
  mayDelete: boolean;
  mayModifyContent: boolean;
  mayShare: boolean;
}

export interface FileNode {
  id: Id;
  "@type": "Directory" | "File";
  /** Null at the top. */
  parentId: Id | null;
  name: string;
  created: UtcDate;
  modified: UtcDate;
  accessed: UtcDate | null;
  changed: UtcDate;
  /** Of a directory: `trash`, `home` … */
  role?: string | null;
  isSubscribed?: boolean;
  myRights?: FileRights;
  /** Of a directory, by principal. */
  shareWith?: Record<Id, FileRights> | null;
  /** Of a file. */
  blobId?: Id | null;
  size?: number | null;
  mediaType?: string | null;
  executable?: boolean;
}

export type FileNodeCreate = Pick<FileNode, "@type" | "name"> &
  Partial<Omit<FileNode, "id" | "changed" | "size" | "myRights">>;

export interface FileNodeSetArgs {
  onDestroyRemoveChildren?: boolean;
  /** What to do when the name is taken; absent: `alreadyExists`. */
  onExists?: "replace" | "rename" | null;
}

export interface FileNodeFilter {
  isTopLevel?: boolean;
  parentId?: Id;
  ancestorId?: Id;
  descendantId?: Id;
  nodeType?: FileNode["@type"];
  role?: string;
  hasAnyRole?: boolean;
  blobId?: Id;
  isExecutable?: boolean;
  createdBefore?: UtcDate;
  createdAfter?: UtcDate;
  modifiedBefore?: UtcDate;
  modifiedAfter?: UtcDate;
  accessedBefore?: UtcDate;
  accessedAfter?: UtcDate;
  minSize?: number;
  maxSize?: number;
  name?: string;
  /** With `*`, `?` and brackets. */
  nameMatch?: string;
  mediaType?: string;
  mediaTypeMatch?: string;
  text?: string;
  body?: string;
}

export type FileNodeSort = "name" | "size" | "mediaType" | "created" | "modified" | "nodeType" | "tree";
