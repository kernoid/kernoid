// SPDX-License-Identifier: AGPL-3.0-or-later
// What PdfPages.svelte needs around @kernoid/pdf: the file, how large to draw, and what to say when it does not work.

import { t } from "../i18n.js";

/** The bytes of a file: at hand, or from this origin. */
export async function fetched(source: string | Uint8Array): Promise<ArrayBuffer> {
  if (typeof source !== "string") return source.slice().buffer as ArrayBuffer;
  const response = await fetch(source, { credentials: "same-origin" });
  if (!response.ok) throw new Error(t("The file could not be loaded ({status}).", { status: response.status }));
  return response.arrayBuffer();
}

/** The most pixels of a page: about those of a large screen. iOS draws no canvas of more than 16.7 million. */
const PIXELS = 16_000_000;
const SIDE = 16_384;

/** How many pixels for a point, for a page of `across` by `down` points that is to be `width` pixels wide. */
export function scaleFor(across: number, down: number, width: number): number {
  return Math.min(width / across, SIDE / across, SIDE / down, Math.sqrt(PIXELS / (across * down)));
}

/** What to tell of a failure: @kernoid/pdf names a reason. */
export function why(error: unknown): unknown {
  switch ((error as { reason?: unknown } | undefined)?.reason) {
    case "unreadable":
      return new Error(t("This file is not a PDF that can be read. Download it to open it."));
    case "password":
      return new Error(t("This PDF has a password. Download it to open it."));
    case undefined:
      return error;
    default:
      return new Error(t("A page of this PDF cannot be shown here. Download it to open it."));
  }
}
