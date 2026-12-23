// SPDX-License-Identifier: AGPL-3.0-or-later
// What the page has at hand – decrypted or made here – saved as a file.

/** How long the browser may take to begin. Until then the content stays in memory; without an end it would for as long as
 * the page is open, though it is of something encrypted. */
const BEGINS = 60_000;

export function saveFile(name: string, content: Blob): void {
  const url = URL.createObjectURL(content);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), BEGINS);
}
