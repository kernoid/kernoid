// SPDX-License-Identifier: AGPL-3.0-or-later
// Saving the archive of an export. kernoid gives it only to a login of the last 15 minutes (KPR 0020, 4.2).

import { relogin } from "../account/account.js";
import { send, tenant } from "../admin/api.svelte.js";

/** A minute less than kernoid asks for, so that the login does not grow too old on the way. */
const RECENT = 14 * 60 * 1000;

/** Whether the login is recent enough; if not, the browser is on its way to log in again and back to `hash`. */
export async function recentLogin(hash: string): Promise<boolean> {
  const response = await fetch("/v1/sessions/current", { headers: { accept: "application/json" }, credentials: "same-origin" });
  if (response.ok) {
    const { created_at: since } = (await response.json()) as { created_at: string };
    // By kernoid's clock: with one that is wrong here, one would log in again and again.
    const now = Date.parse(response.headers.get("date") ?? "") || Date.now();
    if (now - Date.parse(since) < RECENT) return true;
  }
  await relogin(hash);
  return false;
}

/** Saves what `path` answers as a file. The browser fetches it itself, so an archive may be larger than memory – except
 * of another tenant, which only a request with a header can name. */
export async function saveArchive(path: string, name: string, hash: string): Promise<void> {
  if (!(await recentLogin(hash))) return;
  const link = document.createElement("a");
  link.download = name;
  if (!tenant()) {
    link.href = path;
    link.click();
    return;
  }
  const url = URL.createObjectURL(await (await send("GET", path)).blob());
  link.href = url;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}
