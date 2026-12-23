// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Where a path given to this page leads, as a whole address – or nothing, if that is not a page of this origin. Browsers
 * read more as another host than `//`: `\` counts as `/`, and tabs and line breaks are left out. So the address is judged
 * as they read it, and not its spelling.
 */
export function ownPage(next: string | null, origin: string): string | undefined {
  if (!next?.startsWith("/")) return undefined;
  try {
    const url = new URL(next, origin);
    // Not the path alone: that of `/.//host` begins with `//`.
    return url.origin === origin ? url.href : undefined;
  } catch {
    return undefined;
  }
}
