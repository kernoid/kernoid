// SPDX-License-Identifier: AGPL-3.0-or-later
// Links that others wrote – in mail, events, tasks. Their addresses are not links of the page itself, which a browser may
// follow up before anyone clicks: a link in a mail leads to a page of this app first (leave.html), which says where it
// goes, and a button opens the others.

const PAGE = "/app/leave.html#";

/** What is worth knowing of a web address. */
export interface Target {
  address: string;
  /** The site, as the browser reads it: letters outside of ASCII in Punycode. */
  host: string;
  /** There is something before an `@`, which looks like the site but is not. */
  hasUser: boolean;
  /** The site's name has characters that may look just like others. */
  isInternational: boolean;
}

/** Where a web address leads; nothing for any other. */
export function targetOf(address: string): Target | undefined {
  let url: URL;
  try {
    url = new URL(address);
  } catch {
    return undefined;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return undefined;
  return {
    address: url.href,
    host: url.host,
    hasUser: url.username !== "" || url.password !== "",
    isInternational: url.hostname.split(".").some((label) => label.startsWith("xn--")),
  };
}

/** The address of the page that says where `address` leads, as the server writes it into a mail's view, too. */
export function leaving(address: string): string | undefined {
  const target = targetOf(address);
  return target && PAGE + encodeURIComponent(target.address);
}

/** What the page is asked about. */
export function asked(hash: string): Target | undefined {
  try {
    return targetOf(decodeURIComponent(hash.replace(/^#/, "")));
  } catch {
    return undefined;
  }
}

/** Opens a web address in a new tab that knows nothing of this one. */
export function openAway(address: string): void {
  const target = targetOf(address);
  if (target) window.open(target.address, "_blank", "noopener,noreferrer");
}
