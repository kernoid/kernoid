// SPDX-License-Identifier: AGPL-3.0-or-later
// The settings of a SAML application as text fields show them, and back.

import type { Schema } from "./api.svelte.js";

export type SamlApplication = Schema<"SamlAppView">;
type Attribute = NonNullable<SamlApplication["attributes"]>[number];
type Acs = SamlApplication["acs_urls"][number];

/// Where Responses go, one address per line.
export function acsText(addresses: Acs[]): string {
  return addresses.map((acs) => acs.url).join("\n");
}

/// Addresses keep the number the service calls them by; new ones get the next free one.
export function acsFrom(text: string, before: Acs[]): Acs[] {
  const known = new Map(before.map((acs) => [acs.url, acs.index ?? 0]));
  const urls = [...new Set(text.split(/\s+/).filter(Boolean))];
  const taken = new Set(urls.flatMap((url) => known.get(url) ?? []));
  let next = 0;
  return urls.map((url) => {
    let index = known.get(url);
    if (index === undefined) {
      while (taken.has(next)) next += 1;
      index = next;
      taken.add(index);
    }
    return { url, index };
  });
}

/// Attributes, one per line: `name = source`, a fixed text in quotes.
export function attributesText(attributes: Attribute[]): string {
  return attributes.map((attribute) => `${attribute.name} = ${attribute.source === "fixed" ? `"${attribute.fixed ?? ""}"` : attribute.source}`).join("\n");
}

/// Attributes keep the format and the friendly name they had under their name; a new one whose name is a URI says so.
/// The name may contain `=` itself, as URIs do: the last ` = ` counts, before a fixed text the first one in front of it.
export function attributesFrom(text: string, before: Attribute[]): Attribute[] {
  const known = new Map(before.map((attribute) => [attribute.name, attribute]));
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const [, name, fixed, source] = /^(.*?)\s*=\s*"(.*)"$/.exec(line) ?? spread(/^(.*?)\s*=\s*([a-z_]*)$/.exec(line)) ?? [line, line, undefined, ""];
      const earlier = known.get(name ?? "");
      return {
        name: name ?? "",
        name_format: earlier?.name_format ?? (/^(urn:|https?:)/.test(name ?? "") ? "uri" : "basic"),
        friendly_name: earlier?.friendly_name ?? null,
        source: fixed === undefined ? (source ?? "") : "fixed",
        fixed: fixed ?? null,
      };
    });
}

function spread(found: RegExpExecArray | null): [string, string | undefined, undefined, string | undefined] | undefined {
  return found ? [found[0], found[1], undefined, found[2]] : undefined;
}

/// PEM certificates in one field.
export function certificatesFrom(text: string): string[] {
  return text ? text.split(/\n(?=-----BEGIN)/) : [];
}
