// SPDX-License-Identifier: AGPL-3.0-or-later
// Connected services as the administration shows them (KPR 0023, 9): their states and failures in words, and the form
// of one read into what the API takes.

import { t } from "../i18n.js";
import type { Schema } from "./api.svelte.js";

export type Target = Schema<"ScimTargetView">;
export type TargetObject = Schema<"ScimTargetObjectView">;
export type Preview = Schema<"ScimTargetPreviewView">;
export type Mapping = Schema<"ScimTargetMapping">;

const ERRORS: Record<string, () => string> = {
  unauthorized: () => t("it does not accept the secret"),
  forbidden: () => t("it does not let kernoid do this"),
  token: () => t("no access token was given"),
  refused: () => t("the address is not public"),
  connect: () => t("no connection"),
  tls: () => t("its certificate was not accepted"),
  timeout: () => t("no answer in time"),
  redirect: () => t("it sent kernoid elsewhere, which is not followed"),
  too_many_requests: () => t("it asked to be left alone for a while"),
  too_large: () => t("its answer is too large"),
  answer: () => t("its answer is not SCIM"),
  not_found: () => t("not found there"),
  uniqueness: () => t("somebody has this name there"),
  exists: () => t("somebody has this name there"),
  other_identifier: () => t("belongs to another directory there"),
  several: () => t("more than one fits there"),
  same_id: () => t("the service gives it another's id"),
  no_user_name: () => t("no name to log in with"),
};

/** Why something failed, with the HTTP status if there was one; empty if nothing did. */
export function failureText(status: number | null | undefined, error: string | null | undefined): string {
  if (!status && !error) return "";
  const words = error ? ERRORS[error]?.() : undefined;
  if (words) return words;
  if (status) return t("answer {status}", { status });
  return t("no usable answer ({error})", { error: error ?? "" });
}

/** Whether nothing is sent to it: a draft, or switched off. */
export const isOff = (target: Pick<Target, "state">): boolean => target.state === "draft" || target.state === "off";

const CHANGES: [keyof Schema<"ScimTargetChanges">, () => string][] = [
  ["create", () => t("to create")],
  ["adopt", () => t("to take over")],
  ["change", () => t("to change")],
  ["unchanged", () => t("unchanged")],
  ["deactivate", () => t("to deactivate")],
  ["delete", () => t("to delete")],
  ["conflict", () => t("in conflict")],
  ["unusable", () => t("without a name to log in with")],
];

/** What a preview found of accounts or groups, without what it did not find. */
export function changesText(changes: Schema<"ScimTargetChanges"> | null | undefined): string {
  const parts = changes ? CHANGES.filter(([kind]) => changes[kind].count > 0).map(([kind, text]) => `${changes[kind].count} ${text()}`) : [];
  return parts.join(", ") || t("none");
}

/** A mapping as lines `attribute = source`, a fixed text as `attribute = fixed:text` – and back. */
export const mappingText = (mapping: readonly Mapping[]): string =>
  mapping.map(({ attribute, source, value }) => `${attribute} = ${source}${value == null ? "" : `:${value}`}`).join("\n");

export function mappingOf(text: string): Mapping[] {
  return text
    .split("\n")
    .filter((line) => line.trim())
    .map((line) => {
      const [, attribute, source, value] = /^\s*(\S+)\s*=\s*([a-z_]+)(?::(.*?))?\s*$/.exec(line) ?? [];
      if (!attribute || !source) throw new Error(t("Write each line as attribute = source, not {line}.", { line: line.trim() }));
      return { attribute, source, ...(value === undefined ? {} : { value }) };
    });
}

/** What the form of a service says, for a new one as for one that is changed. */
export function settingsOf(field: (name: string) => string) {
  const kind = field("auth");
  const user = kind === "bearer" ? {} : { user: field("user") };
  const oauth = kind === "oauth" ? { token_url: field("token_url"), ...(field("scope") ? { scope: field("scope") } : {}) } : {};
  return {
    name: field("name"),
    base_url: field("base_url"),
    auth: { type: kind, ...user, ...oauth },
    everyone: field("everyone") === "yes",
    removal: field("removal"),
    adopt: field("adopt") === "on",
    mapping: mappingOf(field("mapping")),
    removal_limit: Number.parseInt(field("removal_limit"), 10),
  };
}
