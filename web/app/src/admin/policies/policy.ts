// SPDX-License-Identifier: AGPL-3.0-or-later
// Policies (KPR 0027) as the administration shows them: the texts of their values, and what stricter values are left
// under those above. kernoid checks every value again.

import { counted, locale, t } from "../../i18n.js";
import type { Schema } from "../api.svelte.js";
import { bytes } from "../ui.svelte.js";

export type PolicyView = Schema<"PolicyView">;
export type Preview = Schema<"PreviewView">;

/** What the values of a policy are (`kernoid_core::policy::Kind`). */
export type Kind =
  | { type: "allowed" }
  | { type: "required" }
  | { type: "at_most" | "at_least"; unit: string; least: number; most: number }
  | { type: "one_of"; words: string[] }
  | { type: "blocked"; format?: string }
  | { type: "only"; words: string[] };

export const kindOf = (policy: PolicyView) => policy.kind as unknown as Kind;

/** A text of the policy in the reader's language, or in English. */
export function textOf(texts: Record<string, string>): string {
  return texts[locale.slice(0, 2)] ?? texts.en ?? "";
}

const GROUPS: [string, () => string][] = [
  ["links", () => t("Links to files")],
  ["files", () => t("Files")],
  ["uploads", () => t("Uploads")],
  ["login", () => t("Logging in")],
  ["sessions", () => t("Logging in")],
  ["passwords", () => t("Passwords")],
  ["app_passwords", () => t("Passwords")],
  ["mail", () => t("Mail")],
];

/** In which order kernoid's stand; those it does not name come after them, by name. */
const ORDER = [
  "links.allowed",
  "links.expiry_required",
  "links.max_days",
  "links.password_required",
  "links.download",
  "links.drop_box",
  "files.active_content",
  "uploads.max_bytes",
  "uploads.blocked_types",
  "login.methods",
  "login.second_factor",
  "sessions.max_hours",
  "sessions.idle_minutes",
  "passwords.min_length",
  "passwords.refuse_guessable",
  "app_passwords.allowed",
  "mail.forwarding",
];

/** The policies under their headings; a program's under its name. */
export function grouped(policies: PolicyView[]): [string, PolicyView[]][] {
  const at = (policy: PolicyView) => {
    const place = ORDER.indexOf(policy.name);
    return place < 0 ? ORDER.length : place;
  };
  const sorted = [...policies].sort((a, b) => at(a) - at(b) || a.name.localeCompare(b.name));
  const groups = new Map<string, PolicyView[]>();
  for (const policy of sorted) {
    const first = policy.name.split(".")[0] ?? "";
    const heading = policy.program ?? GROUPS.find(([name]) => name === first)?.[1]() ?? first;
    groups.set(heading, [...(groups.get(heading) ?? []), policy]);
  }
  return [...groups];
}

function word(text: string): string {
  const known: Record<string, () => string> = {
    show: () => t("show a cleaned copy"),
    download: () => t("only download"),
    hide: () => t("do not give them to people with a link"),
    password: () => t("password"),
    passkey: () => t("passkey"),
    provider: () => t("another identity provider"),
    credential: () => t("digital credential"),
  };
  return known[text]?.() ?? text;
}
export const wordOf = word;

export function unitOf(unit: string): string {
  const known: Record<string, () => string> = {
    days: () => t("days"),
    hours: () => t("hours"),
    minutes: () => t("minutes"),
    characters: () => t("characters"),
    bytes: () => t("bytes"),
  };
  return known[unit]?.() ?? "";
}

/** A value as people read it. */
export function valueText(policy: PolicyView, value: unknown): string {
  const kind = kindOf(policy);
  switch (kind.type) {
    case "allowed":
      return value === true ? t("allowed") : t("not allowed");
    case "required":
      return value === true ? t("required") : t("not required");
    case "at_most":
    case "at_least": {
      if (typeof value !== "number") return t("no limit");
      const amount = kind.unit === "bytes" ? bytes(value) : amountOf(value, kind.unit);
      return kind.type === "at_most" ? t("at most {amount}", { amount }) : t("at least {amount}", { amount });
    }
    case "one_of":
      return word(String(value));
    case "blocked": {
      const words = value as string[];
      return words.length === 0 ? t("none blocked") : words.join(", ");
    }
    case "only": {
      const words = value as string[];
      return kind.words.every((each) => words.includes(each)) ? t("all") : words.map(word).join(", ") || t("none");
    }
  }
}

function amountOf(value: number, unit: string): string {
  if (unit === "days") return counted(value, "one day", "{count} days");
  if (unit === "hours") return counted(value, "one hour", "{count} hours");
  if (unit === "minutes") return counted(value, "one minute", "{count} minutes");
  if (unit === "characters") return counted(value, "one character", "{count} characters");
  return value.toLocaleString(locale);
}

/** Who made what holds as strict as it is. */
export function originText(policy: PolicyView): string {
  switch (policy.effective.origin) {
    case "operator":
      return t("set by the operator");
    case "tenant":
      return t("set for the tenant");
    case "place":
      return t("set for this place");
    default:
      return t("default");
  }
}

/** Whether nothing stricter is left here: what holds above is as strict as the policy gets. */
export function closed(policy: PolicyView, level: string): boolean {
  if (level === "operator") return false;
  const above = policy.above.value as unknown;
  const kind = kindOf(policy);
  switch (kind.type) {
    case "allowed":
      return above === false;
    case "required":
      return above === true;
    case "at_most":
      return above === kind.least;
    case "at_least":
      return above === kind.most;
    case "one_of":
      return above === kind.words.at(-1);
    case "blocked":
      return false;
    case "only":
      return (above as string[]).length <= 1;
  }
}

/** The words of a policy that may be chosen here, under those above. */
export function choices(policy: PolicyView, level: string): string[] {
  const kind = kindOf(policy);
  if (kind.type === "one_of") {
    return level === "operator" ? kind.words : kind.words.slice(kind.words.indexOf(String(policy.above.value)));
  }
  if (kind.type === "only") {
    return level === "operator" ? kind.words : kind.words.filter((each) => (policy.above.value as unknown as string[]).includes(each));
  }
  return [];
}

/** What a change does to the links there are, in a sentence; nothing where it touches none. */
export function touched(links: Preview["links"]): string[] {
  if (!links) return [];
  const said: string[] = [];
  if (links.closed) said.push(counted(links.closed, "One link closes.", "{count} links close."));
  if (links.shortened) said.push(counted(links.shortened, "One link ends earlier.", "{count} links end earlier."));
  if (links.narrowed) said.push(counted(links.narrowed, "One link lets people do less.", "{count} links let people do less."));
  if (links.opened) said.push(counted(links.opened, "One closed link opens again.", "{count} closed links open again."));
  return said.length ? said : [t("No link is affected.")];
}
