// SPDX-License-Identifier: AGPL-3.0-or-later
// Webhooks as the administration shows them (KPR 0024, 3): the types of events in groups with words, and what became of
// a delivery. A type this version does not know yet is shown by its name.

import { t } from "../i18n.js";
import type { Schema } from "./api.svelte.js";

export type Webhook = Schema<"WebhookView">;
export type Delivery = Schema<"WebhookDeliveryView">;

/** The type that stands for every type. */
export const ALL = "*";
/** The type of a test, which is not subscribed to: a test goes to its webhook whatever that wants. */
const TEST = "webhook.test";

const GROUPS: Record<string, () => string> = {
  account: () => t("Accounts"),
  service_account: () => t("Service accounts"),
  group: () => t("Groups"),
  domain: () => t("Domains"),
  role: () => t("Roles"),
  project: () => t("Projects"),
  authorization: () => t("Project roles"),
  application: () => t("Applications"),
  tenant: () => t("Tenants"),
  instance: () => t("Instance"),
};

const VERBS: Record<string, () => string> = {
  added: () => t("added"),
  changed: () => t("changed"),
  removed: () => t("removed"),
  deactivated: () => t("deactivated"),
  reactivated: () => t("reactivated"),
  erased: () => t("erased"),
  verified: () => t("verified"),
  granted: () => t("granted"),
  revoked: () => t("revoked"),
  secret_added: () => t("secret added"),
  secret_removed: () => t("secret removed"),
  member_added: () => t("member added"),
  member_removed: () => t("member removed"),
};

export interface EventGroup {
  name: string;
  types: { type: string; text: string }[];
}

/** The types to choose from, by what they are about. A tenant's webhook hears nothing of the instance itself. */
export function eventGroups(types: readonly string[], scope: Webhook["scope"]): EventGroup[] {
  const groups = new Map<string, EventGroup>();
  for (const type of types) {
    const [about = type, verb = ""] = type.split(".");
    if (type === TEST || (scope === "tenant" && about === "instance")) continue;
    const group = groups.get(about) ?? { name: GROUPS[about]?.() ?? about, types: [] };
    group.types.push({ type, text: VERBS[verb]?.() ?? type });
    groups.set(about, group);
  }
  return [...groups.values()];
}

/** What a webhook hears of, in short. */
export function eventsText(events: readonly string[]): string {
  if (events.includes(ALL)) return t("all events");
  return events.length === 1 ? (events[0] ?? "") : t("{count} types of events", { count: events.length });
}

const ERRORS: Record<string, () => string> = {
  refused: () => t("the address is not public"),
  connect: () => t("no connection"),
  tls: () => t("its certificate was not accepted"),
  timeout: () => t("no answer within 15 seconds"),
  redirect: () => t("it sent kernoid elsewhere, which is not followed"),
};

/** What the receiver answered at the last attempt, or why there was no answer; empty before the first. */
export function answerText(delivery: Pick<Delivery, "status" | "error">): string {
  if (delivery.error) return ERRORS[delivery.error]?.() ?? t("no usable answer ({error})", { error: delivery.error });
  return delivery.status ? t("answer {status}", { status: delivery.status }) : "";
}

/** Whether it can be sent again: only what has ended, one way or the other. */
export const canRedeliver = (delivery: Pick<Delivery, "state">): boolean => delivery.state !== "waiting";

/** The body, laid out for reading; as it is if it is no JSON. */
export function pretty(body: string): string {
  try {
    return JSON.stringify(JSON.parse(body), null, 2);
  } catch {
    return body;
  }
}
