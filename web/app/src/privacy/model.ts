// SPDX-License-Identifier: AGPL-3.0-or-later
// Requests about what is kept of a person (KPR 0020, 4): what they are called, how far they are, and what can still be
// done about them – for the person's own page and the administrators'.

import type { Schema } from "../admin/api.svelte.js";
import { t } from "../i18n.js";

export type Request = Schema<"PrivacyRequestView">;
export type RequestKind = "export" | "erase" | "restrict" | "release";

const day = (date: string): string => new Date(date).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

export function kindText(kind: string): string {
  if (kind === "export") return t("Copy of the data");
  if (kind === "erase") return t("Erasure");
  if (kind === "restrict") return t("Restriction");
  if (kind === "release") return t("End of a restriction");
  return kind;
}

/** Whether something is still to happen. */
export const isOpen = (request: Request): boolean => request.state !== "done" && request.state !== "withdrawn";

/** Whether the archive of an export can be fetched. */
export const isReady = (request: Request, now = Date.now()): boolean =>
  request.kind === "export" && request.state === "done" && !!request.export_expires && Date.parse(request.export_expires) > now;

/** One withdraws what one asked for oneself, as long as one can log in: until an erasure waits. */
export const canWithdrawOwn = (request: Request, account: string): boolean =>
  request.can_withdraw && request.state !== "waiting" && request.requested_by === `account:${account}`;

/** The id of what a hold is to cover, as someone pastes it: alone, or as the last one of a link to it in this app. */
export function objectId(text: string): string | undefined {
  const parts = text.trim().split(/[/#?&=\s]+/).filter(Boolean).map((part) => {
    try {
      return decodeURIComponent(part);
    } catch {
      return part;
    }
  });
  return parts.length === 1 ? parts[0] : parts.filter((part) => /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(part)).at(-1);
}

/** How far it is, in words. */
export function stateText(request: Request, now = Date.now()): string {
  const { kind, state } = request;
  if (state === "withdrawn") return t("withdrawn");
  if (state === "requested" || state === "checked") return t("begins within minutes");
  if (kind === "export") {
    if (state !== "done") return t("is being put together");
    return isReady(request, now) ? t("ready until {date}", { date: day(request.export_expires ?? "") }) : t("no longer kept");
  }
  if (kind === "erase") {
    // Without a grace period, or once it is over, the next round of the worker erases.
    if (state === "waiting" && request.grace_ends && Date.parse(request.grace_ends) <= now) return t("out of use; erased for good within minutes");
    if (state === "waiting") return request.grace_ends ? t("out of use; erased for good on {date}", { date: day(request.grace_ends) }) : t("out of use");
    if (state === "restricted") {
      return request.held_until ? t("kept by a hold until {date}, out of use", { date: day(request.held_until) }) : t("kept by a hold, out of use");
    }
    return state === "done" ? t("erased") : t("is being erased");
  }
  if (state !== "done") return t("under way");
  return kind === "restrict" ? t("out of use") : t("done");
}

/** A kind of data, as the inventory names it. */
export function dataText(kind: string): string {
  const names: Record<string, string> = {
    account: t("Account and logins"),
    mail: t("Mail"),
    calendars: t("Calendars and tasks"),
    contacts: t("Contacts"),
    files: t("Files"),
    notifications: t("Notifications"),
    spaces: t("End-to-end encrypted spaces"),
    "mail.trash": t("Trash of mail"),
    "mail.junk": t("Junk mail"),
    "files.trash": t("Trash of files"),
  };
  return names[kind] ?? kind;
}

/** The text of a consent in the language asked for, else in English, else in whichever there is. */
export function inLanguage(texts: Record<string, string>, language: string): string {
  return texts[language] ?? texts.en ?? Object.values(texts)[0] ?? "";
}
