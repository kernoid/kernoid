// SPDX-License-Identifier: AGPL-3.0-or-later
// What the pages of digital credentials (KPR 0022, 12) share: their objects as the API answers them, the formats,
// claims and states it knows, and saving text as a file.

import { t } from "../../i18n.js";
import type { Schema } from "../api.svelte.js";

// The API answers with the id of trust configurations, purposes and types, which the views' schemas leave out
// (they skip it when read).
export type Trust = Schema<"TrustView"> & { id: string };
export type Purpose = Omit<Schema<"PurposeView">, "query" | "registrar_dataset"> & {
  id: string;
  query: unknown;
  registrar_dataset?: unknown;
};
export type CredentialType = Schema<"TypeView"> & { id: string };
export type Offer = Schema<"OfferView">;
export type Issued = Schema<"IssuedView">;
export type CredentialKey = Schema<"CredentialKeyView">;
export type StatusList = Schema<"StatusListView">;
export type IssuerSettings = Schema<"IssuerSettingsView">;
export type Deferred = Schema<"DeferredView">;

/** The formats of credentials kernoid reads and issues (KPR 0022, 3). */
export const FORMATS: [string, string][] = [
  ["dc+sd-jwt", "SD-JWT VC"],
  ["mso_mdoc", "ISO mdoc"],
];

export const formatName = (format: string) => FORMATS.find(([value]) => value === format)?.[1] ?? format;

/** What kernoid knows of an account and puts into its credentials (KPR 0022, 10.1). */
export const CLAIMS: [string, string][] = [
  ["tenant", "Tenant (id and name)"],
  ["name", "Display name"],
  ["email", "Mail address"],
  ["roles", "Roles of the account"],
];

/** The states of an issued credential in its status list. */
export const VALID = 0;
export const REVOKED = 1;
export const SUSPENDED = 2;

export function statusName(status: number): string {
  if (status === VALID) return t("valid");
  if (status === REVOKED) return t("revoked");
  if (status === SUSPENDED) return t("suspended");
  return String(status);
}

/** Text the browser saves as a file. */
export function download(name: string, text: string, type = "application/x-pem-file"): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/** The certificates of a PEM text, each with its BEGIN and END lines. */
export function certificates(text: string): string[] {
  return text.match(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g)?.map((pem) => `${pem.trim()}\n`) ?? [];
}

/** The non-empty lines of a text, trimmed. */
export const lines = (text: string): string[] =>
  text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);

/** Claim paths as lines, their parts separated by " / ", and back. */
export const pathLines = (paths: string[][] | null | undefined) => (paths ?? []).map((path) => path.join(" / ")).join("\n");
export const toPaths = (text: string): string[][] =>
  text
    .split("\n")
    .map((line) =>
      line
        .split("/")
        .map((part) => part.trim())
        .filter(Boolean),
    )
    .filter((path) => path.length > 0);

/** A lifetime in seconds as days. */
export function days(seconds: number): string {
  const value = seconds / 86400;
  if (value === 1) return t("1 day");
  return t("{days} days", { days: value.toLocaleString(undefined, { maximumFractionDigits: 2 }) });
}
