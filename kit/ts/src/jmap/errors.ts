// SPDX-License-Identifier: MIT
// What can go wrong in JMAP, by level: the whole request is a `KernoidError` (HTTP, RFC 8620, 3.6.1); one method call a
// `MethodError` (3.6.2); one object of a `/set` a `SetError` (5.3); and what the client does not even send, because the
// server's limits forbid it, a `LimitError`.

import type { Id, SetErrorDetails, SetErrorType } from "./types.js";

/** Why a method call failed (RFC 8620, 3.6.2 and the methods' own errors). */
export type MethodErrorType =
  | "serverUnavailable"
  | "serverFail"
  | "serverPartialFail"
  | "unknownMethod"
  | "invalidArguments"
  | "invalidResultReference"
  | "forbidden"
  | "accountNotFound"
  | "accountNotSupportedByMethod"
  | "accountReadOnly"
  | "requestTooLarge"
  | "stateMismatch"
  | "cannotCalculateChanges"
  | "anchorNotFound"
  | "unsupportedSort"
  | "unsupportedFilter"
  | "tooManyChanges"
  | "expandDurationTooLarge"
  | "cannotCalculateOccurrences"
  | (string & {});

/** The server refused a method call. */
export class MethodError extends Error {
  readonly type: MethodErrorType;
  readonly method: string;
  /** Everything the server said about it. */
  readonly details: Record<string, unknown>;

  constructor(method: string, details: Record<string, unknown>) {
    const type = typeof details.type === "string" ? details.type : "serverFail";
    super(`${method}: ${type}${typeof details.description === "string" ? ` – ${details.description}` : ""}`);
    this.name = "MethodError";
    this.type = type;
    this.method = method;
    this.details = details;
  }
}

/** The server did not create, update or destroy one object. */
export class SetError extends Error {
  readonly type: SetErrorType;
  /** The object's id, or the creation id. */
  readonly id: Id;
  readonly details: SetErrorDetails;

  constructor(method: string, id: Id, details: SetErrorDetails) {
    super(`${method}: ${details.type}${details.description ? ` – ${details.description}` : ""}`);
    this.name = "SetError";
    this.type = details.type;
    this.id = id;
    this.details = details;
  }

  /** The properties the server found invalid. */
  get properties(): string[] {
    return this.details.properties ?? [];
  }
}

/** Not sent: it is over a limit the server announces in its session. */
export class LimitError extends Error {
  readonly limit: string;
  readonly max: number;

  constructor(limit: string, max: number, actual: number) {
    super(`${actual} is over the server's ${limit} of ${max}`);
    this.name = "LimitError";
    this.limit = limit;
    this.max = max;
  }
}
