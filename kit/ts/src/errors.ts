// SPDX-License-Identifier: MIT
// kernoid answers errors as problem details (RFC 9457); the SDK throws them as KernoidError.

/** An error as kernoid describes it. */
export interface Problem {
  type: string;
  title: string;
  status: number;
  detail?: string;
  /** Of a JMAP request over a limit (RFC 8620, 3.6.1): which one. */
  limit?: string;
  /** With `urn:kernoid:problem:policy`: the rule of the administration that does not allow it, such as `links.allowed`. */
  policy?: string;
}

/** What a login UI has to do about an error. */
export type ErrorKind =
  /** A fresh login is needed: the session is too old for what was asked. */
  | "login-required"
  /** A second factor is needed: TOTP, a passkey or a recovery code. */
  | "mfa-required"
  /** The application needs the person's consent: show what it asks for, then finish with `consent: true`. */
  | "consent-required"
  /** The answer goes to a program on this device: ask whether the person started the login, then finish with `confirmed: true`. */
  | "confirmation-required"
  /** No valid session, or wrong credentials. */
  | "unauthenticated"
  /** The session may not do this. */
  | "forbidden"
  | "not-found"
  | "conflict"
  | "too-many-attempts"
  | "bad-request"
  | "unavailable";

export class KernoidError extends Error {
  readonly status: number;
  readonly problem: Problem;
  readonly kind: ErrorKind;
  /** Seconds to wait, for `too-many-attempts`. */
  readonly retryAfter: number | undefined;

  constructor(problem: Problem, retryAfter?: number) {
    super(problem.detail ?? problem.title);
    this.name = "KernoidError";
    this.status = problem.status;
    this.problem = problem;
    this.kind = kindOf(problem);
    this.retryAfter = retryAfter;
  }

  /** No answer: the network, the server, or a browser's refusal to let the page read it. */
  static unreachable(cause: unknown): KernoidError {
    const detail = `kernoid cannot be reached: ${String(cause)}`;
    return new KernoidError({ type: "about:blank", title: "Service Unavailable", status: 503, detail });
  }
}

/** The error an HTTP answer describes: its problem details, or what its status says. */
export function problemOf(status: number, statusText: string, body: string, retryAfter: string | null): KernoidError {
  let json: unknown;
  try {
    json = JSON.parse(body);
  } catch {
    // Not kernoid's words – a proxy's page, or nothing.
  }
  const problem: Problem = isProblem(json) ? json : { type: "about:blank", title: statusText || "Error", status };
  const seconds = Number(retryAfter);
  return new KernoidError(problem, Number.isFinite(seconds) && seconds > 0 ? seconds : undefined);
}

function isProblem(value: unknown): value is Problem {
  return typeof value === "object" && value !== null && typeof (value as Problem).status === "number";
}

function kindOf(problem: Problem): ErrorKind {
  if (problem.type === "urn:kernoid:problem:login-required") return "login-required";
  if (problem.type === "urn:kernoid:problem:mfa-required") return "mfa-required";
  if (problem.type === "urn:kernoid:problem:consent-required") return "consent-required";
  if (problem.type === "urn:kernoid:problem:confirmation-required") return "confirmation-required";
  switch (problem.status) {
    case 401:
      return "unauthenticated";
    case 403:
      return "forbidden";
    case 404:
      return "not-found";
    case 409:
      return "conflict";
    case 429:
      return "too-many-attempts";
    case 503:
      return "unavailable";
    default:
      return problem.status >= 500 ? "unavailable" : "bad-request";
  }
}
