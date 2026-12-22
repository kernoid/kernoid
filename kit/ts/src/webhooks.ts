// SPDX-License-Identifier: MIT
// The receiving end of kernoid's webhooks (KPR 0024, 3), for a program's server: Standard Webhooks 1.0.0, `v1`
// (HMAC-SHA256). Web Crypto only, so it runs in Node, Deno, Bun and workers alike.

/** What a delivery holds: ids only. New fields may come; ignore what you do not know, new types too. */
export interface WebhookEvent {
  /** `account.deactivated`, `group.member_added`, …, or `webhook.test`. */
  type: string;
  /** When it happened (RFC 3339, UTC). */
  timestamp: string;
  data: {
    instance: string;
    /** Null for the instance's own events. */
    tenant: string | null;
    /** What it is about. */
    aggregate: WebhookObject;
    /** Its place among the events of the aggregate: deliveries about one aggregate come in this order. */
    sequence: number;
    /** The account that did it, if one did. */
    actor: string | null;
    /** What else it is about, e.g. the account that joined a group. */
    related: WebhookObject[];
  };
}

export interface WebhookObject {
  type: string;
  id: string;
}

export interface VerifiedWebhook {
  /** The header `webhook-id`: the same if the delivery comes again. Remember it, and do nothing the second time. */
  id: string;
  event: WebhookEvent;
}

/** The delivery is not from kernoid, or too old: answer 401 and do nothing. */
export class WebhookError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WebhookError";
  }
}

export interface VerifyWebhookOptions {
  /** How far `webhook-timestamp` may be from this machine's clock, in seconds: 300. */
  tolerance?: number;
  /** The time, in seconds since 1970 – for tests. */
  now?: number;
}

/**
 * Checks a delivery and reads it. `headers`: a `Headers` or Node's `request.headers`; `body`: the bytes as they came,
 * before any parsing; `secret`: `whsec_…` as shown when the webhook was made – several while it is being replaced.
 */
export async function verifyWebhook(
  headers: Headers | Record<string, string | string[] | undefined>,
  body: string | Uint8Array,
  secret: string | readonly string[],
  options: VerifyWebhookOptions = {},
): Promise<VerifiedWebhook> {
  const header = (name: string): string => {
    const value = headers instanceof Headers ? headers.get(name) : headers[name];
    if (typeof value !== "string" || value === "") throw new WebhookError(`the header ${name} is missing`);
    return value;
  };
  const id = header("webhook-id");
  const time = header("webhook-timestamp");
  const signatures = header("webhook-signature");
  const now = options.now ?? Date.now() / 1000;
  if (!/^[0-9]{1,15}$/.test(time) || Math.abs(now - Number(time)) > (options.tolerance ?? 300)) {
    throw new WebhookError("the timestamp is too far from this machine's clock");
  }
  const bytes = typeof body === "string" ? new TextEncoder().encode(body) : body;
  const start = new TextEncoder().encode(`${id}.${time}.`);
  const signed = new Uint8Array(start.length + bytes.length);
  signed.set(start);
  signed.set(bytes, start.length);
  const secrets = typeof secret === "string" ? [secret] : secret;
  const keys = await Promise.all(secrets.map(importSecret));
  for (const signature of signatures.split(" ")) {
    // Other versions may stand beside `v1`.
    const mac = signature.startsWith("v1,") ? base64(signature.slice(3)) : undefined;
    if (!mac) continue;
    for (const key of keys) {
      // Compares in constant time.
      if (await crypto.subtle.verify("HMAC", key, mac, signed)) {
        return { id, event: JSON.parse(new TextDecoder().decode(bytes)) as WebhookEvent };
      }
    }
  }
  throw new WebhookError("no signature is right");
}

function importSecret(secret: string): Promise<CryptoKey> {
  const bytes = secret.startsWith("whsec_") ? base64(secret.slice("whsec_".length)) : undefined;
  // A mistake of this program, not of the sender.
  if (!bytes || bytes.length < 16) throw new TypeError("a webhook's secret is whsec_ and base64");
  return crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
}

function base64(text: string): Uint8Array<ArrayBuffer> | undefined {
  try {
    return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
  } catch {
    return undefined;
  }
}
