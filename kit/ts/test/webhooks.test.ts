// SPDX-License-Identifier: MIT
import { describe, expect, it } from "vitest";

import { verifyWebhook, WebhookError } from "../src/index.js";

// The example of Standard Webhooks, as kernoid's own test has it (`kit/crypt/src/webhook.rs`).
const SECRET = "whsec_plJ3nmyCDGBKInavdOK15jsl";
const BODY = '{"event_type":"ping","data":{"success":true}}';
const NOW = 1731705121;
const HEADERS = {
  "webhook-id": "msg_loFOjxBNrRLzqYUf",
  "webhook-timestamp": String(NOW),
  "webhook-signature": "v1,rAvfW3dJ/X/qxhsaXPOyyCGmRKsaKWcsNccKXlIktD0=",
};
const OTHER = `whsec_${btoa("x".repeat(32))}`;

describe("verifyWebhook", () => {
  it("takes what is signed", async () => {
    const { id, event } = await verifyWebhook(HEADERS, BODY, SECRET, { now: NOW });
    expect([id, event]).toEqual(["msg_loFOjxBNrRLzqYUf", JSON.parse(BODY)]);
    await verifyWebhook(new Headers(HEADERS), new TextEncoder().encode(BODY), [OTHER, SECRET], { now: NOW + 300 });
    // While a secret is replaced there are two signatures; other versions may stand beside them.
    const several = { ...HEADERS, "webhook-signature": `v2,x v1,AAAA ${HEADERS["webhook-signature"]}` };
    await verifyWebhook(several, BODY, SECRET, { now: NOW });
  });

  it("refuses everything else", async () => {
    const refused: [Record<string, string | undefined>, string, string, number][] = [
      [HEADERS, `${BODY} `, SECRET, NOW],
      [HEADERS, BODY, OTHER, NOW],
      [HEADERS, BODY, SECRET, NOW + 301],
      [HEADERS, BODY, SECRET, NOW - 301],
      [{ ...HEADERS, "webhook-id": "msg_other" }, BODY, SECRET, NOW],
      [{ ...HEADERS, "webhook-id": undefined }, BODY, SECRET, NOW],
      [{ ...HEADERS, "webhook-timestamp": "NaN" }, BODY, SECRET, NOW],
      [{ ...HEADERS, "webhook-signature": "" }, BODY, SECRET, NOW],
      [{ ...HEADERS, "webhook-signature": "v1,%%%" }, BODY, SECRET, NOW],
      [{ ...HEADERS, "webhook-signature": HEADERS["webhook-signature"].replace("v1", "v1a") }, BODY, SECRET, NOW],
    ];
    for (const [headers, body, secret, now] of refused) {
      await expect(verifyWebhook(headers, body, secret, { now })).rejects.toThrow(WebhookError);
    }
    await expect(verifyWebhook(HEADERS, BODY, "secret", { now: NOW })).rejects.toThrow(TypeError);
  });
});
