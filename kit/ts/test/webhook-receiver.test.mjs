// SPDX-License-Identifier: MIT
// The example receiver of the documentation, run as it is. JavaScript, since the SDK does without Node's types.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

import { afterEach, describe, expect, it } from "vitest";

const SECRET = "whsec_plJ3nmyCDGBKInavdOK15jsl";

describe("the example receiver", () => {
  const path = fileURLToPath(new URL("../examples/webhooks/receiver.mjs", import.meta.url));
  let running;
  afterEach(() => running?.kill());

  it("is the one in the documentation", () => {
    const code = readFileSync(path, "utf8").split("\n").slice(1).join("\n");
    const docs = readFileSync(new URL("../../../docs/connect-your-app.md", import.meta.url), "utf8");
    expect(docs).toContain(code);
  });

  it("takes a delivery once, and nothing forged", async () => {
    running = spawn(process.execPath, [path], {
      env: { ...process.env, WEBHOOK_SECRET: SECRET, PORT: "0" },
      stdio: ["ignore", "pipe", "inherit"],
    });
    const lines = createInterface({ input: running.stdout })[Symbol.asyncIterator]();
    const port = /listening (\d+)/.exec((await lines.next()).value)[1];
    const body = '{"type":"account.added","timestamp":"2027-01-12T09:30:00Z","data":{"aggregate":{"type":"account","id":"a1"}}}';
    const at = String(Math.floor(Date.now() / 1000));
    const bytes = Uint8Array.from(atob(SECRET.slice(6)), (character) => character.charCodeAt(0));
    const key = await crypto.subtle.importKey("raw", bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`m1.${at}.${body}`)));
    const headers = { "webhook-id": "m1", "webhook-timestamp": at, "webhook-signature": `v1,${btoa(String.fromCharCode(...mac))}` };
    const send = async (sent) =>
      (await fetch(`http://127.0.0.1:${port}/`, { method: "POST", headers, body: sent })).status;
    expect(await send(body.replace("a1", "a2"))).toBe(401);
    expect(await send("x".repeat(9000))).toBe(413);
    expect([await send(body), await send(body)]).toEqual([204, 204]);
    expect((await lines.next()).value).toBe("account.added account a1");
  });
});
