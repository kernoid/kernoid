// SPDX-License-Identifier: AGPL-3.0-or-later
// The service worker shows each new email once.
import { expect, it } from "vitest";

import code from "../public/push-worker.js?raw";

it("an email shown already is not shown again, one of the same second is", async () => {
  const listeners = new Map<string, (event: unknown) => void>();
  const shown: string[] = [];
  const self = {
    navigator: { language: "en" },
    addEventListener: (type: string, listener: (event: unknown) => void) => listeners.set(type, listener),
    clients: { matchAll: async () => [] },
    registration: { showNotification: async (_title: string, { tag }: { tag: string }) => void shown.push(tag) },
  };
  const kept = new Map<string, Response>();
  const caches = { open: async () => ({ match: async (key: string) => kept.get(key)?.clone(), put: async (key: string, value: Response) => void kept.set(key, value) }) };
  const receivedAt = `${new Date(Date.now() - 5000).toISOString().slice(0, 19)}Z`;
  const emails: { id: string; receivedAt: string; mailboxIds: object }[] = [];
  const fetch = async (path: string, init: { body?: string }) => {
    if (path === "/jmap/session") return Response.json({ apiUrl: "https://x.example/jmap/api", primaryAccounts: { "urn:ietf:params:jmap:mail": "a" } });
    // Like the server: `after` includes the time itself.
    const { after } = JSON.parse(init.body ?? "").methodCalls[1][1].filter;
    const list = emails.filter((email) => Date.parse(email.receivedAt) >= Date.parse(after));
    return Response.json({ methodResponses: [["Mailbox/query", { ids: ["inbox"] }, "m"], ["Email/query", { ids: [] }, "q"], ["Email/get", { list }, "g"]] });
  };
  new Function("self", "caches", "fetch", code)(self, caches, fetch);
  const push = async () => {
    let work: Promise<void> | undefined;
    listeners.get("push")?.({
      data: { json: () => ({ "@type": "StateChange", changed: { a: { EmailDelivery: "1" } } }) },
      waitUntil: (promise: Promise<void>) => (work = promise),
    });
    await work;
  };
  emails.unshift({ id: "one", receivedAt, mailboxIds: { inbox: true } });
  await push();
  await push();
  emails.unshift({ id: "two", receivedAt, mailboxIds: { inbox: true } });
  await push();
  await push();
  expect(shown).toEqual(["one", "two"]);
});
