// SPDX-License-Identifier: MIT
// The SDK against a real kernoid: `ONLY=typescript scripts/client-check.sh` starts one and names it in the environment;
// without it these tests are skipped.
//
// OPEN: tasks. The server refuses their capability until it is built (KPR 0004, 10 to 21); the test at the end says so,
// and has to become one of lists, tasks and their changes then.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import {
  basic,
  bearer,
  BrowserLogin,
  CALENDARS,
  CONTACTS,
  FILENODE,
  JmapClient,
  type Listener,
  LoginClient,
  LoginRequiredError,
  MAIL,
  type StateChange,
  TASKS,
} from "../src/index.js";

interface Dns {
  lookup: (...args: unknown[]) => unknown;
}
declare const process: { env: Record<string, string | undefined>; getBuiltinModule(name: "node:dns"): Dns };

const server = process.env.KERNOID_TEST_SERVER ?? "";
const address = process.env.KERNOID_TEST_ADDRESS ?? "";
const password = process.env.KERNOID_TEST_PASSWORD ?? "";

// A debug build takes its time over passwords, and Basic sends one with every request.
describe.skipIf(!server)("against kernoid", { timeout: 60_000 }, () => {
  const client = server ? new JmapClient({ server, auth: basic(address, password) }) : (undefined as never);
  const stamp = Date.now().toString(36);
  const dns = process.getBuiltinModule("node:dns");
  const { lookup } = dns;

  beforeAll(() => {
    // Not every system finds `<name>.localhost` by itself; a browser does.
    dns.lookup = (name, ...rest) => lookup(String(name).endsWith(".localhost") ? "127.0.0.1" : name, ...rest);
  });
  afterAll(() => {
    dns.lookup = lookup;
  });

  it("reads the session and its limits", async () => {
    const session = await client.session();
    expect(session.username).toBe(address);
    expect((await client.limits()).maxCallsInRequest).toBeGreaterThan(0);
    expect(await client.call("Core/echo", { hello: "world" })).toEqual({ hello: "world" });
    await expect(client.account("urn:nothing")).rejects.toThrow("no account");
  });

  it("refuses a wrong password", async () => {
    // Not Alice's address: guesses at it would lock her out.
    const wrong = new JmapClient({ server, auth: basic(`nobody-${stamp}@firma.test`, "wrong") });
    await expect(wrong.session()).rejects.toMatchObject({ kind: "unauthenticated" });
  });

  it("keeps mail in step", async () => {
    const account = await client.account(MAIL);
    const box = await client.create("Mailbox", account, { name: `SDK ${stamp}` });
    const emails = client.sync("Email", account, {
      properties: ["subject", "keywords", "mailboxIds"],
      only: { filter: { inMailbox: box.id }, keeps: (email) => box.id in email.mailboxIds },
    });
    expect(await emails.pull()).toEqual({ changed: [], removed: [], reset: true });

    const message = `From: a@x.example\r\nTo: ${address}\r\nSubject: Hello ${stamp}\r\nMessage-ID: <${stamp}@x.example>\r\n\r\nHi!\r\n`;
    const progress: number[] = [];
    const upload = await client.upload(account, message, {
      type: "message/rfc822",
      onProgress: (done) => progress.push(done),
    });
    expect(progress.at(-1)).toBe(message.length);
    const imported = await client.call("Email/import", {
      accountId: account,
      emails: { new: { blobId: upload.blobId, mailboxIds: { [box.id]: true } } },
    });
    const id = imported.created?.new?.id ?? "";
    expect(await emails.pull()).toEqual({ changed: [id], removed: [], reset: false });
    expect(emails.objects.get(id)).toMatchObject({ subject: `Hello ${stamp}`, keywords: {} });

    const batch = client.batch();
    const query = batch.call("Email/query", { accountId: account, filter: { inMailbox: box.id } });
    const got = batch.call("Email/get", {
      accountId: account,
      ids: query.ref("/ids"),
      properties: ["textBody", "bodyValues", "blobId", "header:Subject:asText"],
      fetchTextBodyValues: true,
    });
    await batch.send();
    const [email] = got.result.list;
    expect(Object.values(email?.bodyValues ?? {})[0]?.value.trim()).toBe("Hi!");
    expect(email?.["header:Subject:asText"]).toBe(`Hello ${stamp}`);
    const blob = await client.download(account, email?.blobId ?? "", { type: "message/rfc822" });
    expect(await blob.text()).toBe(message);

    await client.update("Email", account, id, { "keywords/$seen": true });
    await emails.pull();
    expect(emails.objects.get(id)?.keywords).toEqual({ $seen: true });

    await expect(client.destroy("Mailbox", account, box.id)).rejects.toMatchObject({ type: "mailboxHasEmail" });
    await client.destroy("Email", account, id);
    expect(await emails.pull()).toEqual({ changed: [], removed: [id], reset: false });
    await client.destroy("Mailbox", account, box.id);
    // A state the server never gave out.
    expect(await client.changes("Email", account, "not-a-state")).toBeUndefined();
  });

  it("keeps calendars in step, and expands what recurs", async () => {
    const account = await client.account(CALENDARS);
    const calendar = await client.create("Calendar", account, { name: `SDK ${stamp}`, color: "#0f7f52" });
    const events = client.sync("CalendarEvent", account);
    await events.pull();
    const event = await client.create("CalendarEvent", account, {
      calendarIds: { [calendar.id]: true },
      title: "Stand-up",
      start: "2027-01-04T09:00:00",
      timeZone: "Europe/Berlin",
      duration: "PT15M",
      recurrenceRule: { frequency: "daily", count: 5 },
    });
    expect(await events.pull()).toMatchObject({ changed: [event.id], reset: false });
    expect(events.objects.get(event.id)).toMatchObject({ title: "Stand-up", utcStart: "2027-01-04T08:00:00Z" });
    const days = await client.call("CalendarEvent/query", {
      accountId: account,
      filter: { inCalendar: calendar.id, after: "2027-01-05T00:00:00Z", before: "2027-01-08T00:00:00Z" },
      expandRecurrences: true,
    });
    expect(days.ids).toHaveLength(3);
    const instance = await client.call("CalendarEvent/get", { accountId: account, ids: days.ids.slice(0, 1) });
    expect(instance.list[0]).toMatchObject({ baseEventId: event.id, start: "2027-01-05T09:00:00" });
    await expect(client.destroy("Calendar", account, calendar.id)).rejects.toMatchObject({ type: "calendarHasEvent" });
    await client.call("Calendar/set", { accountId: account, destroy: [calendar.id], onDestroyRemoveEvents: true });
    expect(await events.pull()).toMatchObject({ removed: [event.id] });
  });

  it("keeps contacts and files", async () => {
    const contacts = await client.account(CONTACTS);
    const [book] = (await client.call("AddressBook/get", { accountId: contacts })).list;
    const card = await client.create("ContactCard", contacts, {
      addressBookIds: { [book?.id ?? ""]: true },
      name: { full: `Ada ${stamp}` },
      emails: { e1: { address: `${stamp}@x.example` } },
    });
    const found = await client.call("ContactCard/query", { accountId: contacts, filter: { email: `${stamp}@x` } });
    expect(found.ids).toEqual([card.id]);
    await client.destroy("ContactCard", contacts, card.id);

    const files = await client.account(FILENODE);
    const folder = await client.create("FileNode", files, { "@type": "Directory", name: stamp, parentId: null });
    const { blobId } = await client.upload(files, "content", { type: "text/plain" });
    const file = { "@type": "File", name: "a.txt", parentId: folder.id, blobId } as const;
    const node = await client.create("FileNode", files, file);
    await expect(client.create("FileNode", files, file)).rejects.toMatchObject({
      type: "alreadyExists",
      details: { existingId: node.id },
    });
    const part = await client.open(files, blobId, { range: "bytes=0-2" });
    expect(await part.text()).toBe("con");
    await client.call("FileNode/set", { accountId: files, destroy: [folder.id], onDestroyRemoveChildren: true });
  });

  it("hears of changes", async () => {
    const account = await client.account(MAIL);
    const heard: StateChange[] = [];
    let listener: Listener | undefined;
    try {
      listener = client.listen({ types: ["Mailbox"], onChange: (changed) => heard.push(changed) });
      // The current states come first.
      await vi.waitFor(() => expect(heard).toHaveLength(1), { timeout: 10_000 });
      const box = await client.create("Mailbox", account, { name: `Push ${stamp}` });
      await vi.waitFor(() => expect(heard).toHaveLength(2), { timeout: 10_000 });
      expect(Object.keys(heard[1]?.[account] ?? {})).toEqual(["Mailbox"]);
      await client.destroy("Mailbox", account, box.id);
    } finally {
      listener?.close();
    }
  });

  it("logs a web app in, renews its tokens and logs it out", async () => {
    // The application every instance has for kernoid's own apps, whose redirect URI is this machine, any port.
    const discovery = (await (await fetch(`${server}/.well-known/openid-configuration`)).json()) as {
      kernoid_apps_client_id: string;
    };
    const redirectUri = "http://127.0.0.1:47614/oauth";
    let left = "";
    const memory = () => {
      const values = new Map<string, string>();
      return {
        getItem: (key: string) => values.get(key) ?? null,
        setItem: (key: string, value: string) => void values.set(key, value),
        removeItem: (key: string) => void values.delete(key),
      };
    };
    vi.stubGlobal("sessionStorage", memory());
    vi.stubGlobal("localStorage", memory());
    vi.stubGlobal("location", { href: redirectUri, assign: (url: string) => (left = url) });
    vi.stubGlobal("history", { state: null, replaceState: () => undefined });
    try {
      const login = new BrowserLogin({
        issuer: server,
        clientId: discovery.kernoid_apps_client_id,
        redirectUri,
        scopes: ["profile", "email", "urn:kernoid:data"],
      });
      await login.login({ appState: "here" });

      // The person at kernoid's login UI.
      const person = new LoginClient({ baseUrl: server });
      await person.login(address, password);
      const toLogin = await fetch(left, { redirect: "manual" });
      const request = toLogin.headers.get("location")?.split("authRequest=")[1] ?? "";
      const callback = await person.finishAuthRequest(request);

      vi.stubGlobal("location", { href: callback, assign: (url: string) => (left = url) });
      expect(await login.start()).toEqual({ loggedIn: true, appState: "here" });
      expect(await login.oidc.userinfo(await login.accessToken())).toMatchObject({
        sub: login.claims?.sub,
        email: address,
      });
      const app = new JmapClient({ server, auth: login });
      expect((await app.session()).username).toBe(address);

      const first = await login.header();
      expect(await login.refused(first)).toBe(true);
      expect(await login.header()).not.toBe(first);
      expect((await app.session({ refresh: true })).username).toBe(address);

      const last = (await login.header()).slice("Bearer ".length);
      await login.logout();
      expect(left).toContain("/end_session?id_token_hint=");
      await expect(app.session({ refresh: true })).rejects.toBeInstanceOf(LoginRequiredError);
      const old = new JmapClient({ server, auth: bearer(last) });
      await expect(old.session()).rejects.toMatchObject({ kind: "unauthenticated" });
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it("OPEN: has no tasks yet", async () => {
    const session = await client.session({ refresh: true });
    expect(session.capabilities).not.toHaveProperty(TASKS);
    const refused = client.call("TaskList/get", { accountId: await client.account(MAIL) });
    await expect(refused).rejects.toMatchObject({
      problem: { type: "urn:ietf:params:jmap:error:unknownCapability" },
    });
  });
});
