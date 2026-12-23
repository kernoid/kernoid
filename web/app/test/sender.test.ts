// SPDX-License-Identifier: AGPL-3.0-or-later
// Whom an encrypted email is shown to be from, with the WebAssembly build: the address it was delivered from, whatever
// it says inside, and an answer goes there (KPR 0006, 5.4).
import { type Keyring as Ring, initSync, Keyring } from "@kernoid/e2e";
import { afterEach, beforeAll, expect, it, vi } from "vitest";

import wasm from "../../e2e/dist/kernoid_e2e_bg.wasm?url&inline";

const held = vi.hoisted(() => ({ ring: undefined as unknown, keys: {} as Record<string, string[]>, asked: [] as string[] }));
vi.mock("../src/e2e/e2e.svelte.js", () => ({
  OPENPGP: "openpgp",
  base64: () => "",
  e2e: {},
  unlockedRing: async () => held.ring,
  lookup: async (_jmap: unknown, addresses: string[]) => {
    held.asked.push(...addresses);
    return new Map(addresses.map((address) => [address, held.keys[address] ?? []]));
  },
}));

import type { Jmap } from "../src/jmap.js";
import { type Address, answered, email } from "../src/mail/model.js";

let eve: Ring;
let eveKey: string;
let bobKey: string;
beforeAll(() => {
  initSync({ module: Uint8Array.from(atob(wasm.slice(wasm.indexOf(",") + 1)), (c) => c.charCodeAt(0)) });
  eve = new Keyring();
  const bob = new Keyring();
  eveKey = eve.generate("compatible", ["eve@evil.example"]);
  bobKey = bob.generate("compatible", ["bob@x.example"]);
  eve.addPublic(bob.publicKey(bobKey));
  bob.addPublic(eve.publicKey(eveKey));
  held.ring = bob;
  held.keys = { "eve@evil.example": [eveKey] };
});
afterEach(() => {
  vi.unstubAllGlobals();
  held.asked = [];
});

const EVE: Address = { name: null, email: "eve@evil.example" };
const BOSS: Address = { name: "The Boss", email: "boss@x.example" };

/** What Bob's page makes of a message Eve wrote and signed, delivered from `from`. */
async function read(headers: string, from: Address[] | null) {
  const message = eve.encryptMessage(new TextEncoder().encode(`${headers}\r\nSubject: Invoice\r\n\r\nPay this.\r\n`), [bobKey], eveKey);
  vi.stubGlobal("fetch", async () => new Response(message.slice()));
  const found = { id: "m", blobId: "b", from, to: [], replyTo: null, "kernoid:encrypted": true };
  const jmap = { session: { capabilities: {}, accounts: {} }, downloadPath: () => "/m", call: async () => ({ list: [found] }) } as unknown as Jmap;
  const opened = await email(jmap, "a", "m");
  if (!opened) throw new Error("not read");
  return opened;
}

it("a message that names somebody else inside is from whom it was delivered from, with a warning", async () => {
  const opened = await read("From: The Boss <boss@x.example>\r\nReply-To: boss@x.example\r\nTo: bob@x.example, boss@x.example\r\nCc: carol@x.example", [EVE]);
  expect(opened.subject).toBe("Invoice");
  expect(opened.from).toEqual([EVE]);
  // Eve's signature it is, and nothing says it is the boss's.
  expect(opened.sealed).toEqual({ locked: false, signed: true, verified: true, claimed: [BOSS] });
  expect(held.asked).toEqual(["eve@evil.example"]);
  expect(answered(opened, false)).toEqual({ to: [EVE], cc: [] });
  expect(answered(opened, true).cc.map((address) => address.email)).toEqual(["bob@x.example", "carol@x.example"]);
});

it("the name inside shows, and Reply-To holds, when the address is the one delivered from", async () => {
  const opened = await read("From: Eve <eve@evil.example>\r\nReply-To: office@evil.example\r\nTo: bob@x.example", [EVE]);
  expect(opened.from).toEqual([{ name: "Eve", email: "eve@evil.example" }]);
  expect(opened.sealed).toMatchObject({ verified: true, claimed: null });
  expect(answered(opened, false).to.map((address) => address.email)).toEqual(["office@evil.example"]);
});

it("a message without a sender outside is nobody's", async () => {
  const opened = await read("From: The Boss <boss@x.example>\r\nTo: bob@x.example", null);
  expect(opened.from).toEqual([]);
  expect(opened.sealed).toMatchObject({ verified: false, claimed: [BOSS] });
  expect(answered(opened, true).to).toEqual([]);
});
