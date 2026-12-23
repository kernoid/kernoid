// SPDX-License-Identifier: AGPL-3.0-or-later
// Changing a contact: what the form does not show stays, in every kind of address book and on the way to another one.
import { beforeEach, describe, expect, it, vi } from "vitest";

import { type AddressBook, type Card, type CardForm, create, update } from "../src/contacts/model.js";
import type { Jmap } from "../src/jmap.js";
import { patched } from "../src/patch.js";

const sealed = vi.hoisted(() => ({ put: [] as unknown[], changed: [] as unknown[], removed: [] as string[], stored: {} as object }));
vi.mock("../src/e2e/sealed.js", () => ({
  sealedEntries: () => Promise.resolve({ locked: false, entries: [] }),
  putSealed: (_jmap: unknown, _using: string, _account: string, book: string, _id: unknown, value: unknown) => {
    sealed.put.push([book, value]);
    return Promise.resolve("new");
  },
  changeSealed: (_jmap: unknown, _using: string, _account: string, _book: string, _id: string, change: (value: object) => object) => {
    sealed.changed.push(change(sealed.stored));
    return Promise.resolve();
  },
  removeSealed: (_jmap: unknown, _using: string, _account: string, _book: string, id: string) => {
    sealed.removed.push(id);
    return Promise.resolve();
  },
}));
beforeEach(() => Object.assign(sealed, { put: [], changed: [], removed: [], stored: {} }));

const book = (accountId: string, id: string, key?: string): AddressBook =>
  ({ id, accountId, name: id, ...(key ? { "kernoid:collectionKey": key } : {}) }) as AddressBook;
const own = book("a", "own");
const work = book("a", "work");
const team = book("b", "team");
const vault = book("a", "vault", "key");
const safe = book("a", "safe", "key");
const books = [own, work, team, vault, safe];

const rich = {
  "@type": "Card",
  version: "1.0",
  uid: "u",
  name: { full: "Dora Beispiel", components: [{ kind: "given", value: "Dora" }, { kind: "surname", value: "Beispiel" }] },
  emails: { e1: { address: "dora@x.example", contexts: { work: true } }, e2: { address: "dora@home.example", contexts: { private: true } } },
  phones: { p1: { number: "+49 1", features: { mobile: true } }, p2: { number: "+49 2" } },
  organizations: { o1: { name: "Chess club", units: [{ name: "Board" }] }, o2: { name: "Choir" } },
  notes: { n1: { note: "Chess" }, n2: { note: "Sings" } },
  addresses: { a1: { full: "Main Street 1" } },
  anniversaries: { b1: { kind: "birth", date: { year: 1990 } } },
};
const card = (where: AddressBook, more: object = {}): Card => ({ ...rich, ...more, id: "c", accountId: where.accountId, addressBookIds: { [where.id]: true } });
const form = (to: AddressBook, more: Partial<CardForm> = {}): CardForm => ({ book: to, name: "Dora Beispiel", email: "dora@x.example", phone: "+49 1", organization: "Chess club", note: "Chess", ...more });

function server(): { jmap: Jmap; asked: [string, any][] } {
  const asked: [string, any][] = [];
  const jmap = {
    set: async (_using: string[], _type: string, account: string, change: { create?: unknown }) => {
      asked.push([account, change]);
      return change.create ? { created: { c: { id: "new" } } } : {};
    },
    destroy: async (_using: string[], _type: string, account: string, ids: string[]) => void asked.push([account, { destroy: ids }]),
    copyBlobs: async (_from: string, _to: string, ids: string[]) => Object.fromEntries(ids.map((id) => [id, `${id}-there`])),
  };
  return { jmap: jmap as unknown as Jmap, asked };
}

describe("a contact that is changed", () => {
  const change = async (more: Partial<CardForm>, what: Card = card(own)) => {
    const { jmap, asked } = server();
    await update(jmap, what, form(own, more), books);
    const { addressBookIds, ...patch } = asked[0]?.[1].update.c;
    expect(addressBookIds).toEqual({ own: true });
    return patch;
  };

  it("keeps all the form does not show", async () => {
    expect(await change({})).toEqual({});
    expect(await change({ name: "Dora Muster" })).toEqual({ name: { full: "Dora Muster" } });
    expect(await change({ email: "d@x.example", organization: "Chess" })).toEqual({ "emails/e1/address": "d@x.example", "organizations/o1/name": "Chess" });
  });

  it("loses the one address taken away, and not the others", async () => {
    expect(await change({ email: "", note: "" })).toEqual({ "emails/e1": null, "notes/n1": null });
    const alone = card(own, { emails: { e1: { address: "dora@x.example" } } });
    expect(await change({ email: "" }, alone)).toEqual({ emails: null });
    expect(await change({ email: "new@x.example" }, card(own, { emails: undefined }))).toEqual({ emails: { e1: { "@type": "EmailAddress", address: "new@x.example" } } });
  });

  it("keeps it in an encrypted address book, as stored now", async () => {
    sealed.stored = { ...rich, notes: { n1: { note: "Chess" }, n9: { note: "Written meanwhile" } } };
    await update(server().jmap, card(vault), form(vault, { phone: "+49 9", note: "" }), books);
    expect(sealed.changed).toEqual([{ ...rich, phones: { ...rich.phones, p1: { number: "+49 9", features: { mobile: true } } }, notes: { n9: { note: "Written meanwhile" } } }]);
    expect(sealed.put).toEqual([]);
  });
});

describe("a contact that goes to another address book", () => {
  it("takes everything along into and out of an encrypted one, but the pictures kernoid keeps", async () => {
    const { jmap, asked } = server();
    const photo = { kind: "photo", blobId: "b1" };
    await update(jmap, card(own, { media: { m1: photo, m2: { kind: "logo", uri: "https://x.example/logo" } } }), form(vault, { email: "d@x.example" }), books);
    const emails = { ...rich.emails, e1: { address: "d@x.example", contexts: { work: true } } };
    expect(sealed.put).toEqual([["vault", { ...rich, emails, media: { m2: { kind: "logo", uri: "https://x.example/logo" } } }]]);
    expect(asked).toEqual([["a", { destroy: ["c"] }]]);

    await update(jmap, card(vault), form(own), books);
    expect(asked[1]).toEqual(["a", { create: { c: { ...rich, addressBookIds: { own: true } } } }]);
    expect(sealed.removed).toEqual(["c"]);
    await update(jmap, card(vault), form(safe), books);
    expect(sealed.put[1]).toEqual(["safe", rich]);
  });

  it("is made in the other account with its photo, and removed here", async () => {
    const { jmap, asked } = server();
    await update(jmap, card(own, { media: { m1: { kind: "photo", blobId: "b1" } } }), form(team), books);
    expect(asked).toEqual([
      ["b", { create: { c: { ...rich, media: { m1: { kind: "photo", blobId: "b1-there" } }, addressBookIds: { team: true } } } }],
      ["a", { destroy: ["c"] }],
    ]);
  });

  it("stays the same one within the account", async () => {
    const { jmap, asked } = server();
    await update(jmap, card(own), form(work), books);
    expect(asked).toEqual([["a", { update: { c: { addressBookIds: { work: true } } } }]]);
  });
});

it("a new contact says what the form does, and nothing empty", async () => {
  const { jmap, asked } = server();
  await create(jmap, { book: own, name: "Emil", email: "", phone: "1", organization: "", note: "" });
  expect(asked[0]?.[1].create.c).toEqual({ "@type": "Card", version: "1.0", name: { full: "Emil" }, phones: { p1: { "@type": "Phone", number: "1" } }, addressBookIds: { own: true } });
});

it("a patch applies to what is there", () => {
  expect(patched({ a: { "x/y": 1, z: 2 }, b: 1 }, { "a/x~1y": 3, "a/z": null, b: null, "c/d": 4 })).toEqual({ a: { "x/y": 3 } });
});
