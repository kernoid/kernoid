// SPDX-License-Identifier: AGPL-3.0-or-later
// Contacts over JMAP (RFC 9610): address books and cards as JSContact.

import { changeSealed, putSealed, removeSealed, sealedEntries } from "../e2e/sealed.js";
import { CONTACTS, type Jmap } from "../jmap.js";
import { type Patch, firstChanged, patched } from "../patch.js";
import { brought } from "../ui/attachments.js";

/** What one may do in an address book (RFC 9610, 2.1): kernoid takes the sets of `LEVELS` and no others. */
export interface Rights {
  mayRead: boolean;
  mayWrite: boolean;
  mayShare: boolean;
  mayDelete: boolean;
}

export const LEVELS = {
  read: { mayRead: true, mayWrite: false, mayShare: false, mayDelete: false },
  edit: { mayRead: true, mayWrite: true, mayShare: false, mayDelete: false },
  full: { mayRead: true, mayWrite: true, mayShare: true, mayDelete: false },
} as const;

export const level = (rights: Rights): keyof typeof LEVELS => (rights.mayShare ? "full" : rights.mayWrite ? "edit" : "read");

/** Shares an address book with these and no one else. */
export async function shareBook(jmap: Jmap, book: AddressBook, shareWith: Record<string, Rights>): Promise<void> {
  await jmap.set([CONTACTS], "AddressBook", book.accountId, { update: { [book.id]: { shareWith } } });
}

export interface AddressBook {
  id: string;
  name: string;
  isDefault: boolean;
  myRights: Rights;
  /** With whom it is shared, by principal; only who may share it sees it. */
  shareWith?: Record<string, Rights> | null;
  accountId: string;
  shared: string | null;
  /** Encrypted (KPR 0006, 7): its contacts are encrypted entries only kernoid's apps read. */
  "kernoid:collectionKey"?: string | null;
  /** Encrypted, and its key not at hand on this page. */
  locked?: boolean;
}

export const encryptedBook = (book: Pick<AddressBook, "kernoid:collectionKey">): boolean => Boolean(book["kernoid:collectionKey"]);

export interface Card {
  id: string;
  addressBookIds: Record<string, boolean>;
  name?: { full?: string; components?: { kind: string; value: string }[] };
  emails?: Record<string, { address: string }>;
  phones?: Record<string, { number: string }>;
  organizations?: Record<string, { name?: string }>;
  notes?: Record<string, { note: string }>;
  media?: Record<string, Medium> | null;
  accountId: string;
}

/** A picture or a sound of a contact (RFC 9553, 2.6.4). */
export interface Medium {
  "@type"?: "Media";
  kind: string;
  uri?: string;
  blobId?: string;
  mediaType?: string;
}

/** The photo of a contact, if kernoid keeps it: one that is somewhere else is not loaded, as that would tell them. */
export function photoOf(card: Pick<Card, "media">): Medium | undefined {
  return Object.values(card.media ?? {}).find((medium) => medium.kind === "photo" && medium.blobId);
}

/** What a contact has of pictures and sounds with another photo, or – `null` – without one. */
export function withPhoto(media: Card["media"], photo: Pick<Medium, "blobId" | "mediaType"> | null): Record<string, Medium> | null {
  const kept = Object.entries(media ?? {}).filter(([, medium]) => medium.kind !== "photo");
  let n = 1;
  while (kept.some(([id]) => id === `p${n}`)) n++;
  if (photo) kept.push([`p${n}`, { "@type": "Media", kind: "photo", ...photo }]);
  return kept.length > 0 ? Object.fromEntries(kept) : null;
}

export function fullName(card: Pick<Card, "name" | "emails">): string {
  if (card.name?.full) return card.name.full;
  const parts = card.name?.components?.map((part) => part.value).filter(Boolean) ?? [];
  return parts.join(" ") || Object.values(card.emails ?? {})[0]?.address || "";
}

export async function addressBooks(jmap: Jmap): Promise<AddressBook[]> {
  const out: AddressBook[] = [];
  for (const [accountId, account] of Object.entries(jmap.session.accounts)) {
    if (!account.accountCapabilities[CONTACTS]) continue;
    const result = await jmap.call<{ list: Omit<AddressBook, "accountId" | "shared">[] }>([CONTACTS], "AddressBook/get", { accountId });
    for (const book of result.list) out.push({ ...book, accountId, shared: account.isPersonal ? null : account.name });
  }
  return out;
}

/** Whether a decrypted contact holds `text` (the server cannot search it). */
function holds(card: Omit<Card, "id" | "accountId">, text: string): boolean {
  const needle = text.trim().toLowerCase();
  if (!needle) return true;
  const values = [card.name?.full ?? "", ...Object.values(card.emails ?? {}).map((e) => e.address), ...Object.values(card.phones ?? {}).map((p) => p.number)];
  return values.some((value) => value.toLowerCase().includes(needle));
}

export async function cards(jmap: Jmap, books: AddressBook[], text: string): Promise<Card[]> {
  const out: Card[] = [];
  for (const book of books.filter(encryptedBook)) {
    const { locked, entries } = await sealedEntries<Omit<Card, "id" | "accountId">>(jmap, CONTACTS, book.accountId, book.id);
    book.locked = locked;
    for (const { id, value } of entries) {
      if (holds(value, text)) out.push({ ...value, id, addressBookIds: { [book.id]: true }, accountId: book.accountId });
    }
  }
  for (const accountId of [...new Set(books.filter((book) => !encryptedBook(book)).map((book) => book.accountId))]) {
    const filter: Record<string, unknown> = {};
    if (text.trim()) filter.text = text.trim();
    const found = await jmap.find<Omit<Card, "accountId">>([CONTACTS], "ContactCard", accountId, { filter });
    out.push(...found.map((card) => ({ ...card, accountId })));
  }
  return out.sort((a, b) => fullName(a).localeCompare(fullName(b)));
}

/** What the app changes in a contact: its name, and of its addresses, phone numbers, organizations and notes the first. */
export interface CardForm {
  book: AddressBook;
  name: string;
  email: string;
  phone: string;
  organization: string;
  note: string;
  /** Another photo, or none; without it, the photo stays as it is. */
  photo?: Pick<Medium, "blobId" | "mediaType"> | null;
}

const first = <T>(entries: Record<string, T> | null | undefined): T | undefined => Object.values(entries ?? {})[0];

/** What the form shows of a contact. */
export const formOf = (card: Card | undefined): Omit<CardForm, "book" | "photo"> => ({
  name: card ? fullName(card) : "",
  email: first(card?.emails)?.address ?? "",
  phone: first(card?.phones)?.number ?? "",
  organization: first(card?.organizations)?.name ?? "",
  note: first(card?.notes)?.note ?? "",
});

/** What the form changes in a contact, and nothing else: further addresses and numbers, their labels, the parts of the name
 * and what another program wrote stay. */
export function changes(card: Partial<Card>, form: CardForm): Patch {
  return {
    // The parts of another name are not known.
    ...(form.name === fullName(card) ? {} : { name: { full: form.name } }),
    ...firstChanged("emails", card.emails, "address", form.email, ["e1", { "@type": "EmailAddress" }]),
    ...firstChanged("phones", card.phones, "number", form.phone, ["p1", { "@type": "Phone" }]),
    ...firstChanged("organizations", card.organizations, "name", form.organization, ["o1", { "@type": "Organization" }]),
    ...firstChanged("notes", card.notes, "note", form.note, ["n1", { "@type": "Note" }]),
  };
}

/** Stores a contact in an address book; its id. `from` is the account its pictures are in. */
async function make(jmap: Jmap, book: AddressBook, value: Record<string, unknown>, from: string): Promise<string> {
  const { accountId } = book;
  if (encryptedBook(book)) return putSealed(jmap, CONTACTS, accountId, book.id, undefined, value);
  const there = await brought(jmap, value, from, accountId);
  const result = await jmap.set([CONTACTS], "ContactCard", accountId, { create: { c: { ...there, addressBookIds: { [book.id]: true } } } });
  return (result.created as Record<string, { id: string }>).c?.id ?? "";
}

/** Makes a contact; its id. */
export function create(jmap: Jmap, form: CardForm): Promise<string> {
  const media = form.photo && !encryptedBook(form.book) ? { media: withPhoto(null, form.photo) } : {};
  return make(jmap, form.book, { "@type": "Card", version: "1.0", ...patched({}, changes({}, form)), ...media }, form.book.accountId);
}

/** What is made in the other address book: the contact with all it has, changed as the form says. The pictures kernoid keeps
 * do not go into an encrypted one. */
export function carried(card: Card, form: CardForm): Record<string, unknown> {
  const { id: _id, accountId: _account, addressBookIds: _books, media, ...rest } = patched(card, changes(card, form));
  const all = form.photo === undefined ? (media ?? {}) : (withPhoto(media, form.photo) ?? {});
  const kept = Object.entries(all).filter(([, medium]) => !encryptedBook(form.book) || !medium.blobId);
  return { "@type": "Card", version: "1.0", ...rest, ...(kept.length > 0 ? { media: Object.fromEntries(kept) } : {}) };
}

export async function update(jmap: Jmap, card: Card, form: CardForm, books: AddressBook[] = []): Promise<void> {
  // Into another account, into or out of an encrypted address book: made anew there, removed here.
  const from = books.find((entry) => entry.accountId === card.accountId && card.addressBookIds[entry.id]);
  if (card.accountId !== form.book.accountId || (from && from.id !== form.book.id && (encryptedBook(from) || encryptedBook(form.book)))) {
    const id = await make(jmap, form.book, carried(card, form), card.accountId);
    try {
      await remove(jmap, card, books);
    } catch (failure) {
      // It stays where it was – kept by a hold, say –, and not in both.
      await remove(jmap, { ...card, id, accountId: form.book.accountId, addressBookIds: { [form.book.id]: true } }, books).catch(() => undefined);
      throw failure;
    }
    return;
  }
  const patch = changes(card, form);
  if (encryptedBook(form.book)) {
    await changeSealed<object>(jmap, CONTACTS, form.book.accountId, form.book.id, card.id, (value) => patched(value, patch));
    return;
  }
  await jmap.set([CONTACTS], "ContactCard", form.book.accountId, {
    update: { [card.id]: { ...patch, ...(form.photo === undefined ? {} : { media: withPhoto(card.media, form.photo) }), addressBookIds: { [form.book.id]: true } } },
  });
}

export async function remove(jmap: Jmap, card: Card, books: AddressBook[] = []): Promise<void> {
  const book = books.find((entry) => entry.accountId === card.accountId && card.addressBookIds[entry.id]);
  if (book && encryptedBook(book)) {
    await removeSealed(jmap, CONTACTS, card.accountId, book.id, card.id);
    return;
  }
  await jmap.destroy([CONTACTS], "ContactCard", card.accountId, [card.id]);
}
