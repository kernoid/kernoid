// SPDX-License-Identifier: MIT
// Address books and contacts: JMAP for Contacts (RFC 9610) with JSContact (RFC 9553).

import type { Id, SetOf, UtcDate } from "./types.js";

export interface AddressBookRights {
  mayRead: boolean;
  mayWrite: boolean;
  mayShare: boolean;
  mayDelete: boolean;
}

export interface AddressBook {
  id: Id;
  name: string;
  description: string | null;
  sortOrder: number;
  isDefault: boolean;
  isSubscribed: boolean;
  shareWith: Record<Id, AddressBookRights> | null;
  myRights: AddressBookRights;
}

export type AddressBookCreate = Pick<AddressBook, "name"> &
  Partial<Omit<AddressBook, "id" | "isDefault" | "myRights">>;

export interface AddressBookSetArgs {
  onDestroyRemoveContents?: boolean;
  onSuccessSetIsDefault?: Id | null;
}

interface Labelled {
  /** `private`, `work`. */
  contexts?: SetOf;
  /** 1 is preferred, 100 least. */
  pref?: number;
  label?: string;
}

export interface NameComponent {
  "@type"?: "NameComponent";
  kind: "title" | "given" | "given2" | "surname" | "surname2" | "credential" | "generation" | "separator" | (string & {});
  value: string;
  phonetic?: string;
}

export interface ContactName {
  "@type"?: "Name";
  components?: NameComponent[];
  isOrdered?: boolean;
  defaultSeparator?: string;
  full?: string;
  sortAs?: Record<string, string>;
}

export interface ContactAddress extends Labelled {
  "@type"?: "Address";
  components?: { "@type"?: "AddressComponent"; kind: string; value: string }[];
  isOrdered?: boolean;
  countryCode?: string;
  coordinates?: string;
  timeZone?: string;
  full?: string;
}

/** A card: a person, a group, an organisation. */
export interface ContactCard {
  id: Id;
  "@type"?: "Card";
  version?: string;
  uid?: string;
  /** One address book, `{ [id]: true }`. */
  addressBookIds: SetOf<Id>;
  kind?: "individual" | "group" | "org" | "location" | "device" | "application" | (string & {});
  created?: UtcDate;
  updated?: UtcDate;
  language?: string;
  name?: ContactName;
  nicknames?: Record<Id, Labelled & { name: string }>;
  organizations?: Record<Id, Labelled & { name?: string; units?: { name: string }[] }>;
  titles?: Record<Id, { name: string; kind?: "title" | "role" | (string & {}); organizationId?: Id }>;
  emails?: Record<Id, Labelled & { address: string }>;
  phones?: Record<Id, Labelled & { number: string; features?: SetOf }>;
  onlineServices?: Record<Id, Labelled & { service?: string; uri?: string; user?: string }>;
  addresses?: Record<Id, ContactAddress>;
  anniversaries?: Record<Id, { kind: string; date: Record<string, unknown> }>;
  notes?: Record<Id, { note: string; created?: UtcDate; author?: { name?: string; uri?: string } }>;
  links?: Record<Id, Labelled & { uri: string; kind?: string; mediaType?: string }>;
  /** Pictures (`photo`, `logo`) and sounds: at a `uri`, or – uploaded before, to download – a `blobId`. */
  media?: Record<Id, Labelled & { kind: string; uri?: string; blobId?: Id; mediaType?: string }>;
  /** Of a group: its members' `uid`s. */
  members?: SetOf;
  keywords?: SetOf;
  relatedTo?: Record<string, { relation?: SetOf }>;
  /** Everything else a card may hold. */
  [property: string]: unknown;
}

export type ContactCardCreate = Pick<ContactCard, "addressBookIds"> & Partial<Omit<ContactCard, "id">>;

/** The conditions kernoid knows. */
export interface ContactCardFilter {
  inAddressBook?: Id;
  uid?: string;
  email?: string;
  text?: string;
  name?: string;
}
