// SPDX-License-Identifier: MIT
// What every JMAP data type shares (RFC 8620): the session, the arguments and results of the standard methods, result
// references.

/** 1 to 255 characters of `A-Za-z0-9-_`. */
export type Id = string;
/** What the server says its data are at; opaque. */
export type State = string;
/** A date and time in UTC, `2026-12-22T09:00:00Z`. */
export type UtcDate = string;
/** A date and time without a zone, `2026-12-22T09:00:00`; the zone is said beside it. */
export type LocalDateTime = string;
/** ISO 8601, `PT1H30M`. */
export type Duration = string;
/** `Duration` with a sign, `-PT15M`. */
export type SignedDuration = string;
/** An IANA time zone, `Europe/Berlin`. */
export type TimeZoneId = string;
/** JMAP's way to write a set: every value is true. */
export type SetOf<K extends string = string> = { [key in K]?: true };

/** The JMAP session (RFC 8620, 2): what the server can do and which accounts the login reaches. */
export interface JmapSession {
  capabilities: { [CORE]: CoreCapability } & Record<string, unknown>;
  accounts: Record<Id, JmapAccount>;
  primaryAccounts: Record<string, Id>;
  username: string;
  apiUrl: string;
  downloadUrl: string;
  uploadUrl: string;
  eventSourceUrl: string;
  state: State;
}

/** An account of the session: one's own, one that shares something, or a drive. */
export interface JmapAccount {
  name: string;
  isPersonal: boolean;
  isReadOnly: boolean;
  accountCapabilities: Record<string, unknown>;
}

export const CORE = "urn:ietf:params:jmap:core";
export const MAIL = "urn:ietf:params:jmap:mail";
export const SUBMISSION = "urn:ietf:params:jmap:submission";
export const VACATION = "urn:ietf:params:jmap:vacationresponse";
export const CALENDARS = "urn:ietf:params:jmap:calendars";
export const CONTACTS = "urn:ietf:params:jmap:contacts";
export const TASKS = "urn:ietf:params:jmap:tasks";
export const TASKS_PARSE = "urn:ietf:params:jmap:tasks:parse";
export const FILES = "urn:ietf:params:jmap:filenode";
export const PRINCIPALS = "urn:ietf:params:jmap:principals";
export const BLOB = "urn:ietf:params:jmap:blob";

/** The server's limits (RFC 8620, 2). The client keeps to them. */
export interface CoreCapability {
  maxSizeUpload: number;
  maxConcurrentUpload: number;
  maxSizeRequest: number;
  maxConcurrentRequests: number;
  maxCallsInRequest: number;
  maxObjectsInGet: number;
  maxObjectsInSet: number;
  collationAlgorithms: string[];
}

/** An argument taken from the result of an earlier call in the same request (RFC 8620, 3.7); `Call.ref` makes one. */
export class ResultReference {
  constructor(
    readonly resultOf: string,
    readonly name: string,
    readonly path: string,
  ) {}
}

/** Arguments, any of which may be a result reference instead. */
export type WithReferences<A> = { [K in keyof A]: A[K] | ResultReference };

/**
 * A change to an object (RFC 8620, 5.3): properties with their new values – null for the default –, or paths into a
 * property, `"keywords/$seen"`. `patchPath` writes a path whose parts may contain `/` or `~`. What the path goes through
 * has to be there, or the server refuses it with `invalidPatch`: the first keyword of a task that has none is
 * `{ keywords: { home: true } }`.
 */
export type Patch<T> = { [K in keyof T]?: T[K] | null } & { [path: `${string}/${string}`]: unknown };

/** A path into an object for a `Patch`: `patchPath("recurrenceOverrides", "2026-12-22T09:00:00", "title")`. */
export function patchPath(property: string, part: string, ...parts: string[]): `${string}/${string}` {
  const escape = (text: string) => text.replaceAll("~", "~0").replaceAll("/", "~1");
  return `${escape(property)}/${[part, ...parts].map(escape).join("/")}`;
}

export interface GetArgs {
  accountId: Id;
  /** Null or absent: all, where the type allows it. */
  ids?: readonly Id[] | null;
  /** Only these properties (and `id`); absent: the type's default. */
  properties?: readonly string[];
}

export interface GetResult<T> {
  accountId: Id;
  state: State;
  list: T[];
  notFound: Id[];
}

export interface ChangesArgs {
  accountId: Id;
  sinceState: State;
  maxChanges?: number;
}

export interface ChangesResult {
  accountId: Id;
  oldState: State;
  newState: State;
  hasMoreChanges: boolean;
  created: Id[];
  updated: Id[];
  destroyed: Id[];
}

export interface SetArgs<T, C> {
  accountId: Id;
  /** Refuse everything (`stateMismatch`) if the data changed since this state. */
  ifInState?: State;
  /** New objects by a creation id of one's own; others in the request may name it as `"#<creation id>"`. */
  create?: Record<string, C>;
  update?: Record<Id, Patch<T>>;
  destroy?: readonly Id[];
}

export interface SetResult<T> {
  accountId: Id;
  oldState: State | null;
  newState: State;
  /** By creation id: what the server set, always with the `id`. */
  created?: Record<string, Partial<T> & { id: Id }> | null;
  /** By id: properties the server changed beyond what was asked, or null. */
  updated?: Record<Id, Partial<T> | null> | null;
  destroyed?: Id[] | null;
  notCreated?: Record<string, SetErrorDetails> | null;
  notUpdated?: Record<Id, SetErrorDetails> | null;
  notDestroyed?: Record<Id, SetErrorDetails> | null;
}

export interface CopyArgs<C> {
  fromAccountId: Id;
  accountId: Id;
  ifFromInState?: State;
  ifInState?: State;
  /** By creation id: the object's `id` in the other account, and what is to differ. */
  create: Record<string, Partial<C> & { id: Id }>;
  onSuccessDestroyOriginal?: boolean;
  destroyFromIfInState?: State;
}

export interface CopyResult<T> {
  fromAccountId: Id;
  accountId: Id;
  oldState: State | null;
  newState: State;
  created?: Record<string, Partial<T> & { id: Id }> | null;
  notCreated?: Record<string, SetErrorDetails> | null;
}

/** A device to be woken, as it is read (RFC 8620, 7.2): never its `url` and `keys`. */
export interface PushSubscriptionView {
  id: Id;
  deviceClientId: string;
  /** Null until the device has set the one it was sent. */
  verificationCode: string | null;
  /** At most 7 days ahead; set it again to go on. */
  expires: string;
  /** Null for all. */
  types: string[] | null;
}

export interface PushSubscriptionCreate {
  /** The app on this device, by a name of its own that stays. */
  deviceClientId: string;
  /** Where the push service takes messages for it. */
  url: string;
  /** `p256dh` and `auth` of the browser's subscription: messages are encrypted to them. */
  keys?: Record<string, string> | null | undefined;
  expires?: string | null;
  types?: readonly string[] | null;
}

export interface FilterOperator<F> {
  operator: "AND" | "OR" | "NOT";
  conditions: (F | FilterOperator<F>)[];
}

export interface Comparator<P extends string = string> {
  property: P;
  isAscending?: boolean;
  collation?: string;
}

export interface QueryArgs<F, S extends string> {
  accountId: Id;
  filter?: F | FilterOperator<F> | null;
  sort?: (Comparator<S> & { [more: string]: unknown })[] | null;
  position?: number;
  anchor?: Id;
  anchorOffset?: number;
  limit?: number;
  calculateTotal?: boolean;
}

export interface QueryResult {
  accountId: Id;
  queryState: State;
  canCalculateChanges: boolean;
  position: number;
  ids: Id[];
  total?: number;
  limit?: number;
}

export interface QueryChangesArgs<F, S extends string> {
  accountId: Id;
  filter?: F | FilterOperator<F> | null;
  sort?: Comparator<S>[] | null;
  sinceQueryState: State;
  maxChanges?: number;
  upToId?: Id;
  calculateTotal?: boolean;
}

export interface QueryChangesResult {
  accountId: Id;
  oldQueryState: State;
  newQueryState: State;
  total?: number;
  removed: Id[];
  added: { id: Id; index: number }[];
}

export interface BlobCopyArgs {
  fromAccountId: Id;
  accountId: Id;
  blobIds: readonly Id[];
}

export interface BlobCopyResult {
  fromAccountId: Id;
  accountId: Id;
  /** The new id of each blob that was copied. */
  copied: Record<Id, Id> | null;
  notCopied: Record<Id, SetErrorDetails> | null;
}

export interface ParseArgs {
  accountId: Id;
  blobIds: readonly Id[];
  properties?: readonly string[];
}

export interface ParseResult<T> {
  accountId: Id;
  parsed: Record<Id, T> | null;
  notParsable: Id[] | null;
  notFound: Id[] | null;
}

/** Why one object was not created, updated or destroyed (RFC 8620, 5.3), with the types' own errors. */
export type SetErrorType =
  | "forbidden"
  | "overQuota"
  | "tooLarge"
  | "rateLimit"
  | "notFound"
  | "invalidPatch"
  | "willDestroy"
  | "invalidProperties"
  | "singleton"
  | "alreadyExists"
  | "mailboxHasChild"
  | "mailboxHasEmail"
  | "blobNotFound"
  | "tooManyKeywords"
  | "tooManyMailboxes"
  | "calendarHasEvent"
  | "noSupportedScheduleMethods"
  | "addressBookHasContents"
  | "taskListHasTask"
  | "nodeHasChildren"
  | (string & {});

export interface SetErrorDetails {
  type: SetErrorType;
  description?: string | null;
  /** With `invalidProperties`: which ones. */
  properties?: string[];
  /** With `alreadyExists`: the object that is there. */
  existingId?: Id;
  /** With `blobNotFound`. */
  notFound?: Id[];
}
