// SPDX-License-Identifier: MIT
// Which data types there are, with their objects, filters and methods – and from that every method's arguments and
// result. A program adds a type of its own server by declaring it:
//
//   declare module "@kernoid/sdk" { interface DataTypes { Note: { object: Note; create: NoteCreate; methods: "get" | "set" } } }

import type {
  Calendar,
  CalendarCreate,
  CalendarEvent,
  CalendarEventCreate,
  CalendarEventFilter,
  CalendarEventNotification,
  CalendarEventQueryArgs,
  CalendarEventSetArgs,
  CalendarSetArgs,
  ParticipantIdentity,
} from "./calendars.js";
import type {
  AddressBook,
  AddressBookCreate,
  AddressBookSetArgs,
  ContactCard,
  ContactCardCreate,
  ContactCardFilter,
} from "./contacts.js";
import type { FileNode, FileNodeCreate, FileNodeFilter, FileNodeSetArgs, FileNodeSort } from "./files.js";
import type {
  Email,
  EmailCreate,
  EmailFilter,
  EmailGetArgs,
  EmailImportArgs,
  EmailQueryArgs,
  EmailSort,
  EmailSubmission,
  EmailSubmissionCreate,
  EmailSubmissionSetArgs,
  Identity,
  Mailbox,
  MailboxCreate,
  MailboxFilter,
  MailboxSetArgs,
  Principal,
  PrincipalFilter,
  Thread,
} from "./mail.js";
import type {
  Task,
  TaskCreate,
  TaskFilter,
  TaskGetArgs,
  TaskList,
  TaskListCreate,
  TaskListSetArgs,
  TaskNotification,
  TaskNotificationFilter,
  TaskQueryArgs,
  TaskSort,
} from "./tasks.js";
import {
  type BlobCopyArgs,
  type BlobCopyResult,
  CALENDARS,
  type ChangesArgs,
  type ChangesResult,
  CONTACTS,
  type CopyArgs,
  type CopyResult,
  CORE,
  FILES,
  type GetArgs,
  type GetResult,
  type Id,
  MAIL,
  type ParseArgs,
  type ParseResult,
  PRINCIPALS,
  type PushSubscriptionCreate,
  type PushSubscriptionView,
  type QueryArgs,
  type QueryChangesArgs,
  type QueryChangesResult,
  type QueryResult,
  type SetArgs,
  type SetResult,
  SUBMISSION,
  TASKS,
  TASKS_PARSE,
} from "./types.js";

type Standard = "get" | "changes" | "set" | "copy" | "query" | "queryChanges";

/** What a data type is made of. `getArgs`, `setArgs` and `queryArgs` are arguments beyond the standard ones. */
export interface DataType {
  object: object;
  methods: Standard;
  create?: object;
  filter?: object;
  sort?: string;
  getArgs?: object;
  setArgs?: object;
  queryArgs?: object;
}

export interface DataTypes {
  Mailbox: {
    object: Mailbox;
    create: MailboxCreate;
    filter: MailboxFilter;
    sort: "name" | "sortOrder";
    setArgs: MailboxSetArgs;
    methods: "get" | "changes" | "set" | "query" | "queryChanges";
  };
  Email: {
    object: Email;
    create: EmailCreate;
    filter: EmailFilter;
    sort: EmailSort;
    getArgs: EmailGetArgs;
    queryArgs: EmailQueryArgs;
    methods: "get" | "changes" | "set" | "query" | "queryChanges";
  };
  Thread: { object: Thread; methods: "get" | "changes" };
  Identity: { object: Identity; methods: "get" | "changes" };
  EmailSubmission: {
    object: EmailSubmission;
    create: EmailSubmissionCreate;
    setArgs: EmailSubmissionSetArgs;
    methods: "get" | "set";
  };
  Principal: { object: Principal; filter: PrincipalFilter; methods: "get" | "query" };
  Calendar: {
    object: Calendar;
    create: CalendarCreate;
    setArgs: CalendarSetArgs;
    methods: "get" | "changes" | "set";
  };
  CalendarEvent: {
    object: CalendarEvent;
    create: CalendarEventCreate;
    filter: CalendarEventFilter;
    queryArgs: CalendarEventQueryArgs;
    setArgs: CalendarEventSetArgs;
    methods: "get" | "changes" | "set" | "query" | "queryChanges";
  };
  CalendarEventNotification: { object: CalendarEventNotification; methods: "get" | "changes" | "set" };
  ParticipantIdentity: { object: ParticipantIdentity; methods: "get" };
  AddressBook: {
    object: AddressBook;
    create: AddressBookCreate;
    setArgs: AddressBookSetArgs;
    methods: "get" | "changes" | "set";
  };
  ContactCard: {
    object: ContactCard;
    create: ContactCardCreate;
    filter: ContactCardFilter;
    methods: "get" | "changes" | "set" | "query" | "queryChanges";
  };
  FileNode: {
    object: FileNode;
    create: FileNodeCreate;
    filter: FileNodeFilter;
    sort: FileNodeSort;
    setArgs: FileNodeSetArgs;
    methods: "get" | "changes" | "set" | "copy" | "query" | "queryChanges";
  };
  TaskList: {
    object: TaskList;
    create: TaskListCreate;
    setArgs: TaskListSetArgs;
    methods: "get" | "changes" | "set";
  };
  Task: {
    object: Task;
    create: TaskCreate;
    filter: TaskFilter;
    sort: TaskSort;
    getArgs: TaskGetArgs;
    queryArgs: TaskQueryArgs;
    methods: "get" | "changes" | "set" | "copy" | "query" | "queryChanges";
  };
  TaskNotification: {
    object: TaskNotification;
    filter: TaskNotificationFilter;
    sort: "created";
    methods: "get" | "changes" | "set" | "query" | "queryChanges";
  };
}

/** Methods that are not one of the standard ones. */
export interface OtherMethods {
  "Core/echo": { args: Record<string, unknown>; result: Record<string, unknown> };
  /** Copies blobs one may read into another account, where they are uploads (RFC 8620, 6.3). */
  "Blob/copy": { args: BlobCopyArgs; result: BlobCopyResult };
  /** Wakes a closed app with Web Push (KPR 0019, 10). A subscription belongs to the login, not to an account. */
  "PushSubscription/get": {
    args: { ids?: readonly Id[] | null; properties?: readonly string[] };
    result: Omit<GetResult<PushSubscriptionView>, "accountId" | "state">;
  };
  "PushSubscription/set": {
    args: Omit<SetArgs<PushSubscriptionView, PushSubscriptionCreate>, "accountId" | "ifInState">;
    result: Omit<SetResult<PushSubscriptionView>, "accountId" | "oldState" | "newState">;
  };
  "Email/import": {
    args: EmailImportArgs;
    result: Pick<SetResult<Email>, "accountId" | "oldState" | "newState" | "created" | "notCreated">;
  };
  "Email/parse": { args: ParseArgs & EmailGetArgs; result: ParseResult<Partial<Email>> };
  "CalendarEvent/parse": { args: ParseArgs; result: ParseResult<Partial<CalendarEvent>[]> };
  "Task/parse": { args: ParseArgs; result: ParseResult<Partial<Task>[]> };
}

export type TypeName = keyof DataTypes & string;
/** The types that have a standard method. */
export type TypesWith<M extends Standard> = {
  [T in TypeName]: M extends DataTypes[T]["methods"] ? T : never;
}[TypeName];

export type ObjectOf<T extends TypeName> = DataTypes[T]["object"];
type Part<T extends TypeName, K extends keyof DataType, Otherwise> = DataTypes[T] extends Record<K, infer P>
  ? P
  : Otherwise;
export type CreateOf<T extends TypeName> = Part<T, "create", never>;
export type FilterOf<T extends TypeName> = Part<T, "filter", never>;
export type SortOf<T extends TypeName> = Extract<Part<T, "sort", never>, string>;

export type MethodName =
  | (keyof OtherMethods & string)
  | { [T in TypeName]: `${T}/${DataTypes[T]["methods"]}` }[TypeName];

type Split<M> = M extends `${infer T}/${infer K}` ? (T extends TypeName ? [T, K] : never) : never;

export type ArgsOf<M extends MethodName> = M extends keyof OtherMethods
  ? OtherMethods[M]["args"]
  : Split<M> extends [infer T extends TypeName, infer K]
    ? K extends "get"
      ? GetArgs & Part<T, "getArgs", unknown>
      : K extends "changes"
        ? ChangesArgs
        : K extends "set"
          ? SetArgs<ObjectOf<T>, CreateOf<T>> & Part<T, "setArgs", unknown>
          : K extends "copy"
            ? CopyArgs<CreateOf<T>>
            : K extends "query"
              ? QueryArgs<FilterOf<T>, SortOf<T>> & Part<T, "queryArgs", unknown>
              : QueryChangesArgs<FilterOf<T>, SortOf<T>> & Part<T, "queryArgs", unknown>
    : never;

/** The properties that may be asked for: those of the object, and for emails any header as `header:<name>:as…`. */
export type PropertyOf<M extends MethodName> = M extends `${infer T extends TypeName}/get`
  ? (keyof ObjectOf<T> & string) | (T extends "Email" ? `header:${string}` : never)
  : string;

/** An object with only the properties asked for, and its id. */
export type Selected<O, P extends string> = keyof O & string extends P
  ? O
  : [Extract<P, `header:${string}`>] extends [never]
    ? Pick<O, Extract<keyof O, P | "id">>
    : Pick<O, Extract<keyof O, P | "id">> & { [K in Extract<P, `header:${string}`>]?: unknown };

/** What `/get` answers of a type, with the properties asked for. */
export type GetResultOf<T extends TypeName, P extends string = string> = GetResult<
  string extends P ? ObjectOf<T> : Selected<ObjectOf<T>, P>
>;
/** What `get` takes besides the account: `ids` – without them all, where the type allows it –, `properties` and more. */
export type GetOptionsOf<T extends TypeName> = Omit<GetArgs, "accountId" | "properties"> & Part<T, "getArgs", unknown>;
/** What `query` takes besides the account: `filter`, `sort`, `position`, `limit` and more. */
export type QueryOptionsOf<T extends TypeName> = Omit<QueryArgs<FilterOf<T>, SortOf<T>>, "accountId"> &
  Part<T, "queryArgs", unknown>;

export type ResultOf<M extends MethodName, P extends string = string> = M extends keyof OtherMethods
  ? OtherMethods[M]["result"]
  : Split<M> extends [infer T extends TypeName, infer K]
    ? K extends "get"
      ? GetResultOf<T, P>
      : K extends "changes"
        ? ChangesResult
        : K extends "set"
          ? SetResult<ObjectOf<T>>
          : K extends "copy"
            ? CopyResult<ObjectOf<T>>
            : K extends "query"
              ? QueryResult
              : QueryChangesResult
    : never;

/** The capability a type's methods belong to (RFC 8620, 3.2: a request names those it uses). */
const CAPABILITY: Record<string, string> = {
  Core: CORE,
  Mailbox: MAIL,
  Email: MAIL,
  Thread: MAIL,
  SearchSnippet: MAIL,
  Identity: SUBMISSION,
  EmailSubmission: SUBMISSION,
  Principal: PRINCIPALS,
  Calendar: CALENDARS,
  CalendarEvent: CALENDARS,
  CalendarEventNotification: CALENDARS,
  ParticipantIdentity: CALENDARS,
  AddressBook: CONTACTS,
  ContactCard: CONTACTS,
  FileNode: FILES,
  TaskList: TASKS,
  Task: TASKS,
  TaskNotification: TASKS,
};

/** The capabilities a method needs besides the core. */
export function capabilitiesOf(method: string): string[] {
  if (method === "Task/parse") return [TASKS, TASKS_PARSE];
  const capability = CAPABILITY[method.split("/")[0] ?? ""];
  return capability === undefined || capability === CORE ? [] : [capability];
}

