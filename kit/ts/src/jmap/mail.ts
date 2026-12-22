// SPDX-License-Identifier: MIT
// Mail: JMAP for Mail (RFC 8621), and the principals mail, calendars and lists are shared with (RFC 9670).

import type { Id, SetOf, UtcDate } from "./types.js";

export interface MailboxRights {
  mayReadItems: boolean;
  mayAddItems: boolean;
  mayRemoveItems: boolean;
  maySetSeen: boolean;
  maySetKeywords: boolean;
  mayCreateChild: boolean;
  mayRename: boolean;
  mayDelete: boolean;
  maySubmit: boolean;
  mayShare?: boolean;
}

export interface Mailbox {
  id: Id;
  name: string;
  parentId: Id | null;
  role: "inbox" | "drafts" | "sent" | "trash" | "junk" | "archive" | (string & {}) | null;
  sortOrder: number;
  totalEmails: number;
  unreadEmails: number;
  totalThreads: number;
  unreadThreads: number;
  myRights: MailboxRights;
  isSubscribed: boolean;
  shareWith?: Record<Id, Partial<MailboxRights>> | null;
}

export type MailboxCreate = Pick<Mailbox, "name"> &
  Partial<Pick<Mailbox, "parentId" | "role" | "sortOrder" | "isSubscribed" | "shareWith">>;

export interface MailboxFilter {
  parentId?: Id | null;
  name?: string;
  role?: string | null;
  hasAnyRole?: boolean;
  isSubscribed?: boolean;
}

export interface MailboxSetArgs {
  /** Destroy a mailbox although it has emails; those in no other mailbox go with it. */
  onDestroyRemoveEmails?: boolean;
}

export interface EmailAddress {
  name: string | null;
  email: string;
}

export interface EmailBodyPart {
  partId?: string | null;
  blobId?: Id | null;
  size?: number;
  headers?: { name: string; value: string }[];
  name?: string | null;
  type?: string;
  charset?: string | null;
  disposition?: string | null;
  cid?: string | null;
  language?: string[] | null;
  location?: string | null;
  subParts?: EmailBodyPart[] | null;
}

export interface EmailBodyValue {
  value: string;
  isEncodingProblem?: boolean;
  isTruncated?: boolean;
}

export interface Email {
  id: Id;
  /** The whole message. */
  blobId: Id;
  threadId: Id;
  mailboxIds: SetOf<Id>;
  /** `$seen`, `$flagged`, `$answered`, `$draft` … */
  keywords: SetOf;
  size: number;
  receivedAt: UtcDate;
  messageId: string[] | null;
  inReplyTo: string[] | null;
  references: string[] | null;
  sender: EmailAddress[] | null;
  from: EmailAddress[] | null;
  to: EmailAddress[] | null;
  cc: EmailAddress[] | null;
  bcc: EmailAddress[] | null;
  replyTo: EmailAddress[] | null;
  subject: string | null;
  /** With the sender's offset. */
  sentAt: string | null;
  bodyStructure: EmailBodyPart;
  /** By `partId`; asked for with `fetchTextBodyValues` and the like. */
  bodyValues: Record<string, EmailBodyValue>;
  textBody: EmailBodyPart[];
  htmlBody: EmailBodyPart[];
  attachments: EmailBodyPart[];
  hasAttachment: boolean;
  preview: string;
}

export type EmailCreate = Pick<Email, "mailboxIds"> &
  Partial<Omit<Email, "id" | "blobId" | "threadId" | "size" | "hasAttachment" | "preview">>;

export interface EmailGetArgs {
  bodyProperties?: string[];
  fetchTextBodyValues?: boolean;
  fetchHTMLBodyValues?: boolean;
  fetchAllBodyValues?: boolean;
  maxBodyValueBytes?: number;
}

export interface EmailFilter {
  inMailbox?: Id;
  inMailboxOtherThan?: Id[];
  before?: UtcDate;
  after?: UtcDate;
  minSize?: number;
  maxSize?: number;
  allInThreadHaveKeyword?: string;
  someInThreadHaveKeyword?: string;
  noneInThreadHaveKeyword?: string;
  hasKeyword?: string;
  notKeyword?: string;
  hasAttachment?: boolean;
  text?: string;
  from?: string;
  to?: string;
  cc?: string;
  bcc?: string;
  subject?: string;
  body?: string;
}

export type EmailSort =
  | "receivedAt"
  | "sentAt"
  | "size"
  | "from"
  | "to"
  | "subject"
  | "hasKeyword"
  | "allInThreadHaveKeyword"
  | "someInThreadHaveKeyword";

export interface EmailQueryArgs {
  collapseThreads?: boolean;
}

export interface EmailImportArgs {
  accountId: Id;
  ifInState?: string;
  emails: Record<string, { blobId: Id; mailboxIds: SetOf<Id>; keywords?: SetOf; receivedAt?: UtcDate }>;
}

export interface Thread {
  id: Id;
  emailIds: Id[];
}

/** An address the account sends as. */
export interface Identity {
  id: Id;
  name: string;
  email: string;
  replyTo: EmailAddress[] | null;
  bcc: EmailAddress[] | null;
  textSignature: string;
  htmlSignature: string;
  mayDelete: boolean;
}

export interface EmailSubmission {
  id: Id;
  identityId: Id;
  emailId: Id;
  threadId: Id;
  envelope: { mailFrom: SubmissionAddress; rcptTo: SubmissionAddress[] } | null;
  sendAt: UtcDate;
  undoStatus: "pending" | "final" | "canceled";
  deliveryStatus: Record<string, { smtpReply: string; delivered: string; displayed: string }> | null;
  dsnBlobIds: Id[];
  mdnBlobIds: Id[];
}

export interface SubmissionAddress {
  email: string;
  parameters?: Record<string, string | null> | null;
}

export type EmailSubmissionCreate = Pick<EmailSubmission, "identityId" | "emailId"> &
  Partial<Pick<EmailSubmission, "envelope">>;

export interface EmailSubmissionSetArgs {
  /** What to change in the emails once they are sent, by `#<creation id>`: out of Drafts, into Sent. */
  onSuccessUpdateEmail?: Record<Id, Record<string, unknown>> | null;
  onSuccessDestroyEmail?: Id[] | null;
}

/** A person, group or thing something may be shared with. */
export interface Principal {
  id: Id;
  type: "individual" | "group" | "resource" | "location" | "other";
  name: string;
  description: string | null;
  email: string | null;
  timeZone: string | null;
  capabilities: Record<string, unknown>;
  accounts: Record<Id, unknown> | null;
}

export interface PrincipalFilter {
  accountIds?: Id[];
  email?: string;
  name?: string;
  text?: string;
  type?: Principal["type"];
  timeZone?: string;
}
