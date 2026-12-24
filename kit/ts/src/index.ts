// SPDX-License-Identifier: MIT
// @kernoid/sdk – build on kernoid. `BrowserLogin` logs people in to a web app, `JmapClient` reads and changes their
// mail, calendars, contacts, files and tasks. `OidcClient` is the login's protocol alone; `LoginClient` is for login UIs
// and account pages that use kernoid's session API directly.

export { type Authorization, basic, bearer, LoginRequiredError } from "./auth.js";
export { BrowserLogin, type BrowserLoginOptions, type Keep, type Started } from "./browser-login.js";
export * from "./jmap/calendars.js";
export {
  Batch,
  type BatchOptions,
  Call,
  type CallOptions,
  JmapClient,
  type JmapClientOptions,
  type TransferOptions,
  type Uploaded,
} from "./jmap/client.js";
export * from "./jmap/contacts.js";
export * from "./jmap/errors.js";
export * from "./jmap/files.js";
export * from "./jmap/jscalendar.js";
export * from "./jmap/mail.js";
export type {
  ArgsOf,
  CreateOf,
  DataType,
  DataTypes,
  FilterOf,
  GetOptionsOf,
  GetResultOf,
  MethodName,
  ObjectOf,
  OtherMethods,
  PropertyOf,
  QueryOptionsOf,
  ResultOf,
  SortOf,
  TypeName,
  TypesWith,
} from "./jmap/methods.js";
export {
  EventStreamParser,
  type Listener,
  type ListenerStatus,
  type ListenOptions,
  type StateChange,
  type StreamEvent,
} from "./jmap/push.js";
export { type Changes, type Pulled, type Snapshot, Synced, type SyncedOptions } from "./jmap/sync.js";
export * from "./jmap/tasks.js";
export * from "./jmap/types.js";

export { DC_API_PROTOCOL, digitalCredentialsAvailable, getDigitalCredential } from "./credentials.js";
export { decode as base64urlDecode, encode as base64urlEncode } from "./base64url.js";
export { type ErrorKind, KernoidError, type Problem } from "./errors.js";
export { Http, type HttpOptions } from "./http.js";
export {
  type Account,
  type AuthRequest,
  type Consent,
  type DeclineReason,
  type Contact,
  type EmailLanguage,
  type IdpLink,
  isMultiFactor,
  type LinkProposal,
  LoginClient,
  type LoginOptions,
  type NewRegistration,
  type NewSession,
  type Passkey,
  type RegistrationOptions,
  type SecondFactors,
  type Session,
  type SessionSummary,
  type StartedPresentation,
  type TotpSetup,
  type WalletAuthorization,
} from "./login.js";
export {
  type AuthorizeOptions,
  type Discovery,
  type FlowStorage,
  type IdTokenClaims,
  OidcClient,
  OidcError,
  type OidcOptions,
  pkceChallenge,
  type Tokens,
} from "./oidc.js";
export {
  type VerifiedWebhook,
  type VerifyWebhookOptions,
  verifyWebhook,
  WebhookError,
  type WebhookEvent,
  type WebhookObject,
} from "./webhooks.js";
export {
  assertionJson,
  createCredential,
  creationOptions,
  getCredential,
  type PasskeyRequest,
  passkeyAutofillAvailable,
  registrationJson,
  requestOptions,
} from "./webauthn.js";
