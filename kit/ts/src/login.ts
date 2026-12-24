// SPDX-License-Identifier: MIT
// The session API: what a login UI needs – logging in, further checks, finishing OpenID Connect auth requests – and
// what an account does for itself (second factors, password, sessions).

import { getDigitalCredential } from "./credentials.js";
import { Http, type HttpOptions } from "./http.js";
import { createCredential, getCredential, type PasskeyRequest } from "./webauthn.js";

export interface Account {
  id: string;
  tenant: string;
  /** The login name. */
  address: string;
  display_name: string;
}

export interface NewSession {
  id: string;
  /** Shown once; send it as the bearer token. Not there when the session is kept in the cookie (`cookies`). */
  token?: string;
  expires_at: string;
  account: Account;
  /**
   * After a password login: this device's token for the address. Keep it and send it with the next login – failed
   * logins of others then cannot lock the account out on this device.
   */
  device_token?: string;
}

/** A presentation of a digital credential, started (KPR 0022, 5). */
export interface StartedPresentation {
  id: string;
  /** Kept by the browser to read the result – never given to the wallet. */
  secret: string;
  /** The wallet's link: opened on this device, or shown as `qr_code` across devices. None over the API. */
  uri?: string | null;
  /** `uri` as a QR code (`data:` URL of an SVG image). */
  qr_code?: string | null;
  /** Over the Digital Credentials API: the signed request object. */
  request?: string | null;
  expires_at: string;
}

/** A wallet's authorization waiting for the person (OpenID4VCI's authorization code flow). */
export interface WalletAuthorization {
  tenant: string;
  tenant_name: string;
  credential_type: string;
  type_name: string;
  title: string;
  /** What the wallet calls itself – unchecked unless `attested`. */
  client_id: string;
  attested: boolean;
  expires_at: string;
}

export interface Session {
  id: string;
  account: Account;
  /** `password`, `totp`, `passkey`, `recovery`. */
  checks: string[];
  created_at: string;
  expires_at: string;
}

export interface SessionSummary {
  id: string;
  checks: string[];
  created_at: string;
  expires_at: string;
  client_address: string | null;
  user_agent: string | null;
}

export interface AuthRequest {
  id: string;
  /** The name of the application asking. */
  application: string;
  scopes: string[];
  /** `none`, `login`, `consent`, `select_account`. */
  prompt: string[];
  /** The session may be at most this many seconds old. */
  max_age: number | null;
  expires_at: string;
  /** A device's login (RFC 8628): finishing it asks for consent every time. */
  device: boolean;
}

/** A login at an identity provider linked to the account. */
export interface IdpLink {
  identity_provider: string;
  /** The provider's name. */
  name: string;
  /** Who the account is at the provider. */
  subject: string;
  created_at: string;
}

/** The contact address of the account, of any domain. */
export interface Contact {
  email: string | null;
  /** Shown to be the person's: then it is a login where the tenant allows it, and kernoid writes to it. */
  verified: boolean;
  /** A code can be sent to confirm it. */
  can_confirm: boolean;
}

/** The language of the emails kernoid writes to the account – invitations sent for it, notices. */
export interface EmailLanguage {
  /** The account's own choice; null follows its tenant's. */
  language: string | null;
  /** What kernoid writes in for it now. */
  used: string;
  /** The languages kernoid writes in. */
  available: string[];
}

/** What an account agreed an application may have. */
export interface Consent {
  application: string;
  application_name: string;
  scopes: string[];
  granted_at: string;
}

/** Errors a login UI may end an auth request with. */
export type DeclineReason =
  | "login_required"
  | "consent_required"
  | "interaction_required"
  | "account_selection_required"
  | "access_denied";

export interface SecondFactors {
  totp: boolean;
  passkeys: number;
  recovery_codes_left: number;
  /** The tenant requires a second factor. */
  required: boolean;
  /** Without one yet: until when the account may still log in without one (the tenant's grace period). */
  setup_due: string | null;
  /** This login has to pass a second factor before it reaches the account's data or an application. */
  needed: boolean;
  /** A second factor would add something to this login: it did not pass the account's own, which changes to how one logs
   * in need, or there is none and it passed one check alone. */
  can_add: boolean;
}

export interface TotpSetup {
  /** Base32, for typing in. */
  secret: string;
  /** `otpauth://` URI, to open in an authenticator app on this device. */
  uri: string;
  /** The URI as a QR code: an SVG image as a `data:` URL, for an `<img>`. */
  qr_code: string;
}

export interface Passkey {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
}

/** Where an address logs in. */
export interface LoginOptions {
  /** If set, the address logs in at this identity provider instead of with a password. */
  identity_provider: { id: string; name: string } | null;
}

/** What registering offers at an instance. */
export interface RegistrationOptions {
  /** People without an address of their own may register. */
  open: boolean;
  /** Domains on which a new account may take an address – a mailbox. */
  domains: string[];
  usernames: boolean;
  /** kernoid sends codes; without it, registering works only with the providers. */
  by_email: boolean;
}

export interface NewRegistration {
  /** Where the code goes; becomes the verified contact address. */
  email: string;
  password: string;
  displayName: string;
  /** An address of one's own on one of the offered domains. */
  nativeAddress?: string;
  username?: string;
}

/** A provider login that found an account with its verified address: link it, or create a separate account. */
export interface LinkProposal {
  email: string;
  provider: string;
  may_register: boolean;
  /** Started with `startIdpLink`: confirm it with the session of the account it was started for. */
  own: boolean;
}

interface Challenge {
  challenge_id: string;
  options: unknown;
}

/** Whether a session has passed more than one factor (two different checks, or a passkey). */
export function isMultiFactor(session: Pick<Session, "checks">): boolean {
  return new Set(session.checks).size > 1 || session.checks.includes("passkey");
}

export class LoginClient {
  readonly http: Http;

  constructor(options: HttpOptions = {}) {
    this.http = new Http(options);
  }

  /** The session token in use, if any. */
  get token(): string | undefined {
    return this.http.token;
  }

  set token(token: string | undefined) {
    this.http.token = token;
  }

  // Logging in

  /**
   * Checks address and password and creates a session; the client uses its token from then on. `deviceToken` is the
   * `device_token` of an earlier login with this address on this device.
   */
  async login(address: string, password: string, lifetimeSeconds?: number, deviceToken?: string): Promise<NewSession> {
    const body: Record<string, unknown> = { address, password };
    if (lifetimeSeconds !== undefined) body.lifetime_seconds = lifetimeSeconds;
    if (deviceToken !== undefined) body.device_token = deviceToken;
    if (this.http.cookies) body.cookie = true;
    const session = await this.http.request<NewSession>("POST", "/v1/sessions", body);
    this.token = session.token;
    return session;
  }

  /**
   * Logs in with a passkey alone – the browser offers the person's passkeys, in a dialog or (`conditional`) in the
   * autofill of the address field.
   */
  async loginWithPasskey(lifetimeSeconds?: number, request: PasskeyRequest = {}): Promise<NewSession> {
    const challenge = await this.http.request<Challenge>("POST", "/v1/sessions/passkey/start");
    const credential = await getCredential(challenge.options, navigator.credentials, request);
    const body: Record<string, unknown> = { challenge_id: challenge.challenge_id, credential };
    if (lifetimeSeconds !== undefined) body.lifetime_seconds = lifetimeSeconds;
    if (this.http.cookies) body.cookie = true;
    const session = await this.http.request<NewSession>("POST", "/v1/sessions/passkey/finish", body);
    this.token = session.token;
    return session;
  }

  /** Where an address logs in – at an identity provider its domain is routed to, or with a password. */
  loginOptions(address: string): Promise<LoginOptions> {
    return this.http.request("GET", `/v1/login-options?address=${encodeURIComponent(address)}`);
  }

  /** Starts a login at an identity provider; returns where to send the browser – the same one: kernoid takes the answer
   * only from the browser that opened this address. */
  async startIdpLogin(identityProvider: string, options: { authRequest?: string; loginHint?: string } = {}): Promise<string> {
    const body: Record<string, string> = { identity_provider: identityProvider };
    if (options.authRequest) body.auth_request = options.authRequest;
    if (options.loginHint) body.login_hint = options.loginHint;
    return (await this.http.request<{ url: string }>("POST", "/v1/idp-logins", body)).url;
  }

  /** Exchanges what `/login/idp` received after a login at an identity provider for a session – once. */
  async exchangeIdpLogin(login: string, lifetimeSeconds?: number): Promise<{ session: NewSession; authRequest: string | null }> {
    const body: Record<string, unknown> = { login };
    if (lifetimeSeconds !== undefined) body.lifetime_seconds = lifetimeSeconds;
    if (this.http.cookies) body.cookie = true;
    const result = await this.http.request<{ session: NewSession; auth_request: string | null }>("POST", "/v1/idp-logins/session", body);
    this.token = result.session.token;
    return { session: result.session, authRequest: result.auth_request };
  }

  /** The providers offered to everyone on the login page ("Sign in with …"). */
  loginProviders(): Promise<{ id: string; name: string }[]> {
    return this.http.request("GET", "/v1/login-providers");
  }

  // Registering

  registrationOptions(): Promise<RegistrationOptions> {
    return this.http.request("GET", "/v1/registration");
  }

  /** Starts a registration; kernoid sends a code to the email address. Returns the registration's id. */
  async register(registration: NewRegistration): Promise<string> {
    const body: Record<string, string> = {
      email: registration.email,
      password: registration.password,
      display_name: registration.displayName,
    };
    if (registration.nativeAddress) body.native_address = registration.nativeAddress;
    if (registration.username) body.username = registration.username;
    return (await this.http.request<{ id: string }>("POST", "/v1/registrations", body)).id;
  }

  /** Finishes a registration with the code from the message; returns the new account's id. */
  async confirmRegistration(id: string, code: string): Promise<string> {
    const path = `/v1/registrations/${encodeURIComponent(id)}/confirm`;
    return (await this.http.request<{ account: string }>("POST", path, { code })).account;
  }

  // A new password

  /** Whether some accounts of the instance may ask for a link to set a new password, sent to their contact address. */
  async passwordLinkOffered(): Promise<boolean> {
    return (await this.http.request<{ offered: boolean }>("GET", "/v1/password-links")).offered;
  }

  /** Asks for such a link; resolves the same whether or not the account exists. */
  requestPasswordLink(login: string): Promise<void> {
    return this.http.request("POST", "/v1/password-links", { login });
  }

  /** Sets the password of the account a one-time link (`/login/password#<token>`) belongs to; every session of it ends.
   * Returns what the account logs in with. */
  async redeemPasswordLink(token: string, password: string): Promise<string> {
    return (await this.http.request<{ address: string }>("POST", "/v1/password-links/redeem", { token, password })).address;
  }

  // Linking

  /** What a provider login proposes (`/login/idp#link=…`); does not use the code up. */
  linkProposal(login: string): Promise<LinkProposal> {
    return this.http.request("POST", "/v1/idp-logins/proposal", { login });
  }

  /** Links the provider login of a proposal to the account this client is logged in as. */
  confirmIdpLink(login: string): Promise<void> {
    return this.http.request("POST", "/v1/idp-logins/link", { login });
  }

  /** Creates a separate account for the provider login of a proposal and logs it in. */
  async registerInstead(login: string, lifetimeSeconds?: number): Promise<{ session: NewSession; authRequest: string | null }> {
    const body: Record<string, unknown> = { login };
    if (lifetimeSeconds !== undefined) body.lifetime_seconds = lifetimeSeconds;
    if (this.http.cookies) body.cookie = true;
    const result = await this.http.request<{ session: NewSession; auth_request: string | null }>("POST", "/v1/idp-logins/register", body);
    this.token = result.session.token;
    return { session: result.session, authRequest: result.auth_request };
  }

  /** Starts linking a provider to the account this client is logged in as – after a recent login; returns where to
   * send the browser. */
  async startIdpLink(identityProvider: string): Promise<string> {
    return (await this.http.request<{ url: string }>("POST", "/v1/account/idp-links", { identity_provider: identityProvider })).url;
  }

  /** The providers the account is linked to. */
  idpLinks(): Promise<IdpLink[]> {
    return this.http.request("GET", "/v1/account/idp-links");
  }

  /** The providers the account may link: its tenant's and the whole instance's. */
  linkableProviders(): Promise<{ id: string; name: string }[]> {
    return this.http.request("GET", "/v1/account/idp-providers");
  }

  /** Unlinks a provider – after a recent login; never the last way to log in. */
  unlinkIdp(link: Pick<IdpLink, "identity_provider" | "subject">): Promise<void> {
    return this.http.request("DELETE", `/v1/account/idp-links/${encodeURIComponent(link.identity_provider)}/${encodeURIComponent(link.subject)}`);
  }

  session(): Promise<Session> {
    return this.http.request("GET", "/v1/sessions/current");
  }

  /**
   * Logs out: ends the session and forgets its token. If the session came from a SAML provider with single logout,
   * returns where to send the browser next, to log out there too.
   */
  async logout(): Promise<string | null> {
    const answer = await this.http.request<{ redirect: string | null }>("POST", "/v1/sessions/current/logout");
    this.token = undefined;
    return answer.redirect;
  }

  // Further checks of the session

  checkTotp(code: string): Promise<Session> {
    return this.http.request("POST", "/v1/sessions/current/totp", { code });
  }

  checkRecoveryCode(code: string): Promise<Session> {
    return this.http.request("POST", "/v1/sessions/current/recovery", { code });
  }

  async checkPasskey(): Promise<Session> {
    const challenge = await this.http.request<Challenge>("POST", "/v1/sessions/current/passkey/start");
    const credential = await getCredential(challenge.options);
    return this.http.request("POST", "/v1/sessions/current/passkey/finish", {
      challenge_id: challenge.challenge_id,
      credential,
    });
  }

  // OpenID Connect auth requests

  authRequest(id: string): Promise<AuthRequest> {
    return this.http.request("GET", `/v1/auth-requests/${encodeURIComponent(id)}`);
  }

  /**
   * The auth request of a device's user code (RFC 8628), entered by the person this client is logged in as; answer it
   * as any other. Fails with `not-found` for a code that is not pending.
   */
  async enterUserCode(userCode: string): Promise<string> {
    return (await this.http.request<{ auth_request: string }>("POST", "/v1/device-requests", { user_code: userCode })).auth_request;
  }

  /**
   * Finishes an auth request with the session; returns where to send the browser. If it fails with `consent-required`,
   * show what the application asks for and finish again with `{ consent: true }`; with `mfa-required` – also where the
   * account has a second factor of its own accord –, have it passed (`checkTotp`, `checkPasskey`) or set one up first.
   */
  async finishAuthRequest(id: string, options: { consent?: boolean } = {}): Promise<string> {
    const path = `/v1/auth-requests/${encodeURIComponent(id)}`;
    const body = options.consent ? { consent: true } : undefined;
    const finished = await this.http.request<{ callback_url: string }>("POST", path, body);
    return finished.callback_url;
  }

  /** Ends an auth request without a login; returns where to send the browser. */
  async declineAuthRequest(id: string, error: DeclineReason): Promise<string> {
    const path = `/v1/auth-requests/${encodeURIComponent(id)}/decline`;
    const finished = await this.http.request<{ callback_url: string }>("POST", path, { error });
    return finished.callback_url;
  }

  // Digital credentials

  /** The purposes of the instance's tenants that log in with a credential. */
  credentialLogins(): Promise<{ id: string; name: string }[]> {
    return this.http.request("GET", "/v1/credentials/logins");
  }

  /**
   * Starts a presentation for a purpose: over the Digital Credentials API (`dcApi`), or with a link the wallet opens –
   * on this device (`sameDevice`, back to `redirect`) or across devices as a QR code.
   */
  startPresentation(purpose: string, options: { sameDevice?: boolean; redirect?: string; dcApi?: boolean } = {}): Promise<StartedPresentation> {
    const body: Record<string, unknown> = { purpose, same_device: options.sameDevice ?? false, dc_api: options.dcApi ?? false };
    if (options.redirect) body.redirect = options.redirect;
    return this.http.request("POST", "/v1/credentials/presentations", body);
  }

  /** Asks the wallet through the Digital Credentials API and hands kernoid its answer. */
  async presentOverDcApi(started: StartedPresentation, signal?: AbortSignal): Promise<void> {
    if (!started.request) throw new TypeError("the presentation was not started for the Digital Credentials API");
    const data = await getDigitalCredential(started.request, signal);
    const path = `/v1/credentials/presentations/${encodeURIComponent(started.id)}/dc-api`;
    await this.http.request("POST", path, { secret: started.secret, data });
  }

  /** Where a presentation stands: `waiting`, `sent`, `done` or `failed`. */
  async presentationState(id: string, secret: string): Promise<string> {
    const path = `/v1/credentials/presentations/${encodeURIComponent(id)}/state`;
    return (await this.http.request<{ state: string }>("POST", path, { secret })).state;
  }

  /** A session for the account the presented credential is linked to – once. */
  async loginWithPresentation(id: string, secret: string, responseCode?: string): Promise<NewSession> {
    const body: Record<string, unknown> = { secret };
    if (responseCode) body.response_code = responseCode;
    if (this.http.cookies) body.cookie = true;
    const path = `/v1/credentials/presentations/${encodeURIComponent(id)}/session`;
    const session = await this.http.request<NewSession>("POST", path, body);
    this.token = session.token;
    return session;
  }

  /** A wallet's authorization, by the handle the login UI got (`#request=…`). */
  walletAuthorization(request: string): Promise<WalletAuthorization> {
    return this.http.request("POST", "/v1/credentials/authorization", { request });
  }

  /** The logged-in person agrees; returns where to send the browser – back to the wallet. */
  async approveWalletAuthorization(request: string): Promise<string> {
    return (await this.http.request<{ redirect: string }>("POST", "/v1/credentials/authorization/approve", { request })).redirect;
  }

  /** The person declines; returns where to send the browser. */
  async declineWalletAuthorization(request: string): Promise<string> {
    return (await this.http.request<{ redirect: string }>("POST", "/v1/credentials/authorization/decline", { request })).redirect;
  }

  // One's own account

  secondFactors(): Promise<SecondFactors> {
    return this.http.request("GET", "/v1/account/factors");
  }

  /** Proposes a TOTP secret (needs a recent session, with a second factor if the account has one); confirm it with a first code. */
  startTotp(): Promise<TotpSetup> {
    return this.http.request("POST", "/v1/account/totp");
  }

  confirmTotp(code: string): Promise<void> {
    return this.http.request("POST", "/v1/account/totp/confirm", { code });
  }

  removeTotp(): Promise<void> {
    return this.http.request("DELETE", "/v1/account/totp");
  }

  passkeys(): Promise<Passkey[]> {
    return this.http.request("GET", "/v1/account/passkeys");
  }

  /** Creates a passkey for the account (needs a recent session, with a second factor if the account has one); returns its id. */
  async registerPasskey(name: string): Promise<string> {
    const challenge = await this.http.request<Challenge>("POST", "/v1/account/passkeys/start");
    const credential = await createCredential(challenge.options);
    const created = await this.http.request<{ id: string }>("POST", "/v1/account/passkeys/finish", {
      challenge_id: challenge.challenge_id,
      credential,
      name,
    });
    return created.id;
  }

  removePasskey(id: string): Promise<void> {
    return this.http.request("DELETE", `/v1/account/passkeys/${encodeURIComponent(id)}`);
  }

  /** New recovery codes, replacing earlier ones (needs a recent session, with a second factor if the account has one); shown once. */
  async generateRecoveryCodes(): Promise<string[]> {
    return (await this.http.request<{ codes: string[] }>("POST", "/v1/account/recovery-codes")).codes;
  }

  /** Needs the current password and a recent session, with a second factor if the account has one; the account's other sessions end. */
  changePassword(currentPassword: string, newPassword: string): Promise<void> {
    return this.http.request("PUT", "/v1/account/password", {
      current_password: currentPassword,
      new_password: newPassword,
    });
  }

  updateProfile(displayName: string): Promise<void> {
    return this.http.request("PATCH", "/v1/account", { display_name: displayName });
  }

  contact(): Promise<Contact> {
    return this.http.request("GET", "/v1/account/contact");
  }

  /** Has a code sent to the contact address that is not confirmed yet; it is good for an hour. */
  sendContactCode(): Promise<void> {
    return this.http.request("POST", "/v1/account/contact/code");
  }

  confirmContact(code: string): Promise<void> {
    return this.http.request("POST", "/v1/account/contact/confirm", { code });
  }

  emailLanguage(): Promise<EmailLanguage> {
    return this.http.request("GET", "/v1/account/language");
  }

  /** `null` follows the tenant's language. */
  setEmailLanguage(language: string | null): Promise<void> {
    return this.http.request("PUT", "/v1/account/language", { language });
  }

  /** The applications the account agreed to. */
  consents(): Promise<Consent[]> {
    return this.http.request("GET", "/v1/account/consents");
  }

  /** Withdraws a consent, and the application's tokens – offline access included. */
  revokeConsent(application: string): Promise<void> {
    return this.http.request("DELETE", `/v1/account/consents/${encodeURIComponent(application)}`);
  }

  sessions(): Promise<SessionSummary[]> {
    return this.http.request("GET", "/v1/sessions");
  }

  endSession(id: string): Promise<void> {
    return this.http.request("DELETE", `/v1/sessions/${encodeURIComponent(id)}`);
  }
}
