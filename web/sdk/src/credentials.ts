// SPDX-License-Identifier: AGPL-3.0-or-later
// Digital credentials in the browser (KPR 0022, 5.3): asking a wallet through the W3C Digital Credentials API –
// `navigator.credentials.get` with `digital` – for the signed OpenID4VP request kernoid made. kernoid verifies the
// answer; this only hands it over.

/** OpenID4VP 1.0, appendix A: the protocol of a signed request over the Digital Credentials API. */
export const DC_API_PROTOCOL = "openid4vp-v1-signed";

interface DigitalCredentialLike {
  protocol?: string;
  data?: unknown;
}

/** Whether this browser offers the Digital Credentials API. */
export function digitalCredentialsAvailable(): boolean {
  return typeof window !== "undefined" && "DigitalCredential" in window && typeof navigator.credentials?.get === "function";
}

/**
 * Asks a wallet for the credential `request` (the signed request object kernoid gave) describes; returns the
 * credential's `data` – what goes back to kernoid. Fails as `navigator.credentials.get` does (e.g. `NotAllowedError`
 * when the person declines).
 */
export async function getDigitalCredential(request: string, signal?: AbortSignal): Promise<Record<string, unknown>> {
  const options = {
    mediation: "required",
    digital: { requests: [{ protocol: DC_API_PROTOCOL, data: { request } }] },
    ...(signal ? { signal } : {}),
  };
  const credential = (await navigator.credentials.get(options as CredentialRequestOptions)) as DigitalCredentialLike | null;
  if (!credential || credential.protocol !== DC_API_PROTOCOL || typeof credential.data !== "object" || credential.data === null) {
    throw new DOMException("the wallet gave no credential", "NotAllowedError");
  }
  return credential.data as Record<string, unknown>;
}
