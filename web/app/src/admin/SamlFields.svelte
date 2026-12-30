<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The settings of an application that speaks SAML 2.0, as fields of a form; `samlFrom` reads them back. -->
<script module lang="ts">
  /** `before` is what the fields showed: it has what they do not show. */
  export function samlFrom(field: (name: string) => string, all: (name: string) => string[], before: SamlApplication | undefined): SamlApplication {
    const attributes = attributesFrom(field("attributes"), before?.attributes ?? []);
    return {
      entity_id: field("entity_id"),
      acs_urls: acsFrom(field("acs"), before?.acs_urls ?? []),
      slo_url: field("slo_url") || null,
      slo_response_url: field("slo_response_url") || null,
      slo_binding: field("slo_binding"),
      slo_soap_url: field("slo_soap_url") || null,
      certificates: certificatesFrom(field("certificates")),
      encryption_certificate: field("encryption_certificate") || null,
      require_signed_requests: all("require_signed_requests").length > 0,
      idp_initiated: all("idp_initiated").length > 0,
      default_relay_state: field("default_relay_state") || null,
      name_id: field("name_id"),
      name_id_source: field("name_id") === "unspecified" ? field("name_id_source") || null : null,
      // Without a word on them, a new application gets the usual ones.
      ...(before || attributes.length ? { attributes } : {}),
    };
  }
</script>

<script lang="ts">
  import { t } from "../i18n.js";
  import { type SamlApplication, acsFrom, acsText, attributesFrom, attributesText, certificatesFrom } from "./saml.js";
  import { lines } from "./ui.svelte.js";
  import Area from "./ui/Area.svelte";
  import Check from "./ui/Check.svelte";
  import Field from "./ui/Field.svelte";
  import Select from "./ui/Select.svelte";

  let { saml }: { saml: SamlApplication | undefined } = $props();
  const SOURCES = ["account_id", "login", "username", "email", "display_name", "given_name", "family_name", "language", "external_id", "groups", "roles"];
</script>

<Field label={t("Entity id of the service")} name="entity_id" required value={saml?.entity_id ?? ""} placeholder="https://service.example.org/saml" />
<Area
  label={t("Where logins are answered to (Assertion Consumer Service)")}
  name="acs"
  value={acsText(saml?.acs_urls ?? [])}
  hint={t("one address per line, matched exactly; the first is the default")}
/>
<Select
  label={t("How the service knows a person")}
  name="name_id"
  value={saml?.name_id ?? "persistent"}
  options={[
    ["persistent", t("persistent – random, for this service only")],
    ["transient", t("transient – random at each login")],
    ["email", t("email – the address")],
    ["unspecified", t("a value of the account")],
  ]}
/>
<Select
  label={t("Which value, if one of the account")}
  name="name_id_source"
  value={saml?.name_id_source ?? ""}
  options={[["", "–"], ...SOURCES.filter((source) => source !== "groups" && source !== "roles").map((source): [string, string] => [source, source])]}
/>
<Area
  label={t("Attributes")}
  name="attributes"
  rows={5}
  value={attributesText(saml?.attributes ?? [])}
  hint={t("one per line: name = source, or name = \"fixed text\". Sources: {sources}. A new application without any gets address, name, given name and surname.", { sources: SOURCES.join(", ") })}
/>
<Area
  label={t("Signing certificates (PEM)")}
  name="certificates"
  rows={5}
  value={lines(saml?.certificates)}
  hint={t("the service's; needed for logout and signed login requests")}
/>
<Check label={t("Only take login requests the service signed")} name="require_signed_requests" checked={saml?.require_signed_requests ?? false} />
<Area
  label={t("Encryption certificate (PEM, RSA)")}
  name="encryption_certificate"
  value={saml?.encryption_certificate ?? ""}
  hint={t("with it, only the service can read what a login says")}
/>
<Field label={t("Single logout URL")} name="slo_url" value={saml?.slo_url ?? ""} />
<Select
  label={t("Logout messages go")}
  name="slo_binding"
  value={saml?.slo_binding ?? "redirect"}
  options={[
    ["redirect", t("in the address (HTTP-Redirect)")],
    ["post", t("in a form (HTTP-POST)")],
  ]}
/>
<Field label={t("Answers to its logout requests, if elsewhere")} name="slo_response_url" value={saml?.slo_response_url ?? ""} />
<Field
  label={t("Logout address without a browser (SOAP)")}
  name="slo_soap_url"
  value={saml?.slo_soap_url ?? ""}
  hint={t("the service then hears of every session that ends")}
/>
<Check
  label={t("Logins may begin here")}
  name="idp_initiated"
  checked={saml?.idp_initiated ?? false}
  hint={t("the service cannot tell whether the person wanted them; only if it needs that")}
/>
<Field label={t("RelayState of such logins")} name="default_relay_state" value={saml?.default_relay_state ?? ""} />
