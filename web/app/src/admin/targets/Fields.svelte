<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The fields of a connected service, of a new one or of one that is there: where it is, how kernoid logs in, who goes
     there and what it is told. -->
<script lang="ts">
  import { t } from "../../i18n.js";
  import { type Target, mappingText } from "../scimTargets.js";
  import Check from "../ui/Check.svelte";
  import Field from "../ui/Field.svelte";
  import Select from "../ui/Select.svelte";

  let { target }: { target?: Target | undefined } = $props();

  const DEFAULT = "displayName = display_name\nname.givenName = given_name\nname.familyName = family_name\nemails = email";
  // svelte-ignore state_referenced_locally
  let login = $state(target?.auth.type ?? "bearer");
</script>

<Field label={t("Name")} name="name" required value={target?.name} placeholder={t("e.g. Ticket system")} />
<Field
  label={t("Address of its SCIM service")}
  name="base_url"
  type="url"
  required
  value={target?.base_url}
  placeholder="https://"
  hint={t("https, and public; without /Users")}
/>
<label>
  <span>{t("kernoid logs in with")}</span>
  <select name="auth" bind:value={login}>
    <option value="bearer">{t("a token")}</option>
    <option value="basic">{t("a user name and password")}</option>
    <option value="oauth">{t("OAuth client credentials")}</option>
  </select>
</label>
{#if login !== "bearer"}
  <Field label={login === "oauth" ? t("Client ID") : t("User name")} name="user" required autocomplete="off" value={target?.auth.user} />
{/if}
{#if login === "oauth"}
  <Field label={t("Address that gives access tokens")} name="token_url" type="url" required value={target?.auth.token_url} placeholder="https://" />
  <Field label={t("Scopes")} name="scope" value={target?.auth.scope} hint={t("only if the service asks for them")} />
{/if}
<Field
  label={login === "bearer" ? t("Token") : login === "oauth" ? t("Client secret") : t("Password")}
  name="secret"
  type="password"
  autocomplete="new-password"
  required={!target}
  hint={target ? t("empty: as it is; another address needs it again") : undefined}
/>
<Select
  label={t("Who goes there")}
  name="everyone"
  value={target?.everyone ? "yes" : "no"}
  options={[
    ["no", t("only the accounts and groups named for it")],
    ["yes", t("every person of the tenant")],
  ]}
/>
<Select
  label={t("Who no longer belongs there is")}
  name="removal"
  value={target?.removal}
  options={[
    ["deactivate", t("deactivated there")],
    ["delete", t("deleted there")],
  ]}
/>
<Check
  label={t("Take over accounts and groups that are there already")}
  name="adopt"
  checked={target?.adopt ?? false}
  hint={t("those with the same name; otherwise they are left alone and shown as a conflict")}
/>
<details>
  <summary>{t("More settings")}</summary>
  <div class="stack">
    <Field
      label={t("Removals at once that wait for you")}
      name="removal_limit"
      type="number"
      min="0"
      required
      value={target?.removal_limit ?? 10}
      hint={t("more than this, and than a tenth of the accounts there, are removed only once you confirm it")}
    />
    <label>
      <span>{t("What it is told of a person")}</span>
      <textarea name="mapping" rows="6" spellcheck="false" value={target ? mappingText(target.mapping) : DEFAULT}></textarea>
      <small class="muted">
        {t("One line each: SCIM attribute = source. Sources: {sources}. The login name is always told.", {
          sources: "account_id, login, username, email, display_name, given_name, family_name, language, external_id, groups, fixed:…",
        })}
      </small>
    </label>
  </div>
</details>
