<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The credential types the tenant issues (KPR 0022, 10.1): a name that stays, a title, what kernoid puts into them,
     their formats and how long they are valid. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { admin, every, need } from "../api.svelte.js";
  import { Action } from "../ui.svelte.js";
  import Buttons from "../ui/Buttons.svelte";
  import Check from "../ui/Check.svelte";
  import Dialog from "../ui/Dialog.svelte";
  import Field from "../ui/Field.svelte";
  import Form from "../ui/Form.svelte";
  import Head from "../ui/Head.svelte";
  import Outcome from "../ui/Outcome.svelte";
  import { CLAIMS, type CredentialType, FORMATS, days, formatName } from "./shared.js";

  let { manage }: { manage: boolean } = $props();

  const action = new Action();
  const types = loaded(async () => (await every((page) => admin.GET("/v1/credentials/types", { params: { query: page } }))) as CredentialType[]);
  let editing = $state<CredentialType | "new">();
  const existing = $derived(typeof editing === "object" ? editing : undefined);

  const claimName = (claim: string) => t(CLAIMS.find(([value]) => value === claim)?.[1] ?? claim);

  async function change(work: () => Promise<unknown>, done?: string): Promise<void> {
    if (await action.run(work, done)) await types.refetch();
  }

  function save(field: (name: string) => string, all: (name: string) => string[]): void {
    const target = existing;
    void change(async () => {
      const formats = all("formats");
      if (formats.length === 0) throw new Error(t("Choose at least one format."));
      const lifetime = Number.parseFloat(field("lifetime").replace(",", "."));
      if (!(lifetime > 0)) throw new Error(t("Give how many days a credential is valid."));
      const body = {
        name: target?.name ?? field("name"),
        title: field("title"),
        claims: all("claims"),
        formats,
        lifetime_secs: Math.round(lifetime * 86400),
        approval: all("approval").length > 0,
      };
      if (target) await need(admin.PUT("/v1/credentials/types/{id}", { params: { path: { id: target.id } }, body }));
      else await need(admin.POST("/v1/credentials/types", { body }));
      editing = undefined;
    }, t("Saved."));
  }
</script>

<Head
  title={t("Credential types")}
  description={t("What the tenant issues to its accounts' wallets: each type with its claims, formats and lifetime. Offers make a credential of a type for an account.")}
>
  {#if manage}
    <button type="button" class="primary" onclick={() => (editing = "new")}>{t("New credential type")}</button>
  {/if}
</Head>
<Outcome {action} />
<table class="nodes">
  <tbody>
    {#each types.value ?? [] as type (type.id)}
      <tr>
        <td class="name">
          {#if manage}
            <button type="button" class="quiet file" onclick={() => (editing = type)}>{type.title}</button>
          {:else}
            {type.title}
          {/if}
          <div class="small muted">
            <code>{type.name}</code> · {type.formats.map(formatName).join(", ")} · {days(type.lifetime_secs)}
            {#if type.approval}· {t("needs approval")}{/if}
          </div>
          <div class="small muted">{type.claims.length > 0 ? type.claims.map(claimName).join(", ") : t("no claims")}</div>
        </td>
        <td class="end">
          {#if manage}
            <button
              type="button"
              class="quiet danger"
              disabled={action.busy}
              onclick={async () =>
                (await sure(t("Delete the credential type {name}? Credentials already issued stay valid until they expire.", { name: type.title }), t("Delete"))) &&
                void change(() => need(admin.DELETE("/v1/credentials/types/{id}", { params: { path: { id: type.id } } })))}
            >
              {t("Delete")}
            </button>
          {/if}
        </td>
      </tr>
    {:else}
      <tr><td class="muted">{emptyText(types, t("No credential types yet."))}</td></tr>
    {/each}
  </tbody>
</table>

{#if editing}
  <Dialog title={existing?.title ?? t("New credential type")} onClose={() => (editing = undefined)} wide>
    <Form submit={save}>
      <Field
        label={t("Name")}
        name="name"
        required
        value={existing?.name ?? ""}
        disabled={Boolean(existing)}
        pattern="[a-z0-9\-]+"
        placeholder="membership"
        hint={t("lower-case letters, digits and -; part of the credential's type, never changed")}
      />
      <Field label={t("Title")} name="title" required value={existing?.title ?? ""} placeholder={t("Membership")} />
      <fieldset class="choice">
        <legend>{t("Claims")}</legend>
        {#each CLAIMS as [claim, label] (claim)}
          <Check label={t(label)} name="claims" value={claim} checked={existing?.claims.includes(claim) ?? claim !== "roles"} />
        {/each}
      </fieldset>
      <fieldset class="choice">
        <legend>{t("Formats")}</legend>
        {#each FORMATS as [format, label] (format)}
          <Check {label} name="formats" value={format} checked={existing?.formats.includes(format) ?? format === "dc+sd-jwt"} />
        {/each}
      </fieldset>
      <Field
        label={t("Valid for (days)")}
        name="lifetime"
        required
        inputmode="decimal"
        value={existing ? String(existing.lifetime_secs / 86400) : "365"}
      />
      <Check
        label={t("Approve each request")}
        name="approval"
        value="yes"
        checked={existing?.approval ?? false}
        hint={t("Wallets get the credential only once an administrator approved it under “Waiting”.")}
      />
      <Buttons busy={action.busy} onCancel={() => (editing = undefined)} />
    </Form>
  </Dialog>
{/if}
