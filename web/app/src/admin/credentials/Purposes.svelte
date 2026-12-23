<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The tenant's purposes (KPR 0022, 9 and 12): what it asks of a wallet – a DCQL query – and why, to log in or to
     check something, with the instance's trust configurations its credentials are checked with. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { admin, every, need } from "../api.svelte.js";
  import { Action } from "../ui.svelte.js";
  import Area from "../ui/Area.svelte";
  import Buttons from "../ui/Buttons.svelte";
  import Check from "../ui/Check.svelte";
  import Dialog from "../ui/Dialog.svelte";
  import Field from "../ui/Field.svelte";
  import Form from "../ui/Form.svelte";
  import Head from "../ui/Head.svelte";
  import Outcome from "../ui/Outcome.svelte";
  import Select from "../ui/Select.svelte";
  import { type Purpose, type Trust, formatName } from "./shared.js";

  let { manage }: { manage: boolean } = $props();

  /** A query to start from: the family name from a PID as SD-JWT VC. */
  const EXAMPLE = {
    credentials: [
      {
        id: "pid",
        format: "dc+sd-jwt",
        meta: { vct_values: ["urn:eudi:pid:1"] },
        claims: [{ path: ["family_name"] }, { path: ["given_name"] }],
      },
    ],
  };

  const action = new Action();
  const purposes = loaded(async () => (await every((page) => admin.GET("/v1/credentials/purposes", { params: { query: page } }))) as Purpose[]);
  const trusts = loaded(async () => (await every((page) => admin.GET("/v1/credentials/trust", { params: { query: page } }))) as Trust[]);
  let editing = $state<Purpose | "new">();
  const existing = $derived(typeof editing === "object" ? editing : undefined);
  /** Why the query in the dialog is not a query, while it is not. */
  let queryError = $state<string>();

  const trustName = (id: string) => (trusts.value ?? []).find((trust) => trust.id === id)?.name ?? id;
  const useName = (use: string) => (use === "login" ? t("to log in") : use === "check" ? t("to check") : use);

  /** The registrar's dataset of the text – none when empty –, or why it is none. */
  function parseDataset(text: string): { dataset: Record<string, never> | null } | { error: string } {
    if (text.trim() === "") return { dataset: null };
    try {
      const value: unknown = JSON.parse(text);
      if (typeof value === "object" && value !== null && !Array.isArray(value)) return { dataset: value as Record<string, never> };
    } catch {
      // Answered below.
    }
    return { error: t("The registrar's dataset is a JSON object.") };
  }

  /** The DCQL query of the text, or why it is none. */
  function parseQuery(text: string): { query: Record<string, never> } | { error: string } {
    let value: unknown;
    try {
      value = JSON.parse(text);
    } catch (failure) {
      return { error: t("The query is not JSON: {reason}", { reason: failure instanceof Error ? failure.message : String(failure) }) };
    }
    if (typeof value !== "object" || value === null || Array.isArray(value)) return { error: t("The query is a JSON object.") };
    if (!Array.isArray((value as { credentials?: unknown }).credentials)) return { error: t("The query names its credentials in “credentials”.") };
    return { query: value as Record<string, never> };
  }

  async function change(work: () => Promise<unknown>, done?: string): Promise<void> {
    if (await action.run(work, done)) await purposes.refetch();
  }

  function save(field: (name: string) => string, all: (name: string) => string[]): void {
    const target = existing;
    const parsed = parseQuery(field("query"));
    if ("error" in parsed) {
      queryError = parsed.error;
      return;
    }
    const dataset = parseDataset(field("registrar_dataset"));
    if ("error" in dataset) {
      queryError = dataset.error;
      return;
    }
    queryError = undefined;
    const certificate = field("registration_certificate").trim();
    const body = {
      name: field("name"),
      use: field("use"),
      query: parsed.query,
      trust: all("trust"),
      registration_certificate: certificate === "" ? null : certificate,
      registrar_dataset: dataset.dataset,
    };
    void change(async () => {
      if (target) await need(admin.PUT("/v1/credentials/purposes/{id}", { params: { path: { id: target.id } }, body }));
      else await need(admin.POST("/v1/credentials/purposes", { body }));
      editing = undefined;
    }, t("Saved."));
  }

  function edit(purpose: Purpose | "new"): void {
    queryError = undefined;
    editing = purpose;
  }
</script>

<Head
  title={t("Purposes")}
  description={t("What the tenant asks of a wallet, and why: a DCQL query and the trust configurations its credentials are checked with – to log in, or to check something.")}
>
  {#if manage}
    <button type="button" class="primary" onclick={() => edit("new")}>{t("New purpose")}</button>
  {/if}
</Head>
<Outcome {action} />
<table class="nodes">
  <tbody>
    {#each purposes.value ?? [] as purpose (purpose.id)}
      <tr>
        <td class="name">
          {#if manage}
            <button type="button" class="quiet file" onclick={() => edit(purpose)}>{purpose.name}</button>
          {:else}
            {purpose.name}
          {/if}
          <div class="small muted">
            {useName(purpose.use)} · {purpose.trust.length > 0 ? purpose.trust.map(trustName).join(", ") : t("no trust configuration")}
            {#if purpose.registration_certificate}· {t("with registration certificate")}{/if}
          </div>
        </td>
        <td class="end">
          {#if manage}
            <button
              type="button"
              class="quiet danger"
              disabled={action.busy}
              onclick={async () =>
                (await sure(t("Delete the purpose {name}?", { name: purpose.name }), t("Delete"))) &&
                void change(() => need(admin.DELETE("/v1/credentials/purposes/{id}", { params: { path: { id: purpose.id } } })))}
            >
              {t("Delete")}
            </button>
          {/if}
        </td>
      </tr>
    {:else}
      <tr><td class="muted">{emptyText(purposes, t("No purposes yet."))}</td></tr>
    {/each}
  </tbody>
</table>

{#if editing}
  <Dialog title={existing?.name ?? t("New purpose")} onClose={() => (editing = undefined)} wide>
    <Form submit={save}>
      <Field label={t("Name")} name="name" required value={existing?.name ?? ""} hint={t("shown to the person and to the wallet")} />
      <Select
        label={t("Use")}
        name="use"
        value={existing?.use ?? "check"}
        options={[
          ["check", t("Check – the claims go to whoever asked")],
          ["login", t("Log in – a linked credential logs in to its account")],
        ]}
      />
      <Area
        label={t("Query (DCQL, JSON)")}
        name="query"
        rows={12}
        value={JSON.stringify(existing?.query ?? EXAMPLE, null, 2)}
        hint={t("Only the claims named here are asked for.")}
      />
      <Area
        label={t("Registration certificate (optional)")}
        name="registration_certificate"
        rows={3}
        value={existing?.registration_certificate ?? ""}
        hint={t("The JWT (rc-wrp+jwt) the registrar issued for this use. Wallets receive it; the query may ask for nothing it does not register.")}
      />
      <Area
        label={t("Registrar's dataset (optional, JSON)")}
        name="registrar_dataset"
        rows={5}
        value={existing?.registrar_dataset ? JSON.stringify(existing.registrar_dataset, null, 2) : ""}
        hint={t("identifier, srvDescription, registryURI and the other members the registrar gives; sent to wallets with the request.")}
      />
      {#if queryError}
        <p class="error" role="alert">{queryError}</p>
      {/if}
      <fieldset class="choice">
        <legend>{t("Trusted issuers")}</legend>
        {#each trusts.value ?? [] as trust (trust.id)}
          <Check
            label={trust.name}
            name="trust"
            value={trust.id}
            checked={existing?.trust.includes(trust.id) ?? false}
            hint={`${formatName(trust.format)} · ${trust.credential_type}`}
          />
        {:else}
          <p class="muted small">
            {trusts.error ? t("The trust configurations cannot be read.") : emptyText(trusts, t("The instance has no trust configurations yet – its administrators add them."))}
          </p>
        {/each}
      </fieldset>
      <Buttons busy={action.busy} onCancel={() => (editing = undefined)} />
    </Form>
  </Dialog>
{/if}
