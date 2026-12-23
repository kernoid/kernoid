<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- For instance administrators: trust configurations (KPR 0022, 9.1) – which issuers of which credential type kernoid
     believes, by their certification authorities, and which claims name the person for logins. Purposes of the
     tenants choose among them. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import { counted, t } from "../../i18n.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { admin, every, need } from "../api.svelte.js";
  import { Action, when } from "../ui.svelte.js";
  import Area from "../ui/Area.svelte";
  import Buttons from "../ui/Buttons.svelte";
  import Check from "../ui/Check.svelte";
  import Dialog from "../ui/Dialog.svelte";
  import Field from "../ui/Field.svelte";
  import Form from "../ui/Form.svelte";
  import Head from "../ui/Head.svelte";
  import Outcome from "../ui/Outcome.svelte";
  import Select from "../ui/Select.svelte";
  import { FORMATS, type Trust, certificates, formatName, lines, pathLines, toPaths } from "./shared.js";

  const action = new Action();
  const trusts = loaded(async () => (await every((page) => admin.GET("/v1/credentials/trust", { params: { query: page } }))) as Trust[]);
  let editing = $state<Trust | "new">();
  const existing = $derived(typeof editing === "object" ? editing : undefined);

  async function change(work: () => Promise<unknown>, done?: string): Promise<void> {
    if (await action.run(work, done)) await trusts.refetch();
  }

  function save(field: (name: string) => string): void {
    const target = existing;
    const anchors = certificates(field("anchors"));
    const url = field("list_url");
    const trusted_list = url
      ? {
          url,
          signers: certificates(field("list_signers")),
          list_of_lists: field("list_of_lists") === "on",
          territories: lines(field("list_territories")),
          service_types: lines(field("list_service_types")),
        }
      : undefined;
    void change(async () => {
      if (anchors.length === 0 && !trusted_list) throw new Error(t("Give at least one certificate in PEM, or a trusted list."));
      if (trusted_list && trusted_list.signers.length === 0) throw new Error(t("Give the certificates the trusted list is signed with."));
      const body = {
        name: field("name"),
        format: field("format"),
        credential_type: field("credential_type"),
        anchors,
        subject_claims: toPaths(field("subject_claims")),
        ...(trusted_list ? { trusted_list } : {}),
      };
      if (target) await need(admin.PUT("/v1/credentials/trust/{id}", { params: { path: { id: target.id } }, body }));
      else await need(admin.POST("/v1/credentials/trust", { body }));
      editing = undefined;
    }, t("Saved."));
  }
</script>

<Head
  title={t("Trust configurations")}
  description={t("Which issuers kernoid believes: for a format and a credential type, the certification authorities of the issuers, and the claims that name the person when it is used to log in.")}
>
  <button type="button" class="primary" onclick={() => (editing = "new")}>{t("New trust configuration")}</button>
</Head>
<Outcome {action} />
<table class="nodes">
  <tbody>
    {#each trusts.value ?? [] as trust (trust.id)}
      <tr>
        <td class="name">
          <button type="button" class="quiet file" onclick={() => (editing = trust)}>{trust.name}</button>
          <div class="small muted">
            {formatName(trust.format)} · <code>{trust.credential_type}</code> · {counted(trust.anchors.length, "1 anchor", "{count} anchors")}
            {#if (trust.subject_claims ?? []).length > 0}· {t("for logins")}{/if}
          </div>
          {#if trust.trusted_list}
            <div class="small muted">
              {t("Trusted list")}: <code>{trust.trusted_list.url}</code> ·
              {#if trust.list_state}
                {counted(trust.list_state.anchors.length, "1 anchor", "{count} anchors")} · {t("checked {date}", { date: when(trust.list_state.checked_at) })}
                {#if trust.list_state.next_update}· {t("next update {date}", { date: when(trust.list_state.next_update) })}{/if}
              {:else}
                {t("not read yet")}
              {/if}
            </div>
            {#if trust.list_state?.error}
              <div class="small danger">{trust.list_state.error}</div>
            {/if}
          {/if}
        </td>
        <td class="end">
          {#if trust.trusted_list}
            <button
              type="button"
              class="quiet"
              disabled={action.busy}
              onclick={() =>
                void change(() => need(admin.POST("/v1/credentials/trust/{id}/refresh", { params: { path: { id: trust.id } } })), t("The trusted list was read."))}
            >
              {t("Read the list now")}
            </button>
          {/if}
          <button
            type="button"
            class="quiet danger"
            disabled={action.busy}
            onclick={async () =>
              (await sure(t("Delete the trust configuration {name}?", { name: trust.name }), t("Delete"))) &&
              void change(() => need(admin.DELETE("/v1/credentials/trust/{id}", { params: { path: { id: trust.id } } })))}
          >
            {t("Delete")}
          </button>
        </td>
      </tr>
    {:else}
      <tr><td class="muted">{emptyText(trusts, t("No trust configurations yet."))}</td></tr>
    {/each}
  </tbody>
</table>

{#if editing}
  <Dialog title={existing?.name ?? t("New trust configuration")} onClose={() => (editing = undefined)} wide>
    <Form submit={save}>
      <Field label={t("Name")} name="name" required value={existing?.name ?? ""} />
      <Select label={t("Format")} name="format" value={existing?.format ?? "dc+sd-jwt"} options={FORMATS} />
      <Field
        label={t("Credential type")}
        name="credential_type"
        required
        value={existing?.credential_type ?? ""}
        placeholder="urn:eudi:pid:1"
        hint={t("the vct of an SD-JWT VC, the doctype of an mdoc")}
      />
      <Area
        label={t("Certification authorities of the issuers (PEM)")}
        name="anchors"
        rows={8}
        value={(existing?.anchors ?? []).map((pem) => pem.trim()).join("\n")}
      />
      <Area
        label={t("Claims that name the person")}
        name="subject_claims"
        rows={3}
        value={pathLines(existing?.subject_claims)}
        hint={t("one claim per line, the parts of its path separated by /, e.g. eu.europa.ec.eudi.pid.1 / family_name; empty: only for checks, not for logins")}
      />
      <h3>{t("Trusted list")}</h3>
      <p class="small muted">{t("Anchors may also come from a trusted list (ETSI TS 119 612, XML) – only with a valid signature of the certificates given here.")}</p>
      <Field label={t("Address of the list (HTTPS)")} name="list_url" value={existing?.trusted_list?.url ?? ""} placeholder="https://" />
      <Area
        label={t("Certificates the list is signed with (PEM)")}
        name="list_signers"
        rows={5}
        value={(existing?.trusted_list?.signers ?? []).map((pem) => pem.trim()).join("\n")}
      />
      <Check label={t("A list of lists")} name="list_of_lists" checked={existing?.trusted_list?.list_of_lists ?? false} hint={t("the anchors come from the lists it points to")} />
      <Area label={t("Territories")} name="list_territories" rows={2} value={(existing?.trusted_list?.territories ?? []).join("\n")} hint={t("of a list of lists, one per line, e.g. DE; empty: all")} />
      <Area
        label={t("Service types")}
        name="list_service_types"
        rows={2}
        value={(existing?.trusted_list?.service_types ?? []).join("\n")}
        hint={t("one per line, e.g. http://uri.etsi.org/Svc/Svctype/Provider/PID; empty: all")}
      />
      <Buttons busy={action.busy} onCancel={() => (editing = undefined)} />
    </Form>
  </Dialog>
{/if}
