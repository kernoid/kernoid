<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The credentials the tenant issued (KPR 0022, 10.4 and 10.5): to which account, of which type, until when, and their
     state in the status list – suspended and reinstated as needed, revoked for good. -->
<script lang="ts">
  import { emptyText, loaded, resource } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { admin, every, need } from "../api.svelte.js";
  import { Action, useDirectory, when } from "../ui.svelte.js";
  import Head from "../ui/Head.svelte";
  import Outcome from "../ui/Outcome.svelte";
  import AccountFilter from "./AccountFilter.svelte";
  import { type CredentialType, type Issued, REVOKED, SUSPENDED, VALID, formatName, statusName } from "./shared.js";

  let { manage }: { manage: boolean } = $props();

  const directory = useDirectory();
  const action = new Action();
  let account = $state("");
  // The source is never empty, so that the list loads for all accounts too.
  const issued = resource(
    () => `account:${account}`,
    () => every((page) => admin.GET("/v1/credentials/issued", { params: { query: { ...page, account: account || null } } })),
  );
  const types = loaded(async () => (await every((page) => admin.GET("/v1/credentials/types", { params: { query: page } }))) as CredentialType[]);

  const typeName = (id: string) => (types.value ?? []).find((type) => type.id === id)?.title ?? id;

  function status(credential: Issued, value: number, done: string): void {
    void action
      .run(() => need(admin.PUT("/v1/credentials/issued/{id}/status", { params: { path: { id: credential.id } }, body: { status: value } })), done)
      .then(async (succeeded) => {
        if (succeeded) await issued.refetch();
      });
  }
</script>

<Head
  title={t("Issued credentials")}
  description={t("What the tenant issued – kernoid keeps no claims of them, only to whom, of which type and when. Verifiers learn of a suspension or revocation through the status list.")}
/>
<AccountFilter bind:value={account} />
<Outcome {action} />
<table class="nodes">
  <tbody>
    {#each issued.value ?? [] as credential (credential.id)}
      {@const expired = new Date(credential.expires_at) < new Date()}
      <tr>
        <td class="name">
          {typeName(credential.credential_type)}
          <div class="small muted">
            {directory.name("account", credential.account)} · {formatName(credential.format)} · {t("issued {date}", { date: when(credential.issued_at) })} ·
            {expired ? t("expired {date}", { date: when(credential.expires_at) }) : t("valid until {date}", { date: when(credential.expires_at) })}
          </div>
        </td>
        <td class="small">
          <span class:ok={credential.status === VALID} class:warn={credential.status !== VALID}>{statusName(credential.status)}</span>
        </td>
        <td class="end">
          {#if manage && credential.status !== REVOKED && !expired}
            {#if credential.status === SUSPENDED}
              <button type="button" class="quiet" disabled={action.busy} onclick={() => status(credential, VALID, t("The credential is valid again."))}>
                {t("Reinstate")}
              </button>
            {:else}
              <button type="button" class="quiet" disabled={action.busy} onclick={() => status(credential, SUSPENDED, t("The credential is suspended."))}>
                {t("Suspend")}
              </button>
            {/if}
            <button
              type="button"
              class="quiet danger"
              disabled={action.busy}
              onclick={async () =>
                (await sure(t("Revoke this credential for good? It cannot be made valid again; the account needs a new one."), t("Revoke"))) &&
                status(credential, REVOKED, t("The credential is revoked."))}
            >
              {t("Revoke")}
            </button>
          {/if}
        </td>
      </tr>
    {:else}
      <tr><td class="muted">{emptyText(issued, t("Nothing issued."))}</td></tr>
    {/each}
  </tbody>
</table>
