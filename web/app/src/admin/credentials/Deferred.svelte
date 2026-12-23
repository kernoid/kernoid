<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Requests for credentials of types that need approval (KPR 0022, 10.2): the wallet asked and waits; an administrator
     issues or declines, and the wallet learns of it the next time it asks the deferred credential endpoint. -->
<script lang="ts">
  import { emptyText, loaded, resource } from "../../app.svelte.js";
  import { counted, t } from "../../i18n.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { admin, every, need } from "../api.svelte.js";
  import { Action, useDirectory, when } from "../ui.svelte.js";
  import Head from "../ui/Head.svelte";
  import Outcome from "../ui/Outcome.svelte";
  import AccountFilter from "./AccountFilter.svelte";
  import { type CredentialType, type Deferred, formatName } from "./shared.js";

  let { manage }: { manage: boolean } = $props();

  const directory = useDirectory();
  const action = new Action();
  let account = $state("");
  // The source is never empty, so that the list loads for all accounts too.
  const requests = resource(
    () => `account:${account}`,
    () => every((page) => admin.GET("/v1/credentials/deferred", { params: { query: { ...page, account: account || null } } })),
  );
  const types = loaded(async () => (await every((page) => admin.GET("/v1/credentials/types", { params: { query: page } }))) as CredentialType[]);

  const typeName = (id: string) => (types.value ?? []).find((type) => type.id === id)?.title ?? id;
  const stateName = (state: string) =>
    state === "pending" ? t("waiting") : state === "approved" ? t("approved, not fetched yet") : state === "declined" ? t("declined") : state;

  function decide(request: Deferred, approve: boolean): void {
    const done = approve ? t("Approved – the wallet receives the credential when it asks next.") : t("Declined.");
    void action
      .run(() => need(admin.POST("/v1/credentials/deferred/{id}/decision", { params: { path: { id: request.id } }, body: { approve } })), done)
      .then(async (succeeded) => {
        if (succeeded) await requests.refetch();
      });
  }
</script>

<Head
  title={t("Waiting requests")}
  description={t("Wallets asked for credentials of types that need approval. Approve to issue them, decline to refuse; a request not decided within a week expires.")}
/>
<AccountFilter bind:value={account} />
<Outcome {action} />
<table class="nodes">
  <tbody>
    {#each requests.value ?? [] as request (request.id)}
      <tr>
        <td class="name">
          {typeName(request.credential_type)}
          <div class="small muted">
            {directory.name("account", request.account)} · {formatName(request.format)} ·
            {counted(Number(request.count), "1 credential", "{count} credentials")} · {t("asked {date}", { date: when(request.created_at) })} ·
            {t("expires {date}", { date: when(request.expires_at) })}
          </div>
        </td>
        <td class="small">
          <span class:warn={request.state === "pending"}>{stateName(request.state)}</span>
        </td>
        <td class="end">
          {#if manage && request.state === "pending"}
            <button type="button" class="quiet" disabled={action.busy} onclick={() => decide(request, true)}>{t("Approve")}</button>
            <button
              type="button"
              class="quiet danger"
              disabled={action.busy}
              onclick={async () => (await sure(t("Decline this request? The wallet is told it is refused."), t("Decline request"))) && decide(request, false)}
            >
              {t("Decline request")}
            </button>
          {/if}
        </td>
      </tr>
    {:else}
      <tr><td class="muted">{emptyText(requests, t("Nothing waits."))}</td></tr>
    {/each}
  </tbody>
</table>
