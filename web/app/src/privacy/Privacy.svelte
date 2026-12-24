<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- What one may ask about one's own data (KPR 0020, 4.1): a copy of everything kept about the account, and its
     erasure where the tenant leaves that to its people; the requests made, with their state; and the texts one is asked
     to agree to (KPR 0020, 6). -->
<script lang="ts">
  import type { KernoidError } from "@kernoid/sdk";

  import { askForFactor, client, relogin } from "../account/account.js";
  import type { Schema } from "../admin/api.svelte.js";
  import { loaded } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { locale, t } from "../i18n.js";
  import { sure } from "../ui/sure.svelte.js";
  import { recentLogin, saveArchive } from "./archive.js";
  import { type Request, type RequestKind, canWithdrawOwn, dataText, inLanguage, isOpen, isReady, kindText, stateText } from "./model.js";

  let { account }: { account: { id: string; address: string; display_name: string } } = $props();

  const BASE = "/v1/account/privacy";
  const HERE = "#/account/privacy";

  const may = loaded(() => client.http.request<Schema<"OwnPrivacyView">>("GET", BASE));
  const requests = loaded(() => client.http.request<Request[]>("GET", `${BASE}/requests`));
  const consents = loaded(() => client.http.request<Schema<"OwnConsentTextView">[]>("GET", `${BASE}/consents`));
  let busy = $state(false);
  let error = $state<unknown>();
  let notice = $state<string>();

  const pending = (kind: RequestKind) => (requests.value ?? []).some((request) => request.kind === kind && isOpen(request));

  // kernoid carries requests on every few minutes: look again while one is under way.
  const waiting = $derived((requests.value ?? []).some(isOpen));
  $effect(() => {
    if (!waiting) return;
    const timer = setInterval(() => void requests.refetch(), 30_000);
    return () => clearInterval(timer);
  });

  async function run(work: () => Promise<string | undefined>): Promise<void> {
    busy = true;
    error = undefined;
    notice = undefined;
    try {
      notice = await work();
    } catch (failure) {
      if ((failure as KernoidError).kind === "login-required") return relogin(HERE);
      if ((failure as KernoidError).kind === "mfa-required") return askForFactor(HERE);
      error = failure;
    } finally {
      busy = false;
    }
  }

  const ask = (kind: RequestKind, done: string) =>
    run(async () => {
      if (!(await recentLogin(HERE))) return undefined;
      await client.http.request("POST", `${BASE}/requests`, { kind });
      await requests.refetch();
      return done;
    });

  async function erase(): Promise<void> {
    // Before the question, not after it.
    if (!(await recentLogin(HERE))) return;
    const factors = await client.secondFactors();
    if (factors.can_add && (factors.totp || factors.passkeys > 0)) return askForFactor(HERE);
    const days = may.value?.grace_days ?? 0;
    const yes = await sure(
      days > 0
        ? t("Erase your account and everything in it? You are logged out within minutes and cannot log in again. Until {date} your administrators can still withdraw this; after that it cannot be undone.", { date: new Date(Date.now() + days * 86_400_000).toLocaleDateString(locale) })
        : t("Erase your account and everything in it? It begins at once: you are logged out, and within minutes everything is gone for good. Nobody can withdraw this, your administrators neither."),
      t("Ask for erasure"),
      {
        details: [
          t("Your mail, calendars, tasks, contacts and files, with everything you shared from them"),
          t("Your logins, app passwords, passkeys and notifications"),
          t("What lies with others stays: files in team folders, mail in shared mailboxes, messages you sent"),
        ],
        typed: account.address || account.display_name,
      },
    );
    if (yes) await ask("erase", t("The erasure begins within minutes."));
  }

  const decide = (text: Schema<"ConsentTextView">, given: boolean) =>
    run(async () => {
      await client.http.request("POST", `${BASE}/consents`, { text: text.id, version: text.version, given });
      await consents.refetch();
      return given ? t("You agreed.") : t("You no longer agree.");
    });
</script>

{#if notice}
  <p class="notice" role="status">{notice}</p>
{/if}
<Failure error={error ?? may.error ?? requests.error} />

<p class="muted">
  {t("A copy holds everything kept about your account in one ZIP file: mail, calendars, tasks, contacts and files in formats other programs read. What is end-to-end encrypted is in it as it is kept: encrypted.")}
</p>
<div class="actions">
  <button type="button" disabled={busy || !may.value || pending("export")} onclick={() => void ask("export", t("The copy is being put together. It is here when it is ready – that takes some minutes."))}>
    {t("Ask for a copy of my data")}
  </button>
  {#if may.value?.can_request_erasure}
    <button type="button" class="danger" disabled={busy || pending("erase")} onclick={() => void erase().catch((failure: unknown) => (error = failure))}>
      {t("Erase my account")}
    </button>
  {/if}
</div>
{#if may.value && !may.value.can_request_erasure}
  <p class="muted">{t("Your organisation leaves erasing accounts to its administrators: ask them if you want yours erased.")}</p>
{/if}

{#if (requests.value ?? []).length > 0}
  <h3>{t("Your requests")}</h3>
  <ul class="rows">
    {#each requests.value ?? [] as request (request.id)}
      <li>
        <span class="grow">
          {kindText(request.kind)}
          <small class="muted">
            – {t("asked for {date}", { date: new Date(request.requested_at).toLocaleString() })}
            {#if request.requested_by !== `account:${account.id}`}{t("by an administrator")}{/if}
            · {stateText(request)}
          </small>
        </span>
        {#if isReady(request)}
          <button
            type="button"
            disabled={busy}
            onclick={() => void run(async () => void (await saveArchive(`${BASE}/requests/${encodeURIComponent(request.id)}/export`, `export-${request.id}.zip`, HERE)))}
          >
            {t("Download")}
          </button>
        {/if}
        {#if canWithdrawOwn(request, account.id)}
          <button
            type="button"
            class="quiet"
            disabled={busy}
            onclick={() =>
              void run(async () => {
                // Also when it was too late: then the list says so.
                try {
                  await client.http.request("POST", `${BASE}/requests/${encodeURIComponent(request.id)}/withdraw`);
                } finally {
                  await requests.refetch();
                }
                return t("The request is withdrawn.");
              })}
          >
            {t("Withdraw the request")}
          </button>
        {/if}
      </li>
    {/each}
  </ul>
{/if}

{#if (consents.value ?? []).length > 0}
  <h3>{t("What you are asked to agree to")}</h3>
  <ul class="rows consents">
    {#each consents.value ?? [] as entry (entry.text.id)}
      {@const agreed = entry.agreed ?? undefined}
      <li>
        <details class="grow">
          <summary>
            {entry.text.id}
            <small class="muted">
              –
              {#if agreed === entry.text.version}
                {t("you agree since {date}", { date: new Date(entry.decided_at ?? "").toLocaleDateString() })}
              {:else if agreed !== undefined}
                {t("you agreed to an earlier version; the text has changed")}
              {:else if entry.decided_at}
                {t("withdrawn {date}", { date: new Date(entry.decided_at).toLocaleDateString() })}
              {:else}
                {t("not decided")}
              {/if}
            </small>
          </summary>
          <p class="text">{inLanguage(entry.text.texts, locale.slice(0, 2))}</p>
          {#if entry.text.covers.length > 0}
            <p class="muted small">{t("It covers: {list}", { list: entry.text.covers.map(dataText).join(", ") })}</p>
          {/if}
        </details>
        {#if agreed !== entry.text.version}
          <button type="button" disabled={busy} onclick={() => void decide(entry.text, true)}>{t("Agree")}</button>
        {/if}
        {#if agreed !== undefined}
          <button type="button" class="quiet danger" disabled={busy} onclick={() => void decide(entry.text, false)}>{t("No longer agree")}</button>
        {/if}
      </li>
    {/each}
  </ul>
{/if}

<style>
  .text {
    white-space: pre-line;
  }
  .consents li {
    align-items: flex-start;
  }
</style>
