<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The requests about accounts of the tenant (KPR 0020, 4): who they are about, how far they are, whether they are late;
     making one for somebody, withdrawing one, fetching an archive. -->
<script lang="ts">
  import { emptyText, loaded, resource } from "../../app.svelte.js";
  import { counted, t } from "../../i18n.js";
  import { saveArchive } from "../../privacy/archive.js";
  import { type Request, canWithdraw, isOpen, isReady, kindText, stateText } from "../../privacy/model.js";
  import { sure } from "../../ui/sure.svelte.js";
  import { admin, every, need } from "../api.svelte.js";
  import { Action, principal, useDirectory, when } from "../ui.svelte.js";
  import Buttons from "../ui/Buttons.svelte";
  import Dialog from "../ui/Dialog.svelte";
  import Form from "../ui/Form.svelte";
  import Outcome from "../ui/Outcome.svelte";
  import PrincipalSelect from "../ui/PrincipalSelect.svelte";
  import Select from "../ui/Select.svelte";

  const directory = useDirectory();
  const action = new Action();
  let all = $state(false);
  const requests = resource(
    () => ({ all }),
    ({ all: everyone }) => every((page) => admin.GET("/v1/privacy/requests", { params: { query: { ...page, open: !everyone } } })),
  );
  const shown = $derived([...(requests.error ? [] : (requests.value ?? []))].sort((a, b) => b.requested_at.localeCompare(a.requested_at)));
  const periods = loaded(() => need(admin.GET("/v1/privacy/periods")));
  const grace = $derived(periods.value?.grace_days);
  let asking = $state(false);
  let kind = $state("export");

  // The worker carries them on every few minutes: look again while one is under way.
  const waiting = $derived(shown.some(isOpen));
  $effect(() => {
    if (!waiting) return;
    const timer = setInterval(() => void requests.refetch(), 30_000);
    return () => clearInterval(timer);
  });

  const EXPLAINED: Record<string, () => string> = {
    export: () => t("Everything kept about the account in one ZIP file. It can be fetched for the days set under Periods."),
    erase: () =>
      grace === 0
        ? t("It begins at once: no grace period is set. Within minutes everything of the account is erased for good, and it cannot be withdrawn.")
        : t("The account goes out of use within minutes. After the grace period everything of it is erased for good; until then it can be withdrawn here."),
    restrict: () => t("The account and what it keeps are out of use until the restriction is ended."),
    release: () => t("Ends a restriction asked for earlier. What a running erasure restricts stays out of use."),
  };

  const who = (by: string): string => {
    if (by === "operator") return t("the operator");
    const [type, id] = principal(by);
    return type ? directory.name(type, id) : by;
  };

  async function ask(account: string, asked: string): Promise<void> {
    const name = directory.name("account", account);
    if (asked === "erase") {
      // As it is now, not as it was when the page was opened.
      await periods.refetch();
      const question =
        grace === 0
          ? t("Erase the account {name} now? No grace period is set: it begins at once and cannot be withdrawn or undone.", { name })
          : t("Erase the account {name}? After the grace period this cannot be undone.", { name });
      const yes = await sure(question, t("Ask for erasure"), {
        details: [
          t("Its mail, calendars, tasks, contacts and files, with everything shared from them"),
          t("Its logins and addresses, memberships, roles and grants"),
          t("What lies with others stays: files in team folders, mail in shared mailboxes, messages it sent"),
        ],
        typed: name,
      });
      if (!yes) return;
    }
    const done = await action.run(() => need(admin.POST("/v1/privacy/requests", { body: { account, kind: asked } })), t("The request is made. It begins within minutes."));
    if (done) {
      asking = false;
      await requests.refetch();
    }
  }

  async function withdraw(request: Request): Promise<void> {
    await action.run(() => need(admin.POST("/v1/privacy/requests/{id}/withdraw", { params: { path: { id: request.id } } })), t("The request is withdrawn."));
    await requests.refetch();
  }

  const isErased = (request: Request): boolean => request.kind === "erase" && request.state === "done";

  function askedText(request: Request): string {
    const date = when(request.requested_at);
    // Of an erased account the name is gone.
    if (isErased(request) && request.requested_by === `account:${request.account}`) return t("asked for {date} by the person", { date });
    return t("asked for {date} by {name}", { date, name: who(request.requested_by) });
  }
</script>

<div class="toolbar">
  <label class="inline grow">
    <input type="checkbox" bind:checked={all} />
    <span>{t("also those that are done")}</span>
  </label>
  <button type="button" onclick={() => void requests.refetch()}>{t("Refresh")}</button>
  <button type="button" class="primary" onclick={() => (asking = true)}>{t("New request")}</button>
</div>
{#if !asking}<Outcome {action} />{/if}
<table class="nodes">
  <tbody>
    {#each shown as request (request.id)}
      <tr>
        <td class="name">
          {isErased(request) ? t("an erased account") : directory.name("account", request.account)}
          <div class="small muted">{kindText(request.kind)} · {askedText(request)}</div>
        </td>
        <td class="small">
          {stateText(request)}
          {#if request.due && isOpen(request)}
            <div class:warn={request.standing !== "on_time"}>
              {request.standing === "overdue" ? t("overdue since {date}", { date: when(request.due) }) : t("due {date}", { date: when(request.due) })}
            </div>
          {/if}
          {#if request.last_error && isOpen(request)}
            <div class="warn">{request.attempts > 0 ? counted(request.attempts, "Failed once, tried again: {reason}", "Failed {count} times, tried again: {reason}", { reason: request.last_error }) : request.last_error}</div>
          {/if}
        </td>
        <td class="end">
          {#if isReady(request)}
            <button
              type="button"
              class="quiet"
              disabled={action.busy}
              onclick={() =>
                void action.run(() =>
                  saveArchive(`/v1/privacy/requests/${encodeURIComponent(request.id)}/export`, `export-${request.id}.zip`, "#/admin/privacy/requests"),
                )}
            >
              {t("Download")}
            </button>
          {/if}
          {#if canWithdraw(request)}
            <button type="button" class="quiet" disabled={action.busy} onclick={() => void withdraw(request)}>{t("Withdraw the request")}</button>
          {/if}
        </td>
      </tr>
    {:else}
      <tr><td class="muted">{requests.error ? "" : emptyText(requests, all ? t("No requests yet.") : t("No open requests."))}</td></tr>
    {/each}
  </tbody>
</table>
{#if asking}
  <Dialog title={t("New request")} onClose={() => (asking = false)}>
    <Outcome {action} />
    <Form submit={(field) => void ask(principal(field("who"))[1], field("kind"))}>
      <PrincipalSelect name="who" label={t("About")} groups={false} shared={false} />
      <div onchange={(event) => event.target instanceof HTMLSelectElement && (kind = event.target.value)}>
        <Select
          label={t("What is to happen")}
          name="kind"
          value={kind}
          options={["export", "erase", "restrict", "release"].map((name) => [name, kindText(name)])}
        />
      </div>
      <p class="muted small">{EXPLAINED[kind]?.()}</p>
      <Buttons busy={action.busy} onCancel={() => (asking = false)} label={t("Make the request")} />
    </Form>
  </Dialog>
{/if}
