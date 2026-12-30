<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Connected services (KPR 0023, 9): what kernoid keeps the tenant's people and groups in over SCIM 2.0. The list, and
     one with its preview, settings, who goes there and how each fares. -->
<script lang="ts">
  import { emptyText, loaded } from "../app.svelte.js";
  import { t } from "../i18n.js";
  import { sure } from "../ui/sure.svelte.js";
  import { admin, every, need } from "./api.svelte.js";
  import { type Preview, type Target, changesText, failureText, isOff, settingsOf } from "./scimTargets.js";
  import Assignments from "./targets/Assignments.svelte";
  import Fields from "./targets/Fields.svelte";
  import Objects from "./targets/Objects.svelte";
  import Buttons from "./ui/Buttons.svelte";
  import Dialog from "./ui/Dialog.svelte";
  import Form from "./ui/Form.svelte";
  import Head from "./ui/Head.svelte";
  import Outcome from "./ui/Outcome.svelte";
  import { Action, go, when } from "./ui.svelte.js";

  let { id }: { id: string | undefined } = $props();

  const PAGE = "connected-services";
  const action = new Action();
  const targets = loaded(() => every((page) => admin.GET("/v1/scim-targets", { params: { query: page } })));
  const target = $derived(targets.value?.find((entry) => entry.id === id));
  const at = $derived({ params: { path: { id: id ?? "" } } });
  let creating = $state(false);
  let preview = $state<Preview>();

  async function readPreview(): Promise<void> {
    const { data } = await admin.GET("/v1/scim-targets/{id}/preview", at);
    preview = data;
  }

  $effect(() => {
    if (!id) return;
    preview = undefined;
    void readPreview();
  });

  // While something is under way: look again.
  const under = $derived(target && (preview?.state === "running" || (!isOff(target) && target.objects.waiting > 0)));
  $effect(() => {
    if (!under) return;
    const timer = setInterval(() => void Promise.all([targets.refetch(), readPreview()]), 3000);
    return () => clearInterval(timer);
  });

  async function change(work: () => Promise<unknown>, done?: string): Promise<boolean> {
    const succeeded = await action.run(work, done);
    // Also after a failure: somebody else may have changed or removed it.
    await Promise.all([targets.refetch(), ...(id ? [readPreview()] : [])]);
    return succeeded;
  }

  const look = () => change(async () => (preview = await need(admin.POST("/v1/scim-targets/{id}/preview", at))));

  async function switchOff(entry: Target): Promise<void> {
    const question = t("Pause {name}? Nothing is sent any more, and nobody is removed there.", { name: entry.name });
    if (await sure(question, t("Pause"), { danger: false })) await change(() => need(admin.POST("/v1/scim-targets/{id}/deactivate", at)));
  }

  async function remove(entry: Target): Promise<void> {
    const question = t("Remove {name}? The accounts there stay as they are: to have them removed there, take away who goes there first.", { name: entry.name });
    if (!(await sure(question, t("Remove")))) return;
    if (await change(() => need(admin.DELETE("/v1/scim-targets/{id}", at)))) go(PAGE);
  }

  async function confirm(entry: Target): Promise<void> {
    const accounts = entry.objects.accounts_to_remove;
    if (!(await sure(t("Remove {count} accounts at {name}?", { count: accounts, name: entry.name }), t("Remove")))) return;
    await change(() => need(admin.POST("/v1/scim-targets/{id}/confirm-removals", { ...at, body: { accounts } })));
  }
</script>

{#snippet standing(entry: Target)}
  {#if entry.state === "draft"}
    <span class="muted">{t("not switched on yet")}</span>
  {:else if entry.state === "off"}
    <span class="warn">{t("paused")}</span>
  {:else if entry.state === "held"}
    <span class="warn">{t("waits for you: {count} accounts would be removed", { count: entry.objects.accounts_to_remove })}</span>
  {:else if entry.failing_since}
    <span class="warn">
      {t("not reached since {date}", { date: when(entry.failing_since) })} – {failureText(entry.last_status, entry.last_error)}
    </span>
  {:else if entry.objects.waiting > 0}
    <span class="muted">{t("{count} on their way", { count: entry.objects.waiting })}</span>
  {:else if entry.objects.failed + entry.objects.conflict > 0}
    <span class="warn">{t("{count} need a look", { count: entry.objects.failed + entry.objects.conflict })}</span>
  {:else}
    <span class="muted">{t("up to date")}</span>
  {/if}
{/snippet}

{#if id}
  <Head title={target?.name ?? t("Connected services")}>
    <button type="button" onclick={() => go(PAGE)}>{t("Back")}</button>
    {#if target}
      {#if !isOff(target)}
        <button type="button" disabled={action.busy} onclick={() => void switchOff(target)}>{t("Pause")}</button>
      {/if}
      <button type="button" class="danger" disabled={action.busy} onclick={() => void remove(target)}>{t("Remove")}</button>
    {/if}
  </Head>
  <Outcome {action} />
  {#if target}
    <p>{@render standing(target)}</p>
    {#if target.state === "failing"}
      <p>{t("Nothing went through for three days: accounts that were removed here may still be active there. kernoid goes on trying.")}</p>
    {/if}
    {#if target.state === "held"}
      <p>{t("That is more than its limit. They stay there until you confirm it, or give them back to the service below. Everything else goes on.")}</p>
      <button type="button" class="danger" disabled={action.busy} onclick={() => void confirm(target)}>{t("Remove them there")}</button>
    {/if}
    {#if isOff(target)}
      <section>
        <h2>{t("Switching it on")}</h2>
        <p class="muted">{t("First kernoid looks at the service and says what it would do there. Nothing is changed by looking.")}</p>
        {#if preview?.state === "running"}
          <p role="status">{t("kernoid is looking …")}</p>
        {:else if preview?.state === "failed"}
          <p class="warn">{t("The service could not be read:")} {failureText(null, preview.error)}</p>
        {:else if preview}
          <dl class="headers small">
            <dt>{t("Accounts")}</dt>
            <dd>{changesText(preview.accounts)}</dd>
            <dt>{t("Groups")}</dt>
            <dd>{changesText(preview.groups)}</dd>
            <dt>{t("Accounts there that are not from here")}</dt>
            <dd>{preview.foreign_accounts ?? 0}</dd>
          </dl>
          {#if !preview.current}
            <p class="muted">{t("This is of former settings, or too old: look again.")}</p>
          {/if}
        {/if}
        <button type="button" disabled={action.busy || preview?.state === "running"} onclick={() => void look()}>{t("Look at the service")}</button>
        <button
          type="button"
          class="primary"
          disabled={action.busy || !preview?.current}
          onclick={() => void change(() => need(admin.POST("/v1/scim-targets/{id}/activate", at)), t("It is on."))}>{t("Switch on")}</button
        >
      </section>
    {/if}
    <Assignments {target} onChange={() => void targets.refetch()} />
    {#if target.state !== "draft"}
      <Objects {target} />
      <section>
        <p class="muted">
          {t("Last compared with the service: {date}. It happens daily.", { date: when(target.reconciled_at) })}
          {#if target.foreign_accounts}
            {t("{count} accounts there are not from here; they are left alone.", { count: target.foreign_accounts })}
          {/if}
        </p>
        <button
          type="button"
          disabled={action.busy || isOff(target)}
          onclick={() => void change(() => need(admin.POST("/v1/scim-targets/{id}/reconcile", at)), t("It is compared now."))}>{t("Compare now")}</button
        >
      </section>
    {/if}
    <section>
      <h2>{t("Settings")}</h2>
      {#key JSON.stringify([target.name, target.base_url, target.auth, target.everyone, target.removal, target.adopt, target.mapping, target.removal_limit])}
        <Form
          class="stack"
          submit={(field) =>
            void change(async () => {
              const secret = field("secret");
              await need(admin.PATCH("/v1/scim-targets/{id}", { ...at, body: { ...settingsOf(field), ...(secret ? { secret } : {}) } }));
            }, t("Saved."))}
        >
          <Fields {target} />
          <Buttons busy={action.busy} />
        </Form>
      {/key}
    </section>
  {:else if targets.ready}
    <p class="muted">{t("This service is not connected any more.")}</p>
  {/if}
{:else}
  <Head
    title={t("Connected services")}
    description={t("Services outside that get the tenant's people and groups from here over SCIM 2.0: whoever is added here is added there, whoever leaves loses access there.")}
  >
    <button type="button" class="primary" onclick={() => (creating = true)}>{t("Connect a service")}</button>
  </Head>
  {#if !creating}<Outcome {action} />{/if}
  <table class="nodes">
    <tbody>
      {#each targets.value ?? [] as entry (entry.id)}
        <tr>
          <td class="name">
            <button type="button" class="quiet file" onclick={() => go(PAGE, entry.id)}>{entry.name}</button>
            <div class="small muted">{entry.base_url}</div>
          </td>
          <td class="small">{@render standing(entry)}</td>
        </tr>
      {:else}
        <tr><td class="muted">{emptyText(targets, t("No service is connected yet."))}</td></tr>
      {/each}
    </tbody>
  </table>
  {#if creating}
    <Dialog title={t("Connect a service")} wide onClose={() => (creating = false)}>
      <Outcome {action} />
      <Form
        submit={(field) =>
          void change(async () => {
            const made = await need(admin.POST("/v1/scim-targets", { body: { ...settingsOf(field), secret: field("secret") } }));
            creating = false;
            go(PAGE, made.id);
          })}
      >
        <Fields />
        <Buttons busy={action.busy} onCancel={() => (creating = false)} label={t("Create")} />
      </Form>
    </Dialog>
  {/if}
{/if}
