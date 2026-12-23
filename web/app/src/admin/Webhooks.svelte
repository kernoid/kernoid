<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Webhooks (KPR 0024, 3): services outside that hear of what happens in the administration, of the tenant or – for
     instance administrators – of every tenant. The list, and one with its address, events, secret and deliveries. -->
<script lang="ts">
  import { emptyText, loaded } from "../app.svelte.js";
  import { t } from "../i18n.js";
  import { sure } from "../ui/sure.svelte.js";
  import { type Schema, admin, every, need } from "./api.svelte.js";
  import Buttons from "./ui/Buttons.svelte";
  import Dialog from "./ui/Dialog.svelte";
  import Field from "./ui/Field.svelte";
  import Form from "./ui/Form.svelte";
  import Head from "./ui/Head.svelte";
  import Outcome from "./ui/Outcome.svelte";
  import Secret from "./ui/Secret.svelte";
  import { Action, go, when } from "./ui.svelte.js";
  import Deliveries from "./webhooks/Deliveries.svelte";
  import Events from "./webhooks/Events.svelte";
  import { ALL, type Webhook, eventsText } from "./webhooks.js";

  let { id, scope }: { id: string | undefined; scope: Webhook["scope"] } = $props();

  // svelte-ignore state_referenced_locally
  const page = scope === "instance" ? "instance-webhooks" : "webhooks";
  const action = new Action();
  const webhooks = loaded(() => every((next) => admin.GET("/v1/webhooks", { params: { query: { ...next, scope } } })));
  const types = loaded(() => need(admin.GET("/v1/webhook-event-types", {})));
  const webhook = $derived(webhooks.value?.find((entry) => entry.id === id));
  let creating = $state(false);
  let asking = $state(false);
  /** The secret just made, and which webhook it is of: it is shown once, on that one's page. */
  let made = $state<{ id: string; secret: string }>();

  async function change(work: () => Promise<unknown>, done?: string): Promise<boolean> {
    const succeeded = await action.run(work, done);
    // Also after a failure: somebody else may have changed or removed it.
    await webhooks.refetch();
    return succeeded;
  }

  const set = (body: Schema<"WebhookChange">, done: string) =>
    change(() => need(admin.PATCH("/v1/webhooks/{id}", { params: { path: { id: id ?? "" } }, body })), done);

  async function switchIt(entry: Webhook): Promise<void> {
    if (entry.state !== "on") return void (await set({ on: true }, t("It is sent events again.")));
    const question = t("Pause {name}? What happens until it is switched on again is not sent, later either.", { name: entry.name });
    if (await sure(question, t("Pause"), { danger: false })) await set({ on: false }, t("It is paused."));
  }

  async function remove(entry: Webhook): Promise<void> {
    if (!(await sure(t("Remove {name}? The log of its deliveries goes with it.", { name: entry.name }), t("Remove")))) return;
    if (await change(() => need(admin.DELETE("/v1/webhooks/{id}", { params: { path: { id: entry.id } } })))) go(page);
  }

  /** The chosen types; none is no webhook. */
  function chosen(all: (name: string) => string[], every: string): string[] {
    const events = every ? [ALL] : all("events");
    if (events.length === 0) throw new Error(t("Choose at least one type of event."));
    return events;
  }
</script>

{#snippet standing(entry: Webhook)}
  {#if entry.state === "failing"}
    <span class="warn">{t("not reached since {date}", { date: when(entry.failing_since) })}</span>
  {:else if entry.state === "off"}
    <span class="warn">{t("paused")}</span>
  {:else if entry.last_success_at}
    <span class="muted">{t("last taken {date}", { date: when(entry.last_success_at) })}</span>
  {:else}
    <span class="muted">{t("nothing taken yet")}</span>
  {/if}
{/snippet}

{#if id}
  <Head title={webhook?.name ?? t("Webhooks")}>
    <button type="button" onclick={() => go(page)}>{t("Back")}</button>
    {#if webhook}
      <button type="button" disabled={action.busy} onclick={() => void switchIt(webhook)}>{webhook.state === "on" ? t("Pause") : t("Switch on")}</button>
      <button type="button" class="danger" disabled={action.busy} onclick={() => void remove(webhook)}>{t("Remove")}</button>
    {/if}
  </Head>
  {#if !asking}<Outcome {action} />{/if}
  {#if webhook}
    <p>{@render standing(webhook)}</p>
    {#if webhook.state === "failing"}
      <p>{t("Its receiver took nothing for days, so nothing is sent. Events are still collected, for up to 30 days: switched on, it goes on where it stopped.")}</p>
    {/if}
    {#if made?.id === webhook.id}
      <Secret label={t("Secret:")} value={made.secret} onDone={() => (made = undefined)} />
    {/if}
    <section>
      <h2>{t("What is sent where")}</h2>
      {#key `${webhook.name} ${webhook.url} ${webhook.events.join()}`}
        <Form
          class="stack"
          submit={(field, all) =>
            void change(
              async () =>
                need(
                  admin.PATCH("/v1/webhooks/{id}", {
                    params: { path: { id: webhook.id } },
                    body: { name: field("name"), url: field("url"), events: chosen(all, field("every")) },
                  }),
                ),
              t("Saved."),
            )}
        >
          <Field label={t("Name")} name="name" required value={webhook.name} />
          <Field label={t("Address")} name="url" type="url" required value={webhook.url} hint={t("https, and public")} />
          <Events types={types.value ?? []} {scope} chosen={webhook.events} />
          <Buttons busy={action.busy} />
        </Form>
      {/key}
    </section>
    <section>
      <h2>{t("Secret")}</h2>
      <p class="muted">{t("Every message is signed with it, so that the receiver can tell that it comes from here.")}</p>
      {#if webhook.former_secret_until}
        <p>{t("The former secret signs, too, until {date}.", { date: when(webhook.former_secret_until) })}</p>
      {/if}
      <button type="button" disabled={action.busy} onclick={() => (asking = true)}>{t("Make a new secret")}</button>
    </section>
    <Deliveries webhook={webhook.id} on={webhook.state === "on"} onChange={() => void webhooks.refetch()} />
  {:else if webhooks.ready}
    <p class="muted">{t("This webhook does not exist any more.")}</p>
  {/if}
  {#if asking && webhook}
    <Dialog title={t("Make a new secret")} onClose={() => (asking = false)}>
      <Outcome {action} />
      <Form
        submit={(field) =>
          void change(async () => {
            const body = { overlap_hours: Number.parseInt(field("overlap"), 10) };
            const answer = await need(admin.POST("/v1/webhooks/{id}/secret", { params: { path: { id: webhook.id } }, body }));
            if (answer.secret) made = { id: webhook.id, secret: answer.secret };
            asking = false;
          })}
      >
        <Field
          label={t("Hours the former secret still signs, too")}
          name="overlap"
          type="number"
          min="0"
          max="720"
          required
          value={24}
          hint={t("time to give the receiver the new one; 0 if the former one got into wrong hands")}
        />
        <Buttons busy={action.busy} onCancel={() => (asking = false)} label={t("Make a new secret")} />
      </Form>
    </Dialog>
  {/if}
{:else}
  <Head
    title={t("Webhooks")}
    description={scope === "instance"
      ? t("Services outside that hear what happens in the administration of the instance and all its tenants – as ids, without names.")
      : t("Services outside that hear what happens in this administration: an account was added, a role granted – as ids, without names.")}
  >
    <button type="button" class="primary" onclick={() => (creating = true)}>{t("New webhook")}</button>
  </Head>
  {#if !creating}<Outcome {action} />{/if}
  <table class="nodes">
    <tbody>
      {#each webhooks.value ?? [] as entry (entry.id)}
        <tr>
          <td class="name">
            <button type="button" class="quiet file" onclick={() => go(page, entry.id)}>{entry.name}</button>
            <div class="small muted">{entry.url}</div>
          </td>
          <td class="small muted">{eventsText(entry.events)}</td>
          <td class="small">{@render standing(entry)}</td>
        </tr>
      {:else}
        <tr><td class="muted">{emptyText(webhooks, t("No webhooks yet."))}</td></tr>
      {/each}
    </tbody>
  </table>
  {#if creating}
    <Dialog title={t("New webhook")} wide onClose={() => (creating = false)}>
      <Outcome {action} />
      <Form
        submit={(field, all) =>
          void change(async () => {
            const body = { name: field("name"), url: field("url"), events: chosen(all, field("every")), scope };
            const answer = await need(admin.POST("/v1/webhooks", { body }));
            if (answer.secret) made = { id: answer.id, secret: answer.secret };
            creating = false;
            go(page, answer.id);
          })}
      >
        <Field label={t("Name")} name="name" required placeholder={t("e.g. Ticket system")} />
        <Field label={t("Address")} name="url" type="url" required placeholder="https://" hint={t("https, and public")} />
        <Events types={types.value ?? []} {scope} chosen={[ALL]} />
        <Buttons busy={action.busy} onCancel={() => (creating = false)} label={t("Create")} />
      </Form>
    </Dialog>
  {/if}
{/if}
