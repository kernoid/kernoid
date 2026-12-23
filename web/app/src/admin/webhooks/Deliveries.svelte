<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- What a webhook was sent in the last 30 days, the newest first: what became of each, its body, sending one again – and
     sending a test. -->
<script lang="ts">
  import { emptyText, resource } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { admin, need } from "../api.svelte.js";
  import { Action, when } from "../ui.svelte.js";
  import Outcome from "../ui/Outcome.svelte";
  import { type Delivery, answerText, canRedeliver, pretty } from "../webhooks.js";

  let { webhook, on, onChange }: { webhook: string; on: boolean; onChange: () => void } = $props();

  const PAGE = 50;
  const action = new Action();
  let wanted = $state("");
  let older = $state<{ items: Delivery[]; next: string | undefined }>();

  const read = (only: string, cursor?: string) =>
    need(
      admin.GET("/v1/webhooks/{id}/deliveries", {
        params: { path: { id: webhook }, query: { limit: PAGE, ...(only ? { state: only } : {}), ...(cursor ? { cursor } : {}) } },
      }),
    );
  const newest = resource(
    () => ({ wanted }),
    ({ wanted: only }) => read(only),
  );
  // Without what moved from the first page to a later one since.
  const shown = $derived.by(() => {
    const first = newest.value?.items ?? [];
    const known = new Set(first.map((delivery) => delivery.id));
    return [...first, ...(older?.items ?? []).filter((delivery) => !known.has(delivery.id))];
  });
  const next = $derived(older ? older.next : (newest.value?.next ?? undefined));

  // While one is under way: look again.
  const waiting = $derived(on && shown.some((delivery) => delivery.state === "waiting"));
  $effect(() => {
    if (!waiting) return;
    const timer = setInterval(async () => {
      await newest.refetch();
      onChange();
    }, 3000);
    return () => clearInterval(timer);
  });

  async function change(work: () => Promise<unknown>, done: string): Promise<void> {
    await action.run(work, done);
    older = undefined;
    await newest.refetch();
    onChange();
  }

  async function more(): Promise<void> {
    const only = wanted;
    await action.run(async () => {
      const page = await read(only, next);
      if (only === wanted) older = { items: [...(older?.items ?? []), ...page.items], next: page.next ?? undefined };
    });
  }

  const STATES: Record<string, () => string> = {
    waiting: () => t("waiting"),
    delivered: () => t("delivered"),
    failed: () => t("failed"),
  };

  function details(delivery: Delivery): string {
    const parts = [answerText(delivery)];
    if (delivery.attempts > 1) parts.push(t("{count} attempts", { count: delivery.attempts }));
    if (delivery.state === "waiting" && delivery.next_attempt_at && delivery.attempts > 0) {
      parts.push(t("next {date}", { date: when(delivery.next_attempt_at) }));
    }
    return parts.filter(Boolean).join(" · ");
  }
</script>

<section>
  <h2>{t("Deliveries")}</h2>
  <div class="toolbar">
    <select
      aria-label={t("State")}
      value={wanted}
      onchange={(event) => {
        wanted = event.currentTarget.value;
        older = undefined;
      }}
    >
      <option value="">{t("All of the last 30 days")}</option>
      {#each Object.entries(STATES) as [name, text] (name)}
        <option value={name}>{text()}</option>
      {/each}
    </select>
    <span class="grow"></span>
    <button type="button" onclick={() => ((older = undefined), void newest.refetch())}>{t("Refresh")}</button>
    <button
      type="button"
      disabled={action.busy || !on}
      title={on ? undefined : t("Switch it on first")}
      onclick={() => void change(() => need(admin.POST("/v1/webhooks/{id}/test", { params: { path: { id: webhook } } })), t("A test is on its way."))}
      >{t("Send a test")}</button
    >
  </div>
  <Outcome {action} />
  <ul class="rows">
    {#each shown as delivery (delivery.id)}
      <li>
        <details class="grow">
          <summary>
            {delivery.event}
            <small class="muted">– {when(delivery.created_at)}</small>
            <br />
            <small>
              <span class={delivery.state === "failed" ? "warn" : ""}>{STATES[delivery.state]?.() ?? delivery.state}</span>
              {#if details(delivery)}<span class="muted">· {details(delivery)}</span>{/if}
            </small>
          </summary>
          <pre class="payload">{pretty(delivery.body)}</pre>
        </details>
        {#if canRedeliver(delivery)}
          <button
            type="button"
            class="quiet"
            disabled={action.busy || !on}
            onclick={() =>
              void change(
                () =>
                  need(
                    admin.POST("/v1/webhooks/{id}/deliveries/{delivery}/redeliver", {
                      params: { path: { id: webhook, delivery: delivery.id } },
                    }),
                  ),
                t("It is sent again."),
              )}>{t("Send again")}</button
          >
        {/if}
      </li>
    {:else}
      <li class="muted">{emptyText(newest, t("Nothing sent yet."))}</li>
    {/each}
  </ul>
  {#if next}
    <button type="button" class="quiet" disabled={action.busy} onclick={() => void more()}>{t("Load older")}</button>
  {/if}
</section>
