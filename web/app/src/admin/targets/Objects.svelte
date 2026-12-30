<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The accounts and groups kernoid keeps at a connected service, and how each fares. -->
<script lang="ts">
  import { emptyText, resource } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { admin, need } from "../api.svelte.js";
  import { type Target, type TargetObject, failureText } from "../scimTargets.js";
  import { Action, when } from "../ui.svelte.js";
  import Outcome from "../ui/Outcome.svelte";

  let { target }: { target: Target } = $props();

  const PAGE = 50;
  const action = new Action();
  let wanted = $state("");
  let more = $state<{ items: TargetObject[]; next: string | undefined }>();

  const read = (only: string, cursor?: string) =>
    need(
      admin.GET("/v1/scim-targets/{id}/objects", {
        params: { path: { id: target.id }, query: { limit: PAGE, ...(only ? { state: only } : {}), ...(cursor ? { cursor } : {}) } },
      }),
    );
  // Again whenever the numbers say that something happened.
  const first = resource(
    () => ({ wanted, of: JSON.stringify(target.objects) }),
    ({ wanted: only }) => read(only),
  );
  const shown = $derived.by(() => {
    const known = new Set((first.value?.items ?? []).map((one) => one.id));
    return [...(first.value?.items ?? []), ...(more?.items ?? []).filter((one) => !known.has(one.id))];
  });
  const next = $derived(more ? more.next : (first.value?.next ?? undefined));

  const STATES: Record<string, () => string> = {
    waiting: () => t("waiting"),
    synced: () => t("up to date"),
    failed: () => t("failed"),
    conflict: () => t("in conflict"),
  };

  async function load(): Promise<void> {
    const only = wanted;
    await action.run(async () => {
      const page = await read(only, next);
      if (only === wanted) more = { items: [...(more?.items ?? []), ...page.items], next: page.next ?? undefined };
    });
  }

  function details(one: TargetObject): string {
    const synced = one.state === "synced" && one.synced_at ? t("since {date}", { date: when(one.synced_at) }) : "";
    const gone = one.state === "synced" && !one.present ? t("deactivated there") : "";
    return [gone, synced, failureText(one.status, one.error)].filter(Boolean).join(" · ");
  }
</script>

<section>
  <h2>{t("Accounts and groups there")}</h2>
  <div class="toolbar">
    <select
      aria-label={t("State")}
      value={wanted}
      onchange={(event) => {
        wanted = event.currentTarget.value;
        more = undefined;
      }}
    >
      <option value="">{t("All")}</option>
      {#each Object.entries(STATES) as [name, text] (name)}
        <option value={name}>{text()}</option>
      {/each}
    </select>
  </div>
  <Outcome {action} />
  <ul class="rows">
    {#each shown as one (one.id)}
      <li>
        <span class="grow">
          {one.name || one.id}
          {#if one.kind === "group"}<small class="muted">– {t("Group")}</small>{/if}
          <br />
          <small>
            <span class={one.state === "failed" || one.state === "conflict" ? "warn" : ""}>{STATES[one.state]?.() ?? one.state}</span>
            {#if details(one)}<span class="muted">· {details(one)}</span>{/if}
          </small>
        </span>
      </li>
    {:else}
      <li class="muted">{emptyText(first, t("Nobody yet."))}</li>
    {/each}
  </ul>
  {#if next}
    <button type="button" class="quiet" disabled={action.busy} onclick={() => void load()}>{t("Load more")}</button>
  {/if}
</section>
