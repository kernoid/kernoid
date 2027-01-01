<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- What an administration allows, rule by rule: what holds and who made it so, each with a sentence on what it does
     and what not. For the tenant, a team folder or an account's files can have stricter ones. -->
<script lang="ts">
  import { emptyText, resource } from "../../app.svelte.js";
  import Failure from "../../Failure.svelte";
  import { t } from "../../i18n.js";
  import { services } from "../../services.svelte.js";
  import { admin, every } from "../api.svelte.js";
  import { useDirectory } from "../ui.svelte.js";
  import { type PolicyView, closed, grouped, originText, textOf, valueText } from "./policy.js";
  import PolicyDialog from "./PolicyDialog.svelte";
  import { type Scope, policiesOf } from "./scope.js";

  let { level, manage }: { level: "operator" | "tenant"; manage: boolean } = $props();

  const directory = useDirectory();
  let place = $state("");
  const scope = $derived<Scope>(level === "tenant" && place ? { level: "place", place } : { level });
  const policies = resource(() => scope, (at) => policiesOf(at));
  const drives = resource(
    () => (level === "tenant" && services().files ? "drives" : undefined),
    () => every((page) => admin.GET("/v1/drives", { params: { query: page } })).catch(() => []),
  );
  let changing = $state<PolicyView>();
  // At a place only what can be set there.
  const shown = $derived((policies.error ? [] : (policies.value ?? [])).filter((policy) => policy.levels.includes(scope.level)));
</script>

{#if level === "tenant" && services().files}
  <label class="place">
    <span>{t("Rules for")}</span>
    <select bind:value={place}>
      <option value="">{t("the whole tenant")}</option>
      {#if (drives.value ?? []).length > 0}
        <optgroup label={t("Team folders")}>
          {#each drives.value ?? [] as drive (drive.id)}
            <option value={`store:${drive.id}`}>{drive.name}</option>
          {/each}
        </optgroup>
      {/if}
      <optgroup label={t("Files of accounts")}>
        {#each directory.accounts as account (account.id)}
          <option value={`store:${account.id}`}>{account.address || account.display_name}</option>
        {/each}
      </optgroup>
    </select>
  </label>
{/if}
<Failure error={policies.error} />
{#each grouped(shown) as [heading, rules] (heading)}
  <section>
    <h2>{heading}</h2>
    <ul class="rules">
      {#each rules as policy (policy.name)}
        {@const shut = closed(policy, scope.level)}
        <li>
          <div class="grow">
            <strong>{textOf(policy.title)}</strong>
            <p class="muted small">{textOf(policy.about)}</p>
          </div>
          <div class="holds">
            <span class="value">{valueText(policy, policy.effective.value)}</span>
            <span class="muted small">{originText(policy)}</span>
          </div>
          {#if manage}
            <button
              type="button"
              class="quiet"
              disabled={shut && !policy.set}
              title={shut && !policy.set ? t("It is as strict as it gets already.") : undefined}
              aria-label={t("Change: {name}", { name: textOf(policy.title) })}
              onclick={() => (changing = policy)}>{t("Change")}</button
            >
          {/if}
        </li>
      {/each}
    </ul>
  </section>
{:else}
  <p class="muted">{emptyText(policies, "")}</p>
{/each}
{#if changing}
  <PolicyDialog
    policy={changing}
    {scope}
    onClose={() => (changing = undefined)}
    onSaved={() => {
      changing = undefined;
      void policies.refetch();
    }}
  />
{/if}
