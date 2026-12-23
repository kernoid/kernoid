<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Which events a webhook hears of: all, also types that come later, or some. In a form: `every` and `events`. -->
<script lang="ts">
  import { t } from "../../i18n.js";
  import Check from "../ui/Check.svelte";
  import { ALL, type Webhook, eventGroups } from "../webhooks.js";

  let { types, scope, chosen }: { types: string[]; scope: Webhook["scope"]; chosen: string[] } = $props();

  // svelte-ignore state_referenced_locally
  let every = $state(chosen.includes(ALL));
</script>

<label class="inline">
  <input type="checkbox" name="every" bind:checked={every} />
  <span>{t("All events")} <small class="muted">– {t("also types that come with later versions")}</small></span>
</label>
{#if !every}
  <div class="events">
    {#each eventGroups(types, scope) as group (group.name)}
      <fieldset>
        <legend>{group.name}</legend>
        {#each group.types as { type, text } (type)}
          <Check label={text} name="events" value={type} checked={chosen.includes(type)} />
        {/each}
      </fieldset>
    {/each}
  </div>
{/if}
