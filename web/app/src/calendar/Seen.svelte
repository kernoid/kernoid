<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The choice of what others see of one's own event or task (seen.ts). -->
<script lang="ts">
  import { t } from "../i18n.js";
  import { type Seen, seenChoices } from "./seen.js";

  let { value = $bindable(), disabled }: { value: Seen; disabled: boolean } = $props();
</script>

<label>
  <span>{t("Whom you share it with sees")}</span>
  <select name="seen" bind:value {disabled}>
    {#each seenChoices() as [choice, text] (choice)}
      <option value={choice}>{text}</option>
    {/each}
  </select>
</label>
