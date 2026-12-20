<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Choosing whose offers or credentials a list shows: one account of the tenant, or all. -->
<script lang="ts">
  import { t } from "../../i18n.js";
  import { useDirectory } from "../ui.svelte.js";

  let { value = $bindable("") }: { value?: string } = $props();

  const directory = useDirectory();
</script>

<div class="toolbar account-filter">
  <label class="inline">
    <span class="muted small">{t("Account")}</span>
    <select bind:value>
      <option value="">{t("All accounts")}</option>
      {#each directory.accounts as account (account.id)}
        <option value={account.id}>{`${account.display_name} <${account.address}>`}</option>
      {/each}
    </select>
  </label>
</div>
