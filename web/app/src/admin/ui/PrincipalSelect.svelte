<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- Choosing an account or a group of the tenant: `account:<id>` or `group:<id>`. -->
<script lang="ts">
  import { t } from "../../i18n.js";
  import { useDirectory } from "../ui.svelte.js";

  let { name, label, groups = true, shared = true, programs = false, optional = false }: {
    name: string;
    label: string;
    groups?: boolean;
    /** Shared mailboxes, too. */
    shared?: boolean;
    programs?: boolean;
    optional?: boolean;
  } = $props();

  const directory = useDirectory();
</script>

<label>
  <span>{label}</span>
  <select {name} required={!optional}>
    <option value="">{optional ? t("nobody yet") : t("Choose …")}</option>
    <optgroup label={t("Accounts")}>
      {#each directory.accounts.filter((account) => shared || !account.shared) as account (account.id)}
        <option value={`account:${account.id}`}>{`${account.display_name} <${account.address}>`}</option>
      {/each}
    </optgroup>
    {#if programs && directory.programs.length > 0}
      <optgroup label={t("Service accounts")}>
        {#each directory.programs as program (program.id)}
          <option value={`account:${program.id}`}>{program.display_name}</option>
        {/each}
      </optgroup>
    {/if}
    {#if groups}
      <optgroup label={t("Groups")}>
        {#each directory.groups as group (group.id)}
          <option value={`group:${group.id}`}>{group.name}</option>
        {/each}
      </optgroup>
    {/if}
  </select>
</label>
