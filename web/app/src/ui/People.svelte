<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- With whom something is shared, and at which level: read, edit, or full (which may share on) – and a search for more
     people and groups. -->
<script lang="ts" module>
  import type { Principal } from "../files/model.js";

  export interface Shared {
    principal: Principal;
    level: "read" | "edit" | "full";
  }
</script>

<script lang="ts">
  import { resource, useJmap } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { findPrincipals } from "../files/model.js";
  import { t } from "../i18n.js";
  import { focused } from "./focus.js";

  let { entries = $bindable() }: { entries: Shared[] } = $props();

  const jmap = useJmap();
  let search = $state("");
  const found = resource(
    () => search.trim(),
    (text) => (text.length >= 2 ? findPrincipals(jmap, text) : Promise.resolve([] as Principal[])),
  );

  function add(principal: Principal): void {
    if (!entries.some((entry) => entry.principal.id === principal.id)) entries = [...entries, { principal, level: "read" }];
    search = "";
  }
</script>

<ul class="items shares">
  {#each entries as entry, index (entry.principal.id)}
    <li class="row">
      <span class="grow">
        {entry.principal.name}
        <span class="muted small"> {entry.principal.type === "group" ? t("Group") : (entry.principal.email ?? "")}</span>
      </span>
      <select bind:value={entries[index]!.level} aria-label={t("Share")}>
        <option value="read">{t("Can view")}</option>
        <option value="edit">{t("Can edit")}</option>
        <option value="full">{t("Can edit and share")}</option>
      </select>
      <button type="button" class="quiet danger" onclick={() => (entries = entries.filter((_, at) => at !== index))}>{t("Remove")}</button>
    </li>
  {/each}
</ul>
<label>
  <span>{t("Add people or groups")}</span>
  <input type="search" {@attach focused} bind:value={search} placeholder={t("Name or address")} />
</label>
<ul class="items">
  {#each (found.value ?? []).filter((principal) => !entries.some((entry) => entry.principal.id === principal.id)) as principal (principal.id)}
    <li>
      <button type="button" onclick={() => add(principal)}>
        <span class="who">{principal.name}</span>
        <span class="preview">{principal.type === "group" ? t("Group") : (principal.email ?? "")}</span>
      </button>
    </li>
  {/each}
</ul>
<Failure error={found.error} />
