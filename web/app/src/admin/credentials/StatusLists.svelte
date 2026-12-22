<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- For instance administrators: the status lists of issued credentials (KPR 0022, 10.4) – how full each is, and where
     wallets and verifiers read it. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import Failure from "../../Failure.svelte";
  import { t } from "../../i18n.js";
  import { admin, every } from "../api.svelte.js";
  import { when } from "../ui.svelte.js";
  import Head from "../ui/Head.svelte";

  const lists = loaded(() => every((page) => admin.GET("/v1/credentials/status-lists", { params: { query: page } })));
</script>

<Head
  title={t("Status lists")}
  description={t("Each issued credential takes a place in a status list of the instance, chosen at random; a new list begins once three quarters are taken.")}
/>
<Failure error={lists.error} />
<table class="nodes">
  <tbody>
    {#each lists.value ?? [] as list (list.id)}
      <tr>
        <td class="name">
          <a href={list.uri} target="_blank" rel="noopener noreferrer"><code>{list.uri}</code></a>
          <div class="small muted">{t("updated {date}", { date: when(list.updated_at) })}</div>
        </td>
        <td class="small end">
          {t("{used} of {size} used", { used: list.used.toLocaleString(), size: list.size.toLocaleString() })}
          <span class="muted">({Math.round((list.used / Math.max(list.size, 1)) * 100)} %)</span>
        </td>
      </tr>
    {:else}
      <tr><td class="muted">{emptyText(lists, t("No status lists yet – the first comes with the first credential issued."))}</td></tr>
    {/each}
  </tbody>
</table>
