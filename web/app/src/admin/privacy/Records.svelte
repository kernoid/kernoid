<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- What finished erasures left (KPR 0020, 4.3): when, which kinds of data went and which a hold kept – not whose. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import Failure from "../../Failure.svelte";
  import { t } from "../../i18n.js";
  import { dataText } from "../../privacy/model.js";
  import { admin, every } from "../api.svelte.js";
  import { when } from "../ui.svelte.js";

  const records = loaded(() => every((page) => admin.GET("/v1/privacy/erasures", { params: { query: page } })));
</script>

<p class="muted">{t("A record of every erasure stays, without the person's name: when it was done and what it took.")}</p>
<Failure error={records.error} />
<table class="nodes">
  <tbody>
    {#each records.value ?? [] as record (record.request)}
      <tr>
        <td class="name">
          {when(record.done)}
          <div class="small muted">{t("Request")} {record.request}</div>
        </td>
        <td class="small">
          {t("erased: {list}", { list: record.erased.map(dataText).join(", ") || "–" })}
          {#each record.held as held (held.kind)}
            <div class="warn">{t("kept: {kind} – {reason}", { kind: dataText(held.kind), reason: held.reason })}{held.until ? `, ${when(held.until)}` : ""}</div>
          {/each}
        </td>
      </tr>
    {:else}
      <tr><td class="muted">{records.error ? "" : emptyText(records, t("Nothing was erased yet."))}</td></tr>
    {/each}
  </tbody>
</table>
