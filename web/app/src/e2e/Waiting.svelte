<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- In a dialog, after sharing something encrypted: who has no key of their own yet, for which its key could be wrapped. -->
<script lang="ts">
  import type { Principal } from "../files/model.js";
  import { t } from "../i18n.js";
  import { focused } from "../ui/focus.js";

  let { waiting, onclose }: { waiting: Principal[]; onclose: () => void } = $props();
</script>

<p class="muted">{t("These can read it once they have a key of their own and you share it again:")}</p>
<ul class="plain">
  {#each waiting as person (person.id)}<li>{person.name}</li>{/each}
</ul>
<div class="actions"><button type="button" class="primary" {@attach focused} onclick={onclose}>{t("Close")}</button></div>
