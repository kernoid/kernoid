<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- How an action ended: its notice or its failure. -->
<script lang="ts">
  import { onDestroy } from "svelte";

  import Failure from "../../Failure.svelte";
  import type { Action } from "../ui.svelte.js";

  let { action }: { action: Action } = $props();

  // A failure belongs to the form it was in: it is gone with it.
  onDestroy(() => (action.error = undefined));
</script>

{#if action.notice}
  <p class="notice" role="status">{action.notice}</p>
{/if}
<Failure error={action.error} />
