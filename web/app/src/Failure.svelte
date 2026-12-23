<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A failure shown in place: what it means, and the server's own words, in English, where they say more. -->
<script lang="ts">
  import { explain } from "./errors.js";

  let { error }: { error: unknown } = $props();
  const said = $derived(error ? explain(error) : undefined);
</script>

{#if said}
  <p class="error" role="alert">
    {said.text}
    {#if said.detail}<small lang="en">{said.detail}</small>{/if}
  </p>
{/if}
