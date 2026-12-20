<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The parts of a page, one shown at a time. -->
<script lang="ts">
  let { tabs, active, label, onSelect }: { tabs: [string, string][]; active: string; label: string; onSelect: (key: string) => void } = $props();
</script>

<div class="segmented tabs" role="group" aria-label={label}>
  {#each tabs as [key, text] (key)}
    <button type="button" class:active={key === active} aria-pressed={key === active} onclick={() => onSelect(key)}>{text}</button>
  {/each}
</div>
