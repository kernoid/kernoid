<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A modal dialog; Escape or a click beside it closes it, and the keyboard is where it was before. -->
<script lang="ts">
  import { type Snippet, onDestroy } from "svelte";

  let { title, onClose, wide = false, children }: { title: string; onClose: () => void; wide?: boolean; children: Snippet } = $props();

  const opener = document.activeElement;
  onDestroy(() => {
    if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
  });
</script>

<svelte:window onkeydown={(event) => event.key === "Escape" && onClose()} />
<!-- svelte-ignore a11y_click_events_have_key_events -->
<div class="overlay" role="dialog" aria-modal="true" aria-label={title} tabindex="-1" onclick={(event) => event.target === event.currentTarget && onClose()}>
  <div class="dialog" class:wide>
    <h2>{title}</h2>
    {@render children()}
  </div>
</div>
