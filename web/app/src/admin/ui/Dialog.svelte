<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A modal dialog; Escape or a click beside it closes it, and the keyboard is where it was before. Of several open
     ones – a question over the form it is about – Escape closes the last. -->
<script module lang="ts">
  const stack: object[] = [];
</script>

<script lang="ts">
  import { type Snippet, onDestroy } from "svelte";

  let { title, onClose, wide = false, children }: { title: string; onClose: () => void; wide?: boolean; children: Snippet } = $props();

  const opener = document.activeElement;
  const self = {};
  stack.push(self);
  onDestroy(() => {
    stack.splice(stack.indexOf(self), 1);
    if (opener instanceof HTMLElement && opener.isConnected) opener.focus();
  });

  let overlay = $state<HTMLElement>();

  /** Caught on its way down, so that nothing beneath – a dialog, the inbox – sees an Escape that was for this one; and
   * Tab goes round within it. */
  function key(event: KeyboardEvent): void {
    if (stack.at(-1) !== self) return;
    if (event.key === "Escape") {
      event.stopImmediatePropagation();
      onClose();
    } else if (event.key === "Tab" && overlay) {
      const stops = [...overlay.querySelectorAll<HTMLElement>("a[href], button, input, select, textarea, summary, [tabindex='0'], [contenteditable='true']")].filter(
        (element) => !element.matches(":disabled") && element.offsetParent !== null,
      );
      const at = document.activeElement;
      const inside = at !== overlay && overlay.contains(at);
      const next = event.shiftKey ? stops.at(-1) : stops[0];
      if (next && (!inside || at === (event.shiftKey ? stops[0] : stops.at(-1)))) {
        event.preventDefault();
        next.focus();
      }
    }
  }
</script>

<svelte:window onkeydowncapture={key} />
<!-- svelte-ignore a11y_click_events_have_key_events -->
<div bind:this={overlay} class="overlay" role="dialog" aria-modal="true" aria-label={title} tabindex="-1" onclick={(event) => event.target === event.currentTarget && onClose()}>
  <div class="dialog" class:wide>
    <h2>{title}</h2>
    {@render children()}
  </div>
</div>
