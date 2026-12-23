<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A modal dialog; Escape or a click beside it closes it, and the keyboard is where it was before (`ui/modal.ts`). -->
<script lang="ts">
  import type { Snippet } from "svelte";

  import { beside } from "../../ui/beside.js";
  import { modal } from "../../ui/modal.js";

  let { title, onClose, wide = false, children }: { title: string; onClose: () => void; wide?: boolean; children: Snippet } = $props();

  const keyboard = modal(() => onClose());
</script>

<div {@attach keyboard} class="overlay" role="dialog" aria-modal="true" aria-label={title} tabindex="-1" {@attach beside(() => onClose())}>
  <div class="dialog" class:wide>
    <h2>{title}</h2>
    {@render children()}
  </div>
</div>
