<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- An icon of icons.ts, drawn as Lucide draws it: 24×24, stroked in the text's colour. Without a label of its own
     (aria-*, role or title) it is hidden from assistive technology – the button or text next to it says what it is. -->
<script lang="ts">
  import type { SVGAttributes } from "svelte/elements";

  import type { IconNode } from "./icons.js";

  let {
    icon,
    size = 24,
    class: extra = undefined,
    ...rest
  }: { icon: IconNode; size?: number; class?: string | undefined } & Omit<SVGAttributes<SVGSVGElement>, "class"> = $props();

  const labelled = $derived(Object.keys(rest).some((name) => name.startsWith("aria-") || name === "role" || name === "title"));
</script>

<svg
  xmlns="http://www.w3.org/2000/svg"
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width="2"
  stroke-linecap="round"
  stroke-linejoin="round"
  class={["lucide", extra]}
  aria-hidden={labelled ? undefined : "true"}
  {...rest}
>
  {#each icon as [tag, attributes], index (index)}
    <svelte:element this={tag} {...attributes} />
  {/each}
</svg>
