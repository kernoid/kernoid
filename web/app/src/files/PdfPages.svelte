<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A PDF drawn here (@kernoid/pdf), page below page: where the browser has no viewer of its own, and for what was decrypted
     here. A page is drawn when it comes near, and let go when it is far: a phone has little memory for pictures. -->
<script lang="ts">
  import type { Pdf } from "@kernoid/pdf";
  import type { Attachment } from "svelte/attachments";
  import Failure from "../Failure.svelte";
  import { t } from "../i18n.js";
  import { fetched, scaleFor, why } from "./pdf.js";

  let { source }: { source: string | Uint8Array } = $props();

  let pdf = $state.raw<Pdf>();
  let error = $state<unknown>();
  let incomplete = $state(false);

  $effect(() => {
    const from = source;
    let closed = false;
    let opened: Pdf | undefined;
    const open = async (): Promise<void> => {
      const [{ Pdf }, file] = await Promise.all([import("@kernoid/pdf"), fetched(from)]);
      if (closed) return;
      opened = await Pdf.open(file);
      if (closed) opened.close();
      else pdf = opened;
    };
    open().catch((failure) => {
      if (!closed) error = why(failure);
    });
    return () => {
      closed = true;
      opened?.close();
      pdf = undefined;
      error = undefined;
      incomplete = false;
    };
  });

  /** Draws a page into the canvas while it is near what is in sight. */
  function drawn(from: Pdf, page: number): Attachment<HTMLCanvasElement> {
    return (canvas) => {
      let near = false;
      let width = 0;
      const [across, down] = from.sizes[page]!;
      const draw = async (): Promise<void> => {
        const scale = scaleFor(across, down, canvas.clientWidth * devicePixelRatio);
        const region = { page, scale, x: 0, y: 0, width: Math.max(1, Math.round(across * scale)), height: Math.max(1, Math.round(down * scale)) };
        if (region.width === width) return;
        width = region.width;
        try {
          const { bitmap, missing } = await from.draw(region);
          if (near && width === region.width) {
            canvas.width = bitmap.width;
            canvas.height = bitmap.height;
            canvas.getContext("2d")?.drawImage(bitmap, 0, 0);
            if (missing.fonts || missing.images || missing.parts) incomplete = true;
          }
          bitmap.close();
        } catch (failure) {
          if (near) error = why(failure);
        }
      };
      const sight = new IntersectionObserver(
        ([entry]) => {
          near = entry?.isIntersecting ?? false;
          if (near) void draw();
          else canvas.width = canvas.height = width = 0;
        },
        { rootMargin: "100%" },
      );
      const size = new ResizeObserver(() => {
        if (near) void draw();
      });
      sight.observe(canvas);
      size.observe(canvas);
      return () => {
        near = false;
        sight.disconnect();
        size.disconnect();
      };
    };
  }
</script>

<div class="pages">
  <Failure {error} />
  {#if incomplete}
    <p class="muted">{t("Part of this file cannot be shown here. Download it to see all of it.")}</p>
  {/if}
  {#if pdf}
    {@const open = pdf}
    {#each open.sizes as [across, down], page (page)}
      <div class="sheet-of-paper" style:aspect-ratio={`${across} / ${down}`}>
        <canvas {@attach drawn(open, page)} aria-label={t("Page {page} of {pages}", { page: page + 1, pages: open.sizes.length })}></canvas>
      </div>
    {/each}
  {:else if !error}
    <p class="muted">{t("Loading")}</p>
  {/if}
</div>
