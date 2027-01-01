<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- A file shown in place (kind.ts). The browser loads the content from the download URL with the session's cookie;
     the server serves it with a policy that keeps it from running as a page (jmap.rs, download_response). Office
     documents and the rest: download. `url` saves the file; `inline` shows it in place (the server's `inline=1`). -->
<script lang="ts">
  import { loaded } from "../app.svelte.js";
  import Failure from "../Failure.svelte";
  import { t } from "../i18n.js";
  import { beside } from "../ui/beside.js";
  import { modal } from "../ui/modal.js";
  import { type Reading, kindOf, text } from "./kind.js";
  import PdfPages from "./PdfPages.svelte";

  let {
    name,
    type,
    size,
    url,
    inline,
    body,
    onclose,
  }: {
    name: string;
    type: string | null | undefined;
    size: number | null;
    /** Saves it; without one, it can only be looked at. */
    url: string | undefined;
    inline: string;
    /** The content at hand already – decrypted here –: text is read from it, not fetched (the page fetches only from
     * its own origin, never from `blob:`). */
    body?: Uint8Array;
    onclose: () => void;
  } = $props();

  // svelte-ignore state_referenced_locally
  const kind = kindOf(name, type);
  const content = loaded((): Promise<Reading> => {
    if (kind !== "text") return Promise.resolve({ text: "" });
    return body ? Promise.resolve({ text: new TextDecoder().decode(body) }) : text(inline, size);
  });

  /** The browser's own viewer knows more – searching, copying, links –, but on phones there is often none, and what was
   * decrypted here must not go into a frame (login_ui.rs). */
  const own = $derived(body !== undefined || navigator.pdfViewerEnabled === false);

  const keyboard = modal(() => onclose());
</script>

<!-- A click beside the sheet closes it; the keyboard closes it with Escape (ui/modal.ts). -->
<div
  {@attach keyboard}
  class="overlay viewer"
  role="dialog"
  aria-modal="true"
  aria-label={name}
  tabindex="-1"
  {@attach beside(() => onclose())}
>
  <div class="sheet">
    <header class="toolbar">
      <h2 class="grow">{name}</h2>
      {#if kind === "pdf" && !own}
        <a class="button" href={inline} target="_blank" rel="noopener">{t("Open in a new tab")}</a>
      {/if}
      {#if url}
        <a class="button" href={url} download={name}>{t("Download")}</a>
      {/if}
      <button type="button" onclick={() => onclose()}>{t("Close")}</button>
    </header>
    <div class="stage">
      {#if kind === "image"}
        <img src={inline} alt={name} />
      {:else if kind === "audio"}
        <!-- svelte-ignore a11y_autofocus -->
        <audio controls autoplay src={inline}></audio>
      {:else if kind === "video"}
        <!-- svelte-ignore a11y_media_has_caption -->
        <video controls autoplay src={inline}></video>
      {:else if kind === "pdf"}
        {#if own}
          <PdfPages source={body ?? inline} />
        {:else}
          <iframe src={inline} title={name}></iframe>
        {/if}
      {:else if kind === "text"}
        <Failure error={content.error} />
        {#if content.value !== undefined && !content.loading}
          {#if "page" in content.value}
            <iframe src={inline} title={name} sandbox="allow-popups allow-popups-to-escape-sandbox"></iframe>
          {:else}
            <pre class="text">{content.value.text}</pre>
          {/if}
        {:else}
          <p class="muted">{t("Loading")}</p>
        {/if}
      {:else}
        <p class="muted">{url ? t("There is no preview for this file. Download it to open it.") : t("There is no preview for this file.")}</p>
      {/if}
    </div>
  </div>
</div>
