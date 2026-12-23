<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The dialog of `sure` (sure.svelte.ts): a question, what follows from a yes, Cancel and the button that does it.
     Escape or a click beside it is a no. -->
<script lang="ts">
  import Dialog from "../admin/ui/Dialog.svelte";
  import { t } from "../i18n.js";
  import { focused } from "./focus.js";
  import { parts } from "./question.js";
  import { type Doubt, doubt } from "./sure.svelte.js";

  const asked = $derived(doubt());
  let typed = $state("");
</script>

{#if asked}
  {#key asked}
    {@render form(asked)}
  {/key}
{/if}

{#snippet form(asked: Doubt)}
  {@const { question, rest } = parts(asked.text)}
  <Dialog title={question} onClose={() => asked.answer(false)}>
    <form
      onsubmit={(event) => {
        event.preventDefault();
        if (asked.typed === undefined || typed.trim() === asked.typed) asked.answer(true);
      }}
    >
      {#if rest}<p>{rest}</p>{/if}
      {#if asked.details.length > 0}
        <ul>
          {#each asked.details as detail (detail)}<li>{detail}</li>{/each}
        </ul>
      {/if}
      {#if asked.typed !== undefined}
        <label>
          <span>{t("Type {text} to go on", { text: asked.typed })}</span>
          <input autocomplete="off" spellcheck="false" bind:value={typed} {@attach () => void (typed = "")} {@attach focused} />
        </label>
      {/if}
      <div class="actions end">
        {#if asked.danger && asked.typed === undefined}
          <button type="button" onclick={() => asked.answer(false)} {@attach focused}>{t("Cancel")}</button>
          <button type="submit" class="danger">{asked.action}</button>
        {:else}
          <button type="button" onclick={() => asked.answer(false)}>{t("Cancel")}</button>
          {#if asked.danger}
            <button type="submit" class="danger" disabled={typed.trim() !== asked.typed}>{asked.action}</button>
          {:else}
            <button type="submit" class="primary" {@attach focused}>{asked.action}</button>
          {/if}
        {/if}
      </div>
    </form>
  </Dialog>
{/snippet}
