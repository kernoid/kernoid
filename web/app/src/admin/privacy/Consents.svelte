<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- The texts people are asked to agree to (KPR 0020, 6). A version is never changed: a changed text is the next one, which
     people are asked about again on their account page. -->
<script lang="ts">
  import { emptyText, loaded } from "../../app.svelte.js";
  import { t } from "../../i18n.js";
  import { dataText } from "../../privacy/model.js";
  import { type Schema, admin, every, need } from "../api.svelte.js";
  import { Action, toList } from "../ui.svelte.js";
  import Buttons from "../ui/Buttons.svelte";
  import Dialog from "../ui/Dialog.svelte";
  import Field from "../ui/Field.svelte";
  import Form from "../ui/Form.svelte";
  import Outcome from "../ui/Outcome.svelte";

  type Text = Schema<"ConsentTextView">;

  const action = new Action();
  const texts = loaded(() => every((page) => admin.GET("/v1/privacy/consent-texts", { params: { query: page } })));
  /** Each text with its versions, the newest first. */
  const byId = $derived.by(() => {
    const found = new Map<string, Text[]>();
    for (const text of texts.value ?? []) found.set(text.id, [text, ...(found.get(text.id) ?? [])].sort((a, b) => b.version - a.version));
    return [...found];
  });
  let writing = $state<{ from?: Text }>();
</script>

<div class="toolbar">
  <p class="muted grow">{t("People see them on their account page and agree or withdraw there. Whether something needs a consent is for the program that asks for it.")}</p>
  <button type="button" class="primary" onclick={() => (writing = {})}>{t("New text")}</button>
</div>
{#if !writing}<Outcome {action} />{/if}
<ul class="rows">
  {#each byId as [id, versions] (id)}
    {@const newest = versions[0]}
    {#if newest}
      <li>
        <details class="grow">
          <summary>{id} <small class="muted">– {t("version {version}", { version: newest.version })}</small></summary>
          {#each versions as version (version.version)}
            <h3>{t("version {version}", { version: version.version })}</h3>
            {#each Object.entries(version.texts) as [language, text] (language)}
              <p class="text"><strong>{language}</strong> {text}</p>
            {/each}
            {#if version.covers.length > 0}
              <p class="muted small">{t("It covers: {list}", { list: version.covers.map(dataText).join(", ") })}</p>
            {/if}
          {/each}
        </details>
        <button type="button" onclick={() => (writing = { from: newest })}>{t("Next version")}</button>
      </li>
    {/if}
  {:else}
    <li class="muted">{emptyText(texts, t("No texts yet."))}</li>
  {/each}
</ul>
{#if writing}
  {@const from = writing.from}
  <Dialog title={from ? t("Next version of {name}", { name: from.id }) : t("New text")} wide onClose={() => (writing = undefined)}>
    <Outcome {action} />
    <Form
      submit={(field) =>
        void action.run(async () => {
          const written = Object.fromEntries(["de", "en", "pl"].map((language) => [language, field(language)]).filter(([, text]) => text));
          const body = { id: from?.id ?? field("id"), texts: { ...from?.texts, ...written }, covers: toList(field("covers")) };
          await need(admin.POST("/v1/privacy/consent-texts", { body }));
          writing = undefined;
          await texts.refetch();
        }, t("The text is published."))}
    >
      {#if !from}
        <Field label={t("Name")} name="id" required placeholder="newsletter" hint={t("people see it above the text")} />
      {/if}
      <label>
        <span>English</span>
        <textarea name="en" rows="6">{from?.texts.en ?? ""}</textarea>
      </label>
      <label>
        <span>Deutsch</span>
        <textarea name="de" rows="6">{from?.texts.de ?? ""}</textarea>
      </label>
      <label>
        <span>Polski</span>
        <textarea name="pl" rows="6">{from?.texts.pl ?? ""}</textarea>
      </label>
      <Field label={t("Kinds of data and purposes it covers")} name="covers" value={from?.covers.join(", ") ?? ""} hint={t("comma-separated")} />
      <Buttons busy={action.busy} onCancel={() => (writing = undefined)} label={t("Publish")} />
    </Form>
  </Dialog>
{/if}

<style>
  .text {
    white-space: pre-line;
  }
</style>
