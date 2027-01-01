<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<!-- One policy changed: what it does, what may be chosen under what holds above, what the choice does to the links
     there are – before it is saved –, and the way back to what holds above. -->
<script lang="ts">
  import Failure from "../../Failure.svelte";
  import { t } from "../../i18n.js";
  import { need } from "../api.svelte.js";
  import Dialog from "../ui/Dialog.svelte";
  import { Action, bytes, parseBytes, toList } from "../ui.svelte.js";
  import { type PolicyView, type Preview, choices, kindOf, originText, textOf, touched, unitOf, valueText, wordOf } from "./policy.js";
  import { type Scope, previewPolicy, putPolicy, removePolicy } from "./scope.js";

  let { policy, scope, onClose, onSaved }: { policy: PolicyView; scope: Scope; onClose: () => void; onSaved: () => void } = $props();

  const action = new Action();
  // The dialog is about one policy as it was when it opened.
  // svelte-ignore state_referenced_locally
  const kind = kindOf(policy);
  // svelte-ignore state_referenced_locally
  const start = (policy.set ? policy.value : policy.effective.value) as unknown;
  // svelte-ignore state_referenced_locally
  const offered = choices(policy, scope.level);
  let flag = $state(start === true);
  let text = $state(
    kind.type === "at_most" || kind.type === "at_least"
      ? typeof start !== "number"
        ? ""
        : kind.unit === "bytes"
          ? bytes(start)
          : String(start)
      : kind.type === "blocked"
        ? (start as string[]).join(", ")
        : "",
  );
  let chosen = $state(kind.type === "one_of" ? String(start) : "");
  let several = $state<string[]>(kind.type === "only" ? (start as string[]).filter((each) => offered.includes(each)) : []);

  /** The value as chosen; throws where it is none. */
  function value(): unknown {
    switch (kind.type) {
      case "allowed":
      case "required":
        return flag;
      case "at_most":
      case "at_least": {
        if (!text.trim()) return null;
        if (kind.unit === "bytes") return parseBytes(text);
        const number = Number(text);
        if (!Number.isInteger(number)) throw new Error(t("Give a whole number."));
        return number;
      }
      case "one_of":
        return chosen;
      case "blocked":
        return toList(text);
      case "only":
        return several;
    }
  }

  let preview = $state<Preview>();
  let asked = 0;
  const aboutLinks = $derived(policy.name.startsWith("links."));
  async function look(work: () => Promise<Preview>): Promise<void> {
    const mine = ++asked;
    try {
      const answer = await work();
      if (mine === asked) preview = answer;
    } catch {
      // What is wrong with the value is said when it is saved.
      if (mine === asked) preview = undefined;
    }
  }
  $effect(() => {
    if (!aboutLinks) return;
    let now: unknown;
    try {
      now = value();
    } catch {
      preview = undefined;
      return;
    }
    const timer = setTimeout(() => void look(() => previewPolicy(scope, policy.name, now)), 200);
    return () => clearTimeout(timer);
  });

  async function save(work: () => Promise<unknown>): Promise<void> {
    if (await action.run(work)) onSaved();
  }

  const yes = $derived(kind.type === "allowed" ? t("allowed") : t("required"));
  const no = $derived(kind.type === "allowed" ? t("not allowed") : t("not required"));
  const bounded = $derived(scope.level !== "operator");
</script>

<Dialog title={textOf(policy.title)} {onClose}>
  <p>{textOf(policy.about)}</p>
  {#if bounded}
    <p class="muted small">{t("Above this level: {value}. Here it can only be stricter.", { value: valueText(policy, policy.above.value) })}</p>
  {/if}
  <form
    onsubmit={(event) => {
      event.preventDefault();
      void save(async () => putPolicy(scope, policy.name, value()));
    }}
  >
    {#if kind.type === "allowed" || kind.type === "required"}
      <fieldset class="choice">
        <legend>{textOf(policy.title)}</legend>
        <label class="inline"><input type="radio" name="flag" checked={flag} onchange={() => (flag = true)} /><span>{yes}</span></label>
        <label class="inline"><input type="radio" name="flag" checked={!flag} onchange={() => (flag = false)} /><span>{no}</span></label>
      </fieldset>
    {:else if kind.type === "at_most" || kind.type === "at_least"}
      <label>
        <span>{kind.type === "at_most" ? t("At most") : t("At least")}{kind.unit === "bytes" ? "" : ` (${unitOf(kind.unit)})`}</span>
        <input
          bind:value={text}
          inputmode={kind.unit === "bytes" ? "text" : "numeric"}
          placeholder={kind.unit === "bytes" ? t("e.g. 500 MB; empty: no limit") : t("empty: no limit")}
        />
        {#if kind.unit !== "bytes"}
          <small class="muted">{t("from {least} to {most}", { least: kind.least, most: kind.most })}</small>
        {/if}
      </label>
    {:else if kind.type === "one_of"}
      <fieldset class="choice">
        <legend>{textOf(policy.title)}</legend>
        {#each offered as each (each)}
          <label class="inline"><input type="radio" name="word" value={each} bind:group={chosen} /><span>{wordOf(each)}</span></label>
        {/each}
      </fieldset>
    {:else if kind.type === "blocked"}
      <label>
        <span>{t("Blocked")}</span>
        <textarea rows="3" bind:value={text}></textarea>
        <small class="muted">
          {kind.format === "file_types" ? t("Separated by commas: endings such as .exe, or media types such as video/*.") : t("Separated by commas.")}
        </small>
      </label>
    {:else}
      <fieldset class="choice">
        <legend>{textOf(policy.title)}</legend>
        {#each offered as each (each)}
          <label class="inline"><input type="checkbox" value={each} bind:group={several} /><span>{wordOf(each)}</span></label>
        {/each}
      </fieldset>
    {/if}
    {#if aboutLinks && preview}
      <p class="notice" role="status">{touched(preview.links).join(" ")}</p>
    {/if}
    <Failure error={action.error} />
    <p class="muted small">{t("Now: {value} ({origin})", { value: valueText(policy, policy.effective.value), origin: originText(policy) })}</p>
    <div class="actions end">
      {#if policy.set}
        <button type="button" class="quiet" disabled={action.busy} onclick={() => void save(() => removePolicy(scope, policy.name))}>
          {t("Take the setting back")}
        </button>
      {/if}
      <button type="button" onclick={() => onClose()}>{t("Cancel")}</button>
      <button type="submit" class="primary" disabled={action.busy}>{t("Save")}</button>
    </div>
  </form>
</Dialog>
